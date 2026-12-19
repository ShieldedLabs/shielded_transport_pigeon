/* netwatch_test.c -- unit tests for the netwatch message parsers and the
 * dedupe table (cx_netwatch.h), on hand-built rtnetlink, Darwin routing
 * socket and kernel-event messages. Runs on every OS. Mirrors the Rust
 * netwatch.rs tests (refresh ignored, flag change seen, cloned route
 * ignored, lifetimes-only route refresh ignored, link state). */
#include <stdio.h>
#include <string.h>
#include "cx_netwatch.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static cx_nw_seen seen;

typedef struct msg { uint8_t b[512]; size_t n; } msg;

static void put(msg *m, const void *p, size_t n) { memcpy(m->b + m->n, p, n); m->n += n; }
static void put8(msg *m, uint8_t v) { put(m, &v, 1); }
static void put16(msg *m, uint16_t v) { put(m, &v, 2); }
static void put32(msg *m, uint32_t v) { put(m, &v, 4); }
static void attr(msg *m, uint16_t type, const void *v, size_t n)
{
    put16(m, (uint16_t)(4 + n));
    put16(m, type);
    put(m, v, n);
    while (m->n & 3) put8(m, 0);
}

/* ifaddrmsg { family, prefixlen, flags, scope, u32 index } + attrs */
static msg ifaddr(uint8_t family, const uint8_t *addr, uint32_t index, uint32_t flags)
{
    msg m = { {0}, 0 };
    put8(&m, family); put8(&m, family == 2 ? 24 : 64); put8(&m, (uint8_t)flags); put8(&m, 0);
    put32(&m, index);
    attr(&m, 1, addr, family == 2 ? 4 : 16);       /* IFA_ADDRESS */
    attr(&m, 2, addr, family == 2 ? 4 : 16);       /* IFA_LOCAL */
    uint32_t cache[4] = { 100, 200, 0, 0 };
    attr(&m, 6, cache, sizeof cache);              /* IFA_CACHEINFO: lifetimes */
    attr(&m, 8, &flags, 4);                        /* IFA_FLAGS */
    return m;
}

/* ifinfomsg { family, pad, u16 type, u32 index, u32 flags, u32 change } */
static msg link_msg(uint32_t index, uint32_t flags)
{
    msg m = { {0}, 0 };
    put8(&m, 0); put8(&m, 0); put16(&m, 1); put32(&m, index); put32(&m, flags); put32(&m, 0xffffffffu);
    return m;
}

/* rtmsg { family, dst_len, src_len, tos, table, protocol, scope, type, u32 flags } */
static msg route(uint8_t type, uint32_t rflags, const uint8_t *dst, uint32_t oif, const uint8_t *gw, uint32_t expires)
{
    msg m = { {0}, 0 };
    put8(&m, 2); put8(&m, dst ? 24 : 0); put8(&m, 0); put8(&m, 0);
    put8(&m, 254); put8(&m, 3); put8(&m, 0); put8(&m, type); put32(&m, rflags);
    uint32_t t = 254;
    attr(&m, 15, &t, 4);
    if (dst) attr(&m, 1, dst, 4);
    if (gw) attr(&m, 5, gw, 4);
    attr(&m, 4, &oif, 4);
    if (expires) {
        uint32_t ci[8] = { 0, 0, expires, 0, 0, 0, 0, 0 };
        attr(&m, 12, ci, sizeof ci);               /* RTA_CACHEINFO */
    }
    return m;
}

static void test_netlink(void)
{
    memset(&seen, 0, sizeof seen);
    const uint8_t a4[4] = { 10, 9, 0, 2 };
    uint8_t a6[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 2 };

    /* address parse: IFA_LOCAL wins, all 32 flag bits from IFA_FLAGS */
    msg m = ifaddr(2, a4, 3, 0x40 | 0x20);
    cx_nw_addr a;
    CHECK(cx_nl_parse_address(m.b, m.n, &a));
    CHECK(cx_ip_is_v4mapped(&a.ip) && a.ip.a[12] == 10 && a.ip.a[15] == 2);
    CHECK(a.ifindex == 3);
    CHECK(a.flags == (CX_ADDR_TENTATIVE | CX_ADDR_DEPRECATED));

    /* new -> change; refresh (same flags, new lifetimes) -> no change */
    m = ifaddr(10, a6, 3, 0x40);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWADDR, m.b, m.n));
    CHECK(!cx_nl_observe(&seen, CX_NL_RTM_NEWADDR, m.b, m.n));
    /* DAD completes: tentative cleared -> change */
    m = ifaddr(10, a6, 3, 0);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWADDR, m.b, m.n));
    /* deprecation alone does not matter */
    m = ifaddr(10, a6, 3, 0x20);
    CHECK(!cx_nl_observe(&seen, CX_NL_RTM_NEWADDR, m.b, m.n));
    /* DAD failed -> change */
    m = ifaddr(10, a6, 3, 0x08);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWADDR, m.b, m.n));
    /* delete known -> change; again (unknown) -> none */
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_DELADDR, m.b, m.n));
    CHECK(!cx_nl_observe(&seen, CX_NL_RTM_DELADDR, m.b, m.n));
    /* the same address on another interface is another object */
    m = ifaddr(2, a4, 3, 0);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWADDR, m.b, m.n));
    m = ifaddr(2, a4, 4, 0);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWADDR, m.b, m.n));
    /* truncated address message: check (true) */
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWADDR, m.b, 6));

    /* links: up+running usable; repeated report no change; lower-up alone counts */
    uint32_t idx;
    bool usable;
    m = link_msg(5, 0x1 | 0x40);
    CHECK(cx_nl_parse_link(m.b, m.n, &idx, &usable) && idx == 5 && usable);
    m = link_msg(5, 0x1 | 0x10000);
    CHECK(cx_nl_parse_link(m.b, m.n, &idx, &usable) && usable);
    m = link_msg(5, 0x1);
    CHECK(cx_nl_parse_link(m.b, m.n, &idx, &usable) && !usable);
    m = link_msg(5, 0x1 | 0x40);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWLINK, m.b, m.n));
    CHECK(!cx_nl_observe(&seen, CX_NL_RTM_NEWLINK, m.b, m.n));   /* stats-only report */
    m = link_msg(5, 0x1);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWLINK, m.b, m.n));    /* carrier lost */
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_DELLINK, m.b, m.n));
    CHECK(!cx_nl_observe(&seen, CX_NL_RTM_DELLINK, m.b, m.n));

    /* routes: new -> change; lifetimes-only refresh -> none; cloned -> none */
    const uint8_t net[4] = { 10, 9, 0, 0 }, gw[4] = { 10, 9, 0, 1 }, gw2[4] = { 10, 9, 0, 254 };
    m = route(1, 0, NULL, 3, gw, 1800);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWROUTE, m.b, m.n));
    m = route(1, 0, NULL, 3, gw, 1500);
    CHECK(!cx_nl_observe(&seen, CX_NL_RTM_NEWROUTE, m.b, m.n));  /* RA refresh */
    m = route(1, 0, NULL, 3, gw2, 1500);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWROUTE, m.b, m.n));   /* new gateway */
    /* `ip route replace`: the default moves to another interface and back.
     * The kernel sends no RTM_DELROUTE for the replaced next hop; both
     * moves must read as changes. */
    m = route(1, 0, NULL, 4, gw, 0);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWROUTE, m.b, m.n));
    m = route(1, 0, NULL, 3, gw2, 0);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_NEWROUTE, m.b, m.n));
    m = route(1, 0x200, net, 3, NULL, 0);
    CHECK(!cx_nl_observe(&seen, CX_NL_RTM_NEWROUTE, m.b, m.n));  /* RTM_F_CLONED */
    m = route(1, 0, NULL, 3, gw2, 0);
    CHECK(cx_nl_observe(&seen, CX_NL_RTM_DELROUTE, m.b, m.n));
    CHECK(!cx_nl_observe(&seen, CX_NL_RTM_DELROUTE, m.b, m.n));
    /* unrelated message types are ignored */
    CHECK(!cx_nl_observe(&seen, 28 /* RTM_NEWNEIGH */, m.b, m.n));

    /* route replies */
    cx_nw_route r;
    msg rep = { {0}, 0 };
    put8(&rep, 2); put8(&rep, 32); put8(&rep, 0); put8(&rep, 0);
    put8(&rep, 254); put8(&rep, 0); put8(&rep, 0); put8(&rep, 1); put32(&rep, 0);
    uint32_t oif = 7;
    attr(&rep, 4, &oif, 4);
    attr(&rep, 7, a4, 4);
    CHECK(cx_nl_parse_route_reply(rep.b, rep.n, &r) == CX_OK && r.ifindex == 7 && !r.local &&
          r.src.a[12] == 10 && r.src.a[15] == 2);
    rep.b[7] = 2;
    CHECK(cx_nl_parse_route_reply(rep.b, rep.n, &r) == CX_OK && r.local);
    rep.b[7] = 7;                                  /* RTN_UNREACHABLE */
    CHECK(cx_nl_parse_route_reply(rep.b, rep.n, &r) == CX_E_NOTFOUND);
    rep.b[7] = 6;                                  /* RTN_BLACKHOLE */
    CHECK(cx_nl_parse_route_reply(rep.b, rep.n, &r) == CX_E_NOTFOUND);
    CHECK(cx_nl_parse_route_reply(rep.b, 8, &r) == CX_E_IO);

    /* walking a datagram of two messages (aligned), then a short tail */
    uint8_t dg[128];
    memset(dg, 0, sizeof dg);
    uint32_t l1 = 16 + 6, l2 = 16 + 4;
    memcpy(dg, &l1, 4); dg[4] = 20;
    memcpy(dg + 24, &l2, 4); dg[28] = 24;
    size_t off = 0, pl;
    uint16_t ty;
    const uint8_t *p;
    CHECK(cx_nl_next(dg, 24 + 20 + 3, &off, &ty, NULL, &p, &pl) == l1 && ty == 20 && pl == 6 && off == 24);
    CHECK(cx_nl_next(dg, 24 + 20 + 3, &off, &ty, NULL, &p, &pl) == l2 && ty == 24 && pl == 4);
    CHECK(cx_nl_next(dg, 24 + 20 + 3, &off, &ty, NULL, &p, &pl) == 0);
}

static void test_darwin(void)
{
    memset(&seen, 0, sizeof seen);
    /* rt_msghdr: route add/delete count, cloned/ARP entries and misses do not */
    uint8_t rt[92];
    memset(rt, 0, sizeof rt);
    rt[0] = sizeof rt; rt[3] = 1;                   /* RTM_ADD */
    CHECK(cx_darwin_observe_route(&seen, rt, sizeof rt));
    uint32_t f = 0x20000;                           /* RTF_WASCLONED */
    memcpy(rt + 8, &f, 4);
    CHECK(!cx_darwin_observe_route(&seen, rt, sizeof rt));
    f = 0x400;                                      /* RTF_LLINFO */
    memcpy(rt + 8, &f, 4);
    CHECK(!cx_darwin_observe_route(&seen, rt, sizeof rt));
    rt[3] = 7;                                      /* RTM_MISS */
    CHECK(!cx_darwin_observe_route(&seen, rt, sizeof rt));

    /* ifa_msghdr + RTA_IFA (bit 5) after NETMASK (bit 2): sockaddrs rounded to 4 */
    uint8_t ifa[20 + 16 + 28];
    memset(ifa, 0, sizeof ifa);
    ifa[0] = sizeof ifa; ifa[3] = 0xc;              /* RTM_NEWADDR */
    uint32_t addrs = 0x4 | 0x20;
    memcpy(ifa + 4, &addrs, 4);
    uint16_t index = 4;
    memcpy(ifa + 12, &index, 2);
    ifa[20] = 14; ifa[21] = 30;                     /* netmask sockaddr, len 14 -> 16 */
    ifa[36] = 28; ifa[37] = 30;                     /* sockaddr_in6 */
    ifa[36 + 8] = 0x20; ifa[36 + 9] = 0x01; ifa[36 + 23] = 9;
    cx_ip ip;
    CHECK(cx_darwin_ifa_address(ifa, sizeof ifa, &ip) && ip.a[0] == 0x20 && ip.a[15] == 9);
    CHECK(cx_darwin_observe_route(&seen, ifa, sizeof ifa));
    CHECK(!cx_darwin_observe_route(&seen, ifa, sizeof ifa));   /* repeated */
    ifa[3] = 0xd;                                   /* RTM_DELADDR */
    CHECK(cx_darwin_observe_route(&seen, ifa, sizeof ifa));
    /* IPv4 RTA_IFA */
    uint8_t ifa4[20 + 16];
    memset(ifa4, 0, sizeof ifa4);
    ifa4[0] = sizeof ifa4; ifa4[3] = 0xc;
    addrs = 0x20;
    memcpy(ifa4 + 4, &addrs, 4);
    ifa4[20] = 16; ifa4[21] = 2; ifa4[24] = 192; ifa4[25] = 0; ifa4[26] = 2; ifa4[27] = 5;
    CHECK(cx_darwin_ifa_address(ifa4, sizeof ifa4, &ip) && cx_ip_is_v4mapped(&ip) && ip.a[15] == 5);

    /* if_msghdr: up+running, repeated, down */
    uint8_t ifm[112];
    memset(ifm, 0, sizeof ifm);
    ifm[0] = sizeof ifm; ifm[3] = 0xe;
    uint32_t fl = 0x1 | 0x40;
    memcpy(ifm + 8, &fl, 4);
    index = 4;
    memcpy(ifm + 12, &index, 2);
    CHECK(cx_darwin_observe_route(&seen, ifm, sizeof ifm));
    CHECK(!cx_darwin_observe_route(&seen, ifm, sizeof ifm));
    fl = 0x1;
    memcpy(ifm + 8, &fl, 4);
    CHECK(cx_darwin_observe_route(&seen, ifm, sizeof ifm));

    /* the routing-socket walker */
    uint8_t buf[256];
    memcpy(buf, rt, sizeof rt);
    memcpy(buf + sizeof rt, ifm, sizeof ifm);
    size_t off = 0;
    CHECK(cx_darwin_route_next(buf, sizeof rt + sizeof ifm, &off) == sizeof rt);
    CHECK(cx_darwin_route_next(buf, sizeof rt + sizeof ifm, &off) == sizeof ifm);
    CHECK(cx_darwin_route_next(buf, sizeof rt + sizeof ifm, &off) == 0);

    /* kernel events: IPv6 address added tentative, DAD done, flags refresh, deleted */
    uint8_t kev[24 + 144];
    memset(kev, 0, sizeof kev);
    uint32_t hdr[6] = { sizeof kev, 1, 1, 6, 0, 1 };  /* size, apple, net, INET6, id, NEW_USER */
    memcpy(kev, hdr, sizeof hdr);
    kev[24 + 32] = 0x20; kev[24 + 33] = 0x01; kev[24 + 47] = 7;
    uint32_t in6f = 0x2;                            /* IN6_IFF_TENTATIVE */
    memcpy(kev + 24 + 140, &in6f, 4);
    CHECK(cx_darwin_observe_kev(&seen, kev, sizeof kev));
    hdr[5] = 2;                                     /* CHANGED */
    memcpy(kev, hdr, sizeof hdr);
    CHECK(!cx_darwin_observe_kev(&seen, kev, sizeof kev));
    in6f = 0x10;                                    /* now deprecated only */
    memcpy(kev + 24 + 140, &in6f, 4);
    CHECK(cx_darwin_observe_kev(&seen, kev, sizeof kev));   /* tentative cleared */
    in6f = 0x10 | 0x80;
    memcpy(kev + 24 + 140, &in6f, 4);
    CHECK(!cx_darwin_observe_kev(&seen, kev, sizeof kev));  /* deprecated/temporary: no matter */
    hdr[5] = 3;                                     /* DELETED */
    memcpy(kev, hdr, sizeof hdr);
    CHECK(cx_darwin_observe_kev(&seen, kev, sizeof kev));
    /* link on/off, DAD failure: always; other classes: never */
    uint32_t dl[6] = { 24, 1, 1, 2, 0, 12 };
    CHECK(cx_darwin_observe_kev(&seen, (uint8_t *)dl, 24));
    uint32_t nd[6] = { 24, 1, 1, 7, 0, 4 };
    CHECK(cx_darwin_observe_kev(&seen, (uint8_t *)nd, 24));
    uint32_t other[6] = { 24, 1, 2, 1, 0, 1 };
    CHECK(!cx_darwin_observe_kev(&seen, (uint8_t *)other, 24));
    CHECK(cx_darwin_flags_from_in6(0x2 | 0x4 | 0x10 | 0x80) ==
          (CX_ADDR_TENTATIVE | CX_ADDR_DUPLICATED | CX_ADDR_DEPRECATED | CX_ADDR_TEMPORARY));
}

static void test_windows_rows(void)
{
    CHECK(cx_win_flags_from_row(0, 0) == CX_ADDR_TENTATIVE);
    CHECK(cx_win_flags_from_row(1, 0) == CX_ADDR_TENTATIVE);
    CHECK(cx_win_flags_from_row(2, 0) == CX_ADDR_DUPLICATED);
    CHECK(cx_win_flags_from_row(3, 4) == (CX_ADDR_DEPRECATED | CX_ADDR_TEMPORARY));
    CHECK(cx_win_flags_from_row(4, 0) == 0);
}

static void test_seen_table(void)
{
    memset(&seen, 0, sizeof seen);
    /* more objects than the table holds: it forgets and stays correct */
    for (uint64_t k = 1; k <= 5000; k++) CHECK(cx_nw_seen_update(&seen, k * 0x9e3779b97f4a7c15ull, 1));
    CHECK(seen.n <= CX_NW_SEEN_CAP);
    CHECK(!cx_nw_seen_update(&seen, 5000 * 0x9e3779b97f4a7c15ull, 1));
    /* tombstones are reused and removed keys are gone */
    memset(&seen, 0, sizeof seen);
    for (uint64_t k = 1; k <= 600; k++) cx_nw_seen_update(&seen, k, 0);
    for (uint64_t k = 1; k <= 600; k += 2) CHECK(cx_nw_seen_remove(&seen, k));
    for (uint64_t k = 2; k <= 600; k += 2) CHECK(!cx_nw_seen_update(&seen, k, 0));
    for (uint64_t k = 1; k <= 600; k += 2) CHECK(!cx_nw_seen_remove(&seen, k));
}

int main(void)
{
    test_netlink();
    test_darwin();
    test_windows_rows();
    test_seen_table();
    printf("netwatch_test: %d/%d checks passed\n", checks - fails, checks);
    return fails ? 1 : 0;
}
