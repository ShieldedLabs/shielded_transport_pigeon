/*
 * netwatch.c -- OS network-change watcher and path query (cx_netwatch.h),
 * a port of the Rust reference src/netwatch.rs (commits 14da50c, ba49500,
 * 7ff1559, 482f160). The message parsers at the top are portable and unit
 * tested on every host (core/net/netwatch_test.c); the OS backends below
 * are selected by the preprocessor: Linux (rtnetlink), macOS (PF_ROUTE +
 * kernel events + kqueue), Windows (iphlpapi notifications), none
 * (Android, iOS: the app shell reports changes).
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include <stdlib.h>
#include <string.h>
#ifdef __APPLE__
#include <TargetConditionals.h>
#endif
#include "cx_netwatch.h"

/* ------------------------------------------------------------ helpers */

static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static uint64_t fnv(uint64_t seed, const void *bytes, size_t n)
{
    const uint8_t *b = bytes;
    uint64_t h = seed ^ 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) {
        h ^= b[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

static void ip_from_v4(cx_ip *ip, const uint8_t *v4)
{
    memset(ip->a, 0, 10);
    ip->a[10] = ip->a[11] = 0xff;
    memcpy(ip->a + 12, v4, 4);
}

static uint64_t addr_key(uint64_t seed, const cx_ip *ip, const uint32_t *ifindex)
{
    uint8_t k[20];
    memcpy(k, ip->a, 16);
    if (ifindex) memcpy(k + 16, ifindex, 4);
    return fnv(seed, k, ifindex ? 20 : 16);
}

/* ------------------------------------------------------ dedupe table */

static size_t seen_slot(const cx_nw_seen *t, uint64_t key, bool *found)
{
    size_t i = (size_t)(key ^ (key >> 29)) & (CX_NW_SEEN_CAP - 1), free_at = CX_NW_SEEN_CAP;
    for (size_t probe = 0; probe < CX_NW_SEEN_CAP; probe++, i = (i + 1) & (CX_NW_SEEN_CAP - 1)) {
        if (t->used[i] == 1 && t->key[i] == key) { *found = true; return i; }
        if (t->used[i] != 1 && free_at == CX_NW_SEEN_CAP) free_at = i;
        if (t->used[i] == 0) break;
    }
    *found = false;
    return free_at;
}

bool cx_nw_seen_update(cx_nw_seen *t, uint64_t key, uint64_t state)
{
    bool found;
    size_t i = seen_slot(t, key, &found);
    if (found) {
        bool changed = t->state[i] != state;
        t->state[i] = state;
        return changed;
    }
    if (i == CX_NW_SEEN_CAP || t->n >= CX_NW_SEEN_CAP * 3 / 4) {
        /* Full: forget everything (later refreshes read as changes once,
         * a spurious check, never a missed one). */
        memset(t, 0, sizeof *t);
        seen_slot(t, key, &found);
        i = (size_t)(key ^ (key >> 29)) & (CX_NW_SEEN_CAP - 1);
    }
    t->used[i] = 1;
    t->key[i] = key;
    t->state[i] = state;
    t->n++;
    return true;
}

bool cx_nw_seen_remove(cx_nw_seen *t, uint64_t key)
{
    bool found;
    size_t i = seen_slot(t, key, &found);
    if (!found) return false;
    t->used[i] = 2;
    t->n--;
    return true;
}

/* ----------------------------------------------------------- netlink */

#define NL_HDR 16
#define NL_ALIGN(n) (((n) + 3u) & ~(size_t)3u)
#define IFA_ADDRESS_ 1
#define IFA_LOCAL_ 2
#define IFA_FLAGS_ 8
#define IFA_F_TEMPORARY_ 0x01u
#define IFA_F_DADFAILED_ 0x08u
#define IFA_F_DEPRECATED_ 0x20u
#define IFA_F_TENTATIVE_ 0x40u
#define IFF_UP_ 0x1u
#define IFF_RUNNING_ 0x40u
#define IFF_LOWER_UP_ 0x10000u
#define RTA_DST_ 1
#define RTA_OIF_ 4
#define RTA_GATEWAY_ 5
#define RTA_PRIORITY_ 6
#define RTA_PREFSRC_ 7
#define RTA_TABLE_ 15
#define RTN_UNICAST_ 1
#define RTN_LOCAL_ 2
#define RTM_F_CLONED_ 0x200u
#define NL_AF_INET 2
#define NL_AF_INET6 10

size_t cx_nl_next(const uint8_t *buf, size_t len, size_t *off, uint16_t *type,
                  uint32_t *seq, const uint8_t **payload, size_t *plen)
{
    size_t at = *off;
    if (at + NL_HDR > len) return 0;
    size_t mlen = rd32(buf + at);
    if (mlen < NL_HDR || mlen > len - at) return 0;
    *type = rd16(buf + at + 4);
    if (seq) *seq = rd32(buf + at + 8);
    *payload = buf + at + NL_HDR;
    *plen = mlen - NL_HDR;
    *off = at + NL_ALIGN(mlen);
    return mlen;
}

/* Route attributes after a fixed header of `skip` bytes. */
typedef struct nl_attrs { const uint8_t *p; size_t n, at; } nl_attrs;

static bool nl_attr(nl_attrs *it, uint16_t *type, const uint8_t **v, size_t *vn)
{
    if (it->at + 4 > it->n) return false;
    size_t len = rd16(it->p + it->at);
    if (len < 4 || len > it->n - it->at) return false;
    *type = rd16(it->p + it->at + 2) & 0x3fff;
    *v = it->p + it->at + 4;
    *vn = len - 4;
    it->at += NL_ALIGN(len);
    return true;
}

static bool nl_address_from(uint8_t family, const uint8_t *v, size_t n, cx_ip *ip)
{
    if (family == NL_AF_INET && n >= 4) { ip_from_v4(ip, v); return true; }
    if (family == NL_AF_INET6 && n >= 16) { memcpy(ip->a, v, 16); return true; }
    return false;
}

bool cx_nl_parse_address(const uint8_t *p, size_t n, cx_nw_addr *out)
{
    if (n < 8) return false;
    uint8_t family = p[0];
    uint32_t flags = p[2];
    cx_ip address, local;
    bool has_address = false, has_local = false;
    nl_attrs it = { p, n, NL_ALIGN(8) };
    uint16_t ty;
    const uint8_t *v;
    size_t vn;
    while (nl_attr(&it, &ty, &v, &vn)) {
        if (ty == IFA_ADDRESS_) has_address = nl_address_from(family, v, vn, &address);
        else if (ty == IFA_LOCAL_) has_local = nl_address_from(family, v, vn, &local);
        else if (ty == IFA_FLAGS_ && vn >= 4) flags = rd32(v);   /* all 32 bits */
    }
    /* IPv4 point-to-point: the peer in IFA_ADDRESS, our own in IFA_LOCAL. */
    if (!has_local && !has_address) return false;
    out->ip = has_local ? local : address;
    out->ifindex = rd32(p + 4);
    out->flags = 0;
    if (flags & IFA_F_TENTATIVE_) out->flags |= CX_ADDR_TENTATIVE;
    if (flags & IFA_F_DADFAILED_) out->flags |= CX_ADDR_DUPLICATED;
    if (flags & IFA_F_DEPRECATED_) out->flags |= CX_ADDR_DEPRECATED;
    if (flags & IFA_F_TEMPORARY_) out->flags |= CX_ADDR_TEMPORARY;
    return true;
}

bool cx_nl_parse_link(const uint8_t *p, size_t n, uint32_t *ifindex, bool *usable)
{
    if (n < 12) return false;
    *ifindex = rd32(p + 4);
    uint32_t f = rd32(p + 8);
    *usable = (f & IFF_UP_) && (f & (IFF_RUNNING_ | IFF_LOWER_UP_));
    return true;
}

cx_err cx_nl_parse_route_reply(const uint8_t *p, size_t n, cx_nw_route *r)
{
    if (n < 12) return CX_E_IO;
    uint8_t type = p[7];
    if (type != RTN_UNICAST_ && type != RTN_LOCAL_) return CX_E_NOTFOUND;
    memset(r, 0, sizeof *r);
    r->local = type == RTN_LOCAL_;
    nl_attrs it = { p, n, 12 };
    uint16_t ty;
    const uint8_t *v;
    size_t vn;
    while (nl_attr(&it, &ty, &v, &vn)) {
        if (ty == RTA_OIF_ && vn >= 4) r->ifindex = rd32(v);
        else if (ty == RTA_PREFSRC_ && !nl_address_from(p[0], v, vn, &r->src)) memset(&r->src, 0, sizeof r->src);
    }
    return CX_OK;
}

bool cx_nl_observe(cx_nw_seen *t, uint16_t type, const uint8_t *p, size_t n)
{
    switch (type) {
    case CX_NL_RTM_NEWADDR:
    case CX_NL_RTM_DELADDR: {
        cx_nw_addr a;
        if (!cx_nl_parse_address(p, n, &a)) return true;
        uint64_t key = addr_key(1, &a.ip, &a.ifindex);
        if (type == CX_NL_RTM_DELADDR) return cx_nw_seen_remove(t, key);
        /* deprecation and lifetimes do not affect the check; tentative/DAD-failed do */
        return cx_nw_seen_update(t, key, a.flags & (CX_ADDR_TENTATIVE | CX_ADDR_DUPLICATED));
    }
    case CX_NL_RTM_NEWLINK:
    case CX_NL_RTM_DELLINK: {
        uint32_t ifindex;
        bool usable;
        if (!cx_nl_parse_link(p, n, &ifindex, &usable)) return true;
        uint64_t key = fnv(2, &ifindex, 4);
        if (type == CX_NL_RTM_DELLINK) return cx_nw_seen_remove(t, key);
        return cx_nw_seen_update(t, key, usable);
    }
    case CX_NL_RTM_NEWROUTE:
    case CX_NL_RTM_DELROUTE: {
        if (n < 12) return true;
        if (rd32(p + 8) & RTM_F_CLONED_) return false;
        /* Key: which route (family, prefix, tos, table, metric). State:
         * where it goes (type, interface, gateway, preferred source).
         * Lifetimes (RTA_CACHEINFO, RTA_EXPIRES) are left out on purpose:
         * an RA refresh is no change. Unlike the Rust reference (one hash
         * of both, state 0) a `route replace` that moves a route and then
         * moves it back is seen both times: the kernel sends no
         * RTM_DELROUTE for the replaced next hop. Routes to one prefix with
         * one metric on several interfaces share a key, so their refreshes
         * can cost a spurious check, never a missed one. */
        const uint8_t head[4] = { p[0], p[1], p[3], p[4] };
        uint64_t key = fnv(3, head, 4), state = fnv(3, &p[7], 1);
        nl_attrs it = { p, n, 12 };
        uint16_t ty;
        const uint8_t *v;
        size_t vn;
        while (nl_attr(&it, &ty, &v, &vn)) {
            if (ty == RTA_DST_ || ty == RTA_PRIORITY_ || ty == RTA_TABLE_) key = fnv(key ^ ty, v, vn);
            else if (ty == RTA_OIF_ || ty == RTA_GATEWAY_ || ty == RTA_PREFSRC_ || ty == 9 /* RTA_MULTIPATH */)
                state = fnv(state ^ ty, v, vn);
        }
        if (type == CX_NL_RTM_DELROUTE) return cx_nw_seen_remove(t, key);
        return cx_nw_seen_update(t, key, state);
    }
    default:
        return false;
    }
}

/* ------------------------------------------------------------ darwin */

#define DW_RTM_ADD 0x1
#define DW_RTM_DELETE 0x2
#define DW_RTM_CHANGE 0x3
#define DW_RTM_NEWADDR 0xc
#define DW_RTM_DELADDR 0xd
#define DW_RTM_IFINFO 0xe
#define DW_RTF_LLINFO 0x400u
#define DW_RTF_WASCLONED 0x20000u
#define DW_RTA_IFA 0x20u
#define DW_IFF_UP 0x1u
#define DW_IFF_RUNNING 0x40u
#define DW_AF_INET 2
#define DW_AF_INET6 30
#define DW_IFA_MSGHDR 20
#define DW_KEV_HEADER 24
#define KEV_IN6_ADDRESS (24 + 8)
#define KEV_IN6_FLAGS 140
#define KEV_IN_ADDRESS 24

uint32_t cx_darwin_flags_from_in6(uint32_t f)
{
    uint32_t m = 0;
    if (f & 0x2) m |= CX_ADDR_TENTATIVE;
    if (f & 0x4) m |= CX_ADDR_DUPLICATED;
    if (f & 0x10) m |= CX_ADDR_DEPRECATED;
    if (f & 0x80) m |= CX_ADDR_TEMPORARY;
    return m;
}

size_t cx_darwin_route_next(const uint8_t *buf, size_t len, size_t *off)
{
    size_t at = *off;
    if (at + 4 > len) return 0;
    size_t mlen = rd16(buf + at);
    if (mlen < 4 || mlen > len - at) return 0;
    *off = at + mlen;
    return mlen;
}

bool cx_darwin_ifa_address(const uint8_t *m, size_t n, cx_ip *ip)
{
    if (n < 8) return false;
    uint32_t addrs = rd32(m + 4);
    size_t at = DW_IFA_MSGHDR;
    for (int bit = 0; bit < 8; bit++) {
        if (!(addrs & (1u << bit))) continue;
        if (at + 2 > n) return false;
        size_t len = m[at];
        if ((1u << bit) == DW_RTA_IFA) {
            uint8_t fam = m[at + 1];
            if (fam == DW_AF_INET && at + 8 <= n) { ip_from_v4(ip, m + at + 4); return true; }
            if (fam == DW_AF_INET6 && at + 24 <= n) { memcpy(ip->a, m + at + 8, 16); return true; }
            return false;
        }
        at += len == 0 ? 4 : (len + 3) & ~(size_t)3;  /* xnu rounds sockaddrs to 4 */
    }
    return false;
}

bool cx_darwin_observe_route(cx_nw_seen *t, const uint8_t *m, size_t n)
{
    if (n < 4) return false;
    uint8_t ty = m[3];
    switch (ty) {
    case DW_RTM_ADD:
    case DW_RTM_DELETE:
    case DW_RTM_CHANGE:
        return n < 12 || !(rd32(m + 8) & (DW_RTF_LLINFO | DW_RTF_WASCLONED));
    case DW_RTM_NEWADDR:
    case DW_RTM_DELADDR: {
        /* struct ifa_msghdr { u16 msglen; u8 version, type; int addrs, flags;
         * u16 index; int metric; }: index at 12 (Rust reads 16, the metric) */
        uint32_t index = n >= 14 ? rd16(m + 12) : 0;
        cx_ip ip;
        if (!cx_darwin_ifa_address(m, n, &ip)) return true;
        uint64_t key = addr_key(4, &ip, &index);
        if (ty == DW_RTM_DELADDR) { cx_nw_seen_remove(t, key); return true; }
        return cx_nw_seen_update(t, key, 0);
    }
    case DW_RTM_IFINFO: {
        uint32_t flags = n >= 12 ? rd32(m + 8) : 0;
        uint32_t index = n >= 14 ? rd16(m + 12) : 0;
        bool usable = (flags & DW_IFF_UP) && (flags & DW_IFF_RUNNING);
        return cx_nw_seen_update(t, fnv(5, &index, 4), usable);
    }
    default:
        return false;   /* RTM_MISS, RTM_LOSING, RTM_GET, RTM_RESOLVE: not changes */
    }
}

size_t cx_darwin_kev_next(const uint8_t *buf, size_t len, size_t *off)
{
    size_t at = *off;
    if (at + 4 > len) return 0;
    size_t mlen = rd32(buf + at);
    if (mlen < DW_KEV_HEADER || mlen > len - at) return 0;
    *off = at + mlen;
    return mlen;
}

bool cx_darwin_observe_kev(cx_nw_seen *t, const uint8_t *m, size_t n)
{
    if (n < DW_KEV_HEADER) return false;
    uint32_t vendor = rd32(m + 4), cls = rd32(m + 8), sub = rd32(m + 12), code = rd32(m + 20);
    if (vendor != 1 || cls != 1) return false;
    const uint8_t *d = m + DW_KEV_HEADER;
    size_t dn = n - DW_KEV_HEADER;
    cx_ip ip;
    if (sub == 6 && code >= 1 && code <= 5) {          /* KEV_INET6_* address events */
        if (dn < KEV_IN6_ADDRESS + 16) return true;
        memcpy(ip.a, d + KEV_IN6_ADDRESS, 16);
        uint64_t key = addr_key(6, &ip, NULL);
        if (code == 3) { cx_nw_seen_remove(t, key); return true; }
        uint32_t f = dn >= KEV_IN6_FLAGS + 4 ? cx_darwin_flags_from_in6(rd32(d + KEV_IN6_FLAGS)) : 0;
        return cx_nw_seen_update(t, key, f & (CX_ADDR_TENTATIVE | CX_ADDR_DUPLICATED));
    }
    if (sub == 1 && code >= 1 && code <= 3) {          /* KEV_INET_* */
        if (dn < KEV_IN_ADDRESS + 4) return true;
        ip_from_v4(&ip, d + KEV_IN_ADDRESS);
        uint64_t key = addr_key(6, &ip, NULL);
        if (code == 3) { cx_nw_seen_remove(t, key); return true; }
        return cx_nw_seen_update(t, key, 0);
    }
    if (sub == 2 && (code == 11 || code == 12 || code == 13)) return true;  /* KEV_DL detach/off/on */
    if (sub == 7 && code == 4) return true;            /* KEV_ND6_DAD_FAILURE */
    return false;
}

/* ----------------------------------------------------------- windows */

uint32_t cx_win_flags_from_row(uint32_t dad, uint32_t suffix)
{
    uint32_t f = dad <= 1 ? CX_ADDR_TENTATIVE      /* IpDadStateInvalid, Tentative */
               : dad == 2 ? CX_ADDR_DUPLICATED
               : dad == 3 ? CX_ADDR_DEPRECATED : 0;
    if (suffix == 4) f |= CX_ADDR_TEMPORARY;          /* IpSuffixOriginRandom */
    return f;
}

/* ===================================================== OS backends */

#if defined(__linux__) && !defined(__ANDROID__)

#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#define NW_BUF (64 * 1024)

struct cx_netwatch {
    int fd;
    cx_nw_seen seen;
    uint8_t buf[NW_BUF];
};

static int nl_open(int flags, uint32_t groups)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | flags, NETLINK_ROUTE);
    if (fd < 0) return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof sa);
    sa.nl_family = AF_NETLINK;
    sa.nl_groups = groups;
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { close(fd); return -1; }
    return fd;
}

/* A blocking, unsubscribed request socket (dumps, route lookup). */
typedef struct nl_query { int fd; uint32_t seq; uint8_t *buf; } nl_query;

static bool q_open(nl_query *q)
{
    q->fd = nl_open(0, 0);
    if (q->fd < 0) return false;
    struct timeval tv = { 1, 0 };   /* guards only against a reply that never comes */
    setsockopt(q->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    q->seq = 0;
    q->buf = malloc(NW_BUF);
    if (!q->buf) { close(q->fd); return false; }
    return true;
}

static void q_close(nl_query *q)
{
    close(q->fd);
    free(q->buf);
}

static bool q_send(nl_query *q, uint16_t type, uint16_t flags, const void *body, size_t n, uint32_t *seq)
{
    uint8_t msg[128];
    if (NL_HDR + n > sizeof msg) return false;
    struct nlmsghdr h;
    memset(&h, 0, sizeof h);
    h.nlmsg_len = (uint32_t)(NL_HDR + n);
    h.nlmsg_type = type;
    h.nlmsg_flags = (uint16_t)(NLM_F_REQUEST | flags);
    h.nlmsg_seq = ++q->seq;
    memcpy(msg, &h, NL_HDR);
    memcpy(msg + NL_HDR, body, n);
    struct sockaddr_nl to;
    memset(&to, 0, sizeof to);
    to.nl_family = AF_NETLINK;
    if (sendto(q->fd, msg, NL_HDR + n, 0, (struct sockaddr *)&to, sizeof to) != (ssize_t)(NL_HDR + n))
        return false;
    *seq = h.nlmsg_seq;
    return true;
}

typedef void (*nl_each)(void *ctx, uint16_t type, const uint8_t *p, size_t n);

static bool q_dump(nl_query *q, uint16_t type, nl_each each, void *ctx)
{
    uint8_t body[16];
    memset(body, 0, sizeof body);   /* rtgenmsg/ifinfomsg/ifaddrmsg/rtmsg: family AF_UNSPEC */
    size_t bn = type == CX_NL_RTM_GETLINK ? 16 : type == CX_NL_RTM_GETROUTE ? 12 : 8;
    uint32_t seq;
    if (!q_send(q, type, NLM_F_DUMP, body, bn, &seq)) return false;
    for (;;) {
        ssize_t r = recv(q->fd, q->buf, NW_BUF, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        size_t off = 0, plen;
        uint16_t ty;
        uint32_t rseq;
        const uint8_t *p;
        while (cx_nl_next(q->buf, (size_t)r, &off, &ty, &rseq, &p, &plen)) {
            if (rseq != seq) continue;
            if (ty == NLMSG_DONE) return true;
            if (ty == NLMSG_ERROR) return false;
            each(ctx, ty, p, plen);
        }
        if (r == 0) return false;
    }
}

static void prime(void *ctx, uint16_t type, const uint8_t *p, size_t n)
{
    (void)cx_nl_observe(ctx, type, p, n);
}

cx_err cx_netwatch_open(cx_netwatch **out)
{
    cx_netwatch *w = calloc(1, sizeof *w);
    if (!w) return CX_E_NOMEM;
    w->fd = nl_open(SOCK_NONBLOCK, RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR |
                                   RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE);
    if (w->fd < 0) { free(w); return CX_E_IO; }
    /* Subscribe first, then prime the dedupe table from dumps: a change
     * racing the dumps is either in the dump (its event is a no-op) or not
     * (its event is a hit). Nothing is missed. */
    nl_query q;
    if (q_open(&q)) {
        q_dump(&q, CX_NL_RTM_GETLINK, prime, &w->seen);
        q_dump(&q, CX_NL_RTM_GETADDR, prime, &w->seen);
        q_dump(&q, CX_NL_RTM_GETROUTE, prime, &w->seen);
        q_close(&q);
    }
    *out = w;
    return CX_OK;
}

int cx_netwatch_fd(const cx_netwatch *w) { return w ? w->fd : -1; }

bool cx_netwatch_poll(cx_netwatch *w)
{
    bool changed = false;
    for (;;) {
        ssize_t r = recv(w->fd, w->buf, NW_BUF, MSG_DONTWAIT);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOBUFS) { changed = true; continue; }   /* events lost: re-check */
            return changed;
        }
        if (r == 0) return changed;
        size_t off = 0, plen;
        uint16_t ty;
        const uint8_t *p;
        while (cx_nl_next(w->buf, (size_t)r, &off, &ty, NULL, &p, &plen))
            changed |= cx_nl_observe(&w->seen, ty, p, plen);
    }
}

void cx_netwatch_close(cx_netwatch *w)
{
    if (!w) return;
    close(w->fd);
    free(w);
}

typedef struct nl_links { uint32_t idx[256]; bool up[256]; size_t n; } nl_links;
typedef struct nl_table { cx_nw_addr *out; size_t cap, n; } nl_table;

static void each_link(void *ctx, uint16_t type, const uint8_t *p, size_t n)
{
    nl_links *l = ctx;
    uint32_t i;
    bool up;
    if (type == CX_NL_RTM_NEWLINK && l->n < 256 && cx_nl_parse_link(p, n, &i, &up)) {
        l->idx[l->n] = i;
        l->up[l->n++] = up;
    }
}

static void each_addr(void *ctx, uint16_t type, const uint8_t *p, size_t n)
{
    nl_table *t = ctx;
    cx_nw_addr a;
    if (type != CX_NL_RTM_NEWADDR || !cx_nl_parse_address(p, n, &a)) return;
    if (t->n < t->cap) t->out[t->n] = a;
    t->n++;
}

cx_err cx_netwatch_addrs(cx_nw_addr *out, size_t cap, size_t *n)
{
    nl_query q;
    if (!q_open(&q)) return CX_E_IO;
    nl_links *links = calloc(1, sizeof *links);
    nl_table t = { out, cap, 0 };
    bool ok = links && q_dump(&q, CX_NL_RTM_GETLINK, each_link, links) &&
              q_dump(&q, CX_NL_RTM_GETADDR, each_addr, &t);
    q_close(&q);
    if (ok) {
        for (size_t i = 0; i < t.n && i < cap; i++)
            for (size_t j = 0; j < links->n; j++)
                if (links->idx[j] == out[i].ifindex && !links->up[j]) out[i].flags |= CX_ADDR_INTERFACE_DOWN;
        *n = t.n;
    }
    free(links);
    return ok ? CX_OK : CX_E_IO;
}

cx_err cx_netwatch_route(const cx_ip *peer, uint32_t scope, cx_nw_route *r)
{
    /* struct rtmsg { family, dst_len, src_len, tos, table, protocol, scope,
     * type, u32 flags } + RTA_DST (+ RTA_OIF) */
    uint8_t body[12 + 20 + 8];
    memset(body, 0, sizeof body);
    bool v4 = cx_ip_is_v4mapped(peer);
    size_t dl = v4 ? 4 : 16, n = 12;
    body[0] = v4 ? AF_INET : AF_INET6;
    body[1] = (uint8_t)(dl * 8);
    uint16_t alen = (uint16_t)(4 + dl), aty = RTA_DST_;
    memcpy(body + n, &alen, 2);
    memcpy(body + n + 2, &aty, 2);
    memcpy(body + n + 4, v4 ? peer->a + 12 : peer->a, dl);
    n += NL_ALIGN(alen);
    if (scope) {
        alen = 8;
        aty = RTA_OIF_;
        memcpy(body + n, &alen, 2);
        memcpy(body + n + 2, &aty, 2);
        memcpy(body + n + 4, &scope, 4);
        n += 8;
    }
    nl_query q;
    if (!q_open(&q)) return CX_E_IO;
    uint32_t seq;
    cx_err e = CX_E_IO;
    if (!q_send(&q, CX_NL_RTM_GETROUTE, 0, body, n, &seq)) goto done;
    for (;;) {
        ssize_t got = recv(q.fd, q.buf, NW_BUF, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) goto done;
        size_t off = 0, plen;
        uint16_t ty;
        uint32_t rseq;
        const uint8_t *p;
        while (cx_nl_next(q.buf, (size_t)got, &off, &ty, &rseq, &p, &plen)) {
            if (rseq != seq) continue;
            if (ty == NLMSG_ERROR) {
                int code = plen >= 4 ? -(int32_t)rd32(p) : 0;
                e = code == ENETUNREACH || code == EHOSTUNREACH ? CX_E_NOTFOUND : CX_E_IO;
                goto done;
            }
            if (ty == CX_NL_RTM_NEWROUTE) { e = cx_nl_parse_route_reply(p, plen, r); goto done; }
        }
    }
done:
    q_close(&q);
    return e;
}

#elif defined(__APPLE__) && !TARGET_OS_IPHONE

#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <netinet/in.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define NW_BUF (16 * 1024)
#ifndef PF_SYSTEM
#define PF_SYSTEM 32
#endif
#ifndef SYSPROTO_EVENT
#define SYSPROTO_EVENT 1
#endif
/* bsd/sys/kern_event.h: _IOW('e', 2, struct kev_request) with a 12-byte kev_request */
#define NW_SIOCSKEVFILT 0x800c6502ul
/* bsd/netinet6/in6_var.h: _IOWR('i', 73, struct in6_ifreq), sizeof 288 */
#define NW_SIOCGIFAFLAG_IN6 0xc1206949ul

struct cx_netwatch {
    int kq, route, kev;
    cx_nw_seen seen;
    uint8_t buf[NW_BUF];
};

cx_err cx_netwatch_open(cx_netwatch **out)
{
    cx_netwatch *w = calloc(1, sizeof *w);
    if (!w) return CX_E_NOMEM;
    w->kq = -1;
    w->route = socket(PF_ROUTE, SOCK_RAW, 0);
    w->kev = socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT);
    uint32_t filter[3] = { 1, 1, 0 };   /* KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, any subclass */
    if (w->route < 0 || w->kev < 0 || ioctl(w->kev, NW_SIOCSKEVFILT, filter) != 0 ||
        fcntl(w->route, F_SETFL, O_NONBLOCK) != 0 || fcntl(w->kev, F_SETFL, O_NONBLOCK) != 0 ||
        (w->kq = kqueue()) < 0)
        goto fail;
    struct kevent ch[2];
    EV_SET(&ch[0], w->route, EVFILT_READ, EV_ADD, 0, 0, NULL);
    EV_SET(&ch[1], w->kev, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(w->kq, ch, 2, NULL, 0, NULL) < 0) goto fail;
    *out = w;
    return CX_OK;
fail:
    cx_netwatch_close(w);
    return CX_E_IO;
}

int cx_netwatch_fd(const cx_netwatch *w) { return w ? w->kq : -1; }

static bool drain(cx_netwatch *w, int fd)
{
    bool changed = false;
    for (;;) {
        ssize_t r = recv(fd, w->buf, NW_BUF, MSG_DONTWAIT);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOBUFS) { changed = true; continue; }
            return changed;
        }
        if (r == 0) return changed;
        size_t off = 0, at, n;
        if (fd == w->route)
            while (at = off, (n = cx_darwin_route_next(w->buf, (size_t)r, &off)))
                changed |= cx_darwin_observe_route(&w->seen, w->buf + at, n);
        else
            while (at = off, (n = cx_darwin_kev_next(w->buf, (size_t)r, &off)))
                changed |= cx_darwin_observe_kev(&w->seen, w->buf + at, n);
    }
}

bool cx_netwatch_poll(cx_netwatch *w)
{
    struct kevent ev[2];
    struct timespec zero = { 0, 0 };
    int n = kevent(w->kq, NULL, 0, ev, 2, &zero);
    bool changed = false;
    for (int i = 0; i < n; i++) changed |= drain(w, (int)ev[i].ident);
    return changed;
}

void cx_netwatch_close(cx_netwatch *w)
{
    if (!w) return;
    if (w->kq >= 0) close(w->kq);
    if (w->route >= 0) close(w->route);
    if (w->kev >= 0) close(w->kev);
    free(w);
}

static bool sa_ip(const struct sockaddr *sa, cx_ip *ip)
{
    if (!sa) return false;
    if (sa->sa_family == AF_INET) {
        ip_from_v4(ip, (const uint8_t *)&((const struct sockaddr_in *)sa)->sin_addr);
        return true;
    }
    if (sa->sa_family == AF_INET6) {
        memcpy(ip->a, &((const struct sockaddr_in6 *)sa)->sin6_addr, 16);
        if (ip->a[0] == 0xfe && (ip->a[1] & 0xc0) == 0x80) ip->a[2] = ip->a[3] = 0;  /* KAME scope */
        return true;
    }
    return false;
}

cx_err cx_netwatch_addrs(cx_nw_addr *out, size_t cap, size_t *n)
{
    struct ifaddrs *ifa0;
    if (getifaddrs(&ifa0) != 0) return CX_E_IO;
    int fd = socket(AF_INET6, SOCK_DGRAM, 0);
    size_t k = 0;
    for (struct ifaddrs *ifa = ifa0; ifa; ifa = ifa->ifa_next) {
        cx_ip ip;
        if (!sa_ip(ifa->ifa_addr, &ip)) continue;
        if (k < cap) {
            cx_nw_addr *a = &out[k];
            a->ip = ip;
            a->ifindex = if_nametoindex(ifa->ifa_name);
            a->flags = 0;
            if (!(ifa->ifa_flags & IFF_UP) || !(ifa->ifa_flags & IFF_RUNNING)) a->flags |= CX_ADDR_INTERFACE_DOWN;
            if (ifa->ifa_addr->sa_family == AF_INET6 && fd >= 0) {
                uint8_t req[288];
                memset(req, 0, sizeof req);
                strncpy((char *)req, ifa->ifa_name, 15);
                memcpy(req + 16, ifa->ifa_addr, sizeof(struct sockaddr_in6));
                if (ioctl(fd, NW_SIOCGIFAFLAG_IN6, req) == 0) a->flags |= cx_darwin_flags_from_in6(rd32(req + 16));
            }
        }
        k++;
    }
    freeifaddrs(ifa0);
    if (fd >= 0) close(fd);
    *n = k;
    return CX_OK;
}

cx_err cx_netwatch_route(const cx_ip *peer, uint32_t scope, cx_nw_route *r)
{
    /* BSD refuses to re-connect a connected UDP socket: a throwaway one. */
    struct sockaddr_storage ss;
    socklen_t sl;
    memset(&ss, 0, sizeof ss);
    bool v4 = cx_ip_is_v4mapped(peer);
    if (v4) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        s4->sin_len = sizeof *s4;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(9);
        memcpy(&s4->sin_addr, peer->a + 12, 4);
        sl = sizeof *s4;
    } else {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
        s6->sin6_len = sizeof *s6;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(9);
        memcpy(&s6->sin6_addr, peer->a, 16);
        s6->sin6_scope_id = scope;
        sl = sizeof *s6;
    }
    int fd = socket(v4 ? AF_INET : AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) return CX_E_IO;
    cx_err e = CX_OK;
    if (connect(fd, (struct sockaddr *)&ss, sl) != 0) {
        e = errno == ENETUNREACH || errno == EHOSTUNREACH || errno == EADDRNOTAVAIL ? CX_E_NOTFOUND : CX_E_IO;
    } else {
        struct sockaddr_storage me;
        socklen_t ml = sizeof me;
        memset(r, 0, sizeof *r);
        if (getsockname(fd, (struct sockaddr *)&me, &ml) != 0 || !sa_ip((struct sockaddr *)&me, &r->src)) e = CX_E_IO;
        if (me.ss_family == AF_INET6) r->ifindex = ((struct sockaddr_in6 *)&me)->sin6_scope_id;
    }
    close(fd);
    return e;
}

#elif defined(_WIN32)

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>

struct cx_netwatch {
    HANDLE h_addr, h_route, h_if;
    SOCKET rx, tx;                  /* loopback pair: the callbacks' doorbell */
    struct sockaddr_in to;
    volatile LONG flag;
};

static void WINAPI nw_ring(cx_netwatch *w)
{
    if (InterlockedExchange(&w->flag, 1) == 0) {
        char b = 1;
        sendto(w->tx, &b, 1, 0, (struct sockaddr *)&w->to, sizeof w->to);
    }
}
static VOID WINAPI on_addr(PVOID ctx, PMIB_UNICASTIPADDRESS_ROW row, MIB_NOTIFICATION_TYPE t)
{ (void)row; (void)t; nw_ring(ctx); }
static VOID WINAPI on_route(PVOID ctx, PMIB_IPFORWARD_ROW2 row, MIB_NOTIFICATION_TYPE t)
{ (void)row; (void)t; nw_ring(ctx); }
static VOID WINAPI on_if(PVOID ctx, PMIB_IPINTERFACE_ROW row, MIB_NOTIFICATION_TYPE t)
{ (void)row; (void)t; nw_ring(ctx); }

void cx_netwatch_close(cx_netwatch *w)
{
    if (!w) return;
    /* CancelMibChangeNotify2 waits for running callbacks, so w outlives them */
    if (w->h_addr) CancelMibChangeNotify2(w->h_addr);
    if (w->h_route) CancelMibChangeNotify2(w->h_route);
    if (w->h_if) CancelMibChangeNotify2(w->h_if);
    if (w->rx != INVALID_SOCKET) closesocket(w->rx);
    if (w->tx != INVALID_SOCKET) closesocket(w->tx);
    free(w);
}

cx_err cx_netwatch_open(cx_netwatch **out)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    cx_netwatch *w = calloc(1, sizeof *w);
    if (!w) return CX_E_NOMEM;
    w->rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    w->tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    memset(&w->to, 0, sizeof w->to);
    w->to.sin_family = AF_INET;
    w->to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int tl = sizeof w->to;
    u_long nb = 1;
    if (w->rx == INVALID_SOCKET || w->tx == INVALID_SOCKET ||
        bind(w->rx, (struct sockaddr *)&w->to, sizeof w->to) != 0 ||
        getsockname(w->rx, (struct sockaddr *)&w->to, &tl) != 0 ||
        ioctlsocket(w->rx, FIONBIO, &nb) != 0)
        goto fail;
    if (NotifyUnicastIpAddressChange(AF_UNSPEC, on_addr, w, FALSE, &w->h_addr) != NO_ERROR ||
        NotifyRouteChange2(AF_UNSPEC, on_route, w, FALSE, &w->h_route) != NO_ERROR)
        goto fail;
    /* Interface state (oper status) changes, beyond the Rust pair. */
    if (NotifyIpInterfaceChange(AF_UNSPEC, on_if, w, FALSE, &w->h_if) != NO_ERROR) w->h_if = NULL;
    *out = w;
    return CX_OK;
fail:
    cx_netwatch_close(w);
    return CX_E_IO;
}

int cx_netwatch_fd(const cx_netwatch *w) { return w ? (int)w->rx : -1; }

bool cx_netwatch_poll(cx_netwatch *w)
{
    char b[16];
    while (recv(w->rx, b, sizeof b, 0) > 0) {}
    return InterlockedExchange(&w->flag, 0) != 0;
}

static bool sa_ip(const SOCKADDR_INET *sa, cx_ip *ip)
{
    if (sa->si_family == AF_INET) { ip_from_v4(ip, (const uint8_t *)&sa->Ipv4.sin_addr); return true; }
    if (sa->si_family == AF_INET6) { memcpy(ip->a, &sa->Ipv6.sin6_addr, 16); return true; }
    return false;
}

cx_err cx_netwatch_addrs(cx_nw_addr *out, size_t cap, size_t *n)
{
    PMIB_UNICASTIPADDRESS_TABLE t = NULL;
    if (GetUnicastIpAddressTable(AF_UNSPEC, &t) != NO_ERROR || !t) return CX_E_IO;
    size_t k = 0;
    for (ULONG i = 0; i < t->NumEntries; i++) {
        const MIB_UNICASTIPADDRESS_ROW *row = &t->Table[i];
        cx_ip ip;
        if (!sa_ip(&row->Address, &ip)) continue;
        if (k < cap) {
            out[k].ip = ip;
            out[k].ifindex = row->InterfaceIndex;
            out[k].flags = cx_win_flags_from_row((uint32_t)row->DadState, (uint32_t)row->SuffixOrigin);
        }
        k++;
    }
    FreeMibTable(t);
    *n = k;
    return CX_OK;
}

cx_err cx_netwatch_route(const cx_ip *peer, uint32_t scope, cx_nw_route *r)
{
    SOCKADDR_INET dst, src;
    memset(&dst, 0, sizeof dst);
    memset(&src, 0, sizeof src);
    if (cx_ip_is_v4mapped(peer)) {
        dst.Ipv4.sin_family = AF_INET;
        memcpy(&dst.Ipv4.sin_addr, peer->a + 12, 4);
    } else {
        dst.Ipv6.sin6_family = AF_INET6;
        memcpy(&dst.Ipv6.sin6_addr, peer->a, 16);
        dst.Ipv6.sin6_scope_id = scope;
    }
    MIB_IPFORWARD_ROW2 row;
    DWORD e = GetBestRoute2(NULL, scope, NULL, &dst, 0, &row, &src);
    if (e == ERROR_NOT_FOUND || e == ERROR_NETWORK_UNREACHABLE || e == ERROR_HOST_UNREACHABLE)
        return CX_E_NOTFOUND;
    if (e != NO_ERROR) return CX_E_IO;
    memset(r, 0, sizeof *r);
    if (!sa_ip(&src, &r->src)) return CX_E_IO;
    r->ifindex = row.InterfaceIndex;
    r->local = row.Loopback != 0;
    return CX_OK;
}

#else
#define CX_NW_NONE 1
#endif

#ifdef CX_NW_NONE
/* Android, iOS and others: the app shell reports changes. */
cx_err cx_netwatch_open(cx_netwatch **out) { *out = NULL; return CX_E_UNSUPPORTED; }
int    cx_netwatch_fd(const cx_netwatch *w) { (void)w; return -1; }
bool   cx_netwatch_poll(cx_netwatch *w) { (void)w; return false; }
void   cx_netwatch_close(cx_netwatch *w) { (void)w; }
cx_err cx_netwatch_addrs(cx_nw_addr *out, size_t cap, size_t *n)
{ (void)out; (void)cap; (void)n; return CX_E_UNSUPPORTED; }
cx_err cx_netwatch_route(const cx_ip *peer, uint32_t scope, cx_nw_route *r)
{ (void)peer; (void)scope; (void)r; return CX_E_UNSUPPORTED; }
#endif
