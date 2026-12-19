/* cx_netwatch.h -- OS network-change watcher and path query (STP v7
 * netwatch), at parity with the Rust reference (src/netwatch.rs).
 *
 * Watcher: one pollable descriptor that becomes readable when the OS reports
 * an address, route or link change. cx_netwatch_poll drains it and says
 * whether anything relevant changed: refreshes that only touch lifetimes
 * (router advertisements re-sending RTM_NEWADDR/RTM_NEWROUTE), cloned host
 * routes, RTM_MISS and repeated link reports with the same state compare
 * equal in a dedupe table and are dropped. The caller debounces (cx_stp: 1 s
 * after the last event, at most 3 s after the first) and then runs its
 * per-path check.
 *
 *   Linux:   rtnetlink, groups LINK | IPV4/IPV6_IFADDR | IPV4/IPV6_ROUTE,
 *            the dedupe table primed from RTM_GETLINK/GETADDR/GETROUTE dumps.
 *            ENOBUFS (events lost) counts as a change.
 *   macOS:   a PF_ROUTE socket (routes, addresses, interface flags) and a
 *            PF_SYSTEM kernel-event socket (IPv6 address flags, link on/off,
 *            DAD failure), both behind one kqueue descriptor.
 *   Windows: NotifyUnicastIpAddressChange, NotifyRouteChange2 and
 *            NotifyIpInterfaceChange. The callbacks run on an OS thread and
 *            send one byte to a loopback UDP socket, which is the pollable
 *            descriptor (a SOCKET, valid in WSAPoll).
 *   Others (Android, iOS): no watcher; the app shell reports network
 *            changes through cx_stp_network_changed. Android forbids
 *            RTM_GETLINK and binding NETLINK_ROUTE for apps.
 *
 * Path query: the address table with the flags the verdict needs
 * (tentative / duplicated / interface down make an address unusable) and a
 * route lookup giving the outgoing interface and source.
 *   Linux:   netlink dumps and RTM_GETROUTE.  macOS: getifaddrs +
 *   SIOCGIFAFLAG_IN6, connect+getsockname.  Windows: GetUnicastIpAddressTable,
 *   GetBestRoute2.
 * [net] -- one owner thread; nothing here is thread-safe. */
#ifndef CX_NETWATCH_H
#define CX_NETWATCH_H

#include "cx_base.h"
#include "cx_platform.h"

/* Debounce constants shared with cx_stp (Rust netwatch / stp.rs). */
#define CX_NETWATCH_QUIET    CX_SEC(1)   /* check 1 s after the last event */
#define CX_NETWATCH_CAP      CX_SEC(3)   /* ... at most 3 s after the first */
#define CX_NETWATCH_FALLBACK CX_SEC(5)   /* periodic check when there is no watcher */

typedef struct cx_netwatch cx_netwatch;

/* CX_E_UNSUPPORTED on platforms without an OS watcher (Android, iOS), or
 * CX_E_IO when the OS refused (then the caller polls on a timer). */
cx_err cx_netwatch_open(cx_netwatch **out);
/* The descriptor to poll for readability (POLLIN). On Windows a SOCKET. */
int    cx_netwatch_fd(const cx_netwatch *w);
/* Drains pending notifications without blocking. true = something relevant
 * changed (or notifications were lost): schedule the path check. */
bool   cx_netwatch_poll(cx_netwatch *w);
void   cx_netwatch_close(cx_netwatch *w);

/* Address flags (Rust LocalAddress::flags). */
#define CX_ADDR_TENTATIVE      1u
#define CX_ADDR_DUPLICATED     2u
#define CX_ADDR_DEPRECATED     4u
#define CX_ADDR_TEMPORARY      8u
#define CX_ADDR_INTERFACE_DOWN 16u
#define CX_ADDR_UNUSABLE (CX_ADDR_TENTATIVE | CX_ADDR_DUPLICATED | CX_ADDR_INTERFACE_DOWN)

typedef struct cx_nw_addr {
    cx_ip ip;
    uint32_t ifindex;
    uint32_t flags;           /* CX_ADDR_* */
} cx_nw_addr;

/* The address table from the OS's own source (above). CX_E_UNSUPPORTED
 * where there is none (Android/iOS: posix.c's getifaddrs path is used).
 * *n may exceed cap: the table was truncated. */
cx_err cx_netwatch_addrs(cx_nw_addr *out, size_t cap, size_t *n);

typedef struct cx_nw_route {
    uint32_t ifindex;         /* outgoing interface, 0 unknown */
    cx_ip src;                /* preferred source, :: unknown */
    bool local;               /* the destination is this host */
} cx_nw_route;
/* Route to peer (scope: interface for link-local peers, else 0). CX_OK with
 * *r; CX_E_NOTFOUND = unreachable; CX_E_IO/CX_E_UNSUPPORTED = unknown. */
cx_err cx_netwatch_route(const cx_ip *peer, uint32_t scope, cx_nw_route *r);

/* ---------------------------------------------------------------------------
 * Message parsers: plain functions over bytes, built on every host so the
 * unit tests run anywhere (core/net/netwatch_test.c). */

/* The dedupe table: object key -> last relevant state. */
#define CX_NW_SEEN_CAP 1024
typedef struct cx_nw_seen {
    uint64_t key[CX_NW_SEEN_CAP];
    uint64_t state[CX_NW_SEEN_CAP];
    uint8_t used[CX_NW_SEEN_CAP];   /* 0 empty, 1 used, 2 deleted (tombstone) */
    size_t n;
} cx_nw_seen;
/* true if (key, state) is new or changed. */
bool cx_nw_seen_update(cx_nw_seen *t, uint64_t key, uint64_t state);
/* true if key was known; removes it. */
bool cx_nw_seen_remove(cx_nw_seen *t, uint64_t key);

/* rtnetlink (Linux numbering). */
enum {
    CX_NL_RTM_NEWLINK = 16, CX_NL_RTM_DELLINK = 17, CX_NL_RTM_GETLINK = 18,
    CX_NL_RTM_NEWADDR = 20, CX_NL_RTM_DELADDR = 21, CX_NL_RTM_GETADDR = 22,
    CX_NL_RTM_NEWROUTE = 24, CX_NL_RTM_DELROUTE = 25, CX_NL_RTM_GETROUTE = 26,
};
/* Walks a netlink datagram: returns the byte length of the message at *off
 * (0 when there is none left) and its type and payload. */
size_t cx_nl_next(const uint8_t *buf, size_t len, size_t *off, uint16_t *type,
                  uint32_t *seq, const uint8_t **payload, size_t *plen);
bool cx_nl_parse_address(const uint8_t *p, size_t n, cx_nw_addr *out);
bool cx_nl_parse_link(const uint8_t *p, size_t n, uint32_t *ifindex, bool *usable);
/* RTM_NEWROUTE reply to a lookup: CX_OK with *r, CX_E_NOTFOUND
 * (unreachable/blackhole/prohibit type), CX_E_IO (malformed). */
cx_err cx_nl_parse_route_reply(const uint8_t *p, size_t n, cx_nw_route *r);
/* One multicast message into the table: true if the check should run. */
bool cx_nl_observe(cx_nw_seen *t, uint16_t type, const uint8_t *p, size_t n);

/* Darwin routing socket and kernel events (xnu layouts). */
size_t cx_darwin_route_next(const uint8_t *buf, size_t len, size_t *off);
bool cx_darwin_ifa_address(const uint8_t *m, size_t n, cx_ip *ip);
bool cx_darwin_observe_route(cx_nw_seen *t, const uint8_t *m, size_t n);
size_t cx_darwin_kev_next(const uint8_t *buf, size_t len, size_t *off);
bool cx_darwin_observe_kev(cx_nw_seen *t, const uint8_t *m, size_t n);
uint32_t cx_darwin_flags_from_in6(uint32_t in6_flags);

/* Windows MIB_UNICASTIPADDRESS_ROW DadState / SuffixOrigin -> CX_ADDR_*. */
uint32_t cx_win_flags_from_row(uint32_t dad_state, uint32_t suffix_origin);

#endif
