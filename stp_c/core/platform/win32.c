/* win32.c -- the OS layer for Windows (Winsock2 + iphlpapi), the
 * counterpart of posix.c for the parts of cx_platform.h the STP library
 * uses: clock, log, UDP sockets (connected per association, and the
 * unconnected source-pinning socket), route probe, the address table,
 * wakers. Built only for _WIN32 (the file is empty elsewhere); the private
 * files and the app platform singleton are not provided (the Cursus app
 * does not ship on Windows).
 *
 * Sockets are SOCKETs cast to int for cx_udp_fd / cx_waker_fd: Windows
 * hands out small handle values, and struct pollfd for WSAPoll takes the
 * SOCKET back unchanged. Poll with WSAPoll (cx_stp_pollfds fills a
 * winsock2.h struct pollfd). */
#ifdef _WIN32

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <iphlpapi.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cx_platform.h"
#include "cx_netwatch.h"

/* ================================================================ init */

static void wsa_init(void)
{
    static atomic_int done;
    if (atomic_exchange(&done, 1) == 0) {
        WSADATA wd;
        WSAStartup(MAKEWORD(2, 2), &wd);
    }
}

/* ================================================================ time */

typedef struct clock_hook {
    cx_ns (*fn)(void *);
    void *ctx;
} clock_hook;
static clock_hook *_Atomic g_clock;

cx_ns cx_now(void)
{
    clock_hook *h = atomic_load_explicit(&g_clock, memory_order_acquire);
    if (h)
        return h->fn(h->ctx);
    /* QueryPerformanceCounter keeps counting across sleep, like BOOTTIME. */
    static LARGE_INTEGER freq;
    if (!freq.QuadPart)
        QueryPerformanceFrequency(&freq);
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    uint64_t f = (uint64_t)freq.QuadPart, v = (uint64_t)c.QuadPart;
    return (cx_ns)(v / f) * 1000000000ull + (cx_ns)((v % f) * 1000000000ull / f);
}

void cx_set_clock(cx_ns (*fn)(void *), void *ctx)
{
    static clock_hook slots[64];
    static atomic_uint used;
    clock_hook *h = NULL;
    if (fn) {
        unsigned i = atomic_fetch_add(&used, 1);
        if (i >= sizeof slots / sizeof *slots)
            abort();
        h = &slots[i];
        h->fn = fn;
        h->ctx = ctx;
    }
    atomic_store_explicit(&g_clock, h, memory_order_release);
}

/* ================================================================ logging */

void cx_log(cx_log_level lv, const char *module, const char *fmt, ...)
{
    static int min = -1;
    if (min < 0) {
        const char *e = getenv("CX_LOG");
        min = CX_LOG_INFO;
        if (e && !strcmp(e, "debug")) min = CX_LOG_DEBUG;
        else if (e && !strcmp(e, "warn")) min = CX_LOG_WARN;
        else if (e && !strcmp(e, "error")) min = CX_LOG_ERROR;
        else if (e && !strcmp(e, "none")) min = CX_LOG_ERROR + 1;
    }
    if ((int)lv < min)
        return;
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    static const char *const names[] = { "D", "I", "W", "E" };
    fprintf(stderr, "%s %s: %s\n", (unsigned)lv < 4 ? names[lv] : "?", module ? module : "-", msg);
}

/* ================================================================ addresses */

static int to_sockaddr(const cx_ip *ip, uint16_t port, uint32_t scope, struct sockaddr_storage *ss, int *family)
{
    memset(ss, 0, sizeof *ss);
    if (cx_ip_is_v4mapped(ip)) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        memcpy(&s4->sin_addr, ip->a + 12, 4);
        *family = AF_INET;
        return sizeof *s4;
    }
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
    s6->sin6_family = AF_INET6;
    s6->sin6_port = htons(port);
    memcpy(&s6->sin6_addr, ip->a, 16);
    s6->sin6_scope_id = scope;
    *family = AF_INET6;
    return sizeof *s6;
}

static bool from_sockaddr(const struct sockaddr_storage *ss, cx_ip *ip, uint16_t *port)
{
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        memset(ip->a, 0, 10);
        ip->a[10] = ip->a[11] = 0xff;
        memcpy(ip->a + 12, &s4->sin_addr, 4);
        if (port) *port = ntohs(s4->sin_port);
        return true;
    }
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        memcpy(ip->a, &s6->sin6_addr, 16);
        if (port) *port = ntohs(s6->sin6_port);
        return true;
    }
    return false;
}

static void set_nonblocking(SOCKET s)
{
    u_long one = 1;
    ioctlsocket(s, FIONBIO, &one);
}

/* An unreachable ICMP for an earlier datagram must not fail a later recv
 * with WSAECONNRESET on a UDP socket (Windows' default does). */
static void no_connreset(SOCKET s)
{
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
    BOOL off = FALSE;
    DWORD got = 0;
    WSAIoctl(s, SIO_UDP_CONNRESET, &off, sizeof off, NULL, 0, &got, NULL, NULL);
}

static cx_err udp_socket_connected(const cx_ip *peer, uint16_t port, SOCKET *out, int *err)
{
    wsa_init();
    struct sockaddr_storage ss;
    int family;
    int sl = to_sockaddr(peer, port, 0, &ss, &family);
    SOCKET s = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    *err = 0;
    if (s == INVALID_SOCKET) {
        *err = WSAGetLastError();
        return *err == WSAENOBUFS ? CX_E_NOMEM : CX_E_IO;
    }
    set_nonblocking(s);
    no_connreset(s);
    if (family == AF_INET6) {
        DWORD one = 1;
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&one, sizeof one);
    }
    if (connect(s, (struct sockaddr *)&ss, sl) != 0) {
        *err = WSAGetLastError();
        closesocket(s);
        return CX_E_IO;
    }
    *out = s;
    return CX_OK;
}

cx_err cx_route_lookup(const cx_ip *peer, uint16_t port, cx_ip *src)
{
    SOCKET s;
    int err;
    cx_err e = udp_socket_connected(peer, port ? port : 9, &s, &err);
    if (e)
        return e == CX_E_IO && (err == WSAENETUNREACH || err == WSAEHOSTUNREACH ||
                                err == WSAEADDRNOTAVAIL) ? CX_E_NOTFOUND : e;
    struct sockaddr_storage ss;
    int sl = sizeof ss;
    cx_ip ip;
    bool ok = getsockname(s, (struct sockaddr *)&ss, &sl) == 0 && from_sockaddr(&ss, &ip, NULL);
    closesocket(s);
    if (!ok)
        return CX_E_IO;
    /* Windows may report the unspecified address for a route it has not
     * resolved yet: ask iphlpapi, which also tells "unreachable" apart. */
    static const uint8_t zero[16];
    if (!memcmp(ip.a, zero, 16) || (cx_ip_is_v4mapped(&ip) && !memcmp(ip.a + 12, zero, 4))) {
        cx_nw_route r;
        cx_err re = cx_netwatch_route(peer, 0, &r);
        if (re)
            return re;
        ip = r.src;
    }
    *src = ip;
    return CX_OK;
}

cx_err cx_route_source(const cx_ip *peer, uint16_t port, cx_ip *src)
{
    cx_err e = cx_route_lookup(peer, port, src);
    return e == CX_E_NOTFOUND ? CX_E_IO : e;
}

cx_err cx_local_addrs(cx_local_addr *out, size_t cap, size_t *n)
{
    cx_nw_addr *t = cap ? malloc(cap * sizeof *t) : NULL;
    size_t m = 0;
    *n = 0;
    if (!t) return cap ? CX_E_NOMEM : CX_OK;
    cx_err e = cx_netwatch_addrs(t, cap, &m);
    if (e == CX_OK) {
        *n = m < cap ? m : cap;
        for (size_t i = 0; i < *n; i++) {
            out[i].ip = t[i].ip;
            out[i].ifindex = t[i].ifindex;
            out[i].usable = !(t[i].flags & CX_ADDR_UNUSABLE);
        }
    }
    free(t);
    return e;
}

static atomic_ullong udp_source_failures;
uint64_t cx_udp_source_failures(void) { return atomic_load(&udp_source_failures); }

/* ================================================================ UDP */

struct cx_udp {
    SOCKET s;
    bool v6;                    /* unconnected dual-stack socket (cx_udp_bind) */
    LPFN_WSARECVMSG recvmsg;
    LPFN_WSASENDMSG sendmsg;
};

static cx_err send_err(int err)
{
    switch (err) {
    case WSAEADDRNOTAVAIL:
        atomic_fetch_add(&udp_source_failures, 1);
        return CX_E_IO;
    case WSAEWOULDBLOCK:
    case WSAENOBUFS:
        return CX_E_AGAIN;
    case WSAEMSGSIZE:
        return CX_E_TOO_LARGE;
    default:
        return CX_E_IO;
    }
}

/* Socket buffers: 16 MiB each way, halving until one is accepted, as the
 * POSIX side does off Linux (see posix.c). stp_rust's Windows sockets keep
 * the system default; C has always raised them here (the default is
 * small), now to the size the other platforms ask for. */
void cx_udp_sockbufs(intptr_t sock)
{
    static const int opts[2] = { SO_RCVBUF, SO_SNDBUF };
    for (int i = 0; i < 2; i++)
        for (int b = 16 << 20; b >= 64 << 10; b /= 2)
            if (setsockopt((SOCKET)sock, SOL_SOCKET, opts[i], (const char *)&b, sizeof b) == 0)
                break;
}

cx_err cx_udp_open(const cx_ip *peer, uint16_t port, cx_udp **out)
{
    cx_udp *u = calloc(1, sizeof *u);
    if (!u)
        return CX_E_NOMEM;
    int err;
    cx_err e = udp_socket_connected(peer, port, &u->s, &err);
    if (e) {
        free(u);
        return e;
    }
    DWORD df = 1;
    cx_udp_sockbufs((intptr_t)u->s);
    /* DF for path-size discovery: an over-MTU datagram fails with WSAEMSGSIZE */
    if (cx_ip_is_v4mapped(peer))
        setsockopt(u->s, IPPROTO_IP, IP_DONTFRAGMENT, (const char *)&df, sizeof df);
    else
        setsockopt(u->s, IPPROTO_IPV6, 14 /* IPV6_DONTFRAG */, (const char *)&df, sizeof df);
    *out = u;
    return CX_OK;
}

int cx_udp_fd(const cx_udp *u) { return (int)u->s; }

cx_err cx_udp_send(cx_udp *u, const uint8_t *p, size_t n)
{
    if (send(u->s, (const char *)p, (int)n, 0) >= 0)
        return CX_OK;
    return send_err(WSAGetLastError());
}

/* IP ECN is not ported to Windows (needs WSASendMsg/WSARecvMsg control
 * data): datagrams go Not-ECT and received ECN reads as 0. */
bool cx_udp_ecn(cx_udp *u) { (void)u; return false; }

cx_err cx_udp_send_tc(cx_udp *u, const uint8_t *p, size_t n, uint8_t tc)
{
    (void)tc;
    return cx_udp_send(u, p, n);
}

cx_err cx_udp_recv_ecn(cx_udp *u, uint8_t *buf, size_t cap, size_t *n, uint8_t *ecn)
{
    if (ecn)
        *ecn = 0;
    return cx_udp_recv(u, buf, cap, n);
}

cx_err cx_udp_send_batch(cx_udp *u, const uint8_t *const *pkts, const size_t *lens, size_t count, size_t *sent)
{
    *sent = 0;
    for (size_t i = 0; i < count; i++) {
        cx_err e = cx_udp_send(u, pkts[i], lens[i]);
        if (e)
            return *sent ? CX_OK : e;
        (*sent)++;
    }
    return CX_OK;
}

cx_err cx_udp_recv(cx_udp *u, uint8_t *buf, size_t cap, size_t *n)
{
    for (;;) {
        int r = recv(u->s, (char *)buf, (int)cap, 0);
        if (r >= 0) {
            *n = (size_t)r;
            return CX_OK;
        }
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK)
            return CX_E_AGAIN;
        if (err == WSAEMSGSIZE)
            return CX_E_TOO_LARGE;
        if (err == WSAECONNRESET || err == WSAENETRESET)
            continue;               /* a stale ICMP report: skip it */
        return CX_E_IO;
    }
}

cx_err cx_udp_local(cx_udp *u, cx_ip *ip, uint16_t *port)
{
    struct sockaddr_storage ss;
    int sl = sizeof ss;
    cx_ip a;
    uint16_t p;
    if (getsockname(u->s, (struct sockaddr *)&ss, &sl) != 0 || !from_sockaddr(&ss, &a, &p))
        return CX_E_IO;
    *ip = a;
    if (port)
        *port = p;
    return CX_OK;
}

void cx_udp_close(cx_udp *u)
{
    if (!u)
        return;
    closesocket(u->s);
    free(u);
}

/* ================================================================ source pinning */

/* As posix.c, with WSARecvMsg/WSASendMsg (looked up through
 * SIO_GET_EXTENSION_FUNCTION_POINTER) and IP_PKTINFO/IPV6_PKTINFO turned
 * on for receiving (Rust native_sockets.rs, Windows backend). Windows
 * reports IPv4 arrivals on the dual-stack socket as IP_PKTINFO. */
cx_err cx_udp_bind(uint16_t port, cx_udp **out)
{
    wsa_init();
    cx_udp *u = calloc(1, sizeof *u);
    if (!u)
        return CX_E_NOMEM;
    u->v6 = true;
    u->s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (u->s == INVALID_SOCKET) {
        free(u);
        return CX_E_IO;
    }
    set_nonblocking(u->s);
    no_connreset(u->s);
    DWORD zero = 0, one = 1;
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    GUID g_recv = WSAID_WSARECVMSG, g_send = WSAID_WSASENDMSG;
    DWORD got = 0;
    if (setsockopt(u->s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&zero, sizeof zero) != 0 ||
        bind(u->s, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        WSAIoctl(u->s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_recv, sizeof g_recv, &u->recvmsg,
                 sizeof u->recvmsg, &got, NULL, NULL) != 0 ||
        WSAIoctl(u->s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_send, sizeof g_send, &u->sendmsg,
                 sizeof u->sendmsg, &got, NULL, NULL) != 0) {
        closesocket(u->s);
        free(u);
        return CX_E_IO;
    }
    setsockopt(u->s, IPPROTO_IPV6, IPV6_PKTINFO, (const char *)&one, sizeof one);
    setsockopt(u->s, IPPROTO_IP, IP_PKTINFO, (const char *)&one, sizeof one);
    setsockopt(u->s, IPPROTO_IPV6, 14 /* IPV6_DONTFRAG */, (const char *)&one, sizeof one);
    cx_udp_sockbufs((intptr_t)u->s);
    *out = u;
    return CX_OK;
}

/* Is src no longer an address of this host? (bind -> WSAEADDRNOTAVAIL) */
static bool source_gone(const cx_ip *src)
{
    struct sockaddr_storage ss;
    int family, sl = to_sockaddr(src, 0, 0, &ss, &family);
    SOCKET s = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET)
        return false;
    bool gone = bind(s, (struct sockaddr *)&ss, sl) != 0 && WSAGetLastError() == WSAEADDRNOTAVAIL;
    closesocket(s);
    return gone;
}

cx_err cx_udp_send_from(cx_udp *u, const uint8_t *p, size_t n, const cx_ip *peer, uint16_t port,
                        const cx_ip *src, uint32_t ifindex)
{
    struct sockaddr_in6 to;
    memset(&to, 0, sizeof to);
    to.sin6_family = AF_INET6;
    to.sin6_port = htons(port);
    memcpy(&to.sin6_addr, peer->a, 16);     /* IPv4 peers go IPv4-mapped */
    bool ll = peer->a[0] == 0xfe && (peer->a[1] & 0xc0) == 0x80;
    if (ll) to.sin6_scope_id = ifindex;
    WSABUF wb = { (ULONG)n, (CHAR *)p };
    union { WSACMSGHDR h; char b[WSA_CMSG_SPACE(sizeof(IN6_PKTINFO))]; } ctl;
    memset(&ctl, 0, sizeof ctl);
    WSAMSG m;
    memset(&m, 0, sizeof m);
    m.name = (struct sockaddr *)&to;
    m.namelen = sizeof to;
    m.lpBuffers = &wb;
    m.dwBufferCount = 1;
    bool v4 = cx_ip_is_v4mapped(peer);
    if (src && cx_ip_is_v4mapped(src) == v4 && u->sendmsg) {
        WSACMSGHDR *c = &ctl.h;
        if (v4) {
            IN_PKTINFO pi;              /* { IN_ADDR ipi_addr; ULONG ipi_ifindex; } */
            memset(&pi, 0, sizeof pi);
            memcpy(&pi.ipi_addr, src->a + 12, 4);
            if (src->a[12] == 169 && src->a[13] == 254) pi.ipi_ifindex = ifindex;
            c->cmsg_level = IPPROTO_IP;
            c->cmsg_type = IP_PKTINFO;
            c->cmsg_len = WSA_CMSG_LEN(sizeof pi);
            memcpy(WSA_CMSG_DATA(c), &pi, sizeof pi);
            m.Control.len = WSA_CMSG_SPACE(sizeof pi);
        } else {
            IN6_PKTINFO pi;
            memset(&pi, 0, sizeof pi);
            memcpy(&pi.ipi6_addr, src->a, 16);
            if (src->a[0] == 0xfe && (src->a[1] & 0xc0) == 0x80) pi.ipi6_ifindex = ifindex;
            c->cmsg_level = IPPROTO_IPV6;
            c->cmsg_type = IPV6_PKTINFO;
            c->cmsg_len = WSA_CMSG_LEN(sizeof pi);
            memcpy(WSA_CMSG_DATA(c), &pi, sizeof pi);
            m.Control.len = WSA_CMSG_SPACE(sizeof pi);
        }
        m.Control.buf = ctl.b;
    }
    DWORD sent = 0;
    int r = u->sendmsg ? u->sendmsg(u->s, &m, 0, &sent, NULL, NULL)
                       : sendto(u->s, (const char *)p, (int)n, 0, (struct sockaddr *)&to, sizeof to);
    if (r != SOCKET_ERROR)
        return CX_OK;
    int err = WSAGetLastError();
    if (m.Control.buf && err != WSAEWOULDBLOCK && err != WSAENOBUFS && err != WSAEMSGSIZE &&
        err != WSAEADDRNOTAVAIL && source_gone(src)) {   /* a pinned source no longer assigned */
        atomic_fetch_add(&udp_source_failures, 1);
        return CX_E_IO;
    }
    return send_err(err);
}

cx_err cx_udp_recv_from(cx_udp *u, uint8_t *buf, size_t cap, size_t *n, cx_udp_meta *md)
{
    if (!u->recvmsg)
        return CX_E_IO;
    for (;;) {
        struct sockaddr_storage from;
        WSABUF wb = { (ULONG)cap, (CHAR *)buf };
        union { WSACMSGHDR h; char b[WSA_CMSG_SPACE(sizeof(IN6_PKTINFO)) + 64]; } ctl;
        WSAMSG m;
        memset(&m, 0, sizeof m);
        m.name = (struct sockaddr *)&from;
        m.namelen = sizeof from;
        m.lpBuffers = &wb;
        m.dwBufferCount = 1;
        m.Control.buf = ctl.b;
        m.Control.len = sizeof ctl.b;
        DWORD got = 0;
        if (u->recvmsg(u->s, &m, &got, NULL, NULL) == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK)
                return CX_E_AGAIN;
            if (err == WSAEMSGSIZE)
                return CX_E_TOO_LARGE;
            if (err == WSAECONNRESET || err == WSAENETRESET)
                continue;
            return CX_E_IO;
        }
        memset(md, 0, sizeof *md);
        if (!from_sockaddr(&from, &md->peer, &md->peer_port))
            return CX_E_IO;
        for (WSACMSGHDR *c = WSA_CMSG_FIRSTHDR(&m); c; c = WSA_CMSG_NXTHDR(&m, c)) {
            if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) {
                IN6_PKTINFO pi;
                memcpy(&pi, WSA_CMSG_DATA(c), sizeof pi);
                memcpy(md->local.a, &pi.ipi6_addr, 16);
                md->ifindex = pi.ipi6_ifindex;
                md->has_local = true;
            } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
                IN_PKTINFO pi;
                memcpy(&pi, WSA_CMSG_DATA(c), sizeof pi);
                memset(md->local.a, 0, 10);
                md->local.a[10] = md->local.a[11] = 0xff;
                memcpy(md->local.a + 12, &pi.ipi_addr, 4);
                md->ifindex = pi.ipi_ifindex;
                md->has_local = true;
            }
        }
        *n = got;
        return CX_OK;
    }
}

/* ================================================================ waker */

/* No eventfd or pipe that WSAPoll accepts: a loopback UDP socket the
 * signaller sends one byte to. */
struct cx_waker {
    SOCKET rx, tx;
    struct sockaddr_in to;
    atomic_int armed;
};

cx_err cx_waker_new(cx_waker **out)
{
    wsa_init();
    cx_waker *w = calloc(1, sizeof *w);
    if (!w)
        return CX_E_NOMEM;
    w->rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    w->tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    w->to.sin_family = AF_INET;
    w->to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int tl = sizeof w->to;
    if (w->rx == INVALID_SOCKET || w->tx == INVALID_SOCKET ||
        bind(w->rx, (struct sockaddr *)&w->to, sizeof w->to) != 0 ||
        getsockname(w->rx, (struct sockaddr *)&w->to, &tl) != 0) {
        cx_waker_free(w);
        return CX_E_IO;
    }
    set_nonblocking(w->rx);
    set_nonblocking(w->tx);
    *out = w;
    return CX_OK;
}

int cx_waker_fd(const cx_waker *w) { return (int)w->rx; }

void cx_waker_signal(cx_waker *w)
{
    if (atomic_exchange(&w->armed, 1) == 0) {
        char b = 1;
        sendto(w->tx, &b, 1, 0, (struct sockaddr *)&w->to, sizeof w->to);
    }
}

void cx_waker_drain(cx_waker *w)
{
    atomic_store(&w->armed, 0);
    char b[64];
    while (recv(w->rx, b, sizeof b, 0) > 0) {}
}

void cx_waker_free(cx_waker *w)
{
    if (!w)
        return;
    if (w->rx != INVALID_SOCKET && w->rx) closesocket(w->rx);
    if (w->tx != INVALID_SOCKET && w->tx) closesocket(w->tx);
    free(w);
}

#endif /* _WIN32 */
