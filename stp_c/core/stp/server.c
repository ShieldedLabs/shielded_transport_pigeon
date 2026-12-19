/*
 * server.c -- the responder endpoint of cx_stp_server.h: one UDP socket,
 * many associations (one stp_link per initiator), the bounded initiation
 * backlog and the pump that serves only active peers.
 *
 * Model: Brevis cōdex/transport_stp (endpoint.lbc, pump/ files, rx_path.lbc)
 * and Rust stp.rs.
 *
 *  - Peers are keyed by (address, port, key prefix) like Rust's
 *    ConnectionKey; a peer's link holds its current association `a` and at
 *    most one replacement candidate `cand` (a new handshake from the same
 *    initiator). An association connects on the initiator's first
 *    authenticated packet (3.4.4); a candidate then replaces `a`.
 *  - A ClientHello is queued (bounded backlog) before any Noise work. The
 *    queue runs after the pass's data in time-sliced handshakes
 *    (hello_service), so data is never held behind queued handshakes. A ClientHello
 *    byte-identical to one already queued, or whose ephemeral key belongs
 *    to an association of that source, is dropped.
 *  - The pump keeps a deadline heap of peers. One clock reading per pass
 *    (cx_stp_poll's `now`). A pass serves the peers with input, with an
 *    API call (find() marks them) or with a due deadline, then refreshes
 *    the deadlines of exactly those (marked) peers. A deadline more than
 *    1 s away is rounded up to the 1 s slow lane, so idle peers wake
 *    together at most once a second; peers holding nothing are never
 *    swept.
 */
#define _GNU_SOURCE
#define __APPLE_USE_RFC_3542 1  /* IPV6_DONTFRAG */
#ifdef _WIN32
/* Windows: the socket is a SOCKET cast to int, as cx_udp_fd (platform/win32.c);
 * WSAStartup has run by now (cx_stp_new creates the control waker). */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#undef near                 /* windef.h; pw_timers has a member named near */
#undef far
#else
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <stdlib.h>
#include <string.h>
#include "stp_internal.h"
#include "pool_window.h"
#include "stp_tx.h"
#include "cx_stp_server.h"

#define SRV_BUCKETS     4096u                   /* power of two */
#define SRV_REPL_MAX    32u                     /* concurrent replacements (Rust MAX_REPLACEMENTS) */
#define SRV_REPL_RATE   64u                     /* replacement work per second */
#define SRV_REPL_GATE   CX_MS(250)              /* per peer */
#define SRV_REPL_LIFE   CX_SEC(15)              /* REPLACEMENT_LIFETIME */
#define SRV_SLOW        CX_SEC(1)               /* the idle slow lane */
#define SRV_RX_PASS     2048u                   /* datagrams per pass before serving */
#define SRV_RX_BATCH    32u
#define HS_FIRST_RETRY  CX_MS(10)
#define HS_RETRY        (CX_MS(2500) + CX_MS(1))

static uint32_t pq_backlog_n(const struct stp_srv *v);

/* pqIK3 responder flight of an unconfirmed association (a->pqs). */
struct stp_pq_srv {
    uint8_t hs_id[STP_PQ_HSID];
    stp_pq_pacer pacer;
    cx_pq_peer peer;                /* cached once confirmed (§4.3) */
    uint8_t msg2[CX_PQ_MSG2_BYTES];
};

typedef struct srv_ident {
    const uint8_t *sec, *pub;                   /* 32 bytes each */
} srv_ident;

typedef struct srv_hello {
    cx_ip ip;
    uint16_t port;
    uint8_t b[CX_NOISE_HELLO_BYTES];
} srv_hello;

struct stp_srv {
    int fd, family;                             /* fd -1 when listening through the relay */
    cx_j4t6 *relay;                             /* J4T6 listener: s->relay, inner port `port` */
    bool ecn;                                   /* ECT(0) set on the socket */
    uint16_t port;
    uint32_t max_peers, budget;
    stp_link *by_addr[SRV_BUCKETS];
    stp_link *by_id[SRV_BUCKETS];
    stp_link **heap;                            /* min-heap on l->dl */
    uint32_t heap_n, heap_cap;
    stp_link *marks;                            /* deadline refresh due */
    stp_link **work;                            /* this pass's marked peers */
    uint32_t work_cap;
    stp_link *dead;                             /* closed, freed at sweep */
    srv_hello *bl;                              /* initiation backlog ring */
    uint32_t bl_cap, bl_head, bl_n;
    /* Sliced handshakes (Rust hello_backlog.rs): the hello whose first
     * message was read, waiting for the accept slice, and the quantum. */
    struct {
        bool has;
        srv_hello h;
        cx_noise_hs hs;
        uint8_t sec[32], pub[32];               /* the identity that read it */
        uint8_t offer[CX_NOISE_OFFER_BYTES];
    } rd;
    cx_ns hq_closed;                            /* last quantum closed with hellos waiting, 0 = none */
    uint32_t hq_deferred;                       /* passes deferred for a full receive batch */
    bool more;                                  /* the socket was not drained */
    uint32_t npeers, npending, nrepl;
    cx_ns rate_start, resp_start;               /* Rust replacement_work, replacement_responses */
    uint32_t rate_used, resp_used;
    cx_stp_server_stats st;
    uint8_t (*rx)[STP_UDP_MAX + 64];            /* SRV_RX_BATCH receive buffers */
    /* Pool window (Rust pool_window.rs, stp.rs pump ~10448): the members are
     * the connected peers that have had data (a peer that never sent or
     * received data contributes nothing to the pass), dropped when they close. */
    pw_window pw;
    cc_pool_gate gate;
    stp_link **pool;
    pw_view *views;
    uint32_t pool_n, pool_cap;
    bool pooled;
    uint64_t acked_total;                       /* pump-wide acked bytes (pool_acked_bytes) */
    cx_ns pool_quiet;                           /* last pass with a live member */
    uint64_t gate_last;                         /* link that took the last gated packet */
    bool gate_has_last;
    struct pq_state *pq;                        /* pqIK3 responder, allocated on first use */
};

/* ------------------------------------------------------------ sockets */

static int sopt(int fd, int level, int name, int val)
{
#ifdef _WIN32
    return setsockopt((SOCKET)fd, level, name, (const char *)&val, sizeof val);
#else
    return setsockopt(fd, level, name, &val, sizeof val);
#endif
}

#if !defined(_WIN32)
/* The socket's traffic class: IP_TOS (v4, and v4-mapped on Linux) and on a
 * v6 socket IPV6_TCLASS too. */
static void srv_tclass(int fd, int family, int tc)
{
    (void)sopt(fd, IPPROTO_IP, IP_TOS, tc);
    if (family == AF_INET6) (void)sopt(fd, IPPROTO_IPV6, IPV6_TCLASS, tc);
}

/* The ECN bits of a received datagram's control data; 0 when absent. */
static uint8_t cmsg_ecn(struct msghdr *m)
{
    for (struct cmsghdr *c = CMSG_FIRSTHDR(m); c; c = CMSG_NXTHDR(m, c)) {
        if (c->cmsg_level == IPPROTO_IP && (c->cmsg_type == IP_TOS
#ifdef IP_RECVTOS
                                            || c->cmsg_type == IP_RECVTOS
#endif
                                            ) && c->cmsg_len >= CMSG_LEN(1))
            return CMSG_DATA(c)[0] & 3;
        if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS
            && c->cmsg_len >= CMSG_LEN(sizeof(int))) {
            int tc;
            memcpy(&tc, CMSG_DATA(c), sizeof tc);
            return (uint8_t)(tc & 3);
        }
    }
    return 0;
}
#endif

static void srv_close(int fd)
{
#ifdef _WIN32
    closesocket((SOCKET)fd);
#else
    close(fd);
#endif
}

/* ------------------------------------------------------------- tables */

static uint32_t addr_hash(const cx_ip *ip, uint16_t port)
{
    uint32_t h = 2166136261u;
    for (int i = 0; i < 16; i++) h = (h ^ ip->a[i]) * 16777619u;
    h = (h ^ (port & 0xff)) * 16777619u;
    h = (h ^ (port >> 8)) * 16777619u;
    return h & (SRV_BUCKETS - 1);
}

static bool same_addr(const stp_link *l, const cx_ip *ip, uint16_t port)
{
    return l->peer_port == port && memcmp(l->peer_ip.a, ip->a, 16) == 0;
}

static stp_link *lookup(struct stp_srv *v, const cx_ip *ip, uint16_t port, uint16_t prefix)
{
    for (stp_link *l = v->by_addr[addr_hash(ip, port)]; l; l = l->hnext)
        if (!l->closed && l->peer_prefix == prefix && same_addr(l, ip, port)) return l;
    return NULL;
}

static stp_link *stp_srv_find_v(struct stp_srv *v, cx_link_id id)
{
    for (stp_link *l = v->by_id[id & (SRV_BUCKETS - 1)]; l; l = l->inext)
        if (l->id == id && !l->closed) return l;
    return NULL;
}

stp_link *stp_srv_find(const cx_stp *s, cx_link_id id)
{
    for (stp_link *l = s->srv->by_id[id & (SRV_BUCKETS - 1)]; l; l = l->inext)
        if (l->id == id && !l->closed) return l;
    return NULL;
}

/* --------------------------------------------------------- deadline heap */

static void heap_place(struct stp_srv *v, uint32_t i, stp_link *l)
{
    v->heap[i] = l;
    l->hidx = i + 1;
}

static void heap_up(struct stp_srv *v, uint32_t i)
{
    stp_link *l = v->heap[i];
    while (i > 0) {
        uint32_t p = (i - 1) / 2;
        if (v->heap[p]->dl <= l->dl) break;
        heap_place(v, i, v->heap[p]);
        i = p;
    }
    heap_place(v, i, l);
}

static void heap_down(struct stp_srv *v, uint32_t i)
{
    stp_link *l = v->heap[i];
    for (;;) {
        uint32_t c = 2 * i + 1;
        if (c >= v->heap_n) break;
        if (c + 1 < v->heap_n && v->heap[c + 1]->dl < v->heap[c]->dl) c++;
        if (v->heap[c]->dl >= l->dl) break;
        heap_place(v, i, v->heap[c]);
        i = c;
    }
    heap_place(v, i, l);
}

static void heap_remove(struct stp_srv *v, stp_link *l)
{
    if (!l->hidx) return;
    uint32_t i = l->hidx - 1;
    l->hidx = 0;
    stp_link *last = v->heap[--v->heap_n];
    if (i == v->heap_n) return;
    heap_place(v, i, last);
    heap_up(v, i);
    heap_down(v, last->hidx - 1);
}

/* d == STP_NEVER leaves the heap. Only fails (keeping the peer marked) when
 * the heap cannot grow. */
static bool heap_set(struct stp_srv *v, stp_link *l, cx_ns d)
{
    if (d == STP_NEVER) { heap_remove(v, l); l->dl = d; return true; }
    if (l->hidx) {
        cx_ns old = l->dl;
        l->dl = d;
        if (d < old) heap_up(v, l->hidx - 1);
        else if (d > old) heap_down(v, l->hidx - 1);
        return true;
    }
    if (v->heap_n == v->heap_cap) {
        uint32_t cap = v->heap_cap ? 2 * v->heap_cap : 64;
        stp_link **h = realloc(v->heap, cap * sizeof *h);
        if (!h) return false;
        v->heap = h;
        v->heap_cap = cap;
    }
    l->dl = d;
    heap_place(v, v->heap_n++, l);
    heap_up(v, v->heap_n - 1);
    return true;
}

void stp_srv_mark(stp_link *l)
{
    if (!l->srv || l->marked || l->dead) return;
    l->marked = true;
    l->mnext = l->srv->marks;
    l->srv->marks = l;
}

/* ----------------------------------------------------------------- socket */

static socklen_t to_sa(const struct stp_srv *v, const cx_ip *ip, uint16_t port, struct sockaddr_storage *ss)
{
    memset(ss, 0, sizeof *ss);
    if (v->family == AF_INET) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        memcpy(&s4->sin_addr, ip->a + 12, 4);
        return sizeof *s4;
    }
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
    s6->sin6_family = AF_INET6;
    s6->sin6_port = htons(port);
    memcpy(&s6->sin6_addr, ip->a, 16);            /* v4-mapped stays mapped */
    return sizeof *s6;
}

static bool from_sa(const struct sockaddr_storage *ss, cx_ip *ip, uint16_t *port)
{
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        memset(ip->a, 0, 10);
        ip->a[10] = ip->a[11] = 0xff;
        memcpy(ip->a + 12, &s4->sin_addr, 4);
        *port = ntohs(s4->sin_port);
        return true;
    }
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        memcpy(ip->a, &s6->sin6_addr, 16);
        *port = ntohs(s6->sin6_port);
        return true;
    }
    return false;
}

static cx_err open_socket(struct stp_srv *v, const cx_ip *bind_ip, uint16_t port)
{
    cx_ip any;
    memset(&any, 0, sizeof any);
    const cx_ip *ip = bind_ip ? bind_ip : &any;
    v->family = cx_ip_is_v4mapped(ip) ? AF_INET : AF_INET6;
#ifdef _WIN32
    SOCKET ws = socket(v->family, SOCK_DGRAM, IPPROTO_UDP);
    if (ws == INVALID_SOCKET) return CX_E_IO;
    int fd = (int)ws;
    u_long nb = 1;
    if (ioctlsocket(ws, FIONBIO, &nb) != 0) { srv_close(fd); return CX_E_IO; }
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
    BOOL cr = FALSE;                            /* no WSAECONNRESET from an old ICMP */
    DWORD crn = 0;
    WSAIoctl(ws, SIO_UDP_CONNRESET, &cr, sizeof cr, NULL, 0, &crn, NULL, NULL);
#else
    int fd = socket(v->family, SOCK_DGRAM, 0);
    if (fd < 0) return CX_E_IO;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) { close(fd); return CX_E_IO; }
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
    cx_udp_sockbufs((intptr_t)fd);
    if (v->family == AF_INET6) sopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, 0);
#if !defined(_WIN32)
    /* IP ECN (Rust native_sockets.rs): datagrams go ECT(0); the received
     * ECN bits come as control data (IP_TOS for v4 and v4-mapped peers,
     * IPV6_TCLASS for v6). Best effort. */
    v->ecn = true;
    srv_tclass(fd, v->family, 0x02);
#ifdef IP_RECVTOS
    (void)sopt(fd, IPPROTO_IP, IP_RECVTOS, 1);
#endif
#ifdef IPV6_RECVTCLASS
    if (v->family == AF_INET6) (void)sopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, 1);
#endif
#endif
    /* DF on every datagram, no kernel path-MTU clamp: TU discovery is ours
     * (as cx_udp_open). EMSGSIZE -> CX_E_TOO_LARGE. */
#if defined(_WIN32)
    if (v->family == AF_INET) sopt(fd, IPPROTO_IP, IP_DONTFRAGMENT, 1);
    else sopt(fd, IPPROTO_IPV6, 14 /* IPV6_DONTFRAG */, 1);
#elif defined(__APPLE__)
    if (v->family == AF_INET) sopt(fd, IPPROTO_IP, IP_DONTFRAG, 1);
    else sopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, 1);
#else
    sopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE);   /* v4 and v4-mapped */
    if (v->family == AF_INET6) {
        sopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, 1);
        sopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_PROBE);
    }
#endif
    struct sockaddr_storage ss;
    socklen_t sl = to_sa(v, ip, port, &ss);
    if (bind(fd, (struct sockaddr *)&ss, sl) != 0) { srv_close(fd); return CX_E_IO; }
    sl = sizeof ss;
    cx_ip got;
    if (getsockname(fd, (struct sockaddr *)&ss, &sl) != 0 || !from_sa(&ss, &got, &v->port)) {
        srv_close(fd);
        return CX_E_IO;
    }
    v->fd = fd;
    return CX_OK;
}

static cx_err send_errno(int err)
{
    switch (err) {
#ifdef _WIN32
    case WSAEWOULDBLOCK:
    case WSAENOBUFS: return CX_E_AGAIN;
    case WSAEMSGSIZE: return CX_E_TOO_LARGE;
    default: return CX_E_IO;
#else
    case EAGAIN:
#if EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK:
#endif
    case ENOBUFS: return CX_E_AGAIN;
    case EMSGSIZE: return CX_E_TOO_LARGE;
    case ENOMEM: return CX_E_NOMEM;
    default: return CX_E_IO;
#endif
    }
}

static cx_err sendto_addr(struct stp_srv *v, const cx_ip *ip, uint16_t port, const uint8_t *p, size_t n)
{
    if (v->relay) return cx_j4t6_send_to(v->relay, v->port, ip, port, p, n, 0);
    struct sockaddr_storage ss;
    socklen_t sl = to_sa(v, ip, port, &ss);
    for (;;) {
#ifdef _WIN32
        int r = sendto((SOCKET)v->fd, (const char *)p, (int)n, 0, (struct sockaddr *)&ss, sl);
        if (r >= 0) return CX_OK;
        return send_errno(WSAGetLastError());
#else
        ssize_t r = sendto(v->fd, p, n, 0, (struct sockaddr *)&ss, sl);
        if (r >= 0) return CX_OK;
        if (errno != EINTR) return send_errno(errno);
#endif
    }
}

static cx_err sendto_peer(struct stp_srv *v, const stp_link *l, const uint8_t *p, size_t n)
{
    return sendto_addr(v, &l->peer_ip, l->peer_port, p, n);
}

cx_err stp_srv_xmit(stp_assoc *a, const uint8_t *p, size_t n)
{
    struct stp_srv *v = a->link->srv;
#if !defined(_WIN32)
    if (a->tx_tc && v->ecn && v->fd >= 0) {     /* a CE-marked ACK */
        srv_tclass(v->fd, v->family, a->tx_tc);
        cx_err e = sendto_peer(v, a->link, p, n);
        srv_tclass(v->fd, v->family, 0x02);
        return e;
    }
#endif
    return sendto_peer(v, a->link, p, n);
}

/* -------------------------------------------------------------- listening */

cx_err cx_stp_listen(cx_stp *s, const cx_stp_listen_config *cfg)
{
    if (!s || !cfg) return CX_E_ARG;
    if (s->srv) return CX_E_STATE;
    if (s->use_pipe) return CX_E_UNSUPPORTED;
    uint64_t rmax = cfg->receive_max ? cfg->receive_max : s->cfg.receive_max;
    uint64_t rdef = cfg->receive_max_default ? cfg->receive_max_default
                  : s->cfg.receive_max_default ? s->cfg.receive_max_default : rmax;
    if (rdef > rmax) return CX_E_ARG;
    struct stp_srv *v = calloc(1, sizeof *v);
    if (!v) return CX_E_NOMEM;
    v->fd = -1;
    v->max_peers = cfg->max_peers ? cfg->max_peers : 1024;
    pw_init(&v->pw, cc_network_charge(1500)); /* Rust Window::new(network_charge(1500)) */
    if (cfg->out_total_pps) atomic_store_explicit(&s->rl_out_total, cfg->out_total_pps, memory_order_relaxed);
    if (cfg->out_per_connection_pps)
        atomic_store_explicit(&s->rl_out_conn, cfg->out_per_connection_pps, memory_order_relaxed);
    v->bl_cap = cfg->backlog ? cfg->backlog : 1024;
    if (v->bl_cap > 4096) v->bl_cap = 4096;
    v->budget = cfg->handshake_budget;          /* 0: the time quantum alone */
    v->bl = calloc(v->bl_cap, sizeof *v->bl);
    v->rx = malloc(SRV_RX_BATCH * sizeof *v->rx);
    if (!v->bl || !v->rx) { free(v->bl); free(v->rx); free(v); return CX_E_NOMEM; }
    cx_err e;
    if (cfg->relay) {                           /* J4T6: inner port on the relay address */
        e = stp_relay_open(s, stp_now());
        if (e == CX_OK) e = cx_j4t6_bind(s->relay, cfg->port, &v->port);
        if (e == CX_OK) v->relay = s->relay;
    } else {
        e = open_socket(v, cfg->bind, cfg->port);
    }
    if (e != CX_OK) {
        free(v->bl);
        free(v->rx);
        free(v);
        return e;
    }
    s->srv = v;
    s->rmax[1] = rmax;
    s->rmax_def[1] = rdef;
    CX_INFO("stp", "listening on %s port %u", v->relay ? "j4t6 relay" : "UDP", v->port);
    return CX_OK;
}

uint16_t stp_srv_relay_port(const cx_stp *s)
{
    return s->srv && s->srv->relay ? s->srv->port : 0;
}

uint16_t cx_stp_listen_port(const cx_stp *s)
{
    return s && s->srv ? s->srv->port : 0;
}

cx_err cx_stp_peer_info(const cx_stp *s, cx_link_id link, cx_stp_peer *out)
{
    if (!s || !out || !s->srv) return CX_E_NOTFOUND;
    const stp_link *l = stp_srv_find(s, link);
    if (!l || !l->a || !l->a->srv_told) return CX_E_NOTFOUND;
    memset(out, 0, sizeof *out);
    out->ip = l->peer_ip;
    out->port = l->peer_port;
    memcpy(out->key, l->peer_static, 32);
    out->magic2 = l->a->magic2;
    return CX_OK;
}

void cx_stp_server_stats_get(const cx_stp *s, cx_stp_server_stats *out)
{
    memset(out, 0, sizeof *out);
    if (!s || !s->srv) return;
    *out = s->srv->st;
    out->peers = s->srv->npeers;
    out->pending = s->srv->npending;
    out->backlog = s->srv->bl_n + s->srv->rd.has + pq_backlog_n(s->srv);
}

/* ----------------------------------------------------------- peer lifecycle */

void stp_srv_zombify(stp_assoc *a)
{
    stp_link *l = a->link;
    struct stp_srv *v = l->srv;
    if (a->state == STP_A_DEAD) return;
    if (a->srv_hs) { a->srv_hs = false; v->npending--; }
    if (l->cand == a) v->nrepl--;
    stp_srv_mark(l);
}

void stp_srv_peer_gone(stp_link *l)
{
    if (l->cand) stp_retire(l->cand, 0, CX_STP_R_NONE);
    l->closed = true;
    stp_srv_mark(l);
}

void stp_srv_confirm(stp_assoc *a, cx_ns now)
{
    stp_link *l = a->link;
    cx_stp *s = a->s;
    struct stp_srv *v = l->srv;
    a->srv_hs = false;
    v->npending--;
    a->state = STP_A_CONNECTED;
    if (a->pqs) {                               /* the initiator's blob is confirmed (§4.3) */
        stp_pq_cache_put(s, &a->pqs->peer);
        stp_pq_srv_free(a);
    }
    a->hs_rtt = now > a->hs_first ? now - a->hs_first : 1;
    cx_noise_hs_wipe(&a->hs);
    stp_live_connected(a, now);
    a->confirm_due = false;                     /* 3.4.4 is the initiator's */
    l->progress = now;
    stp_srv_mark(l);
    if (l->cand == a) {                         /* the replacement wins */
        v->nrepl--;
        stp_assoc *old = l->a;
        l->cand = NULL;
        l->a = a;
        v->st.replaced++;
        if (old) stp_retire(old, CX_STP_EV_DISCONNECTED, CX_STP_R_REPLACED);
        if (!stp_alive(a)) return;
    } else {
        v->st.accepted++;
    }
    a->srv_told = true;
    CX_INFO("stp", "link %u: accepted (gen %u)", l->id, a->gen);
    cx_stp_event ev;
    memset(&ev, 0, sizeof ev);
    ev.kind = CX_STP_EV_CONNECTED;
    ev.link = l->id;
    ev.generation = a->gen;
    ev.magic2 = a->magic2;
    memcpy(ev.handshake_hash, a->hash, sizeof ev.handshake_hash);
    stp_emit(s, &ev);
}

/* Rust ReplacementRate::admit: SRV_REPL_RATE per one-second window. */
static bool bucket_admit(cx_ns *start, uint32_t *used, cx_ns now)
{
    if (now - *start >= CX_SEC(1)) { *start = now; *used = 0; }
    if (*used >= SRV_REPL_RATE) return false;
    (*used)++;
    return true;
}

static bool rate_admit(struct stp_srv *v, cx_ns now)
{
    return bucket_admit(&v->rate_start, &v->rate_used, now);
}

void stp_srv_hs_service(stp_assoc *a, cx_ns now)
{
    stp_link *l = a->link;
    bool cand = l->cand == a;
    if (now - a->hs_first > (cand ? SRV_REPL_LIFE : STP_HS_EXPIRE)) {
        stp_retire(a, 0, CX_STP_R_NONE);       /* never confirmed: silent */
        return;
    }
    if (a->pqs) {                               /* pqIK3: the paced ServerHello flight */
        uint8_t d[STP_PQ_DGRAM];
        int i;
        while ((i = stp_pq_pacer_next(&a->pqs->pacer, now)) >= 0) {
            stp_pq_sh_frag(d, a->local_prefix, a->pqs->msg2, a->pqs->hs_id, (unsigned)i);
            (void)stp_xmit(a, d, sizeof d);
        }
        a->hs_next = stp_pq_pacer_due(&a->pqs->pacer);
        return;
    }
    if (now < a->hs_next) return;
    a->hs_next = now + HS_RETRY;
    /* a candidate's resends have their own budget (Rust replacement_responses);
     * a refused one is a dropped flight */
    if (cand && !bucket_admit(&l->srv->resp_start, &l->srv->resp_used, now)) return;
    (void)stp_xmit(a, a->hello, CX_NOISE_REPLY_BYTES);  /* same bytes */
    a->hs_sent++;
}

cx_ns stp_srv_hs_deadline(const stp_assoc *a)
{
    const stp_link *l = a->link;
    cx_ns exp = a->hs_first + (l->cand == a ? SRV_REPL_LIFE : STP_HS_EXPIRE) + 1;
    return a->hs_next < exp ? a->hs_next : exp;
}

static stp_link *peer_new(cx_stp *s, const cx_ip *ip, uint16_t port, uint16_t prefix,
                          const uint8_t key[32], const srv_ident *me)
{
    struct stp_srv *v = s->srv;
    stp_link *l = calloc(1, sizeof *l);
    if (!l) return NULL;
    l->s = s;
    memcpy(l->s_sec, me->sec, 32);              /* the identity that answered */
    memcpy(l->s_pub, me->pub, 32);
    l->srv = v;
    l->id = stp_link_id_new(s);
    l->peer_ip = *ip;
    l->peer_port = port;
    l->peer_prefix = prefix;
    memcpy(l->peer_static, key, 32);
    l->ep.host = *ip;
    l->ep.port = port;
    memcpy(l->ep.key, key, 32);
    uint32_t h = addr_hash(ip, port);
    l->hnext = v->by_addr[h];
    v->by_addr[h] = l;
    h = l->id & (SRV_BUCKETS - 1);
    l->inext = v->by_id[h];
    v->by_id[h] = l;
    v->npeers++;
    return l;
}

/* Answer one queued ClientHello whose Noise state `hs` has read it. */
static bool assoc_new(stp_link *l, cx_noise_hs *hs, const srv_hello *h, uint64_t magic2,
                      bool cand, cx_ns now, cx_noise_keys *k)
{
    cx_stp *s = l->s;
    struct stp_srv *v = l->srv;
    stp_assoc *a = calloc(1, sizeof *a);
    if (!a) return false;
    a->link = l;
    a->s = s;
    a->sent = calloc(STP_SENT_PAGES, sizeof *a->sent);
    if (!a->sent) { free(a); return false; }
    stp_ack_init(a);
    if (stp_rx_init(a) != CX_OK || stp_tx_init(a) != CX_OK) { stp_assoc_free(a); return false; }
    uint8_t choice[CX_NOISE_CHOICE_BYTES];
    cx_wr64(choice, magic2);
    if (cx_noise_ik_responder_reply(hs, a->hello, NULL, choice, k) != 0) {
        stp_assoc_free(a);
        return false;
    }
    stp_txkey_init(&a->tx, k->tx);
    stp_rxkey_init(&a->rx, k->rx);
    memcpy(a->hash, k->hash, sizeof a->hash);
    a->gen = ++l->gen;
    a->magic2 = magic2;
    memcpy(a->peer_e, h->b + CX_NOISE_MAGIC1_BYTES, 32);
    a->local_prefix = cx_noise_prefix(l->s_pub);
    a->peer_prefix = l->peer_prefix;
    a->state = STP_A_HELLO;
    a->srv_hs = true;
    a->hs_first = now;
    a->hs_sent = 1;
    a->hs_next = now + HS_FIRST_RETRY;
    v->npending++;
    v->st.handshakes++;
    if (cand) {
        a->cand_origin = now;
        l->cand = a;
        v->nrepl++;
    } else {
        l->a = a;
    }
    l->last_hello_work = now;
    (void)stp_xmit(a, a->hello, CX_NOISE_REPLY_BYTES);
    stp_srv_mark(l);
    return true;
}

/* The local identities a ClientHello may be answered with: the live
 * listening identities only (SPEC.md "STRICT responder rule", 2026-12-16).
 * An association opened from a non-listening identity, or one whose
 * identity stopped listening, keeps running but cannot be replaced or
 * re-keyed by the peer, and a simultaneous initiation to such an identity
 * resolves only through our own outgoing attempt. Pointers into live
 * state, read at once. */
static uint32_t hello_identities(cx_stp *s, srv_ident *out, uint32_t cap)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < STP_LISTEN_SLOTS && n < cap; i++) {
        const struct stp_listen *e = stp_listen_live(s, i);
        if (!e) continue;
        out[n].sec = e->sec;
        out[n].pub = e->pub;
        n++;
    }
    return n;
}

/* Slice 1 (Rust HelloBacklog::slice, read): the first Noise message against
 * the identities listening now (two DH). On success the hello waits in
 * v->rd for the accept slice. */
static void hello_read(cx_stp *s, const srv_hello *h)
{
    struct stp_srv *v = s->srv;
    s->work++;                                  /* Rust stp.rs hello_backlog pass */
    srv_ident ids_[STP_LISTEN_SLOTS];
    uint32_t nid = hello_identities(s, ids_, STP_LISTEN_SLOTS);
    for (uint32_t i = 0; i < nid; i++) {
        if (cx_noise_ik_responder_hello(&v->rd.hs, ids_[i].sec, ids_[i].pub, h->b, sizeof h->b,
                                        v->rd.offer) == 0) {
            memcpy(v->rd.sec, ids_[i].sec, 32);
            memcpy(v->rd.pub, ids_[i].pub, 32);
            v->rd.h = *h;
            v->rd.has = true;
            return;
        }
        cx_wipe(&v->rd.hs, sizeof v->rd.hs);
    }
    if (nid) v->st.bad_hello++;                 /* no identity of ours: not listening, or junk */
    else v->st.not_listening++;
}

/* Slice 2 (Rust hello_backlog.rs accept): negotiate, then replace a
 * connected association or create one, and its ServerHello (key generation
 * and two DH), against the pump's state now. */
static void hello_accept(cx_stp *s, cx_ns now)
{
    struct stp_srv *v = s->srv;
    s->work++;
    cx_noise_hs hs = v->rd.hs;
    srv_hello hcopy = v->rd.h;
    const srv_hello *h = &hcopy;
    uint8_t offer[CX_NOISE_OFFER_BYTES];
    memcpy(offer, v->rd.offer, sizeof offer);
    srv_ident me = { v->rd.sec, v->rd.pub };
    cx_noise_keys k;
    memset(&k, 0, sizeof k);
    uint64_t ids[CX_NOISE_OFFER_IDS];
    int n = stp_offer_parse(offer, CX_NOISE_OFFER_IDS, ids);
    uint64_t magic2 = 0;
    for (int i = 0; i < n && !magic2; i++)      /* the client's preference order */
        for (uint32_t j = 0; j < s->alpn_n; j++)
            if (s->alpn[j] == ids[i]) { magic2 = ids[i]; break; }
    if (!magic2) { v->st.bad_hello++; goto out; }

    uint16_t prefix = cx_noise_prefix(hs.rs);
    stp_link *l = lookup(v, &h->ip, h->port, prefix);
    if (l && l->a && l->a->srv_hs) {
        /* A new attempt before the old one confirmed: it supersedes it. The
         * pending peer was never announced; it leaves silently. */
        stp_retire(l->a, 0, CX_STP_R_NONE);
        l = NULL;
    }
    if (l && l->a) {                            /* connected: a replacement */
        if (!cx_equal(l->s_pub, me.pub, 32) || l->cand || v->nrepl >= SRV_REPL_MAX || now - l->last_hello_work < SRV_REPL_GATE ||
            !rate_admit(v, now)) {
            v->st.replace_refused++;
            goto out;
        }
        if (!assoc_new(l, &hs, h, magic2, true, now, &k)) v->st.replace_refused++;
        goto out;
    }
    if (l) goto out;                            /* closing */
    if (v->npeers >= v->max_peers) { v->st.peers_full++; goto out; }
    l = peer_new(s, &h->ip, h->port, prefix, hs.rs, &me);
    if (!l) goto out;
    if (!assoc_new(l, &hs, h, magic2, false, now, &k)) {
        l->closed = true;                       /* swept with the marked peers */
        stp_srv_mark(l);
    }
out:
    cx_wipe(&hs, sizeof hs);
    cx_wipe(&k, sizeof k);
    cx_wipe(&v->rd, sizeof v->rd);              /* rd.has = false */
}

/* One slice: accept the hello already read, or read the next queued one. */
static void hello_slice(cx_stp *s, cx_ns now)
{
    struct stp_srv *v = s->srv;
    if (v->rd.has) { hello_accept(s, now); return; }
    if (!v->bl_n) return;
    srv_hello h = v->bl[v->bl_head];
    v->bl_head = (v->bl_head + 1) % v->bl_cap;
    v->bl_n--;
    hello_read(s, &h);
}

#define HQ_MIN_NS       250000                  /* Rust MIN_QUANTUM_NS */
#define HQ_MAX_NS       2000000                 /* Rust MAX_QUANTUM_NS */
#define HQ_MAX_DEFERRED 3                       /* Rust MAX_DEFERRED_PASSES */

/* Rust HelloBacklog::service: once per pass, slices for a share of the pass
 * equal to the time the rest of it took since the last quantum (clamped to
 * 0.25-2 ms), or a single slice in every HQ_MAX_DEFERRED + 1 passes while
 * the receive batch came back full (the socket is drained first). A
 * nonzero handshake_budget also caps the handshakes (two slices each) per
 * pass. Measured on the real clock: the slices themselves take the time. */
static void hello_service(cx_stp *s, cx_ns now)
{
    struct stp_srv *v = s->srv;
    if (!v->bl_n && !v->rd.has) { v->hq_closed = 0; v->hq_deferred = 0; return; }
    bool waiting = v->more;
    if (waiting && v->hq_deferred < HQ_MAX_DEFERRED) { v->hq_deferred++; return; }
    v->hq_deferred = 0;
    cx_ns start = stp_now();
    cx_ns rest = v->hq_closed && start > v->hq_closed ? start - v->hq_closed : 0;
    cx_ns len = waiting ? 0 : rest < HQ_MIN_NS ? HQ_MIN_NS : rest > HQ_MAX_NS ? HQ_MAX_NS : rest;
    cx_ns t = start;
    uint32_t slices = 0;
    while (v->bl_n || v->rd.has) {
        hello_slice(s, now);
        slices++;
        t = stp_now();
        if (t - start >= len) break;
        if (v->budget && slices >= 2 * v->budget) break;
    }
    v->hq_closed = v->bl_n || v->rd.has ? t : 0;
}

/* ------------------------------------------------------------ pqIK3 */
/*
 * The pqIK3 responder (PROTOCOL.md "PQ hello" §3.4-§3.5, §4.4; Rust stp.rs
 * ResponderTable / KeyFetchResponder):
 *
 *  - ClientHello fragments reassemble per (address, port, hs_id), first
 *    copy of each index kept, 5 s from the first fragment, renewed at
 *    completion. The table is capped at STP_PQ_REASM_BYTES (CX_PQ_MSG1_BYTES + 256
 *    bytes per entry here: the C core allocates a whole message per entry),
 *    evicting the entry that expires first. Entries waiting for the CPU
 *    (pq_bl) are neither expired nor evicted.
 *  - Complete ClientHellos are processed at most STP_PQ_HS_PER_SEC a second
 *    (and at most `budget` per pass). One whose BLAKE3 digest matches an
 *    association built from it is never processed again: an unconfirmed
 *    association restarts its ServerHello flight, a confirmed one ignores it.
 *  - The ServerHello flight (three paced copies) lives on the association
 *    (a->pqs) until the initiator's first packet confirms it. After the
 *    flight finished, a whole fresh copy of the ClientHello (all 30 indices
 *    since the entry completed or last restarted it) restarts it.
 *  - KeyFetch: requests for a listening pqIK3 id are answered with the
 *    blob's eight fragments in three paced copies, if both the per-IP and
 *    the pump-wide token bucket hold a whole response (10752 bytes).
 */

#define PQ_BUCKETS   1024u
#define PQ_BL_CAP    1024u

enum { PQE_COLLECT = 0, PQE_QUEUED, PQE_DONE };

struct pq_ent {
    struct pq_ent *next;
    cx_ip ip;
    uint16_t port;
    uint8_t state;
    uint8_t hs_id[STP_PQ_HSID];
    uint32_t have;                  /* indices received (COLLECT), since completion (DONE) */
    cx_ns expiry;
    uint8_t digest[CX_PQ_HASH_BYTES];
    uint8_t msg1[CX_PQ_MSG1_BYTES];
};

struct pq_kf_ip {
    cx_ip ip;
    bool used;
    stp_pq_bucket b;
};

struct pq_kf_flight {
    cx_ip ip;
    uint16_t port;
    uint8_t id[CX_PQ_ID_BYTES];
    stp_pq_pacer pacer;
};

struct pq_state {
    struct pq_ent *by[PQ_BUCKETS];
    uint64_t bytes;
    uint32_t n;
    cx_ns next_sweep;
    struct pq_ent *bl[PQ_BL_CAP];   /* complete, waiting for the CPU */
    uint32_t bl_head, bl_n;
    cx_ns rate_start;
    uint32_t rate_used;
    struct pq_kf_ip *ips;           /* STP_PQ_KF_IPS, open addressing */
    stp_pq_bucket all;
    bool all_init;
    struct pq_kf_flight *kf;        /* STP_PQ_KF_FLIGHTS */
    uint32_t kf_n;
    cx_ns kf_next;
};

static const uint8_t pq_zero32[32];

void stp_pq_srv_free(stp_assoc *a)
{
    if (!a->pqs) return;
    cx_wipe(a->pqs, sizeof *a->pqs);
    free(a->pqs);
    a->pqs = NULL;
}

static struct pq_state *pq_get(struct stp_srv *v)
{
    if (!v->pq) v->pq = calloc(1, sizeof *v->pq);
    return v->pq;
}

static uint32_t pq_hash(const cx_ip *ip, uint16_t port, const uint8_t hs_id[8])
{
    uint32_t h = addr_hash(ip, port) * 16777619u;
    for (int i = 0; i < 8; i++) h = (h ^ hs_id[i]) * 16777619u;
    return h & (PQ_BUCKETS - 1);
}

static void pq_ent_free(struct pq_state *q, struct pq_ent **pp)
{
    struct pq_ent *e = *pp;
    *pp = e->next;
    q->bytes -= sizeof *e + STP_PQ_ENTRY_OVERHEAD;
    q->n--;
    free(e);
}

/* Drop expired entries (not queued ones); with need > 0 also evict the
 * earliest-expiring until need more bytes fit under the cap. */
static void pq_sweep(struct pq_state *q, cx_ns now, uint64_t need)
{
    for (uint32_t b = 0; b < PQ_BUCKETS; b++)
        for (struct pq_ent **pp = &q->by[b]; *pp;) {
            if ((*pp)->state != PQE_QUEUED && (*pp)->expiry <= now) pq_ent_free(q, pp);
            else pp = &(*pp)->next;
        }
    while (need && q->bytes + need > STP_PQ_REASM_BYTES) {
        struct pq_ent **best = NULL;
        for (uint32_t b = 0; b < PQ_BUCKETS; b++)
            for (struct pq_ent **pp = &q->by[b]; *pp; pp = &(*pp)->next)
                if ((*pp)->state != PQE_QUEUED && (!best || (*pp)->expiry < (*best)->expiry)) best = pp;
        if (!best) return;
        pq_ent_free(q, best);
    }
}

static stp_assoc *pq_by_digest(struct stp_srv *v, const cx_ip *ip, uint16_t port, const uint8_t d[32])
{
    for (stp_link *l = v->by_addr[addr_hash(ip, port)]; l; l = l->hnext) {
        if (l->closed || !same_addr(l, ip, port)) continue;
        if (l->a && memcmp(l->a->peer_e, d, 32) == 0) return l->a;
        if (l->cand && memcmp(l->cand->peer_e, d, 32) == 0) return l->cand;
    }
    return NULL;
}

/* Restart an unconfirmed association's ServerHello flight. */
static void pq_flight_restart(stp_assoc *a, cx_ns now)
{
    if (!a->srv_hs || !a->pqs) return;
    stp_pq_pacer_start(&a->pqs->pacer, STP_PQ_SH_FRAGS, now);
    a->hs_next = now;
    stp_srv_mark(a->link);
}

static void pq_ch_fragment(struct stp_srv *v, const cx_ip *ip, uint16_t port,
                           const uint8_t *p, size_t n, cx_ns now)
{
    const uint8_t *hs_id, *slice;
    int i = stp_pq_ch_parse(p, n, &hs_id, &slice);
    if (i < 0) { v->st.pq_bad_fragment++; return; }
    struct pq_state *q = pq_get(v);
    if (!q) return;
    uint32_t h = pq_hash(ip, port, hs_id);
    struct pq_ent *e = q->by[h];
    while (e && !(e->port == port && memcmp(e->ip.a, ip->a, 16) == 0 &&
                  memcmp(e->hs_id, hs_id, STP_PQ_HSID) == 0))
        e = e->next;
    if (e && e->state == PQE_COLLECT && e->expiry <= now) e = NULL;    /* stale: swept below */
    if (!e) {
        if (now >= q->next_sweep || q->bytes + sizeof *e + STP_PQ_ENTRY_OVERHEAD > STP_PQ_REASM_BYTES) {
            pq_sweep(q, now, sizeof *e + STP_PQ_ENTRY_OVERHEAD);
            q->next_sweep = now + CX_MS(250);
        }
        if (q->bytes + sizeof *e + STP_PQ_ENTRY_OVERHEAD > STP_PQ_REASM_BYTES) { v->st.pq_reasm_full++; return; }
        if (!(e = malloc(sizeof *e))) return;
        memset(e, 0, offsetof(struct pq_ent, msg1));
        e->ip = *ip;
        e->port = port;
        memcpy(e->hs_id, hs_id, STP_PQ_HSID);
        e->expiry = now + STP_PQ_REASM_LIFE;
        e->next = q->by[h];
        q->by[h] = e;
        q->bytes += sizeof *e + STP_PQ_ENTRY_OVERHEAD;
        q->n++;
    }
    uint32_t bit = 1u << i;
    if (e->state == PQE_DONE) {                 /* answered or rejected: count a fresh copy */
        e->have |= bit;
        if (e->have != STP_PQ_ALL_CH) return;
        e->have = 0;
        stp_assoc *a = pq_by_digest(v, ip, port, e->digest);
        if (a && a->srv_hs && a->pqs && stp_pq_pacer_finished(&a->pqs->pacer)) {
            v->st.pq_flight_restarts++;
            pq_flight_restart(a, now);
        }
        return;
    }
    if (e->state != PQE_COLLECT || (e->have & bit)) return;     /* first copy kept */
    stp_pq_place(e->msg1, CX_PQ_MSG1_BYTES, STP_PQ_CH_SLICE, (unsigned)i, slice);
    e->have |= bit;
    if (e->have != STP_PQ_ALL_CH) return;
    e->have = 0;
    e->expiry = now + STP_PQ_REASM_LIFE;        /* renewed at completion */
    cx_blake3(e->digest, e->msg1, CX_PQ_MSG1_BYTES);
    stp_assoc *a = pq_by_digest(v, ip, port, e->digest);
    if (a) {                                    /* answered already (§3.5) */
        e->state = PQE_DONE;
        v->st.duplicate_hello++;
        if (a->srv_hs) pq_flight_restart(a, now);
        return;
    }
    if (q->bl_n == PQ_BL_CAP) { v->st.backlog_full++; e->state = PQE_DONE; return; }
    e->state = PQE_QUEUED;
    q->bl[(q->bl_head + q->bl_n++) % PQ_BL_CAP] = e;
}

/* ---- KeyFetch ---- */

static const cx_pq_identity *pq_listening(cx_stp *s, const uint8_t id[32])
{
    for (uint32_t i = 0; i < STP_LISTEN_SLOTS; i++) {
        const struct stp_listen *e = stp_listen_live(s, i);
        if (e && e->pq && cx_equal(e->pq->pub.id, id, 32)) return e->pq;
    }
    return NULL;
}

static struct pq_kf_ip *pq_ip_bucket(struct pq_state *q, const cx_ip *ip, cx_ns now)
{
    if (!q->ips && !(q->ips = calloc(STP_PQ_KF_IPS, sizeof *q->ips))) return NULL;
    uint32_t h = 2166136261u;
    for (int i = 0; i < 16; i++) h = (h ^ ip->a[i]) * 16777619u;
    struct pq_kf_ip *victim = NULL;
    for (uint32_t k = 0; k < 16; k++) {
        struct pq_kf_ip *e = &q->ips[(h + k) & (STP_PQ_KF_IPS - 1)];
        if (e->used && memcmp(e->ip.a, ip->a, 16) == 0) return e;
        if (!e->used) { victim = e; break; }
        if (!victim || e->b.last < victim->b.last) victim = e;
    }
    /* A new address, or the stalest of the probed ones replaced: one idle
     * for over a second had a full bucket anyway. */
    victim->used = true;
    victim->ip = *ip;
    victim->b.tokens = (uint64_t)STP_PQ_KF_IP_RATE * 1000000000u;
    victim->b.last = now;
    return victim;
}

static void pq_kf_request(cx_stp *s, const cx_ip *ip, uint16_t port, const uint8_t *p, size_t n, cx_ns now)
{
    struct stp_srv *v = s->srv;
    const uint8_t *id;
    if (stp_pq_kf_req_parse(p, n, &id) != 0) { v->st.pq_bad_fragment++; return; }
    if (!pq_listening(s, id)) { v->st.not_listening++; return; }
    struct pq_state *q = pq_get(v);
    if (!q) return;
    if (!q->all_init) {
        q->all.tokens = (uint64_t)STP_PQ_KF_ALL_RATE * 1000000000u;
        q->all.last = now;
        q->all_init = true;
    }
    struct pq_kf_ip *b = pq_ip_bucket(q, ip, now);
    if (!b || q->kf_n >= STP_PQ_KF_FLIGHTS ||
        !stp_pq_bucket_take(&b->b, STP_PQ_KF_IP_RATE, STP_PQ_KF_IP_RATE, STP_PQ_KF_RESP_BYTES, now, false) ||
        !stp_pq_bucket_take(&q->all, STP_PQ_KF_ALL_RATE, STP_PQ_KF_ALL_RATE, STP_PQ_KF_RESP_BYTES, now, false)) {
        v->st.pq_keyfetch_refused++;
        return;
    }
    if (!q->kf && !(q->kf = calloc(STP_PQ_KF_FLIGHTS, sizeof *q->kf))) return;
    (void)stp_pq_bucket_take(&b->b, STP_PQ_KF_IP_RATE, STP_PQ_KF_IP_RATE, STP_PQ_KF_RESP_BYTES, now, true);
    (void)stp_pq_bucket_take(&q->all, STP_PQ_KF_ALL_RATE, STP_PQ_KF_ALL_RATE, STP_PQ_KF_RESP_BYTES, now, true);
    struct pq_kf_flight *f = &q->kf[q->kf_n++];
    f->ip = *ip;
    f->port = port;
    memcpy(f->id, id, 32);
    stp_pq_pacer_start(&f->pacer, STP_PQ_KF_FRAGS, now);
    q->kf_next = now;
    v->st.pq_keyfetch_answered++;
}

/* Send the due KeyFetch fragments; finished (or no longer listening)
 * flights leave. */
static void pq_kf_service(cx_stp *s, cx_ns now)
{
    struct stp_srv *v = s->srv;
    struct pq_state *q = v->pq;
    if (!q || !q->kf_n || now < q->kf_next) return;
    cx_ns next = STP_NEVER;
    uint8_t d[STP_PQ_DGRAM];
    for (uint32_t k = 0; k < q->kf_n;) {
        struct pq_kf_flight *f = &q->kf[k];
        const cx_pq_identity *me = pq_listening(s, f->id);
        int i;
        while (me && (i = stp_pq_pacer_next(&f->pacer, now)) >= 0) {
            stp_pq_kf_frag(d, cx_noise_prefix(f->id), me->pub.blob, (unsigned)i);
            (void)sendto_addr(v, &f->ip, f->port, d, sizeof d);
        }
        if (!me || !stp_pq_pacer_running(&f->pacer)) {
            q->kf[k] = q->kf[--q->kf_n];
            continue;
        }
        cx_ns due = stp_pq_pacer_due(&f->pacer);
        if (due < next) next = due;
        k++;
    }
    q->kf_next = next;
}

/* ---- processing a complete ClientHello ---- */

static bool assoc_new_pq(stp_link *l, cx_pq_responder *rs, const struct pq_ent *e,
                         const cx_pq_identity *me, uint64_t magic2, bool cand, cx_ns now)
{
    cx_stp *s = l->s;
    struct stp_srv *v = l->srv;
    stp_assoc *a = calloc(1, sizeof *a);
    if (!a) return false;
    a->link = l;
    a->s = s;
    a->sent = calloc(STP_SENT_PAGES, sizeof *a->sent);
    if (!a->sent) { free(a); return false; }
    stp_ack_init(a);
    if (stp_rx_init(a) != CX_OK || stp_tx_init(a) != CX_OK || !(a->pqs = calloc(1, sizeof *a->pqs))) {
        stp_assoc_free(a);
        return false;
    }
    struct stp_pq_srv *f = a->pqs;
    f->peer = rs->peer;
    uint8_t choice[CX_PQ_CHOICE_BYTES];
    cx_wr64(choice, magic2);
    cx_pq_established est;
    if (cx_pq_responder_write2(rs, choice, NULL, NULL, f->msg2, &est) != 0) {
        stp_assoc_free(a);
        return false;
    }
    cx_noise_rekey(est.i2r);
    cx_noise_rekey(est.r2i);
    stp_txkey_init(&a->tx, est.r2i);
    stp_rxkey_init(&a->rx, est.i2r);
    memset(a->hash, 0, sizeof a->hash);
    memcpy(a->hash, est.hash, CX_PQ_HASH_BYTES);
    cx_wipe(&est, sizeof est);
    memcpy(f->hs_id, e->hs_id, STP_PQ_HSID);
    a->gen = ++l->gen;
    a->magic2 = magic2;
    stp_tx_set_pq(a);
    memcpy(a->peer_e, e->digest, 32);
    a->local_prefix = cx_noise_prefix(me->pub.id);
    a->peer_prefix = l->peer_prefix;
    a->state = STP_A_HELLO;
    a->srv_hs = true;
    a->hs_first = now;
    a->hs_sent = 1;
    a->hs_next = now;
    stp_pq_pacer_start(&f->pacer, STP_PQ_SH_FRAGS, now);
    v->npending++;
    v->st.handshakes++;
    v->st.pq_handshakes++;
    if (cand) {
        a->cand_origin = now;
        l->cand = a;
        v->nrepl++;
    } else {
        l->a = a;
    }
    l->last_hello_work = now;
    stp_srv_hs_service(a, now);                 /* the first fragments now */
    stp_srv_mark(l);
    return true;
}

static void pq_hello_run(cx_stp *s, struct pq_ent *e, cx_ns now)
{
    struct stp_srv *v = s->srv;
    s->work++;
    e->state = PQE_DONE;
    e->have = 0;
    e->expiry = now + STP_PQ_REASM_LIFE;
    stp_assoc *dup = pq_by_digest(v, &e->ip, e->port, e->digest);
    if (dup) {                                  /* answered while it waited */
        v->st.duplicate_hello++;
        if (dup->srv_hs) pq_flight_restart(dup, now);
        return;
    }
    cx_pq_responder *rs = malloc(sizeof *rs);
    if (!rs) return;
    const cx_pq_identity *me = NULL;
    bool any = false;
    for (uint32_t i = 0; i < STP_LISTEN_SLOTS && !me; i++) {
        const struct stp_listen *li = stp_listen_live(s, i);
        if (!li || !li->pq) continue;
        any = true;
        if (cx_pq_responder_read1(rs, li->pq, e->msg1, CX_PQ_MSG1_BYTES) == 0) me = li->pq;
    }
    if (!me) {
        if (any) { v->st.bad_hello++; v->st.pq_bad_hello++; }
        else v->st.not_listening++;
        goto out;
    }
    uint64_t ids[CX_PQ_OFFER_IDS];
    int n = stp_offer_parse(rs->offer, CX_PQ_OFFER_IDS, ids);
    uint64_t magic2 = 0;
    for (int i = 0; i < n && !magic2; i++)
        for (uint32_t j = 0; j < s->alpn_n; j++)
            if (s->alpn[j] == ids[i]) { magic2 = ids[i]; break; }
    if (!magic2) { v->st.bad_hello++; v->st.pq_bad_hello++; goto out; }

    srv_ident ident = { pq_zero32, me->pub.id };
    uint16_t prefix = cx_noise_prefix(rs->peer.id);
    stp_link *l = lookup(v, &e->ip, e->port, prefix);
    if (l && l->a && l->a->srv_hs) {            /* supersedes an unconfirmed attempt */
        stp_retire(l->a, 0, CX_STP_R_NONE);
        l = NULL;
    }
    if (l && l->a) {                            /* connected: a replacement */
        if (!cx_equal(l->s_pub, me->pub.id, 32) || !cx_equal(l->peer_static, rs->peer.id, 32) ||
            l->cand || v->nrepl >= SRV_REPL_MAX || now - l->last_hello_work < SRV_REPL_GATE ||
            !rate_admit(v, now)) {
            v->st.replace_refused++;
            goto out;
        }
        if (!assoc_new_pq(l, rs, e, me, magic2, true, now)) v->st.replace_refused++;
        goto out;
    }
    if (l) goto out;                            /* closing */
    if (v->npeers >= v->max_peers) { v->st.peers_full++; goto out; }
    l = peer_new(s, &e->ip, e->port, prefix, rs->peer.id, &ident);
    if (!l) goto out;
    if (!assoc_new_pq(l, rs, e, me, magic2, false, now)) {
        l->closed = true;
        stp_srv_mark(l);
    }
out:
    cx_wipe(rs, sizeof *rs);
    free(rs);
}

/* Up to `budget` queued ClientHellos, within STP_PQ_HS_PER_SEC. */
static void pq_backlog_run(cx_stp *s, cx_ns now)
{
    struct pq_state *q = s->srv->pq;
    if (!q) return;
    for (uint32_t k = 0; k < (s->srv->budget ? s->srv->budget : 16) && q->bl_n; k++) {
        if (now - q->rate_start >= CX_SEC(1)) { q->rate_start = now; q->rate_used = 0; }
        if (q->rate_used >= STP_PQ_HS_PER_SEC) break;
        q->rate_used++;
        struct pq_ent *e = q->bl[q->bl_head];
        q->bl_head = (q->bl_head + 1) % PQ_BL_CAP;
        q->bl_n--;
        pq_hello_run(s, e, now);
    }
}

static cx_ns pq_deadline(const struct stp_srv *v)
{
    const struct pq_state *q = v->pq;
    if (!q) return STP_NEVER;
    cx_ns d = q->kf_n ? q->kf_next : STP_NEVER;
    if (q->bl_n) {
        cx_ns r = q->rate_used < STP_PQ_HS_PER_SEC ? 0 : q->rate_start + CX_SEC(1);
        if (r < d) d = r;
    }
    if (q->n && q->next_sweep < d) d = q->next_sweep;
    return d;
}

static void pq_poll(cx_stp *s, cx_ns now)
{
    struct pq_state *q = s->srv->pq;
    if (!q) return;
    pq_kf_service(s, now);
    pq_backlog_run(s, now);
    if (q->n && now >= q->next_sweep) {
        pq_sweep(q, now, 0);
        q->next_sweep = q->n ? now + CX_MS(250) : STP_NEVER;
    }
}

static uint32_t pq_backlog_n(const struct stp_srv *v)
{
    return v->pq ? v->pq->bl_n : 0;
}

static void pq_destroy(struct stp_srv *v)
{
    struct pq_state *q = v->pq;
    if (!q) return;
    for (uint32_t b = 0; b < PQ_BUCKETS; b++)
        while (q->by[b]) pq_ent_free(q, &q->by[b]);
    free(q->ips);
    free(q->kf);
    free(q);
    v->pq = NULL;
}

/* ------------------------------------------------------------------ input */

static void hello_queue(cx_stp *s, struct stp_srv *v, const cx_ip *ip, uint16_t port, const uint8_t *p)
{
    const uint8_t *e = p + CX_NOISE_MAGIC1_BYTES;
    for (stp_link *l = v->by_addr[addr_hash(ip, port)]; l; l = l->hnext) {
        if (l->closed || !same_addr(l, ip, port)) continue;
        if ((l->a && memcmp(l->a->peer_e, e, 32) == 0) ||
            (l->cand && memcmp(l->cand->peer_e, e, 32) == 0)) {
            v->st.duplicate_hello++;            /* answered already: the ServerHello timer resends */
            return;
        }
    }
    for (uint32_t i = 0; i < v->bl_n; i++) {
        const srv_hello *q = &v->bl[(v->bl_head + i) % v->bl_cap];
        if (q->port == port && memcmp(q->ip.a, ip->a, 16) == 0 &&
            memcmp(q->b, p, CX_NOISE_HELLO_BYTES) == 0) {
            v->st.duplicate_hello++;
            atomic_fetch_add_explicit(&s->ctr.hello_duplicates, 1, memory_order_relaxed);
            return;
        }
    }
    if (v->rd.has && memcmp(v->rd.h.ip.a, ip->a, 16) == 0 && v->rd.h.port == port &&
        memcmp(v->rd.h.b, p, CX_NOISE_HELLO_BYTES) == 0) {
        v->st.duplicate_hello++;
        atomic_fetch_add_explicit(&s->ctr.hello_duplicates, 1, memory_order_relaxed);
        return;
    }
    if (v->bl_n == v->bl_cap) {
        v->st.backlog_full++;
        atomic_fetch_add_explicit(&s->ctr.hello_backlog_full, 1, memory_order_relaxed);
        return;
    }
    atomic_fetch_add_explicit(&s->ctr.hello_queued, 1, memory_order_relaxed);
    srv_hello *q = &v->bl[(v->bl_head + v->bl_n++) % v->bl_cap];
    q->ip = *ip;
    q->port = port;
    memcpy(q->b, p, CX_NOISE_HELLO_BYTES);
}

static void datagram(cx_stp *s, const cx_ip *ip, uint16_t port, const uint8_t *p, size_t n,
                     uint8_t ecn, cx_ns now)
{
    struct stp_srv *v = s->srv;
    if (n >= 6) s->work++;                      /* Rust: any datagram of >= 6 bytes */
    s->rx_round++;                              /* receive moderation */
    if (n < STP_HDR || n > STP_UDP_MAX) { v->st.unknown++; return; }
    if (p[0] & 1) {                             /* a ClientHello header (3.2.4) */
        if (stp_pq_is_selector(p, n)) {         /* pqIK3 ClientHello fragment or KeyFetch */
            if (p[0] == (uint8_t)STP_PQ_KF_SEL) pq_kf_request(s, ip, port, p, n, now);
            else pq_ch_fragment(v, ip, port, p, n, now);
            return;
        }
        if (n == CX_NOISE_HELLO_BYTES && memcmp(p, cx_noise_magic1, CX_NOISE_MAGIC1_BYTES) == 0)
            hello_queue(s, v, ip, port, p);
        else
            v->st.bad_hello++;
        return;
    }
    stp_link *l = lookup(v, ip, port, cx_rd16(p));
    if (!l) { v->st.unknown++; return; }
    stp_srv_mark(l);
    stp_assoc *c = l->cand;
    if (c) {                                    /* a replacement's first packets */
        stp_input(c, p, n, ecn, now);
        if (l->closed || l->a == c) return;
    }
    if (l->a) stp_input(l->a, p, n, ecn, now);
}

static void drain(cx_stp *s, cx_ns now)
{
    struct stp_srv *v = s->srv;
    uint32_t got = 0;
    v->more = false;
    if (v->relay) {                             /* this port's relay queue (relay.c fills it) */
        for (; got < SRV_RX_PASS; got++) {
            cx_ip ip;
            uint16_t port;
            size_t n = 0;
            cx_err e = cx_j4t6_recv_from(v->relay, v->port, v->rx[0], sizeof v->rx[0], &n, &ip,
                                         &port, NULL);
            if (e == CX_E_TOO_LARGE) continue;
            if (e != CX_OK) return;
            datagram(s, &ip, port, v->rx[0], n, 0, now);   /* tunnelled: no IP ECN */
        }
        v->more = true;
        return;
    }
    while (got < SRV_RX_PASS) {
#if defined(__linux__)
        struct mmsghdr mh[SRV_RX_BATCH];
        struct iovec iov[SRV_RX_BATCH];
        struct sockaddr_storage from[SRV_RX_BATCH];
        union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } ctl[SRV_RX_BATCH];
        memset(mh, 0, sizeof mh);
        for (unsigned i = 0; i < SRV_RX_BATCH; i++) {
            iov[i].iov_base = v->rx[i];
            iov[i].iov_len = sizeof v->rx[i];
            mh[i].msg_hdr.msg_iov = &iov[i];
            mh[i].msg_hdr.msg_iovlen = 1;
            mh[i].msg_hdr.msg_name = &from[i];
            mh[i].msg_hdr.msg_namelen = sizeof from[i];
            mh[i].msg_hdr.msg_control = ctl[i].b;
            mh[i].msg_hdr.msg_controllen = sizeof ctl[i].b;
        }
        int r = recvmmsg(v->fd, mh, SRV_RX_BATCH, MSG_DONTWAIT, NULL);
        if (r < 0) {
            if (errno == EINTR) continue;
            return;                             /* EAGAIN: empty */
        }
        for (int i = 0; i < r; i++) {
            cx_ip ip;
            uint16_t port;
            if ((mh[i].msg_hdr.msg_flags & MSG_TRUNC) || !from_sa(&from[i], &ip, &port)) continue;
            datagram(s, &ip, port, v->rx[i], mh[i].msg_len, cmsg_ecn(&mh[i].msg_hdr), now);
        }
        got += (uint32_t)r;
        if ((unsigned)r < SRV_RX_BATCH) return;
#elif defined(_WIN32)
        struct sockaddr_storage from;
        int fl = sizeof from;
        int r = recvfrom((SOCKET)v->fd, (char *)v->rx[0], (int)sizeof v->rx[0], 0,
                         (struct sockaddr *)&from, &fl);
        if (r < 0) {
            int err = WSAGetLastError();
            if (err == WSAEMSGSIZE || err == WSAECONNRESET) { got++; continue; }  /* truncated / old ICMP */
            return;                             /* WSAEWOULDBLOCK: empty */
        }
        cx_ip ip;
        uint16_t port;
        if (from_sa(&from, &ip, &port)) datagram(s, &ip, port, v->rx[0], (size_t)r, 0, now);
        got++;
#else
        struct sockaddr_storage from;
        union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } ctl;
        struct iovec iov = { v->rx[0], sizeof v->rx[0] };
        struct msghdr mh;
        memset(&mh, 0, sizeof mh);
        mh.msg_name = &from;
        mh.msg_namelen = sizeof from;
        mh.msg_iov = &iov;
        mh.msg_iovlen = 1;
        mh.msg_control = ctl.b;
        mh.msg_controllen = sizeof ctl.b;
        ssize_t r = recvmsg(v->fd, &mh, MSG_DONTWAIT);
        if (r < 0) {
            if (errno == EINTR) continue;
            return;
        }
        cx_ip ip;
        uint16_t port;
        if (from_sa(&from, &ip, &port)) datagram(s, &ip, port, v->rx[0], (size_t)r, cmsg_ecn(&mh), now);
        got++;
#endif
    }
    v->more = true;                             /* resume next pass, after serving */
}

/* ------------------------------------------------------------------- pump */

static void refresh(struct stp_srv *v, stp_link *l, cx_ns now)
{
    if (l->closed) {
        heap_remove(v, l);
        if (!l->dead) { l->dead = true; l->mnext = v->dead; v->dead = l; }
        return;
    }
    cx_ns d = STP_NEVER;
    if (l->a) d = stp_assoc_deadline(l->a);
    if (l->cand) {
        cx_ns c = stp_assoc_deadline(l->cand);
        if (c < d) d = c;
    }
    if (d != STP_NEVER && d > now + SRV_SLOW) {        /* the 1 s slow lane */
        cx_ns up = (d + SRV_SLOW - 1) / SRV_SLOW * SRV_SLOW;
        if (up > d) { d = up; v->st.idle_ticks++; }
    }
    if (!heap_set(v, l, d)) stp_srv_mark(l);    /* retried next pass */
}

/* Serve every marked peer once, then refresh exactly those deadlines. */
/* ------------------------------------------------------------ pool window */

static void pool_join(struct stp_srv *v, stp_link *l)
{
    if (l->pidx || l->closed || !l->a) return;
    if (v->pool_n == v->pool_cap) {
        uint32_t cap = v->pool_cap ? v->pool_cap * 2 : 16;
        stp_link **p = realloc(v->pool, cap * sizeof *p);
        if (!p) return;
        v->pool = p;
        pw_view *w = realloc(v->views, cap * sizeof *w);
        if (!w) return;
        v->views = w;
        v->pool_cap = cap;
    }
    v->pool[v->pool_n++] = l;
    l->pidx = v->pool_n;
    l->pool_acked_prev = 0;
}

static void pool_leave(struct stp_srv *v, stp_link *l)
{
    if (!l->pidx) return;
    uint32_t i = l->pidx - 1;
    stp_link *last = v->pool[--v->pool_n];
    v->pool[i] = last;
    last->pidx = i + 1;
    l->pidx = 0;
    if (l->a) {
        if (l->a->txs) { tx_cc_pool_pass(l->a, NULL, false, 0); l->a->txs->cc.out_total = NULL; }
    }
}

static bool pool_eligible(const stp_link *l)
{
    return !l->closed && l->a && l->a->state == STP_A_CONNECTED && l->a->txs;
}

/* A connected peer with data enters the pool: data to send or in flight, or
 * an ACK owed for received data. */
static void pool_consider(struct stp_srv *v, stp_link *l)
{
    if (l->pidx || !pool_eligible(l)) return;
    stp_assoc *a = l->a;
    if (tx_cc_data_active(a) || stp_ack_deadline(a) != STP_NEVER) pool_join(v, l);
}

/* Once per pass, before serving (Rust stp.rs ~10448-10517): the pooled
 * predicate, the dissolve handoff, the views, the window's budget, the gate's
 * pass start, the pump-wide outgoing total, and each member's gate. */
static void pool_pass(cx_stp *s, struct stp_srv *v, cx_ns now)
{
    uint64_t oc = atomic_load_explicit(&s->rl_out_conn, memory_order_relaxed);
    for (stp_link *l = v->marks; l; l = l->mnext) pool_consider(v, l);
    for (uint32_t i = 0; i < v->pool_n;) {
        stp_link *l = v->pool[i];
        if (!pool_eligible(l)) pool_leave(v, l);
        else i++;
    }
    uint32_t n = v->pool_n, nactive = 0, waiting = 0;
    if (n > s->oconns_cap) {
        cc_out_conn *o = realloc(s->oconns, v->pool_cap * sizeof *o);
        if (!o) return;
        s->oconns = o;
        s->oconns_cap = v->pool_cap;
    }
    bool live = false;
    for (uint32_t i = 0; i < n; i++) {
        stp_link *l = v->pool[i];
        stp_assoc *a = l->a;
        pw_view *w = &v->views[i];
        stp_tx_pool_view(a, l->id, w);
        if (w->active) nactive++;
        if (stp_tx_has_data(a)) waiting++;
        if (w->acked_bytes > l->pool_acked_prev) v->acked_total += w->acked_bytes - l->pool_acked_prev;
        l->pool_acked_prev = w->acked_bytes;
        live |= w->active || w->inflight_pkts;
        if (a->out_max_pps != oc) tx_cc_set_max_pps(a, oc);
        s->oconns[i].share = &a->txs->cc.s.out_share;
        s->oconns[i].seq = a->next_ctr[STP_DATA];
        s->oconns[i].outage = a->outage;
    }
    if (live) v->pool_quiet = now;
    bool pooled = nactive >= 2;
    if (v->pooled && !pooled) {                 /* the survivor starts at the pool's rate */
        uint64_t e;
        if (pw_handoff_pps(&v->pw, &e))
            for (uint32_t i = 0; i < n; i++)
                if (v->views[i].active) tx_cc_pool_handoff(v->pool[i]->a, e, now);
    }
    v->pooled = pooled;
    /* The window is idle without live members: its pass only ages state,
     * skipped after 2 s of quiet so idle peers cost nothing. */
    v->gate.has_budget = false;
    if (n && (uint64_t)(now - v->pool_quiet) < 2000000000ull) {
        int64_t budget;
        v->gate.has_budget = pw_pass(&v->pw, (uint64_t)now, v->views, n, v->acked_total, v->gate.refusals, &budget);
        if (v->gate.has_budget) v->gate.budget = budget;
    }
    cc_gate_pass_start(&v->gate, v->gate.has_budget ? waiting : 0);
    /* the pump-wide total also covers this cx_stp's initiated links */
    uint32_t m = stp_rate_links(s, n);
    cc_out_total_update(&s->out_total, atomic_load_explicit(&s->rl_out_total, memory_order_relaxed),
                        (uint64_t)now, s->oconns, n + m);
    bool has_floor = false;
    uint64_t floor = 0;
    if (v->gate.has_budget) has_floor = pw_floor_pps(&v->pw, &floor);
    for (uint32_t i = 0; i < n; i++) {
        stp_assoc *a = v->pool[i]->a;
        a->txs->cc.out_total = &s->out_total;
        tx_cc_pool_pass(a, &v->gate, has_floor, floor);
    }
}

/* With the gate each pass starts after the peer that took the last gated
 * packet (Rust send_keys rotation): pool members in rotated pool order
 * first, the rest after. */
static uint32_t pool_rank(const struct stp_srv *v, const stp_link *l, uint32_t start)
{
    if (!l->pidx) return UINT32_MAX;
    return (l->pidx - 1 + v->pool_n - start) % v->pool_n;
}

static void pool_order(struct stp_srv *v, stp_link **w, uint32_t n)
{
    if (!v->gate.has_budget || !v->pool_n) return;
    uint32_t start = 0;
    if (v->gate_has_last) {
        stp_link *g = stp_srv_find_v(v, v->gate_last);
        if (g && g->pidx) start = g->pidx % v->pool_n;
    }
    for (uint32_t i = 1; i < n; i++) {         /* insertion sort: few members */
        stp_link *x = w[i];
        uint32_t r = pool_rank(v, x, start), j = i;
        while (j && pool_rank(v, w[j - 1], start) > r) { w[j] = w[j - 1]; j--; }
        w[j] = x;
    }
}

static void serve_marked(cx_stp *s, cx_ns now, bool serve)
{
    struct stp_srv *v = s->srv;
    uint32_t n = 0;
    for (stp_link *l = v->marks; l; l = l->mnext) n++;
    if (n > v->work_cap) {
        uint32_t cap = n < 64 ? 64 : n * 2;
        stp_link **w = realloc(v->work, cap * sizeof *w);
        if (!w) return;                         /* stay marked: next pass */
        v->work = w;
        v->work_cap = cap;
    }
    n = 0;
    for (stp_link *l = v->marks; l; l = l->mnext) v->work[n++] = l;
    for (uint32_t i = 0; i < n; i++) v->work[i]->marked = false;
    v->marks = NULL;
    if (serve) {
        pool_order(v, v->work, n);
        for (uint32_t i = 0; i < n; i++) {
            stp_link *l = v->work[i];
            if (l->closed) continue;
            if (l->cand) stp_service(l->cand, now);
            if (l->closed || !l->a) continue;
            int64_t before = v->gate.budget;
            bool spin = s->spin;
            s->spin = false;
            stp_service(l->a, now);
            l->spin = s->spin;
            s->spin |= spin;
            if (v->gate.has_budget && v->gate.budget < before) { v->gate_last = l->id; v->gate_has_last = true; }
            pool_consider(v, l);
        }
    }
    for (uint32_t i = 0; i < n; i++) {
        stp_link *l = v->work[i];
        if (l->marked) continue;                /* marked again: refreshed at its turn */
        refresh(v, l, now);
    }
}

void stp_srv_poll(cx_stp *s, cx_ns now)
{
    struct stp_srv *v = s->srv;
    v->st.passes++;
    drain(s, now);                              /* input marks its peers */
    while (v->heap_n && v->heap[0]->dl <= now) {
        stp_link *l = v->heap[0];
        heap_remove(v, l);
        stp_srv_mark(l);
    }
    pool_pass(s, v, now);
    serve_marked(s, now, true);                 /* data first ... */
    hello_service(s, now);                      /* ... then handshakes */
    pq_poll(s, now);                            /* KeyFetch flights, pqIK3 ClientHellos */
    /* New peers and peers touched by callbacks: deadlines only (a peer
     * still marked after this runs first next pass, next_deadline 0). */
    serve_marked(s, now, false);
    /* A peer whose service asked to spin (data waits, cwnd open, pacing
     * slot under STP_SPIN_NS away) sets s->spin for the pass right after
     * only: that pass finds the slot not yet due in the heap, serves
     * nobody and would sleep to it -- a timed wait overshoots so short a
     * wait many times over, so the peer got one pacing grant per ~1 ms.
     * Keep polling while that peer's slot is the earliest deadline and
     * still that near, as the client pump does by serving its links every
     * pass (Rust stp.rs pump: a sending connection never waits for the
     * socket, only ACTIVE_RETRY_NS). */
    if (v->heap_n && v->heap[0]->spin && v->heap[0]->dl < now + STP_SPIN_NS) s->spin = true;
}

cx_ns stp_srv_deadline(const cx_stp *s)
{
    const struct stp_srv *v = s->srv;
    if (v->marks || v->bl_n || v->rd.has || v->more) return 0;
    cx_ns d = v->heap_n ? v->heap[0]->dl : STP_NEVER;
    cx_ns q = pq_deadline(v);
    return q < d ? q : d;
}

size_t stp_srv_pollfds(cx_stp *s, struct pollfd *fds, size_t cap)
{
    if (!cap || s->srv->fd < 0) return 0;       /* a relay listener polls the relay's fd */
    fds[0].fd = s->srv->fd;
    fds[0].events = s->rx_hold_until ? 0 : POLLIN;   /* receive hold (rxmod.c): not watched */
    fds[0].revents = 0;
    return 1;
}

void stp_srv_send_ready(cx_stp *s, cx_ns now)
{
    (void)s; (void)now;                         /* refused sends count as lost; CC recovers */
}

/* ---------------------------------------------------------------- freeing */

static void unlink_peer(struct stp_srv *v, stp_link *l)
{
    stp_link **pp = &v->by_addr[addr_hash(&l->peer_ip, l->peer_port)];
    while (*pp && *pp != l) pp = &(*pp)->hnext;
    if (*pp) *pp = l->hnext;
    pp = &v->by_id[l->id & (SRV_BUCKETS - 1)];
    while (*pp && *pp != l) pp = &(*pp)->inext;
    if (*pp) *pp = l->inext;
    heap_remove(v, l);
    pool_leave(v, l);
    v->npeers--;
}

void stp_srv_sweep(cx_stp *s)
{
    struct stp_srv *v = s->srv;
    while (v->dead) {
        stp_link *l = v->dead;
        v->dead = l->mnext;
        unlink_peer(v, l);
        cx_wipe(l, sizeof *l);
        free(l);
    }
}

void stp_srv_close_all(cx_stp *s)
{
    struct stp_srv *v = s->srv;
    for (uint32_t b = 0; b < SRV_BUCKETS; b++)
        for (stp_link *l = v->by_id[b]; l; l = l->inext) {
            if (l->a) stp_zombify(l->a);
            if (l->cand) stp_zombify(l->cand);
            l->closed = true;
        }
}

void stp_srv_destroy(cx_stp *s)
{
    struct stp_srv *v = s->srv;
    for (uint32_t b = 0; b < SRV_BUCKETS; b++) {
        stp_link *l = v->by_id[b];
        while (l) {
            stp_link *nx = l->inext;
            cx_wipe(l, sizeof *l);
            free(l);
            l = nx;
        }
    }
    if (v->fd >= 0) srv_close(v->fd);
    if (v->relay && s->relay == v->relay) cx_j4t6_unbind(v->relay, v->port);
    free(v->heap);
    free(v->work);
    free(v->pool);
    free(v->views);
    pw_free(&v->pw);
    free(v->bl);
    free(v->rx);
    pq_destroy(v);
    cx_wipe(v, sizeof *v);
    free(v);
    s->srv = NULL;
}

void cx_stp_server_rate_limits(cx_stp *s, uint64_t out_total_pps, uint64_t out_per_connection_pps)
{
    if (!s) return;                             /* members pick it up next pass */
    atomic_store_explicit(&s->rl_out_total, out_total_pps, memory_order_relaxed);
    atomic_store_explicit(&s->rl_out_conn, out_per_connection_pps, memory_order_relaxed);
}
