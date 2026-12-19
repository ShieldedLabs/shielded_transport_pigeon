/* posix.c — the OS layer shared by the Linux host, Android and Apple
 * (cx_platform.h, plus the time and logging parts of cx_base.h): clock, log,
 * UDP sockets, route probe, eventfd wakers, private files, the platform
 * singleton. Apple (macOS, iOS) differences are under __APPLE__: a pipe
 * waker, a sendmsg/recv loop instead of sendmmsg/recvmmsg, IP(V6)_DONTFRAG
 * for path-size discovery, renamex_np(RENAME_EXCL), os_log on iOS. */
#define _GNU_SOURCE
#if defined(__APPLE__)
#define __APPLE_USE_RFC_3542 1  /* IPV6_DONTFRAG */
#define _DARWIN_C_SOURCE 1      /* BSD names even under -D_POSIX_C_SOURCE */
#endif
#include "cx_platform.h"
#include "cx_netwatch.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <sys/uio.h>
#if TARGET_OS_IPHONE
#include <os/log.h>
#endif
#else
#include <sys/eventfd.h>
#include <sys/syscall.h>
#endif
#ifdef __ANDROID__
#include <android/log.h>
#endif

/* iOS logs like Android: everything down to debug, to the unified log. */
#if defined(__ANDROID__) || (defined(__APPLE__) && TARGET_OS_IPHONE)
#define CX_LOG_DEVICE 1
#endif

/* ================================================================ time */

typedef struct clock_hook {
    cx_ns (*fn)(void *);
    void *ctx;
} clock_hook;
static clock_hook *_Atomic g_clock;     /* NULL = real clock */

cx_ns cx_now(void)
{
    clock_hook *h = atomic_load_explicit(&g_clock, memory_order_acquire);
    if (h)
        return h->fn(h->ctx);
    struct timespec ts;
#if defined(__APPLE__)
    /* Darwin's CLOCK_MONOTONIC keeps counting in sleep, like BOOTTIME. */
    clock_gettime(CLOCK_MONOTONIC, &ts);
#else
    clock_gettime(CLOCK_BOOTTIME, &ts);
#endif
    return (cx_ns)ts.tv_sec * 1000000000ull + (cx_ns)ts.tv_nsec;
}

void cx_set_clock(cx_ns (*fn)(void *), void *ctx)
{
    /* Test hook. A slot is never rewritten (a concurrent cx_now may still be
     * reading the previous one), so the number of installs is bounded. */
    static clock_hook slots[64];
    static atomic_uint used;
    clock_hook *h = NULL;
    if (fn) {
        unsigned i = atomic_fetch_add(&used, 1);
        if (i >= sizeof slots / sizeof *slots) {
            CX_ERROR("time", "cx_set_clock: more than 64 clock hooks installed");
            abort();
        }
        h = &slots[i];
        h->fn = fn;
        h->ctx = ctx;
    }
    atomic_store_explicit(&g_clock, h, memory_order_release);
}

/* ================================================================ logging */

static int log_min_level(void)
{
    static atomic_int lv = -1;
    int v = atomic_load_explicit(&lv, memory_order_relaxed);
    if (v >= 0)
        return v;
    v = CX_LOG_INFO;
#ifndef CX_LOG_DEVICE
    const char *e = getenv("CX_LOG");
    if (e) {
        if (!strcmp(e, "debug")) v = CX_LOG_DEBUG;
        else if (!strcmp(e, "info")) v = CX_LOG_INFO;
        else if (!strcmp(e, "warn")) v = CX_LOG_WARN;
        else if (!strcmp(e, "error")) v = CX_LOG_ERROR;
        else if (!strcmp(e, "none")) v = CX_LOG_ERROR + 1;
    }
#else
    v = CX_LOG_DEBUG;
#endif
    atomic_store_explicit(&lv, v, memory_order_relaxed);
    return v;
}

#if defined(__APPLE__) && defined(CX_LOG_DEVICE)
static os_log_t g_os_log;
static void os_log_init(void)
{
    g_os_log = os_log_create("computer.serenum.cursus", "core");
}
#endif

void cx_log(cx_log_level lv, const char *module, const char *fmt, ...)
{
    if ((int)lv < log_min_level())
        return;
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
#ifdef __ANDROID__
    static const int prio[] = { ANDROID_LOG_DEBUG, ANDROID_LOG_INFO, ANDROID_LOG_WARN, ANDROID_LOG_ERROR };
    __android_log_print((unsigned)lv < 4 ? prio[lv] : ANDROID_LOG_INFO, "cursus", "%s: %s",
                        module ? module : "-", msg);
#elif defined(CX_LOG_DEVICE)
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, os_log_init);
    static const os_log_type_t type[] = { OS_LOG_TYPE_DEBUG, OS_LOG_TYPE_INFO, OS_LOG_TYPE_DEFAULT, OS_LOG_TYPE_ERROR };
    os_log_with_type(g_os_log, (unsigned)lv < 4 ? type[lv] : OS_LOG_TYPE_DEFAULT, "%{public}s: %{public}s",
                     module ? module : "-", msg);
#else
    static const char *const names[] = { "D", "I", "W", "E" };
    fprintf(stderr, "%s %s: %s\n", (unsigned)lv < 4 ? names[lv] : "?", module ? module : "-", msg);
#endif
}

/* ================================================================ addresses */

static socklen_t to_sockaddr(const cx_ip *ip, uint16_t port, struct sockaddr_storage *ss, int *family)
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

/* Opens a non-blocking UDP socket connected to peer:port. v6 sockets are
 * IPV6_V6ONLY (never dual-stack, spec L880). */
static cx_err udp_socket_connected(const cx_ip *peer, uint16_t port, int *fd_out)
{
    struct sockaddr_storage ss;
    int family;
    socklen_t sl = to_sockaddr(peer, port, &ss, &family);
#if defined(__APPLE__)
    int fd = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0)
        return errno == ENOMEM || errno == ENOBUFS ? CX_E_NOMEM : CX_E_IO;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    int nosig = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof nosig);
#else
    int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0)
        return errno == ENOMEM || errno == ENOBUFS ? CX_E_NOMEM : CX_E_IO;
#endif
    if (family == AF_INET6) {
        int one = 1;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    }
    if (connect(fd, (struct sockaddr *)&ss, sl) != 0) {
        int er = errno;
        close(fd);
        errno = er;
        return CX_E_IO;
    }
    *fd_out = fd;
    return CX_OK;
}

cx_err cx_route_lookup(const cx_ip *peer, uint16_t port, cx_ip *src)
{
    int fd;
    errno = 0;
    cx_err e = udp_socket_connected(peer, port ? port : 9, &fd);
    if (e)
        return e == CX_E_IO && (errno == ENETUNREACH || errno == EHOSTUNREACH ||
                                errno == EADDRNOTAVAIL) ? CX_E_NOTFOUND : e;
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    cx_ip ip;
    bool ok = getsockname(fd, (struct sockaddr *)&ss, &sl) == 0 && from_sockaddr(&ss, &ip, NULL);
    close(fd);
    if (!ok)
        return CX_E_IO;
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
#if (defined(__linux__) && !defined(__ANDROID__)) || (defined(__APPLE__) && !TARGET_OS_IPHONE)
    /* Desktop: the netwatch address table also knows tentative and
     * duplicate (DAD-failed) addresses, which getifaddrs does not (Rust
     * check_path: ADDRESS_TENTATIVE | DUPLICATED | INTERFACE_DOWN). */
    cx_nw_addr *t = cap ? malloc(cap * sizeof *t) : NULL;
    size_t m = 0;
    if (t && cx_netwatch_addrs(t, cap, &m) == CX_OK) {
        *n = m < cap ? m : cap;
        for (size_t i = 0; i < *n; i++) {
            out[i].ip = t[i].ip;
            out[i].ifindex = t[i].ifindex;
            out[i].usable = !(t[i].flags & CX_ADDR_UNUSABLE);
        }
        free(t);
        return CX_OK;
    }
    free(t);
#endif
    struct ifaddrs *ifap = NULL;
    *n = 0;
    if (getifaddrs(&ifap) != 0)
        return CX_E_IO;
    for (struct ifaddrs *i = ifap; i && *n < cap; i = i->ifa_next) {
        if (!i->ifa_addr || (i->ifa_addr->sa_family != AF_INET && i->ifa_addr->sa_family != AF_INET6))
            continue;
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof ss);
        memcpy(&ss, i->ifa_addr, i->ifa_addr->sa_family == AF_INET ? sizeof(struct sockaddr_in)
                                                                    : sizeof(struct sockaddr_in6));
        cx_local_addr *a = &out[*n];
        if (!from_sockaddr(&ss, &a->ip, NULL))
            continue;
        a->ifindex = i->ifa_name ? if_nametoindex(i->ifa_name) : 0;
        a->usable = (i->ifa_flags & IFF_UP) && (i->ifa_flags & IFF_RUNNING);
        (*n)++;
    }
    freeifaddrs(ifap);
    return CX_OK;
}

static _Atomic uint64_t udp_source_failures;
uint64_t cx_udp_source_failures(void) { return atomic_load(&udp_source_failures); }

/* ================================================================ UDP */

/* Socket buffers, as stp_rust's native_sockets: 16 MiB each way. The
 * default (~208 KiB on Linux) overflows under loopback and LAN bursts, and
 * the congestion controller reads those kernel drops as network loss.
 * Linux: SO_*BUFFORCE first (ignores net.core.[rw]mem_max; needs
 * CAP_NET_ADMIN), then the plain option, which the kernel caps at the
 * sysctl. Elsewhere (Darwin, BSD) a size above kern.ipc.maxsockbuf is
 * refused outright, so halve from 16 MiB until one is accepted. A failure
 * or shortfall is not an error; it is reported once per process, as Rust
 * reports it (Rust on every socket; a phone opens many). */
#define UDP_SOCKBUF (16 << 20)

static void udp_sockbuf(int fd, int opt, int force, const char *name)
{
    static _Atomic int warned;
    int want = UDP_SOCKBUF;
#if defined(SO_RCVBUFFORCE)
    if (setsockopt(fd, SOL_SOCKET, force, &want, sizeof want) != 0 &&
        setsockopt(fd, SOL_SOCKET, opt, &want, sizeof want) != 0) {
        if (!atomic_exchange(&warned, 1))
            CX_WARN("udp", "%s %d failed (errno %d)", name, want, errno);
        return;
    }
    int got = 0;
    socklen_t gl = sizeof got;
    /* Linux reports twice the set value (bookkeeping overhead) */
    if (getsockopt(fd, SOL_SOCKET, opt, &got, &gl) == 0 && got < want &&
        !atomic_exchange(&warned, 1))
        CX_WARN("udp", "%s is %d bytes, wanted %d (raise net.core.%s_max)",
                name, got, want, opt == SO_RCVBUF ? "rmem" : "wmem");
#else
    (void)force;
    for (int b = want; b >= 64 << 10; b /= 2)
        if (setsockopt(fd, SOL_SOCKET, opt, &b, sizeof b) == 0)
            return;
    if (!atomic_exchange(&warned, 1))
        CX_WARN("udp", "%s: no size from %d down to 64 KiB accepted (errno %d)",
                name, want, errno);
#endif
}

void cx_udp_sockbufs(intptr_t fd)
{
#if defined(SO_RCVBUFFORCE)
    udp_sockbuf((int)fd, SO_RCVBUF, SO_RCVBUFFORCE, "SO_RCVBUF");
    udp_sockbuf((int)fd, SO_SNDBUF, SO_SNDBUFFORCE, "SO_SNDBUF");
#else
    udp_sockbuf((int)fd, SO_RCVBUF, 0, "SO_RCVBUF");
    udp_sockbuf((int)fd, SO_SNDBUF, 0, "SO_SNDBUF");
#endif
}

/* UDP_GRO lets the kernel hand over a run of equal-sized datagrams of one
 * flow as one buffer (one stack traversal and one wakeup for many
 * packets); a slot holds one such run, at most 64 KiB. Each datagram is
 * still returned on its own, so callers see no difference. The 1 MiB of
 * slots is one lazily-backed allocation: without GRO only the first page
 * or three of each slot is ever touched. */
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#define UDP_SLOTS 16
#define UDP_SLOT_BYTES 65536

struct cx_udp {
    int fd;
    bool v6;                    /* AF_INET6 (else AF_INET) */
    uint8_t tc;                 /* the socket's traffic class (0: ECN off) */
    /* recvmmsg batch: slots [next, have) are pending; slot next is
     * consumed from byte off in datagrams of seg bytes (0: one datagram) */
    unsigned next, have;
    size_t off;
    uint8_t *slots;             /* UDP_SLOTS * UDP_SLOT_BYTES, allocated on first recv */
    size_t lens[UDP_SLOTS];
    uint16_t seg[UDP_SLOTS];
    uint8_t ecn[UDP_SLOTS];     /* each slot's ECN bits (a GRO run shares its TOS) */
};

cx_err cx_udp_open(const cx_ip *peer, uint16_t port, cx_udp **out)
{
    cx_udp *u = calloc(1, sizeof *u);
    if (!u)
        return CX_E_NOMEM;
    int fd;
    cx_err e = udp_socket_connected(peer, port, &fd);
    if (e) {
        free(u);
        return e;
    }
    cx_udp_sockbufs(fd);
#if defined(__APPLE__)
    /* Darwin: DF without the kernel's own path-MTU clamp; a datagram over
     * the interface MTU fails with EMSGSIZE (-> CX_E_TOO_LARGE). */
    int df = 1;
    if (cx_ip_is_v4mapped(peer))
        setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &df, sizeof df);
    else
        setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &df, sizeof df);
#else
    if (cx_ip_is_v4mapped(peer)) {
        int pmtu = IP_PMTUDISC_PROBE;
        setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu, sizeof pmtu);
    } else {
        int one = 1, pmtu = IPV6_PMTUDISC_PROBE;
        setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &one, sizeof one);
        setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &pmtu, sizeof pmtu);
    }
    int one = 1;
    setsockopt(fd, SOL_UDP, UDP_GRO, &one, sizeof one);  /* optional: older kernels refuse */
#endif
    u->fd = fd;
    u->v6 = !cx_ip_is_v4mapped(peer);
    *out = u;
    return CX_OK;
}

/* ECN (Rust native_sockets.rs: IP_RECVTOS / IPV6_RECVTCLASS on receive,
 * tclass_byte(dscp, ce) on send). The class is set on the socket, not per
 * datagram: every datagram but a CE-marked ACK goes ECT(0). */
static int set_tclass(const cx_udp *u, int tc)
{
    if (u->v6)
        return setsockopt(u->fd, IPPROTO_IPV6, IPV6_TCLASS, &tc, sizeof tc);
    return setsockopt(u->fd, IPPROTO_IP, IP_TOS, &tc, sizeof tc);
}

bool cx_udp_ecn(cx_udp *u)
{
    int one = 1, r;
    if (set_tclass(u, 0x02) == 0)
        u->tc = 0x02;
    if (u->v6) {
#ifdef IPV6_RECVTCLASS
        r = setsockopt(u->fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof one);
#else
        r = -1;
#endif
    } else {
#ifdef IP_RECVTOS
        r = setsockopt(u->fd, IPPROTO_IP, IP_RECVTOS, &one, sizeof one);
#else
        r = -1;
#endif
    }
    return r == 0;
}

cx_err cx_udp_send_tc(cx_udp *u, const uint8_t *p, size_t n, uint8_t tc)
{
    if (tc == u->tc || set_tclass(u, tc) != 0)
        return cx_udp_send(u, p, n);
    cx_err e = cx_udp_send(u, p, n);
    set_tclass(u, u->tc);
    return e;
}

/* The ECN bits of one received datagram's control data (Linux: IP_TOS u8,
 * Darwin: IP_RECVTOS u8; both: IPV6_TCLASS int); 0 when absent. */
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

int cx_udp_fd(const cx_udp *u)
{
    return u->fd;
}

static cx_err send_errno(int err)
{
    switch (err) {
    case EADDRNOTAVAIL:                 /* the pinned source is gone (v7 netwatch) */
        atomic_fetch_add(&udp_source_failures, 1);
        return CX_E_IO;
    case EAGAIN:
#if EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK:
#endif
    case ENOBUFS:
        return CX_E_AGAIN;
    case EMSGSIZE:
        return CX_E_TOO_LARGE;
    case ENOMEM:
        return CX_E_NOMEM;
    default:
        return CX_E_IO;
    }
}

cx_err cx_udp_send(cx_udp *u, const uint8_t *p, size_t n)
{
    for (;;) {
        ssize_t r = send(u->fd, p, n, 0);
        if (r >= 0)
            return CX_OK;
        if (errno != EINTR)
            return send_errno(errno);
    }
}

#if defined(__APPLE__)
/* No sendmmsg on Darwin: one send per datagram, stopping at the first
 * failure (its error is the result, as on Linux). */
cx_err cx_udp_send_batch(cx_udp *u, const uint8_t *const *pkts, const size_t *lens, size_t count, size_t *sent)
{
    size_t done = 0;
    cx_err e = CX_OK;
    while (done < count && (e = cx_udp_send(u, pkts[done], lens[done])) == CX_OK)
        done++;
    *sent = done;
    return e;
}
#else
cx_err cx_udp_send_batch(cx_udp *u, const uint8_t *const *pkts, const size_t *lens, size_t count, size_t *sent)
{
    enum { BATCH = 64 };
    struct mmsghdr mh[BATCH];
    struct iovec iov[BATCH];
    size_t done = 0;
    cx_err e = CX_OK;
    while (done < count) {
        unsigned k = count - done < BATCH ? (unsigned)(count - done) : BATCH;
        memset(mh, 0, sizeof(mh[0]) * k);
        for (unsigned i = 0; i < k; i++) {
            iov[i].iov_base = (void *)pkts[done + i];
            iov[i].iov_len = lens[done + i];
            mh[i].msg_hdr.msg_iov = &iov[i];
            mh[i].msg_hdr.msg_iovlen = 1;
        }
        int r = sendmmsg(u->fd, mh, k, 0);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            e = send_errno(errno);
            break;
        }
        done += (size_t)r;
        if ((unsigned)r < k) {
            /* Partial: the next one would fail; report its error. */
            e = cx_udp_send(u, pkts[done], lens[done]);
            if (e)
                break;
            done++;
        }
    }
    *sent = done;
    return e;
}
#endif

#if defined(__APPLE__)
/* No recvmmsg on Darwin: one datagram per call, straight into buf (no
 * backlog in u, so the fd is the whole truth); a datagram longer than cap
 * is truncated to cap, as recv does. */
cx_err cx_udp_recv_ecn(cx_udp *u, uint8_t *buf, size_t cap, size_t *n, uint8_t *ecn)
{
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } ctl;
    struct iovec iov = { buf, cap };
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = ctl.b;
    m.msg_controllen = sizeof ctl.b;
    ssize_t r;
    do
        r = recvmsg(u->fd, &m, MSG_DONTWAIT);
    while (r < 0 && errno == EINTR);
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return CX_E_AGAIN;
        return errno == ENOMEM ? CX_E_NOMEM : CX_E_IO;   /* incl. ICMP ECONNREFUSED */
    }
    *n = (size_t)r < cap ? (size_t)r : cap;
    if (ecn)
        *ecn = cmsg_ecn(&m);
    return CX_OK;
}
#else
cx_err cx_udp_recv_ecn(cx_udp *u, uint8_t *buf, size_t cap, size_t *n, uint8_t *ecn)
{
    if (u->next == u->have) {
        if (!u->slots) {
            u->slots = malloc((size_t)UDP_SLOTS * UDP_SLOT_BYTES);
            if (!u->slots)
                return CX_E_NOMEM;
        }
        struct mmsghdr mh[UDP_SLOTS];
        struct iovec iov[UDP_SLOTS];
        union { struct cmsghdr h; char b[2 * CMSG_SPACE(sizeof(int))]; } ctl[UDP_SLOTS];
        memset(mh, 0, sizeof mh);
        for (unsigned i = 0; i < UDP_SLOTS; i++) {
            iov[i].iov_base = u->slots + (size_t)i * UDP_SLOT_BYTES;
            iov[i].iov_len = UDP_SLOT_BYTES;
            mh[i].msg_hdr.msg_iov = &iov[i];
            mh[i].msg_hdr.msg_iovlen = 1;
            mh[i].msg_hdr.msg_control = ctl[i].b;
            mh[i].msg_hdr.msg_controllen = sizeof ctl[i].b;
        }
        int r;
        do
            r = recvmmsg(u->fd, mh, UDP_SLOTS, MSG_DONTWAIT, NULL);
        while (r < 0 && errno == EINTR);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return CX_E_AGAIN;
            return errno == ENOMEM ? CX_E_NOMEM : CX_E_IO;   /* incl. ICMP ECONNREFUSED */
        }
        if (r == 0)
            return CX_E_AGAIN;
        for (int i = 0; i < r; i++) {
            u->lens[i] = mh[i].msg_len;
            u->seg[i] = 0;
            u->ecn[i] = cmsg_ecn(&mh[i].msg_hdr);
            for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh[i].msg_hdr); c; c = CMSG_NXTHDR(&mh[i].msg_hdr, c)) {
                if (c->cmsg_level == SOL_UDP && c->cmsg_type == UDP_GRO) {
                    int g;
                    memcpy(&g, CMSG_DATA(c), sizeof g);
                    if (g > 0 && (size_t)g < u->lens[i]) u->seg[i] = (uint16_t)g;
                }
            }
        }
        u->next = 0;
        u->off = 0;
        u->have = (unsigned)r;
    }
    unsigned i = u->next;
    size_t l = u->lens[i] - u->off;
    if (u->seg[i] && l > u->seg[i])
        l = u->seg[i];
    size_t at = u->off;
    u->off += l;
    if (!u->seg[i] || u->off >= u->lens[i]) {
        u->next++;
        u->off = 0;
    }
    if (l > cap)
        l = cap;
    memcpy(buf, u->slots + (size_t)i * UDP_SLOT_BYTES + at, l);
    *n = l;
    if (ecn)
        *ecn = u->ecn[i];
    return CX_OK;
}
#endif

cx_err cx_udp_recv(cx_udp *u, uint8_t *buf, size_t cap, size_t *n)
{
    return cx_udp_recv_ecn(u, buf, cap, n, NULL);
}

cx_err cx_udp_local(cx_udp *u, cx_ip *ip, uint16_t *port)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    cx_ip a;
    uint16_t p;
    if (getsockname(u->fd, (struct sockaddr *)&ss, &sl) != 0 || !from_sockaddr(&ss, &a, &p))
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
    close(u->fd);
    free(u->slots);
    free(u);
}

/* ================================================================ source pinning */

/* An unconnected UDP socket that pins each datagram's source (V7-8, Rust
 * native_sockets.rs setup_and_bind_udp_socket / send_to_from /
 * recv_from_to, commits 7ff1559 + 482f160). Bound to [::]:port with
 * IPV6_V6ONLY off (dual-stack: IPv4 peers are IPv4-mapped) and
 * IPV6_RECVPKTINFO, so every arrival says which local address and
 * interface it came in on; a reply is sent from that address with
 * IPV6_PKTINFO (IPv6 peer) or IP_PKTINFO's ipi_spec_dst (IPv4-mapped
 * peer). Linux and Darwin share this code. Batching (GRO/recvmmsg) is not
 * used here; cx_udp_recv/_send/_send_batch also work on this socket, they
 * just do not pin. */
#if defined(__APPLE__) && !defined(IPV6_RECVPKTINFO)
#define IPV6_RECVPKTINFO 61
#endif

cx_err cx_udp_bind(uint16_t port, cx_udp **out)
{
    cx_udp *u = calloc(1, sizeof *u);
    if (!u)
        return CX_E_NOMEM;
    int fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        free(u);
        return errno == ENOMEM || errno == ENOBUFS ? CX_E_NOMEM : CX_E_IO;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    int zero = 0, one = 1;
#if defined(__APPLE__)
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(port);
    if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero) != 0 ||
        setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one) != 0 ||
        bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        int er = errno;
        close(fd);
        free(u);
        errno = er;
        return CX_E_IO;                 /* errno kept: EADDRINUSE etc. */
    }
    setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &one, sizeof one);
#if !defined(__APPLE__)
    int pmtu = IPV6_PMTUDISC_PROBE, pmtu4 = IP_PMTUDISC_PROBE;
    setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &pmtu, sizeof pmtu);
    setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &pmtu4, sizeof pmtu4);  /* v4-mapped traffic */
#endif
    cx_udp_sockbufs(fd);
    u->fd = fd;
    *out = u;
    return CX_OK;
}

static void sa6_from_ip(struct sockaddr_in6 *s6, const cx_ip *ip, uint16_t port, uint32_t scope)
{
    memset(s6, 0, sizeof *s6);
#if defined(__APPLE__)
    s6->sin6_len = sizeof *s6;
#endif
    s6->sin6_family = AF_INET6;
    s6->sin6_port = htons(port);
    memcpy(&s6->sin6_addr, ip->a, 16);
    if (ip->a[0] == 0xfe && (ip->a[1] & 0xc0) == 0x80) s6->sin6_scope_id = scope;
}

/* Is src no longer an address of this host? (bind -> EADDRNOTAVAIL) */
static bool source_gone(const cx_ip *src)
{
    struct sockaddr_storage ss;
    int family;
    socklen_t sl = to_sockaddr(src, 0, &ss, &family);
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0)
        return false;
#ifdef IP_FREEBIND
    int zero = 0;
    setsockopt(fd, IPPROTO_IP, IP_FREEBIND, &zero, sizeof zero);
#endif
    bool gone = bind(fd, (struct sockaddr *)&ss, sl) != 0 && errno == EADDRNOTAVAIL;
    close(fd);
    return gone;
}

cx_err cx_udp_send_from(cx_udp *u, const uint8_t *p, size_t n, const cx_ip *peer, uint16_t port,
                        const cx_ip *src, uint32_t ifindex)
{
    struct sockaddr_in6 to;
    sa6_from_ip(&to, peer, port, ifindex);
    struct iovec iov = { (void *)p, n };
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_name = &to;
    mh.msg_namelen = sizeof to;
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(struct in6_pktinfo))]; } ctl;
    memset(&ctl, 0, sizeof ctl);
    bool v4 = cx_ip_is_v4mapped(peer);
    if (src && cx_ip_is_v4mapped(src) == v4) {
        mh.msg_control = ctl.b;
        struct cmsghdr *c = &ctl.h;
        if (v4) {
            struct in_pktinfo pi;
            memset(&pi, 0, sizeof pi);
            memcpy(&pi.ipi_spec_dst, src->a + 12, 4);   /* the source */
            /* the interface only for a link-local source (169.254/16), else the route decides */
            if (src->a[12] == 169 && src->a[13] == 254) pi.ipi_ifindex = (int)ifindex;
            c->cmsg_level = IPPROTO_IP;
            c->cmsg_type = IP_PKTINFO;
            c->cmsg_len = CMSG_LEN(sizeof pi);
            memcpy(CMSG_DATA(c), &pi, sizeof pi);
            mh.msg_controllen = CMSG_SPACE(sizeof pi);
        } else {
            struct in6_pktinfo pi;
            memset(&pi, 0, sizeof pi);
            memcpy(&pi.ipi6_addr, src->a, 16);
            /* the interface only pins a link-local source (its scope) */
            if (src->a[0] == 0xfe && (src->a[1] & 0xc0) == 0x80) pi.ipi6_ifindex = ifindex;
            c->cmsg_level = IPPROTO_IPV6;
            c->cmsg_type = IPV6_PKTINFO;
            c->cmsg_len = CMSG_LEN(sizeof pi);
            memcpy(CMSG_DATA(c), &pi, sizeof pi);
            mh.msg_controllen = CMSG_SPACE(sizeof pi);
        }
    }
    for (;;) {
        if (sendmsg(u->fd, &mh, 0) >= 0)
            return CX_OK;
        int er = errno;
        if (er == EINTR)
            continue;
        if (mh.msg_control && er != EAGAIN && er != EWOULDBLOCK && er != ENOBUFS && er != EMSGSIZE &&
            er != EADDRNOTAVAIL && source_gone(src)) {
            /* A pinned source no longer assigned: Linux answers EINVAL or
             * (v4-mapped on a dual-stack socket) ENETUNREACH, not
             * EADDRNOTAVAIL. A bind probe tells it from a real error. */
            atomic_fetch_add(&udp_source_failures, 1);
            return CX_E_IO;
        }
        return send_errno(er);
    }
}

cx_err cx_udp_recv_from(cx_udp *u, uint8_t *buf, size_t cap, size_t *n, cx_udp_meta *m)
{
    struct sockaddr_storage from;
    struct iovec iov = { buf, cap };
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(struct in6_pktinfo)) + 64]; } ctl;
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_name = &from;
    mh.msg_namelen = sizeof from;
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = ctl.b;
    mh.msg_controllen = sizeof ctl.b;
    ssize_t r;
    do
        r = recvmsg(u->fd, &mh, MSG_DONTWAIT);
    while (r < 0 && errno == EINTR);
    if (r < 0)
        return errno == EAGAIN || errno == EWOULDBLOCK ? CX_E_AGAIN : CX_E_IO;
    if (mh.msg_flags & MSG_TRUNC)
        return CX_E_TOO_LARGE;
    memset(m, 0, sizeof *m);
    if (!from_sockaddr(&from, &m->peer, &m->peer_port))
        return CX_E_IO;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
        if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) {
            /* IPv4 arrivals on this dual-stack socket come IPv4-mapped too */
            struct in6_pktinfo pi;
            memcpy(&pi, CMSG_DATA(c), sizeof pi);
            memcpy(m->local.a, &pi.ipi6_addr, 16);
            m->ifindex = pi.ipi6_ifindex;
            m->has_local = true;
        } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
            struct in_pktinfo pi;
            memcpy(&pi, CMSG_DATA(c), sizeof pi);
            memset(m->local.a, 0, 10);
            m->local.a[10] = m->local.a[11] = 0xff;
            memcpy(m->local.a + 12, &pi.ipi_addr, 4);
            m->ifindex = (uint32_t)pi.ipi_ifindex;
            m->has_local = true;
        }
    }
    *n = (size_t)r;
    return CX_OK;
}

/* ================================================================ waker */

#if defined(__APPLE__)
/* Darwin has no eventfd: a non-blocking pipe. fd is the read end (the one
 * poll() watches), wr the write end. A full pipe is signalled already. */
struct cx_waker {
    int fd, wr;
};

cx_err cx_waker_new(cx_waker **out)
{
    cx_waker *w = malloc(sizeof *w);
    if (!w)
        return CX_E_NOMEM;
    int p[2];
    if (pipe(p) != 0) {
        free(w);
        return CX_E_IO;
    }
    for (int i = 0; i < 2; i++) {
        fcntl(p[i], F_SETFD, FD_CLOEXEC);
        fcntl(p[i], F_SETFL, fcntl(p[i], F_GETFL) | O_NONBLOCK);
    }
    w->fd = p[0];
    w->wr = p[1];
    *out = w;
    return CX_OK;
}

int cx_waker_fd(const cx_waker *w)
{
    return w->fd;
}

void cx_waker_signal(cx_waker *w)
{
    uint8_t one = 1;
    ssize_t r;
    do
        r = write(w->wr, &one, 1);
    while (r < 0 && errno == EINTR);
}

void cx_waker_drain(cx_waker *w)
{
    uint8_t v[256];
    ssize_t r;
    do
        r = read(w->fd, v, sizeof v);
    while (r == (ssize_t)sizeof v || (r < 0 && errno == EINTR));
}

void cx_waker_free(cx_waker *w)
{
    if (!w)
        return;
    close(w->fd);
    close(w->wr);
    free(w);
}
#else
struct cx_waker {
    int fd;
};

cx_err cx_waker_new(cx_waker **out)
{
    cx_waker *w = malloc(sizeof *w);
    if (!w)
        return CX_E_NOMEM;
    w->fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (w->fd < 0) {
        free(w);
        return CX_E_IO;
    }
    *out = w;
    return CX_OK;
}

int cx_waker_fd(const cx_waker *w)
{
    return w->fd;
}

void cx_waker_signal(cx_waker *w)
{
    uint64_t one = 1;
    ssize_t r;
    do
        r = write(w->fd, &one, sizeof one);
    while (r < 0 && errno == EINTR);
    /* EAGAIN: the counter is saturated, so it is signalled already. */
}

void cx_waker_drain(cx_waker *w)
{
    uint64_t v;
    ssize_t r;
    do
        r = read(w->fd, &v, sizeof v);
    while (r < 0 && errno == EINTR);
}

void cx_waker_free(cx_waker *w)
{
    if (!w)
        return;
    close(w->fd);
    free(w);
}
#endif

/* ================================================================ platform */

static cx_platform g_platform;
static char g_data_dir[4096];

void cx_platform_set(const cx_platform *p)
{
    g_platform = *p;
    g_data_dir[0] = 0;
    if (p->files.data_dir) {
        size_t l = strlen(p->files.data_dir);
        while (l > 1 && p->files.data_dir[l - 1] == '/')
            l--;
        if (l < sizeof g_data_dir) {
            memcpy(g_data_dir, p->files.data_dir, l);
            g_data_dir[l] = 0;
        } else {
            CX_ERROR("platform", "data_dir too long");
        }
    }
    g_platform.files.data_dir = g_data_dir[0] ? g_data_dir : NULL;
}

const cx_platform *cx_platform_get(void)
{
    return &g_platform;
}

/* ================================================================ files */

/* A relative path is accepted when it is non-empty, does not start with '/',
 * has no empty, "." or ".." component and no component starting with '.'
 * (those names are reserved for temporary files). */
static bool rel_ok(const char *rel)
{
    if (!rel || !*rel || *rel == '/')
        return false;
    const char *s = rel;
    for (;;) {
        const char *e = strchr(s, '/');
        size_t l = e ? (size_t)(e - s) : strlen(s);
        if (l == 0 || s[0] == '.')
            return false;
        if (!e)
            return true;
        s = e + 1;
    }
}

static cx_err full_path(const char *rel, char *out, size_t cap)
{
    const char *dd = g_platform.files.data_dir;
    if (!dd)
        return CX_E_STATE;
    if (!rel_ok(rel))
        return CX_E_ARG;
    int k = snprintf(out, cap, "%s/%s", dd, rel);
    if (k < 0 || (size_t)k >= cap)
        return CX_E_ARG;
    return CX_OK;
}

static cx_err file_errno(int err)
{
    switch (err) {
    case ENOENT:
    case ENOTDIR:
        return CX_E_NOTFOUND;
    case ENOMEM:
        return CX_E_NOMEM;
    default:
        return CX_E_IO;
    }
}

cx_err cx_file_read_all(const char *rel, size_t max, cx_buf *out)
{
    char path[4096];
    cx_err e = full_path(rel, path, sizeof path);
    if (e)
        return e;
    int fd;
    do
        fd = open(path, O_RDONLY | O_CLOEXEC);
    while (fd < 0 && errno == EINTR);
    if (fd < 0)
        return file_errno(errno);
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return CX_E_IO;
    }
    if ((uint64_t)st.st_size > max) {
        close(fd);
        return CX_E_TOO_LARGE;
    }
    cx_buf b = { 0 };
    size_t want = (size_t)st.st_size;
    /* +1 so a file that grew is detected without a second allocation */
    if (want + 1 > want && (e = cx_buf_reserve(&b, want + 1)) != CX_OK) {
        close(fd);
        return e;
    }
    for (;;) {
        if (b.n == b.cap && (e = cx_buf_reserve(&b, b.cap + 4096)) != CX_OK)
            break;
        ssize_t r = read(fd, b.p + b.n, b.cap - b.n);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            e = CX_E_IO;
            break;
        }
        if (r == 0)
            break;
        b.n += (size_t)r;
        if (b.n > max) {
            e = CX_E_TOO_LARGE;
            break;
        }
    }
    close(fd);
    if (e) {
        cx_buf_free(&b);
        return e;
    }
    if (out->n == 0 && out->cap == 0) {
        free(out->p);
        *out = b;
        return CX_OK;
    }
    e = cx_buf_append(out, b.p, b.n);
    cx_buf_free(&b);
    return e;
}

/* mkdir -p of the parent directories of `path` below the data dir. */
static cx_err make_parents(char *path)
{
    size_t base = strlen(g_platform.files.data_dir) + 1;
    for (char *s = path + base; (s = strchr(s, '/')) != NULL; s++) {
        *s = 0;
        int r = mkdir(path, 0700);
        int err = errno;
        *s = '/';
        if (r != 0 && err != EEXIST)
            return file_errno(err);
    }
    return CX_OK;
}

static void fsync_dir_of(const char *path)
{
    char dir[4096];
    const char *sl = strrchr(path, '/');
    size_t l = sl ? (size_t)(sl - path) : 0;
    if (l == 0 || l >= sizeof dir)
        return;
    memcpy(dir, path, l);
    dir[l] = 0;
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0) {
        fsync(fd);
        close(fd);
    }
}

cx_err cx_file_write_atomic(const char *rel, const uint8_t *p, size_t n, bool replace)
{
    static atomic_uint counter;
    char path[4096], tmp[4096 + 64];
    cx_err e = full_path(rel, path, sizeof path);
    if (e)
        return e;
    if ((e = make_parents(path)) != CX_OK)
        return e;
    /* Temp file in the same directory: ".<name>.<pid>.<n>.tmp". */
    const char *name = strrchr(path, '/') + 1;
    int k = snprintf(tmp, sizeof tmp, "%.*s.%s.%ld.%u.tmp", (int)(name - path), path, name,
                     (long)getpid(), atomic_fetch_add(&counter, 1));
    if (k < 0 || (size_t)k >= sizeof tmp)
        return CX_E_ARG;
    int fd;
    do
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    while (fd < 0 && errno == EINTR);
    if (fd < 0)
        return file_errno(errno);
    size_t done = 0;
    while (done < n) {
        ssize_t r = write(fd, p + done, n - done);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            e = errno == ENOSPC ? CX_E_IO : file_errno(errno);
            break;
        }
        done += (size_t)r;
    }
    if (!e && fsync(fd) != 0)
        e = CX_E_IO;
    if (close(fd) != 0 && !e)
        e = CX_E_IO;
    if (!e) {
        if (replace) {
            if (rename(tmp, path) != 0)
                e = file_errno(errno);
        } else {
            /* Atomic no-clobber: renameat2(RENAME_NOREPLACE) fails with
             * EEXIST instead of replacing. Android's SELinux policy denies
             * link() to apps, so that is only the fallback for kernels or
             * filesystems without RENAME_NOREPLACE. */
            int r = -1;
#if defined(__APPLE__)
            r = renamex_np(tmp, path, RENAME_EXCL);
            if (r != 0 && errno != ENOTSUP && errno != EINVAL)
                e = errno == EEXIST ? CX_E_STATE : file_errno(errno);
            else if (r != 0)
#elif defined(__linux__) && defined(SYS_renameat2)
            r = (int)syscall(SYS_renameat2, AT_FDCWD, tmp, AT_FDCWD, path, 1u /* RENAME_NOREPLACE */);
            if (r != 0 && errno != ENOSYS && errno != EINVAL)
                e = errno == EEXIST ? CX_E_STATE : file_errno(errno);
            else if (r != 0)
#endif
            {
                r = link(tmp, path);
                if (r != 0)
                    e = errno == EEXIST ? CX_E_STATE : file_errno(errno);
                else
                    unlink(tmp);
            }
        }
    }
    if (e) {
        unlink(tmp);
        return e;
    }
    fsync_dir_of(path);
    return CX_OK;
}

cx_err cx_file_remove(const char *rel)
{
    char path[4096];
    cx_err e = full_path(rel, path, sizeof path);
    if (e)
        return e;
    if (unlink(path) != 0)
        return file_errno(errno);
    fsync_dir_of(path);
    return CX_OK;
}

static int cmp_names(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

cx_err cx_file_list(const char *rel_dir, char ***names, size_t *count)
{
    char path[4096];
    cx_err e;
    if (rel_dir && *rel_dir) {
        if ((e = full_path(rel_dir, path, sizeof path)) != CX_OK)
            return e;
    } else {
        if (!g_platform.files.data_dir)
            return CX_E_STATE;
        snprintf(path, sizeof path, "%s", g_platform.files.data_dir);
    }
    DIR *d = opendir(path);
    if (!d) {
        if (errno == ENOENT) {
            *names = NULL;
            *count = 0;
            return CX_OK;
        }
        return file_errno(errno);
    }
    char **v = NULL;
    size_t nv = 0, cap = 0;
    e = CX_OK;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;                   /* ".", "..", temporary files */
        if (de->d_type != DT_REG && de->d_type != DT_UNKNOWN)
            continue;
        if (de->d_type == DT_UNKNOWN) {
            struct stat st;
            if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode))
                continue;
        }
        if (nv == cap) {
            size_t nc = cap ? cap * 2 : 16;
            char **nvv = realloc(v, nc * sizeof *v);
            if (!nvv) { e = CX_E_NOMEM; break; }
            v = nvv;
            cap = nc;
        }
        if (!(v[nv] = strdup(de->d_name))) { e = CX_E_NOMEM; break; }
        nv++;
    }
    closedir(d);
    if (e) {
        cx_file_list_free(v, nv);
        return e;
    }
    if (nv > 1)
        qsort(v, nv, sizeof *v, cmp_names);
    *names = v;
    *count = nv;
    return CX_OK;
}

void cx_file_list_free(char **names, size_t count)
{
    if (!names)
        return;
    for (size_t i = 0; i < count; i++)
        free(names[i]);
    free(names);
}
