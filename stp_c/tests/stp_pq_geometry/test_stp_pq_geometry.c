/*
 * test_stp_pq_geometry.c -- pqIK3 startup geometry hold (PROTOCOL.md "PQ
 * FEC", "Startup geometry hold"; Rust tests/pq_geometry.rs).
 *
 * A pqIK3 connection starts at TU 448, where S is 768 and every symbol is a
 * two-piece train. A message of up to 32 MiB is one unit whose S is fixed
 * when it is cut: cut before the 1204/1452 startup trials settle, a 2 MB
 * message carries 2605 S = 768 symbols for its whole life instead of 1421
 * S = 1408 ones. While the startup geometry guard is active, a message whose
 * first unit would have K > 8 therefore waits, and is cut when the guard
 * ends.
 *
 * A C initiator (through a test pipe and a relay socket) connects to a C
 * responder over loopback UDP. The relay holds every datagram, both ways, for
 * a fixed one-way delay (order kept, nothing lost) and can drop the first
 * initiator datagram of one exact length (a single targeted drop, never
 * random loss). The initiator sends one 2 MB message as soon as it is
 * connected; the relay counts initiator datagrams until it is delivered.
 *
 *   test_stp_pq_geometry            the three checks below
 *   test_stp_pq_geometry measure LEN DELAY_MS DROP_LEN RUNS [ik]
 *   (STP_GEOM_BLACKHOLE=B in measure mode also drops every initiator
 *   datagram of at least B bytes: a PMTU black hole, as the Rust
 *   pq_geometry repro)
 *
 * 1. pqIK3, 20 ms one way (40 ms RTT): fewer than 2200 datagrams, over 90 %
 *    of them >= 1204 bytes (Rust: ~1674 after the hold, ~2907 before).
 * 2. pqIK3, no delay, the first 1204-byte datagram (the first trial)
 *    dropped: the message is delivered within 5 s.
 * 3. Noise IK over the 40 ms RTT path still delivers (printed only).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "cx_stp.h"
#include "cx_stp_server.h"
#include "cx_crypto.h"
#include "cx_platform.h"
#include "cx_pq3.h"

#define MAXL 64
#define LEN 2000000u
#define QCAP 65536u

static const uint64_t ALPN[1] = { 0x1122334455667788ull };

typedef struct side {
    cx_stp *s;
    int connected, msgs, failed, bad;
    uint32_t gen[MAXL];
    const uint8_t *want;
    size_t want_len;
} side;

static void on_event(void *ctx, cx_stp_event *ev)
{
    side *d = ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED:
        d->connected++;
        if (ev->link < MAXL) d->gen[ev->link] = ev->generation;
        break;
    case CX_STP_EV_MESSAGE:
        d->msgs++;
        if (!d->want || ev->msg_len != d->want_len || memcmp(ev->msg, d->want, d->want_len) != 0) d->bad++;
        free(ev->msg);
        break;
    case CX_STP_EV_DISCONNECTED:
    case CX_STP_EV_CONNECT_FAILED:
        d->failed++;
        break;
    default:
        break;
    }
}

/* A FIFO of datagrams due at a time (a constant delay keeps the order). */
typedef struct dq {
    uint8_t *p[QCAP];
    uint32_t n[QCAP];
    cx_ns due[QCAP];
    uint32_t head, tail;
} dq;

static void dq_push(dq *q, const uint8_t *p, size_t n, cx_ns due)
{
    if (q->tail - q->head >= QCAP) return;          /* never at these rates */
    uint32_t i = q->tail++ % QCAP;
    q->p[i] = malloc(n ? n : 1);
    memcpy(q->p[i], p, n);
    q->n[i] = (uint32_t)n;
    q->due[i] = due;
}

typedef struct relay {
    int fd;
    struct sockaddr_in to;
    cx_stp *cl;
    cx_link_id link;
    cx_ns delay;
    size_t drop_len, blackhole;
    unsigned dropped;
    uint64_t dgrams, large, max_len;    /* initiator -> responder */
    dq out, in;
} relay;

static cx_err relay_send(void *ctx, cx_link_id link, const uint8_t *p, size_t n)
{
    relay *r = ctx;
    (void)link;
    r->dgrams++;
    if (n >= 1204) r->large++;
    if (n > r->max_len) r->max_len = n;
    if (r->drop_len && n == r->drop_len && !r->dropped) { r->dropped = 1; return CX_OK; }
    if (r->blackhole && n >= r->blackhole) { r->dropped++; return CX_OK; }
    dq_push(&r->out, p, n, cx_now() + r->delay);
    return CX_OK;
}

static void relay_pump(relay *r)
{
    static uint8_t buf[65536];
    for (;;) {
        ssize_t n = recv(r->fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n < 0) break;
        dq_push(&r->in, buf, (size_t)n, cx_now() + r->delay);
    }
    cx_ns now = cx_now();
    while (r->out.head != r->out.tail && r->out.due[r->out.head % QCAP] <= now) {
        uint32_t i = r->out.head++ % QCAP;
        (void)sendto(r->fd, r->out.p[i], r->out.n[i], 0, (struct sockaddr *)&r->to, sizeof r->to);
        free(r->out.p[i]);
    }
    while (r->in.head != r->in.tail && r->in.due[r->in.head % QCAP] <= now) {
        uint32_t i = r->in.head++ % QCAP;
        cx_stp_test_deliver(r->cl, r->link, r->in.p[i], r->in.n[i], now);
        free(r->in.p[i]);
    }
}

static cx_ns relay_next(const relay *r)
{
    cx_ns d = UINT64_MAX;
    if (r->out.head != r->out.tail) d = r->out.due[r->out.head % QCAP];
    if (r->in.head != r->in.tail && r->in.due[r->in.head % QCAP] < d) d = r->in.due[r->in.head % QCAP];
    return d;
}

static void run(cx_stp **ss, relay *rl, int *v, int want, double seconds)
{
    static struct pollfd fds[512];
    cx_ns end = cx_now() + (cx_ns)(seconds * 1e9);
    while (*v < want) {
        cx_ns now = cx_now();
        if (now >= end) return;
        size_t n = 0;
        cx_ns d = end;
        for (int i = 0; i < 2; i++) {
            n += cx_stp_pollfds(ss[i], fds + n, 500 - n);
            cx_ns x = cx_stp_next_deadline(ss[i]);
            if (x < d) d = x;
        }
        cx_ns x = relay_next(rl);
        if (x < d) d = x;
        fds[n].fd = rl->fd; fds[n].events = POLLIN; fds[n].revents = 0; n++;
        int ms = d <= now ? 0 : (int)((d - now + 999999) / 1000000);
        if (ms > 10) ms = 10;
        (void)poll(fds, n, ms);
        relay_pump(rl);
        now = cx_now();             /* after every delivery: never behind it */
        for (int i = 0; i < 2; i++) cx_stp_poll(ss[i], fds, n, now);
        relay_pump(rl);
    }
}

typedef struct result {
    int ok;
    double secs;
    uint64_t dgrams, large, max_len;
    unsigned dropped;
} result;

static uint16_t port_base(void)
{
    const char *e = getenv("STP_TEST_PORT");
    return (uint16_t)(e ? atoi(e) : 41750);
}

static size_t blackhole;            /* measure mode, STP_GEOM_BLACKHOLE */

static result transfer(int pq, size_t len, unsigned delay_ms, size_t drop_len, double timeout, int idx)
{
    result res;
    memset(&res, 0, sizeof res);
    static side sd, cd;
    static relay r;
    memset(&sd, 0, sizeof sd);
    memset(&cd, 0, sizeof cd);
    for (uint32_t i = r.out.head; i != r.out.tail; i++) free(r.out.p[i % QCAP]);
    for (uint32_t i = r.in.head; i != r.in.tail; i++) free(r.in.p[i % QCAP]);
    memset(&r, 0, sizeof r);
    r.delay = (cx_ns)delay_ms * 1000000;
    r.drop_len = drop_len;
    r.blackhole = blackhole;

    uint8_t *data = malloc(len);
    uint64_t x = (uint64_t)len * 0x9E3779B97F4A7C15ull | 1;
    for (size_t i = 0; i < len; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; data[i] = (uint8_t)x; }
    sd.want = data;
    sd.want_len = len;

    uint16_t base = (uint16_t)(port_base() + 2 * idx);
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.alpn = ALPN;
    cfg.alpn_n = 1;
    if (cx_stp_new(&cfg, on_event, &sd, &sd.s) != CX_OK) { printf("FAIL server new\n"); exit(1); }
    cx_ip lo;
    memset(&lo, 0, sizeof lo);
    lo.a[10] = lo.a[11] = 0xff;
    lo.a[12] = 127; lo.a[15] = 1;
    cx_stp_listen_config lc;
    memset(&lc, 0, sizeof lc);
    lc.bind = &lo;
    lc.port = base;
    if (cx_stp_listen(sd.s, &lc) != CX_OK) { printf("FAIL listen on %u\n", base); exit(1); }

    uint8_t ssec[32], csec[32], spub[32];
    static uint8_t sseed[128], cseed[128];
    static cx_pq_identity sid;
    if (pq) {
        cx_random(sseed, sizeof sseed);
        cx_random(cseed, sizeof cseed);
        cx_pq_identity_from_seed(&sid, sseed);
        if (!cx_stp_try_listen_pq(sd.s, sseed)) { printf("FAIL listen pq\n"); exit(1); }
    } else {
        cx_random(ssec, 32);
        cx_random(csec, 32);
        cx_x25519_base(spub, ssec);
        if (!cx_stp_try_listen(sd.s, ssec)) { printf("FAIL listen ik\n"); exit(1); }
    }
    if (cx_stp_new(&cfg, on_event, &cd, &cd.s) != CX_OK) { printf("FAIL client new\n"); exit(1); }

    r.fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in me;
    memset(&me, 0, sizeof me);
    me.sin_family = AF_INET;
    me.sin_port = htons((uint16_t)(base + 1));
    me.sin_addr.s_addr = htonl(0x7f000001);
    if (bind(r.fd, (struct sockaddr *)&me, sizeof me) != 0) { printf("FAIL relay bind %u\n", base + 1); exit(1); }
    r.to.sin_family = AF_INET;
    r.to.sin_port = htons(cx_stp_listen_port(sd.s));
    r.to.sin_addr.s_addr = htonl(0x7f000001);
    r.cl = cd.s;
    cx_stp_test_pipe pp = { relay_send, &r, NULL, NULL };
    cx_stp_test_use_pipe(cd.s, &pp);
    cx_endpoint ep;
    memset(&ep, 0, sizeof ep);
    ep.host = lo;
    ep.port = cx_stp_listen_port(sd.s);
    cx_err ce;
    if (pq) {
        memcpy(ep.key, sid.pub.id, 32);
        ce = cx_stp_connect_pq(cd.s, &ep, cseed, &r.link);
    } else {
        memcpy(ep.key, spub, 32);
        ce = cx_stp_connect(cd.s, &ep, csec, &r.link);
    }
    if (ce != CX_OK) { printf("FAIL connect\n"); exit(1); }
    cx_stp *both[2] = { sd.s, cd.s };
    run(both, &r, &cd.connected, 1, 20);
    if (!cd.connected) { printf("FAIL connect timeout\n"); exit(1); }

    uint64_t d0 = r.dgrams, l0 = r.large;
    cx_ns t0 = cx_now();
    cx_err se = cx_stp_send(cd.s, r.link, cd.gen[r.link], data, len, NULL);
    if (se != CX_OK) { printf("FAIL send %d link %u\n", (int)se, (unsigned)r.link); exit(1); }
    run(both, &r, &sd.msgs, 1, timeout);
    res.secs = (double)(cx_now() - t0) / 1e9;
    res.dgrams = r.dgrams - d0;
    res.large = r.large - l0;
    res.max_len = r.max_len;
    res.dropped = r.dropped;
    res.ok = sd.msgs == 1 && !sd.bad && !sd.failed && !cd.failed;
    cx_stp_destroy(cd.s);
    cx_stp_destroy(sd.s);
    close(r.fd);
    free(data);
    return res;
}

static void show(const char *what, const result *r)
{
    printf("%s: %s %.3f s, %llu datagrams (%llu >= 1204 B), max %llu B, dropped %u\n", what,
           r->ok ? "delivered in" : "NOT delivered after", r->secs, (unsigned long long)r->dgrams,
           (unsigned long long)r->large, (unsigned long long)r->max_len, r->dropped);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "measure") == 0) {
        size_t len = argc > 2 ? (size_t)strtoull(argv[2], NULL, 10) : 10000000u;
        unsigned delay = argc > 3 ? (unsigned)atoi(argv[3]) : 0;
        size_t drop = argc > 4 ? (size_t)atoi(argv[4]) : 0;
        int runs = argc > 5 ? atoi(argv[5]) : 5;
        int pq = !(argc > 6 && strcmp(argv[6], "ik") == 0);
        const char *bh = getenv("STP_GEOM_BLACKHOLE");
        blackhole = bh ? (size_t)strtoull(bh, NULL, 10) : 0;
        for (int i = 0; i < runs; i++) {
            result r = transfer(pq, len, delay, drop, 300, i % 50);
            char what[96];
            snprintf(what, sizeof what, "run %d: %s len %zu delay %u ms drop %zu", i, pq ? "pq" : "ik", len, delay, drop);
            show(what, &r);
        }
        return 0;
    }
    int fail = 0;
    result a = transfer(1, LEN, 20, 0, 60, 0);
    show("PQ 2 MB over 40 ms RTT", &a);
    if (!a.ok || !(a.dgrams < 2200 && a.large * 10 > a.dgrams * 9)) {
        printf("FAIL pq geometry: the unit was cut at the startup TU\n");
        fail = 1;
    }
    result b = transfer(1, LEN, 0, 1204, 60, 1);
    show("PQ 2 MB, loopback, first 1204 datagram dropped", &b);
    if (!b.ok || b.dropped != 1 || b.secs >= 5) {
        printf("FAIL pq geometry: a lost first trial stalled the message\n");
        fail = 1;
    }
    result c = transfer(0, LEN, 20, 0, 60, 2);
    show("IK 2 MB over 40 ms RTT", &c);
    if (!c.ok) {
        printf("FAIL pq geometry: IK over the delayed path\n");
        fail = 1;
    }
    if (fail) return 1;
    printf("PASS stp_pq_geometry\n");
    return 0;
}
