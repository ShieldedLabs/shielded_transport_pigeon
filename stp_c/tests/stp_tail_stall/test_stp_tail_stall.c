/*
 * test_stp_tail_stall.c -- Rust tests/tail_stall.rs
 * fec_unit_tail_survives_withheld_datagrams (shielded_transport_pigeon v8.0.0,
 * 42132390fe1e) on the C core: a C initiator (tx) whose datagrams go through a
 * test pipe and a relay socket to a C responder (rx) over loopback UDP. After
 * a lossless 100/5000/70000/300 byte exchange and 300 ms idle, the relay
 * withholds the next N datagrams of one direction (N = 1 2 4 8 16; the data
 * direction rx->tx, then the ACK direction tx->rx) while rx sends one
 * 20000-byte message (a multi-datagram FEC unit) to tx. It must arrive within
 * 2 s: losing a unit's tail, or the ACKs about it, must be repaired rather than
 * stall until a timeout. The drop is a deterministic burst, never random loss.
 * Same scenario as lingua_brevis bench/tail_stall_test.lbc and the_browser
 * vendor/stp8/tests/stp_tail_stall.8.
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

#define MAXL 64

typedef struct side {
    cx_stp *s;
    int connected, msgs, bad, failed;
    size_t last_len;
    uint32_t gen[MAXL];
    cx_link_id last;
} side;

static unsigned expect_seed;

static uint8_t pat(unsigned seed, size_t i) { return (uint8_t)(i * 131 + seed * 17 + (i >> 9)); }

static void on_event(void *ctx, cx_stp_event *ev)
{
    side *d = ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED:
        d->connected++;
        d->last = ev->link;
        if (ev->link < MAXL) d->gen[ev->link] = ev->generation;
        break;
    case CX_STP_EV_MESSAGE:
        d->msgs++;
        d->last_len = ev->msg_len;
        for (size_t i = 0; i < ev->msg_len; i++)
            if (ev->msg[i] != pat(expect_seed, i)) { d->bad++; break; }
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

/* The initiator's datagrams leave through one UDP socket; the responder's
 * replies come back to it and are handed in with cx_stp_test_deliver. */
typedef struct relay {
    int fd;
    struct sockaddr_in to;
    cx_stp *cl;
    cx_link_id link;
    unsigned withhold_tx, withhold_rx, dropped;   /* tx->rx (ACKs at the end), rx->tx (data) */
} relay;

static cx_err relay_send(void *ctx, cx_link_id link, const uint8_t *p, size_t n)
{
    relay *r = ctx;
    (void)link;
    if (r->withhold_tx) { r->withhold_tx--; r->dropped++; return CX_OK; }
    (void)sendto(r->fd, p, n, 0, (struct sockaddr *)&r->to, sizeof r->to);
    return CX_OK;
}

static void relay_pump(relay *r, cx_ns now)
{
    uint8_t buf[10000];
    for (;;) {
        ssize_t n = recv(r->fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n < 0) return;
        if (r->withhold_rx) { r->withhold_rx--; r->dropped++; continue; }
        cx_stp_test_deliver(r->cl, r->link, buf, (size_t)n, now);
    }
}

typedef bool (*until_fn)(void *);

static void run(cx_stp **ss, relay *rl, until_fn until, void *arg, double seconds)
{
    static struct pollfd fds[512];
    cx_ns end = cx_now() + (cx_ns)(seconds * 1e9);
    while (!until(arg)) {
        cx_ns now = cx_now();
        if (now >= end) return;
        size_t n = 0;
        cx_ns d = end;
        for (int i = 0; i < 2; i++) {
            n += cx_stp_pollfds(ss[i], fds + n, 500 - n);
            cx_ns x = cx_stp_next_deadline(ss[i]);
            if (x < d) d = x;
        }
        fds[n].fd = rl->fd; fds[n].events = POLLIN; fds[n].revents = 0; n++;
        int ms = d <= now ? 0 : (int)((d - now + 999999) / 1000000);
        if (ms > 10) ms = 10;
        (void)poll(fds, n, ms);
        now = cx_now();
        relay_pump(rl, now);
        for (int i = 0; i < 2; i++) cx_stp_poll(ss[i], fds, n, now);
    }
}

static bool never(void *a) { (void)a; return false; }
typedef struct cnt { int *v; int want; } cnt;
static bool reached(void *a) { cnt *c = a; return *c->v >= c->want; }

static uint16_t next_port(void)
{
    static int base = -1, used;
    if (base < 0) {
        const char *e = getenv("STP_TEST_PORT");
        base = e ? atoi(e) : 41500;
    }
    return (uint16_t)(base + used++);
}

typedef struct world {
    side sd, cd;               /* rx = responder, tx = initiator */
    cx_stp *both[2];
    relay r;
} world;

/* Sends n bytes from one side to the other; nanoseconds until delivered, or 0
 * when it did not arrive within seconds. */
static cx_ns deliver(world *w, int from_rx, unsigned seed, size_t n, double seconds)
{
    side *to = from_rx ? &w->cd : &w->sd;
    uint8_t *m = malloc(n);
    for (size_t i = 0; i < n; i++) m[i] = pat(seed, i);
    expect_seed = seed;
    int before = to->msgs;
    cx_ns t0 = cx_now();
    cx_err e = from_rx ? cx_stp_send(w->sd.s, w->sd.last, w->sd.gen[w->sd.last], m, n, NULL)
                       : cx_stp_send(w->cd.s, w->r.link, w->cd.gen[w->r.link], m, n, NULL);
    free(m);
    if (e != CX_OK) { printf("FAIL send %zu: %d\n", n, (int)e); return 0; }
    cnt c = { &to->msgs, before + 1 };
    run(w->both, &w->r, reached, &c, seconds);
    if (to->msgs != before + 1) return 0;
    if (to->last_len != n || to->bad) { printf("FAIL message content (%zu bytes)\n", n); exit(1); }
    cx_ns took = cx_now() - t0;
    return took ? took : 1;
}

static int scenario(int ack_dir, unsigned burst)
{
    world w;
    memset(&w, 0, sizeof w);
    uint8_t ssec[32], csec[32], spub[32];
    for (int i = 0; i < 32; i++) { ssec[i] = (uint8_t)(2 * 41 + i + 7); csec[i] = (uint8_t)(41 + i + 7); }
    cx_x25519_base(spub, ssec);

    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    if (cx_stp_new(&cfg, on_event, &w.sd, &w.sd.s) != CX_OK) { printf("FAIL server new\n"); exit(1); }
    cx_ip lo;
    memset(&lo, 0, sizeof lo);
    lo.a[10] = lo.a[11] = 0xff; lo.a[12] = 127; lo.a[15] = 1;
    cx_stp_listen_config lc;
    memset(&lc, 0, sizeof lc);
    lc.bind = &lo;
    lc.port = next_port();
    if (cx_stp_listen(w.sd.s, &lc) != CX_OK || !cx_stp_try_listen(w.sd.s, ssec)) { printf("FAIL listen\n"); exit(1); }
    memset(&cfg, 0, sizeof cfg);
    if (cx_stp_new(&cfg, on_event, &w.cd, &w.cd.s) != CX_OK) { printf("FAIL client new\n"); exit(1); }

    w.r.fd = socket(AF_INET, SOCK_DGRAM, 0);
    w.r.to.sin_family = AF_INET;
    w.r.to.sin_port = htons(cx_stp_listen_port(w.sd.s));
    w.r.to.sin_addr.s_addr = htonl(0x7f000001);
    w.r.cl = w.cd.s;
    cx_stp_test_pipe pp = { relay_send, &w.r, NULL, NULL };
    cx_stp_test_use_pipe(w.cd.s, &pp);
    cx_endpoint ep;
    memset(&ep, 0, sizeof ep);
    ep.host = lo;
    ep.port = cx_stp_listen_port(w.sd.s);
    memcpy(ep.key, spub, 32);
    if (cx_stp_connect(w.cd.s, &ep, csec, &w.r.link) != CX_OK) { printf("FAIL connect\n"); exit(1); }
    w.both[0] = w.sd.s; w.both[1] = w.cd.s;
    cnt c = { &w.cd.connected, 1 };
    run(w.both, &w.r, reached, &c, 10);
    /* The responder reports its side when the first packet arrives. */
    if (!deliver(&w, 0, 1, 100, 10)) { printf("FAIL exchange 100\n"); exit(1); }
    if (!w.cd.connected || !w.sd.connected) { printf("FAIL connect\n"); exit(1); }
    if (!deliver(&w, 1, 2, 5000, 10)) { printf("FAIL exchange 5000\n"); exit(1); }
    if (!deliver(&w, 0, 3, 70000, 10)) { printf("FAIL exchange 70000\n"); exit(1); }
    if (!deliver(&w, 1, 4, 300, 10)) { printf("FAIL exchange 300\n"); exit(1); }
    run(w.both, &w.r, never, NULL, 0.3);
    if (ack_dir) w.r.withhold_tx = burst; else w.r.withhold_rx = burst;
    cx_ns took = deliver(&w, 1, 5, 20000, 10);
    int ok = took && took < 2000000000;
    if (!took) printf("%s burst %u: NOT delivered in 10 s (dropped %u)\n", ack_dir ? "ack " : "data", burst, w.r.dropped);
    else printf("%s burst %u: delivered in %llu ms (dropped %u)\n", ack_dir ? "ack " : "data", burst,
                (unsigned long long)(took / 1000000), w.r.dropped);
    if (w.sd.failed || w.cd.failed) { printf("FAIL connection failed or closed\n"); ok = 0; }
    cx_stp_destroy(w.cd.s);
    cx_stp_destroy(w.sd.s);
    close(w.r.fd);
    return ok;
}

int main(void)
{
    int stalls = 0;
    for (int d = 0; d < 2; d++)
        for (unsigned burst = 1; burst <= 16; burst *= 2)
            if (!scenario(d, burst)) stalls++;
    if (stalls) { printf("FAIL stp_tail_stall: %d withheld bursts stalled the FEC unit tail\n", stalls); return 1; }
    printf("PASS stp_tail_stall\n");
    return 0;
}
