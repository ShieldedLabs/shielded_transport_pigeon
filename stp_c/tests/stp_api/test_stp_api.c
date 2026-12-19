/*
 * test_stp_api.c -- logical send queues (cx_stp_config.send_queues,
 * cx_stp_send_q), runtime rate limits (cx_stp_set_rate_limits), endpoint
 * counters (cx_stp_get_counters), protocol and loop stats, C initiator
 * against a C responder over loopback UDP.
 */
#define _GNU_SOURCE
#include <poll.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cx_stp.h"
#include "cx_stp_server.h"
#include "cx_crypto.h"
#include "cx_platform.h"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

#define MAXL 16
#define MAXM 256

typedef struct side {
    cx_stp *s;
    int connected, msgs, sent_ev;
    uint64_t bytes;
    uint32_t gen[MAXL];
    cx_link_id last;
    uint8_t tag[MAXM];                  /* first byte of each message, in arrival order */
} side;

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
        if (d->msgs < MAXM) d->tag[d->msgs] = ev->msg_len ? ev->msg[0] : 0;
        d->msgs++;
        d->bytes += ev->msg_len;
        free(ev->msg);
        break;
    case CX_STP_EV_SENT:
        d->sent_ev++;
        break;
    default:
        break;
    }
}

typedef bool (*until_fn)(void *);

static void run(cx_stp **ss, int ns, until_fn until, void *arg, double seconds)
{
    static struct pollfd fds[1024];
    cx_ns end = cx_now() + (cx_ns)(seconds * 1e9);
    while (!until || !until(arg)) {
        cx_ns now = cx_now();
        if (now >= end) return;
        size_t n = 0;
        cx_ns d = end;
        for (int i = 0; i < ns; i++) {
            n += cx_stp_pollfds(ss[i], fds + n, 1024 - n);
            cx_ns x = cx_stp_next_deadline(ss[i]);
            if (x < d) d = x;
        }
        int ms = d <= now ? 0 : (int)((d - now + 999999) / 1000000);
        if (ms > 20) ms = 20;
        (void)poll(fds, n, ms);
        now = cx_now();
        for (int i = 0; i < ns; i++) cx_stp_poll(ss[i], fds, n, now);
    }
}

typedef struct cnt { int *v; int want; } cnt;
static bool reached(void *a) { cnt *c = a; return *c->v >= c->want; }

static uint16_t next_port(void)
{
    static int base = -1, used;
    if (base < 0) {
        const char *e = getenv("STP_TEST_PORT");
        base = e ? atoi(e) : 41600;
    }
    return (uint16_t)(base + used++);
}

typedef struct pair {
    side sd, cd;
    cx_stp *sv, *cl;
    cx_link_id link;
    cx_stp *both[2];
    cx_endpoint ep;                     /* the responder */
} pair;

static cx_endpoint lo_ep(uint16_t port, const uint8_t pub[32])
{
    cx_endpoint ep;
    memset(&ep, 0, sizeof ep);
    ep.host.a[10] = ep.host.a[11] = 0xff;
    ep.host.a[12] = 127; ep.host.a[15] = 1;
    ep.port = port;
    memcpy(ep.key, pub, 32);
    return ep;
}

static bool pair_up(pair *p, const cx_stp_config *ccfg, const cx_stp_config *scfg)
{
    memset(p, 0, sizeof *p);
    uint8_t ssec[32], spub[32], csec[32];
    cx_random(ssec, 32);
    cx_random(csec, 32);
    cx_x25519_base(spub, ssec);
    cx_stp_config z;
    memset(&z, 0, sizeof z);
    if (cx_stp_new(scfg ? scfg : &z, on_event, &p->sd, &p->sv) != CX_OK) return false;
    if (cx_stp_new(ccfg ? ccfg : &z, on_event, &p->cd, &p->cl) != CX_OK) return false;
    p->sd.s = p->sv;
    p->cd.s = p->cl;
    cx_ip lo;
    memset(&lo, 0, sizeof lo);
    lo.a[10] = lo.a[11] = 0xff;
    lo.a[12] = 127; lo.a[15] = 1;
    cx_stp_listen_config lc;
    memset(&lc, 0, sizeof lc);
    lc.bind = &lo;
    lc.port = next_port();
    if (cx_stp_listen(p->sv, &lc) != CX_OK || !cx_stp_try_listen(p->sv, ssec)) return false;
    p->ep = lo_ep(cx_stp_listen_port(p->sv), spub);
    if (cx_stp_connect(p->cl, &p->ep, csec, &p->link) != CX_OK) return false;
    p->both[0] = p->sv; p->both[1] = p->cl;
    cnt c = { &p->cd.connected, 1 };
    run(p->both, 2, reached, &c, 5);
    if (cx_stp_send(p->cl, p->link, p->cd.gen[p->link], (const uint8_t *)"\0", 1, NULL) != CX_OK) return false;
    cnt c2 = { &p->sd.msgs, 1 };
    run(p->both, 2, reached, &c2, 5);
    return p->sd.connected == 1 && p->sd.msgs == 1;
}

static void pair_down(pair *p)
{
    cx_stp_destroy(p->cl);
    cx_stp_destroy(p->sv);
}

static cx_err send_tag(cx_stp *s, cx_link_id l, uint32_t g, uint32_t q, uint8_t tag, size_t n)
{
    uint8_t *m = malloc(n);
    memset(m, tag, n);
    cx_err e = cx_stp_send_q(s, l, g, q, m, n, NULL);
    free(m);
    return e;
}

/* Limits, refusals and their counters. */
static void test_queue_limits(void)
{
    cx_stp_config cc;
    memset(&cc, 0, sizeof cc);
    cc.send_queues = 2;
    cc.queue_bytes_default = 100000;
    uint64_t qb[2] = { 0, 300000 };
    cc.queue_bytes = qb;
    cc.queue_bytes_n = 2;
    cc.max_queued_messages = 6;
    pair p;
    CHECK(pair_up(&p, &cc, NULL));
    uint32_t g = p.cd.gen[p.link];
    cx_stp_counters c0;
    cx_stp_get_counters(p.cl, &c0);
    CHECK(c0.sent == 1);
    /* not polled in between: nothing is admitted */
    CHECK(send_tag(p.cl, p.link, g, 0, 1, 150000) == CX_OK);   /* empty queue: overshoot allowed */
    CHECK(send_tag(p.cl, p.link, g, 0, 1, 10) == CX_E_AGAIN);  /* above 100000 */
    CHECK(send_tag(p.cl, p.link, g, 1, 2, 160000) == CX_OK);   /* queue 1: 300000 */
    CHECK(send_tag(p.cl, p.link, g, 1, 2, 160000) == CX_OK);
    CHECK(send_tag(p.cl, p.link, g, 1, 2, 10) == CX_E_AGAIN);
    CHECK(send_tag(p.cl, p.link, g, 2, 3, 10) == CX_E_ARG);    /* no queue 2 */
    CHECK(cx_stp_send_q(p.cl, p.link, g + 1, 0, (const uint8_t *)"x", 1, NULL) == CX_E_CLOSED);
    CHECK(cx_stp_send_q(p.cl, 9999, 0, 0, (const uint8_t *)"x", 1, NULL) == CX_E_CLOSED);
    CHECK(cx_stp_send_q(p.cl, p.link, g, 0, (const uint8_t *)"x", ((size_t)1 << 30) + 1, NULL) == CX_E_TOO_LARGE);
    cx_stp_stats st;
    CHECK(cx_stp_get_stats(p.cl, p.link, &st) == CX_OK);
    CHECK(st.queued_messages == 3);
    CHECK(st.queued_bytes == 470000);
    cx_stp_counters c;
    cx_stp_get_counters(p.cl, &c);
    CHECK(c.sent == 4);
    CHECK(c.send_head_blocked == 2);
    CHECK(c.send_dropped_invalid_queue == 1);
    CHECK(c.send_dropped_unknown == 2);
    CHECK(c.send_dropped_oversized == 1);
    cnt w = { &p.sd.msgs, 4 };
    run(p.both, 2, reached, &w, 10);
    CHECK(p.sd.msgs == 4);
    CHECK(cx_stp_get_stats(p.cl, p.link, &st) == CX_OK);
    CHECK(st.queued_messages == 0 && st.queued_bytes == 0);
    /* message-count limit (6, streamed and copied) */
    for (int i = 0; i < 6; i++) CHECK(send_tag(p.cl, p.link, g, 0, 1, 1) == CX_OK);
    CHECK(send_tag(p.cl, p.link, g, 1, 1, 1) == CX_E_AGAIN);
    cnt w2 = { &p.sd.msgs, 10 };
    run(p.both, 2, reached, &w2, 10);
    CHECK(p.sd.msgs == 10);
    cx_stp_get_counters(p.sv, &c);
    CHECK(c.received == 10);
    CHECK(c.hello_queued == 1);
    pair_down(&p);
}

/* Byte-fair service: queue 1's small messages are not stuck behind queue 0's
 * large ones (FIFO would deliver them last). */
static void test_queue_fairness(void)
{
    cx_stp_config cc;
    memset(&cc, 0, sizeof cc);
    cc.send_queues = 2;
    cc.queue_bytes_default = 8u << 20;
    pair p;
    CHECK(pair_up(&p, &cc, NULL));
    uint32_t g = p.cd.gen[p.link];
    for (int i = 0; i < 16; i++) CHECK(send_tag(p.cl, p.link, g, 0, 'A', 60000) == CX_OK);
    for (int i = 0; i < 16; i++) CHECK(send_tag(p.cl, p.link, g, 1, 'B', 3000) == CX_OK);
    cnt w = { &p.sd.msgs, 33 };
    run(p.both, 2, reached, &w, 20);
    CHECK(p.sd.msgs == 33);
    int last_b = 0, a_before = 0;
    for (int i = 1; i < p.sd.msgs && i < MAXM; i++) if (p.sd.tag[i] == 'B') last_b = i;
    for (int i = 1; i < last_b; i++) if (p.sd.tag[i] == 'A') a_before++;
    printf("fairness: last B at %d, %d A before it\n", last_b, a_before);
    CHECK(a_before <= 4);
    pair_down(&p);
}


typedef struct bytes_w { side *d; uint64_t want; } bytes_w;
static bool bytes_reached(void *a) { bytes_w *b = a; return b->d->bytes >= b->want; }

static uint64_t ms_since(cx_ns t0) { return (uint64_t)(cx_now() - t0) / 1000000; }

/* Head of line: the queues are separate senders interleaved packet by packet
 * (Rust fill_packet_with_dup), so a 1 kB message on queue 1 sent while a 2 MB
 * message on queue 0 is streaming goes out within a packet or two, not after
 * the 2 MB (nor after its current unit). The sender is held to 100 packets
 * a second (loopback packets grow to ~64 kB) so the 2 MB is still going when
 * the 1 kB arrives. */
static void test_queue_head_of_line(void)
{
    cx_stp_config cc;
    memset(&cc, 0, sizeof cc);
    cc.send_queues = 2;
    cc.queue_bytes_default = 8u << 20;
    pair p;
    CHECK(pair_up(&p, &cc, NULL));
    uint32_t g = p.cd.gen[p.link];
    cx_stp_rate_limits rl = { .out_per_connection = 100 };    /* loopback packets grow to ~64 kB */
    cx_stp_set_rate_limits(p.cl, &rl);
    run(p.both, 2, NULL, NULL, 0.05);           /* a pass applies it */
    CHECK(send_tag(p.cl, p.link, g, 0, 'A', 2u << 20) == CX_OK);
    run(p.both, 2, NULL, NULL, 1.0);            /* queue 0 is mid-message, past startup */
    CHECK(p.sd.msgs == 1);                      /* pair_up's */
    cx_stp_stats st0, st1;
    CHECK(cx_stp_get_stats(p.cl, p.link, &st0) == CX_OK);
    cx_ns t0 = cx_now();
    CHECK(send_tag(p.cl, p.link, g, 1, 'B', 1000) == CX_OK);
    cnt w = { &p.sd.msgs, 2 };
    run(p.both, 2, reached, &w, 20);
    uint64_t us = (uint64_t)(cx_now() - t0) / 1000;
    CHECK(cx_stp_get_stats(p.cl, p.link, &st1) == CX_OK);
    uint64_t pk = st1.packets_sent - st0.packets_sent;
    CHECK(p.sd.msgs >= 2 && p.sd.tag[1] == 'B');
    printf("head of line: 1 kB on q1 behind 2 MB on q0 delivered in %llu us, %llu packets sent meanwhile\n",
           (unsigned long long)us, (unsigned long long)pk);
    CHECK(pk <= 4);                             /* a packet or two, not the rest of the 2 MB */
    pair_down(&p);
}

/* out_per_connection caps the initiator's data rate; set at runtime. */
static void test_rate_out(void)
{
    pair p;
    CHECK(pair_up(&p, NULL, NULL));
    uint32_t g = p.cd.gen[p.link];
    cx_stp_rate_limits rl = { .out_per_connection = 1000 };
    cx_stp_set_rate_limits(p.cl, &rl);
    cx_stp_rate_limits back;
    cx_stp_get_rate_limits(p.cl, &back);
    CHECK(back.out_per_connection == 1000 && back.out_total == 0);
    run(p.both, 2, NULL, NULL, 0.05);           /* a pass applies it */
    uint64_t b0 = p.sd.bytes;
    cx_ns t0 = cx_now();
    for (int i = 0; i < 4; i++) CHECK(send_tag(p.cl, p.link, g, 0, 'r', 150000) == CX_OK);
    bytes_w w = { &p.sd, b0 + 600000 };
    run(p.both, 2, bytes_reached, &w, 20);
    uint64_t ms = ms_since(t0);
    cx_stp_stats st;
    CHECK(cx_stp_get_stats(p.cl, p.link, &st) == CX_OK);
    printf("rate out: 600 kB at 1000 pps in %llu ms, packets_sent %llu\n",
           (unsigned long long)ms, (unsigned long long)st.packets_sent);
    CHECK(p.sd.bytes >= b0 + 600000);
    CHECK(st.out_max_pps == 1000);
    CHECK(ms >= 350);                           /* ~500 packets at <= 1000/s plus slack */
    /* lifted: the next 600 kB goes much faster */
    memset(&rl, 0, sizeof rl);
    cx_stp_set_rate_limits(p.cl, &rl);
    run(p.both, 2, NULL, NULL, 0.05);
    t0 = cx_now();
    for (int i = 0; i < 4; i++) CHECK(send_tag(p.cl, p.link, g, 0, 'r', 150000) == CX_OK);
    w.want += 600000;
    run(p.both, 2, bytes_reached, &w, 20);
    uint64_t ms2 = ms_since(t0);
    printf("rate out lifted: 600 kB in %llu ms\n", (unsigned long long)ms2);
    CHECK(ms2 < ms);
    pair_down(&p);
}

/* in_per_connection on the responder marks CE, and the sender slows down;
 * out_total on the responder caps what it sends. */
static void test_rate_in_and_total(void)
{
    cx_stp_config sc;
    memset(&sc, 0, sizeof sc);
    sc.rate_limits.in_per_connection = 800;
    pair p;
    CHECK(pair_up(&p, NULL, &sc));
    uint32_t g = p.cd.gen[p.link];
    uint64_t b0 = p.sd.bytes;
    for (int i = 0; i < 6; i++) CHECK(send_tag(p.cl, p.link, g, 0, 'i', 150000) == CX_OK);
    bytes_w w = { &p.sd, b0 + 900000 };
    run(p.both, 2, bytes_reached, &w, 30);
    CHECK(p.sd.bytes >= b0 + 900000);
    cx_link_id peer = p.sd.last;
    cx_stp_stats st;
    CHECK(cx_stp_get_stats(p.sv, peer, &st) == CX_OK);
    printf("rate in: rx %llu, cap CE %llu, app CE %llu\n", (unsigned long long)st.rx_packets,
           (unsigned long long)st.rx_rate_cap_ce_marks, (unsigned long long)st.rx_app_overload_ce_marks);
    CHECK(st.rx_packets > 600);
    CHECK(st.rx_rate_cap_ce_marks > 0);
    CHECK(st.rx_app_overload_ce_marks == 0);
    cx_stp_stats cs;
    CHECK(cx_stp_get_stats(p.cl, p.link, &cs) == CX_OK);
    CHECK(cs.ack_packets_received > 0);
    CHECK(cs.packets_sent > 600 && cs.seq_numbers_used >= cs.packets_sent);

    /* responder out_total = 1000 pps (via the server call) */
    cx_stp_server_rate_limits(p.sv, 1000, 0);
    cx_stp_rate_limits back;
    cx_stp_get_rate_limits(p.sv, &back);
    CHECK(back.out_total == 1000 && back.in_per_connection == 800);
    run(p.both, 2, NULL, NULL, 0.05);
    uint32_t sg = p.sd.gen[peer];
    uint64_t c0 = p.cd.bytes;
    cx_stp_stats ss0;
    CHECK(cx_stp_get_stats(p.sv, peer, &ss0) == CX_OK);
    cx_ns t0 = cx_now();
    for (int i = 0; i < 4; i++) CHECK(send_tag(p.sv, peer, sg, 0, 't', 150000) == CX_OK);
    bytes_w w2 = { &p.cd, c0 + 600000 };
    run(p.both, 2, bytes_reached, &w2, 20);
    uint64_t ms = ms_since(t0);
    cx_stp_stats ss1;
    CHECK(cx_stp_get_stats(p.sv, peer, &ss1) == CX_OK);
    uint64_t pk = ss1.packets_sent - ss0.packets_sent;
    printf("rate out_total: 600 kB at 1000 pps in %llu ms, packets_sent %llu\n", (unsigned long long)ms,
           (unsigned long long)pk);
    CHECK(p.cd.bytes >= c0 + 600000);
    /* The cap is packets per second, not bytes: by now the responder's TU
     * discovery has taken it past 1452 (2048 on loopback), so 600 kB is
     * ~300-350 packets, not ~430, and a fixed ms >= 350 bound fails at the
     * cap itself. Check the packet rate: at most 1000 pps plus 10 % slack. */
    CHECK(pk > 250);
    CHECK(pk * 1000 <= ms * 1100);
    pair_down(&p);
}

static void test_loop_stats(void)
{
    pair p;
    CHECK(pair_up(&p, NULL, NULL));
    cx_stp_network_stats ns;
    cx_stp_get_network_stats(p.cl, &ns);
    CHECK(ns.loop_iterations > 0);
    CHECK(!ns.has_kernel_rx_drops);
    CHECK(ns.max_loop_gap_ns > 0);
    cx_stp_network_changed(p.cl);
    run(p.both, 2, NULL, NULL, 2.5);            /* past STP_NET_QUIET */
    cx_stp_counters c;
    cx_stp_get_counters(p.cl, &c);
    CHECK(c.network_events == 1);
    CHECK(c.network_checks >= 1);
    pair_down(&p);
}

/* A burst of initiations (Rust d32ae85's handshake_burst): the responder
 * slices handshakes after its data, so an established peer's messages keep
 * flowing while 200 handshakes wait. */
#define BURST 200
static void test_handshake_burst(void)
{
    pair p;
    CHECK(pair_up(&p, NULL, NULL));
    static cx_stp *all[BURST + 2];
    static side bd[BURST];
    all[0] = p.sv; all[1] = p.cl;
    cx_endpoint ep = p.ep;
    cx_stp_config z;
    memset(&z, 0, sizeof z);
    for (int i = 0; i < BURST; i++) {
        memset(&bd[i], 0, sizeof bd[i]);
        CHECK(cx_stp_new(&z, on_event, &bd[i], &all[i + 2]) == CX_OK);
        uint8_t sec[32];
        cx_random(sec, 32);
        cx_link_id id;
        CHECK(cx_stp_connect(all[i + 2], &ep, sec, &id) == CX_OK);
    }
    uint32_t g = p.cd.gen[p.link];
    int base = p.sd.msgs, sent = 0;
    cx_ns t0 = cx_now(), worst = 0, last = cx_now();
    int seen = base;
    while (cx_now() - t0 < (cx_ns)8000000000LL) {
        if (sent < 400 && cx_stp_send(p.cl, p.link, g, (const uint8_t *)"p", 1, NULL) == CX_OK) sent++;
        run(all, BURST + 2, NULL, NULL, 0.005);
        cx_ns now = cx_now();
        if (p.sd.msgs > seen) {
            if (now - last > worst) worst = now - last;
            last = now;
            seen = p.sd.msgs;
        }
        if (p.sd.connected >= BURST + 1 && p.sd.msgs >= base + 400) break;
    }
    cx_stp_counters c;
    cx_stp_get_counters(p.sv, &c);
    printf("burst: %d/%d connected in %.3f s, worst data gap %.1f ms, hello_queued %llu dup %llu full %llu\n",
           p.sd.connected - 1, BURST, (double)(cx_now() - t0) / 1e9, (double)worst / 1e6,
           (unsigned long long)c.hello_queued, (unsigned long long)c.hello_duplicates,
           (unsigned long long)c.hello_backlog_full);
    CHECK(p.sd.connected == BURST + 1);
    CHECK(p.sd.msgs >= base + 400);
    CHECK(c.hello_backlog_full == 0);
    CHECK(worst < (cx_ns)250000000);
    for (int i = 0; i < BURST; i++) cx_stp_destroy(all[i + 2]);
    pair_down(&p);
}

/* The former developer-plaintext selector (0x1f34a6ae39ab) is unknown: a
 * 295-byte ClientHello of that shape (selector || public key || magic2
 * offer) gets no reply and no association, like any unknown selector. */
static void test_plaintext_hello_dropped(void)
{
    pair p;
    CHECK(pair_up(&p, NULL, NULL));
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_in to;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    to.sin_port = htons(p.ep.port);
    to.sin_addr.s_addr = htonl(0x7f000001);
    uint8_t h[295];
    cx_random(h, sizeof h);
    const uint64_t sel = 0x1f34a6ae39abull;
    for (int i = 0; i < 6; i++) h[i] = (uint8_t)(sel >> (8 * i));
    cx_stp_counters c0, c1;
    cx_stp_get_counters(p.sv, &c0);
    for (int i = 0; i < 5; i++)
        CHECK(sendto(fd, h, sizeof h, 0, (struct sockaddr *)&to, sizeof to) == (ssize_t)sizeof h);
    cx_stp *one[1] = { p.sv };
    run(one, 1, NULL, NULL, 1.0);
    uint8_t r[2048];
    struct pollfd pf = { fd, POLLIN, 0 };
    int got = poll(&pf, 1, 200) > 0 ? (int)recv(fd, r, sizeof r, MSG_DONTWAIT) : 0;
    cx_stp_get_counters(p.sv, &c1);
    CHECK(got <= 0);
    CHECK(p.sd.connected == 1);
    CHECK(c1.hello_queued == c0.hello_queued);
    printf("plaintext hello: %d reply bytes, connected %d, hello_queued %llu -> %llu\n", got > 0 ? got : 0,
           p.sd.connected, (unsigned long long)c0.hello_queued, (unsigned long long)c1.hello_queued);
    close(fd);
    pair_down(&p);
}

int main(void)
{
    if (getenv("STP_API_ONLY_HOL")) { test_queue_head_of_line(); printf("%d checks, %d failed\n", checks, fails); return fails != 0; }
    test_queue_limits();
    test_queue_fairness();
    test_queue_head_of_line();
    test_rate_out();
    test_rate_in_and_total();
    test_loop_stats();
    test_handshake_burst();
    test_plaintext_hello_dropped();
    printf("%d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
