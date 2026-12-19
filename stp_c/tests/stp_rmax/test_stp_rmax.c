/*
 * test_stp_rmax.c -- per-association receive maximum (cx_stp_config
 * receive_max / receive_max_default, cx_stp_listen_config, the
 * cx_stp_try_receive_max control ring) and the association-exact commands
 * (cx_stp_close_exact, link-id reuse), C initiators against a C responder
 * over loopback UDP.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "cx_stp.h"
#include "cx_stp_server.h"
#include "cx_crypto.h"
#include "cx_platform.h"
#include "stp_internal.h"               /* next_id, for the id-wrap test */

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

#define MAXL 64
#define MAXEV 64

typedef struct side {
    cx_stp *s;
    int connected, disconnected, failed, msgs;
    uint64_t bytes;
    size_t last_len;
    int reasons[16];
    uint32_t gen[MAXL];
    uint8_t hash[MAXL][64];
    cx_link_id last;
    int nrm;                            /* RECEIVE_MAX completions */
    uint64_t rm_token[MAXEV];
    int rm_status[MAXEV];
    size_t rm_value[MAXEV];
} side;

static void on_event(void *ctx, cx_stp_event *ev)
{
    side *d = ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED:
        d->connected++;
        d->last = ev->link;
        if (ev->link < MAXL) {
            d->gen[ev->link] = ev->generation;
            memcpy(d->hash[ev->link], ev->handshake_hash, 64);
        }
        break;
    case CX_STP_EV_MESSAGE:
        d->msgs++;
        d->bytes += ev->msg_len;
        d->last_len = ev->msg_len;
        free(ev->msg);
        break;
    case CX_STP_EV_DISCONNECTED:
        d->disconnected++;
        if (ev->reason < 16) d->reasons[ev->reason]++;
        break;
    case CX_STP_EV_CONNECT_FAILED:
        d->failed++;
        break;
    case CX_STP_EV_RECEIVE_MAX:
        if (d->nrm < MAXEV) {
            d->rm_token[d->nrm] = ev->token;
            d->rm_status[d->nrm] = (int)ev->rmax_status;
            d->rm_value[d->nrm] = ev->receive_max;
        }
        d->nrm++;
        break;
    default:
        break;
    }
}

/* A pipe client whose datagrams leave through one UDP socket (so a client
 * restart reaches the server as a replacement of the same peer). */
typedef struct relay {
    int fd;
    struct sockaddr_in to;
    cx_stp *cl;
    cx_link_id link;
    cx_ip src;
} relay;

static cx_err relay_send(void *ctx, cx_link_id link, const uint8_t *p, size_t n)
{
    relay *r = ctx;
    (void)link;
    (void)sendto(r->fd, p, n, 0, (struct sockaddr *)&r->to, sizeof r->to);
    return CX_OK;
}

static cx_err relay_source(void *ctx, const cx_ip *peer, uint16_t port, cx_ip *src)
{
    relay *r = ctx;
    (void)peer; (void)port;
    *src = r->src;
    return CX_OK;
}

static void relay_pump(relay *r, cx_ns now)
{
    uint8_t buf[10000];
    for (;;) {
        ssize_t n = recv(r->fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n < 0) return;
        cx_stp_test_deliver(r->cl, r->link, buf, (size_t)n, now);
    }
}

typedef bool (*until_fn)(void *);

static void run(cx_stp **ss, int ns, relay *rl, until_fn until, void *arg, double seconds)
{
    static struct pollfd fds[512];
    cx_ns end = cx_now() + (cx_ns)(seconds * 1e9);
    while (!until(arg)) {
        cx_ns now = cx_now();
        if (now >= end) return;
        size_t n = 0;
        cx_ns d = end;
        for (int i = 0; i < ns; i++) {
            n += cx_stp_pollfds(ss[i], fds + n, 500 - n);
            cx_ns x = cx_stp_next_deadline(ss[i]);
            if (x < d) d = x;
        }
        if (rl) { fds[n].fd = rl->fd; fds[n].events = POLLIN; fds[n].revents = 0; n++; }
        int ms = d <= now ? 0 : (int)((d - now + 999999) / 1000000);
        if (ms > 50) ms = 50;
        (void)poll(fds, n, ms);
        now = cx_now();
        if (rl) relay_pump(rl, now);
        for (int i = 0; i < ns; i++) cx_stp_poll(ss[i], fds, n, now);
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
        base = e ? atoi(e) : 41300;
    }
    return (uint16_t)(base + used++);
}

/* Each server's listening public key (cx_stp_try_listen takes the secret;
 * the endpoint a client dials needs the public half). */
static struct { cx_stp *s; uint8_t pub[32]; } srv_keys[64];

static void srv_key_set(cx_stp *s, const uint8_t sec[32])
{
    for (size_t i = 0; i < sizeof srv_keys / sizeof srv_keys[0]; i++)
        if (!srv_keys[i].s || srv_keys[i].s == s) {
            srv_keys[i].s = s;
            cx_x25519_base(srv_keys[i].pub, sec);
            return;
        }
}

static void srv_key_get(cx_stp *s, uint8_t pub[32])
{
    for (size_t i = 0; i < sizeof srv_keys / sizeof srv_keys[0]; i++)
        if (srv_keys[i].s == s) { memcpy(pub, srv_keys[i].pub, 32); return; }
    memset(pub, 0, 32);
}

static cx_stp *server_new(side *sv, const uint8_t sec[32], size_t ceil, size_t def)
{
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cx_stp *s = NULL;
    if (cx_stp_new(&cfg, on_event, sv, &s) != CX_OK) return NULL;
    cx_ip lo;
    memset(&lo, 0, sizeof lo);
    lo.a[10] = lo.a[11] = 0xff;
    lo.a[12] = 127; lo.a[15] = 1;
    cx_stp_listen_config lc;
    memset(&lc, 0, sizeof lc);
    lc.bind = &lo;
    lc.port = next_port();
    lc.receive_max = ceil;
    lc.receive_max_default = def;
    if (cx_stp_listen(s, &lc) != CX_OK) { cx_stp_destroy(s); return NULL; }
    if (!cx_stp_try_listen(s, sec)) { cx_stp_destroy(s); return NULL; }
    srv_key_set(s, sec);
    sv->s = s;
    return s;
}

static cx_stp *client_new(side *cl, size_t ceil, size_t def)
{
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.receive_max = ceil;
    cfg.receive_max_default = def;
    cx_stp *s = NULL;
    if (cx_stp_new(&cfg, on_event, cl, &s) != CX_OK) return NULL;
    cl->s = s;
    return s;
}

static cx_endpoint server_ep(cx_stp *sv)
{
    cx_endpoint ep;
    memset(&ep, 0, sizeof ep);
    ep.host.a[10] = ep.host.a[11] = 0xff;
    ep.host.a[12] = 127; ep.host.a[15] = 1;
    ep.port = cx_stp_listen_port(sv);
    srv_key_get(sv, ep.key);
    return ep;
}

static uint8_t *pattern(size_t n)
{
    uint8_t *m = malloc(n + 1);
    for (size_t i = 0; i < n; i++) m[i] = (uint8_t)(i * 13 + 5);
    return m;
}

static cx_err send_n(cx_stp *s, cx_link_id link, uint32_t gen, size_t n)
{
    uint8_t *m = pattern(n);
    cx_err e = cx_stp_send(s, link, gen, m, n, NULL);
    free(m);
    return e;
}

/* A connected pair: server limits (ceil, def), client connected directly. */
typedef struct pair {
    side sd, cd;
    cx_stp *sv, *cl;
    cx_link_id link;                    /* the client's link */
    cx_stp *both[2];
} pair;

static bool pair_up(pair *p, size_t ceil, size_t def)
{
    memset(p, 0, sizeof *p);
    uint8_t ssec[32], csec[32];
    cx_random(ssec, 32);
    cx_random(csec, 32);
    p->sv = server_new(&p->sd, ssec, ceil, def);
    p->cl = client_new(&p->cd, 0, 0);
    if (!p->sv || !p->cl) return false;
    cx_endpoint ep = server_ep(p->sv);
    if (cx_stp_connect(p->cl, &ep, csec, &p->link) != CX_OK) return false;
    p->both[0] = p->sv; p->both[1] = p->cl;
    cnt c = { &p->cd.connected, 1 };
    run(p->both, 2, NULL, reached, &c, 5);
    if (send_n(p->cl, p->link, p->cd.gen[p->link], 1) != CX_OK) return false;
    cnt c2 = { &p->sd.msgs, 1 };                    /* confirms the server side too */
    run(p->both, 2, NULL, reached, &c2, 5);
    return p->sd.connected == 1 && p->sd.msgs == 1;
}

static void pair_down(pair *p)
{
    cx_stp_destroy(p->cl);
    cx_stp_destroy(p->sv);
}

/* Push one control and pump until its completion arrives. */
static int control(pair *p, cx_stp *s, side *d, cx_link_id link, const uint8_t hash[64],
                   size_t bytes, uint64_t token)
{
    int before = d->nrm;
    CHECK(cx_stp_try_receive_max(s, link, hash, bytes, token) == CX_OK);
    cnt c = { &d->nrm, before + 1 };
    run(p->both, 2, NULL, reached, &c, 2);
    if (d->nrm != before + 1) return -1;
    CHECK(d->rm_token[before] == token);
    return d->rm_status[before];
}

/* ------------------------------------------------------------------ tests */

/* The configured default admits up to it; a fragmented message above it
 * closes the association (PROTOCOL), as Rust/Brevis do. */
static void test_default(void)
{
    pair p;
    CHECK(pair_up(&p, 0, 100000));
    cx_link_id peer = p.sd.last;
    CHECK(send_n(p.cl, p.link, p.cd.gen[p.link], 100000) == CX_OK);
    cnt c = { &p.sd.msgs, 2 };
    run(p.both, 2, NULL, reached, &c, 5);
    CHECK(p.sd.msgs == 2 && p.sd.last_len == 100000);
    CHECK(send_n(p.cl, p.link, p.cd.gen[p.link], 100001) == CX_OK);
    cnt d = { &p.sd.disconnected, 1 };
    run(p.both, 2, NULL, reached, &d, 5);
    CHECK(p.sd.msgs == 2 && p.sd.reasons[CX_STP_R_PROTOCOL] == 1);
    (void)peer;
    pair_down(&p);

    /* config validation */
    side x = { 0 };
    CHECK(client_new(&x, 2000000, 2000001) == NULL);
    uint8_t sec[32];
    cx_random(sec, 32);
    CHECK(server_new(&x, sec, 2000000, 2000001) == NULL);
    printf("default: ok\n");
}

/* Raise then lower one association at run time, through the ring. A
 * single-packet message over the maximum is withheld (not delivered, the
 * association lives); after a raise a new one gets through. */
static void test_raise_lower(void)
{
    pair p;
    CHECK(pair_up(&p, 4u << 20, 10));
    cx_link_id peer = p.sd.last;
    uint8_t *h = p.sd.hash[peer];
    CHECK(send_n(p.cl, p.link, p.cd.gen[p.link], 20) == CX_OK);   /* one packet, over 10 */
    run(p.both, 2, NULL, never, NULL, 0.5);
    CHECK(p.sd.msgs == 1 && p.sd.disconnected == 0);
    CHECK(control(&p, p.sv, &p.sd, peer, h, 300000, 11) == CX_STP_RMAX_APPLIED);
    CHECK(p.sd.rm_value[0] == 300000);
    /* the withheld datagram has no receipt: startup retention (on by
     * default, PROTOCOL.md "Startup retention") resends the message whole,
     * and after the raise it lands, as in Rust ("withheld like a memory
     * refusal and retransmitted later"); a new one lands too */
    int base = p.sd.msgs;
    CHECK(send_n(p.cl, p.link, p.cd.gen[p.link], 20) == CX_OK);
    cnt c = { &p.sd.msgs, base + 2 };
    run(p.both, 2, NULL, reached, &c, 5);
    CHECK(p.sd.msgs == base + 2 && p.sd.last_len == 20);
    CHECK(send_n(p.cl, p.link, p.cd.gen[p.link], 250000) == CX_OK);
    cnt c3 = { &p.sd.msgs, base + 3 };
    run(p.both, 2, NULL, reached, &c3, 5);
    CHECK(p.sd.msgs == base + 3 && p.sd.last_len == 250000);
    /* invalid values change nothing */
    CHECK(control(&p, p.sv, &p.sd, peer, h, 0, 12) == CX_STP_RMAX_INVALID);
    CHECK(control(&p, p.sv, &p.sd, peer, h, ((size_t)4 << 20) + 1, 13) == CX_STP_RMAX_INVALID);
    CHECK(control(&p, p.sv, &p.sd, peer, h, (size_t)4 << 20, 17) == CX_STP_RMAX_APPLIED);
    CHECK(control(&p, p.sv, &p.sd, 9999, h, 1000, 14) == CX_STP_RMAX_UNKNOWN);
    /* lower: 20000 passes, 20001 closes */
    CHECK(control(&p, p.sv, &p.sd, peer, h, 20000, 15) == CX_STP_RMAX_APPLIED);
    CHECK(send_n(p.cl, p.link, p.cd.gen[p.link], 20000) == CX_OK);
    cnt c4 = { &p.sd.msgs, base + 4 };
    run(p.both, 2, NULL, reached, &c4, 5);
    CHECK(p.sd.msgs == base + 4);
    CHECK(send_n(p.cl, p.link, p.cd.gen[p.link], 20001) == CX_OK);
    cnt d = { &p.sd.disconnected, 1 };
    run(p.both, 2, NULL, reached, &d, 5);
    CHECK(p.sd.msgs == base + 4 && p.sd.reasons[CX_STP_R_PROTOCOL] == 1);
    /* the association is gone: a control for it is UNKNOWN */
    CHECK(control(&p, p.sv, &p.sd, peer, h, 1000, 16) == CX_STP_RMAX_UNKNOWN);
    pair_down(&p);

    /* the client side: its own default and ring */
    pair q;
    memset(&q, 0, sizeof q);
    uint8_t ssec[32], csec[32];
    cx_random(ssec, 32);
    cx_random(csec, 32);
    q.sv = server_new(&q.sd, ssec, 0, 0);
    q.cl = client_new(&q.cd, 0, 3000);
    CHECK(q.sv && q.cl);
    cx_endpoint ep = server_ep(q.sv);
    CHECK(cx_stp_connect(q.cl, &ep, csec, &q.link) == CX_OK);
    q.both[0] = q.sv; q.both[1] = q.cl;
    cnt cc = { &q.cd.connected, 1 };
    run(q.both, 2, NULL, reached, &cc, 5);
    CHECK(send_n(q.cl, q.link, q.cd.gen[q.link], 1) == CX_OK);
    cnt sc = { &q.sd.msgs, 1 };
    run(q.both, 2, NULL, reached, &sc, 5);
    cx_link_id sp = q.sd.last;
    CHECK(control(&q, q.cl, &q.cd, q.link, q.cd.hash[q.link], 50000, 21) == CX_STP_RMAX_APPLIED);
    CHECK(send_n(q.sv, sp, q.sd.gen[sp], 40000) == CX_OK);
    cnt m1 = { &q.cd.msgs, 1 };
    run(q.both, 2, NULL, reached, &m1, 5);
    CHECK(q.cd.msgs == 1 && q.cd.last_len == 40000);
    pair_down(&q);
    printf("raise/lower: ok\n");
}

/* A message that already holds data keeps the maximum it was admitted
 * under: lowering mid-message does not break it; the next one is judged by
 * the new value. */
static void test_inflight(void)
{
    pair p;
    CHECK(pair_up(&p, 0, 0));
    cx_link_id peer = p.sd.last;
    size_t big = 8u << 20;
    CHECK(send_n(p.cl, p.link, p.cd.gen[p.link], big) == CX_OK);
    /* pump until the server holds part of it */
    uint64_t got = 0, total = 0;
    cx_ns end = cx_now() + 5000000000ll;
    while (cx_now() < end) {
        run(p.both, 2, NULL, never, NULL, 0.002);
        got = total = 0;
        (void)cx_stp_recv_progress(p.sv, peer, 0, &got, &total, NULL);
        if (got > 0 || p.sd.msgs > 1) break;
    }
    CHECK(got > 0 && got < big && p.sd.msgs == 1);
    CHECK(control(&p, p.sv, &p.sd, peer, p.sd.hash[peer], 10000, 31) == CX_STP_RMAX_APPLIED);
    cnt c = { &p.sd.msgs, 2 };
    run(p.both, 2, NULL, reached, &c, 20);
    CHECK(p.sd.msgs == 2 && p.sd.last_len == big && p.sd.disconnected == 0);
    run(p.both, 2, NULL, never, NULL, 0.3);    /* late resends of the delivered message are stale */
    CHECK(p.sd.disconnected == 0);
    CHECK(send_n(p.cl, p.link, p.cd.gen[p.link], 10001) == CX_OK);
    cnt d = { &p.sd.disconnected, 1 };
    run(p.both, 2, NULL, reached, &d, 5);
    CHECK(p.sd.msgs == 2 && p.sd.reasons[CX_STP_R_PROTOCOL] == 1);
    pair_down(&p);
    printf("inflight: ok (lowered at %llu of %zu bytes)\n", (unsigned long long)got, big);
}

/* Replacement: the new association starts from the default, and commands
 * naming the old association (by hash) are refused, not applied to the new
 * one: the race of an app command meant for A landing on B. */
static void test_replace(void)
{
    side sd = { 0 }, cd = { 0 };
    uint8_t ssec[32], csec[32];
    cx_random(ssec, 32);
    cx_random(csec, 32);
    cx_stp *sv = server_new(&sd, ssec, 0, 30000);
    cx_stp *cl = client_new(&cd, 0, 0);
    if (!sv || !cl) { CHECK(0); return; }
    relay r;
    memset(&r, 0, sizeof r);
    r.fd = socket(AF_INET, SOCK_DGRAM, 0);
    r.to.sin_family = AF_INET;
    r.to.sin_port = htons(cx_stp_listen_port(sv));
    r.to.sin_addr.s_addr = htonl(0x7f000001);
    r.cl = cl;
    r.src.a[10] = r.src.a[11] = 0xff;
    r.src.a[12] = 10; r.src.a[15] = 1;
    cx_stp_test_pipe pp = { relay_send, &r, relay_source, NULL };
    cx_stp_test_use_pipe(cl, &pp);
    cx_endpoint ep = server_ep(sv);
    ep.host.a[12] = 192; ep.host.a[13] = 0; ep.host.a[14] = 2; ep.host.a[15] = 1;
    CHECK(cx_stp_connect(cl, &ep, csec, &r.link) == CX_OK);
    pair p;                                         /* only for control()/run() */
    memset(&p, 0, sizeof p);
    p.both[0] = sv; p.both[1] = cl;
    cnt c = { &cd.connected, 1 };
    run(p.both, 2, &r, reached, &c, 5);
    CHECK(send_n(cl, r.link, cd.gen[r.link], 1) == CX_OK);
    cnt s1 = { &sd.msgs, 1 };
    run(p.both, 2, &r, reached, &s1, 5);
    CHECK(sd.connected == 1);
    cx_link_id peer = sd.last;
    uint8_t ha[64], cha[64];
    memcpy(ha, sd.hash[peer], 64);
    memcpy(cha, cd.hash[r.link], 64);
    uint32_t ga = sd.gen[peer];

    /* raise A to 200000 (ring), and prove it */
    int before = sd.nrm;
    CHECK(cx_stp_try_receive_max(sv, peer, ha, 200000, 41) == CX_OK);
    cnt e = { &sd.nrm, before + 1 };
    run(p.both, 2, &r, reached, &e, 2);
    CHECK(sd.nrm == before + 1 && sd.rm_status[before] == CX_STP_RMAX_APPLIED);
    CHECK(send_n(cl, r.link, cd.gen[r.link], 100000) == CX_OK);
    cnt s2 = { &sd.msgs, 2 };
    run(p.both, 2, &r, reached, &s2, 5);
    CHECK(sd.msgs == 2);

    /* A control naming A, admitted before the replacement and applied after it */
    run(p.both, 2, &r, never, NULL, 0.3);
    r.src.a[15] = 2;
    cx_stp_network_changed(cl);
    cnt c2 = { &cd.connected, 2 };
    run(p.both, 2, &r, reached, &c2, 10);
    CHECK(send_n(cl, r.link, cd.gen[r.link], 1) == CX_OK);
    cnt s3 = { &sd.connected, 2 };
    run(p.both, 2, &r, reached, &s3, 5);
    CHECK(sd.connected == 2 && sd.last == peer && sd.gen[peer] == ga + 1);
    CHECK(memcmp(sd.hash[peer], ha, 64) != 0);
    before = sd.nrm;
    CHECK(cx_stp_try_receive_max(sv, peer, ha, 200000, 42) == CX_OK);      /* stale A */
    CHECK(cx_stp_try_receive_max(sv, peer, sd.hash[peer], 25000, 43) == CX_OK);
    cnt e2 = { &sd.nrm, before + 2 };
    run(p.both, 2, &r, reached, &e2, 2);
    CHECK(sd.nrm == before + 2);
    CHECK(sd.rm_token[before] == 42 && sd.rm_status[before] == CX_STP_RMAX_STALE);
    CHECK(sd.rm_token[before + 1] == 43 && sd.rm_status[before + 1] == CX_STP_RMAX_APPLIED);
    /* client side: its old association's hash is stale too */
    before = cd.nrm;
    CHECK(cx_stp_try_receive_max(cl, r.link, cha, 50000, 44) == CX_OK);
    cnt e3 = { &cd.nrm, before + 1 };
    run(p.both, 2, &r, reached, &e3, 2);
    CHECK(cd.nrm == before + 1 && cd.rm_status[before] == CX_STP_RMAX_STALE);
    /* close_exact naming A leaves B up; the stale send of A's generation too */
    CHECK(cx_stp_close_exact(sv, peer, ha) == CX_E_CLOSED);
    CHECK(cx_stp_send(sv, peer, ga, (const uint8_t *)"x", 1, NULL) == CX_E_CLOSED);
    /* B started from the default (30000), lowered to 25000 by its own
     * control: A's raise did not carry over */
    int msgs = sd.msgs;
    CHECK(send_n(cl, r.link, cd.gen[r.link], 25000) == CX_OK);
    cnt s4 = { &sd.msgs, msgs + 1 };
    run(p.both, 2, &r, reached, &s4, 5);
    CHECK(sd.msgs == msgs + 1);
    CHECK(send_n(cl, r.link, cd.gen[r.link], 100000) == CX_OK);
    int disc = sd.disconnected;
    cnt d = { &sd.disconnected, disc + 1 };
    run(p.both, 2, &r, reached, &d, 5);
    CHECK(sd.msgs == msgs + 1 && sd.disconnected == disc + 1);
    CHECK(sd.reasons[CX_STP_R_PROTOCOL] == 1);
    close(r.fd);
    cx_stp_destroy(cl);
    cx_stp_destroy(sv);
    printf("replace: ok\n");
}

/* close_exact with the current hash closes. */
static void test_close_exact(void)
{
    pair p;
    CHECK(pair_up(&p, 0, 0));
    cx_link_id peer = p.sd.last;
    uint8_t bad[64];
    memset(bad, 0x5a, 64);
    CHECK(cx_stp_close_exact(p.sv, peer, bad) == CX_E_CLOSED);
    CHECK(cx_stp_send(p.sv, peer, p.sd.gen[peer], (const uint8_t *)"x", 1, NULL) == CX_OK);
    CHECK(cx_stp_close_exact(p.sv, peer, p.sd.hash[peer]) == CX_OK);
    CHECK(cx_stp_send(p.sv, peer, p.sd.gen[peer], (const uint8_t *)"x", 1, NULL) == CX_E_CLOSED);
    CHECK(cx_stp_close_exact(p.cl, p.link, p.cd.hash[p.link]) == CX_OK);
    pair_down(&p);
    printf("close_exact: ok\n");
}

/* Link ids never collide with a live link after the counter wraps, so a
 * (link, generation) command can never reach another connection. */
static void test_id_wrap(void)
{
    side cd = { 0 };
    cx_stp *cl = client_new(&cd, 0, 0);
    CHECK(cl != NULL);
    cx_endpoint ep;
    memset(&ep, 0, sizeof ep);
    ep.host.a[10] = ep.host.a[11] = 0xff;
    ep.host.a[12] = 127; ep.host.a[15] = 1;
    ep.port = 9;                                    /* nobody answers */
    uint8_t sec[32], other[32];
    cx_random(sec, 32);
    cx_random(other, 32);
    cx_x25519_base(ep.key, other);
    cx_link_id a = 0, b = 0, c = 0, d = 0, f = 0;
    CHECK(cx_stp_connect(cl, &ep, sec, &a) == CX_OK && a == 1);
    cx_stp_close(cl, a);                            /* id 1 is free again */
    CHECK(cx_stp_connect(cl, &ep, sec, &b) == CX_OK && b == 2);     /* live */
    cl->next_id = UINT32_MAX;
    CHECK(cx_stp_connect(cl, &ep, sec, &c) == CX_OK && c == UINT32_MAX);
    CHECK(cx_stp_connect(cl, &ep, sec, &d) == CX_OK && d == 1);     /* 0 skipped */
    CHECK(cx_stp_connect(cl, &ep, sec, &f) == CX_OK && f == 3);     /* live 2 skipped */
    cx_stp_destroy(cl);
    printf("id_wrap: ok\n");
}

/* The ring from other threads: many controls admitted concurrently are all
 * completed exactly once, with their own tokens. */
typedef struct pusher { cx_stp *s; cx_link_id link; const uint8_t *hash; uint64_t base; } pusher;
static void *push_thread(void *arg)
{
    pusher *u = arg;
    for (uint64_t i = 0; i < 16; i++)
        (void)cx_stp_try_receive_max(u->s, u->link, u->hash, 10000 + (size_t)i, u->base + i);
    return NULL;
}

static void test_threads(void)
{
    pair p;
    CHECK(pair_up(&p, 0, 0));
    cx_link_id peer = p.sd.last;
    pthread_t t[3];
    pusher u[3];
    for (int i = 0; i < 3; i++) {
        u[i] = (pusher){ p.sv, peer, p.sd.hash[peer], (uint64_t)(i + 1) * 1000 };
        pthread_create(&t[i], NULL, push_thread, &u[i]);
    }
    for (int i = 0; i < 3; i++) pthread_join(t[i], NULL);
    cnt c = { &p.sd.nrm, 48 };
    run(p.both, 2, NULL, reached, &c, 2);
    CHECK(p.sd.nrm == 48);
    uint64_t seen[3] = { 0 };
    for (int i = 0; i < 48 && i < MAXEV; i++) {
        CHECK(p.sd.rm_status[i] == CX_STP_RMAX_APPLIED);
        uint64_t k = p.sd.rm_token[i] / 1000 - 1, j = p.sd.rm_token[i] % 1000;
        if (k < 3) { CHECK(j == seen[k]); seen[k]++; }  /* per-thread order kept */
    }
    CHECK(seen[0] == 16 && seen[1] == 16 && seen[2] == 16);
    pair_down(&p);
    printf("threads: ok\n");
}

int main(void)
{
    test_default();
    test_raise_lower();
    test_inflight();
    test_replace();
    test_close_exact();
    test_id_wrap();
    test_threads();
    printf("%d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
