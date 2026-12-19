/*
 * test_stp_server.c -- the responder endpoint (cx_stp_server.h) against C
 * initiators over loopback UDP.
 *
 *   test_stp_server            functional checks (exit 1 on any failure)
 *   test_stp_server idle N S   N idle peers, report server CPU over S seconds
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#include "cx_stp.h"
#include "cx_stp_server.h"
#include "cx_crypto.h"
#include "cx_platform.h"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

#define MAXL 1024

typedef struct side {
    cx_stp *s;
    bool echo;                          /* server: echo every message back */
    bool greet;                         /* client: send a 1-byte and a 1000-byte message on CONNECTED */
    int connected, disconnected, failed, msgs;
    uint64_t bytes, sum;
    int reasons[16];
    uint64_t magic2;
    uint32_t gen[MAXL + 64];            /* by link id (small ids) */
    bool up[MAXL + 64];
    cx_link_id last;
} side;

static uint64_t fnv(const uint8_t *p, size_t n)
{
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 1099511628211ull;
    return h;
}

static void on_event(void *ctx, cx_stp_event *ev)
{
    side *d = ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED:
        d->connected++;
        d->magic2 = ev->magic2;
        d->last = ev->link;
        if (ev->link < MAXL + 64) { d->gen[ev->link] = ev->generation; d->up[ev->link] = true; }
        if (d->greet) {
            static uint8_t m[1000];
            (void)cx_stp_send(d->s, ev->link, ev->generation, m, 1, NULL);
            (void)cx_stp_send(d->s, ev->link, ev->generation, m, sizeof m, NULL);
        }
        break;
    case CX_STP_EV_MESSAGE:
        d->msgs++;
        d->bytes += ev->msg_len;
        d->sum += fnv(ev->msg, ev->msg_len);
        if (d->echo) (void)cx_stp_send(d->s, ev->link, ev->generation, ev->msg, ev->msg_len, NULL);
        free(ev->msg);
        break;
    case CX_STP_EV_DISCONNECTED:
        d->disconnected++;
        if (ev->reason < 16) d->reasons[ev->reason]++;
        if (ev->link < MAXL + 64 && d->gen[ev->link] == ev->generation) d->up[ev->link] = false;
        break;
    case CX_STP_EV_CONNECT_FAILED:
        d->failed++;
        break;
    default:
        break;
    }
}

/* ------------------------------------------------- a relaying test pipe */

/* A pipe client whose datagrams leave through one raw UDP socket, so all
 * its associations share one source port (as a NAT-kept or roaming-free
 * initiator would): a restart then reaches the server as a replacement. */
typedef struct relay {
    int fd;
    struct sockaddr_in to;
    cx_stp *cl;
    cx_link_id link;
    double loss;                        /* drop probability, both ways */
    cx_ip src;
} relay;

static bool drop(double p)
{
    return p > 0 && (double)rand() / RAND_MAX < p;
}

static cx_err relay_send(void *ctx, cx_link_id link, const uint8_t *p, size_t n)
{
    relay *r = ctx;
    (void)link;
    if (drop(r->loss)) return CX_OK;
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
        if (drop(r->loss)) continue;
        cx_stp_test_deliver(r->cl, r->link, buf, (size_t)n, now);
    }
}

/* -------------------------------------------------------------- the loop */

typedef bool (*until_fn)(void *);

static void run(cx_stp **ss, int ns, relay **rs, int nr, until_fn until, void *arg, double seconds)
{
    static struct pollfd fds[4096];
    cx_ns end = cx_now() + (cx_ns)(seconds * 1e9);
    while (!until(arg)) {
        cx_ns now = cx_now();
        if (now >= end) return;
        size_t n = 0;
        cx_ns d = end;
        for (int i = 0; i < ns; i++) {
            n += cx_stp_pollfds(ss[i], fds + n, 4096 - 64 - n);
            cx_ns x = cx_stp_next_deadline(ss[i]);
            if (x < d) d = x;
        }
        for (int i = 0; i < nr; i++) {
            fds[n].fd = rs[i]->fd;
            fds[n].events = POLLIN;
            fds[n].revents = 0;
            n++;
        }
        int ms = d <= now ? 0 : (int)((d - now + 999999) / 1000000);
        if (ms > 100) ms = 100;
        (void)poll(fds, n, ms);
        now = cx_now();
        for (int i = 0; i < nr; i++) relay_pump(rs[i], now);
        for (int i = 0; i < ns; i++) cx_stp_poll(ss[i], fds, n, now);
    }
}

static bool never(void *a) { (void)a; return false; }
typedef struct cnt { int *v; int want; } cnt;
static bool reached(void *a) { cnt *c = a; return *c->v >= c->want; }
static bool reached64(void *a) { uint64_t **p = a; return *p[0] >= *p[1]; }

/* Listening ports come from STP_TEST_PORT (default 41100) upward, one per
 * server, so parallel test runs can be given disjoint ranges. */
static uint16_t next_port(void)
{
    static int base = -1, used;
    if (base < 0) {
        const char *e = getenv("STP_TEST_PORT");
        base = e ? atoi(e) : 41100;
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

static cx_stp *server_new(side *sv, const uint8_t sec[32], const uint64_t *alpn, uint32_t alpn_n,
                          uint32_t max_peers)
{
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.alpn = alpn;
    cfg.alpn_n = alpn_n;
    cfg.i4t6_mode = 0;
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
    lc.max_peers = max_peers;
    lc.backlog = 512;
    if (cx_stp_listen(s, &lc) != CX_OK) { cx_stp_destroy(s); return NULL; }
    if (sec) {                                  /* NULL: socket only, no identity */
        if (!cx_stp_try_listen(s, sec)) { cx_stp_destroy(s); return NULL; }
        srv_key_set(s, sec);
    }
    sv->s = s;
    return s;
}

static cx_stp *client_new(side *cl, const uint64_t *alpn, uint32_t alpn_n)
{
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.alpn = alpn;
    cfg.alpn_n = alpn_n;
    cfg.i4t6_mode = 0;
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

/* ------------------------------------------------------------------ tests */

static void test_basic(void)
{
    side sd = { 0 }, cd = { 0 };
    uint8_t ssec[32], csec[32];
    cx_random(ssec, 32);
    cx_random(csec, 32);
    sd.echo = true;
    cx_stp *sv = server_new(&sd, ssec, NULL, 0, 0);
    cx_stp *cl = client_new(&cd, NULL, 0);
    CHECK(sv && cl);
    if (!sv || !cl) return;
    cx_endpoint ep = server_ep(sv);
    cx_link_id link = 0;
    CHECK(cx_stp_connect(cl, &ep, csec, &link) == CX_OK);
    cx_stp *both[2] = { sv, cl };
    cnt c = { &cd.connected, 1 };
    run(both, 2, NULL, 0, reached, &c, 5);
    CHECK(cd.connected == 1);
    cnt c2 = { &sd.connected, 1 };
    run(both, 2, NULL, 0, reached, &c2, 5);           /* confirmation needs a client packet */
    CHECK(sd.connected == 1);
    CHECK(sd.magic2 == CX_STP_MAGIC2_CURSUS && cd.magic2 == CX_STP_MAGIC2_CURSUS);
    cx_stp_peer pi;
    CHECK(cx_stp_peer_info(sv, sd.last, &pi) == CX_OK);
    uint8_t cpub[32];
    cx_x25519_base(cpub, csec);
    CHECK(memcmp(pi.key, cpub, 32) == 0);
    CHECK(pi.ip.a[12] == 127 && pi.magic2 == CX_STP_MAGIC2_CURSUS);

    /* messages both ways (the server echoes), small to multi-MB */
    size_t sizes[] = { 0, 1, 1000, 65536, 1 << 20, 5 << 20 };
    uint64_t want_sum = 0, want_bytes = 0;
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        uint8_t *m = malloc(sizes[i] + 1);
        for (size_t j = 0; j < sizes[i]; j++) m[j] = (uint8_t)(j * 7 + i);
        CHECK(cx_stp_send(cl, link, cd.gen[link], m, sizes[i], NULL) == CX_OK);
        want_sum += fnv(m, sizes[i]);
        want_bytes += sizes[i];
        free(m);
    }
    uint64_t *pair[2] = { &cd.bytes, &want_bytes };
    run(both, 2, NULL, 0, reached64, pair, 30);
    CHECK(sd.msgs == 6 && cd.msgs == 6);
    CHECK(sd.sum == want_sum && cd.sum == want_sum);
    CHECK(cd.bytes == want_bytes);

    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.peers == 1 && st.accepted == 1 && st.pending == 0);

    /* the client closes: the server keeps the peer until idle timeout;
     * a server-side close frees it */
    cx_stp_close(sv, sd.last);
    run(both, 2, NULL, 0, never, NULL, 0.2);
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.peers == 0);
    CHECK(cx_stp_send(sv, sd.last, 1, (const uint8_t *)"x", 1, NULL) == CX_E_CLOSED);
    cx_stp_destroy(cl);
    cx_stp_destroy(sv);
    printf("basic: ok\n");
}

static void test_alpn(void)
{
    const uint64_t X = 0x1111222233334444ull, Y = 0x5555666677778888ull;
    uint64_t sal[2] = { X, CX_STP_MAGIC2_CURSUS };
    side sd = { 0 }, c1 = { 0 }, c2 = { 0 }, c3 = { 0 };
    uint8_t ssec[32], csec[32];
    cx_random(ssec, 32);
    cx_random(csec, 32);
    cx_stp *sv = server_new(&sd, ssec, sal, 2, 0);
    uint64_t a1[1] = { Y }, a2[2] = { Y, X }, a3[2] = { CX_STP_MAGIC2_CURSUS, X };
    cx_stp *k1 = client_new(&c1, a1, 1), *k2 = client_new(&c2, a2, 2), *k3 = client_new(&c3, a3, 2);
    CHECK(sv && k1 && k2 && k3);
    if (!sv || !k1 || !k2 || !k3) return;
    uint64_t bad[2] = { X, X };
    side cb = { 0 };
    cx_stp *kb = NULL;
    cx_stp_config bc;
    memset(&bc, 0, sizeof bc);
    bc.alpn = bad;
    bc.alpn_n = 2;
    CHECK(cx_stp_new(&bc, on_event, &cb, &kb) == CX_E_ARG);    /* duplicates refused */
    cx_endpoint ep = server_ep(sv);
    cx_link_id l;
    CHECK(cx_stp_connect(k1, &ep, csec, &l) == CX_OK);
    CHECK(cx_stp_connect(k2, &ep, csec, &l) == CX_OK);
    CHECK(cx_stp_connect(k3, &ep, csec, &l) == CX_OK);
    cx_stp *all[4] = { sv, k1, k2, k3 };
    cnt c = { &sd.connected, 2 };
    run(all, 4, NULL, 0, reached, &c, 5);
    run(all, 4, NULL, 0, never, NULL, 0.3);
    CHECK(c1.connected == 0 && c2.connected == 1 && c3.connected == 1);
    CHECK(c2.magic2 == X || c3.magic2 == X);
    CHECK(c3.magic2 == CX_STP_MAGIC2_CURSUS);  /* the client's preference wins */
    CHECK(c2.magic2 == X);
    CHECK(sd.connected == 2);
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.bad_hello >= 1);
    cx_stp_destroy(k1);
    cx_stp_destroy(k2);
    cx_stp_destroy(k3);
    cx_stp_destroy(sv);
    printf("alpn: ok\n");
}

/* Many initiators at once: every one connects, each echo comes back. */
static void test_many(int n)
{
    side sd = { 0 }, cd = { 0 };
    uint8_t ssec[32];
    cx_random(ssec, 32);
    sd.echo = true;
    cx_stp *sv = server_new(&sd, ssec, NULL, 0, 0);
    cx_stp *cl = client_new(&cd, NULL, 0);
    CHECK(sv && cl);
    if (!sv || !cl) return;
    cx_endpoint ep = server_ep(sv);
    static cx_link_id links[MAXL];
    for (int i = 0; i < n; i++) {
        uint8_t csec[32];
        cx_random(csec, 32);
        CHECK(cx_stp_connect(cl, &ep, csec, &links[i]) == CX_OK);
    }
    cx_stp *both[2] = { sv, cl };
    cx_ns t0 = cx_now();
    cnt c = { &cd.connected, n };
    run(both, 2, NULL, 0, reached, &c, 30);
    double tc = (double)(cx_now() - t0) / 1e9;
    CHECK(cd.connected == n);
    uint64_t want = 0;
    for (int i = 0; i < n; i++) {
        uint8_t m[3000];
        for (size_t j = 0; j < sizeof m; j++) m[j] = (uint8_t)(i + j);
        if (cx_stp_send(cl, links[i], cd.gen[links[i]], m, sizeof m, NULL) == CX_OK) want += sizeof m;
    }
    uint64_t *pair[2] = { &cd.bytes, &want };
    run(both, 2, NULL, 0, reached64, pair, 30);
    CHECK(sd.connected == n);
    CHECK(cd.bytes == want && want == (uint64_t)n * 3000);
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.peers == (uint32_t)n && st.pending == 0 && st.backlog == 0);
    printf("many %d: all connected in %.3f s, echoes ok (handshakes %llu, dup hello %llu, backlog full %llu)\n",
           n, tc, (unsigned long long)st.handshakes, (unsigned long long)st.duplicate_hello,
           (unsigned long long)st.backlog_full);
    cx_stp_destroy(cl);
    cx_stp_destroy(sv);
}

/* Isolated per-peer send lanes (Rust 7e5322f): an initiator that stops
 * reading fills only its own lane (CX_E_AGAIN at the high-water mark);
 * another peer's bulk transfer keeps going at full speed meanwhile. */
static void test_stall(void)
{
    side sd = { 0 }, ad = { 0 }, bd = { 0 };
    uint8_t ssec[32], asec[32], bsec[32];
    cx_random(ssec, 32); cx_random(asec, 32); cx_random(bsec, 32);
    cx_stp *sv = server_new(&sd, ssec, NULL, 0, 0);
    cx_stp *ca = client_new(&ad, NULL, 0);
    cx_stp *cb = client_new(&bd, NULL, 0);
    if (!sv || !ca || !cb) { CHECK(0); return; }
    cx_endpoint ep = server_ep(sv);
    cx_link_id la, lb;
    CHECK(cx_stp_connect(ca, &ep, asec, &la) == CX_OK);
    CHECK(cx_stp_connect(cb, &ep, bsec, &lb) == CX_OK);
    cx_stp *all[3] = { sv, ca, cb };
    cnt c = { &sd.connected, 2 };
    run(all, 3, NULL, 0, reached, &c, 10);
    CHECK(sd.connected == 2);
    /* The server's links, told apart by their initiator's key. */
    cx_link_id sa = 0, sb = 0;
    uint8_t apub[32], bpub[32];
    cx_x25519_base(apub, asec);
    cx_x25519_base(bpub, bsec);
    for (cx_link_id l = 0; l < MAXL + 64; l++) {
        cx_stp_peer pi;
        if (!sd.up[l] || cx_stp_peer_info(sv, l, &pi) != CX_OK) continue;
        if (!memcmp(pi.key, apub, 32)) sa = l;
        if (!memcmp(pi.key, bpub, 32)) sb = l;
    }
    CHECK(sa && sb);
    if (!sa || !sb) goto out;
    /* b stops reading: from now on only the server and a are pumped. */
    static uint8_t chunk[256 * 1024];
    for (size_t j = 0; j < sizeof chunk; j++) chunk[j] = (uint8_t)(j * 7);
    int b_full = 0;
    uint64_t to_b = 0;
    for (int i = 0; i < 200 && !b_full; i++) {
        cx_err e = cx_stp_send(sv, sb, sd.gen[sb], chunk, sizeof chunk, NULL);
        if (e == CX_OK) to_b += sizeof chunk;
        else { CHECK(e == CX_E_AGAIN); b_full = 1; }
    }
    CHECK(b_full && to_b >= 4u << 20 && to_b < 16u << 20);
    cx_stp *two[2] = { sv, ca };
    uint64_t want = 32u << 20, queued = 0;
    cx_ns t0 = cx_now();
    while (ad.bytes < want && cx_now() - t0 < CX_MS(30000)) {
        while (queued < want && cx_stp_send(sv, sa, sd.gen[sa], chunk, sizeof chunk, NULL) == CX_OK)
            queued += sizeof chunk;
        uint64_t got = ad.bytes + sizeof chunk;
        uint64_t *pair[2] = { &ad.bytes, &got };
        run(two, 2, NULL, 0, reached64, pair, 1);
    }
    double t = (double)(cx_now() - t0) / 1e9;
    CHECK(ad.bytes == want);
    CHECK(bd.bytes == 0);
    printf("stall: b's lane full at %llu KiB (CX_E_AGAIN); a got %llu MiB in %.2f s meanwhile\n",
           (unsigned long long)(to_b >> 10), (unsigned long long)(ad.bytes >> 20), t);
out:
    cx_stp_destroy(cb);
    cx_stp_destroy(ca);
    cx_stp_destroy(sv);
}

/* Initiators that send at once on CONNECTED, before the responder has
 * seen anything but their ClientHello: nothing may be lost. */
static void test_greet(int n)
{
    side sd = { 0 }, cd = { 0 };
    uint8_t ssec[32];
    cx_random(ssec, 32);
    sd.echo = true;
    cd.greet = true;
    cx_stp *sv = server_new(&sd, ssec, NULL, 0, 0);
    cx_stp *cl = client_new(&cd, NULL, 0);
    if (!sv || !cl) { CHECK(0); return; }
    cx_endpoint ep = server_ep(sv);
    for (int i = 0; i < n; i++) {
        uint8_t csec[32];
        cx_random(csec, 32);
        cx_link_id l;
        CHECK(cx_stp_connect(cl, &ep, csec, &l) == CX_OK);
    }
    cx_stp *both[2] = { sv, cl };
    cnt c = { &cd.msgs, 2 * n };
    run(both, 2, NULL, 0, reached, &c, 20);
    CHECK(sd.msgs == 2 * n && cd.msgs == 2 * n);
    printf("greet %d: server got %d of %d, echoes %d\n", n, sd.msgs, 2 * n, cd.msgs);
    cx_stp_destroy(cl);
    cx_stp_destroy(sv);
}

/* max_peers: the excess is dropped, the admitted ones work. */
static void test_limit(void)
{
    side sd = { 0 }, cd = { 0 };
    uint8_t ssec[32];
    cx_random(ssec, 32);
    cx_stp *sv = server_new(&sd, ssec, NULL, 0, 5);
    cx_stp *cl = client_new(&cd, NULL, 0);
    if (!sv || !cl) { CHECK(0); return; }
    cx_endpoint ep = server_ep(sv);
    for (int i = 0; i < 8; i++) {
        uint8_t csec[32];
        cx_random(csec, 32);
        cx_link_id l;
        CHECK(cx_stp_connect(cl, &ep, csec, &l) == CX_OK);
    }
    cx_stp *both[2] = { sv, cl };
    run(both, 2, NULL, 0, never, NULL, 1.0);
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(cd.connected == 5 && st.peers == 5 && st.peers_full >= 3);
    cx_stp_destroy(cl);
    cx_stp_destroy(sv);
    printf("limit: ok\n");
}

/* A byte-identical ClientHello (a retry, a duplicate) is dropped before any
 * Noise work: one handshake for many copies. */
static void test_duplicate(void)
{
    side sd = { 0 };
    uint8_t ssec[32], csec[32], cpub[32];
    cx_random(ssec, 32);
    cx_random(csec, 32);
    cx_x25519_base(cpub, csec);
    cx_stp *sv = server_new(&sd, ssec, NULL, 0, 0);
    if (!sv) { CHECK(0); return; }
    cx_endpoint ep = server_ep(sv);
    cx_noise_hs hs;
    uint8_t hello[CX_NOISE_HELLO_BYTES], offer[CX_NOISE_OFFER_BYTES];
    memset(offer, 0, sizeof offer);
    offer[0] = 1;
    uint64_t m = CX_STP_MAGIC2_CURSUS;
    for (int i = 0; i < 8; i++) offer[1 + i] = (uint8_t)(m >> (8 * i));
    CHECK(cx_noise_ik_initiator_hello(&hs, hello, csec, cpub, ep.key, NULL, offer) == 0);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(ep.port) };
    to.sin_addr.s_addr = htonl(0x7f000001);
    for (int i = 0; i < 20; i++) sendto(fd, hello, sizeof hello, 0, (struct sockaddr *)&to, sizeof to);
    cx_stp *one[1] = { sv };
    run(one, 1, NULL, 0, never, NULL, 0.2);
    /* and again after it was answered */
    for (int i = 0; i < 5; i++) sendto(fd, hello, sizeof hello, 0, (struct sockaddr *)&to, sizeof to);
    run(one, 1, NULL, 0, never, NULL, 0.2);
    uint8_t rep[100];
    int replies = 0;
    while (recv(fd, rep, sizeof rep, MSG_DONTWAIT) == CX_NOISE_REPLY_BYTES) replies++;
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.handshakes == 1);
    CHECK(st.duplicate_hello == 24);
    CHECK(st.pending == 1 && sd.connected == 0);   /* unconfirmed: invisible */
    CHECK(replies >= 2);                           /* first + the 10 ms resend */
    close(fd);
    cx_noise_hs_wipe(&hs);
    cx_stp_destroy(sv);
    printf("duplicate: ok (%d ServerHellos)\n", replies);
}

/* A restarted initiator behind the same address and port: the server
 * replaces the association on confirmation (same link, next generation).
 * stopped: the server's identity stops listening first; under the strict
 * responder rule (SPEC.md 2026-12-16) the replacement hellos are dropped
 * unanswered and the old association keeps carrying messages. */
static void test_replace(bool stopped)
{
    side sd = { 0 }, cd = { 0 };
    uint8_t ssec[32], csec[32];
    cx_random(ssec, 32);
    cx_random(csec, 32);
    sd.echo = true;
    cx_stp *sv = server_new(&sd, ssec, NULL, 0, 0);
    cx_stp *cl = client_new(&cd, NULL, 0);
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
    ep.host.a[12] = 192; ep.host.a[13] = 0; ep.host.a[14] = 2; ep.host.a[15] = 1;   /* not loopback: path checks apply; the relay carries it */
    CHECK(cx_stp_connect(cl, &ep, csec, &r.link) == CX_OK);
    cx_stp *both[2] = { sv, cl };
    relay *rs[1] = { &r };
    cnt c = { &cd.connected, 1 };
    run(both, 2, rs, 1, reached, &c, 5);
    uint8_t msg[100] = { 1 };
    CHECK(cx_stp_send(cl, r.link, cd.gen[r.link], msg, sizeof msg, NULL) == CX_OK);
    cnt e = { &cd.msgs, 1 };
    run(both, 2, rs, 1, reached, &e, 5);
    CHECK(sd.connected == 1 && cd.msgs == 1);
    cx_link_id peer = sd.last;
    uint32_t g1 = sd.gen[peer];

    run(both, 2, rs, 1, never, NULL, 0.3);              /* past the 250 ms gate */
    if (stopped) {
        /* The initiator restarts (a second instance, same key, same source
         * address and port) after the server's key stopped listening. */
        uint8_t spub[32];
        cx_x25519_base(spub, ssec);
        cx_stp_stop_listen(sv, spub);
        side cd2 = { 0 };
        cx_stp *cl2 = client_new(&cd2, NULL, 0);
        if (!cl2) { CHECK(0); return; }
        relay r2 = r;                                   /* same socket: same source port */
        r2.cl = cl2;
        cx_stp_test_pipe pp2 = { relay_send, &r2, relay_source, NULL };
        cx_stp_test_use_pipe(cl2, &pp2);
        CHECK(cx_stp_connect(cl2, &ep, csec, &r2.link) == CX_OK);
        cx_stp *three[3] = { sv, cl, cl2 };
        run(three, 3, rs, 1, never, NULL, 2);           /* replies, if any, reach cl only */
        cx_stp_server_stats st;
        cx_stp_server_stats_get(sv, &st);
        CHECK(st.not_listening >= 1);                   /* the replacement hellos, dropped */
        CHECK(st.handshakes == 1 && st.replaced == 0 && st.peers == 1 && st.pending == 0);
        CHECK(cd2.connected == 0);
        CHECK(sd.connected == 1 && sd.disconnected == 0 && sd.up[peer] && sd.gen[peer] == g1);
        /* the old association still carries messages both ways */
        int was = cd.msgs;
        CHECK(cx_stp_send(cl, r.link, cd.gen[r.link], msg, sizeof msg, NULL) == CX_OK);
        cnt e3 = { &cd.msgs, was + 1 };
        run(three, 3, rs, 1, reached, &e3, 5);
        CHECK(cd.msgs == was + 1 && sd.msgs == 2);      /* echoed by the server */
        CHECK(cd.up[r.link] && cd.disconnected == 0);
        if (fails) printf("replace stopped: client conn %d disc %d msgs %d; restarted conn %d fail %d; server conn %d disc %d msgs %d hs %llu nl %llu refused %llu\n",
                          cd.connected, cd.disconnected, cd.msgs, cd2.connected, cd2.failed, sd.connected, sd.disconnected,
                          sd.msgs, (unsigned long long)st.handshakes, (unsigned long long)st.not_listening,
                          (unsigned long long)st.replace_refused);
        cx_stp_destroy(cl2);
        close(r.fd);
        cx_stp_destroy(cl);
        cx_stp_destroy(sv);
        printf("replace after stop_listen: refused (%llu hellos dropped), old association ok\n",
               (unsigned long long)st.not_listening);
        return;
    }
    r.src.a[15] = 2;                                    /* the client's source moves */
    cx_stp_network_changed(cl);
    cnt c2 = { &cd.connected, 2 };
    run(both, 2, rs, 1, reached, &c2, 10);
    CHECK(cd.connected == 2);
    CHECK(cx_stp_send(cl, r.link, cd.gen[r.link], msg, sizeof msg, NULL) == CX_OK);
    cnt e2 = { &cd.msgs, 2 };
    run(both, 2, rs, 1, reached, &e2, 5);
    CHECK(cd.msgs == 2);
    CHECK(sd.connected == 2 && sd.last == peer && sd.gen[peer] == g1 + 1);
    CHECK(sd.reasons[CX_STP_R_REPLACED] == 1);
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.peers == 1 && st.replaced == 1);
    if (fails) printf("replace: client conn %d fail %d disc %d; server conn %d disc %d hs %llu refused %llu dup %llu pending %u peers %u\n",
                      cd.connected, cd.failed, cd.disconnected, sd.connected, sd.disconnected,
                      (unsigned long long)st.handshakes, (unsigned long long)st.replace_refused,
                      (unsigned long long)st.duplicate_hello, st.pending, st.peers);
    close(r.fd);
    cx_stp_destroy(cl);
    cx_stp_destroy(sv);
    printf("replace: ok\n");
}

/* Bulk both ways over a lossy relay. */
static void test_lossy(void)
{
    side sd = { 0 }, cd = { 0 };
    uint8_t ssec[32], csec[32];
    cx_random(ssec, 32);
    cx_random(csec, 32);
    sd.echo = true;
    cx_stp *sv = server_new(&sd, ssec, NULL, 0, 0);
    cx_stp *cl = client_new(&cd, NULL, 0);
    if (!sv || !cl) { CHECK(0); return; }
    relay r;
    memset(&r, 0, sizeof r);
    r.fd = socket(AF_INET, SOCK_DGRAM, 0);
    r.to.sin_family = AF_INET;
    r.to.sin_port = htons(cx_stp_listen_port(sv));
    r.to.sin_addr.s_addr = htonl(0x7f000001);
    r.cl = cl;
    r.loss = 0.05;
    cx_stp_test_pipe pp = { relay_send, &r, NULL, NULL };
    cx_stp_test_use_pipe(cl, &pp);
    cx_endpoint ep = server_ep(sv);
    CHECK(cx_stp_connect(cl, &ep, csec, &r.link) == CX_OK);
    cx_stp *both[2] = { sv, cl };
    relay *rs[1] = { &r };
    cnt c = { &cd.connected, 1 };
    run(both, 2, rs, 1, reached, &c, 10);
    /* One message at a time: a newer message accepted into the same send
     * FIFO forgets the older one's sealed P4 units (PROTOCOL.md P4 forget
     * (b)), which at 5% loss can lose it by design. */
    uint64_t want = 0, wsum = 0;
    uint64_t *pair[2] = { &cd.bytes, &want };
    cx_ns t0 = cx_now();
    for (int i = 0; i < 8; i++) {
        size_t n = (size_t)(i + 1) * 100000;
        uint8_t *m = malloc(n);
        for (size_t j = 0; j < n; j++) m[j] = (uint8_t)(j ^ i);
        CHECK(cx_stp_send(cl, r.link, cd.gen[r.link], m, n, NULL) == CX_OK);
        want += n;
        wsum += fnv(m, n);
        free(m);
        run(both, 2, rs, 1, reached64, pair, 30);
    }
    CHECK(cd.bytes == want && cd.sum == wsum && sd.sum == wsum);
    printf("lossy 5%%: %.1f MB echoed in %.2f s\n", (double)want / 1e6, (double)(cx_now() - t0) / 1e9);
    close(r.fd);
    cx_stp_destroy(cl);
    cx_stp_destroy(sv);
}

static double cpu_s(void)
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_utime.tv_sec + ru.ru_stime.tv_sec + (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1e6;
}

/* The server's idle cost: N connected peers, no traffic; the clients run in
 * a child process so only the server's CPU is measured. */
static int idle(int n, double secs)
{
    uint8_t ssec[32];
    cx_random(ssec, 32);
    side sd = { 0 };
    cx_stp *sv = server_new(&sd, ssec, NULL, 0, 0);
    if (!sv) return 1;
    cx_endpoint ep = server_ep(sv);
    pid_t pid = fork();
    if (pid == 0) {
        side cd = { 0 };
        cx_stp *cl = client_new(&cd, NULL, 0);
        for (int i = 0; i < n; i++) {
            uint8_t csec[32];
            cx_random(csec, 32);
            cx_link_id l;
            cx_stp_connect(cl, &ep, csec, &l);
        }
        cx_stp *one[1] = { cl };
        run(one, 1, NULL, 0, never, NULL, secs + 30);
        _exit(0);
    }
    cx_stp *one[1] = { sv };
    cnt c = { &sd.connected, n };
    run(one, 1, NULL, 0, reached, &c, 30);
    run(one, 1, NULL, 0, never, NULL, 3);              /* settle: past the active probes */
    cx_stp_server_stats st0, st1;
    cx_stp_server_stats_get(sv, &st0);
    double c0 = cpu_s();
    cx_ns t0 = cx_now();
    run(one, 1, NULL, 0, never, NULL, secs);
    double used = cpu_s() - c0, wall = (double)(cx_now() - t0) / 1e9;
    cx_stp_server_stats_get(sv, &st1);
    printf("idle: %d peers connected=%d, server CPU %.4f s over %.1f s = %.3f%%, %llu passes (%.1f/s), %llu slow-lane roundings\n",
           n, sd.connected, used, wall, 100 * used / wall,
           (unsigned long long)(st1.passes - st0.passes), (double)(st1.passes - st0.passes) / wall,
           (unsigned long long)(st1.idle_ticks - st0.idle_ticks));
    kill(pid, 9);
    cx_stp_destroy(sv);
    return sd.connected == n ? 0 : 1;
}

/* Listening identities (SPEC "dynamic listen identities", Rust 07e470c
 * tests/listen.rs): the socket takes no identity, cx_stp_try_listen /
 * cx_stp_stop_listen change them at any time. */
/* ClientHellos dropped unanswered. */
static uint64_t not_listening(cx_stp *sv)
{
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    return st.not_listening + st.bad_hello;     /* bad_hello: other identities listen */
}

/* Dial sv at key `to` from a fresh client with a fresh identity; true when
 * it connects within `secs`. */
static bool dial(cx_stp *sv, const uint8_t to[32], double secs, side *cd, cx_stp **clp, cx_link_id *link)
{
    uint8_t csec[32];
    cx_random(csec, 32);
    memset(cd, 0, sizeof *cd);
    cx_stp *cl = client_new(cd, NULL, 0);
    if (!cl) return false;
    cx_endpoint ep = server_ep(sv);
    memcpy(ep.key, to, 32);
    if (cx_stp_connect(cl, &ep, csec, link) != CX_OK) { cx_stp_destroy(cl); return false; }
    cx_stp *both[2] = { sv, cl };
    cnt c = { &cd->connected, 1 };
    run(both, 2, NULL, 0, reached, &c, secs);
    *clp = cl;
    return cd->connected == 1;
}

static void test_listen(void)
{
    side sd = { 0 }, cd = { 0 }, cd2 = { 0 };
    sd.echo = true;
    uint8_t k1[32], k2[32], p1[32], p2[32];
    cx_random(k1, 32);
    cx_random(k2, 32);
    cx_x25519_base(p1, k1);
    cx_x25519_base(p2, k2);
    cx_stp *sv = server_new(&sd, NULL, NULL, 0, 0);   /* socket open, no identity */
    CHECK(sv != NULL);
    if (!sv) return;
    CHECK(cx_stp_listen_port(sv) != 0);
    CHECK(!cx_stp_try_listen(sv, NULL));
    cx_stp *cl = NULL, *cl2 = NULL;
    cx_link_id link = 0, link2 = 0;

    /* refused before listen: the hello is dropped, nothing answers */
    CHECK(!dial(sv, p1, 0.5, &cd, &cl, &link));
    CHECK(not_listening(sv) >= 1);

    /* listen after startup: the same client's resent hello now connects */
    CHECK(cx_stp_try_listen(sv, k1));
    {
        cx_stp *both[2] = { sv, cl };
        cnt c = { &cd.connected, 1 };
        run(both, 2, NULL, 0, reached, &c, 6);
        CHECK(cd.connected == 1);
    }

    /* several identities at once */
    CHECK(cx_stp_try_listen(sv, k2));
    CHECK(dial(sv, p2, 3, &cd2, &cl2, &link2));
    cx_stp_destroy(cl2);

    /* stop_listen keeps a live association: messages still flow both ways */
    cx_stp_stop_listen(sv, p1);
    cx_stp_stop_listen(sv, p1);                       /* unknown now: ignored */
    {
        cx_stp *both[2] = { sv, cl };
        uint8_t m[3000];
        memset(m, 7, sizeof m);
        CHECK(cx_stp_send(cl, link, cd.gen[link], m, sizeof m, NULL) == CX_OK);
        cnt c = { &cd.msgs, 1 };
        run(both, 2, NULL, 0, reached, &c, 3);
        CHECK(cd.msgs == 1 && cd.bytes == sizeof m);   /* echoed by the server */
        CHECK(cd.up[link]);
    }
    /* ... while a new client for the stopped key is refused, and k2 still
     * listens */
    uint64_t nl = not_listening(sv);
    CHECK(!dial(sv, p1, 0.5, &cd2, &cl2, &link2));
    CHECK(not_listening(sv) > nl);
    cx_stp_destroy(cl2);
    CHECK(dial(sv, p2, 3, &cd2, &cl2, &link2));
    cx_stp_destroy(cl2);

    /* try, try, stop before the pump runs: not listening */
    CHECK(cx_stp_try_listen(sv, k1));
    CHECK(cx_stp_try_listen(sv, k1));
    cx_stp_stop_listen(sv, p1);
    nl = not_listening(sv);
    CHECK(!dial(sv, p1, 0.5, &cd2, &cl2, &link2));
    CHECK(not_listening(sv) > nl);
    cx_stp_destroy(cl2);

    /* stop then listen: listening */
    cx_stp_stop_listen(sv, p2);
    CHECK(cx_stp_try_listen(sv, k2));
    CHECK(dial(sv, p2, 3, &cd2, &cl2, &link2));
    cx_stp_destroy(cl2);

    /* connect out from an identity that does not listen (k3, and the
     * stopped k1) to a second responder */
    side sd3 = { 0 };
    uint8_t k3[32];
    cx_random(k3, 32);
    cx_stp *sv3 = server_new(&sd3, k3, NULL, 0, 0);
    CHECK(sv3 != NULL);
    if (sv3) {
        uint8_t me[32];
        cx_random(me, 32);
        const uint8_t *from[2] = { me, k1 };
        for (int i = 0; i < 2; i++) {
            cx_endpoint ep = server_ep(sv3);
            cx_link_id l3 = 0;
            int was = sd.connected;
            CHECK(cx_stp_connect(sv, &ep, from[i], &l3) == CX_OK);
            cx_stp *both[2] = { sv, sv3 };
            cnt c = { &sd.connected, was + 1 };
            run(both, 2, NULL, 0, reached, &c, 3);
            CHECK(sd.connected == was + 1);
            cx_stp_close(sv, l3);
        }
        cx_stp_destroy(sv3);
    }
    cx_stp_destroy(cl);
    cx_stp_destroy(sv);
    printf("listen: ok\n");
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "idle") == 0) return idle(atoi(argv[2]), atof(argv[3]));
    srand(1);
    test_basic();
    test_listen();
    test_alpn();
    test_duplicate();
    test_limit();
    test_replace(false);
    test_replace(true);
    test_stall();
    test_greet(100);
    test_many(100);
    test_many(400);
    test_lossy();
    printf("stp_server: %d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}
