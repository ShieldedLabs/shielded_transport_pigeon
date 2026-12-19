/*
 * test_stp_pq.c -- pqIK3 (cx_stp_connect_pq / cx_stp_try_listen_pq) between
 * C endpoints over loopback UDP.
 *
 *   test_stp_pq              functional checks (exit 1 on any failure)
 *   test_stp_pq many N       N pqIK3 clients at once against one server only
 *   test_stp_pq offer        offer blocks and 64-id lists only
 */
#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cx_stp.h"
#include "cx_stp_server.h"
#include "cx_crypto.h"
#include "cx_platform.h"
#include "cx_pq3.h"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

#define MAXL 2048

/* A message in flight, kept so a SENT(delivered=false) can resend it: STP
 * drops a message whose packets and repair were all lost (the contract of
 * CX_STP_EV_SENT), and a burst of pqIK3 flights on loopback can overflow
 * socket buffers, notably under ASan. */
typedef struct pend { uint64_t handle; cx_link_id link; uint32_t gen; uint8_t *m; size_t n; bool resend; } pend;
#define MAXP 1024

typedef struct side {
    cx_stp *s;
    bool echo;
    int connected, disconnected, failed, msgs, sent_ok, sent_drop;
    uint64_t bytes;
    int fail_reason[16];
    int disc_reason[16];
    uint32_t last_gen;
    uint64_t magic2;
    uint8_t hash[64];
    uint8_t peer_key[32];
    uint32_t gen[MAXL + 64];
    uint64_t lbytes[MAXL + 64];
    cx_link_id last;
    pend p[MAXP];
    int resent;
} side;

static cx_err tsend(side *d, cx_link_id link, uint32_t gen, const uint8_t *m, size_t n)
{
    uint64_t h = 0;
    cx_err e = cx_stp_send(d->s, link, gen, m, n, &h);
    if (e != CX_OK) return e;
    for (int i = 0; i < MAXP; i++)
        if (!d->p[i].m) {
            d->p[i] = (pend){ h, link, gen, malloc(n), n, false };
            memcpy(d->p[i].m, m, n);
            break;
        }
    return CX_OK;
}

static void resend_dropped(side *d)
{
    for (int i = 0; i < MAXP; i++) {
        pend *q = &d->p[i];
        if (!q->m || !q->resend) continue;
        pend o = *q;
        memset(q, 0, sizeof *q);
        if (tsend(d, o.link, o.gen, o.m, o.n) == CX_OK) d->resent++;
        free(o.m);
    }
}

static void on_event(void *ctx, cx_stp_event *ev)
{
    side *d = ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED:
        d->connected++;
        d->last = ev->link;
        d->last_gen = ev->generation;
        d->magic2 = ev->magic2;
        memcpy(d->hash, ev->handshake_hash, 64);
        if (ev->link < MAXL + 64) d->gen[ev->link] = ev->generation;
        break;
    case CX_STP_EV_MESSAGE:
        d->msgs++;
        d->bytes += ev->msg_len;
        if (ev->link < MAXL + 64) d->lbytes[ev->link] += ev->msg_len;
        if (d->echo) (void)tsend(d, ev->link, ev->generation, ev->msg, ev->msg_len);
        free(ev->msg);
        break;
    case CX_STP_EV_SENT:
        if (ev->delivered) d->sent_ok++; else d->sent_drop++;
        for (int i = 0; i < MAXP; i++)
            if (d->p[i].m && d->p[i].handle == ev->send_handle && d->p[i].link == ev->link) {
                if (ev->delivered) { free(d->p[i].m); memset(&d->p[i], 0, sizeof d->p[i]); }
                else d->p[i].resend = true;
                break;
            }
        break;
    case CX_STP_EV_DISCONNECTED:
        d->disconnected++;
        if (ev->reason < 16) d->disc_reason[ev->reason]++;
        break;
    case CX_STP_EV_CONNECT_FAILED:
        d->failed++;
        if (ev->reason < 16) d->fail_reason[ev->reason]++;
        break;
    default:
        break;
    }
}

static side *sides[128];
static int nsides;
static void side_reg(side *d)
{
    for (int i = 0; i < nsides; i++) if (sides[i] == d) return;
    sides[nsides++] = d;
}
static void side_done(side *d)
{
    for (int i = 0; i < MAXP; i++) free(d->p[i].m);
    memset(d->p, 0, sizeof d->p);
    for (int i = 0; i < nsides; i++)
        if (sides[i] == d) { sides[i] = sides[--nsides]; return; }
}

static void sdestroy(cx_stp *s)
{
    for (int i = 0; i < nsides; i++)
        if (sides[i]->s == s) { side_done(sides[i]); break; }
    cx_stp_destroy(s);
}

typedef bool (*until_fn)(void *);

static void run(cx_stp **ss, int ns, until_fn until, void *arg, double seconds)
{
    static struct pollfd fds[4096];
    cx_ns end = cx_now() + (cx_ns)(seconds * 1e9);
    while (!until(arg)) {
        cx_ns now = cx_now();
        if (now >= end) return;
        size_t n = 0;
        cx_ns d = end;
        for (int i = 0; i < ns; i++) {
            n += cx_stp_pollfds(ss[i], fds + n, 4096 - n);
            cx_ns x = cx_stp_next_deadline(ss[i]);
            if (x < d) d = x;
        }
        int ms = d <= now ? 0 : (int)((d - now + 999999) / 1000000);
        if (ms > 100) ms = 100;
        (void)poll(fds, n, ms);
        now = cx_now();
        for (int i = 0; i < ns; i++) cx_stp_poll(ss[i], fds, n, now);
        for (int i = 0; i < nsides; i++) resend_dropped(sides[i]);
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
        base = e ? atoi(e) : 41400;
    }
    return (uint16_t)(base + used++);
}

static const uint64_t ALPN[1] = { 0x1122334455667788ull };

static cx_stp *server_new(side *sv, uint32_t max_peers, uint32_t backlog)
{
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.alpn = ALPN;
    cfg.alpn_n = 1;
    cx_stp *s = NULL;
    if (cx_stp_new(&cfg, on_event, sv, &s) != CX_OK) return NULL;
    side_reg(sv);
    cx_ip lo;
    memset(&lo, 0, sizeof lo);
    lo.a[10] = lo.a[11] = 0xff;
    lo.a[12] = 127; lo.a[15] = 1;
    cx_stp_listen_config lc;
    memset(&lc, 0, sizeof lc);
    lc.bind = &lo;
    lc.port = next_port();
    lc.max_peers = max_peers;
    lc.backlog = backlog;
    if (cx_stp_listen(s, &lc) != CX_OK) { side_done(sv); cx_stp_destroy(s); return NULL; }
    sv->s = s;
    return s;
}

static uint32_t migrate_ms;                     /* client_new: cfg.pq_migrate_ms */

static const uint64_t *client_alpn = ALPN;      /* client_new: cfg.alpn */
static uint32_t client_alpn_n = 1;

static cx_stp *client_new(side *cl)
{
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.pq_migrate_ms = migrate_ms;
    cfg.alpn = client_alpn;
    cfg.alpn_n = client_alpn_n;
    cx_stp *s = NULL;
    if (cx_stp_new(&cfg, on_event, cl, &s) != CX_OK) return NULL;
    side_reg(cl);
    cl->s = s;
    return s;
}

static cx_endpoint ep_for(cx_stp *sv, const uint8_t id[32])
{
    cx_endpoint ep;
    memset(&ep, 0, sizeof ep);
    ep.host.a[10] = ep.host.a[11] = 0xff;
    ep.host.a[12] = 127; ep.host.a[15] = 1;
    ep.port = cx_stp_listen_port(sv);
    memcpy(ep.key, id, 32);
    return ep;
}

static cx_pq_identity *ident(uint8_t seed[128])
{
    static cx_pq_identity ids[8];
    static int next;
    cx_pq_identity *id = &ids[next++ % 8];
    cx_random(seed, 128);
    cx_pq_identity_from_seed(id, seed);
    return id;
}

/* KeyFetch, ClientHello, ServerHello, confirmation, data both ways; the key
 * cache and an out-of-band blob skip the KeyFetch. */
static void test_basic(void)
{
    side sd = { 0 }, cd = { 0 };
    uint8_t sseed[128], cseed[128];
    cx_pq_identity *sid = ident(sseed), *cid = ident(cseed);
    cx_stp *sv = server_new(&sd, 0, 64);
    cx_stp *cl = client_new(&cd);
    CHECK(sv && cl);
    sd.echo = true;
    CHECK(cx_stp_try_listen_pq(sv, sseed));
    cx_endpoint ep = ep_for(sv, sid->pub.id);
    cx_link_id link;
    cx_ns t0 = cx_now();
    CHECK(cx_stp_connect_pq(cl, &ep, cseed, &link) == CX_OK);
    cx_stp *both[2] = { sv, cl };
    cnt c = { &cd.connected, 1 };
    run(both, 2, reached, &c, 10);
    double tc = (double)(cx_now() - t0) / 1e9;
    CHECK(cd.connected == 1 && cd.failed == 0);
    static uint8_t m[20000];
    for (size_t i = 0; i < sizeof m; i++) m[i] = (uint8_t)(i * 7);
    CHECK(tsend(&cd, link, cd.gen[link], m, sizeof m) == CX_OK);
    CHECK(tsend(&cd, link, cd.gen[link], m, 1) == CX_OK);
    cnt e = { &cd.msgs, 2 };
    run(both, 2, reached, &e, 10);
    CHECK(sd.connected == 1);
    CHECK(cd.msgs == 2 && cd.bytes == sizeof m + 1);
    CHECK(memcmp(sd.hash, cd.hash, 64) == 0);
    static const uint8_t zero[32];
    CHECK(memcmp(cd.hash + 32, zero, 32) == 0 && memcmp(cd.hash, zero, 32) != 0);
    cx_stp_peer pi;
    CHECK(cx_stp_peer_info(sv, sd.last, &pi) == CX_OK);
    CHECK(memcmp(pi.key, cid->pub.id, 32) == 0);
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.pq_handshakes == 1 && st.pq_keyfetch_answered == 1 && st.pending == 0);
    printf("pq basic: KeyFetch + handshake in %.3f s, 20 KB echoed\n", tc);

    /* a second link: the blob is cached, no KeyFetch */
    cx_link_id link2;
    CHECK(cx_stp_connect_pq(cl, &ep, cseed, &link2) == CX_OK);
    c.want = 2;
    run(both, 2, reached, &c, 10);
    cx_stp_server_stats_get(sv, &st);
    CHECK(cd.connected == 2 && st.pq_keyfetch_answered == 1 && st.pq_handshakes == 2);

    /* a fresh client with the blob added out of band: no KeyFetch */
    side c2 = { 0 };
    cx_stp *cl2 = client_new(&c2);
    uint8_t got[32];
    CHECK(cx_stp_pq_add_peer(cl2, sid->pub.blob, CX_PQ_BLOB_BYTES, got) == CX_OK);
    CHECK(memcmp(got, sid->pub.id, 32) == 0);
    CHECK(cx_stp_pq_add_peer(cl2, sid->pub.blob, 100, NULL) == CX_E_ARG);
    CHECK(cx_stp_connect_pq(cl2, &ep, cseed, &link) == CX_OK);
    cx_stp *three[3] = { sv, cl, cl2 };
    cnt c3 = { &c2.connected, 1 };
    run(three, 3, reached, &c3, 10);
    cx_stp_server_stats_get(sv, &st);
    CHECK(c2.connected == 1 && st.pq_keyfetch_answered == 1);
    sdestroy(cl2);
    sdestroy(cl);
    sdestroy(sv);
    printf("pq basic: cache and add_peer skip the KeyFetch: ok\n");
}

/* KeyFetch for an id nobody listens on: CONNECT_FAILED(KEY_FETCH_FAILED)
 * after ~1.4 s; connecting to our own id: INVALID_ADDRESS. */
static void test_keyfetch_fail(void)
{
    side sd = { 0 }, cd = { 0 };
    uint8_t sseed[128], cseed[128], oseed[128];
    (void)ident(sseed);
    cx_pq_identity *cid = ident(cseed), *other = ident(oseed);
    cx_stp *sv = server_new(&sd, 0, 64);
    cx_stp *cl = client_new(&cd);
    CHECK(cx_stp_try_listen_pq(sv, sseed));
    cx_endpoint ep = ep_for(sv, other->pub.id);
    cx_link_id link;
    cx_ns t0 = cx_now();
    CHECK(cx_stp_connect_pq(cl, &ep, cseed, &link) == CX_OK);
    cx_stp *both[2] = { sv, cl };
    cnt c = { &cd.failed, 1 };
    run(both, 2, reached, &c, 5);
    double t = (double)(cx_now() - t0) / 1e9;
    CHECK(cd.failed == 1 && cd.fail_reason[CX_STP_R_KEY_FETCH_FAILED] == 1);
    CHECK(t > 1.2 && t < 2.5);
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.pq_keyfetch_answered == 0 && st.not_listening >= 1);

    cx_endpoint self = ep_for(sv, cid->pub.id);
    CHECK(cx_stp_connect_pq(cl, &self, cseed, &link) == CX_OK);
    c.want = 2;
    run(both, 2, reached, &c, 2);
    CHECK(cd.failed == 2 && cd.fail_reason[CX_STP_R_INVALID_ADDRESS] == 1);
    sdestroy(cl);
    sdestroy(sv);
    printf("pq keyfetch failure after %.2f s, self-connect refused: ok\n", t);
}

/* X25519 and pqIK3 identities on one listener; two pqIK3 identities; a
 * stopped pqIK3 identity answers neither KeyFetch nor ClientHello. */
static void test_mixed(void)
{
    side sd = { 0 }, cd = { 0 };
    uint8_t s1[128], s2[128], cseed[128], ssec[32], csec[32], spub[32];
    cx_pq_identity *i1 = ident(s1), *i2 = ident(s2);
    (void)ident(cseed);
    cx_random(ssec, 32);
    cx_random(csec, 32);
    cx_x25519_base(spub, ssec);
    cx_stp *sv = server_new(&sd, 0, 64);
    cx_stp *cl = client_new(&cd);
    CHECK(cx_stp_try_listen_pq(sv, s1) && cx_stp_try_listen_pq(sv, s2) && cx_stp_try_listen(sv, ssec));
    cx_endpoint e1 = ep_for(sv, i1->pub.id), e2 = ep_for(sv, i2->pub.id), ek = ep_for(sv, spub);
    cx_link_id l1, l2, lk;
    CHECK(cx_stp_connect_pq(cl, &e1, cseed, &l1) == CX_OK);
    CHECK(cx_stp_connect_pq(cl, &e2, cseed, &l2) == CX_OK);
    CHECK(cx_stp_connect(cl, &ek, csec, &lk) == CX_OK);
    cx_stp *both[2] = { sv, cl };
    cnt c = { &cd.connected, 3 };
    run(both, 2, reached, &c, 10);
    CHECK(cd.connected == 3 && cd.failed == 0);
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.pq_handshakes == 2 && st.handshakes == 3);

    cx_stp_stop_listen(sv, i2->pub.id);
    run(both, 2, never, NULL, 0.05);
    side c2 = { 0 };
    cx_stp *cl2 = client_new(&c2);
    CHECK(cx_stp_pq_add_peer(cl2, i2->pub.blob, CX_PQ_BLOB_BYTES, NULL) == CX_OK);
    CHECK(cx_stp_connect_pq(cl2, &e2, cseed, &l2) == CX_OK);
    cx_stp *three[3] = { sv, cl, cl2 };
    run(three, 3, never, NULL, 1.5);
    cx_stp_server_stats_get(sv, &st);
    CHECK(c2.connected == 0 && st.pq_handshakes == 2 && st.pq_bad_hello >= 1);
    sdestroy(cl2);
    sdestroy(cl);
    sdestroy(sv);
    printf("pq mixed identities, stop_listen: ok\n");
}

/* Internal offer codec (stp_internal.h), linked from core/stp. */
void stp_offer_build(uint8_t *offer, int slots, const uint64_t *ids, int n);
int  stp_offer_parse(const uint8_t *offer, int slots, uint64_t *ids);
bool stp_offer_has(const uint8_t *offer, int slots, uint64_t id);

/* Offer blocks: pqIK3 513 B / 64 slots, Noise IK 257 B / 32 slots (3.2.3). */
static void test_offer_codec(void)
{
    CHECK(CX_PQ_OFFER_BYTES == 513 && CX_PQ_OFFER_IDS == 64 && CX_PQ_MSG1_BYTES == 12980);
    CHECK(CX_PQ_M1_OFFER == 12451 && CX_PQ_M1_OFFER + CX_PQ_OFFER_BYTES + 16 == CX_PQ_MSG1_BYTES);
    CHECK(CX_NOISE_OFFER_BYTES == 257 && CX_NOISE_OFFER_IDS == 32);
    uint64_t ids[64], got[64];
    for (int i = 0; i < 64; i++) ids[i] = 0x1000u + (uint64_t)i * 0x10001u;
    uint8_t pq[CX_PQ_OFFER_BYTES + 1], ik[CX_NOISE_OFFER_BYTES + 1];
    memset(pq, 0xee, sizeof pq);
    memset(ik, 0xee, sizeof ik);
    stp_offer_build(pq, CX_PQ_OFFER_IDS, ids, 64);
    CHECK(pq[0] == 64 && pq[CX_PQ_OFFER_BYTES] == 0xee);          /* exact size */
    CHECK(stp_offer_parse(pq, CX_PQ_OFFER_IDS, got) == 64 && memcmp(got, ids, sizeof ids) == 0);
    CHECK(stp_offer_has(pq, CX_PQ_OFFER_IDS, ids[63]) && !stp_offer_has(pq, CX_PQ_OFFER_IDS, 7));
    stp_offer_build(pq, CX_PQ_OFFER_IDS, ids, 33);
    CHECK(stp_offer_parse(pq, CX_PQ_OFFER_IDS, got) == 33 && got[32] == ids[32]);
    pq[CX_PQ_OFFER_BYTES - 1] = 1;                                  /* nonzero unused slot */
    CHECK(stp_offer_parse(pq, CX_PQ_OFFER_IDS, got) == -1);
    stp_offer_build(pq, CX_PQ_OFFER_IDS, ids, 64);
    pq[0] = 65;
    CHECK(stp_offer_parse(pq, CX_PQ_OFFER_IDS, got) == -1);
    pq[0] = 0;
    CHECK(stp_offer_parse(pq, CX_PQ_OFFER_IDS, got) == -1);
    pq[0] = 64;
    cx_wr64(pq + 1 + 8 * 40, ids[3]);                               /* duplicate */
    CHECK(stp_offer_parse(pq, CX_PQ_OFFER_IDS, got) == -1);
    stp_offer_build(ik, CX_NOISE_OFFER_IDS, ids, 32);
    CHECK(ik[0] == 32 && ik[CX_NOISE_OFFER_BYTES] == 0xee);
    CHECK(stp_offer_parse(ik, CX_NOISE_OFFER_IDS, got) == 32 && memcmp(got, ids, 32 * 8) == 0);
    CHECK(!stp_offer_has(ik, CX_NOISE_OFFER_IDS, ids[32]));
    ik[0] = 33;
    CHECK(stp_offer_parse(ik, CX_NOISE_OFFER_IDS, got) == -1);
    printf("offer codec: pqIK3 64 x 513 B, Noise IK 32 x 257 B: ok\n");
}

/* A 64-id list: pqIK3 offers all 64 and the server picks the 64th (the only
 * one it supports); Noise IK refuses more than 32 (CX_E_ARG, no truncation)
 * and still connects with 32 where the server supports only the 32nd. The
 * server also supports X, which the pqIK3 client does not offer. */
static void test_offer64(void)
{
    static uint64_t ids[65];
    for (int i = 0; i < 65; i++) ids[i] = 0xA000000000000000ull + (uint64_t)i;
    cx_stp_config bad;
    memset(&bad, 0, sizeof bad);
    bad.alpn = ids;
    bad.alpn_n = 65;
    cx_stp *none = NULL;
    CHECK(cx_stp_new(&bad, on_event, NULL, &none) == CX_E_ARG && !none);

    side sd = { 0 }, cd = { 0 }, kd = { 0 }, k2 = { 0 };
    uint8_t sseed[128], cseed[128], ssec[32], csec[32], spub[32];
    cx_pq_identity *sid = ident(sseed);
    (void)ident(cseed);
    cx_random(ssec, 32);
    cx_random(csec, 32);
    cx_x25519_base(spub, ssec);
    /* server supports ids[63] and X; the IK client offers ids[0..30], X */
    static uint64_t srv_alpn[2], ik32[32];
    const uint64_t X = 0xB000000000000000ull;
    srv_alpn[0] = ids[63];
    srv_alpn[1] = X;
    memcpy(ik32, ids, 31 * 8);
    ik32[31] = X;
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.alpn = srv_alpn;
    cfg.alpn_n = 2;
    cx_stp *sv = NULL;
    CHECK(cx_stp_new(&cfg, on_event, &sd, &sv) == CX_OK);
    side_reg(&sd);
    sd.s = sv;
    cx_ip lo;
    memset(&lo, 0, sizeof lo);
    lo.a[10] = lo.a[11] = 0xff;
    lo.a[12] = 127; lo.a[15] = 1;
    cx_stp_listen_config lc;
    memset(&lc, 0, sizeof lc);
    lc.bind = &lo;
    lc.port = next_port();
    lc.backlog = 64;
    CHECK(cx_stp_listen(sv, &lc) == CX_OK);
    CHECK(cx_stp_try_listen_pq(sv, sseed) && cx_stp_try_listen(sv, ssec));

    client_alpn = ids;
    client_alpn_n = 64;
    cx_stp *cl = client_new(&cd);
    cx_stp *ck = client_new(&kd);
    client_alpn = ik32;
    client_alpn_n = 32;
    cx_stp *ck2 = client_new(&k2);
    client_alpn = ALPN;
    client_alpn_n = 1;
    CHECK(cl && ck && ck2);
    cx_endpoint ep = ep_for(sv, sid->pub.id), ek = ep_for(sv, spub);
    cx_link_id link = 0, lk = 0;
    CHECK(cx_stp_connect(ck, &ek, csec, &lk) == CX_E_ARG);       /* 64 ids on Noise IK */
    CHECK(cx_stp_connect_pq(cl, &ep, cseed, &link) == CX_OK);
    CHECK(cx_stp_connect(ck2, &ek, csec, &lk) == CX_OK);
    cx_stp *all[4] = { sv, cl, ck, ck2 };
    cnt c = { &sd.connected, 2 };
    run(all, 4, reached, &c, 10);
    run(all, 4, never, NULL, 0.2);
    CHECK(cd.connected == 1 && cd.failed == 0 && cd.magic2 == ids[63]);
    CHECK(k2.connected == 1 && k2.failed == 0 && k2.magic2 == X);
    CHECK(kd.connected == 0);
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.pq_handshakes == 1 && st.handshakes == 2);
    sdestroy(ck2);
    sdestroy(ck);
    sdestroy(cl);
    sdestroy(sv);
    printf("offer64: pqIK3 64 ids picks the 64th, Noise IK 64 ids = CX_E_ARG, 32 ids ok: ok\n");
}

/* n pqIK3 clients (one endpoint each, so each has its own identity
 * expansion and socket) at once: the server's reassembly table and pqIK3
 * backlog absorb the burst; every client connects and echoes. */
static void test_many(int n)
{
    side sd = { 0 };
    static side cds[64];
    uint8_t sseed[128];
    cx_pq_identity *sid = ident(sseed);
    cx_stp *sv = server_new(&sd, (uint32_t)n + 16, 1024);
    sd.echo = true;
    CHECK(cx_stp_try_listen_pq(sv, sseed));
    uint8_t iksec[32], ikpub[32];             /* PQ_IK=1: the same load over X25519 IK */
    cx_random(iksec, 32);
    cx_x25519_base(ikpub, iksec);
    CHECK(cx_stp_try_listen(sv, iksec));
    cx_endpoint ep = ep_for(sv, sid->pub.id);
    /* clients spread over up to 64 endpoints sharing the cache */
    int ne = n < 64 ? n : 64;
    static cx_stp *ss[65];
    ss[0] = sv;
    for (int i = 0; i < ne; i++) {
        memset(&cds[i], 0, sizeof cds[i]);
        ss[1 + i] = client_new(&cds[i]);
        CHECK(cx_stp_pq_add_peer(ss[1 + i], sid->pub.blob, CX_PQ_BLOB_BYTES, NULL) == CX_OK);
    }
    static cx_link_id links[MAXL];
    static int owner[MAXL];
    cx_ns t0 = cx_now();
    for (int i = 0; i < n; i++) {
        uint8_t cseed[128];
        cx_random(cseed, sizeof cseed);
        owner[i] = i % ne;
        if (getenv("PQ_IK")) {                    /* comparison: the same load over IK */
            cx_endpoint ek = ep;
            memcpy(ek.key, ikpub, 32);
            CHECK(cx_stp_connect(ss[1 + owner[i]], &ek, cseed, &links[i]) == CX_OK);
        } else {
            CHECK(cx_stp_connect_pq(ss[1 + owner[i]], &ep, cseed, &links[i]) == CX_OK);
        }
    }
    double tq = (double)(cx_now() - t0) / 1e9;
    int total = 0;
    /* run until every client endpoint saw all its connects */
    cx_ns end = cx_now() + CX_SEC(40);
    for (;;) {
        run(ss, ne + 1, never, NULL, 0.1);
        total = 0;
        int failed = 0;
        for (int i = 0; i < ne; i++) { total += cds[i].connected; failed += cds[i].failed; }
        if (total + failed >= n || cx_now() >= end) break;
    }
    double tc = (double)(cx_now() - t0) / 1e9;
    CHECK(total == n);
    uint64_t want = 0;
    for (int i = 0; i < n; i++) {
        uint8_t m[3000];
        memset(m, i, sizeof m);
        side *c = &cds[owner[i]];
        if (tsend(c, links[i], c->gen[links[i]], m, sizeof m) == CX_OK)
            want += sizeof m;
    }
    cx_ns t1 = cx_now();
    end = cx_now() + CX_SEC(60);
    uint64_t got = 0;
    while (cx_now() < end) {
        run(ss, ne + 1, never, NULL, 0.1);
        got = 0;
        for (int i = 0; i < ne; i++) got += cds[i].bytes;
        if (got >= want) break;
    }
    CHECK(want == (uint64_t)n * 3000 && got == want);
    int resent = sd.resent;
    for (int i = 0; i < ne; i++) resent += cds[i].resent;
    double te = (double)(cx_now() - t1) / 1e9;
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.peers == (uint32_t)n && st.pending == 0 && st.backlog == 0);
    printf("pq many %d: connects queued in %.3f s, all connected in %.3f s, echoes in %.3f s "
           "(%d resent after a drop; pq handshakes %llu, dup %llu, restarts %llu, backlog full %llu, reasm full %llu)\n",
           n, tq, tc, te, resent, (unsigned long long)st.pq_handshakes, (unsigned long long)st.duplicate_hello,
           (unsigned long long)st.pq_flight_restarts, (unsigned long long)st.backlog_full,
           (unsigned long long)st.pq_reasm_full);
    for (int i = 0; i < ne; i++) sdestroy(ss[1 + i]);
    sdestroy(sv);
}

/* Hourly self-migration with a 1.5 s interval: the initiator handshakes
 * afresh on the same socket; both sides see DISCONNECTED(REPLACED) for the
 * old generation and CONNECTED with a new generation and hash on the same
 * link; traffic resumes on the new association; it repeats. */
static void test_migration(void)
{
    side sd = { 0 }, cd = { 0 };
    uint8_t sseed[128], cseed[128];
    cx_pq_identity *sid = ident(sseed), *cid = ident(cseed);
    migrate_ms = 1500;
    cx_stp *sv = server_new(&sd, 0, 64);
    cx_stp *cl = client_new(&cd);
    migrate_ms = 0;
    sd.echo = true;
    CHECK(cx_stp_try_listen_pq(sv, sseed));
    cx_endpoint ep = ep_for(sv, sid->pub.id);
    cx_link_id link;
    CHECK(cx_stp_connect_pq(cl, &ep, cseed, &link) == CX_OK);
    cx_stp *both[2] = { sv, cl };
    cnt c = { &cd.connected, 1 };
    run(both, 2, reached, &c, 10);
    CHECK(cd.connected == 1);
    uint8_t h1[64], hs1[64];
    memcpy(h1, cd.hash, 64);
    memcpy(hs1, sd.hash, 64);
    uint32_t g1 = cd.last_gen;
    /* keep traffic flowing across the switch */
    uint8_t m[1000];
    memset(m, 0x5a, sizeof m);
    int sent = 0;
    cx_ns end = cx_now() + CX_SEC(10);
    while (cd.connected < 2 && cx_now() < end) {
        if (cd.connected == 1 && tsend(&cd, link, g1, m, sizeof m) == CX_OK) sent++;
        run(both, 2, never, NULL, 0.05);
    }
    CHECK(cd.connected == 2 && cd.disconnected == 1 && cd.disc_reason[CX_STP_R_REPLACED] == 1);
    CHECK(cd.last == link && cd.last_gen == g1 + 1 && cd.failed == 0);
    CHECK(memcmp(cd.hash, h1, 64) != 0);
    cnt cs = { &sd.connected, 2 };
    run(both, 2, reached, &cs, 3);           /* the server connects on the first packet */
    uint32_t g2 = cd.last_gen, sg2 = sd.last_gen;
    int before = cd.msgs;
    CHECK(tsend(&cd, link, g2, m, sizeof m) == CX_OK);
    cnt e = { &cd.msgs, before + 1 };
    run(both, 2, reached, &e, 5);
    CHECK(cd.msgs >= before + 1);
    CHECK(sd.connected == 2 && sd.disc_reason[CX_STP_R_REPLACED] == 1);
    CHECK(memcmp(sd.hash, cd.hash, 64) == 0 && memcmp(sd.hash, hs1, 64) != 0);
    cx_stp_peer pi;
    CHECK(cx_stp_peer_info(sv, sd.last, &pi) == CX_OK && memcmp(pi.key, cid->pub.id, 32) == 0);
    cx_stp_server_stats st;
    cx_stp_server_stats_get(sv, &st);
    CHECK(st.peers == 1);
    /* and again one interval after the first attempt started */
    cnt c3 = { &cd.connected, 3 };
    run(both, 2, reached, &c3, 5);
    CHECK(cd.connected == 3 && cd.disc_reason[CX_STP_R_REPLACED] == 2 && cd.last_gen == g2 + 1);
    run(both, 2, reached, &(cnt){ &sd.connected, 3 }, 3);
    CHECK(sd.connected == 3 && sd.last_gen == sg2 + 1);
    printf("pq self-migration: replaced twice (client gen %u -> %u -> %u, server gen %u -> %u), "
           "%d messages sent across: ok\n", g1, g2, cd.last_gen, sg2, sd.last_gen, sent);
    sdestroy(cl);
    sdestroy(sv);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "migrate") == 0) {
        test_migration();
    } else if (argc >= 2 && strcmp(argv[1], "offer") == 0) {
        test_offer_codec();
        test_offer64();
    } else if (argc >= 3 && strcmp(argv[1], "many") == 0) {
        test_many(atoi(argv[2]));
    } else {
        test_offer_codec();
        test_offer64();
        test_basic();
        test_keyfetch_fail();
        test_mixed();
        test_migration();
        test_many(argc >= 2 ? atoi(argv[1]) : 100);
    }
    printf("stp_pq: %d checks, %d failures\n", checks, fails);
    return fails ? 1 : 0;
}
