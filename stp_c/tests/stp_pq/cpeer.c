/*
 * cpeer.c -- pqIK3 interop peer on the C core, the counterpart of the Rust
 * scratch example pq_peer (tests/stp_pq/interop.sh builds both):
 *
 *   cpeer server PORT SEED_HEX [SECONDS]         listen on the pqIK3 identity of
 *                                                SEED on [::]:PORT, echo messages
 *   cpeer client PORT SEED_HEX PEER_SEED_HEX|PEER_ID_HEX N SIZE
 *                                                connect from SEED to [::1]:PORT,
 *                                                the identity of PEER_SEED (id only,
 *                                                so a KeyFetch runs first), send N
 *                                                messages, check every echo
 * SEED_HEX is a 128-byte identity seed. SIZE 0 = sizes 1 + (i*7919)%60000.
 * A message STP reports dropped (SENT delivered=false) is sent again, as is
 * the one in flight when a self-migration (PQ_MIGRATE_MS=interval) replaced
 * the association. The server likewise resends dropped echoes.
 * CPEER_APPS=N (1..64) configures N application ids: N-1 unknown ones
 * (0x5100000000000000 + i) then CX_STP_MAGIC2_CURSUS, so a client offers
 * the common id in slot N (pqIK3 offers up to 64). The client prints
 * MAGIC2 <negotiated id>.
 */
#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cx_stp.h"
#include "cx_stp_server.h"
#include "cx_platform.h"
#include "cx_pq3.h"
#include "cx_crypto.h"

static cx_stp *s;
static bool server, connected, failed;
static int fetch_failed;
static cx_link_id link_id;
static uint32_t gen;
static uint8_t *want, *got;
static size_t want_n, got_n;
/* BURST=1 client: the messages sent, which were echoed, and how many */
static uint8_t **b_all;
static bool *b_seen;
static int b_n, b_ok;
static size_t b_size;
static size_t b_len(int i) { return b_size ? b_size : 1 + ((size_t)i * 7919) % 60000; }
static uint64_t handle;
static bool resend, echoed;
static uint64_t msgs, bytes, resends, migrations;

static void hexs(char *o, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]);
}

static int seed_of(const char *h, uint8_t s128[128])
{
    if (strlen(h) != 256) return -1;
    for (int i = 0; i < 128; i++) {
        unsigned v;
        if (sscanf(h + 2 * i, "%2x", &v) != 1) return -1;
        s128[i] = (uint8_t)v;
    }
    return 0;
}

static void message(uint8_t *m, size_t len, uint64_t seed)
{
    uint64_t x = (seed * 0x9E3779B97F4A7C15ull) | 1;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        m[i] = (uint8_t)x;
    }
}

/* server: echoes in flight, resent when STP reports them dropped (the
 * Rust client does not resend) */
#define ECHO_MAX 8192
static struct echo { uint64_t handle; cx_link_id link; uint32_t gen; uint8_t *m; size_t n; bool again; } echoes[ECHO_MAX];

static void echo_send(cx_link_id link, uint32_t g, uint8_t *m, size_t n)
{
    for (int i = 0; i < ECHO_MAX; i++)
        if (!echoes[i].m) {
            if (cx_stp_send(s, link, g, m, n, &echoes[i].handle) != CX_OK) break;
            echoes[i] = (struct echo){ echoes[i].handle, link, g, m, n, false };
            return;
        }
    free(m);
}

static void echo_resend(void)
{
    for (int i = 0; i < ECHO_MAX; i++)
        if (echoes[i].m && echoes[i].again) {
            struct echo e = echoes[i];
            memset(&echoes[i], 0, sizeof echoes[i]);
            resends++;
            echo_send(e.link, e.gen, e.m, e.n);
        }
}

static void on_event(void *ctx, cx_stp_event *ev)
{
    (void)ctx;
    char hx[129];
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED:
        if (connected && !server) {             /* a self-migration's successor */
            migrations++;
            resend = true;                      /* the old generation's message may be lost */
        }
        if (!server) printf("MAGIC2 %016llx\n", (unsigned long long)ev->magic2);
        connected = true;
        link_id = ev->link;
        gen = ev->generation;
        hexs(hx, ev->handshake_hash, 32);
        printf("CONNECTED link %u hash %s\n", ev->link, hx);
        break;
    case CX_STP_EV_CONNECT_FAILED:
        if (ev->reason == CX_STP_R_KEY_FETCH_FAILED) fetch_failed++;
        failed = true;
        printf("CONNECT FAILED reason %d\n", (int)ev->reason);
        break;
    case CX_STP_EV_DISCONNECTED:
        printf("DISCONNECTED reason %d\n", (int)ev->reason);
        if (!server && ev->reason != CX_STP_R_REPLACED) failed = true;
        break;
    case CX_STP_EV_MESSAGE:
        msgs++;
        bytes += ev->msg_len;
        if (server) {
            echo_send(ev->link, ev->generation, ev->msg, ev->msg_len);
        } else if (b_seen) {
            for (int i = 0; i < b_n; i++)
                if (!b_seen[i] && ev->msg_len == b_len(i) && memcmp(ev->msg, b_all[i], b_len(i)) == 0) {
                    b_seen[i] = true;
                    b_ok++;
                    break;
                }
            free(ev->msg);
        } else {
            free(got);
            got = ev->msg;
            got_n = ev->msg_len;
            echoed = true;
        }
        break;
    case CX_STP_EV_SENT:
        if (!server && ev->send_handle == handle && !ev->delivered) resend = true;
        if (server)
            for (int i = 0; i < ECHO_MAX; i++)
                if (echoes[i].m && echoes[i].handle == ev->send_handle && echoes[i].link == ev->link) {
                    if (ev->delivered) { free(echoes[i].m); memset(&echoes[i], 0, sizeof echoes[i]); }
                    else echoes[i].again = true;
                    break;
                }
        break;
    default:
        break;
    }
    fflush(stdout);
}

static void step(cx_ns cap)
{
    struct pollfd fds[16];
    size_t n = cx_stp_pollfds(s, fds, 16);
    cx_ns now = cx_now(), d = cx_stp_next_deadline(s);
    if (d > now + cap) d = now + cap;
    int ms = d <= now ? 0 : (int)((d - now + 999999) / 1000000);
    (void)poll(fds, n, ms);
    cx_stp_poll(s, fds, n, cx_now());
}

static bool ik;

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: cpeer server PORT SEED [SECONDS] | client PORT SEED PEER_SEED N SIZE\n");
        return 2;
    }
    server = strcmp(argv[1], "server") == 0;
    uint16_t port = (uint16_t)atoi(argv[2]);
    uint8_t seed[128];
    if (seed_of(argv[3], seed)) return 2;
    static cx_pq_identity me, peer;
    /* STP_IK=1: Noise IK, the X25519 key whose private key is the seed's
     * first 32 bytes (rust_pq_peer.rs does the same) */
    ik = getenv("STP_IK") && strcmp(getenv("STP_IK"), "1") == 0;
    cx_pq_identity_from_seed(&me, seed);
    if (ik) cx_x25519_base(me.pub.id, seed);
    char hx[129];
    hexs(hx, me.pub.id, 32);
    printf("ID %s\n", hx);
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.receive_max = getenv("CPEER_RECEIVE_MAX") ? (uint64_t)strtoull(getenv("CPEER_RECEIVE_MAX"), NULL, 10) : 64u << 20;
    if (getenv("PQ_MIGRATE_MS")) cfg.pq_migrate_ms = (uint32_t)atoi(getenv("PQ_MIGRATE_MS"));
    static uint64_t apps[64];
    if (getenv("CPEER_APPS")) {
        int na = atoi(getenv("CPEER_APPS"));
        if (na < 1 || na > 64) return 2;
        for (int i = 0; i < na - 1; i++) apps[i] = 0x5100000000000000ull + (uint64_t)i;
        apps[na - 1] = CX_STP_MAGIC2_CURSUS;
        cfg.alpn = apps;
        cfg.alpn_n = (uint32_t)na;
    }
    if (cx_stp_new(&cfg, on_event, NULL, &s) != CX_OK) return 1;
    if (server) {
        cx_stp_listen_config lc;
        memset(&lc, 0, sizeof lc);
        lc.port = port;
        if (cx_stp_listen(s, &lc) != CX_OK || !(ik ? cx_stp_try_listen(s, seed) : cx_stp_try_listen_pq(s, seed))) return 1;
        printf("LISTENING %u\n", port);
        fflush(stdout);
        cx_ns end = cx_now() + (cx_ns)((argc > 4 ? atof(argv[4]) : 60.0) * 1e9);
        while (cx_now() < end) {
            step(CX_MS(200));
            echo_resend();
        }
        cx_stp_server_stats st;
        cx_stp_server_stats_get(s, &st);
        printf("SERVER DONE handshakes %llu pq %llu keyfetch %llu messages %llu bytes %llu resent %llu\n",
               (unsigned long long)st.handshakes, (unsigned long long)st.pq_handshakes,
               (unsigned long long)st.pq_keyfetch_answered, (unsigned long long)msgs,
               (unsigned long long)bytes, (unsigned long long)resends);
        cx_stp_destroy(s);
        return 0;
    }
    if (argc < 7) return 2;
    uint8_t pseed[128];
    if (strlen(argv[4]) == 64) {                /* the peer's 32-byte pqIK3 id itself */
        for (int i = 0; i < 32; i++) {
            unsigned v;
            if (sscanf(argv[4] + 2 * i, "%2x", &v) != 1) return 2;
            peer.pub.id[i] = (uint8_t)v;
        }
    } else {
        if (seed_of(argv[4], pseed)) return 2;
        cx_pq_identity_from_seed(&peer, pseed);
        if (ik) cx_x25519_base(peer.pub.id, pseed);
    }
    int n = atoi(argv[5]);
    size_t size = (size_t)atol(argv[6]);
    if (n < 0) return 2;
    /* Every message is made before connect. The core runs on this thread:
     * filling a 34 MB message after CONNECTED (~55 ms) left the peer's first
     * data packet unread and its ACK reported a 0 us delay for a 60 ms hold.
     * A Rust sender took that RTT sample as a standing queue and ended
     * startup by delay at ~160 pps, so its 34 MB echo crawled and this
     * client resent (Rust's pq_peer runs its pump on its own thread). */
    uint8_t **all = calloc((size_t)n + 1, sizeof *all);
    if (!all) return 1;
    for (int i = 0; i < n; i++) {
        size_t len = size ? size : 1 + ((size_t)i * 7919) % 60000;
        if (!(all[i] = malloc(len))) return 1;
        message(all[i], len, (uint64_t)i + 1);
    }
    cx_endpoint ep;
    memset(&ep, 0, sizeof ep);
    ep.host.a[15] = 1; /* ::1 */
    ep.port = port;
    memcpy(ep.key, peer.pub.id, 32);
    cx_ns t0 = cx_now();
    if ((ik ? cx_stp_connect(s, &ep, seed, &link_id) : cx_stp_connect_pq(s, &ep, seed, &link_id)) != CX_OK) return 1;
    /* the KeyFetchRequest is resent every 200 ms until a response fragment
     * arrives (PROTOCOL.md KeyFetch); if the fetch still fails, the
     * application retries */
    for (;;) {
        while (!connected && !failed && cx_now() < t0 + CX_SEC(40)) step(CX_MS(100));
        if (connected || !failed || fetch_failed == 0 || fetch_failed > 3) break;
        printf("KEYFETCH RETRY %d\n", fetch_failed);
        failed = false;
        if ((ik ? cx_stp_connect(s, &ep, seed, &link_id) : cx_stp_connect_pq(s, &ep, seed, &link_id)) != CX_OK) return 1;
    }
    if (!connected) {
        printf("CONNECT %s\n", failed ? "FAILED" : "TIMEOUT");
        return 1;
    }
    printf("CONNECTED in %.3f s\n", (double)(cx_now() - t0) / 1e9);
    cx_ns t1 = cx_now();
    int ok = 0;
    /* BURST=1: send all n messages at once, then count n echoes of them
     * (compared by length and content, in any order) */
    if (getenv("BURST") && strcmp(getenv("BURST"), "1") == 0) {
        cx_ns until = cx_now() + CX_SEC(getenv("ECHO_SECS") ? atoi(getenv("ECHO_SECS")) : 20);
        b_all = all;
        b_n = n;
        b_size = size;
        if (!(b_seen = calloc((size_t)n + 1, 1))) return 1;
        for (int i = 0; i < n && !failed; i++) {
            size_t len = size ? size : 1 + ((size_t)i * 7919) % 60000;
            uint64_t h;
            cx_err e;
            while ((e = cx_stp_send(s, link_id, gen, all[i], len, &h)) == CX_E_AGAIN && cx_now() < until) step(CX_MS(1));
            if (e != CX_OK) { printf("SEND ERROR %d\n", (int)e); failed = true; }
        }
        while (b_ok < n && !failed && cx_now() < until) step(CX_MS(10));
        ok = b_ok;
        printf("CLIENT DONE echoes %d/%d in %.3f s (0 resends, 0 migrations)\n", ok, n, (double)(cx_now() - t1) / 1e9);
        cx_stp_destroy(s);
        return ok == n ? 0 : 1;
    }
    for (int i = 0; i < n && !failed; i++) {
        want_n = size ? size : 1 + ((size_t)i * 7919) % 60000;
        want = all[i];
        bool match = false, first = true;
        resend = true;
        cx_ns until = cx_now() + CX_SEC(getenv("ECHO_SECS") ? atoi(getenv("ECHO_SECS")) : 20), again = 0;
        while (!match && !failed && cx_now() < until) {
            /* also resend when no echo came for 2 s: the echo itself may have
             * been dropped on the way back */
            if (!resend && cx_now() >= again) resend = true;
            if (resend) {
                cx_err e = cx_stp_send(s, link_id, gen, want, want_n, &handle);
                if (e == CX_OK) {
                    resend = false;
                    if (!first) resends++;
                    first = false;
                    again = cx_now() + CX_SEC(getenv("RESEND_SECS") ? atoi(getenv("RESEND_SECS")) : 2);
                } else if (e != CX_E_AGAIN) {
                    printf("SEND ERROR %d\n", (int)e);
                    failed = true;
                    break;
                }
            }
            echoed = false;
            step(CX_MS(20));
            /* an echo of an earlier copy of a previous message is stale */
            if (echoed && got_n == want_n && memcmp(got, want, want_n) == 0) match = true;
        }
        if (match) ok++;
        else { printf("ECHO TIMEOUT message %d len %zu\n", i, want_n); break; }
    }
    cx_stp_stats lst;
    memset(&lst, 0, sizeof lst);
    (void)cx_stp_get_stats(s, link_id, &lst);
    printf("CLIENT DONE echoes %d/%d in %.3f s (%llu resends, %llu migrations, tu %u, piece trains %llu abandoned %llu)\n", ok, n,
           (double)(cx_now() - t1) / 1e9, (unsigned long long)resends, (unsigned long long)migrations,
           (unsigned)lst.tu_out, (unsigned long long)lst.pq_piece_trains, (unsigned long long)lst.pq_piece_trains_abandoned);
    cx_stp_network_stats ns;
    cx_stp_get_network_stats(s, &ns);
    printf("CLIENT LOOP passes %llu, max gap %.1f ms, gaps over 1/10/100 ms %llu/%llu/%llu\n",
           (unsigned long long)ns.loop_iterations, (double)ns.max_loop_gap_ns / 1e6,
           (unsigned long long)ns.loop_gaps_over_1ms, (unsigned long long)ns.loop_gaps_over_10ms,
           (unsigned long long)ns.loop_gaps_over_100ms);
    cx_stp_destroy(s);
    for (int i = 0; i < n; i++) free(all[i]);
    free(all);
    free(got);
    return ok == n ? 0 : 1;
}
