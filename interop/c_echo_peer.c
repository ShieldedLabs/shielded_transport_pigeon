/*
 * c_echo_peer.c -- the C core's echo peer of the cross-implementation interop
 * matrix (interop/matrix.sh; the common interface is in interop/README.md):
 *
 *   c_echo_peer s MYPORT PEERPORT COUNT [DRAIN_MS]   listen on [::]:MYPORT, echo
 *                                                    COUNT messages, linger, PASS
 *   c_echo_peer c MYPORT PEERPORT SIZE[,SIZE...] [DELAY_MS]
 *                                                    connect to [::1]:PEERPORT (or [$PEER_IP]), send
 *                                                    each message, check its echo
 *
 * MYPORT is unused by the client (the core binds an ephemeral port; relays
 * learn the client address from its first datagram).
 * Keys: a 32-byte secret, byte i = i + base (server 101, client 1). Noise IK:
 * the X25519 private key. STP_PQ=1: pqIK3 from the 128-byte identity seed that
 * ChaCha20 (key = secret, nonce 0, blocks 0 and 1) expands the secret to (Rust
 * new_keypair_from_connect_magic1_with_seed); the address key is the id.
 * Message i of n bytes: byte j = (j*31 + i*7 + (j>>11)) & 255, compared byte for
 * byte; the client prints the FNV-1a 64 hash of every echo it accepts.
 * Application id: Cursus (CX_STP_MAGIC2_CURSUS) only. Messages up to 64 MiB.
 * A message STP reports dropped (SENT delivered=false: its generation ended)
 * is sent again: the C API's documented contract for the session layer.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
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
static bool server, pq, connected, failed, disconnected;
static int fetch_failed;
static cx_link_id link_id;
static uint32_t gen;
static uint8_t *got;
static size_t got_n;
static bool echoed, resend;
static uint64_t handle, received;

static uint64_t fnv(const uint8_t *p, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 0x100000001b3ull;
    return h;
}

static void fill(uint8_t *p, size_t n, size_t seed)
{
    for (size_t j = 0; j < n; j++) p[j] = (uint8_t)((j * 31 + seed * 7 + (j >> 11)) & 255);
}

/* secret byte i = i + base; with STP_PQ the 128-byte identity seed */
static void key(uint8_t base, uint8_t secret[32], uint8_t seed[128])
{
    static const uint8_t nonce[12];
    for (int i = 0; i < 32; i++) secret[i] = (uint8_t)(i + base);
    cx_chacha20_block(seed, secret, 0, nonce);
    cx_chacha20_block(seed + 64, secret, 1, nonce);
}

#define ECHO_MAX 256
static struct echo { uint64_t handle; cx_link_id link; uint32_t gen; uint8_t *m; size_t n; bool again; } echoes[ECHO_MAX];

static void echo_send(cx_link_id link, uint32_t g, uint8_t *m, size_t n)
{
    for (int i = 0; i < ECHO_MAX; i++)
        if (!echoes[i].m) {
            uint64_t h;
            if (cx_stp_send(s, link, g, m, n, &h) != CX_OK) break;
            echoes[i] = (struct echo){ h, link, g, m, n, false };
            return;
        }
    printf("echo send refused, %zu bytes dropped\n", n);
    free(m);
}

static void echo_resend(void)
{
    for (int i = 0; i < ECHO_MAX; i++)
        if (echoes[i].m && echoes[i].again) {
            struct echo e = echoes[i];
            memset(&echoes[i], 0, sizeof echoes[i]);
            printf("echo of %zu bytes dropped by STP, sent again\n", e.n);
            echo_send(e.link, e.gen, e.m, e.n);
        }
}

static void on_event(void *ctx, cx_stp_event *ev)
{
    (void)ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED:
        if (connected && !server) resend = true; /* a successor association */
        if (!server) printf("magic2 %016llx\n", (unsigned long long)ev->magic2);
        else printf("connected link %u\n", ev->link);
        connected = true;
        link_id = ev->link;
        gen = ev->generation;
        break;
    case CX_STP_EV_CONNECT_FAILED:
        if (ev->reason == CX_STP_R_KEY_FETCH_FAILED) fetch_failed++;
        failed = true;
        printf("connect failed reason %d\n", (int)ev->reason);
        break;
    case CX_STP_EV_DISCONNECTED:
        printf("disconnected reason %d\n", (int)ev->reason);
        if (!server && ev->reason != CX_STP_R_REPLACED && ev->reason != CX_STP_R_NETWORK_CHANGED) disconnected = true;
        break;
    case CX_STP_EV_MESSAGE:
        received++;
        if (server) {
            echo_send(ev->link, ev->generation, ev->msg, ev->msg_len);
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
    case CX_STP_EV_OUTAGE:
        printf("outage\n");
        break;
    case CX_STP_EV_RECOVERED:
        printf("recovered\n");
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

static uint64_t ms_since(cx_ns t) { return (uint64_t)((cx_now() - t) / 1000000); }

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr, "usage: c_echo_peer s MYPORT PEERPORT COUNT [DRAIN_MS] | c MYPORT PEERPORT SIZES [DELAY_MS]\n");
        return 2;
    }
    server = strcmp(argv[1], "s") == 0;
    pq = getenv("STP_PQ") && strcmp(getenv("STP_PQ"), "1") == 0;
    cx_ns t_start = cx_now(), deadline = t_start + CX_SEC(300);
    uint8_t secret[32], seed[128];
    key(server ? 101 : 1, secret, seed);
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.receive_max = 64u << 20;
    if (cx_stp_new(&cfg, on_event, NULL, &s) != CX_OK) { printf("FAIL cx_stp_new\n"); return 1; }
    if (server) {
        cx_stp_listen_config lc;
        memset(&lc, 0, sizeof lc);
        lc.port = (uint16_t)atoi(argv[2]);
        if (cx_stp_listen(s, &lc) != CX_OK) { printf("FAIL cannot bind %s\n", argv[2]); return 1; }
        if (!(pq ? cx_stp_try_listen_pq(s, seed) : cx_stp_try_listen(s, secret))) { printf("FAIL listen\n"); return 1; }
        printf("LISTENING\n");
        fflush(stdout);
        uint64_t count = strtoull(argv[4], NULL, 10);
        while (received < count) {
            if (cx_now() > deadline) { printf("FAIL timeout after %llu messages\n", (unsigned long long)received); return 1; }
            step(CX_MS(100));
            echo_resend();
        }
        cx_ns linger = cx_now() + CX_MS(argc > 5 && atoi(argv[5]) > 0 ? atoi(argv[5]) : 3000);
        while (cx_now() < linger) { step(CX_MS(100)); echo_resend(); }
        printf("PASS %llu messages in %llu ms\n", (unsigned long long)count, (unsigned long long)ms_since(t_start));
        cx_stp_destroy(s);
        return 0;
    }
    /* the server's identity */
    uint8_t ssecret[32], sseed[128];
    key(101, ssecret, sseed);
    cx_endpoint ep;
    memset(&ep, 0, sizeof ep);
    /* the server's address: ::1, or $PEER_IP (an IPv6 literal, as the Rust peer takes it) */
    const char *peer_ip = getenv("PEER_IP");
    if (!peer_ip || inet_pton(AF_INET6, peer_ip, ep.host.a) != 1) {
        memset(ep.host.a, 0, sizeof ep.host.a);
        ep.host.a[15] = 1;
    }
    ep.port = (uint16_t)atoi(argv[3]);
    if (pq) {
        static cx_pq_identity peer;
        cx_pq_identity_from_seed(&peer, sseed);
        memcpy(ep.key, peer.pub.id, 32);
    } else {
        cx_x25519_base(ep.key, ssecret);
    }
    /* every message is made before connecting (cpeer.c 45987f0) */
    size_t sizes[256];
    uint8_t *made[256];
    int n = 0;
    for (char *p = argv[4]; *p && n < 256;) {
        sizes[n] = (size_t)strtoull(p, &p, 10);
        if (!(made[n] = malloc(sizes[n] ? sizes[n] : 1))) return 1;
        fill(made[n], sizes[n], (size_t)n);
        n++;
        if (*p == ',') p++;
    }
    if ((pq ? cx_stp_connect_pq(s, &ep, seed, &link_id) : cx_stp_connect(s, &ep, secret, &link_id)) != CX_OK) { printf("FAIL connect\n"); return 1; }
    /* a lost KeyFetch fails the connect: retrying is the application's part */
    while (!connected) {
        if (cx_now() > deadline) { printf("FAIL connect timeout\n"); return 1; }
        step(CX_MS(100));
        if (failed && !connected) {
            if (fetch_failed == 0 || fetch_failed > 5) { printf("FAIL connect failed\n"); return 1; }
            failed = false;
            printf("connect failed, retrying\n");
            if ((pq ? cx_stp_connect_pq(s, &ep, seed, &link_id) : cx_stp_connect(s, &ep, secret, &link_id)) != CX_OK) { printf("FAIL connect\n"); return 1; }
        }
    }
    cx_ns t_conn = cx_now();
    printf("connected after %llu ms\n", (unsigned long long)ms_since(t_start));
    if (argc > 5) {
        cx_ns until = t_conn + CX_MS(atoi(argv[5]));
        while (cx_now() < until) step(CX_MS(10));
    }
    for (int i = 0; i < n; i++) {
        cx_ns t0 = cx_now();
        resend = true;
        echoed = false;
        bool match = false, first = true;
        while (!match) {
            if (disconnected) { printf("FAIL disconnected\n"); return 1; }
            if (cx_now() > deadline) { printf("FAIL timeout after %d messages\n", i); return 1; }
            if (resend) {
                cx_err e = cx_stp_send(s, link_id, gen, made[i], sizes[i], &handle);
                if (e == CX_OK) {
                    if (!first) printf("message %d sent again (STP reported it dropped)\n", i);
                    first = false;
                    resend = false;
                } else if (e != CX_E_AGAIN) {
                    printf("FAIL send error %d\n", (int)e);
                    return 1;
                }
            }
            step(CX_MS(20));
            if (echoed) {
                echoed = false;
                if (got_n == sizes[i] && memcmp(got, made[i], sizes[i]) == 0) match = true;
                else { printf("FAIL echo mismatch message %d bytes %zu fnv %016llx\n", i, got_n, (unsigned long long)fnv(got, got_n)); return 1; }
            }
        }
        printf("ok message %d bytes %zu round trip %llu ms fnv %016llx\n", i, sizes[i], (unsigned long long)ms_since(t0),
               (unsigned long long)fnv(got, got_n));
        fflush(stdout);
    }
    cx_ns linger = cx_now() + CX_MS(500);
    while (cx_now() < linger) step(CX_MS(20));
    printf("PASS %d messages in %llu ms\n", n, (unsigned long long)ms_since(t_start));
    cx_stp_destroy(s);
    for (int i = 0; i < n; i++) free(made[i]);
    free(got);
    return 0;
}
