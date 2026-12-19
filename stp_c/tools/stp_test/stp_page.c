/*
 * stp_page.c -- page download test: a C server (cx_stp_listen) answering
 * page requests, and a C client fetching pages. Protocol (shared with the
 * Rust tool /tmp/ci_rs src/bin/page.rs): a request is an 8-byte little-endian
 * page size; the reply is that many bytes of pattern(i, n).
 *
 *   stp_page server PORT SECONDS [BIND_IP]
 *     prints "STP_KEY hex", once a second "STAT t= pages= bytes= dropped=",
 *     at exit "DONE pages= bytes= dropped= cpu="
 *   stp_page client PORT KEYHEX PAGES SIZE [TIMEOUT_S]      ($PEER_HOST: IPv6)
 *     one request outstanding; prints "RESULT pages=G/W secs= MBps= bad="
 *
 * Build: ./build_stp.sh && cc -O2 -Icore/include tools/stp_test/stp_page.c
 *        build/stp-linux/libcx_stp.a -lm -pthread -o build/tools/stp_page
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <poll.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include "cx_crypto.h"
#include "cx_stp.h"
#include "cx_stp_server.h"
#include "cx_platform.h"

static uint8_t pattern(size_t i, size_t n)
{
    return (uint8_t)(((uint64_t)i * 2654435761u) >> 7) ^ (uint8_t)n;
}

static void spin(cx_stp *s, cx_ns until_hint)
{
    /* active-sending signal (cx_stp.h): run the next pass at once */
    static bool again;
    static struct pollfd fds[16];
    static size_t nf;
    if (again) { again = cx_stp_poll(s, fds, nf, cx_now()); return; }
    nf = cx_stp_pollfds(s, fds, 16);
    cx_ns now = cx_now(), dl = cx_stp_next_deadline(s);
    if (until_hint < dl) dl = until_hint;
    uint64_t ns = dl == UINT64_MAX ? 100000000ull : dl <= now ? 0 : dl - now;
    if (ns > 100000000ull) ns = 100000000ull;
    struct timespec ts = { (time_t)(ns / 1000000000ull), (long)(ns % 1000000000ull) };
    ppoll(fds, nf, &ts, NULL);
    again = cx_stp_poll(s, fds, nf, cx_now());
}

static double cpu(void)
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_utime.tv_sec + ru.ru_stime.tv_sec + (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1e6;
}

/* ------------------------------------------------------------- server */

typedef struct { cx_link_id link; uint32_t gen; uint64_t n; } req;

static struct {
    cx_stp *s;
    req *q;
    size_t qn, qcap;
    uint64_t pages, bytes, dropped, sent_ok;
} sv;

static void srv_event(void *ctx, cx_stp_event *ev)
{
    (void)ctx;
    switch (ev->kind) {
    case CX_STP_EV_MESSAGE:
        if (ev->msg_len == 8) {
            uint64_t n;
            memcpy(&n, ev->msg, 8);
            if (sv.qn == sv.qcap) {
                sv.qcap = sv.qcap ? sv.qcap * 2 : 64;
                sv.q = realloc(sv.q, sv.qcap * sizeof *sv.q);
            }
            sv.q[sv.qn++] = (req){ ev->link, ev->generation, n };
        }
        free(ev->msg);
        break;
    case CX_STP_EV_SENT:
        if (ev->delivered) sv.sent_ok++;
        else sv.dropped++;
        break;
    default: break;
    }
}

static void srv_flush(void)
{
    size_t k = 0;
    for (size_t i = 0; i < sv.qn; i++) {
        req r = sv.q[i];
        uint8_t *m = malloc(r.n ? r.n : 1);
        for (size_t j = 0; j < r.n; j++) m[j] = pattern(j, r.n);
        cx_err e = cx_stp_send(sv.s, r.link, r.gen, m, r.n, NULL);
        free(m);
        if (e == CX_E_AGAIN) { sv.q[k++] = r; continue; }
        if (e == CX_OK) { sv.pages++; sv.bytes += r.n; }
    }
    sv.qn = k;
}

static int server(int argc, char **argv)
{
    if (argc < 4) return 2;
    uint16_t port = (uint16_t)atoi(argv[2]);
    double secs = atof(argv[3]);
    const char *bind_txt = argc > 4 ? argv[4] : "::";
    cx_ip bip;
    memset(&bip, 0, sizeof bip);
    struct in_addr v4;
    if (inet_pton(AF_INET, bind_txt, &v4) == 1) {
        bip.a[10] = bip.a[11] = 0xff;
        memcpy(bip.a + 12, &v4, 4);
    } else if (inet_pton(AF_INET6, bind_txt, bip.a) != 1) {
        fprintf(stderr, "bad BIND_IP\n");
        return 2;
    }
    const uint64_t alpn[] = { CX_STP_MAGIC2_CURSUS, 0xeb4cb1b1136a9855ull };
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.alpn = alpn;
    cfg.alpn_n = 3;
    cfg.receive_max = 64u << 20;
    if (cx_stp_new(&cfg, srv_event, NULL, &sv.s) != CX_OK) return 1;
    uint8_t sec[32];
    for (int i = 0; i < 32; i++) sec[i] = (uint8_t)(i + 1);
    cx_stp_listen_config lc;
    memset(&lc, 0, sizeof lc);
    lc.bind = &bip;
    lc.port = port;
    lc.max_peers = 4096;
    lc.backlog = 1024;
#ifndef STP_PAGE_NO_RATE_LIMITS                 /* building against an older core */
    if (getenv("OUT_TOTAL_PPS")) lc.out_total_pps = strtoull(getenv("OUT_TOTAL_PPS"), NULL, 10);
    if (getenv("OUT_CONN_PPS")) lc.out_per_connection_pps = strtoull(getenv("OUT_CONN_PPS"), NULL, 10);
#endif
    if (cx_stp_listen(sv.s, &lc) != CX_OK || !cx_stp_try_listen(sv.s, sec)) { fprintf(stderr, "listen failed\n"); return 1; }
    uint8_t pub[32];
    cx_x25519_base(pub, sec);
    printf("STP_KEY ");
    for (int i = 0; i < 32; i++) printf("%02x", pub[i]);
    printf("\n");
    fflush(stdout);
    cx_ns start = cx_now(), end = start + (cx_ns)(secs * 1e9), tick = start + CX_SEC(1);
    while (cx_now() < end) {
        spin(sv.s, tick);
        if (sv.qn) srv_flush();
        cx_ns now = cx_now();
        if (now >= tick) {
            printf("STAT t=%.0f pages=%llu bytes=%llu delivered=%llu dropped=%llu\n", (double)(now - start) / 1e9,
                   (unsigned long long)sv.pages, (unsigned long long)sv.bytes, (unsigned long long)sv.sent_ok,
                   (unsigned long long)sv.dropped);
            fflush(stdout);
            tick = now + CX_SEC(1);
        }
    }
    printf("DONE pages=%llu bytes=%llu delivered=%llu dropped=%llu cpu=%.2fs\n", (unsigned long long)sv.pages,
           (unsigned long long)sv.bytes, (unsigned long long)sv.sent_ok, (unsigned long long)sv.dropped, cpu());
    cx_stp_destroy(sv.s);
    return 0;
}

/* ------------------------------------------------------------- client */

typedef struct {
    bool connected, failed, got;
    uint32_t generation;
    uint64_t len;
    bool ok;
} cstate;

static void cl_event(void *ctx, cx_stp_event *ev)
{
    cstate *st = ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED: st->connected = true; st->generation = ev->generation; break;
    case CX_STP_EV_CONNECT_FAILED: st->failed = true; break;
    case CX_STP_EV_DISCONNECTED: st->failed = true; break;
    case CX_STP_EV_MESSAGE: {
        bool ok = true;
        for (size_t i = 0; i < ev->msg_len && ok; i++) ok = ev->msg[i] == pattern(i, ev->msg_len);
        st->len = ev->msg_len;
        st->ok = ok;
        st->got = true;
        free(ev->msg);
        break;
    }
    default: break;
    }
}

static int client(int argc, char **argv)
{
    if (argc < 6) return 2;
    cx_endpoint ep;
    memset(&ep, 0, sizeof ep);
    ep.host.a[15] = 1;
    if (getenv("PEER_HOST") && inet_pton(AF_INET6, getenv("PEER_HOST"), ep.host.a) != 1) return 2;
    ep.port = (uint16_t)atoi(argv[2]);
    for (int i = 0; i < 32; i++) { unsigned v; sscanf(argv[3] + 2 * i, "%2x", &v); ep.key[i] = (uint8_t)v; }
    unsigned pages = (unsigned)atoi(argv[4]);
    uint64_t size = strtoull(argv[5], NULL, 10);
    double tmo = argc > 6 ? atof(argv[6]) : 120;
    cstate st = {0};
    cx_stp_config cfg = {0};
    cfg.receive_max = 64u << 20;
    cx_stp *s;
    if (cx_stp_new(&cfg, cl_event, &st, &s) != CX_OK) return 1;
    uint8_t secret[32];
    cx_random(secret, 32);
    cx_link_id link;
    if (cx_stp_connect(s, &ep, secret, &link) != CX_OK) return 1;
    cx_ns t0 = cx_now();
    while (!st.connected) {
        if (st.failed || cx_now() - t0 > 10000000000ull) { printf("RESULT pages=0/%u connect_failed\n", pages); return 1; }
        spin(s, UINT64_MAX);
    }
    unsigned got = 0, bad = 0;
    cx_ns start = cx_now(), end = start + (cx_ns)(tmo * 1e9);
    for (unsigned p = 0; p < pages && !st.failed && cx_now() < end; p++) {
        uint8_t m[8];
        memcpy(m, &size, 8);
        st.got = false;
        while (cx_stp_send(s, link, st.generation, m, 8, NULL) == CX_E_AGAIN) spin(s, UINT64_MAX);
        while (!st.got && !st.failed && cx_now() < end) spin(s, end);
        if (!st.got) break;
        if (st.len == size && st.ok) got++;
        else bad++;
    }
    double secs = (double)(cx_now() - start) / 1e9;
    printf("RESULT pages=%u/%u secs=%.3f MBps=%.2f bad=%u\n", got, pages, secs, (double)got * size / secs / 1e6, bad);
    cx_stp_destroy(s);
    return got == pages ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "server")) return server(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "client")) return client(argc, argv);
    fprintf(stderr, "usage: stp_page server PORT SECONDS [BIND_IP] | client PORT KEYHEX PAGES SIZE [TIMEOUT_S]\n");
    return 2;
}
