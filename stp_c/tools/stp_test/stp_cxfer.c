/*
 * stp_cxfer.c -- C client for STP transfer tests against the Rust test peer
 * (/tmp/csend_rs peer.rs) or the Brevis peer: connects to [::1]:PORT with
 * the server's static key, sends each SIZE in turn and waits for the
 * server's 8-byte length reply.
 *
 *   stp_cxfer PORT KEYHEX [-s] SIZE...
 *     -s   send messages of 4 MiB and up streamed (cx_stp_send_source)
 *   prints per size: DONE size fnv secs MBps
 *
 * Build: ./build_stp.sh && cc -O2 -Icore/include tools/stp_test/stp_cxfer.c
 *        build/stp-linux/libcx_stp.a -lm -pthread -o build/tools/stp_cxfer
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <poll.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cx_crypto.h"
#include "cx_stp.h"

static uint8_t pattern(size_t i, size_t n)
{
    return (uint8_t)(((uint64_t)i * 2654435761u) >> 7) ^ (uint8_t)n;
}

static uint64_t fnv(const uint8_t *d, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) { h ^= d[i]; h *= 0x100000001b3ull; }
    return h;
}

typedef struct {
    bool connected, failed;
    uint32_t generation;
    uint64_t reply;      /* last 8-byte reply, UINT64_MAX none */
    unsigned sent_events, sent_dropped;
} state;

static void on_event(void *ctx, cx_stp_event *ev)
{
    state *st = ctx;
    switch ((int)ev->kind) {
    case CX_STP_EV_CONNECTED: st->connected = true; st->generation = ev->generation; break;
    case CX_STP_EV_CONNECT_FAILED: st->failed = true; break;
    case CX_STP_EV_DISCONNECTED: fprintf(stderr, "DISCONNECTED reason %d\n", ev->reason); st->failed = true; break;
    case CX_STP_EV_MESSAGE:
        if (ev->msg_len == 8) memcpy(&st->reply, ev->msg, 8);
        else if (ev->msg_len > 4 && !memcmp(ev->msg, "len=", 4))   /* Brevis stp_sink "reply" */
            st->reply = strtoull((const char *)ev->msg + 4, NULL, 10);
        free(ev->msg);
        break;
    case CX_STP_EV_SENT: st->sent_events++; if (!ev->delivered) st->sent_dropped++; break;
    case CX_STP_EV_OUTAGE: fprintf(stderr, "OUTAGE\n"); break;
    case CX_STP_EV_RECOVERED: fprintf(stderr, "RECOVERED\n"); break;
    }
}

typedef struct { size_t n; } src_ctx;

static int64_t src_read(void *ctx, uint64_t off, uint8_t *buf, size_t n)
{
    src_ctx *c = ctx;
    if (off >= c->n) return 0;
    if (n > c->n - off) n = c->n - off;
    for (size_t i = 0; i < n; i++) buf[i] = pattern(off + i, c->n);
    return (int64_t)n;
}

static void spin(cx_stp *s, cx_ns until_hint)
{
    /* The core's active-sending signal (cx_stp.h): while the last pass made
     * progress, run the next one at once without a wait or poll syscall
     * (Rust pump: should_sleep = false); otherwise sleep to the deadline. */
    static bool again;
    static struct pollfd fds[16];
    static size_t nf;
    if (again) { again = cx_stp_poll(s, fds, nf, cx_now()); return; }
    nf = cx_stp_pollfds(s, fds, 16);
    cx_ns now = cx_now(), dl = cx_stp_next_deadline(s);
    if (until_hint < dl) dl = until_hint;
    /* ns-resolution wait like Rust's ppoll: a 1 ms poll granularity would
     * cap pacing at the 4-packet credit per wakeup */
    uint64_t ns = dl == UINT64_MAX ? 100000000ull : dl <= now ? 0 : dl - now;
    if (ns > 100000000ull) ns = 100000000ull;
    struct timespec ts = { (time_t)(ns / 1000000000ull), (long)(ns % 1000000000ull) };
    ppoll(fds, nf, &ts, NULL);
    again = cx_stp_poll(s, fds, nf, cx_now());
}

void cx_stp_debug_dump(const cx_stp *s, cx_link_id link);   /* core diagnostics */

int main(int argc, char **argv)
{
    if (argc < 4) { fprintf(stderr, "usage: stp_cxfer PORT KEYHEX [-s] [-b N] SIZE...\n"); return 2; }
    cx_endpoint ep;
    memset(&ep, 0, sizeof ep);
    ep.host.a[15] = 1;       /* ::1, or $PEER_HOST (an IPv6 literal) */
    if (getenv("PEER_HOST") && inet_pton(AF_INET6, getenv("PEER_HOST"), ep.host.a) != 1) return 2;
    ep.port = (uint16_t)atoi(argv[1]);
    for (int i = 0; i < 32; i++) { unsigned v; sscanf(argv[2] + 2 * i, "%2x", &v); ep.key[i] = (uint8_t)v; }
    int ai = 3;
    bool stream = false;
    unsigned burst = 0;
    if (!strcmp(argv[ai], "-s")) { stream = true; ai++; }
    if (ai + 1 < argc && !strcmp(argv[ai], "-b")) { burst = (unsigned)atoi(argv[ai + 1]); ai += 2; }
    state st = {0};
    st.reply = UINT64_MAX;
    cx_stp_config cfg = {0};
    cfg.receive_max = 64u << 20;
    cfg.i4t6_mode = 0;
    cx_stp *s;
    if (cx_stp_new(&cfg, on_event, &st, &s) != CX_OK) { fprintf(stderr, "cx_stp_new\n"); return 1; }
    /* Messages and checksums are prepared before connecting, as the Rust
     * peer does: the core runs on this thread, so seconds of pattern fill
     * after connect leave an ACK unread and seed startup with a stretched
     * first RTT sample (and the timing would include the fill). */
    int first = ai;
    if (burst) first = argc;
    uint8_t **msgs = calloc((size_t)argc + 1, sizeof *msgs);
    uint64_t *sums = calloc((size_t)argc + 1, sizeof *sums);
    for (int i = first; i < argc; i++) {
        size_t n = strtoull(argv[i], NULL, 10);
        msgs[i] = malloc(n ? n : 1);
        for (size_t j = 0; j < n; j++) msgs[i][j] = pattern(j, n);
        sums[i] = fnv(msgs[i], n);
        if (stream && n >= (4u << 20)) { free(msgs[i]); msgs[i] = NULL; }
    }
    uint8_t secret[32];
    cx_random(secret, 32);
    cx_link_id link;
    if (cx_stp_connect(s, &ep, secret, &link) != CX_OK) { fprintf(stderr, "connect\n"); return 1; }
    cx_ns t0 = cx_now();
    while (!st.connected) {
        if (st.failed || cx_now() - t0 > 10000000000ull) { fprintf(stderr, "connect failed\n"); return 1; }
        spin(s, UINT64_MAX);
    }
    if (burst) {
        /* -b N SIZE: N messages back to back, then every SENT; under loss
         * some are forgotten undelivered (SENT delivered=false) */
        size_t n = strtoull(argv[ai], NULL, 10);
        uint8_t *m = calloc(1, n ? n : 1);
        for (unsigned i = 0; i < burst; i++) {
            uint64_t handle;
            m[0] = (uint8_t)i;
            while (cx_stp_send(s, link, st.generation, m, n, &handle) == CX_E_AGAIN) spin(s, UINT64_MAX);
        }
        cx_ns start = cx_now();
        while (st.sent_events < burst && !st.failed && cx_now() - start < 60000000000ull) spin(s, UINT64_MAX);
        cx_ns end = cx_now() + 1000000000ull;
        while (cx_now() < end) spin(s, end);
        printf("BURST %u size %zu sent_events %u delivered %u undelivered %u\n", burst, n, st.sent_events,
               st.sent_events - st.sent_dropped, st.sent_dropped);
        free(m);
        ai = argc;
    }
    for (; ai < argc; ai++) {
        size_t n = strtoull(argv[ai], NULL, 10);
        uint8_t *m = msgs[ai];
        uint64_t sum = sums[ai];
        cx_ns start = cx_now();
        uint64_t handle;
        st.reply = UINT64_MAX;
        if (stream && n >= (4u << 20)) {
            static src_ctx sc;
            sc.n = n;
            cx_stp_source src = {0};
            src.read = src_read;
            src.ctx = &sc;
            while (cx_stp_send_source(s, link, st.generation, n, &src, &handle) == CX_E_AGAIN) spin(s, UINT64_MAX);
        } else {
            cx_err e;
            while ((e = cx_stp_send(s, link, st.generation, m, n, &handle)) == CX_E_AGAIN) spin(s, UINT64_MAX);
            if (e != CX_OK) { fprintf(stderr, "send %d\n", e); return 1; }
        }
        uint64_t dump_at = start + 15000000000ull;
        while (st.reply != n) {
            if (st.failed || cx_now() - start > 300000000000ull) { printf("TIMEOUT %zu\n", n); return 1; }
            if (getenv("CXFER_DUMP") && cx_now() > dump_at) {           /* stall diagnostics */
                fprintf(stderr, "STALL %zu sent_events=%u\n", n, (unsigned)st.sent_events);
                cx_stp_debug_dump(s, link);
                dump_at = cx_now() + 15000000000ull;
            }
            spin(s, cx_now() + 1000000000ull);
        }
        double dt = (double)(cx_now() - start) / 1e9;
        printf("DONE %zu %016llx %.4f %.2f\n", n, (unsigned long long)sum, dt, (double)n / dt / 1e6);
        fflush(stdout);
        free(m);
    }
    if (getenv("CXFER_IDLE")) {
        /* $CXFER_IDLE seconds connected and idle: the pump's CPU then */
        cx_ns end = cx_now() + (cx_ns)(atof(getenv("CXFER_IDLE")) * 1e9);
        struct timespec c0, c1;
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c0);
        unsigned long passes = 0;
        while (cx_now() < end && !st.failed) { spin(s, end); passes++; }
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c1);
        double cpu = (double)(c1.tv_sec - c0.tv_sec) + (double)(c1.tv_nsec - c0.tv_nsec) / 1e9;
        printf("IDLE %.1f s: cpu %.4f s, %lu passes\n", atof(getenv("CXFER_IDLE")), cpu, passes);
    }
    cx_stp_stats stx;
    if (cx_stp_get_stats(s, link, &stx) == CX_OK)
        printf("STATS tu_out %u srtt_us %u bytes_out %llu lost %llu\n", stx.tu_out, stx.srtt_us,
               (unsigned long long)stx.bytes_out, (unsigned long long)stx.packets_lost);
    if (getenv("CXFER_ENDDUMP")) cx_stp_debug_dump(s, link);   /* txdump incl. time-to-first-repair */
    cx_stp_close(s, link);
    cx_stp_destroy(s);
    return 0;
}
