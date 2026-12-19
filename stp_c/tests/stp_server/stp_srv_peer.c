/*
 * stp_srv_peer.c -- a C responder for interop runs against Rust and Brevis
 * initiators: listens, echoes every message back on the link it came from.
 *
 *   stp_srv_peer PORT SECONDS [BIND_IP]
 *
 * Prints the addresses to give the clients:
 *   STP_RUST   [IP]:PORT:MAGIC1:KEY          (Rust STPAddress::parse)
 *   STP_BREVIS cursus:IP:PORT:MAGIC1:KEY/   (Brevis cursus_shared address)
 * then once a second "STAT t=S peers=P accepted=A msgs=M bytes=B cpu=C%" and,
 * at exit, "DONE ...". Accepts Cursus (C and Rust ids) and Crosslink.
 * The static key is fixed (bytes 1..32) so addresses are stable.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <sys/resource.h>
#include <arpa/inet.h>
#include "cx_stp.h"
#include "cx_stp_server.h"
#include "cx_crypto.h"
#include "cx_platform.h"

static uint64_t msgs, bytes, connects, disconnects;

static void on_event(void *ctx, cx_stp_event *ev)
{
    cx_stp *s = *(cx_stp **)ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED: connects++; break;
    case CX_STP_EV_DISCONNECTED: disconnects++; break;
    case CX_STP_EV_MESSAGE:
        msgs++;
        bytes += ev->msg_len;
        (void)cx_stp_send(s, ev->link, ev->generation, ev->msg, ev->msg_len, NULL);
        free(ev->msg);
        break;
    default: break;
    }
}

static void b64(const uint8_t *p, size_t n, char *out)
{
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t a = p[i], b = i + 1 < n ? p[i + 1] : 0, c = i + 2 < n ? p[i + 2] : 0;
        out[o++] = A[a >> 2];
        out[o++] = A[((a & 3) << 4) | (b >> 4)];
        if (i + 1 < n) out[o++] = A[((b & 15) << 2) | (c >> 6)];
        if (i + 2 < n) out[o++] = A[c & 63];
    }
    out[o] = 0;
}

static double cpu(void)
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_utime.tv_sec + ru.ru_stime.tv_sec + (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1e6;
}

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: stp_srv_peer PORT SECONDS [BIND_IP]\n"); return 2; }
    uint16_t port = (uint16_t)atoi(argv[1]);
    double secs = atof(argv[2]);
    const char *bind_txt = argc > 3 ? argv[3] : "127.0.0.1";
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
    const uint64_t alpn[] = { CX_STP_MAGIC2_CURSUS, 0xeb4cb1b1136a9855ull /* Rust Cursus */,
                              0x89444182b302528eull /* Crosslink */ };
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.alpn = alpn;
    cfg.alpn_n = 3;
    static cx_stp *s;
    if (cx_stp_new(&cfg, on_event, &s, &s) != CX_OK) return 1;
    uint8_t sec[32];
    for (int i = 0; i < 32; i++) sec[i] = (uint8_t)(i + 1);
    cx_stp_listen_config lc;
    memset(&lc, 0, sizeof lc);
    lc.bind = &bip;
    lc.port = port;
    lc.max_peers = 4096;
    lc.backlog = 1024;
    if (cx_stp_listen(s, &lc) != CX_OK || !cx_stp_try_listen(s, sec)) { fprintf(stderr, "listen failed\n"); return 1; }
    uint8_t pub[32];
    cx_x25519_base(pub, sec);
    char k64[64], m64[16];
    b64(pub, 32, k64);
    b64(cx_noise_magic1, 6, m64);
    char ip6[64];
    inet_ntop(AF_INET6, bip.a, ip6, sizeof ip6);
    printf("STP_RUST [%s]:%u:%s:%s\n", ip6, port, m64, k64);
    printf("STP_BREVIS cursus:%s:%u:%s:%s/\n", bind_txt, port, m64, k64);
    fflush(stdout);

    struct pollfd fds[8];
    cx_ns start = cx_now(), end = start + (cx_ns)(secs * 1e9), tick = start + CX_SEC(1);
    double c_last = cpu();
    while (cx_now() < end) {
        size_t n = cx_stp_pollfds(s, fds, 8);
        cx_ns now = cx_now(), d = cx_stp_next_deadline(s);
        if (d > tick) d = tick;
        /* ns-resolution wait, as Rust's pump (ppoll) and core/engine/threads.c:
         * poll()'s 1 ms granularity overshoots a pacing slot many times over */
        cx_ns ns = d <= now ? 0 : d - now;
        struct timespec ts = { (time_t)(ns / 1000000000ull), (long)(ns % 1000000000ull) };
        (void)ppoll(fds, n, &ts, NULL);
        now = cx_now();
        cx_stp_poll(s, fds, n, now);
        if (now >= tick) {
            cx_stp_server_stats st;
            cx_stp_server_stats_get(s, &st);
            double c = cpu();
            printf("STAT t=%.0f peers=%u accepted=%llu replaced=%llu disc=%llu msgs=%llu bytes=%llu cpu=%.2f%% passes=%llu dup=%llu hs=%llu pending=%u bad_hello=%llu unknown=%llu refused=%llu\n",
                   (double)(now - start) / 1e9, st.peers, (unsigned long long)st.accepted,
                   (unsigned long long)st.replaced, (unsigned long long)disconnects,
                   (unsigned long long)msgs, (unsigned long long)bytes,
                   100 * (c - c_last) / ((double)(now - tick + CX_SEC(1)) / 1e9),
                   (unsigned long long)st.passes, (unsigned long long)st.duplicate_hello,
                   (unsigned long long)st.handshakes, st.pending, (unsigned long long)st.bad_hello,
                   (unsigned long long)st.unknown, (unsigned long long)st.replace_refused);
            fflush(stdout);
            c_last = c;
            tick = now + CX_SEC(1);
        }
    }
    cx_stp_server_stats st;
    cx_stp_server_stats_get(s, &st);
    printf("DONE peers=%u accepted=%llu msgs=%llu bytes=%llu cpu_total=%.2fs\n", st.peers,
           (unsigned long long)st.accepted, (unsigned long long)msgs, (unsigned long long)bytes, cpu());
    cx_stp_destroy(s);
    return 0;
}
