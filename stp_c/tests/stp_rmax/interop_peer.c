/*
 * interop_peer.c -- C STP peer for receive-maximum interop runs.
 *   interop_peer client ADDRESS SIZE...   connect, send each SIZE in turn
 *                    ADDRESS: a Cursus address (IPv6 host only, spec 2.3),
 *                    or stp:HOST/PORT/KEY, a bare STP endpoint whose HOST
 *                    may be IPv4 (STP carries IPv4; Cursus addresses do not)
 *   interop_peer server PORT DEFAULT SECS [SIZE...]
 *                    listen on 127.0.0.1:PORT with receive_max_default
 *                    DEFAULT; send each SIZE to every peer that connects
 * One line per event on stdout.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cx_addr.h"
#include "cx_crypto.h"
#include "cx_platform.h"
#include "cx_stp.h"
#include "cx_stp_server.h"

static int connected, done, sent_n;
static uint32_t gen;
static cx_link_id fresh;                /* server: a peer to greet with the SIZE messages */
static char **greet;
static int greet_n;

static void on_event(void *ctx, cx_stp_event *ev)
{
    (void)ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED:
        connected++;
        gen = ev->generation;
        fresh = ev->link;
        printf("connected link=%u gen=%u\n", ev->link, ev->generation);
        break;
    case CX_STP_EV_MESSAGE:
        printf("msg link=%u len=%zu\n", ev->link, ev->msg_len);
        free(ev->msg);
        break;
    case CX_STP_EV_SENT:
        sent_n++;
        printf("sent handle=%llu delivered=%d\n", (unsigned long long)ev->send_handle, ev->delivered);
        break;
    case CX_STP_EV_DISCONNECTED:
        printf("disconnected link=%u reason=%d\n", ev->link, (int)ev->reason);
        done = 1;
        break;
    case CX_STP_EV_CONNECT_FAILED:
        printf("connect_failed reason=%d\n", (int)ev->reason);
        done = 1;
        break;
    default:
        break;
    }
    fflush(stdout);
}

static void pump(cx_stp *s, cx_ns until)
{
    struct pollfd fds[64];
    while (!done && cx_now() < until) {
        size_t n = cx_stp_pollfds(s, fds, 64);
        cx_ns now = cx_now(), d = cx_stp_next_deadline(s);
        int ms = d <= now ? 0 : (int)((d - now) / 1000000 + 1);
        if (ms > 20) ms = 20;
        (void)poll(fds, n, ms);
        cx_stp_poll(s, fds, n, cx_now());
        if (fresh && greet_n) {
            for (int i = 0; i < greet_n; i++) {
                size_t len = (size_t)strtoull(greet[i], NULL, 10);
                uint8_t *m = malloc(len);
                for (size_t j = 0; j < len; j++) m[j] = (uint8_t)(j * 7 + 1);
                cx_err e = cx_stp_send(s, fresh, gen, m, len, NULL);
                free(m);
                printf("send link=%u len=%zu err=%d\n", fresh, len, (int)e);
                fflush(stdout);
            }
            fresh = 0;
        }
    }
}

int main(int argc, char **argv)
{
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cx_stp *s = NULL;
    if (argc >= 5 && !strcmp(argv[1], "server")) {
        static const uint64_t alpn[] = { CX_STP_MAGIC2_CURSUS, 0xeb4cb1b1136a9855ull /* Rust Cursus */,
                                         0x89444182b302528eull /* Crosslink (cserver_client) */ };
        cfg.alpn = alpn;
        cfg.alpn_n = 3;
        if (cx_stp_new(&cfg, on_event, NULL, &s) != CX_OK) return 2;
        cx_ip lo;
        memset(&lo, 0, sizeof lo);
        lo.a[10] = lo.a[11] = 0xff;
        lo.a[12] = 127; lo.a[15] = 1;
        uint8_t sec[32];
        cx_random(sec, 32);
        cx_stp_listen_config lc;
        memset(&lc, 0, sizeof lc);
        lc.bind = &lo;
        lc.port = (uint16_t)atoi(argv[2]);
        lc.receive_max_default = (size_t)strtoull(argv[3], NULL, 10);
        if (cx_stp_listen(s, &lc) != CX_OK || !cx_stp_try_listen(s, sec)) { printf("listen failed\n"); return 2; }
        greet = argv + 5;
        greet_n = argc - 5;
        uint8_t pub[32];
        char key[CX_KEY_TEXT_CHARS + 1];
        cx_x25519_base(pub, sec);
        cx_b64url_encode32(key, pub);
        printf("address stp:127.0.0.1/%u/%s\n", cx_stp_listen_port(s), key);
        printf("rust [::ffff:127.0.0.1]:%u:-fCmrBqp:%s\n", cx_stp_listen_port(s), key);
        fflush(stdout);
        pump(s, cx_now() + (cx_ns)atoi(argv[4]) * 1000000000ll);
        cx_stp_destroy(s);
        return 0;
    }
    if (argc >= 4 && !strcmp(argv[1], "client")) {
        cx_addr a;
        memset(&a, 0, sizeof a);
        const char *why = NULL;
        if (!strncmp(argv[2], "stp:", 4)) {
            /* stp:HOST/PORT/KEY: an STP endpoint, not a Cursus address. */
            char host[64];
            const char *h = argv[2] + 4, *p1 = strchr(h, '/'), *p2 = p1 ? strchr(p1 + 1, '/') : NULL;
            unsigned long port = p2 ? strtoul(p1 + 1, NULL, 10) : 0;
            if (!p2 || (size_t)(p1 - h) >= sizeof host || !port || port > 65535 ||
                cx_key_decode(a.ep.key, p2 + 1, strlen(p2 + 1)) != 0) {
                printf("address: bad stp:HOST/PORT/KEY\n");
                return 2;
            }
            memcpy(host, h, (size_t)(p1 - h));
            host[p1 - h] = 0;
            uint8_t v4[4];
            if (inet_pton(AF_INET, host, v4) == 1) {
                a.ep.host.a[10] = a.ep.host.a[11] = 0xff;
                memcpy(a.ep.host.a + 12, v4, 4);
            } else if (inet_pton(AF_INET6, host, a.ep.host.a) != 1) {
                printf("address: bad stp host\n");
                return 2;
            }
            a.ep.port = (uint16_t)port;
        } else if (cx_addr_parse((const uint8_t *)argv[2], strlen(argv[2]), &a, &why) != CX_OK) {
            printf("address: %s\n", why ? why : "?");
            return 2;
        }
        if (cx_stp_new(&cfg, on_event, NULL, &s) != CX_OK) return 2;
        uint8_t sec[32];
        cx_random(sec, 32);
        cx_link_id link;
        if (cx_stp_connect(s, &a.ep, sec, &link) != CX_OK) return 2;
        pump(s, cx_now() + 5000000000ll);
        for (int i = 3; i < argc && !done; i++) {
            size_t n = (size_t)strtoull(argv[i], NULL, 10);
            uint8_t *m = malloc(n);
            for (size_t j = 0; j < n; j++) m[j] = (uint8_t)(j * 7 + 1);
            uint64_t h = 0;
            cx_err e = cx_stp_send(s, link, gen, m, n, &h);
            free(m);
            printf("send len=%zu handle=%llu err=%d\n", n, (unsigned long long)h, (int)e);
            fflush(stdout);
            int want = sent_n + 1;
            cx_ns until = cx_now() + 5000000000ll;
            while (!done && sent_n < want && cx_now() < until) pump(s, cx_now() + 20000000);
        }
        pump(s, cx_now() + 1000000000ll);
        cx_stp_destroy(s);
        cx_addr_free(&a);
        return 0;
    }
    fprintf(stderr, "usage: interop_peer client ADDRESS SIZE... | server PORT DEFAULT SECS [SIZE...]\n");
    return 2;
}
