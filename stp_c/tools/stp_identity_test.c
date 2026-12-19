/* stp_identity_test.c -- host test of the cx_stp local-identity contract
 * (cx_stp.h cx_stp_connect): cx_stp_new takes no identity, each link names
 * its own from_secret, a server key equal to our own public key is refused
 * (CONNECT_FAILED INVALID_ADDRESS) with nothing sent.
 *
 *   ./build_stp.sh
 *   clang -std=c11 -O2 -Icore/include tools/stp_identity_test.c \
 *       build/stp-linux/libcx_stp.a -lm -pthread -o build/tools/stp_identity_test
 *   build/tools/stp_identity_test                 # local checks only
 *   build/tools/stp_identity_test PORT KEYHEX      # + interop with a server on [::1]:PORT
 *
 * The interop half connects two links with two fresh identities (neither
 * known to the server in advance) and expects every "ping-N" to come back
 * as "pong:ping-N" (the reply the scratch Rust peer sends). Exit 0 = pass. */
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "cx_crypto.h"
#include "cx_stp.h"

#define NLINK 2

static struct {
    cx_link_id id;
    uint32_t gen;
    int connected, failed, reason, got;
    char want[32];
} lk[NLINK];
static int nlinks;

static void on_ev(void *ctx, cx_stp_event *ev)
{
    (void)ctx;
    for (int i = 0; i < nlinks; i++) {
        if (lk[i].id != ev->link) continue;
        switch (ev->kind) {
        case CX_STP_EV_CONNECTED: lk[i].connected = 1; lk[i].gen = ev->generation; break;
        case CX_STP_EV_CONNECT_FAILED:
        case CX_STP_EV_DISCONNECTED: lk[i].failed = 1; lk[i].reason = (int)ev->reason; break;
        case CX_STP_EV_MESSAGE:
            printf("C link %d got %zu bytes: %.*s\n", i, ev->msg_len, (int)ev->msg_len, (char *)ev->msg);
            if (ev->msg_len == strlen(lk[i].want) && !memcmp(ev->msg, lk[i].want, ev->msg_len)) lk[i].got = 1;
            break;
        default: break;
        }
    }
    if (ev->kind == CX_STP_EV_MESSAGE) free(ev->msg);
}

static void run(cx_stp *s, cx_ns until, int (*done)(void))
{
    while (cx_now() < until && !done()) {
        struct pollfd fds[16];
        size_t n = cx_stp_pollfds(s, fds, 16);
        cx_ns d = cx_stp_next_deadline(s), now = cx_now();
        int ms = d <= now ? 0 : (d - now > CX_MS(20) ? 20 : (int)((d - now) / 1000000) + 1);
        poll(fds, n, ms);
        cx_stp_poll(s, fds, n, cx_now());
    }
}

static int all_failed(void) { for (int i = 0; i < nlinks; i++) if (!lk[i].failed) return 0; return 1; }
static int all_connected(void) { for (int i = 0; i < nlinks; i++) if (!lk[i].connected || lk[i].failed) return 0; return 1; }
static int all_got(void) { for (int i = 0; i < nlinks; i++) if (!lk[i].got || lk[i].failed) return 0; return 1; }

static cx_ip loopback6(void) { cx_ip ip; memset(&ip, 0, sizeof ip); ip.a[15] = 1; return ip; }

static cx_stp *mk(void)
{
    cx_stp_config cfg = { .receive_max = 2u << 20, .receiver_slots = 1024, .j4t6_mode = 0 };
    cx_stp *s = NULL;
    if (cx_stp_new(&cfg, on_ev, NULL, &s) != CX_OK) { fprintf(stderr, "cx_stp_new failed\n"); exit(1); }
    return s;
}

/* A self-connect is refused at once and sends nothing. */
static int test_self_connect(void)
{
    int u = socket(AF_INET6, SOCK_DGRAM, 0);
    struct sockaddr_in6 sa = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    socklen_t sl = sizeof sa;
    if (u < 0 || bind(u, (struct sockaddr *)&sa, sizeof sa) || getsockname(u, (struct sockaddr *)&sa, &sl)) {
        perror("udp"); return 1;
    }
    uint8_t sec[32], pub[32];
    cx_random(sec, 32);
    cx_x25519_base(pub, sec);
    cx_endpoint ep = { .host = loopback6(), .port = ntohs(sa.sin6_port) };
    memcpy(ep.key, pub, 32);
    cx_stp *s = mk();
    memset(lk, 0, sizeof lk); nlinks = 1;
    if (cx_stp_connect(s, &ep, sec, &lk[0].id) != CX_OK) { fprintf(stderr, "self: connect error\n"); return 1; }
    run(s, cx_now() + CX_MS(500), all_failed);
    uint8_t buf[2048];
    ssize_t got = recv(u, buf, sizeof buf, MSG_DONTWAIT);
    cx_stp_destroy(s);
    close(u);
    int ok = lk[0].failed && lk[0].reason == CX_STP_R_INVALID_ADDRESS && !lk[0].connected && got < 0;
    printf("self-connect: failed=%d reason=%d datagrams=%s -> %s\n", lk[0].failed, lk[0].reason,
           got < 0 ? "none" : "SOME", ok ? "PASS" : "FAIL");
    return !ok;
}

static int test_interop(uint16_t port, const char *hex)
{
    cx_endpoint ep = { .host = loopback6(), .port = port };
    for (int i = 0; i < 32; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) { fprintf(stderr, "bad key\n"); return 1; }
        ep.key[i] = (uint8_t)v;
    }
    cx_stp *s = mk();
    memset(lk, 0, sizeof lk); nlinks = NLINK;
    uint8_t sec[NLINK][32];
    for (int i = 0; i < NLINK; i++) {
        cx_random(sec[i], 32);                       /* a fresh identity per link */
        if (cx_stp_connect(s, &ep, sec[i], &lk[i].id) != CX_OK) { fprintf(stderr, "connect error\n"); return 1; }
        cx_wipe(sec[i], 32);                         /* copied by cx_stp_connect */
    }
    cx_ns t0 = cx_now();
    run(s, t0 + CX_SEC(10), all_connected);
    printf("interop: connected %d/%d links in %.1f ms\n", lk[0].connected + lk[1].connected, NLINK,
           (double)(cx_now() - t0) / 1e6);
    if (!all_connected()) { cx_stp_destroy(s); return 1; }
    for (int i = 0; i < NLINK; i++) {
        char m[16];
        snprintf(m, sizeof m, "ping-%d", i);
        snprintf(lk[i].want, sizeof lk[i].want, "pong:%s", m);
        uint64_t h;
        if (cx_stp_send(s, lk[i].id, lk[i].gen, (const uint8_t *)m, strlen(m), &h) != CX_OK) {
            fprintf(stderr, "send error\n"); return 1;
        }
    }
    t0 = cx_now();
    run(s, t0 + CX_SEC(10), all_got);
    int ok = all_got();
    printf("interop: replies %d/%d in %.1f ms -> %s\n", lk[0].got + lk[1].got, NLINK,
           (double)(cx_now() - t0) / 1e6, ok ? "PASS" : "FAIL");
    for (int i = 0; i < NLINK; i++) cx_stp_close(s, lk[i].id);
    cx_stp_destroy(s);
    return !ok;
}

int main(int argc, char **argv)
{
    int fail = test_self_connect();
    if (argc == 3) fail |= test_interop((uint16_t)atoi(argv[1]), argv[2]);
    else if (argc != 1) { fprintf(stderr, "usage: %s [PORT KEYHEX]\n", argv[0]); return 2; }
    printf("%s\n", fail ? "FAIL" : "PASS");
    return fail;
}
