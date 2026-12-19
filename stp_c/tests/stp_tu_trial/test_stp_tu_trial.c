/*
 * test_stp_tu_trial.c -- the responder's first path-size trial goes out at
 * once, before it has an RTT sample (Rust mtu_recovery Startup::Candidate:
 * "startup trial due at once"; stp.rs pq_starts_at_handshake_tu_ik_at_minimum).
 *
 * A C initiator (through a test pipe and a relay socket) connects to a C
 * responder over loopback UDP and sends 300000 bytes, which the responder
 * only ACKs (ACKs are not ACK-eliciting: no RTT sample); it then answers at
 * once with 200000 bytes. Every responder datagram is counted at the relay.
 * The first one of at least 1204 bytes (the STARTUP_TU trial) must be among
 * the responder's first 10 datagrams; a Rust responder sends it as its 4th.
 *
 * The C core used to wait for an RTT sample before any trial. An IK
 * responder has none at connect, so it sent ~75 data packets at the 175-byte
 * minimum first; when that late trial was lost it bisected 689, 946, ... in
 * 500 ms steps under a 30 s upper bound, and a 1 MB echo at 5 % loss took
 * 10-12 s against ~2 s from a Rust responder.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "cx_stp.h"
#include "cx_stp_server.h"
#include "cx_crypto.h"
#include "cx_platform.h"

#define MAXL 64
#define REPLY 200000

typedef struct side {
    cx_stp *s;
    int connected, msgs, failed, responder;
    size_t last_len;
    uint32_t gen[MAXL];
} side;

static void on_event(void *ctx, cx_stp_event *ev)
{
    side *d = ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED:
        d->connected++;
        if (ev->link < MAXL) d->gen[ev->link] = ev->generation;
        break;
    case CX_STP_EV_MESSAGE:
        d->msgs++;
        d->last_len = ev->msg_len;
        free(ev->msg);
        if (d->responder && d->msgs == 1) {
            uint8_t *m = calloc(1, REPLY);
            if (!m || cx_stp_send(d->s, ev->link, ev->generation, m, REPLY, NULL) != CX_OK) {
                printf("FAIL responder send\n");
                exit(1);
            }
            free(m);
        }
        break;
    case CX_STP_EV_DISCONNECTED:
    case CX_STP_EV_CONNECT_FAILED:
        d->failed++;
        break;
    default:
        break;
    }
}

/* The initiator's datagrams leave through one UDP socket; the responder's
 * replies come back to it, are counted, and are handed in. */
typedef struct relay {
    int fd;
    struct sockaddr_in to;
    cx_stp *cl;
    cx_link_id link;
    unsigned from_rx, first_big;   /* responder datagrams; index of the first >= 1204 */
} relay;

static cx_err relay_send(void *ctx, cx_link_id link, const uint8_t *p, size_t n)
{
    relay *r = ctx;
    (void)link;
    (void)sendto(r->fd, p, n, 0, (struct sockaddr *)&r->to, sizeof r->to);
    return CX_OK;
}

static void relay_pump(relay *r, cx_ns now)
{
    uint8_t buf[10000];
    for (;;) {
        ssize_t n = recv(r->fd, buf, sizeof buf, MSG_DONTWAIT);
        if (n < 0) return;
        r->from_rx++;
        if (n >= 1204 && !r->first_big) r->first_big = r->from_rx;
        cx_stp_test_deliver(r->cl, r->link, buf, (size_t)n, now);
    }
}

static void run(cx_stp **ss, relay *rl, int *v, int want, double seconds)
{
    static struct pollfd fds[512];
    cx_ns end = cx_now() + (cx_ns)(seconds * 1e9);
    while (*v < want) {
        cx_ns now = cx_now();
        if (now >= end) return;
        size_t n = 0;
        cx_ns d = end;
        for (int i = 0; i < 2; i++) {
            n += cx_stp_pollfds(ss[i], fds + n, 500 - n);
            cx_ns x = cx_stp_next_deadline(ss[i]);
            if (x < d) d = x;
        }
        fds[n].fd = rl->fd; fds[n].events = POLLIN; fds[n].revents = 0; n++;
        int ms = d <= now ? 0 : (int)((d - now + 999999) / 1000000);
        if (ms > 10) ms = 10;
        (void)poll(fds, n, ms);
        now = cx_now();
        relay_pump(rl, now);
        for (int i = 0; i < 2; i++) cx_stp_poll(ss[i], fds, n, now);
    }
}

int main(void)
{
    side sd, cd;
    relay r;
    memset(&sd, 0, sizeof sd);
    memset(&cd, 0, sizeof cd);
    memset(&r, 0, sizeof r);
    sd.responder = 1;
    uint8_t ssec[32], csec[32], spub[32];
    for (int i = 0; i < 32; i++) { ssec[i] = (uint8_t)(2 * 43 + i + 7); csec[i] = (uint8_t)(43 + i + 7); }
    cx_x25519_base(spub, ssec);

    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    if (cx_stp_new(&cfg, on_event, &sd, &sd.s) != CX_OK) { printf("FAIL server new\n"); return 1; }
    cx_ip lo;
    memset(&lo, 0, sizeof lo);
    lo.a[10] = lo.a[11] = 0xff; lo.a[12] = 127; lo.a[15] = 1;
    cx_stp_listen_config lc;
    memset(&lc, 0, sizeof lc);
    lc.bind = &lo;
    const char *e = getenv("STP_TEST_PORT");
    lc.port = (uint16_t)(e ? atoi(e) : 41600);
    if (cx_stp_listen(sd.s, &lc) != CX_OK || !cx_stp_try_listen(sd.s, ssec)) { printf("FAIL listen\n"); return 1; }
    memset(&cfg, 0, sizeof cfg);
    if (cx_stp_new(&cfg, on_event, &cd, &cd.s) != CX_OK) { printf("FAIL client new\n"); return 1; }

    r.fd = socket(AF_INET, SOCK_DGRAM, 0);
    r.to.sin_family = AF_INET;
    r.to.sin_port = htons(cx_stp_listen_port(sd.s));
    r.to.sin_addr.s_addr = htonl(0x7f000001);
    r.cl = cd.s;
    cx_stp_test_pipe pp = { relay_send, &r, NULL, NULL };
    cx_stp_test_use_pipe(cd.s, &pp);
    cx_endpoint ep;
    memset(&ep, 0, sizeof ep);
    ep.host = lo;
    ep.port = cx_stp_listen_port(sd.s);
    memcpy(ep.key, spub, 32);
    if (cx_stp_connect(cd.s, &ep, csec, &r.link) != CX_OK) { printf("FAIL connect\n"); return 1; }
    cx_stp *both[2] = { sd.s, cd.s };
    run(both, &r, &cd.connected, 1, 10);
    if (!cd.connected) { printf("FAIL connect\n"); return 1; }
    uint8_t *hi = calloc(1, 300000);
    if (!hi || cx_stp_send(cd.s, r.link, cd.gen[r.link], hi, 300000, NULL) != CX_OK) { printf("FAIL send\n"); return 1; }
    free(hi);
    run(both, &r, &cd.msgs, 1, 10);
    if (cd.msgs != 1 || cd.last_len != REPLY) { printf("FAIL reply not delivered in 10 s\n"); return 1; }
    printf("responder datagrams %u, first >= 1204 bytes: #%u\n", r.from_rx, r.first_big);
    int ok = r.first_big && r.first_big <= 10 && !sd.failed && !cd.failed;
    cx_stp_destroy(cd.s);
    cx_stp_destroy(sd.s);
    close(r.fd);
    if (!ok) { printf("FAIL stp_tu_trial: the responder's first path-size trial waited\n"); return 1; }
    printf("PASS stp_tu_trial\n");
    return 0;
}
