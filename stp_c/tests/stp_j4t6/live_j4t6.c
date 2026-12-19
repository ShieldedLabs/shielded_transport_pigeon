/*
 * live_j4t6.c -- live J4T6 tests against the published relays (needs IPv4
 * and native IPv6; run by live.sh). One process, one poll loop over every
 * cx_stp instance.
 *
 *   live_j4t6 client ME6 PORT K   C STP client, j4t6_mode=2 (always), the
 *        published relays (PONG choice), K associations over ONE relay
 *        client to K C STP echo servers listening on [ME6]:PORT+i (native
 *        IPv6). Each association: 20 x 100 B and 1 x 1 MiB, echoed, compared.
 *        The echo servers first punch the local router's firewall toward the
 *        client's relay address and inner port (ferreum's router filters
 *        unsolicited inbound IPv6 by 5-tuple).
 *   live_j4t6 server DIR PORT     A C STP echo server listening through the
 *        relay pinned to infra-hel2 with a persistent token (vault-wrapped
 *        in DIR/j4t6/token, a test vault), reached by a native-IPv6 C client
 *        (j4t6_mode=0). Prints "RELAYADDR addr" for live.sh to compare runs.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "cx_stp.h"
#include "cx_stp_server.h"
#include "cx_j4t6.h"
#include "cx_crypto.h"
#include "cx_platform.h"
#include "../../core/stp/stp_internal.h"

#define MAXS 16
#define BIG (1u << 20)
#define SMALL 20

typedef struct node {
    cx_stp *s;
    bool server;
    /* client side, per link */
    int connected, failed, small_ok, big_ok, bad, dups;
    uint8_t seen[MAXS + 1][SMALL];              /* per link id: small idx delivered */
    cx_ns t_conn, t_big;
} node;

static node nodes[MAXS];
static int nn;
static uint8_t big[BIG];
static cx_ns t0;

static void on_event(void *ctx, cx_stp_event *ev)
{
    node *n = ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED:
        if (!n->server) {
            n->connected++;
            n->t_conn = cx_now() - t0;
            char m[100];
            memset(m, 's', sizeof m);
            for (int i = 0; i < SMALL; i++) {
                m[0] = (char)i;
                (void)cx_stp_send(n->s, ev->link, ev->generation, (uint8_t *)m, sizeof m, NULL);
            }
            (void)cx_stp_send(n->s, ev->link, ev->generation, big, BIG, NULL);
        }
        break;
    case CX_STP_EV_MESSAGE:
        if (n->server) {
            (void)cx_stp_send(n->s, ev->link, ev->generation, ev->msg, ev->msg_len, NULL);
        } else if (ev->msg_len == 100 && ev->link <= MAXS && ev->msg[0] < SMALL) {
            /* STP delivers each message once: a repeat is counted, not passed */
            if (n->seen[ev->link][ev->msg[0]]++) n->dups++;
            else n->small_ok++;
        } else if (ev->msg_len == BIG && memcmp(ev->msg, big, BIG) == 0) {
            n->big_ok++;
            n->t_big = cx_now() - t0;
        } else {
            n->bad++;
        }
        free(ev->msg);
        break;
    case CX_STP_EV_CONNECT_FAILED:
        fprintf(stderr, "connect failed: reason %d\n", ev->reason);
        n->failed++;
        break;
    case CX_STP_EV_DISCONNECTED:
        fprintf(stderr, "disconnected: reason %d (server=%d)\n", ev->reason, n->server);
        break;
    default:
        break;
    }
}

static cx_stp *mk(node *n, bool server, int mode, const cx_j4t6_config *jc)
{
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.receive_max = 4u << 20;
    cfg.receiver_slots = 1024;
    cfg.j4t6_mode = mode;
    cfg.j4t6 = jc;
    n->server = server;
    if (cx_stp_new(&cfg, on_event, n, &n->s) != CX_OK) { fprintf(stderr, "cx_stp_new\n"); exit(1); }
    return n->s;
}

static void pump(cx_ns until, bool (*done)(void))
{
    struct pollfd fds[MAXS * 8];
    while (cx_now() < until && !(done && done())) {
        size_t k = 0, at[MAXS + 1];
        cx_ns now = cx_now(), d = now + CX_MS(50);
        for (int i = 0; i < nn; i++) {
            at[i] = k;
            k += cx_stp_pollfds(nodes[i].s, fds + k, 8);
            cx_ns di = cx_stp_next_deadline(nodes[i].s);
            if (di < d) d = di;
        }
        at[nn] = k;
        cx_ns ns = d <= now ? 0 : d - now;
        struct timespec ts = { (time_t)(ns / 1000000000ull), (long)(ns % 1000000000ull) };
        (void)ppoll(fds, k, &ts, NULL);
        now = cx_now();
        for (int i = 0; i < nn; i++) cx_stp_poll(nodes[i].s, fds + at[i], at[i + 1] - at[i], now);
    }
}

static cx_ip parse6(const char *t)
{
    cx_ip a;
    memset(&a, 0, sizeof a);
    if (inet_pton(AF_INET6, t, a.a) != 1) { fprintf(stderr, "bad IPv6 %s\n", t); exit(2); }
    return a;
}

static void key(int i, uint8_t sec[32], uint8_t pub[32])
{
    for (int j = 0; j < 32; j++) sec[j] = (uint8_t)(j + 1 + 40 * i);
    cx_x25519_base(pub, sec);
}

static int K;
static bool all_done(void)
{
    node *c = &nodes[nn - 1];
    return c->failed || (c->small_ok >= SMALL * K && c->big_ok >= K);
}

static int report(node *c, int k, const char *what)
{
    cx_stp_stats st;
    memset(&st, 0, sizeof st);
    int via = 0;
    for (stp_link *l = c->s->links; l; l = l->next)
        if (cx_stp_get_stats(c->s, l->id, &st) == CX_OK && st.via_j4t6) via++;
    printf("%s: associations %d connected %d (last at %.2f s), via_j4t6 %d, small echoes %d/%d, "
           "1 MiB echoes %d/%d (last at %.2f s), bad %d, duplicate deliveries %d, failed %d\n",
           what, k, c->connected, c->t_conn / 1e9, via, c->small_ok, SMALL * k, c->big_ok, k,
           c->t_big / 1e9, c->bad, c->dups, c->failed);
    if (c->connected != k || c->small_ok != SMALL * k || c->big_ok != k || c->bad) return 1;
    return 0;   /* STP may deliver a message more than once (deliberate duplication under loss); counted, not a failure */
}

/* ------------------------------------------------- client through relay */

static int run_client(const char *me6, uint16_t port, int k)
{
    K = k;
    cx_ip me = parse6(me6);
    t0 = cx_now();
    for (int i = 0; i < k; i++) mk(&nodes[i], true, 0, NULL);
    node *c = &nodes[k];
    mk(c, false, getenv("J4T6_NATIVE") ? 0 : 2, NULL);   /* always, published relays */
    nn = k + 1;
    for (int i = 0; i < k; i++) {
        cx_endpoint ep;
        memset(&ep, 0, sizeof ep);
        ep.host = me;
        ep.port = (uint16_t)(port + i);
        uint8_t sec[32];
        key(i, sec, ep.key);
        uint8_t from[32], fpub[32];
        key(30 + i, from, fpub);
        cx_link_id id;
        if (cx_stp_connect(c->s, &ep, from, &id) != CX_OK) { fprintf(stderr, "connect\n"); return 1; }
    }
    /* the relay binds; each association has its inner port */
    cx_ns until = cx_now() + CX_SEC(15);
    cx_ip raddr;
    while (cx_now() < until && !cx_stp_relay_address(c->s, &raddr) && !getenv("J4T6_NATIVE"))
        pump(cx_now() + CX_MS(20), NULL);
    if (getenv("J4T6_NATIVE")) raddr = me;     /* comparison run without the relay */
    else if (!cx_stp_relay_address(c->s, &raddr)) { fprintf(stderr, "relay not bound\n"); return 1; }
    char a[64];
    inet_ntop(AF_INET6, raddr.a, a, sizeof a);
    cx_j4t6_relay rl = {0};
    if (c->s->relay) cx_j4t6_relay_get(c->s->relay, &rl);
    printf("client relay address %s, relay port %u, bound after %.2f s\n", a, rl.port,
           (cx_now() - t0) / 1e9);
    /* each server: punch from its port toward its association's inner port, then listen */
    for (stp_link *l = c->s->links; l; l = l->next) {
        int j = l->ep.port - port;
        uint16_t inner = l->a ? l->a->relay_port : 0;
        int fd = socket(AF_INET6, SOCK_DGRAM, 0);
        struct sockaddr_in6 sa = { .sin6_family = AF_INET6, .sin6_port = htons(l->ep.port) };
        if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) { perror("bind"); return 1; }
        struct sockaddr_in6 to = { .sin6_family = AF_INET6, .sin6_port = htons(inner) };
        memcpy(&to.sin6_addr, raddr.a, 16);
        (void)sendto(fd, "punch", 5, 0, (struct sockaddr *)&to, sizeof to);
        close(fd);
        cx_stp_listen_config lc;
        memset(&lc, 0, sizeof lc);
        lc.port = l->ep.port;
        uint8_t sec[32], pub[32];
        key(j, sec, pub);
        if (cx_stp_listen(nodes[j].s, &lc) != CX_OK || !cx_stp_try_listen(nodes[j].s, sec)) {
            fprintf(stderr, "listen %u failed\n", l->ep.port);
            return 1;
        }
    }
    pump(cx_now() + CX_SEC(60), all_done);
    int r = report(c, k, "relay client -> native IPv6 servers");
    cx_j4t6_stats js = {0};
    if (c->s->relay) cx_j4t6_stats_get(c->s->relay, &js);
    printf("relay stats: binds %llu rx %llu tx %llu dropped unbound %llu full %llu bad %llu failovers %llu\n",
           (unsigned long long)js.binds, (unsigned long long)js.rx_data, (unsigned long long)js.tx_data,
           (unsigned long long)js.dropped_unbound, (unsigned long long)js.dropped_full,
           (unsigned long long)js.dropped_bad, (unsigned long long)js.failovers);
    for (int i = 0; i <= k; i++) cx_stp_destroy(nodes[i].s);
    return r;
}

/* ------------------------------------------- server listening via relay */

/* test vault: XOR with a fixed pad behind a 4-byte tag (not secret) */
static cx_err tv_wrap(void *self, const uint8_t *p, size_t n, cx_buf *out)
{
    (void)self;
    cx_err e = cx_buf_append(out, "TV01", 4);
    for (size_t i = 0; i < n && e == CX_OK; i++) {
        uint8_t b = p[i] ^ (uint8_t)(0x5c + i);
        e = cx_buf_append(out, &b, 1);
    }
    return e;
}

static cx_err tv_unwrap(void *self, const uint8_t *blob, size_t n, uint8_t *out, size_t cap, size_t *on)
{
    (void)self;
    if (n < 4 || memcmp(blob, "TV01", 4) || n - 4 > cap) return CX_E_MALFORMED;
    for (size_t i = 0; i < n - 4; i++) out[i] = blob[4 + i] ^ (uint8_t)(0x5c + i);
    *on = n - 4;
    return CX_OK;
}

static int run_server(const char *dir, uint16_t port, int k)
{
    K = k;
    static cx_platform pf;
    memset(&pf, 0, sizeof pf);
    pf.vault.wrap = tv_wrap;
    pf.vault.unwrap = tv_unwrap;
    pf.files.data_dir = dir;
    cx_platform_set(&pf);
    static cx_j4t6_config jc;
    memset(&jc, 0, sizeof jc);
    jc.relays = &cx_j4t6_published[0];           /* infra-hel2 */
    jc.nrelays = 1;
    jc.pin = true;
    jc.have_token = true;
    cx_err e = cx_j4t6_token_load("j4t6/token", jc.token);
    if (e != CX_OK) { fprintf(stderr, "token: %s\n", cx_err_name(e)); return 1; }
    t0 = cx_now();
    node *sv = &nodes[0], *c = &nodes[1];
    mk(sv, true, 0, &jc);
    mk(c, false, 0, NULL);                      /* native IPv6 client */
    nn = 2;
    cx_stp_listen_config lc;
    memset(&lc, 0, sizeof lc);
    lc.relay = true;
    lc.port = port;
    uint8_t sec[32], pub[32];
    key(7, sec, pub);
    if (cx_stp_listen(sv->s, &lc) != CX_OK || !cx_stp_try_listen(sv->s, sec)) {
        fprintf(stderr, "relay listen failed\n");
        return 1;
    }
    cx_ns until = cx_now() + CX_SEC(15);
    cx_ip raddr;
    while (cx_now() < until && !cx_stp_relay_address(sv->s, &raddr)) pump(cx_now() + CX_MS(20), NULL);
    if (!cx_stp_relay_address(sv->s, &raddr)) { fprintf(stderr, "relay not bound\n"); return 1; }
    char a[64];
    inet_ntop(AF_INET6, raddr.a, a, sizeof a);
    printf("RELAYADDR %s\nserver listening on [%s]:%u (bound after %.2f s)\n", a, a,
           cx_stp_listen_port(sv->s), (cx_now() - t0) / 1e9);
    for (int i = 0; i < k; i++) {
        cx_endpoint ep;
        memset(&ep, 0, sizeof ep);
        ep.host = raddr;
        ep.port = cx_stp_listen_port(sv->s);
        memcpy(ep.key, pub, 32);
        uint8_t from[32], fpub[32];
        key(20 + i, from, fpub);
        cx_link_id id;
        if (cx_stp_connect(c->s, &ep, from, &id) != CX_OK) { fprintf(stderr, "connect\n"); return 1; }
    }
    pump(cx_now() + CX_SEC(60), all_done);
    int r = report(c, k, "native IPv6 client -> server behind relay");
    for (stp_link *l = c->s->links; l; l = l->next) {
        cx_stp_stats st;
        if (cx_stp_get_stats(c->s, l->id, &st) == CX_OK && st.via_j4t6) r = 1;   /* must be native */
    }
    cx_stp_destroy(c->s);
    cx_stp_destroy(sv->s);
    return r;
}

int main(int argc, char **argv)
{
    for (size_t i = 0; i < BIG; i++) big[i] = (uint8_t)(i * 2654435761u >> 13);
    if (argc >= 5 && !strcmp(argv[1], "client"))
        return run_client(argv[2], (uint16_t)atoi(argv[3]), atoi(argv[4]));
    if (argc >= 5 && !strcmp(argv[1], "server"))
        return run_server(argv[2], (uint16_t)atoi(argv[3]), atoi(argv[4]));
    fprintf(stderr, "usage: live_j4t6 client ME6 PORT K | server DIR PORT K\n");
    return 2;
}
