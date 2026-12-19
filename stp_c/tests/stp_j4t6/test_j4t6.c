/*
 * test_j4t6.c -- J4T6 relay client unit tests (cx_j4t6.h, relay.c policy).
 * Packet build/parse and checksum (vector from an independent Python
 * implementation), relay choice by first PONG, BOUND, per-port queues
 * (unbound drop, a full queue drops only its own), send_to, REFUSED
 * RESERVED/FULL/LOOP, BIND timeout failover, pin, keepalive, the STP policy.
 * Two loopback UDP sockets play the relays; time is passed explicitly.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <poll.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "cx_j4t6.h"
#include "../../core/stp/stp_internal.h"

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static const uint8_t MR[4] = {0x22, 0x06, 0x38, 0x04};

static cx_ip ip6(const char *t)
{
    cx_ip a;
    memset(&a, 0, sizeof a);
    if (inet_pton(AF_INET6, t, a.a) != 1) abort();
    return a;
}

typedef struct fake { int fd; uint16_t port; cx_j4t6_relay r; } fake;

static fake fake_open(void)
{
    fake f;
    f.fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001) };
    if (bind(f.fd, (struct sockaddr *)&sa, sizeof sa) != 0) abort();
    socklen_t sl = sizeof sa;
    getsockname(f.fd, (struct sockaddr *)&sa, &sl);
    f.port = ntohs(sa.sin_port);
    memset(&f.r, 0, sizeof f.r);
    f.r.ip.a[10] = f.r.ip.a[11] = 0xff;
    f.r.ip.a[12] = 127; f.r.ip.a[15] = 1;
    f.r.port = f.port;
    return f;
}

/* one datagram (waits up to ms), returns its length or 0 */
static size_t fake_recv(fake *f, uint8_t *b, size_t cap, int ms, struct sockaddr_in6 *from)
{
    struct pollfd p = { f->fd, POLLIN, 0 };
    if (poll(&p, 1, ms) <= 0) return 0;
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    ssize_t r = recvfrom(f->fd, b, cap, 0, (struct sockaddr *)&ss, &sl);
    if (from) {
        /* the client is dual-stack: reply to its port on 127.0.0.1 */
        memset(from, 0, sizeof *from);
        from->sin6_port = ((struct sockaddr_in *)&ss)->sin_port;
    }
    return r > 0 ? (size_t)r : 0;
}

static void fake_drain(fake *f)
{
    uint8_t b[2048];
    while (fake_recv(f, b, sizeof b, 0, NULL)) {}
}

static void fake_send(fake *f, uint16_t cport, const uint8_t *p, size_t n)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001),
                              .sin_port = htons(cport) };
    sendto(f->fd, p, n, 0, (struct sockaddr *)&sa, sizeof sa);
}

static uint16_t client_port(cx_j4t6 *c)
{
    struct sockaddr_in6 sa;
    socklen_t sl = sizeof sa;
    getsockname(cx_j4t6_fd(c), (struct sockaddr *)&sa, &sl);
    return ntohs(sa.sin6_port);
}

static void pump(cx_j4t6 *c, cx_ns now)
{
    struct pollfd p = { cx_j4t6_fd(c), POLLIN, 0 };
    poll(&p, 1, 50);
    cx_j4t6_service(c, now, 0);
}

static void reply_bound(fake *f, uint16_t cport, const uint8_t *bind, const cx_ip *addr)
{
    uint8_t b[25];
    memcpy(b, MR, 4);
    b[4] = 0;
    memcpy(b + 5, bind + 21, 4);
    memcpy(b + 9, addr->a, 16);
    fake_send(f, cport, b, 25);
}

static void reply_refused(fake *f, uint16_t cport, const uint8_t *bind, uint8_t why)
{
    uint8_t b[10];
    memcpy(b, MR, 4);
    b[4] = 1;
    memcpy(b + 5, bind + 21, 4);
    b[9] = why;
    fake_send(f, cport, b, 10);
}

/* relay -> client DATA: src -> dst:dport */
static void send_data(fake *f, uint16_t cport, const cx_ip *src, const cx_ip *dst, uint16_t sport,
                      uint16_t dport, const char *msg)
{
    uint8_t pkt[1400], tok[16] = {0};
    size_t n = cx_j4t6_build_data(pkt, sizeof pkt, tok, src, dst, sport, dport,
                                  (const uint8_t *)msg, strlen(msg), 0);
    memcpy(pkt + 16, MR, 4);                    /* drop the token: magic + IPv6 */
    fake_send(f, cport, pkt + 16, n - 16);
}

static void test_packets(void)
{
    uint8_t tok[16], b[1400];
    for (int i = 0; i < 16; i++) tok[i] = (uint8_t)(0xa0 + i);
    CHECK(cx_j4t6_build_control(b, tok, 0, 0x01020304) == 25);
    CHECK(b[0] == 0x22 && b[1] == 0x04 && b[2] == 0x38 && b[3] == 0x06);
    CHECK(memcmp(b + 4, tok, 16) == 0 && b[20] == 0 && b[21] == 1 && b[24] == 4);
    CHECK(cx_j4t6_build_control(b, tok, 2, 7) == 25 && b[20] == 2 && b[24] == 7);

    cx_ip src = ip6("2001:db8::1"), dst = ip6("2a01:49f::aa");
    const char *pl = "hello j4t6";
    size_t n = cx_j4t6_build_data(b, sizeof b, tok, &src, &dst, 40000, 27000,
                                  (const uint8_t *)pl, 10, 0xb8);
    CHECK(n == 20 + 40 + 8 + 10);
    uint8_t *ip = b + 20;
    CHECK(ip[0] == 0x6b && ip[1] == 0x80 && ip[4] == 0 && ip[5] == 18 && ip[6] == 17);
    CHECK(ip[46] == 0x7a && ip[47] == 0xb0);   /* Python reference checksum 0x7ab0 */
    CHECK(cx_j4t6_checksum(ip, 18) == 0);
    CHECK(cx_j4t6_parse_data(ip, n - 20, &dst) == 27000);
    CHECK(cx_j4t6_parse_data(ip, n - 20, &src) == 0);           /* not to our address */
    CHECK(cx_j4t6_parse_data(ip, n - 21, &dst) == 0);           /* length mismatch */
    ip[50] ^= 1;
    CHECK(cx_j4t6_parse_data(ip, n - 20, &dst) == 0);           /* bad checksum */
    ip[50] ^= 1;
    uint8_t c0 = ip[46], c1 = ip[47];
    ip[46] = ip[47] = 0;
    CHECK(cx_j4t6_parse_data(ip, n - 20, &dst) == 0);           /* zero checksum */
    ip[46] = c0; ip[47] = c1;
    ip[6] = 6;
    CHECK(cx_j4t6_parse_data(ip, n - 20, &dst) == 0);           /* not UDP */
    ip[6] = 17;
    /* sizes: 1232 payload fits, 1233 does not; odd lengths checksum */
    uint8_t big[1300] = {0};
    CHECK(cx_j4t6_build_data(b, sizeof b, tok, &src, &dst, 1, 2, big, 1232, 0) == 20 + 1280);
    CHECK(cx_j4t6_parse_data(b + 20, 1280, &dst) == 2);
    CHECK(cx_j4t6_build_data(b, sizeof b, tok, &src, &dst, 1, 2, big, 1233, 0) == 0);
    big[0] = 0xff;
    n = cx_j4t6_build_data(b, sizeof b, tok, &src, &dst, 9, 8, big, 1, 0);
    CHECK(n && cx_j4t6_parse_data(b + 20, n - 20, &dst) == 8);
}

static void test_client(void)
{
    fake A = fake_open(), B = fake_open();
    cx_j4t6_relay rl[2] = {A.r, B.r};
    cx_j4t6_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.relays = rl;
    cfg.nrelays = 2;
    cfg.queue_packets = 4;
    cx_ns t = cx_now();
    cx_j4t6 *c = NULL;
    CHECK(cx_j4t6_open(&cfg, t, &c) == CX_OK);
    uint16_t cport = client_port(c);
    CHECK(cx_j4t6_state_get(c) == CX_J4T6_PINGING);
    uint8_t pa[64], pb[64], b[2048];
    CHECK(fake_recv(&A, pa, sizeof pa, 500, NULL) == 25 && pa[20] == 2);
    CHECK(fake_recv(&B, pb, sizeof pb, 500, NULL) == 25 && pb[20] == 2);
    CHECK(memcmp(pa, pb, 25) == 0);            /* the same PING to each */
    uint8_t tok1[16];
    memcpy(tok1, pa + 4, 16);
    /* B answers first: B is chosen and gets the BIND */
    uint8_t pong[9];
    memcpy(pong, MR, 4);
    pong[4] = 2;
    memcpy(pong + 5, pb + 21, 4);
    fake_send(&B, cport, pong, 9);
    pump(c, t);
    CHECK(cx_j4t6_state_get(c) == CX_J4T6_BINDING);
    CHECK(fake_recv(&B, b, sizeof b, 500, NULL) == 25 && b[20] == 0 && memcmp(b + 4, tok1, 16) == 0);
    fake_send(&A, cport, pong, 9);              /* A's late PONG: ignored */
    cx_ip addr = ip6("2001:db8:5::77"), peer = ip6("2a01:4f9::1");
    CHECK(cx_j4t6_send_to(c, 1, &peer, 2, (const uint8_t *)"x", 1, 0) == CX_E_ARG);
    reply_bound(&B, cport, b, &addr);
    pump(c, t);
    cx_ip got;
    CHECK(cx_j4t6_address(c, &got) && memcmp(got.a, addr.a, 16) == 0);
    CHECK(cx_j4t6_state_get(c) == CX_J4T6_BOUND && cx_j4t6_epoch(c) == 1);
    cx_j4t6_relay cur;
    cx_j4t6_relay_get(c, &cur);
    CHECK(cur.port == B.port);

    /* ports and queues */
    uint16_t p1 = 0, p2 = 0, pe = 0;
    CHECK(cx_j4t6_bind(c, 5000, &p1) == CX_OK && p1 == 5000);
    CHECK(cx_j4t6_bind(c, 5001, &p2) == CX_OK);
    CHECK(cx_j4t6_bind(c, 5000, NULL) == CX_E_STATE);
    CHECK(cx_j4t6_bind(c, 0, &pe) == CX_OK && pe >= 49152);
    for (int i = 0; i < 6; i++) send_data(&B, cport, &peer, &addr, 443, 5001, "fill");
    send_data(&B, cport, &peer, &addr, 443, 5000, "one");
    send_data(&B, cport, &peer, &addr, 443, 5002, "nobody");
    send_data(&A, cport, &peer, &addr, 443, 5000, "wrong relay");
    send_data(&B, cport, &peer, &peer, 443, 5000, "wrong address");
    for (int i = 0; i < 5; i++) pump(c, t);
    cx_j4t6_stats st;
    cx_j4t6_stats_get(c, &st);
    CHECK(cx_j4t6_queued(c, 5001) == 4 && st.dropped_full == 2);
    CHECK(cx_j4t6_queued(c, 5000) == 1);
    CHECK(st.dropped_unbound == 1 && st.dropped_bad >= 2);
    size_t n = 0;
    cx_ip from;
    uint16_t sport = 0;
    CHECK(cx_j4t6_recv_from(c, 5000, b, sizeof b, &n, &from, &sport, NULL) == CX_OK);
    CHECK(n == 3 && memcmp(b, "one", 3) == 0 && sport == 443 && memcmp(from.a, peer.a, 16) == 0);
    CHECK(cx_j4t6_recv_from(c, 5000, b, sizeof b, &n, NULL, NULL, NULL) == CX_E_AGAIN);
    CHECK(cx_j4t6_recv_from(c, 5003, b, sizeof b, &n, NULL, NULL, NULL) == CX_E_ARG);
    cx_j4t6_unbind(c, 5001);
    CHECK(cx_j4t6_queued(c, 5001) == 0);

    /* send_to: a DATA packet from our address */
    fake_drain(&B);
    CHECK(cx_j4t6_send_to(c, 5000, &peer, 443, (const uint8_t *)"ping", 4, 0) == CX_OK);
    n = fake_recv(&B, b, sizeof b, 500, NULL);
    CHECK(n == 20 + 48 + 4 && memcmp(b + 4, tok1, 16) == 0);
    CHECK(memcmp(b + 28, addr.a, 16) == 0 && cx_j4t6_parse_data(b + 20, n - 20, &peer) == 443);
    cx_ip ula = ip6("fd00::1");
    CHECK(cx_j4t6_send_to(c, 5000, &ula, 443, b, 4, 0) == CX_E_ARG);
    CHECK(cx_j4t6_send_to(c, 5000, &peer, 443, b, 1233, 0) == CX_E_TOO_LARGE);

    /* keepalive: a BIND 20-30 s on, while ports are bound */
    fake_drain(&B);
    cx_ns d = cx_j4t6_next_deadline(c);
    CHECK(d >= t + CX_SEC(19) && d <= t + CX_SEC(31));
    t += CX_SEC(31);
    cx_j4t6_service(c, t, 0);
    CHECK(fake_recv(&B, b, sizeof b, 500, NULL) == 25 && b[20] == 0);
    CHECK(cx_j4t6_state_get(c) == CX_J4T6_BOUND);   /* data keeps flowing meanwhile */
    reply_bound(&B, cport, b, &addr);
    pump(c, t);
    CHECK(cx_j4t6_epoch(c) == 1);               /* same address: same epoch */

    /* REFUSED RESERVED: a new token, rebind on the same relay */
    t += CX_SEC(31);
    cx_j4t6_service(c, t, 0);
    CHECK(fake_recv(&B, b, sizeof b, 500, NULL) == 25);
    reply_refused(&B, cport, b, 1);
    pump(c, t);
    CHECK(!cx_j4t6_address(c, NULL) && cx_j4t6_reason_get(c, NULL) == CX_J4T6_RESERVED);
    CHECK(fake_recv(&B, b, sizeof b, 500, NULL) == 25 && b[20] == 0 && memcmp(b + 4, tok1, 16) != 0);
    /* then FULL: fail over to A */
    reply_refused(&B, cport, b, 2);
    pump(c, t);
    CHECK(cx_j4t6_reason_get(c, NULL) == CX_J4T6_FULL);
    CHECK(fake_recv(&A, b, sizeof b, 500, NULL) == 25 && b[20] == 0);
    cx_ip addr2 = ip6("2001:db8:6::9");
    reply_bound(&A, cport, b, &addr2);
    pump(c, t);
    CHECK(cx_j4t6_address(c, &got) && memcmp(got.a, addr2.a, 16) == 0 && cx_j4t6_epoch(c) == 2);
    cx_j4t6_stats_get(c, &st);
    CHECK(st.failovers == 1 && st.new_tokens == 1 && st.address_changes == 1);

    /* an unanswered keepalive fails over after 30 s: BINDs retried 1,2,4.. s */
    fake_drain(&A);
    t += CX_SEC(31);
    cx_j4t6_service(c, t, 0);
    int binds = 0;
    for (int s = 1; s <= 29; s++) {
        cx_j4t6_service(c, t + CX_SEC(s), 0);
    }
    while (fake_recv(&A, b, sizeof b, 50, NULL)) binds++;
    CHECK(binds == 5);                          /* at 0, 1, 3, 7, 15 s */
    fake_drain(&B);
    cx_j4t6_service(c, t + CX_SEC(31), 0);
    CHECK(fake_recv(&B, b, sizeof b, 500, NULL) == 25 && b[20] == 0);
    CHECK(cx_j4t6_reason_get(c, NULL) == CX_J4T6_TIMEOUT && !cx_j4t6_address(c, NULL));
    reply_refused(&B, cport, b, 3);             /* LOOP: back to A */
    pump(c, t + CX_SEC(31));
    CHECK(cx_j4t6_reason_get(c, NULL) == CX_J4T6_LOOP);
    cx_j4t6_close(c);
    close(A.fd);
    close(B.fd);
}

static void test_pin(void)
{
    fake A = fake_open();
    cx_j4t6_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.relays = &A.r;
    cfg.nrelays = 1;
    cfg.pin = true;
    cfg.have_token = true;
    memset(cfg.token, 0x5a, 16);
    cx_ns t = cx_now();
    cx_j4t6 *c = NULL;
    CHECK(cx_j4t6_open(&cfg, t, &c) == CX_OK);
    uint8_t b[256];
    CHECK(fake_recv(&A, b, sizeof b, 500, NULL) == 25 && b[20] == 0 && b[4] == 0x5a);
    /* no answer for minutes: BIND keeps retrying (cap 30 s), never elsewhere */
    int binds = 0;
    for (int s = 1; s <= 120; s++) cx_j4t6_service(c, t + CX_SEC(s), 0);
    while (fake_recv(&A, b, sizeof b, 50, NULL)) binds++;
    CHECK(binds >= 6 && binds <= 8);            /* 1,3,7,15,31,61,91 */
    cx_j4t6_stats st;
    cx_j4t6_stats_get(c, &st);
    CHECK(st.failovers == 0);
    reply_refused(&A, client_port(c), b, 2);    /* FULL: stays pinned */
    pump(c, t + CX_SEC(120));
    cx_j4t6_stats_get(c, &st);
    CHECK(st.failovers == 0 && cx_j4t6_reason_get(c, NULL) == CX_J4T6_FULL);
    cx_j4t6_close(c);
    close(A.fd);

    /* config checks */
    cx_j4t6_relay two[2] = {A.r, A.r};
    cfg.relays = two;
    cfg.nrelays = 2;
    CHECK(cx_j4t6_open(&cfg, t, &c) == CX_E_ARG);    /* pin needs one relay */
    cfg.pin = false;
    memset(cfg.token, 0, 16);
    CHECK(cx_j4t6_open(&cfg, t, &c) == CX_E_ARG);    /* all-zero token */
    cfg.have_token = false;
    cfg.nrelays = CX_J4T6_MAX_RELAYS + 1;
    CHECK(cx_j4t6_open(&cfg, t, &c) == CX_E_ARG);
}

static void test_policy(void)
{
    cx_stp *s = calloc(1, sizeof *s);
    stp_link l;
    memset(&l, 0, sizeof l);
    l.ep.port = 443;
    const char *never[] = {"::1", "fd00::1", "fe80::1", "::ffff:1.2.3.4", "ff02::1"};
    for (int m = 0; m <= 2; m++) {
        s->cfg.j4t6_mode = m;
        for (size_t i = 0; i < sizeof never / sizeof *never; i++) {
            l.ep.host = ip6(never[i]);
            CHECK(!stp_relay_wanted(s, &l));
        }
    }
    l.ep.host = ip6("2a01:4f9:c012:91d7::1");
    s->cfg.j4t6_mode = 0;
    CHECK(!stp_relay_wanted(s, &l));
    s->cfg.j4t6_mode = 2;
    CHECK(stp_relay_wanted(s, &l));
    s->cfg.j4t6_mode = 1;                       /* auto: relayed exactly when no global route */
    cx_ip src;
    bool native = cx_route_source(&l.ep.host, 443, &src) == CX_OK && (src.a[0] & 0xe0) == 0x20 &&
                  !cx_ip_is_v4mapped(&src);
    CHECK(stp_relay_wanted(s, &l) == !native);
    printf("policy: auto on this host relays a global peer: %s\n", native ? "no" : "yes");
    free(s);
}

int main(void)
{
    test_packets();
    test_client();
    test_pin();
    test_policy();
    if (fails) {
        fprintf(stderr, "test_j4t6: %d failures\n", fails);
        return 1;
    }
    printf("test_j4t6: ok\n");
    return 0;
}
