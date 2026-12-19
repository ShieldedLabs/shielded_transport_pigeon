/* pin_test.c -- source pinning on one unconnected socket (cx_udp_bind,
 * cx_udp_recv_from, cx_udp_send_from; V7-8). For each local address given
 * (default 127.0.0.1 and ::1): a client socket connected to addr:port
 * sends; the server must see addr as the arrival's local address, and its
 * reply sent from that address must reach the client (a connected UDP
 * socket drops datagrams from any other source). With two or more
 * addresses of one family it also sends each client a reply pinned to a
 * DIFFERENT address and checks the client does not get it: the pin really
 * selects the source. Also exercises the watcher open/poll/close and the
 * path query of this OS.
 *   pin_test [addr ...] */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/select.h>
#endif
#include <stdio.h>
#include <string.h>
#include "cx_platform.h"
#include "cx_netwatch.h"

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static bool parse_ip(const char *s, cx_ip *ip)
{
    uint8_t b[16];
    memset(ip, 0, sizeof *ip);
    if (inet_pton(AF_INET, s, b) == 1) {
        ip->a[10] = ip->a[11] = 0xff;
        memcpy(ip->a + 12, b, 4);
        return true;
    }
    if (inet_pton(AF_INET6, s, b) == 1) {
        memcpy(ip->a, b, 16);
        return true;
    }
    return false;
}

static bool readable(int fd, int ms)
{
    fd_set r;
    FD_ZERO(&r);
#ifdef _WIN32
    FD_SET((SOCKET)fd, &r);
#else
    FD_SET(fd, &r);
#endif
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    return select(fd + 1, &r, NULL, NULL, &tv) > 0;
}

static bool recv_wait(cx_udp *u, uint8_t *buf, size_t cap, size_t *n, int ms)
{
    if (!readable(cx_udp_fd(u), ms)) return false;
    return cx_udp_recv(u, buf, cap, n) == CX_OK;
}

static bool srv_wait(cx_udp *u, uint8_t *buf, size_t cap, size_t *n, cx_udp_meta *m, int ms)
{
    if (!readable(cx_udp_fd(u), ms)) return false;
    return cx_udp_recv_from(u, buf, cap, n, m) == CX_OK;
}

#define MAXA 8

int main(int argc, char **argv)
{
    const char *def[] = { "127.0.0.1", "::1" };
    const char **names = argc > 1 ? (const char **)argv + 1 : def;
    int na = argc > 1 ? argc - 1 : 2;
    if (na > MAXA) na = MAXA;

    cx_udp *srv;
    CHECK(cx_udp_bind(0, &srv) == CX_OK);
    cx_ip any;
    uint16_t port = 0;
    CHECK(cx_udp_local(srv, &any, &port) == CX_OK && port != 0);
    printf("server [::]:%u (dual-stack, unconnected)\n", port);

    cx_ip ips[MAXA];
    cx_udp *cl[MAXA] = { 0 };
    uint8_t buf[2048];
    size_t n;
    for (int i = 0; i < na; i++) {
        CHECK(parse_ip(names[i], &ips[i]));
        CHECK(cx_udp_open(&ips[i], port, &cl[i]) == CX_OK);
        if (!cl[i]) continue;
        char msg[64];
        snprintf(msg, sizeof msg, "hello %d", i);
        CHECK(cx_udp_send(cl[i], (const uint8_t *)msg, strlen(msg)) == CX_OK);
        cx_udp_meta m;
        bool got = srv_wait(srv, buf, sizeof buf, &n, &m, 1000);
        CHECK(got);
        if (!got) continue;
        CHECK(m.has_local);
        CHECK(memcmp(m.local.a, ips[i].a, 16) == 0);
        printf("  %-12s arrival local matches=%d ifindex=%u peer port %u\n", names[i],
               memcmp(m.local.a, ips[i].a, 16) == 0, m.ifindex, m.peer_port);
        /* pinned reply from the arrival address */
        CHECK(cx_udp_send_from(srv, (const uint8_t *)"pinned", 6, &m.peer, m.peer_port, &m.local, m.ifindex) == CX_OK);
        bool back = recv_wait(cl[i], buf, sizeof buf, &n, 1000);
        CHECK(back && n == 6 && !memcmp(buf, "pinned", 6));
        printf("  %-12s pinned reply received=%d\n", names[i], back);
        /* cross-pinned: from another address of the same family -> filtered */
        for (int j = 0; j < i; j++) {
            if (cx_ip_is_v4mapped(&ips[j]) != cx_ip_is_v4mapped(&ips[i])) continue;
            cx_udp_meta mj;
            cx_udp_local(cl[i], &mj.peer, &mj.peer_port);
            CHECK(cx_udp_send_from(srv, (const uint8_t *)"wrong!", 6, &mj.peer, mj.peer_port, &ips[j], m.ifindex) == CX_OK);
            bool leak = recv_wait(cl[i], buf, sizeof buf, &n, 300);
            CHECK(!leak);
            printf("  %-12s reply pinned to %s instead: received=%d (want 0)\n", names[i], names[j], leak);
        }
    }

    /* a source this host does not have fails the send (the vanished-source
     * counter is exercised by the netns live test) */
    uint64_t f0 = cx_udp_source_failures();
    cx_ip bogus;
    parse_ip(cx_ip_is_v4mapped(&ips[0]) ? "203.0.113.77" : "2001:db8::77", &bogus);
    cx_udp_meta m0;
    if (cl[0] && cx_udp_local(cl[0], &m0.peer, &m0.peer_port) == CX_OK) {
        cx_err e = cx_udp_send_from(srv, (const uint8_t *)"x", 1, &m0.peer, m0.peer_port, &bogus, 0);
        printf("  send from a foreign address: err=%d, source failures +%llu\n", (int)e,
               (unsigned long long)(cx_udp_source_failures() - f0));
        CHECK(e != CX_OK);   /* Linux: ENETUNREACH here (not a vanished source) */
    }

    for (int i = 0; i < na; i++) cx_udp_close(cl[i]);
    cx_udp_close(srv);

    /* the OS watcher and path query exist and answer */
    cx_netwatch *w = NULL;
    cx_err we = cx_netwatch_open(&w);
    printf("netwatch_open: %d fd=%d\n", (int)we, w ? cx_netwatch_fd(w) : -1);
#if defined(__linux__) || defined(_WIN32) || (defined(__APPLE__))
    CHECK(we == CX_OK);
#endif
    if (w) {
        CHECK(!cx_netwatch_poll(w));   /* nothing happened since open */
        cx_netwatch_close(w);
    }
    cx_nw_addr tab[64];
    size_t na2 = 0;
    CHECK(cx_netwatch_addrs(tab, 64, &na2) == CX_OK && na2 > 0);
    printf("addresses: %zu\n", na2);
    cx_nw_route r;
    memset(&r, 0, sizeof r);
    cx_err re = cx_netwatch_route(&ips[0], 0, &r);
    printf("route to %s: err=%d ifindex=%u local=%d\n", names[0], (int)re, r.ifindex, r.local);
    CHECK(re == CX_OK);

    printf("pin_test: %d/%d checks passed\n", checks - fails, checks);
    return fails ? 1 : 0;
}
