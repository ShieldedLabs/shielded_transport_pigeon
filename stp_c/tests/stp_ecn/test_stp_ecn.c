/* IP ECN on an STP socket (cx_udp_ecn / cx_udp_send_tc / cx_udp_recv_ecn),
 * over loopback, IPv4 and IPv6 (Rust native_sockets.rs tclass_byte and the
 * IP_RECVTOS / IPV6_RECVTCLASS receive path):
 *  - after cx_udp_ecn datagrams leave ECT(0) (traffic class 0x02);
 *  - cx_udp_send_tc(.., 0x03) sends one CE datagram, the next is ECT(0) again;
 *  - received ECN bits (Not-ECT, ECT(0), CE) come back per datagram, also
 *    across one batched receive (Linux recvmmsg). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "cx_platform.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); \
    printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* A plain peer socket bound to loopback with traffic-class reporting on. */
static int peer(bool v6, uint16_t *port)
{
    int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    struct sockaddr_storage ss;
    socklen_t sl;
    memset(&ss, 0, sizeof ss);
    if (v6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_addr = in6addr_loopback;
        sl = sizeof *s6;
        setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &one, sizeof one);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        s4->sin_family = AF_INET;
        s4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sl = sizeof *s4;
        setsockopt(fd, IPPROTO_IP, IP_RECVTOS, &one, sizeof one);
    }
    if (bind(fd, (struct sockaddr *)&ss, sl) != 0) { close(fd); return -1; }
    getsockname(fd, (struct sockaddr *)&ss, &sl);
    *port = ntohs(v6 ? ((struct sockaddr_in6 *)&ss)->sin6_port : ((struct sockaddr_in *)&ss)->sin_port);
    return fd;
}

/* The traffic class of the next datagram on fd; -1 none, -2 no class. */
static int recv_tc(int fd)
{
    uint8_t b[64];
    char ctl[64];
    struct iovec iov = { b, sizeof b };
    struct msghdr m;
    memset(&m, 0, sizeof m);
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = ctl;
    m.msg_controllen = sizeof ctl;
    for (int i = 0; i < 200; i++) {
        if (recvmsg(fd, &m, MSG_DONTWAIT) >= 0) break;
        if (errno != EAGAIN) return -1;
        usleep(1000);
        if (i == 199) return -1;
    }
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS) return CMSG_DATA(c)[0];
        if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS) {
            int tc;
            memcpy(&tc, CMSG_DATA(c), sizeof tc);
            return tc;
        }
    }
    return -2;
}

/* Send one datagram from fd to the cx_udp's local address with class tc. */
static void send_tc(int fd, bool v6, cx_udp *u, int tc)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    getsockname(cx_udp_fd(u), (struct sockaddr *)&ss, &sl);
    if (v6) setsockopt(fd, IPPROTO_IPV6, IPV6_TCLASS, &tc, sizeof tc);
    else setsockopt(fd, IPPROTO_IP, IP_TOS, &tc, sizeof tc);
    uint8_t b[8] = { (uint8_t)tc };
    sendto(fd, b, sizeof b, 0, (struct sockaddr *)&ss, sl);
}

static int recv_ecn(cx_udp *u, uint8_t *first)
{
    uint8_t b[64];
    size_t n;
    uint8_t ecn = 0xff;
    for (int i = 0; i < 200; i++) {
        cx_err e = cx_udp_recv_ecn(u, b, sizeof b, &n, &ecn);
        if (e == CX_OK) { *first = b[0]; return ecn; }
        if (e != CX_E_AGAIN) return -1;
        usleep(1000);
    }
    return -1;
}

static void run(bool v6)
{
    const char *fam = v6 ? "v6" : "v4";
    uint16_t port;
    int fd = peer(v6, &port);
    if (fd < 0) { printf("skip %s: no loopback\n", fam); return; }
    cx_ip ip;
    memset(&ip, 0, sizeof ip);
    if (v6) ip.a[15] = 1;
    else { ip.a[10] = ip.a[11] = 0xff; ip.a[12] = 127; ip.a[15] = 1; }
    cx_udp *u = NULL;
    if (cx_udp_open(&ip, port, &u) != CX_OK) { printf("FAIL %s: open\n", fam); fails++; close(fd); return; }
    const uint8_t d[4] = { 1, 2, 3, 4 };

    /* Before cx_udp_ecn: Not-ECT. */
    CHECK(cx_udp_send(u, d, sizeof d) == CX_OK, "%s send", fam);
    CHECK(recv_tc(fd) == 0, "%s Not-ECT before cx_udp_ecn", fam);
    CHECK(cx_udp_ecn(u), "%s cx_udp_ecn", fam);
    CHECK(cx_udp_send(u, d, sizeof d) == CX_OK, "%s send", fam);
    int tc = recv_tc(fd);
    CHECK(tc == 0x02, "%s ECT(0) out: %d", fam, tc);
    CHECK(cx_udp_send_tc(u, d, sizeof d, 0x03) == CX_OK, "%s send_tc", fam);
    tc = recv_tc(fd);
    CHECK(tc == 0x03, "%s CE out: %d", fam, tc);
    CHECK(cx_udp_send(u, d, sizeof d) == CX_OK, "%s send", fam);
    tc = recv_tc(fd);
    CHECK(tc == 0x02, "%s back to ECT(0): %d", fam, tc);

    /* In: Not-ECT, ECT(0), CE, ECT(1) queued, read in one batch. */
    const int in[4] = { 0x00, 0x02, 0x03, 0x01 };
    for (int i = 0; i < 4; i++) send_tc(fd, v6, u, in[i]);
    usleep(20000);
    for (int i = 0; i < 4; i++) {
        uint8_t first = 0xff;
        int e = recv_ecn(u, &first);
        CHECK(e == in[i] && first == in[i], "%s in #%d: ecn %d (datagram %d), want %d",
              fam, i, e, first, in[i]);
    }
    cx_udp_close(u);
    close(fd);
}

int main(void)
{
    run(false);
    run(true);
    if (fails) return 1;
    printf("ok stp_ecn\n");
    return 0;
}
