/* lbr_cpeer ADDRESS SECONDS: connects (C core initiator), echoes every message
 * back, prints "msg len=N ms=T". Receiver side of run.sh c. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include "cx_stp.h"
#include "cx_addr.h"
#include "cx_base.h"
static cx_stp *s; static cx_ns t0;
static void on_event(void *ctx, cx_stp_event *ev)
{
    (void)ctx;
    switch (ev->kind) {
    case CX_STP_EV_CONNECTED: printf("connected\n"); break;
    case CX_STP_EV_DISCONNECTED: printf("disconnected reason=%d\n", (int)ev->reason); break;
    case CX_STP_EV_CONNECT_FAILED: printf("connect failed reason=%d\n", (int)ev->reason); break;
    case CX_STP_EV_MESSAGE:
        printf("msg len=%zu ms=%llu\n", ev->msg_len, (unsigned long long)((cx_now() - t0) / 1000000));
        (void)cx_stp_send(s, ev->link, ev->generation, ev->msg, ev->msg_len, NULL);
        free(ev->msg);
        break;
    default: break;
    }
    fflush(stdout);
}
int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    cx_addr a; const char *why = "";
    if (cx_addr_parse((const uint8_t *)argv[1], strlen(argv[1]), &a, &why) != CX_OK) { fprintf(stderr, "addr: %s\n", why); return 2; }
    cx_stp_config cfg; memset(&cfg, 0, sizeof cfg); cfg.receive_max = 64u << 20;
    if (cx_stp_new(&cfg, on_event, NULL, &s) != CX_OK) return 1;
    uint8_t sec[32]; for (int i = 0; i < 32; i++) sec[i] = (uint8_t)(i * 7 + 3);
    cx_link_id link;
    if (cx_stp_connect(s, &a.ep, sec, &link) != CX_OK) { fprintf(stderr, "connect\n"); return 1; }
    struct pollfd fds[8];
    t0 = cx_now(); cx_ns end = t0 + (cx_ns)(atof(argv[2]) * 1e9);
    while (cx_now() < end) {
        size_t n = cx_stp_pollfds(s, fds, 8);
        cx_ns now = cx_now(), d = cx_stp_next_deadline(s);
        if (d > now + CX_SEC(1)) d = now + CX_SEC(1);
        int ms = d <= now ? 0 : (int)((d - now + 999999) / 1000000);
        (void)poll(fds, n, ms);
        cx_stp_poll(s, fds, n, cx_now());
    }
    cx_stp_destroy(s);
    return 0;
}
