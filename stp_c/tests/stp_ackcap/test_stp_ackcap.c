/*
 * test_stp_ackcap.c -- the ack-capacity bucket clock (cc_ctl.c; Rust
 * stp.rs test ack_capacity_clock_runs_only_while_data_active): it runs only
 * while the sender is data-active, a bucket closes at the first ACK after
 * 1 s of data-active time, and there is no cap before the first close.
 */
#include <stdio.h>
#include <string.h>
#include "stp_cc.h"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
#define S 1000000000ull

int main(void)
{
    cc_ackcap c;
    memset(&c, 0, sizeof c);
    uint64_t cap = 0;
    /* handshake ACK while idle opens the clock; 5 s idle run no bucket time */
    cc_ack_capacity_acknowledged(&c, S, 3);
    cc_ack_capacity_data_active(&c, S, false);
    cc_ack_capacity_acknowledged(&c, 6 * S, 1);
    CHECK(!cc_ack_capacity_upps(&c, &cap));
    /* 0.9 s data-active: no bucket closed, no cap */
    cc_ack_capacity_data_active(&c, 10 * S, true);
    cc_ack_capacity_acknowledged(&c, 10 * S + 900000000ull, 9000);
    CHECK(!cc_ack_capacity_upps(&c, &cap));
    /* idle 20 s: ACKs meanwhile do not close it */
    cc_ack_capacity_data_active(&c, 10 * S + 900000000ull, false);
    cc_ack_capacity_acknowledged(&c, 30 * S, 0);
    CHECK(!cc_ack_capacity_upps(&c, &cap));
    /* 0.1 s more active time closes it at 1 s: 10004 packets per second */
    cc_ack_capacity_data_active(&c, 31 * S, true);
    cc_ack_capacity_acknowledged(&c, 31 * S + 100000000ull, 1000);
    CHECK(cc_ack_capacity_upps(&c, &cap) && cap == 10004000000ull);
    /* a slower bucket does not lower the maximum */
    cc_ack_capacity_acknowledged(&c, 32 * S + 100000000ull, 5000);
    CHECK(cc_ack_capacity_upps(&c, &cap) && cap == 10004000000ull);

    /* Rust 7754530 ack_capacity_recent_window_lifts_stale_bucket_cap: a
     * startup ramp inside the open bucket after an application-limited
     * bucket closed is not capped at the application-limited rate. */
    {
        const uint64_t MS = 1000000ull, rtt = 50 * MS;
        cc_ackcap r;
        memset(&r, 0, sizeof r);
        cc_ack_capacity_acknowledged(&r, S, 0);
        cc_ack_capacity_recent_acknowledged(&r, S, 0, rtt);
        cc_ack_capacity_data_active(&r, S, true);
        /* 1 s application-limited at 200 pps: one bucket closes at ~200 pps */
        for (uint64_t i = 1; i <= 100; i++) {
            cc_ack_capacity_acknowledged(&r, S + i * 10 * MS, 2);
            cc_ack_capacity_recent_acknowledged(&r, S + i * 10 * MS, 2, rtt);
        }
        CHECK(cc_ack_capacity_upps(&r, &cap) && cap == 200000000ull);
        /* ramp to 8000 pps for 300 ms, all in the open bucket */
        uint64_t t0 = 2 * S;
        for (uint64_t i = 1; i <= 300; i++) {
            cc_ack_capacity_acknowledged(&r, t0 + i * MS, 8);
            cc_ack_capacity_recent_acknowledged(&r, t0 + i * MS, 8, rtt);
        }
        CHECK(cc_ack_capacity_upps(&r, &cap) && cap == 200000000ull);   /* the bucket cap alone is stale */
        CHECK(cc_ack_capacity_loss_cap_upps(&r, t0 + 300 * MS, &cap) && cap >= 7900000000ull && cap <= 8100000000ull);
        /* long after the last window closed it no longer counts */
        CHECK(cc_ack_capacity_loss_cap_upps(&r, t0 + 10 * S, &cap) && cap == 200000000ull);
        /* a pause does not age it; the first window after the pause opens at its first ACK */
        cc_ack_capacity_data_active(&r, t0 + 300 * MS, false);
        cc_ack_capacity_data_active(&r, t0 + 20 * S, true);
        CHECK(cc_ack_capacity_loss_cap_upps(&r, t0 + 20 * S + 60 * MS, &cap) && cap > 7900000000ull);
        cc_ack_capacity_acknowledged(&r, t0 + 20 * S + 60 * MS, 8);
        cc_ack_capacity_recent_acknowledged(&r, t0 + 20 * S + 60 * MS, 8, rtt);
        CHECK(cc_ack_capacity_loss_cap_upps(&r, t0 + 20 * S + 61 * MS, &cap) && cap > 7900000000ull);
        /* no bucket and no window: no cap */
        cc_ackcap e;
        memset(&e, 0, sizeof e);
        CHECK(!cc_ack_capacity_loss_cap_upps(&e, S, &cap));
    }
    printf("stp_ackcap: %d checks, %d failures\n", checks, fails);
    return fails != 0;
}
