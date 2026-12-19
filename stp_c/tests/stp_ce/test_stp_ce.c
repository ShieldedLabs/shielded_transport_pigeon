/* Sender reaction to CE feedback (Rust stp.rs ACK input ~12180-12280 and
 * tick apply_ecn_congestion ~13620): new CE feedback on an ACK records a
 * pending signal anchored at the oldest newly acknowledged send time (else
 * the sample's); the next tick applies it as a congestion event. CE on the
 * ACK that seeds startup's RTT ends startup at once
 * (startup_first_congestion). */
#include <stdio.h>
#include <string.h>
#include "stp_internal.h"
#include "stp_tx.h"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

static cx_stp st;
static struct stp_link lk;

static stp_assoc *make(void)
{
    static stp_assoc as[2];
    static int n;
    stp_assoc *a = &as[n++];
    memset(a, 0, sizeof *a);
    lk.s = &st;
    a->s = &st;
    a->link = &lk;
    a->state = STP_A_CONNECTED;
    if (stp_tx_init(a) != CX_OK) return NULL;
    return a;
}

int main(void)
{
    const cx_ns MS = 1000000, T0 = 10000000000ll;
    /* A: CE on the ACK that seeds startup's RTT hands startup off */
    stp_assoc *a = make();
    CHECK(a != NULL);
    cc_state *s = &a->txs->cc.s;
    tx_cc_tick(a, T0);
    CHECK(cc_startup_active(s) && s->startup.rtt_ns == 0);
    uint64_t ecn0 = s->events_ecn;
    stp_tx_ack_done(a, 20 * MS, true, 3, (uint64_t)(T0 + MS), T0 + 21 * MS);
    CHECK(s->startup.rtt_ns != 0);
    CHECK(!cc_startup_active(s) && s->startup_done);
    CHECK(s->event_time_ns == (uint64_t)(T0 + 21 * MS));
    CHECK(!s->ecn_congestion_received);                  /* consumed by the handoff */
    tx_cc_tick(a, T0 + 22 * MS);
    CHECK(s->events_ecn == ecn0);                        /* no second cut */

    /* B: CE in ordinary operation: pending after the ACK, a cut at the tick */
    stp_assoc *b = make();
    CHECK(b != NULL);
    s = &b->txs->cc.s;
    tx_cc_tick(b, T0);
    stp_tx_ack_done(b, 20 * MS, false, 1, (uint64_t)(T0 + MS), T0 + 21 * MS);   /* seed, no CE */
    CHECK(s->startup.rtt_ns != 0 && cc_startup_active(s));
    stp_tx_ack_done(b, 0, false, 2, (uint64_t)(T0 + 2 * MS), T0 + 22 * MS);
    CHECK(!s->ecn_congestion_received);                  /* no CE: no signal */
    cx_ns t = T0 + 2000 * MS;
    stp_tx_ack_done(b, 0, true, 50, (uint64_t)(t - 20 * MS), t);
    CHECK(s->ecn_congestion_received);
    CHECK(s->ecn_oldest_seq == 50 && s->ecn_oldest_send_time == (uint64_t)(t - 20 * MS));
    ecn0 = s->events_ecn;
    tx_cc_tick(b, t + MS);
    CHECK(!s->ecn_congestion_received);
    CHECK(s->events_ecn == ecn0 + 1);
    CHECK(s->event_time_ns == (uint64_t)(t + MS));
    CHECK(!cc_startup_active(s));
    /* CE evidence sent before the new event's guard is not a new event */
    stp_tx_ack_done(b, 0, true, 51, (uint64_t)(t - 10 * MS), t + 2 * MS);
    tx_cc_tick(b, t + 3 * MS);
    CHECK(s->events_ecn == ecn0 + 1);
    printf("stp_ce: %d checks, %d failures\n", checks, fails);
    return fails != 0;
}
