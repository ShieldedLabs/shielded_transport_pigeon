/* Outage enter/resume congestion state (Rust stp.rs enter_outage,
 * OutageState::enter, resume_outage): the resume rate is the rate in force
 * capped at the initial rate; a short outage (at most 1 s, after startup)
 * resumes at the pre-outage anchor, a longer one (or one during startup) at
 * the resume rate; startup never re-arms; growth evidence restarts; losses
 * of packets sent before the resumption are ignored; upward TU probe
 * failures are forgotten. */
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
    static stp_assoc as[4];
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

/* run an outage of length d starting at t with the given state; returns the
 * resumed anchor rate */
static uint64_t outage(stp_assoc *a, bool startup_done, uint64_t rate, uint64_t anchor,
                       cx_ns t, cx_ns d)
{
    cc_state *s = &a->txs->cc.s;
    s->startup_done = startup_done;
    s->cc_rate_upps = rate;
    s->event_rate_upps = anchor;
    s->ecn_congestion_received = true;
    s->loss_count_in_window = 7;
    s->startup.pacing.startup_packets = 5;
    a->next_ctr[STP_DATA] = 1234;
    a->txs->pm.fails = 3;
    tx_cc_outage(a, true, t);
    CHECK(s->cc_rate_upps == 0);
    CHECK(!s->ecn_congestion_received);
    CHECK(s->loss_count_in_window == 0);
    CHECK(s->startup.pacing.startup_packets == 0);
    s->loss_count_in_window = 2;
    s->app_limit_time_offset = 99;
    s->ack_pace_estimate = 99;
    tx_cc_outage(a, false, t + d);
    CHECK(s->startup_done);
    CHECK(s->ignore_loss_before_seq == 1234);
    CHECK(a->txs->pm.fails == 0);
    CHECK(s->loss_count_in_window == 0);
    CHECK(s->loss_window_start_ns == (uint64_t)(t + d));
    CHECK(s->app_limit_time_offset == 0 && s->ack_pace_estimate == 0);
    CHECK(s->event_time_ns == (uint64_t)(t + d));
    CHECK(s->growth.last_rate_upps == s->event_rate_upps);
    CHECK(s->growth.epoch_ns == (uint64_t)(t + d));
    CHECK(a->last_data_send == t + d);
    return s->event_rate_upps;
}

/* Exercise hints and confirmation expiry through the actual send-pass path. */
static void drain_switch_policy(void)
{
    const uint64_t ms = 1000000, now = 10000 * ms, rate = 100000000;
    cc_state s = {.current_tu = 1472, .startup_done = true, .rtt_mean = 400, .last_ack_ns = now};
    cc_delay *d = &s.delay;
    *d = (cc_delay){.regime = CC_COMPETE, .min_rtt_ns = 40 * ms, .busy = true, .busy_frac = 1.0};
    cc_allowed_flight(&s, now, rate);
    s.last_ack_ns = now + 249 * ms;
    cc_allowed_flight(&s, now + 249 * ms, rate);
    CHECK(d->probe == CC_PROBE_IDLE);
    cc_allowed_flight(&s, now + 250 * ms, rate);
    CHECK(d->probe == CC_PROBE_DRAINING && d->regime == CC_COMPETE);

    *d = (cc_delay){.regime = CC_COMPETE, .min_rtt_ns = 40 * ms, .busy_frac = 1.0,
                    .verdict_pending = true, .verdict_ns = now, .next_probe_ns = now + 1000 * ms};
    s.in_outage = true;
    cc_allowed_flight(&s, now + 4000 * ms, rate);
    CHECK(d->probe == CC_PROBE_IDLE && d->verdict_pending);
    s.in_outage = false;
    s.last_ack_ns = now + 4000 * ms;
    cc_allowed_flight(&s, now + 4000 * ms + 1, rate);
    CHECK(d->probe == CC_PROBE_DRAINING && !d->verdict_pending);
}

int main(void)
{
    drain_switch_policy();
    const cx_ns MS = 1000000, T0 = 10000000000ll;
    uint64_t init = CC_SHIP.initial_rate_upps;
    stp_assoc *a = make();
    CHECK(a != NULL);
    tx_cc_tick(a, T0);
    /* short outage after startup: the pre-outage anchor */
    CHECK(outage(a, true, init * 4, init * 3, T0 + 10 * MS, 1000 * MS) == init * 3);
    /* longer than 1 s: the resume rate, capped at the initial rate */
    CHECK(outage(a, true, init * 4, init * 3, T0 + 2000 * MS, 1001 * MS) == init);
    /* below the initial rate the resume rate is the rate in force */
    CHECK(outage(a, true, init / 2, init * 3, T0 + 4000 * MS, 5000 * MS) == init / 2);
    /* short, but during startup: the resume rate */
    CHECK(outage(a, false, init * 4, init * 3, T0 + 10000 * MS, 200 * MS) == init);
    /* a zero rate in force resumes at 1 */
    CHECK(outage(a, true, 0, init * 3, T0 + 12000 * MS, 3000 * MS) == 1);
    /* the local packet-rate limit caps the resumed rate */
    tx_cc_set_max_pps(a, 1000);
    CHECK(outage(a, true, init * 4, UINT64_MAX / 2, T0 + 16000 * MS, 100 * MS) == 1000ull * 1000000);
    printf("stp_outage_cc: %d checks, %d failures\n", checks, fails);
    return fails != 0;
}
