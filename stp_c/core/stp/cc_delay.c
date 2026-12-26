/*
 * cc_delay.c -- congestion.rs (87a5023) mod delay_response: the queueing
 * delay response (delay bound B = 1.5 M + 25 ms, drain probes, SOLO /
 * COMPETE regimes with an RFC 9438 Cubic window, standing-queue clamp,
 * 300 s windowed RTT floor), one to one.
 */
#include <math.h>
#include "stp_cc.h"

#define BOUND_MIN_RTT_PCT 150ull
#define BOUND_SLACK_NS 25000000ull
#define DRAIN_FLIGHT 4ull
#define DRAIN_SHARE_PCT 50ull
#define BUSY_TAU_NS 2e9
#define BUSY_MIN 0.25
#define DRAIN_SLACK_NS 300000000ull
#define SAMPLING_RTT_MAX_NS 2500000000ull
#define SAMPLING_SLACK_NS 100000000ull
#define PROBE_SAMPLES 3ull
#define PROBE_INTERVAL_MIN_NS 8000000000ull
#define PROBE_INTERVAL_MAX_NS 24000000000ull
#define MIN_RTT_FRESH_NS 1000000ull
#define STARTUP_STALE_MIN_NS PROBE_INTERVAL_MIN_NS
#define PROBE_FOUND_PCT 60ull
#define PROBE_FLAT_PCT 85ull
#define OCCUPIED_BOUNDS 2ull
#define REGIME_CONFIRM_NS 1000000000ull
#define EARLY_PROBE_BOUNDS 3ull
#define EARLY_PROBE_MIN_NS 2000000000ull
#define ACK_STALL_MIN_NS 250000000ull
#define STARTUP_EXIT_MIN_NS 100000000ull
#define STARTUP_EXIT_ANCHOR_PCT 125ull
#define RISK_QUIET_RTTS 32ull
#define RISK_QUIET_HOLD_NS 1000000000ull
#define QWIN_MIN_NS 50000000ull
#define QCLAMP_MARGIN_NS 75000000ull
#define CUBIC_C 0.4
#define CUBIC_BETA 0.7
#define CUBIC_ALPHA 0.53
#define FLOOR_AGE_NS 300000000000ull

static uint64_t umin(uint64_t a, uint64_t b) { return a < b ? a : b; }
static uint64_t umax(uint64_t a, uint64_t b) { return a > b ? a : b; }

static uint64_t bound_ns(uint64_t min_rtt_ns)
{
    return cc_sat_add(cc_sat_mul(min_rtt_ns, BOUND_MIN_RTT_PCT) / 100, BOUND_SLACK_NS);
}

static uint64_t clamp_threshold_ns(uint64_t min_rtt_ns)
{
    return umax(bound_ns(min_rtt_ns), min_rtt_ns + QCLAMP_MARGIN_NS);
}

static double cubic_k(double wmax)
{
    return cbrt(wmax * (1.0 - CUBIC_BETA) / CUBIC_C);
}

static double cubic_window(double t_s, double k_s, double wmax, double rtt_s)
{
    double d = t_s - k_s;
    double cubic = CUBIC_C * d * d * d + wmax;
    double reno = CUBIC_BETA * wmax + CUBIC_ALPHA * t_s / rtt_s;
    return fmax(cubic, reno);
}

static uint64_t floor_or(const cc_delay *d, uint64_t min_rtt_ns)
{
    return d->floor_rtt_ns == 0 ? min_rtt_ns : umin(d->floor_rtt_ns, min_rtt_ns);
}

uint64_t cc_delay_base_rtt_ns(const cc_delay *d)
{
    return floor_or(d, d->min_rtt_ns);
}

static void finish_probe(cc_delay *d, uint64_t now, bool sampled);

void cc_delay_sample(cc_delay *d, uint64_t sample, uint64_t now, bool startup)
{
    if (sample == 0) return;
    if (d->floor_ns == 0 || cc_sat_sub(now, d->floor_ns) >= FLOOR_AGE_NS) {
        d->floor_rtt_ns = d->floor_window_min_ns == 0 ? sample : umin(d->floor_window_min_ns, sample);
        d->floor_window_min_ns = sample;
        d->floor_ns = umax(now, 1);
    } else {
        d->floor_window_min_ns = umin(d->floor_window_min_ns, sample);
        d->floor_rtt_ns = umin(d->floor_rtt_ns, sample);
    }
    if (d->qwin_start_ns == 0 || cc_sat_sub(now, d->qwin_start_ns) >= umax(d->qwin_len_ns, QWIN_MIN_NS)) {
        d->qwin_prev_min_ns = d->qwin_min_ns;
        d->qwin_min_ns = sample;
        d->qwin_start_ns = umax(now, 1);
    } else {
        d->qwin_min_ns = umin(d->qwin_min_ns, sample);
    }
    if (d->interval_ns == 0) {
        d->interval_ns = PROBE_INTERVAL_MIN_NS;
        d->fresh_ns = now;
    }
    if (d->probe == CC_PROBE_SAMPLING && cc_sat_sub(now, sample) >= d->probe_drained_ns) {
        d->probe_post_ns = d->probe_samples == 0 ? sample : umin(d->probe_post_ns, sample);
        d->probe_samples++;
        if (d->probe_samples >= PROBE_SAMPLES) finish_probe(d, now, true);
        return;
    }
    if (startup && sample > d->min_rtt_ns && cc_sat_sub(now, d->fresh_ns) >= STARTUP_STALE_MIN_NS) {
        d->min_rtt_ns = sample;
        d->fresh_ns = now;
        return;
    }
    if (d->min_rtt_ns == 0 || sample <= d->min_rtt_ns) {
        d->min_rtt_ns = sample;
        d->fresh_ns = now;
    } else if (sample <= d->min_rtt_ns + MIN_RTT_FRESH_NS) {
        d->fresh_ns = now;
    }
}

static bool probe_due_inner(cc_delay *d, uint64_t now, uint64_t rtt_ns, uint64_t ack_pace_ns, bool steady)
{
    bool scheduled = d->next_probe_ns != 0 && now >= d->next_probe_ns;
    uint64_t bound = bound_ns(cc_delay_base_rtt_ns(d));
    if (d->regime == CC_COMPETE) {
        /* A falling queue is a hint to check, never a verdict. Do not race a
         * confirmation or spend the next burst probing on stale low RTT. */
        if (!steady || !d->busy || d->busy_frac < BUSY_MIN || d->verdict_pending ||
            rtt_ns > bound || cc_sat_sub(now, d->probe_end_ns) < 2000000000ull) {
            d->high_since_ns = 0;
            return scheduled;
        }
        if (d->high_since_ns == 0) d->high_since_ns = umax(now, 1);
        return scheduled || cc_sat_sub(now, d->high_since_ns) >= umax(cc_sat_mul(rtt_ns, 3), 250000000ull);
    }
    if (!steady || rtt_ns <= cc_sat_mul(cc_sat_add(bound, umin(ack_pace_ns, bound)), EARLY_PROBE_BOUNDS)) {
        d->high_since_ns = 0;
    } else if (d->high_since_ns == 0) {
        d->high_since_ns = umax(now, 1);
        d->high_gated_ns = d->flight_gated_ns;
    } else {
        uint64_t held = cc_sat_sub(now, d->high_since_ns);
        if (held >= umax(cc_sat_mul(rtt_ns, 4), EARLY_PROBE_MIN_NS)) {
            uint64_t gated = cc_sat_sub(d->flight_gated_ns, d->high_gated_ns);
            d->high_since_ns = umax(now, 1);
            d->high_gated_ns = d->flight_gated_ns;
            if (gated >= held / 2) return true;
        }
    }
    uint64_t since = umax(d->fresh_ns, d->probe_end_ns);
    return scheduled || (since != 0 && cc_sat_sub(now, since) >= d->interval_ns);
}

static bool probe_due(cc_delay *d, uint64_t now, uint64_t rtt_ns, uint64_t ack_pace_ns, bool steady)
{
    bool due = probe_due_inner(d, now, rtt_ns, ack_pace_ns, steady);
    return due && d->busy_frac >= BUSY_MIN;
}

static void probe_pass(cc_delay *d, uint64_t now, uint64_t rtt_ns, uint64_t ack_pace_ns, bool steady, bool outage,
                       uint64_t in_flight, uint64_t cap)
{
    switch (d->probe) {
    case CC_PROBE_IDLE:
        if (probe_due(d, now, rtt_ns, ack_pace_ns, steady) && !outage) {
            /* An idle period can defer a confirmation. A late probe starts
             * a new pair; check its age now, not after a long drain. */
            if (d->verdict_pending && cc_sat_sub(now, d->verdict_ns) > REGIME_CONFIRM_NS * 4) {
                d->verdict_pending = false;
            }
            d->probe = CC_PROBE_DRAINING;
            d->probe_start_ns = now;
            d->probe_cap = cap;
            d->probe_pre_rtt_ns = rtt_ns;
            d->probe_samples = 0;
            d->probe_deadline_ns = now + 2 * rtt_ns + DRAIN_SLACK_NS;
        }
        break;
    case CC_PROBE_DRAINING:
        if (in_flight <= d->probe_cap || now >= d->probe_deadline_ns) {
            d->probe = CC_PROBE_SAMPLING;
            d->probe_drained_ns = now;
            d->probe_deadline_ns = now + umin(rtt_ns, SAMPLING_RTT_MAX_NS) * 3 / 2 + SAMPLING_SLACK_NS;
        }
        break;
    case CC_PROBE_SAMPLING:
        if (now >= d->probe_deadline_ns || outage)
            finish_probe(d, now, now >= d->probe_deadline_ns && !outage && d->probe_samples > 0);
        break;
    }
}

static void finish_probe(cc_delay *d, uint64_t now, bool sampled)
{
    uint64_t post = d->probe_post_ns, pre = d->probe_pre_rtt_ns, old = d->min_rtt_ns;
    uint64_t bound = bound_ns(old);
    bool empty = sampled && post <= bound;
    uint64_t floor_bound = bound_ns(floor_or(d, old));
    bool occupied = sampled && post > cc_sat_mul(cc_sat_add(floor_bound, umin(d->ack_pace_ns, floor_bound)), OCCUPIED_BOUNDS);
    int was = d->regime;
    d->probe = CC_PROBE_IDLE;
    d->probe_end_ns = now;
    d->probe_samples = 0;
    d->high_since_ns = 0;
    d->drain_probes++;
    bool toward = was == CC_COMPETE ? empty : occupied;
    bool confirmed = toward && d->verdict_pending && cc_sat_sub(now, d->verdict_ns) >= REGIME_CONFIRM_NS;
    if (was == CC_COMPETE) {
        if (sampled && post < old) {
            d->min_rtt_ns = post;
            d->fresh_ns = now;
        }
    } else {
        bool found = sampled && cc_sat_mul(post, 100) < cc_sat_mul(pre, PROBE_FOUND_PCT);
        d->interval_ns = found ? PROBE_INTERVAL_MIN_NS : umin(d->interval_ns * 2, PROBE_INTERVAL_MAX_NS);
        if (empty) {
            d->min_rtt_ns = post;
            d->fresh_ns = now;
        } else if (!occupied && sampled && cc_sat_mul(post, 100) >= cc_sat_mul(pre, PROBE_FLAT_PCT)) {
            d->min_rtt_ns = post;
            d->fresh_ns = now;
            d->interval_ns = PROBE_INTERVAL_MIN_NS;
        }
    }
    if (confirmed) {
        d->verdict_pending = false;
        d->regime_switches++;
        if (was == CC_COMPETE) {
            d->regime = CC_SOLO;
            d->next_probe_ns = 0;
            d->resync = true;
            d->interval_ns = PROBE_INTERVAL_MIN_NS;
            d->fresh_ns = now;
            d->over_since_ns = 0;
        } else {
            d->regime = CC_COMPETE;
            d->resync = false;
            d->cubic_epoch_ns = 0;
            d->compete_interval_ns = PROBE_INTERVAL_MIN_NS;
            d->next_probe_ns = now + PROBE_INTERVAL_MIN_NS;
        }
    } else if (toward) {
        if (!d->verdict_pending) {
            d->verdict_pending = true;
            d->verdict_ns = now;
        }
        d->next_probe_ns = umax(cc_sat_add(d->verdict_ns, REGIME_CONFIRM_NS), now);
    } else {
        d->verdict_pending = false;
        d->next_probe_ns = 0;
        if (was == CC_COMPETE) {
            uint64_t ci = d->compete_interval_ns * 2;
            if (ci < PROBE_INTERVAL_MIN_NS) ci = PROBE_INTERVAL_MIN_NS;
            if (ci > PROBE_INTERVAL_MAX_NS) ci = PROBE_INTERVAL_MAX_NS;
            d->compete_interval_ns = ci;
            d->next_probe_ns = now + ci;
        }
    }
}

void cc_delay_loss_event(cc_delay *d, uint64_t now)
{
    d->last_loss_event_ns = now;
}

cc_delay_loss_state cc_delay_save_loss_state(const cc_delay *d)
{
    cc_delay_loss_state s = {d->regime, d->last_loss_event_ns, d->cubic_wmax, d->cubic_k_s, d->cubic_epoch_ns};
    return s;
}

bool cc_delay_undo_loss_event(cc_delay *d, const cc_delay_loss_state *saved, uint64_t event_ns, uint64_t now)
{
    if (d->regime != saved->regime) return false;
    d->last_loss_event_ns = saved->last_loss_event_ns;
    if (saved->regime == CC_COMPETE) {
        d->cubic_wmax = saved->cubic_wmax;
        d->cubic_k_s = saved->cubic_k_s;
        if (saved->cubic_epoch_ns == 0) d->cubic_epoch_ns = 0;
        else d->cubic_epoch_ns = umax(umin(cc_sat_add(saved->cubic_epoch_ns, cc_sat_sub(now, event_ns)), now), 1);
        d->cubic_pass_ns = now;
    }
    return true;
}

void cc_delay_pass_end(cc_delay *d, bool flight_gated, bool busy)
{
    d->flight_gated = flight_gated;
    d->busy = busy;
}

void cc_delay_rescale(cc_delay *d, uint64_t old_charge, uint64_t charge)
{
    d->cubic_wmax *= (double)old_charge / (double)charge;
}

void cc_delay_resume_outage(cc_delay *d, uint64_t now)
{
    d->cubic_epoch_ns = 0;
    d->verdict_pending = false;
    d->high_since_ns = 0;
    d->next_probe_ns = d->regime == CC_COMPETE ? umax(d->next_probe_ns, now + REGIME_CONFIRM_NS) : 0;
}

static uint64_t delivered_rate(const cc_state *s)
{
    uint64_t a = cc_delivery_allowance(s);
    return cc_growth_ceiling(&s->growth) / (a ? a : 1);
}

/* end_startup_at_delivery: only backlogged delivery evidence measures the
 * path; without it the anchor is the startup rate reached */
void cc_end_startup_at_delivery(cc_state *s, uint64_t now)
{
    uint64_t delivered = s->growth.backlogged ? delivered_rate(s) : UINT64_MAX;
    uint64_t anchor = umin(cc_sat_mul(delivered, STARTUP_EXIT_ANCHOR_PCT) / 100, cc_startup_rate(s, NULL));
    s->event_rate_upps = umax(cc_local_rate_limit(anchor, s->startup.max_pps), 1);
    s->event_time_ns = now;
    cc_reset_local_guard(s, now);
    s->app_limit_time_offset = 0;
    s->loss_count_in_window = 0;
    s->startup_done = true;
    cc_growth_init(&s->growth, now, s->event_rate_upps);
}

void cc_delay_pre_rate(cc_state *s, uint64_t now, uint64_t max_pps)
{
    if (s->delay.resync) {
        s->delay.resync = false;
        uint64_t rate = s->cc_rate_upps;
        if (rate != 0) {
            s->event_rate_upps = umax(cc_local_rate_limit((uint64_t)((double)rate / CC_SHIP.beta), max_pps), 1);
            s->event_time_ns = now;
            s->app_limit_time_offset = 0;
        }
    }
    if (s->delay.regime == CC_COMPETE && cc_startup_active(s)) cc_end_startup_at_delivery(s, now);
}

uint64_t cc_queue_clamp(cc_state *s, uint64_t now, uint64_t rate_upps, uint64_t max_pps)
{
    cc_delay *d = &s->delay;
    uint64_t standing = umin(d->qwin_prev_min_ns, d->qwin_min_ns);
    bool active = d->regime == CC_SOLO && d->probe == CC_PROBE_IDLE && !cc_startup_active(s) && !s->is_app_limited &&
                  !s->in_outage && d->min_rtt_ns != 0 && d->qwin_prev_min_ns != 0 &&
                  standing > clamp_threshold_ns(d->min_rtt_ns);
    uint64_t delivered = delivered_rate(s);
    d->queue_clamped = active;
    if (!active || delivered == 0) return rate_upps;
    uint64_t rate = umax(umin(rate_upps, delivered), CC_RATE_FLOOR_UPPS);
    s->event_rate_upps = umax(cc_local_rate_limit((uint64_t)((double)rate / CC_SHIP.beta), max_pps), 1);
    s->event_time_ns = now;
    s->app_limit_time_offset = 0;
    return rate;
}

bool cc_compete_rate(cc_state *s, uint64_t now, uint64_t curve_upps, uint64_t max_pps, uint64_t *out)
{
    if (s->delay.regime != CC_COMPETE || s->rtt_mean == UINT16_MAX) return false;
    double rtt_s = (double)(s->rtt_mean > 1 ? s->rtt_mean : 1) * 1e-4;
    cc_delay *d = &s->delay;
    if (d->cubic_epoch_ns == 0) {
        uint64_t rate = umax(cc_growth_bound(&s->growth, cc_local_rate_limit(umax(curve_upps, 1), max_pps)),
                             CC_RATE_FLOOR_UPPS);
        d->cubic_wmax = (double)rate * 1e-6 * rtt_s;
        d->cubic_k_s = 0.0;
        d->cubic_epoch_ns = umax(now, 1);
        d->cubic_pass_ns = now;
    }
    if (s->is_app_limited || s->out_share.held)
        d->cubic_epoch_ns = umax(umin(cc_sat_add(d->cubic_epoch_ns, cc_sat_sub(now, d->cubic_pass_ns)), now), 1);
    d->cubic_pass_ns = now;
    double t_s = (double)cc_sat_sub(now, d->cubic_epoch_ns) * 1e-9;
    double window = cubic_window(t_s, d->cubic_k_s, d->cubic_wmax, rtt_s);
    double r = window / rtt_s * 1e6;
    uint64_t ru = r > 0 ? (r >= 1.8e19 ? UINT64_MAX : (uint64_t)r) : 0;
    *out = umax(ru, CC_RATE_FLOOR_UPPS);
    return true;
}

bool cc_compete_event(cc_state *s, uint64_t now, uint64_t *out)
{
    if (s->delay.regime != CC_COMPETE || cc_startup_active(s)) return false;
    double rtt_s = (double)(s->rtt_mean > 1 ? s->rtt_mean : 1) * 1e-4;
    uint64_t rate = s->cc_rate_upps;
    cc_delay *d = &s->delay;
    if (rate == 0) {
        d->cubic_epoch_ns = 0;
        return false;
    }
    d->cubic_wmax = (double)rate * 1e-6 * rtt_s;
    d->cubic_k_s = cubic_k(d->cubic_wmax);
    d->cubic_epoch_ns = umax(now, 1);
    d->cubic_pass_ns = now;
    *out = rate;
    return true;
}

bool cc_delay_quiets_risk(const cc_state *s, uint64_t now)
{
    if (!s->startup_done || s->rtt_mean == UINT16_MAX) return false;
    uint64_t rtt = cc_rtt_ns(s);
    const cc_delay *d = &s->delay;
    return d->binding_ns != 0 && cc_sat_sub(now, d->binding_ns) <= RISK_QUIET_HOLD_NS + 2 * rtt &&
           cc_sat_sub(now, d->last_loss_event_ns) >= cc_sat_mul(RISK_QUIET_RTTS, rtt);
}

uint64_t cc_allowed_flight(cc_state *s, uint64_t now, uint64_t rate_upps)
{
    uint64_t rtt = s->rtt_mean;
    uint64_t ack_pace_ns = (uint64_t)s->ack_pace_estimate * 100000;
    bool has_bound = s->delay.min_rtt_ns != 0;
    uint64_t bound = has_bound ? bound_ns(s->delay.min_rtt_ns) / 100000 : 0;
    uint64_t delivered = delivered_rate(s);
    delivered = delivered == 0 ? rate_upps : umin(delivered, rate_upps);
    s->delay.qwin_len_ns = rtt * 100000;
    uint64_t floor_100us = floor_or(&s->delay, s->delay.min_rtt_ns) / 100000;
    uint64_t probe_cap = umax(cc_mul_div(delivered, floor_100us, 10000) / 1000000 * DRAIN_SHARE_PCT / 100, DRAIN_FLIGHT);
    {
        cc_delay *d = &s->delay;
        if (d->gate_pass_ns != 0) {
            double dt = (double)cc_sat_sub(now, d->gate_pass_ns);
            double b = d->busy ? 1.0 : 0.0;
            d->busy_frac += (b - d->busy_frac) * fmin(dt / BUSY_TAU_NS, 1.0);
        }
    }
    if (has_bound) {
        bool outage = s->in_outage;
        bool steady = s->startup_done && !outage && s->rtt_mean != UINT16_MAX &&
                      cc_sat_sub(now, s->last_ack_ns) <= umax(4 * ack_pace_ns, ACK_STALL_MIN_NS);
        cc_delay *d = &s->delay;
        probe_pass(d, now, rtt * 100000, ack_pace_ns, steady, outage, s->packets_in_flight, probe_cap);
        bool over = rtt > bound;
        if (over && !outage && d->regime != CC_COMPETE) d->binding_ns = now;
        /* only a backlogged sender builds a queue: the time over B counts
         * while data waits to be sent */
        if (!over || outage || d->probe != CC_PROBE_IDLE || s->is_app_limited) d->over_since_ns = 0;
        else if (d->over_since_ns == 0) d->over_since_ns = now;
        bool sustained = d->over_since_ns != 0 &&
                         cc_sat_sub(now, d->over_since_ns) >= umax(bound * 100000, STARTUP_EXIT_MIN_NS);
        if (sustained && cc_startup_active(s) && !outage && s->growth.backlogged) cc_end_startup_at_delivery(s, now);
    }
    bool compete = s->delay.regime == CC_COMPETE;
    uint64_t flight_rtt = has_bound && !compete ? umin(rtt, bound) : rtt;
    uint64_t bdp = cc_mul_div(rate_upps, flight_rtt, 10000);
    uint64_t sawtooth = cc_mul_div(rate_upps, s->ack_pace_estimate, 10000);
    uint64_t allowed = umax(cc_sat_add(bdp, sawtooth) / 1000000, 1);
    if (has_bound && s->delay.probe != CC_PROBE_IDLE) allowed = umin(allowed, umax(s->delay.probe_cap, DRAIN_FLIGHT));
    if (!has_bound || compete) {
        uint64_t charge = cc_network_charge(s->current_tu);
        allowed = umax(cc_mul_div(allowed, charge, umax(charge, s->startup.flight_charge)), 1);
    }
    cc_delay *d = &s->delay;
    d->ack_pace_ns = ack_pace_ns;
    if (d->gate_pass_ns != 0 && d->flight_gated) d->flight_gated_ns += cc_sat_sub(now, d->gate_pass_ns);
    d->gate_pass_ns = now;
    return allowed;
}
