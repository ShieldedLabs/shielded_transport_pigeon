/*
 * cc_startup.c -- congestion.rs (87a5023) mod startup: RTT-normalized
 * network-byte startup and byte pacing, one to one.
 */
#include <math.h>
#include "stp_cc.h"

#define SEED_NETWORK_BYTES_PER_RTT 46720ull
#define STARTUP_RTT_FLOOR_NS 10000000ull
#define STARTUP_GROWTH 4.0

uint64_t cc_network_charge(uint64_t tu)
{
    return cc_sat_add(tu, 48);
}

uint64_t cc_startup_seed(uint64_t rtt)
{
    if (rtt == 0 || rtt >= 6553500000ull) return 0;
    return cc_mul_div(SEED_NETWORK_BYTES_PER_RTT, 1000000000000000ull, rtt > STARTUP_RTT_FLOOR_NS ? rtt : STARTUP_RTT_FLOOR_NS);
}

uint64_t cc_startup_byte_rate(uint64_t seed, uint64_t rtt, uint64_t progress, uint64_t hint)
{
    if (seed == 0 || rtt == 0) return seed;
    double x = (double)progress / (double)(rtt > STARTUP_RTT_FLOOR_NS ? rtt : STARTUP_RTT_FLOOR_NS);
    double growth = log(STARTUP_GROWTH);
    double width = 8.0 * log(1.5) / growth;
    double delay = width / 2.0;
    double age = x;
    if (hint != 0 && (double)hint > (double)seed / 1000000.0) {
        double start = log((double)hint * 1000000.0 / (double)seed) / growth - width / 4.0;
        if (start < 0.0) start = 0.0;
        double u = (x - start) / width;
        if (u < 0.0) u = 0.0;
        if (u > 1.0) u = 1.0;
        age -= delay * u * u * (3.0 - 2.0 * u);
    }
    double e = growth * age;
    if (e > 40.0) e = 40.0;
    double r = (double)seed * exp(e);
    if (!(r > 0)) return 0;
    if (r >= 18446744073709551615.0) return UINT64_MAX;
    return (uint64_t)r;
}

void cc_startup_init(cc_startup *st, uint64_t now, uint64_t hint, uint64_t max_pps)
{
    st->hint = hint;
    st->max_pps = max_pps;
    st->rtt_ns = 0;
    st->seed_ubps = 0;
    st->progress_ns = 0;
    st->ack_ns = now;
    st->flight_charge = 0;
    st->pacing.startup_packets = 4;
    st->pacing.last_ns = now;
    st->pacing.credit = 0;
    st->pacing.debt = 0;
}

uint64_t cc_startup_raw_rate(const cc_startup *st, uint64_t progress, uint64_t tu, uint64_t bootstrap)
{
    uint64_t raw = st->seed_ubps == 0 ? bootstrap
                 : cc_startup_byte_rate(st->seed_ubps, st->rtt_ns, progress, st->hint) / cc_network_charge(tu);
    uint64_t r = cc_local_rate_limit(raw, st->max_pps);
    return r > 1 ? r : 1;
}

void cc_startup_delivered(cc_startup *st, uint64_t now, uint64_t bytes, uint64_t tu, uint64_t bootstrap, bool paused)
{
    if (st->rtt_ns == 0) return;
    uint64_t elapsed = cc_sat_sub(now, st->ack_ns);
    st->ack_ns = now;
    if (paused || bytes == 0) return;
    uint64_t rate = cc_startup_raw_rate(st, st->progress_ns, tu, bootstrap);
    uint64_t d = rate * cc_network_charge(tu);
    uint64_t volume = cc_mul_div(bytes, 1000000000000000ull, d ? d : 1);
    uint64_t a = elapsed < st->rtt_ns ? elapsed : st->rtt_ns;
    if (volume < a) a = volume;
    st->progress_ns = cc_sat_add(st->progress_ns, a);
}

void cc_pacing_reset(cc_pacing *p, uint64_t now)
{
    p->credit = 0;
    p->last_ns = now;
}

/* Pacing quantum: at most an eighth of the path's base RTT, within
 * [CC_PACE_QUANTUM_MIN_NS, CC_PACE_QUANTUM_NS] (Rust startup::pace_quantum_ns). */
uint64_t cc_pace_quantum_ns(uint64_t base_rtt_ns)
{
    if (base_rtt_ns == 0) return CC_PACE_QUANTUM_NS;
    uint64_t q = base_rtt_ns / 8;
    return q < CC_PACE_QUANTUM_MIN_NS ? CC_PACE_QUANTUM_MIN_NS : q > CC_PACE_QUANTUM_NS ? CC_PACE_QUANTUM_NS : q;
}

uint64_t cc_pace_quantum(const cc_state *s)
{
    return cc_pace_quantum_ns(cc_delay_base_rtt_ns(&s->delay));
}

/* Credit (micro network bytes) one batch releases: a quantum at rate, at
 * least one packet, at most CC_PACE_MAX_BATCH_BYTES (Rust BytePacing::batch). */
uint64_t cc_pacing_batch(uint64_t rate, uint64_t tu, uint64_t quantum_ns)
{
    uint64_t charge = cc_network_charge(tu) * 1000000;
    uint64_t b = cc_mul_div(rate * cc_network_charge(tu), quantum_ns, 1000000000);
    if (b > CC_PACE_MAX_BATCH_BYTES * 1000000) b = CC_PACE_MAX_BATCH_BYTES * 1000000;
    return b > charge ? b : charge;
}

/* Credit cap while backlogged: a batch plus the wake slack at rate, never
 * below four packets (Rust BytePacing::cap). */
uint64_t cc_pacing_cap(uint64_t rate, uint64_t tu, uint64_t quantum_ns)
{
    uint64_t charge = cc_network_charge(tu) * 1000000;
    uint64_t c = cc_sat_add(cc_pacing_batch(rate, tu, quantum_ns),
                            cc_mul_div(rate * cc_network_charge(tu), CC_PACE_WAKE_SLACK_NS, 1000000000));
    return c > 4 * charge ? c : 4 * charge;
}

uint64_t cc_pacing_grant(cc_pacing *p, uint64_t rate, uint64_t tu, uint64_t now, bool idle, uint64_t quantum_ns)
{
    uint64_t charge = cc_network_charge(tu) * 1000000;
    uint64_t elapsed = cc_sat_sub(now, p->last_ns);
    p->last_ns = now;
    uint64_t earned = cc_mul_div(rate * cc_network_charge(tu), elapsed, 1000000000);
    uint64_t payment = p->debt < earned / 2 ? p->debt : earned / 2;
    p->debt -= payment;
    uint64_t c = cc_sat_add(p->credit, earned - payment);
    uint64_t cap = idle ? charge : cc_pacing_cap(rate, tu, quantum_ns);
    p->credit = c < cap ? c : cap;
    return p->startup_packets + p->credit / charge;
}

/* Time from the last grant until credit reaches one batch (debt takes half
 * of what is earned while it lasts); 0 if a batch is already there (Rust
 * BytePacing::batch_wait_ns). */
uint64_t cc_pacing_batch_wait_ns(const cc_pacing *p, uint64_t rate, uint64_t tu, uint64_t quantum_ns)
{
    uint64_t need = cc_sat_sub(cc_pacing_batch(rate, tu, quantum_ns), p->credit);
    if (need == 0) return 0;
    uint64_t earn = need + (p->debt < need ? p->debt : need);
    uint64_t d = rate * cc_network_charge(tu);
    return cc_mul_div(earn, 1000000000, d ? d : 1) + 1;
}

bool cc_pacing_ready(const cc_pacing *p, uint64_t tu)
{
    return p->startup_packets != 0 || p->credit >= cc_network_charge(tu) * 1000000;
}

uint64_t cc_pacing_charge(cc_pacing *p, uint64_t tu, uint64_t bytes, bool data)
{
    if (data) {
        if (p->startup_packets != 0) { p->startup_packets--; return 0; }
        /* a queue-TU datagram below the current TU is charged its own size */
        (void)tu;
        uint64_t charge = cc_network_charge(bytes) * 1000000;
        p->debt = cc_sat_add(p->debt, cc_sat_sub(charge, p->credit));
        p->credit = cc_sat_sub(p->credit, charge);
        return 0;
    }
    uint64_t cost = cc_network_charge(bytes) * 1000000;
    uint64_t room = cc_sat_sub(4ull * 9264 * 1000000, p->debt);
    uint64_t admitted = cost < room ? cost : room;
    p->debt += admitted;
    return (cost - admitted + 999999) / 1000000;
}

/* ------------------------------------------------------------ connection startup (stp.rs 5772-5946) */

bool cc_startup_active(const cc_state *s)
{
    return !s->startup_done;
}

uint64_t cc_delivery_allowance(const cc_state *s)
{
    return cc_startup_active(s) ? 4 : 2;
}

uint64_t cc_startup_rate(const cc_state *s, const uint64_t *progress)
{
    return cc_startup_raw_rate(&s->startup, progress ? *progress : s->startup.progress_ns, s->current_tu,
                               s->event_rate_upps);
}

uint64_t cc_startup_backoff_rate(const cc_state *s)
{
    uint64_t p = cc_sat_sub(s->startup.progress_ns, s->startup.rtt_ns);
    return cc_startup_rate(s, &p);
}

bool cc_data_pacing_ready(const cc_state *s, uint64_t allowed_flight)
{
    return s->packets_in_flight < allowed_flight && cc_pacing_ready(&s->startup.pacing, s->current_tu);
}

void cc_startup_sample(cc_state *s, uint64_t rtt, uint64_t now)
{
    if (!cc_startup_active(s) || s->in_outage) return;
    cc_startup *st = &s->startup;
    if (st->rtt_ns != 0) return;
    uint64_t seed = cc_startup_seed(rtt);
    if (seed == 0) return;
    uint64_t charge = cc_network_charge(s->current_tu);
    uint64_t rate = cc_local_rate_limit(seed / charge, st->max_pps);
    st->rtt_ns = rtt;
    st->seed_ubps = rate * charge;
    st->progress_ns = 0;
    st->ack_ns = now;
    st->pacing.startup_packets = 0;
    cc_pacing_reset(&st->pacing, now);
    s->event_rate_upps = rate;
    s->event_time_ns = now;
    cc_reset_local_guard(s, now);
    s->app_limit_time_offset = 0;
    cc_growth_init(&s->growth, now, rate);
}

void cc_pool_handoff(cc_state *s, uint64_t now, uint64_t e_pps)
{
    if (!s->startup_done || s->in_outage) return;
    uint64_t before = s->cc_rate_upps;
    uint64_t rate = cc_local_rate_limit(cc_sat_mul(e_pps, 1000000), s->startup.max_pps);
    if (before >= rate) return;
    s->event_rate_upps = rate;
    s->event_time_ns = now;
    cc_reset_local_guard(s, now);
    s->app_limit_time_offset = 0;
    cc_growth_init(&s->growth, now, rate);
    s->cc_rate_upps = rate;
}

void cc_startup_delivered_conn(cc_state *s, uint64_t now, uint64_t bytes)
{
    if (!cc_startup_active(s)) return;
    bool paused = s->is_app_limited || s->out_share.held || s->in_outage;
    if (s->startup.ack_ns > now) now = s->startup.ack_ns;
    cc_startup_delivered(&s->startup, now, bytes, s->current_tu, s->event_rate_upps, paused);
}

void cc_startup_first_congestion(cc_state *s, uint64_t now, uint64_t bootstrap_ubps)
{
    if (!cc_startup_active(s) || s->startup.rtt_ns == 0) return;
    cc_update_rtt(s, now);
    uint64_t bootstrap = bootstrap_ubps / cc_network_charge(s->current_tu);
    if (bootstrap < 1) bootstrap = 1;
    if (bootstrap < s->event_rate_upps) s->event_rate_upps = bootstrap;
    s->startup_done = true;
    s->event_time_ns = now;
    cc_reset_local_guard(s, now);
    s->app_limit_time_offset = 0;
    s->loss_count_in_window = 0;
    cc_growth_init(&s->growth, now, s->event_rate_upps);
    s->ecn_congestion_received = false;
    s->regrowth.cls = CC_EV_MARKED;
    cc_push_event(s, CC_EVENT_CE, s->ecn_oldest_seq, s->ecn_oldest_send_time, now);
}

/* startup_tu: call before current_tu changes to tu */
void cc_startup_tu(cc_state *s, uint64_t tu, uint64_t now)
{
    cc_startup *st = &s->startup;
    if (tu == s->current_tu) return;
    uint64_t old = cc_network_charge(s->current_tu);
    uint64_t charge = cc_network_charge(tu);
    if (!s->startup_done && st->seed_ubps != 0 && st->rtt_ns != 0) {
        uint64_t raw = cc_startup_byte_rate(st->seed_ubps, st->rtt_ns, st->progress_ns, st->hint) / old;
        uint64_t limited = cc_local_rate_limit(raw, st->max_pps);
        if (limited < raw) {
            uint64_t ceiling = cc_growth_ceiling(&s->growth);
            if (s->growth.last_rate_upps > ceiling) ceiling = s->growth.last_rate_upps;
            if (ceiling < 1) ceiling = 1;
            uint64_t target = (limited < ceiling ? limited : ceiling) * old;
            if (target < st->seed_ubps) {
                st->seed_ubps = target;
                st->progress_ns = 0;
            } else {
                uint64_t lo = 0, hi = st->progress_ns;
                while (lo < hi) {
                    uint64_t mid = lo + (hi - lo + 1) / 2;
                    if (cc_startup_byte_rate(st->seed_ubps, st->rtt_ns, mid, st->hint) <= target) lo = mid;
                    else hi = mid - 1;
                }
                st->progress_ns = lo;
            }
            st->ack_ns = now;
        }
    }
    uint64_t r = cc_mul_div(s->event_rate_upps, old, charge);
    s->event_rate_upps = r ? r : 1;
    if (s->cc_rate_upps != 0) {
        r = cc_mul_div(s->cc_rate_upps, old, charge);
        s->cc_rate_upps = r ? r : 1;
    }
    cc_delay_rescale(&s->delay, old, charge);
    cc_ack_capacity_rescale(&s->ack_cap, old, charge);
    cc_growth *g = &s->growth;
    r = cc_mul_div(g->last_rate_upps, old, charge);
    g->last_rate_upps = r ? r : 1;
    uint64_t fc = cc_mul_div(g->fresh.ceiling_upps, old, charge), sc = cc_mul_div(g->shadow.ceiling_upps, old, charge);
    uint64_t als = g->app_limited_since_ns;
    bool backlogged = g->backlogged;
    cc_growth_init(g, now, 1);
    g->app_limited_since_ns = als;
    g->backlogged = backlogged;
    g->fresh.ceiling_upps = fc ? fc : 1;
    g->shadow.ceiling_upps = sc ? sc : 1;
    g->last_rate_upps = r ? r : 1;
}
