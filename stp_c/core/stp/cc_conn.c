/*
 * cc_conn.c -- the connection-level congestion state of Rust's sender
 * (stp.rs 87a5023: DeliveryEvidence/DeliveryGrowth 12706-12839, LossTimer
 * 12571, AckHole 12457-12569, apply_loss_congestion 12840,
 * count_congestion_signal 12927, apply_ecn_congestion 12619, curve RTT
 * 12324-12456), one to one.
 */
#include <math.h>
#include <string.h>
#include "stp_cc.h"

/* ------------------------------------------------------------ RTT curve */

uint64_t cc_curve_rtt_ns(uint64_t rtt_ns)
{
    static const uint64_t MS = 1000000;
    static const uint64_t X[6] = {0, 100 * MS, 200 * MS, 300 * MS, 400 * MS, 600 * MS};
    static const uint64_t Y[6] = {0, 100 * MS, 150 * MS, 180 * MS, 210 * MS, 240 * MS};
    for (int i = 0; i < 5; i++)
        if (rtt_ns <= X[i + 1]) return Y[i] + (rtt_ns - X[i]) * (Y[i + 1] - Y[i]) / (X[i + 1] - X[i]);
    return Y[5] + (rtt_ns - X[5]) * 15 / 100;
}

uint64_t cc_curve_k_ns(uint16_t rtt_mean)
{
    return CC_SHIP.recovery_rtts * cc_curve_rtt_ns((uint64_t)rtt_mean * 100000);
}

uint64_t cc_rtt_ns(const cc_state *s)
{
    return (uint64_t)s->rtt_mean * 100000;
}

/* state_rate */
uint64_t cc_state_rate(const cc_state *s, uint64_t t_ns, uint64_t k_ns, char *mode)
{
    if (cc_startup_active(s)) {
        if (mode) *mode = 'I';
        return cc_startup_rate(s, NULL);
    }
    return cc_cubic_rate(t_ns, s->event_rate_upps, k_ns, s->regrowth.cls, mode);
}

static bool reanchor_reaches(uint64_t t, uint64_t anchor, uint64_t k, int cls, uint64_t old_rate)
{
    return cc_cubic_rate(t, anchor, k, cls, NULL) >= old_rate;
}

/* rtt_reanchor_age; false = None */
bool cc_rtt_reanchor_age(uint64_t current_t, uint64_t anchor, uint64_t old_k, uint64_t new_k, int cls,
                         uint64_t *out)
{
    uint64_t old_rate = cc_cubic_rate(current_t, anchor, old_k, cls, NULL);
    uint64_t lo = new_k >= old_k ? current_t : 0;
    uint64_t hi = new_k >= old_k ? cc_sat_add(cc_sat_mul(current_t, 2), new_k) : current_t;
    while (!reanchor_reaches(hi, anchor, new_k, cls, old_rate)) {
        if (hi == UINT64_MAX) return false;
        lo = hi + 1;
        hi = cc_sat_add(hi, hi > 1 ? hi : 1);
    }
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        if (reanchor_reaches(mid, anchor, new_k, cls, old_rate)) hi = mid; else lo = mid + 1;
    }
    *out = hi;
    return true;
}

static uint16_t quantized_rtt_mean(uint64_t sum, uint64_t count)
{
    uint64_t v = sum / (count ? count : 1);
    if (v < 1) v = 1;
    if (v > UINT16_MAX) v = UINT16_MAX;
    return (uint16_t)v;
}

/* update_connection_rtt */
void cc_update_rtt(cc_state *s, uint64_t now)
{
    if (s->rtt_sample_cursor == s->rtt_mean_cursor) return;
    s->rtt_mean_cursor = s->rtt_sample_cursor;
    uint16_t prev = s->rtt_mean;
    unsigned n = s->rtt_sample_cursor < 16 ? (unsigned)s->rtt_sample_cursor : 16;
    if (n > 0) {
        uint64_t sum = 0, count = 0;
        for (unsigned i = 0; i < n; i++) { sum += s->rtt_sums[i]; count += s->rtt_counts[i]; }
        s->rtt_mean = quantized_rtt_mean(sum, count);
    }
    if (s->rtt_mean != prev && !cc_startup_active(s)) {
        uint64_t old_k = cc_curve_k_ns(prev), new_k = cc_curve_k_ns(s->rtt_mean);
        uint64_t current_t = cc_sat_sub(now, s->event_time_ns);
        if (prev == UINT16_MAX) {
            s->event_time_ns = cc_sat_sub(now, new_k);
            if (s->is_app_limited) s->app_limit_time_offset = new_k;
        } else if (old_k > 0 && new_k > 0) {
            uint64_t hi;
            if (cc_rtt_reanchor_age(current_t, s->event_rate_upps, old_k, new_k, s->regrowth.cls, &hi)) {
                s->event_time_ns = cc_sat_sub(now, hi);
                if (s->is_app_limited) s->app_limit_time_offset = hi;
            }
        }
    }
}

/* ------------------------------------------------------------ delivery growth */

static void evidence_new(cc_evidence *e, uint64_t now, uint64_t ceiling)
{
    e->start_ns = now;
    e->packets = 0;
    e->latency_ns = 0;
    e->oldest_send_ns = UINT64_MAX;
    e->previous_packets = 0;
    e->previous_coverage_ns = 0;
    e->ceiling_upps = ceiling;
}

static bool evidence_acknowledged(cc_evidence *e, uint64_t now, uint64_t packets, uint64_t latency_ns,
                                  uint64_t rtt_ns, uint64_t floor, uint64_t allowance)
{
    if (packets == 0) return false;
    uint64_t fa = cc_sat_mul(floor, allowance);
    if (fa > e->ceiling_upps) e->ceiling_upps = fa;
    e->packets = cc_sat_add(e->packets, packets);
    if (latency_ns > e->latency_ns) e->latency_ns = latency_ns;
    uint64_t os = cc_sat_sub(now, latency_ns);
    if (os < e->oldest_send_ns) e->oldest_send_ns = os;
    uint64_t span = cc_sat_sub(now, e->start_ns);
    uint64_t feedback = cc_sat_add(rtt_ns, CC_ACK_MAX_DELAY_NS);
    if (e->latency_ns > feedback) feedback = e->latency_ns;
    if (feedback < 1) feedback = 1;
    uint64_t coverage = cc_sat_sub(now, e->oldest_send_ns);
    if (span > coverage) coverage = span;
    uint64_t elapsed = cc_sat_add(span, e->previous_coverage_ns);
    if (coverage > elapsed) elapsed = coverage;
    if (elapsed >= feedback && (e->previous_packets != 0 || span >= feedback)) {
        uint64_t delivered = cc_sat_add(e->packets, e->previous_packets);
        uint64_t rate = cc_mul_div(delivered, 1000000000000000ull, elapsed);
        uint64_t ceiling = cc_sat_mul(rate > floor ? rate : floor, allowance);
        if (ceiling > CC_MAX_RATE_UPPS) ceiling = CC_MAX_RATE_UPPS;
        if (span < feedback) { if (ceiling > e->ceiling_upps) e->ceiling_upps = ceiling; }
        else e->ceiling_upps = ceiling;
    }
    if (span < feedback) return false;
    e->previous_packets = e->packets;
    e->previous_coverage_ns = coverage;
    e->start_ns = now;
    e->packets = 0;
    e->latency_ns = 0;
    e->oldest_send_ns = UINT64_MAX;
    return true;
}

void cc_growth_init(cc_growth *g, uint64_t now, uint64_t floor)
{
    evidence_new(&g->fresh, now, floor);
    evidence_new(&g->shadow, now, floor);
    g->last_rate_upps = floor;
    g->receipt_not_before_ns = now;
    g->epoch_ns = now;
    g->app_limited_since_ns = now;
    g->backlogged = false;
}

void cc_growth_resume_after_quiet(cc_growth *g, uint64_t now, uint64_t quiet_ns, uint64_t rtt_ns)
{
    uint64_t feedback = cc_sat_add(rtt_ns, CC_ACK_MAX_DELAY_NS);
    if (quiet_ns < feedback) return;
    evidence_new(&g->fresh, now, g->fresh.ceiling_upps);
    evidence_new(&g->shadow, now, g->shadow.ceiling_upps);
    g->receipt_not_before_ns = now;
    g->epoch_ns = now;
}

bool cc_growth_shadow_latency(const cc_growth *g, uint64_t now, uint64_t sent, uint64_t *lat)
{
    if (sent == 0 || sent == UINT64_MAX || sent < g->epoch_ns) return false;
    *lat = cc_sat_sub(now, sent);
    return true;
}

bool cc_growth_receipt_latency(const cc_growth *g, uint64_t now, uint64_t sent, uint64_t *lat)
{
    return cc_growth_shadow_latency(g, now, sent, lat) && sent >= g->receipt_not_before_ns;
}

void cc_growth_samples(cc_growth *g, uint64_t now, uint64_t fresh_n, uint64_t fresh_lat, uint64_t shadow_n,
                       uint64_t shadow_lat, uint64_t rtt_ns, uint64_t floor, uint64_t allowance)
{
    uint64_t start = g->fresh.start_ns;
    uint64_t window = cc_sat_add(g->fresh.packets, fresh_n);
    bool closed = evidence_acknowledged(&g->fresh, now, fresh_n, fresh_lat, rtt_ns, floor, allowance);
    if (closed) g->receipt_not_before_ns = start;
    evidence_acknowledged(&g->shadow, now, shadow_n, shadow_lat, rtt_ns, floor, allowance);
    uint64_t span = now > start ? now - start : 0;
    g->sample_span_ns = closed ? span : 0;
    g->sample_rate_upps = closed && span ? cc_mul_div(window, 1000000000000000ull, span) : 0;
}

uint64_t cc_growth_ceiling(const cc_growth *g)
{
    return g->fresh.ceiling_upps > g->shadow.ceiling_upps ? g->fresh.ceiling_upps : g->shadow.ceiling_upps;
}

uint64_t cc_growth_bound(const cc_growth *g, uint64_t proposed)
{
    uint64_t c = cc_growth_ceiling(g);
    if (g->last_rate_upps > c) c = g->last_rate_upps;
    return proposed < c ? proposed : c;
}

uint64_t cc_growth_limit(cc_growth *g, uint64_t proposed)
{
    uint64_t r = cc_growth_bound(g, proposed);
    g->last_rate_upps = r;
    return r;
}

/* ------------------------------------------------------------ loss timer */

void cc_loss_timer_observe(cc_state *s, uint64_t latency_ns)
{
    uint64_t sample = latency_ns > 100000 ? latency_ns : 100000;
    if (s->lt_srtt_ns == 0) {
        s->lt_srtt_ns = sample;
        s->lt_rttvar_ns = sample / 2;
    } else {
        uint64_t d = s->lt_srtt_ns > sample ? s->lt_srtt_ns - sample : sample - s->lt_srtt_ns;
        s->lt_rttvar_ns = (3 * s->lt_rttvar_ns + d) / 4;
        s->lt_srtt_ns = (7 * s->lt_srtt_ns + sample) / 8;
    }
}

uint64_t cc_loss_timeout_ns(const cc_state *s, uint64_t rtt_ns, uint64_t since_ack_ns)
{
    uint64_t minimum = (uint64_t)((double)rtt_ns * CC_SHIP.loss_timeout_rtts) + CC_ACK_MAX_DELAY_NS;
    uint64_t v = 4 * s->lt_rttvar_ns;
    if (v < 1000000) v = 1000000;
    uint64_t b = cc_sat_add(s->lt_srtt_ns, v);
    if (b > minimum) minimum = b;
    uint64_t c = cc_sat_mul(since_ack_ns, 2);
    if (c > 1000000000) c = 1000000000;
    return c > minimum ? c : minimum;
}

/* ------------------------------------------------------------ events */

uint64_t cc_local_rate_limit(uint64_t rate, uint64_t max_pps)
{
    if (max_pps) {
        uint64_t l = cc_sat_mul(max_pps, 1000000);
        if (l < 1) l = 1;
        if (rate > l) rate = l;
    }
    return rate < CC_MAX_RATE_UPPS ? rate : CC_MAX_RATE_UPPS;
}

static uint64_t discovery_rate(const cc_state *s, uint64_t discovered, uint64_t max_pps);

/* Rust stp.rs ACK input: bootstrap_ubps = congestion_discovery_rate(anchor)
 * * network_charge(tu), taken before the ACK is processed */
uint64_t cc_bootstrap_ubps(const cc_state *s, uint64_t max_pps)
{
    uint64_t r = discovery_rate(s, s->event_rate_upps, max_pps), nc = cc_network_charge(s->current_tu);
    return nc && r > UINT64_MAX / nc ? UINT64_MAX : r * nc;
}

static uint64_t discovery_rate(const cc_state *s, uint64_t discovered, uint64_t max_pps)
{
    uint64_t actual = s->cc_rate_upps;
    return cc_local_rate_limit(actual == 0 || discovered < actual ? discovered : actual, max_pps);
}

static uint64_t event_guard(const cc_state *s)
{
    return cc_sat_add(cc_guard_time_ns(s), (uint64_t)((double)cc_rtt_ns(s) * CC_SHIP.event_guard_rtts));
}

/* apply_loss_congestion */
bool cc_apply_loss(cc_state *s, uint64_t send_time, uint64_t now, uint64_t max_pps)
{
    if (send_time <= event_guard(s)) return false;
    uint64_t k = cc_curve_k_ns(s->rtt_mean);
    uint64_t send_dt = cc_sat_sub(send_time, s->event_time_ns);
    char send_mode;
    uint64_t discovered = cc_state_rate(s, send_dt, k, &send_mode);
    if (send_mode == 'I') {
        discovered = cc_startup_backoff_rate(s);
    } else if (send_mode != 'R') {
        uint64_t boundary = (uint64_t)((double)s->event_rate_upps * CC_SHIP.rate_rp);
        discovered = (discovered + boundary) / 2;
    }
    /* only against backlogged evidence: an idle or app-limited window
     * measured the application, not the path (PROTOCOL.md, "Startup") */
    if (cc_startup_active(s) && s->growth.backlogged) {
        uint64_t c = cc_growth_ceiling(&s->growth);
        if (c < discovered) discovered = c;
    }
    uint64_t capacity;
    if (cc_ack_capacity_loss_cap_upps(&s->ack_cap, now, &capacity) && capacity < discovered) discovered = capacity;
    cc_undo_event undo;
    bool has_undo = cc_loss_undo_event(s, now, &undo);
    cc_delay_loss_event(&s->delay, now);
    s->regrowth.cls = CC_EV_LOSS;
    uint64_t rate;
    if (cc_compete_event(s, now, &rate)) discovered = rate;
    s->event_rate_upps = discovery_rate(s, discovered, max_pps);
    s->event_time_ns = now;
    cc_reset_local_guard(s, now);
    s->undo.has_event = has_undo;
    if (has_undo) s->undo.event = undo;
    s->app_limit_time_offset = 0;
    s->loss_count_in_window = 0;
    s->startup_done = true;
    s->events_loss++;
    return true;
}

/* count_congestion_signal */
bool cc_count_signal(cc_state *s, uint64_t seq, uint64_t sent, uint64_t now)
{
    if (seq < s->hole.confirmed_before) return false;
    uint64_t rtt_ns = cc_rtt_ns(s);
    if (cc_sat_sub(now, s->loss_window_start_ns) > rtt_ns) {
        s->loss_window_start_ns = now;
        s->loss_count_in_window = 0;
    }
    bool eligible = seq >= s->ignore_loss_before_seq && sent > event_guard(s);
    if (!eligible) return false;
    s->loss_count_in_window = cc_sat_add(s->loss_count_in_window, 1);
    bool trigger = s->loss_count_in_window >= CC_SHIP.loss_threshold;
    cc_loss_undo_signal(s, seq);
    return trigger;
}

/* take_ecn_signal + apply_ecn_congestion */
bool cc_apply_ecn(cc_state *s, uint64_t now, uint64_t max_pps)
{
    if (!cc_take_ecn_signal(s)) return false;
    uint64_t k = cc_curve_k_ns(s->rtt_mean);
    uint64_t send_dt = cc_sat_sub(s->ecn_oldest_send_time, s->event_time_ns);
    char send_mode;
    cc_state_rate(s, send_dt, k, &send_mode);
    uint64_t discover_dt = send_mode == 'P' ? (k + send_dt) / 2 : send_dt;
    uint64_t discovered = cc_state_rate(s, discover_dt, k, NULL);
    if (send_mode == 'I') {
        discovered = cc_startup_backoff_rate(s);
    } else if (send_mode == 'G' || send_mode == 'S') {
        uint64_t r_pg = (uint64_t)((double)s->event_rate_upps * CC_SHIP.rate_pg);
        discovered = r_pg + (uint64_t)((double)cc_sat_sub(discovered, r_pg) * 0.5);
    }
    /* only against backlogged evidence: an idle or app-limited window
     * measured the application, not the path (PROTOCOL.md, "Startup") */
    if (cc_startup_active(s) && s->growth.backlogged) {
        uint64_t c = cc_growth_ceiling(&s->growth);
        if (c < discovered) discovered = c;
    }
    uint64_t rate;
    if (cc_compete_event(s, now, &rate)) discovered = rate;
    s->regrowth.cls = CC_EV_MARKED;
    s->event_rate_upps = discovery_rate(s, discovered, max_pps);
    s->event_time_ns = now;
    cc_reset_local_guard(s, now);
    s->app_limit_time_offset = 0;
    s->startup_done = true;
    s->events_ecn++;
    return true;
}

/* ------------------------------------------------------------ ACK hole */

void cc_hole_acknowledged(cc_state *s, uint64_t seq)
{
    cc_hole *h = &s->hole;
    for (int i = 0; i < CC_HOLE_NEWER; i++)
        if (h->newest_ok[i] && h->newest[i] == seq) return;
    bool in_ok = true;
    uint64_t in = seq;
    for (int i = 0; i < CC_HOLE_NEWER; i++) {
        /* Option ordering: None < Some */
        bool greater = in_ok && (!h->newest_ok[i] || in > h->newest[i]);
        if (greater) {
            bool tok = h->newest_ok[i];
            uint64_t tv = h->newest[i];
            h->newest_ok[i] = in_ok;
            h->newest[i] = in;
            in_ok = tok;
            in = tv;
        }
    }
}

/* observe_ack_hole: walks unacknowledged sequences below the third-newest
 * acknowledged one after a grace; cut_seq and cut_sent are set on a cut.
 * Callbacks into the owner: cc_seq_waiting (still awaiting an ACK) and
 * cc_seq_sent_ns (its send time, 0 if unknown). */
bool cc_observe_ack_hole(cc_state *s, uint64_t now, uint64_t max_pps, uint64_t waiting_tail,
                         uint64_t *cut_seq, uint64_t *cut_sent)
{
    cc_hole *h = &s->hole;
    if (s->in_outage || s->rtt_mean == UINT16_MAX) return false;
    if (!h->newest_ok[CC_HOLE_NEWER - 1]) return false;
    uint64_t third = h->newest[CC_HOLE_NEWER - 1];
    uint64_t grace = cc_rtt_ns(s) / 16;
    if (grace < 1000000) grace = 1000000;
    uint64_t guard = event_guard(s);
    uint64_t seq = h->cursor;
    if (waiting_tail > seq) seq = waiting_tail;
    if (s->ignore_loss_before_seq > seq) seq = s->ignore_loss_before_seq;
    uint64_t covered = seq;
    if (h->pn) {
        uint64_t e = h->pend[(h->ph + h->pn - 1) % CC_HOLE_RANGES][0];
        if (e > covered) covered = e;
    }
    if (third > covered) {
        if (h->pn < CC_HOLE_RANGES) {
            unsigned i = (h->ph + h->pn) % CC_HOLE_RANGES;
            h->pend[i][0] = third;
            h->pend[i][1] = now;
            h->pn++;
        } else {
            unsigned i = (h->ph + h->pn - 1) % CC_HOLE_RANGES;
            h->pend[i][0] = third;
            h->pend[i][1] = now;
        }
    }
    bool cut = false;
    while (h->pn) {
        uint64_t end = h->pend[h->ph][0], since = h->pend[h->ph][1];
        if (end > seq && cc_sat_sub(now, since) < grace) break;
        h->ph = (h->ph + 1) % CC_HOLE_RANGES;
        h->pn--;
        while (seq < end) {
            if (!cc_seq_waiting(s->owner, seq)) { seq++; continue; }
            uint64_t sent = cc_seq_sent_ns(s->owner, seq);
            if (seq != s->tu_probe_seq && sent != 0 && sent != UINT64_MAX && sent > guard) {
                bool trigger = cc_count_signal(s, seq, sent, now);
                h->confirmed_before = seq + 1;
                if (trigger && cc_apply_loss(s, sent, now, max_pps)) {
                    cc_push_event(s, CC_EVENT_EARLY, seq, sent, now);
                    *cut_seq = seq;
                    *cut_sent = sent;
                    cut = true;
                } else if (trigger) {
                    *cut_seq = seq;
                    *cut_sent = sent;
                    cut = true;
                }
            }
            seq++;
        }
    }
    h->cursor = seq;
    return cut;
}

/* take_ecn_signal */
bool cc_take_ecn_signal(cc_state *s)
{
    bool pending = s->ecn_congestion_received;
    s->ecn_congestion_received = false;
    bool eligible = pending && s->ecn_oldest_send_time >
                    cc_sat_add(cc_guard_time_ns(s), (uint64_t)((double)s->rtt_mean * 100000.0 * CC_SHIP.event_guard_rtts));
    if (eligible) s->loss_count_in_window = 0;
    return eligible;
}

/* update_app_limit: Rust runs it after each ACK the connection sends */
void cc_update_app_limit(cc_state *s, uint64_t now, bool has_data)
{
    if (!has_data || s->is_app_limited) s->startup.ack_ns = now;
    if (!has_data && !s->is_app_limited) {
        s->app_limit_time_offset = cc_sat_sub(now, s->event_time_ns);
        s->growth.app_limited_since_ns = now;
        s->is_app_limited = true;
    } else if (has_data && s->is_app_limited) {
        uint64_t quiet_start = s->growth.app_limited_since_ns;
        cc_growth_resume_after_quiet(&s->growth, now, cc_sat_sub(now, quiet_start), cc_rtt_ns(s));
        s->event_time_ns = cc_sat_sub(now, s->app_limit_time_offset);
        s->is_app_limited = false;
    }
}

/* push_accepted_cc_event; the owner drains s->events into the FEC risk
 * planner (fec_event_repair) */
void cc_push_event(cc_state *s, uint8_t kind, uint64_t seq, uint64_t sent, uint64_t now)
{
    cc_risk_event(s->owner, s->event_rate_upps, now); /* resets the risk anchor ratchet */
    if (sent == 0 || sent == UINT64_MAX) return;
    if (s->nevents >= CC_EVENT_QUEUE_CAP) return;
    cc_event *e = &s->events[s->nevents++];
    e->kind = kind;
    e->seq = seq;
    e->sent_ns = sent;
    e->feedback_ns = now;
}

/* new_connection_state_connected: the controller fields */
void cc_state_init(cc_state *s, void *owner, uint64_t now, uint64_t tu, uint64_t max_pps)
{
    memset(s, 0, sizeof *s);
    s->owner = owner;
    s->current_tu = tu;
    s->rtt_mean = UINT16_MAX;
    s->tu_probe_seq = UINT64_MAX;
    s->event_rate_upps = CC_SHIP.initial_rate_upps;
    s->event_time_ns = 0;
    cc_growth_init(&s->growth, now, CC_SHIP.initial_rate_upps);
    cc_startup_init(&s->startup, now, CC_DEFAULT_HINT_BPS, max_pps);
    s->regrowth.cls = CC_EV_LOSS;
}
