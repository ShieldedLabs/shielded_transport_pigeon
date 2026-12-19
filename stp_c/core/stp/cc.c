/*
 * cc.c -- WP-STP-CC glue: drives the port of Rust's congestion controller
 * (cc_curve.c, cc_conn.c, cc_ctl.c, cc_delay.c, cc_startup.c, cc_pool.c;
 * src/congestion.rs and the connection CC of stp.rs at 87a5023) from the
 * association's send pass (send.c), ACK processing and loss walk (ack.c).
 *
 * Order follows Rust's Connected tick: anchor pause, output-hold pause,
 * RTT mean; then the rate (curve or app-limited curve, competitor queue
 * judgement, queue clamp, RateLimits, growth limit), allowed flight and
 * the pacing grant; data packets while the grant, flight and pacer allow;
 * then app-limit, delay pass end, output hold and the local service
 * obligation (forfeiture pause).
 *
 * Rates are Rust's micro-packets per second (upps); a packet is one
 * current-TU unit (cc_network_charge).
 */
#include <string.h>

#include "pool_window.h"
#include "stp_tx.h"

/* ------------------------------------------------ sequence callbacks */

static const tx_pkt *seq_rec(void *owner, uint64_t seq)
{
    stp_assoc *a = owner;
    if (!a->txs) return NULL;
    const tx_pkt *p = tx_peek(a->txs, seq);
    return p && p->nonce == seq && p->kind == TX_P_APP ? p : NULL;
}

bool cc_seq_waiting(void *owner, uint64_t seq)
{
    const tx_pkt *p = seq_rec(owner, seq);
    return p && !p->done && !p->lost;
}

bool cc_seq_declared_lost(void *owner, uint64_t seq)
{
    /* a released record page (stp_sent_trim) no longer tells: count it
     * lost, so a loss undo never rests on a forgotten packet */
    if (seq < ((stp_assoc *)owner)->sent_trim) return true;
    const tx_pkt *p = seq_rec(owner, seq);
    return p && p->lost && !p->done;
}

uint64_t cc_seq_sent_ns(void *owner, uint64_t seq)
{
    const tx_pkt *p = seq_rec(owner, seq);
    return p ? (uint64_t)p->t : 0;
}

void cc_risk_event(void *owner, uint64_t anchor, uint64_t now)
{
    stp_assoc *a = owner;
    if (a->txs) fec_risk_event(&a->txs->risk, anchor, now);
}

/* Rust note_risk_limited: the current delivery window is limited
 * (application-limited, in outage, or not data-active) */
static void note_risk_limited(struct stp_tx *t, bool data_active)
{
    if (!data_active || t->cc.s.is_app_limited || t->cc.s.in_outage) t->risk.window_clean = false;
}

/* ------------------------------------------------------------ helpers */

static cc_state *S(stp_assoc *a) { return &a->txs->cc.s; }

uint64_t tx_cc_rate_upps(const stp_assoc *a)
{
    const struct stp_tx *t = a->txs;
    return t ? t->cc.rate : 0;
}

double tx_cc_rate(const stp_assoc *a)
{
    const struct stp_tx *t = a->txs;
    if (!t) return 0;
    return (double)t->cc.rate / 1e6 * (double)cc_network_charge(t->cc.s.current_tu);
}

/* Rust's loss walk timeout: loss_timer.timeout(RTT_mean x 100 us, time
 * since the last ACK). */
cx_ns stp_tx_loss_timeout(const stp_assoc *a, cx_ns now)
{
    const struct stp_tx *t = a->txs;
    if (!t) return 0;
    const cc_state *s = &t->cc.s;
    uint64_t since = s->last_ack_ns && now > (cx_ns)s->last_ack_ns ? (uint64_t)now - s->last_ack_ns : 0;
    return (cx_ns)cc_loss_timeout_ns(s, (uint64_t)s->rtt_mean * 100000ull, since);
}

/* ------------------------------------------------------------ init */

void tx_cc_init(stp_assoc *a, cx_ns now)
{
    struct stp_tx *t = a->txs;
    tx_cc *c = &t->cc;
    memset(c, 0, sizeof *c);
    c->max_pps = a->out_max_pps ? a->out_max_pps : UINT64_MAX;
    c->target_min_rtt = UINT64_MAX;
    cc_state_init(&c->s, a, (uint64_t)now, t->pm.tu ? t->pm.tu : CX_STP_TU_MIN_SEND, c->max_pps);
    c->seen_bytes_out = a->bytes_out;
    c->seen_data_sent = a->data_sent;
}

/* ------------------------------------------------------------ send pass */

/* Control packets (ACKs, probes, keepalives) other modules sent since the
 * last pass are charged to the pacer as Rust charges every commit. */
static void charge_control(stp_assoc *a)
{
    tx_cc *c = &a->txs->cc;
    uint64_t bytes = a->bytes_out - c->seen_bytes_out;
    uint64_t pkts = a->data_sent - c->seen_data_sent;
    c->seen_bytes_out = a->bytes_out;
    c->seen_data_sent = a->data_sent;
    uint64_t own_b = c->own_bytes, own_p = c->own_pkts;
    c->own_bytes = c->own_pkts = 0;
    bytes = bytes > own_b ? bytes - own_b : 0;
    pkts = pkts > own_p ? pkts - own_p : 0;
    if (!bytes) return;
    if (!pkts) pkts = 1;
    uint64_t each = bytes / pkts;
    for (uint64_t i = 0; i < pkts && i < 64; i++)
        cc_pacing_charge(&c->s.startup.pacing, c->s.current_tu, each, false);
}

static uint64_t service_call;

void tx_cc_tick(stp_assoc *a, cx_ns now)
{
    struct stp_tx *t = a->txs;
    tx_cc *c = &t->cc;
    cc_state *s = &c->s;
    uint64_t n = (uint64_t)now;
    cc_service_connection(s, n, ++service_call, n);
    if (s->event_time_ns == 0) {
        s->event_rate_upps = 100000000ull;
        s->event_time_ns = n;
        cc_reset_local_guard(s, n);
    }
    cc_anchor_paused(s, n);
    cc_out_hold_pause(s, n);
    cc_update_rtt(s, n);
    charge_control(a);
    uint64_t max_pps = c->max_pps;
    /* Rust stp.rs ~13620: a pending CE signal is a congestion event */
    {
        uint64_t ce_seq = s->ecn_oldest_seq, ce_sent = s->ecn_oldest_send_time;
        if (cc_apply_ecn(s, n, max_pps)) {
            /* apply_ecn_congestion's risk_congestion (CE) + accept_cc_event */
            uint64_t rtt_ns = s->rtt_mean != 0xffff ? (uint64_t)s->rtt_mean * 100000ull : 0;
            fec_risk_congestion(&t->risk, s->event_rate_upps, rtt_ns, CC_SHIP.event_guard_rtts,
                                CC_SHIP.recovery_rtts, true, n);
            cc_push_event(s, CC_EVENT_CE, ce_seq, ce_sent, n);
            s->nevents = 0;                              /* drained: the repair queue is off */
        }
    }
    uint64_t k = cc_curve_k_ns(s->rtt_mean);
    char mode = 'N';
    uint64_t rate;
    cc_delay_pre_rate(s, n, max_pps);
    if (s->is_app_limited) rate = cc_state_rate(s, s->app_limit_time_offset, k, &mode);
    else rate = cc_state_rate(s, n - s->event_time_ns, k, &mode);
    uint64_t comp;
    if (cc_compete_rate(s, n, rate, max_pps, &comp)) { rate = comp; mode = 'C'; }
    rate = cc_queue_clamp(s, n, rate, max_pps);
    rate = cc_local_rate_limit(rate ? rate : 1, max_pps);
    /* Pump-wide outgoing cap (Rust stp.rs ~11219): the shared level bounds
     * the rate like max_pps; out_held: the level is what binds. */
    uint64_t level = c->out_total ? c->out_total->level_upps : UINT64_MAX;
    c->out_want = cc_growth_bound(&s->growth, rate);
    c->out_held = rate > level && cc_growth_bound(&s->growth, level) == level;
    rate = cc_growth_limit(&s->growth, rate < level ? rate : level);
    /* Pooled: the window bounds the total, the pool's delivery per active
     * connection is the floor (Rust stp.rs ~11231). */
    bool gated = c->gate && c->gate->has_budget;
    if (gated && c->has_floor) {
        uint64_t f = cc_local_rate_limit(c->floor_pps > UINT64_MAX / 1000000 ? UINT64_MAX : c->floor_pps * 1000000,
                                         max_pps);
        if (f > rate) rate = f;
    }
    if (!rate) rate = 1;
    bool waiting = tx_cc_data_active(a);
    cc_ack_capacity_data_active(&s->ack_cap, n, waiting); /* Rust stp.rs service pass */
    note_risk_limited(t, waiting);
    s->gate.plan_upps = gated ? cc_gate_share(c->gate, PW_PLAN_TOTAL, waiting) : 0;
    if (gated && waiting) cc_gate_note_waiting(c->gate);
    c->rate = rate;
    /* Rust stp.rs ~11236 stats.cc_rate_upps; the outage tick returns
     * before it (~10979), entry zeroes it (tx_cc_outage) */
    if (!s->in_outage) s->cc_rate_upps = rate;
    c->mode = mode;
    uint64_t rtt = s->rtt_mean != 0xffff ? (uint64_t)s->rtt_mean * 100000ull : 0;
    /* Rust: the measured backlogged send rate; not backlogged, the recent
     * send rate and the root admission plans per root (AppSend) */
    uint64_t risk = 0;
    fec_app_send app, *appp = NULL;
    if (!cc_delay_quiets_risk(s, n)) {
        risk = rate;
        if (s->gate.plan_upps && s->gate.plan_upps < risk) risk = s->gate.plan_upps;
        uint64_t sent;
        if (fec_risk_send_rate(&t->risk.send, n, &sent)) {
            if (sent < risk) risk = sent;
        } else {
            uint64_t recent = fec_risk_send_recent(&t->risk.send, n);
            app.allowed = risk;
            app.recent = recent < risk ? recent : risk;
            fec_risk_send_tail(&t->risk.send, n, app.tail);
            risk = app.recent;
            appp = &app;
        }
    }
    fec_risk_rate(&t->risk, risk, s->event_rate_upps, mode, rtt, appp, n);
    c->allowed = cc_allowed_flight(s, n, rate);
    /* Held at the send gate: no credit builds up beyond one packet, so no
     * burst on release (Rust stp.rs grant idle = is_app_limited || (gated &&
     * gate.refused); Rust's gated also requires data-active). */
    c->allowance = cc_pacing_grant(&s->startup.pacing, rate, s->current_tu, n,
                                   s->is_app_limited || (gated && waiting && s->gate.refused), cc_pace_quantum(s));
}

bool tx_cc_may_send(stp_assoc *a)
{
    tx_cc *c = &a->txs->cc;
    if (!(c->allowance > 0 && c->s.packets_in_flight < c->allowed && cc_data_pacing_ready(&c->s, c->allowed)))
        return false;
    /* Rust gate_ready: gated connections send one packet per pass */
    return cc_gate_ready(c->gate ? c->gate : &(cc_pool_gate){ 0 }, c->gate && c->gate->has_budget, c->took,
                         &c->data_refused);
}

void tx_cc_sent(stp_assoc *a, const tx_pkt *p, cx_ns now)
{
    (void)now;
    tx_cc *c = &a->txs->cc;
    a->s->work++;                       /* a data/repair packet: pump progress */
    cc_pacing_charge(&c->s.startup.pacing, c->s.current_tu, p->size, true);
    c->s.packets_in_flight++;
    if (c->allowance) c->allowance--;
    c->pw_sent_pkts++;
    c->pw_sent_bytes += p->size;
    if (c->gate && c->gate->has_budget) {
        cc_gate_take(c->gate, true, cc_network_charge(p->size), &c->took);   /* its actual length */
        c->s.gate.probe_yielded |= c->s.gate.probe_deferred;
    }
    c->own_bytes += p->size;
    c->own_pkts++;
    fec_risk_send_sent(&a->txs->risk.send, (uint64_t)now, c->s.rtt_mean != 0xffff ? (uint64_t)c->s.rtt_mean * 100000ull : 0,
                       c->s.is_app_limited || c->s.in_outage);
}

void tx_cc_pass_end(stp_assoc *a, bool has_data, cx_ns now)
{
    tx_cc *c = &a->txs->cc;
    cc_state *s = &c->s;
    uint64_t n = (uint64_t)now;
    bool was_app_limited = s->is_app_limited;
    cc_update_app_limit(s, n, has_data);
    if (s->is_app_limited && !was_app_limited) { /* Rust update_app_limit entry */
        a->txs->risk.window_clean = false;
        a->txs->risk.send.limited = true;
    }
    bool gate_refused = false;
    if (c->gate && c->gate->has_budget) {
        gate_refused = c->refused || (c->data_refused && has_data);
        cc_hold_service(&s->gate, gate_refused, &c->gate->refusals);
    }
    c->took = c->refused = c->data_refused = false;
    cc_delay_pass_end(&s->delay, has_data && s->packets_in_flight >= c->allowed, has_data);
    cc_out_hold_set(s, has_data && (c->out_held || gate_refused), has_data ? c->out_want : 0, n);
    bool eligible = has_data && !gate_refused && !c->outage && s->packets_in_flight < c->allowed;
    /* Pacing-limited: the pump wakes for this peer when a batch of credit
     * has accrued, not per packet (Rust 0554cbe pace_wake_ns) */
    uint64_t wait = 0;
    if (!(c->allowance > 0 && cc_pacing_ready(&s->startup.pacing, s->current_tu))) {
        wait = cc_pacing_batch_wait_ns(&s->startup.pacing, c->rate, s->current_tu, cc_pace_quantum(s));
        if (wait == 0) wait = 1;
    }
    s->pace_wake_ns = eligible && wait > 0 ? cc_sat_add(s->startup.pacing.last_ns, wait) : 0;
    cc_local_service_obligation(s, n, service_call, eligible, wait);
}

/* When a peer with data waiting is due again (Rust 0554cbe pump deadline):
 * pacing-limited, when a batch of credit has accrued, no sooner than
 * CC_PACE_MIN_WAIT_NS (ACKs and application work end the wait sooner);
 * otherwise at the active-retry poll. */
cx_ns tx_cc_when(const stp_assoc *a, cx_ns now)
{
    const tx_cc *c = &a->txs->cc;
    if (c->s.packets_in_flight >= c->allowed) return STP_NEVER;   /* an ACK opens it */
    uint64_t min = cc_sat_add((uint64_t)now, CC_PACE_MIN_WAIT_NS);
    if (c->s.pace_wake_ns != 0) return (cx_ns)(c->s.pace_wake_ns > min ? c->s.pace_wake_ns : min);
    return now + (cx_ns)CC_ACTIVE_RETRY_NS;
}

/* ------------------------------------------------------------ ACKs */

void tx_cc_on_ack(stp_assoc *a, const tx_pkt *p, bool was_lost, cx_ns now)
{
    tx_cc *c = &a->txs->cc;
    cc_state *s = &c->s;
    uint64_t n = (uint64_t)now, sent = (uint64_t)p->t;
    if (p->kind != TX_P_APP) return;
    uint64_t lat = n > sent ? n - sent : 0;
    if (lat > c->a_lat) c->a_lat = lat;
    if (was_lost) return;                                    /* undo handles it */
    if (s->packets_in_flight) s->packets_in_flight--;
    c->pw_acked_pkts++;
    if (sent != 0 && (c->a_old_sent == 0 || sent < c->a_old_sent)) {
        c->a_old_sent = sent;
        c->a_old_seq = p->nonce;
    }
    cc_hole_acknowledged(s, p->nonce);
    c->a_progress = true;
    uint64_t l;
    if (cc_growth_receipt_latency(&s->growth, n, sent, &l)) {
        c->a_new++;
        if (l > c->a_new_lat) c->a_new_lat = l;
    }
    if (cc_growth_shadow_latency(&s->growth, n, sent, &l)) {
        c->a_sh++;
        if (l > c->a_sh_lat) c->a_sh_lat = l;
        c->a_bytes += cc_network_charge(p->size);
    }
}

static void observe_rtt_sample(stp_assoc *a, uint64_t sample, uint64_t now)
{
    struct stp_tx *t = a->txs;
    tx_cc *c = &t->cc;
    if (sample < c->target_min_rtt) c->target_min_rtt = sample;
    fec_risk_rtt(&t->risk, sample, c->target_min_rtt, now);
    cc_delay_sample(&c->s.delay, sample, now, cc_startup_active(&c->s));
    cc_startup_sample(&c->s, sample, now);
}

static void rtt_slot(cc_state *s, uint64_t acc, uint64_t count, uint64_t now)
{
    uint64_t slot = s->rtt_sample_cursor % CC_RTT_SLOTS;
    s->rtt_sums[slot] = (uint32_t)acc;
    s->rtt_counts[slot] = (uint16_t)count;
    s->rtt_arrival[slot] = now;
    s->rtt_sample_cursor++;
    uint64_t n = s->rtt_sample_cursor < CC_RTT_SLOTS ? s->rtt_sample_cursor : CC_RTT_SLOTS;
    if (n < 2) return;
    uint64_t clamp = (uint64_t)s->rtt_mean * 200000ull;
    if (clamp < CC_ACK_MAX_DELAY_NS) clamp = CC_ACK_MAX_DELAY_NS;
    uint64_t sum = 0, cnt = 0;
    for (uint64_t i = 1; i < n; i++) {
        uint64_t cur = s->rtt_arrival[(s->rtt_sample_cursor - 1 - (i - 1)) % CC_RTT_SLOTS];
        uint64_t prev = s->rtt_arrival[(s->rtt_sample_cursor - 1 - i) % CC_RTT_SLOTS];
        if (prev && cur > prev) { sum += cur - prev < clamp ? cur - prev : clamp; cnt++; }
    }
    if (!cnt) return;
    uint64_t mean = sum / cnt, mx = mean;
    for (uint64_t i = 1; i < n; i++) {
        uint64_t cur = s->rtt_arrival[(s->rtt_sample_cursor - 1 - (i - 1)) % CC_RTT_SLOTS];
        uint64_t prev = s->rtt_arrival[(s->rtt_sample_cursor - 1 - i) % CC_RTT_SLOTS];
        if (prev && cur > prev && cur - prev <= mean * 2 && cur - prev > mx) mx = cur - prev;
    }
    s->ack_pace_estimate = (uint16_t)(mx / 100000ull);
}

/* End of one ACK: rtt is ack.c's corrected sample (0: none). */
void tx_cc_ack_done(stp_assoc *a, cx_ns rtt, bool ce, uint64_t sample, uint64_t sample_sent, cx_ns now)
{
    struct stp_tx *t = a->txs;
    tx_cc *c = &t->cc;
    cc_state *s = &c->s;
    uint64_t n = (uint64_t)now;
    /* Rust stp.rs ACK input: before_seed and bootstrap before the ACK's samples */
    bool before_seed = s->startup.rtt_ns == 0;
    uint64_t bootstrap_ubps = cc_bootstrap_ubps(s, c->max_pps);
    s->last_ack_ns = n;
    if (rtt > 0) {
        uint64_t smp = (uint64_t)rtt < 100000ull ? 100000ull : (uint64_t)rtt;
        observe_rtt_sample(a, smp, n);
        c->rtt_acc += smp / 100000ull;
        c->rtt_count++;
    }
    if (c->a_lat) cc_loss_timer_observe(s, c->a_lat);
    cc_ack_capacity_acknowledged(&s->ack_cap, n, c->a_new);
    bool active = tx_cc_data_active(a);
    cc_ack_capacity_recent_acknowledged(&s->ack_cap, n, c->a_new, (uint64_t)s->rtt_mean * 100000ull);
    cc_ack_capacity_data_active(&s->ack_cap, n, active);
    cc_growth_samples(&s->growth, n, c->a_new, c->a_new_lat, c->a_sh, c->a_sh_lat,
                      (uint64_t)s->rtt_mean * 100000ull, 1, cc_delivery_allowance(s));
    note_risk_limited(t, active);
    if (s->growth.sample_span_ns) { /* PQ risk anchor ratchet (PROTOCOL.md, "Design loss and risk") */
        bool limited = !t->risk.window_clean;
        t->risk.window_clean = true;
        s->growth.backlogged = !limited;
        note_risk_limited(t, active);
        fec_risk_delivery(&t->risk, s->growth.sample_rate_upps, s->growth.sample_span_ns, limited, n);
    }
    cc_startup_delivered_conn(s, n, c->a_bytes);
    cc_loss_undo_check(s, n, a->sent_lo, a->next_ctr[STP_DATA]);
    if (c->a_progress) {
        uint64_t cut_seq, cut_sent;
        if (cc_observe_ack_hole(s, n, c->max_pps, a->sent_lo, &cut_seq, &cut_sent)) {
            cc_push_event(s, CC_EVENT_EARLY, cut_seq, cut_sent, n);
            uint64_t rtt_ns = s->rtt_mean != 0xffff ? (uint64_t)s->rtt_mean * 100000ull : 0;
            fec_risk_congestion(&t->risk, s->event_rate_upps, rtt_ns, 0.5, 9, false, n);
        }
        s->nevents = 0;                                      /* drained: Rust's repair queue is off */
    }
    /* CE feedback (Rust stp.rs ~12180): a congestion signal anchored at the
     * oldest newly acknowledged packet's send time, else the sample's; the
     * next tick applies it (cc_apply_ecn). IP CE on the ACK itself
     * (Rust ecn_marked) is not received by C yet. */
    if (ce) {
        uint64_t anchor = c->a_old_sent ? c->a_old_sent : sample_sent;
        uint64_t anchor_seq = c->a_old_sent ? c->a_old_seq : sample;
        if (anchor != 0 && anchor != UINT64_MAX) {
            s->ecn_congestion_received = true;
            s->ecn_oldest_send_time = anchor;
            s->ecn_oldest_seq = anchor_seq;
        }
    }
    if (c->rtt_count) rtt_slot(s, c->rtt_acc, c->rtt_count, n);
    if (before_seed && ce) {                                 /* Rust stp.rs ~12274 */
        cc_startup_first_congestion(s, n, bootstrap_ubps);   /* pushes the CE event */
        s->nevents = 0;                                      /* drained: the repair queue is off */
    }
    c->a_old_sent = c->a_old_seq = 0;
    c->a_new = c->a_new_lat = c->a_sh = c->a_sh_lat = c->a_bytes = c->a_lat = 0;
    c->a_progress = false;
    c->rtt_acc = c->rtt_count = 0;
}

/* The loss walk declared p lost (timeout). */
void tx_cc_on_loss(stp_assoc *a, const tx_pkt *p, cx_ns now)
{
    struct stp_tx *t = a->txs;
    tx_cc *c = &t->cc;
    cc_state *s = &c->s;
    if (p->kind != TX_P_APP) return;
    if (s->packets_in_flight) s->packets_in_flight--;
    c->pw_lost_pkts++;
    if (c->outage) return;                                   /* drained without a signal */
    uint64_t n = (uint64_t)now;
    if (cc_count_signal(s, p->nonce, (uint64_t)p->t, n) && cc_apply_loss(s, (uint64_t)p->t, n, c->max_pps)) {
        cc_push_event(s, CC_EVENT_TIMEOUT, p->nonce, (uint64_t)p->t, n);
        s->nevents = 0;
        uint64_t rtt_ns = s->rtt_mean != 0xffff ? (uint64_t)s->rtt_mean * 100000ull : 0;
        fec_risk_congestion(&t->risk, s->event_rate_upps, rtt_ns, 0.5, 9, false, n);
    }
}

/* ------------------------------------------------------------ outage */

void tx_cc_outage(stp_assoc *a, bool outage, cx_ns now)
{
    tx_cc *c = &a->txs->cc;
    cc_state *s = &c->s;
    uint64_t n = (uint64_t)now;
    if (outage == c->outage) return;
    c->outage = outage;
    s->in_outage = outage;
    if (outage) {
        /* Rust enter_outage + OutageState::enter */
        uint64_t r = s->cc_rate_upps ? s->cc_rate_upps : 1;
        c->outage_since = now;
        s->startup.pacing.startup_packets = 0;
        c->pre_anchor = s->event_rate_upps;
        c->resume_rate = r < CC_SHIP.initial_rate_upps ? r : CC_SHIP.initial_rate_upps;
        c->pre_startup_done = !cc_startup_active(s);
        s->ecn_congestion_received = false;
        s->loss_count_in_window = 0;
        s->cc_rate_upps = 0;
        return;
    }
    /* Rust resume_outage: a short outage (at most 1 s, after startup)
     * resumes at the pre-outage anchor, a longer one restarts from the
     * retained resume rate. Startup never re-arms. Packets sent before the
     * resumption are outage loss, not congestion. */
    uint64_t paused = cc_sat_sub(n, (uint64_t)c->outage_since);
    bool short_ = paused <= 1000000000ull && c->pre_startup_done;
    uint64_t r = cc_local_rate_limit(short_ ? c->pre_anchor : c->resume_rate, c->max_pps);
    s->event_rate_upps = r ? r : 1;
    s->ignore_loss_before_seq = a->next_ctr[STP_DATA];
    s->startup.ack_ns = n;
    cc_pacing_reset(&s->startup.pacing, n);
    s->event_time_ns = n;
    cc_reset_local_guard(s, n);
    memset(&s->growth, 0, sizeof s->growth);
    cc_growth_init(&s->growth, n, s->event_rate_upps);
    s->startup_done = true;
    memset(s->rtt_arrival, 0, sizeof s->rtt_arrival);
    s->ack_pace_estimate = 0;
    a->last_data_send = now;
    s->loss_count_in_window = 0;
    s->loss_window_start_ns = n;
    s->app_limit_time_offset = 0;
    cc_delay_resume_outage(&s->delay, n);
    a->txs->pm.fails = 0;
}

void tx_cc_tu_change(stp_assoc *a, uint16_t old_tu, uint16_t new_tu, cx_ns now)
{
    cc_state *s = S(a);
    (void)old_tu;
    if (s->current_tu == new_tu) return;
    fec_risk_rescale(&a->txs->risk, cc_network_charge(s->current_tu), cc_network_charge(new_tu));
    cc_startup_tu(s, new_tu, (uint64_t)now);              /* Rust startup_tu: rescales rates */
    s->current_tu = new_tu;
}

/* ------------------------------------------------------------ V7-6 pool seam */

void tx_cc_set_max_pps(stp_assoc *a, uint64_t max_pps)
{
    a->out_max_pps = max_pps;
    if (!a->txs) return;
    tx_cc *c = &a->txs->cc;
    c->max_pps = max_pps ? max_pps : UINT64_MAX;
    c->s.startup.max_pps = c->max_pps;
}

bool tx_cc_data_active(const stp_assoc *a)
{
    return stp_tx_has_data(a) || a->txs->cc.s.packets_in_flight > 0;
}

void stp_tx_pool_view(const stp_assoc *a, uint64_t key, struct pw_view *v)
{
    const tx_cc *c = &a->txs->cc;
    const cc_state *s = &c->s;
    uint64_t charge = cc_network_charge(s->current_tu);
    *v = (pw_view){
        .key = key,
        .active = tx_cc_data_active(a),
        .inflight_pkts = s->packets_in_flight,
        .acked_pkts = c->pw_acked_pkts,
        .sent_pkts = c->pw_sent_pkts,
        .base_ns = cc_delay_base_rtt_ns(&s->delay),
        .srtt_ns = s->rtt_mean == 0xffff ? 0 : (uint64_t)s->rtt_mean * 100000ull,
        .acked_bytes = c->pw_acked_pkts * charge,
        .lost = c->pw_lost_pkts,
        .last_ack_ns = s->last_ack_ns,
        .sent_bytes = c->pw_sent_bytes,
    };
}

void tx_cc_pool_pass(stp_assoc *a, cc_pool_gate *gate, bool has_floor, uint64_t floor_pps)
{
    tx_cc *c = &a->txs->cc;
    c->gate = gate;
    c->has_floor = has_floor;
    c->floor_pps = floor_pps;
}

void tx_cc_pool_handoff(stp_assoc *a, uint64_t e_pps, cx_ns now)
{
    if (tx_cc_data_active(a)) cc_pool_handoff(&a->txs->cc.s, (uint64_t)now, e_pps);
}
