/*
 * cc_ctl.c -- congestion.rs (87a5023) modules loss_undo, ack_capacity,
 * local_service, delay_response and rate_cap, one to one.
 */
#include <math.h>
#include <string.h>
#include "stp_cc.h"

/* ------------------------------------------------------------ loss undo */

#define LOSS_UNDO_RTTS 4

void cc_loss_undo_signal(cc_state *s, uint64_t seq)
{
    if (s->loss_count_in_window <= 1) s->undo.first_signal_seq = seq;
    s->undo.last_signal_seq = seq;
}

bool cc_loss_undo_event(const cc_state *s, uint64_t now, cc_undo_event *e)
{
    if (cc_startup_active(s) || s->rtt_mean == UINT16_MAX) return false;
    uint64_t rtt_ns = cc_rtt_ns(s);
    e->next_seq = s->undo.first_signal_seq;
    e->trigger_seq = s->undo.last_signal_seq;
    e->event_ns = now;
    e->deadline_ns = cc_sat_add(now, LOSS_UNDO_RTTS * rtt_ns);
    e->tu = s->current_tu;
    e->anchor_upps = s->event_rate_upps;
    e->age_ns = cc_sat_sub(now, s->event_time_ns);
    e->k_ns = cc_curve_k_ns(s->rtt_mean);
    e->cls = s->regrowth.cls;
    e->guard_ns = cc_guard_time_ns(s);
    e->delay = cc_delay_save_loss_state(&s->delay);
    return true;
}

bool cc_loss_undo_check(cc_state *s, uint64_t now, uint64_t waiting_tail, uint64_t send_seq)
{
    uint64_t tail = waiting_tail;
    uint64_t judged = tail > s->hole.cursor ? tail : s->hole.cursor;
    if (judged > send_seq) judged = send_seq;
    if (!s->undo.has_event) return false;
    cc_undo_event *e = &s->undo.event;
    if (now > e->deadline_ns || s->in_outage || s->current_tu != e->tu || s->rtt_mean == UINT16_MAX ||
        cc_sat_sub(judged, e->next_seq) > CC_WAIT_CAPACITY) {
        s->undo.has_event = false;
        return false;
    }
    while (e->next_seq < judged) {
        /* below the tail a packet not acknowledged is declared lost; from
         * the tail on it is still waiting */
        bool bit = e->next_seq < tail ? cc_seq_declared_lost(s->owner, e->next_seq)
                                       : cc_seq_waiting(s->owner, e->next_seq);
        if (bit) return false;
        e->next_seq++;
    }
    if (e->next_seq <= e->trigger_seq) return false;
    cc_undo_event ev = *e;
    s->undo.has_event = false;
    if (!cc_delay_undo_loss_event(&s->delay, &ev.delay, ev.event_ns, now)) return false;
    uint64_t k_ns = cc_curve_k_ns(s->rtt_mean);
    uint64_t age_ns = ev.age_ns;
    if (!(k_ns == ev.k_ns || k_ns == 0 || ev.k_ns == 0)) {
        uint64_t a;
        if (cc_rtt_reanchor_age(ev.age_ns, ev.anchor_upps, ev.k_ns, k_ns, ev.cls, &a)) age_ns = a;
    }
    s->event_rate_upps = ev.anchor_upps;
    s->event_time_ns = cc_sat_sub(now, age_ns);
    if (s->is_app_limited) s->app_limit_time_offset = age_ns;
    s->regrowth.cls = ev.cls;
    s->loss_guard_ns = ev.guard_ns;
    cc_retire_local_plan(s);
    s->loss_count_in_window = 0;
    s->events_undone++;
    return true;
}

/* ------------------------------------------------------------ ack capacity */

#define ACKCAP_BUCKET_NS 1000000000ull

/* The bucket clock runs only while the sender is data-active (Rust
 * AckCapacity::advance): time it is not belongs to no bucket. */
static void ack_capacity_advance(cc_ackcap *c, uint64_t now)
{
    if (c->clock_ns == 0) return;
    if (c->running) {
        uint64_t dt = cc_sat_sub(now, c->clock_ns);
        c->bucket_active_ns += dt;
        c->active_ns += dt;
    }
    if (now > c->clock_ns) c->clock_ns = now;
}

void cc_ack_capacity_data_active(cc_ackcap *c, uint64_t now, bool active)
{
    ack_capacity_advance(c, now);
    /* On resuming, the next recent window opens at the next ACK: a window
     * spanning the first RTT after a pause, when no ACK can arrive, would
     * understate the rate (Rust 7754530). */
    if (active && !c->running) c->recent_open = false;
    c->running = active;
}

/* Data-active time run in total at now. */
static uint64_t ack_capacity_active_at(const cc_ackcap *c, uint64_t now)
{
    if (c->running && c->clock_ns != 0) return c->active_ns + cc_sat_sub(now, c->clock_ns);
    return c->active_ns;
}

void cc_ack_capacity_acknowledged(cc_ackcap *c, uint64_t now, uint64_t packets)
{
    if (c->clock_ns == 0) c->clock_ns = now ? now : 1;
    ack_capacity_advance(c, now);
    c->bucket_packets += packets;
    uint64_t span = c->bucket_active_ns;
    if (span >= ACKCAP_BUCKET_NS) {
        c->rates_upps[c->closed % CC_ACKCAP_BUCKETS] = cc_mul_div(c->bucket_packets, 1000000000000000ull, span);
        c->closed++;
        c->bucket_packets = 0;
        c->bucket_active_ns = 0;
    }
}

bool cc_ack_capacity_upps(const cc_ackcap *c, uint64_t *out)
{
    uint64_t m = 0;
    for (int i = 0; i < CC_ACKCAP_BUCKETS; i++) if (c->rates_upps[i] > m) m = c->rates_upps[i];
    if (m == 0) return false;
    *out = m;
    return true;
}

/* The same ACK as seen by the recent window (Rust 7754530
 * AckCapacity::recent_acknowledged): the rate packets were acknowledged at
 * over the last feedback interval (smoothed RTT + the peer's maximum ACK
 * delay) of data-active time. A window starts at an ACK and counts the
 * packets of the ACKs after it. Call after cc_ack_capacity_acknowledged for
 * the same ACK. */
void cc_ack_capacity_recent_acknowledged(cc_ackcap *c, uint64_t now, uint64_t packets, uint64_t rtt_ns)
{
    now = ack_capacity_active_at(c, now);
    if (!c->recent_open) {
        c->recent_open = true;
        c->recent_start_ns = now;
        c->recent_packets = 0;
        return;
    }
    c->recent_packets += packets;
    uint64_t span = cc_sat_sub(now, c->recent_start_ns);
    uint64_t window = rtt_ns > UINT64_MAX - CC_ACK_MAX_DELAY_NS ? UINT64_MAX : rtt_ns + CC_ACK_MAX_DELAY_NS;
    if (window == 0) window = 1;
    if (span >= window) {
        memmove(&c->recent[1], &c->recent[0], sizeof c->recent[0] * (CC_ACKCAP_RECENT_WINDOWS - 1));
        c->recent[0].rate = cc_mul_div(c->recent_packets, 1000000000000000ull, span);
        c->recent[0].end = now;
        c->recent[0].len = span;
        c->recent_start_ns = now;
        c->recent_packets = 0;
    }
}

/* The cap on a loss event's anchor at now (Rust loss_cap_upps): the highest
 * closed bucket, or the highest rate of the last CC_ACKCAP_RECENT_WINDOWS
 * recent windows that closed within CC_ACKCAP_RECENT_WINDOWS + 2 of their
 * lengths of data-active time, if that is higher. */
bool cc_ack_capacity_loss_cap_upps(const cc_ackcap *c, uint64_t now, uint64_t *out)
{
    now = ack_capacity_active_at(c, now);
    uint64_t recent = 0;
    for (int i = 0; i < CC_ACKCAP_RECENT_WINDOWS; i++) {
        uint64_t len = c->recent[i].len, lim = (uint64_t)CC_ACKCAP_RECENT_WINDOWS + 2;
        lim = len > UINT64_MAX / lim ? UINT64_MAX : len * lim;
        if (c->recent[i].rate != 0 && cc_sat_sub(now, c->recent[i].end) <= lim && c->recent[i].rate > recent)
            recent = c->recent[i].rate;
    }
    uint64_t cap = 0;
    bool has = cc_ack_capacity_upps(c, &cap);
    if (recent > cap) cap = recent;
    if (!has && recent == 0) return false;
    *out = cap;
    return true;
}

void cc_ack_capacity_rescale(cc_ackcap *c, uint64_t old_charge, uint64_t charge)
{
    for (int i = 0; i < CC_ACKCAP_BUCKETS; i++) c->rates_upps[i] = cc_mul_div(c->rates_upps[i], old_charge, charge);
    c->bucket_packets = cc_mul_div(c->bucket_packets, old_charge, charge);
    for (int i = 0; i < CC_ACKCAP_RECENT_WINDOWS; i++) c->recent[i].rate = cc_mul_div(c->recent[i].rate, old_charge, charge);
    c->recent_packets = cc_mul_div(c->recent_packets, old_charge, charge);
}

/* ------------------------------------------------------------ local service */

/* A pass is late only beyond the wake slack the pacer keeps credit for
 * (which also covers the active-retry poll; Rust 0554cbe). */
#define SERVICE_LATE_GRACE_NS CC_PACE_WAKE_SLACK_NS
_Static_assert(SERVICE_LATE_GRACE_NS >= CC_ACTIVE_RETRY_NS, "grace covers the active-retry poll");

void cc_reset_local_guard(cc_state *s, uint64_t now)
{
    s->loss_guard_ns = now;
    s->undo.has_event = false;      /* a loss event before it can no longer be undone */
    s->ls.shift_ns = 0;
    s->ls.has_due = false;
    s->ls.accounted_ns = 0;
}

void cc_retire_local_plan(cc_state *s)
{
    s->ls.has_due = false;
    s->ls.accounted_ns = 0;
}

uint64_t cc_guard_time_ns(const cc_state *s)
{
    return s->loss_guard_ns;
}

void cc_anchor_paused(cc_state *s, uint64_t now)
{
    if (s->is_app_limited) s->event_time_ns = cc_sat_sub(now, s->app_limit_time_offset);
}

void cc_out_hold_pause(cc_state *s, uint64_t now)
{
    if (!s->out_share.held) return;
    uint64_t local = cc_sat_sub(s->ls.shift_ns, s->out_share.local_shift_ns);
    uint64_t pause = cc_sat_sub(cc_sat_sub(now, s->out_share.held_ns), local);
    uint64_t before = s->event_time_ns;
    uint64_t t = cc_sat_add(before, pause);
    if (t > now) t = now;
    if (t < before) t = before;
    s->event_time_ns = t;
    if (now > s->out_share.held_ns) s->out_share.held_ns = now;
    s->out_share.local_shift_ns = s->ls.shift_ns;
}

void cc_out_hold_set(cc_state *s, bool held, uint64_t want_upps, uint64_t now)
{
    if (held && !s->out_share.held) {
        s->out_share.held_ns = now;
        s->out_share.local_shift_ns = s->ls.shift_ns;
    }
    s->out_share.held = held;
    s->out_share.want_upps = want_upps;
}

static uint64_t clipped_ns(const cc_state *s, uint64_t now)
{
    const cc_pacing *p = &s->startup.pacing;
    uint64_t rate = s->cc_rate_upps;
    if (rate == 0) return 0;
    uint64_t charge = cc_network_charge(s->current_tu);
    uint64_t elapsed = cc_sat_sub(now, p->last_ns);
    uint64_t earned = cc_mul_div(cc_sat_mul(rate, charge), elapsed, 1000000000);
    uint64_t payment = p->debt < earned / 2 ? p->debt : earned / 2;
    uint64_t raw = cc_sat_add(p->credit, earned - payment);
    uint64_t cap = cc_pacing_cap(rate, s->current_tu, cc_pace_quantum(s));   /* the backlogged cap */
    uint64_t d = cc_sat_mul(rate, charge);
    return cc_mul_div(cc_sat_sub(raw, cap), 1000000000, d ? d : 1);
}

static uint64_t ls_excluded(const cc_state *s, uint64_t now, uint64_t call, uint64_t entered, uint64_t *reason)
{
    *reason = 0;
    if (!s->ls.has_due) return 0;
    uint64_t due = s->ls.due_ns;
    uint64_t late = cc_sat_add(due, SERVICE_LATE_GRACE_NS);
    if (now <= late) return 0;
    uint64_t clip = clipped_ns(s, now);
    uint64_t pause = cc_sat_sub(now, s->ls.observed_ns);
    uint64_t b = cc_sat_sub(now, late);
    if (b < pause) pause = b;
    if (clip < pause) pause = clip;
    if (clip > 0) *reason |= (call != s->ls.call && entered > late) ? CC_LS_LATE_CALL : CC_LS_WORK;
    return pause;
}

bool cc_local_service_has_work(bool has_data, bool attempted_fill, size_t payload)
{
    return has_data && (!attempted_fill || payload > 0);
}

void cc_local_service_obligation(cc_state *s, uint64_t now, uint64_t call, bool eligible, uint64_t wait_ns)
{
    s->ls.call = call;
    s->ls.observed_ns = now;
    s->ls.accounted_ns = 0;
    s->ls.has_due = eligible;
    s->ls.due_ns = cc_sat_add(now, wait_ns);
}

/* service_connection: the forfeiture pause */
void cc_service_connection(cc_state *s, uint64_t now, uint64_t call, uint64_t entered_ns)
{
    uint64_t reason;
    uint64_t total = ls_excluded(s, now, call, entered_ns, &reason);
    uint64_t pause = cc_sat_sub(total, s->ls.accounted_ns);
    if (pause > 0) {
        uint64_t start = now - pause;
        uint64_t local_only = pause;
        if (s->is_app_limited) {
            local_only = cc_sat_sub(s->growth.app_limited_since_ns, start);
            if (local_only > pause) local_only = pause;
            uint64_t before = s->app_limit_time_offset;
            s->app_limit_time_offset = cc_sat_sub(before, local_only);
            local_only = cc_sat_sub(before, s->app_limit_time_offset);
            cc_anchor_paused(s, now);
        } else {
            uint64_t before = s->event_time_ns;
            uint64_t t = cc_sat_add(before, local_only);
            s->event_time_ns = t < now ? t : now;
            local_only = cc_sat_sub(s->event_time_ns, before);
        }
        s->ls.shift_ns = cc_sat_add(s->ls.shift_ns, local_only);
        uint64_t a = cc_sat_add(s->startup.ack_ns, pause);
        s->startup.ack_ns = a < now ? a : now;
        s->ls_paused_ns = cc_sat_add(s->ls_paused_ns, pause);
    }
    if (total > s->ls.accounted_ns) s->ls.accounted_ns = total;
}
