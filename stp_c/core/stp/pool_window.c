/*
 * pool_window.c -- port of Rust main 87a5023 src/pool_window.rs (V7-6),
 * with the ACK exemption of ff2a99b (9.0.1): no ACK spreading.
 * Integer arithmetic follows the Rust line by line (u128 -> stp_u128.h,
 * saturating_sub -> sat()). See pool_window.h for the seams.
 */
#include "pool_window.h"
#include "stp_u128.h"

#include <stdlib.h>
#include <string.h>


static uint64_t sat(uint64_t a, uint64_t b) { return a > b ? a - b : 0; }
static uint64_t umax(uint64_t a, uint64_t b) { return a > b ? a : b; }
static uint64_t umin(uint64_t a, uint64_t b) { return a < b ? a : b; }

pw_timers pw_timers_new(uint64_t r_min, uint64_t r_max)
{
    const uint64_t MS = 1000000;
    return (pw_timers){
        .hold = umax(100 * MS, r_min * 5 / 4),
        .silent = umax(200 * MS, r_min * 3 / 2),
        .silence_end = umax(500 * MS, r_min * 2),
        .near = umax(1000 * MS, r_max * 2),
        .probe = umax(PW_PROBE_NS, r_min * 2),
    };
}

void pw_init(pw_window *w, uint64_t full)
{
    memset(w, 0, sizeof *w);
    w->full = full;
    w->w = PW_INIT_PKTS * full;
    w->slow_start = true;
}

void pw_free(pw_window *w)
{
    free(w->conns);
    w->conns = NULL;
    w->nconns = w->cconns = 0;
}

static void reset(pw_window *w)
{
    w->w = PW_INIT_PKTS * w->full;
    w->slow_start = true;
    w->held = 0; w->hold_start = 0;
    w->silent = false;
    w->last_probe = 0; w->probe_k = 0; w->probe_w = 0; w->last_cut = 0;
}

bool pw_floor_pps(const pw_window *w, uint64_t *pps)
{
    if (!(w->last_active >= 2 && w->e_bps > 0 && !w->silent)) return false;
    *pps = umax(w->e_bps / w->last_active / umax(w->full, 1), 1);
    return true;
}

bool pw_handoff_pps(const pw_window *w, uint64_t *pps)
{
    if (w->e_bps == 0) return false;
    *pps = umax(w->e_bps / umax(w->full, 1), 1);
    return true;
}

bool pw_loss_share_ok(uint64_t lost, uint64_t acked)
{
    return lost * 1000 >= PW_LOSS_PM * (lost + acked);
}

static pw_conn *conn_entry(pw_window *w, const pw_view *v)
{
    for (size_t i = 0; i < w->nconns; i++) if (w->conns[i].key == v->key) return &w->conns[i];
    if (w->nconns == w->cconns) {
        size_t nc = w->cconns ? w->cconns * 2 : 8;
        pw_conn *p = realloc(w->conns, nc * sizeof *p);
        if (!p) return NULL;
        w->conns = p; w->cconns = nc;
    }
    pw_conn *c = &w->conns[w->nconns++];
    *c = (pw_conn){ .key = v->key, .avg = w->full, .lost = v->lost, .sent_b = v->sent_bytes,
                    .sent_p = v->sent_pkts, .acked_p = v->acked_pkts };
    return c;
}

static void est_push(pw_window *w, uint64_t t, uint64_t b)
{
    if (w->est_n == PW_EST_MAX) { w->est_head = (w->est_head + 1) % PW_EST_MAX; w->est_n--; }
    size_t i = (w->est_head + w->est_n) % PW_EST_MAX;
    w->est_t[i] = t; w->est_b[i] = b; w->est_n++;
}

bool pw_pass(pw_window *w, uint64_t now, const pw_view *views, size_t nv, uint64_t acked_total, uint64_t refusals,
             int64_t *budget)
{
    if (w->t0 == 0) {
        w->t0 = now; w->last_pass = now; w->slot_t = now; w->last_ack = now; w->acked_prev = acked_total;
    }
    uint64_t dt = sat(now, w->last_pass);
    w->last_pass = now;
    uint64_t acked = sat(acked_total, w->acked_prev);
    w->acked_prev = acked_total;
    uint64_t acked_pkts = 0;
    for (size_t i = 0; i < nv; i++) acked_pkts += views[i].acked_pkts;
    uint64_t acked_pkts_new = sat(acked_pkts, w->acked_pkts_prev);
    w->acked_pkts_prev = acked_pkts;
    bool bound = refusals > w->refusals_prev;
    w->refusals_prev = refusals;
    pw_timers tm = pw_timers_new(w->r_min, w->r_max);
    uint64_t r_min = UINT64_MAX, r_max = 0, active = 0, rate_sum = 0, b = 0, flight = 0;
    bool inflight_any = false;
    uint64_t dw = 0, qw = 0; u128 dsum = u128_from(0), qsum = u128_from(0);
    uint64_t lost = 0, lost_bytes_new = 0, acked_wire = 0;
    for (size_t i = 0; i < nv; i++) {
        const pw_view *v = &views[i];
        lost += v->lost;
        pw_conn *c = conn_entry(w, v);
        if (!c) continue;
        c->seen = now;
        uint64_t dp = sat(v->sent_pkts, c->sent_p);
        if (dp > 0) {
            uint64_t mean = sat(v->sent_bytes, c->sent_b) / dp;
            c->avg = (c->avg * 7 + mean) / 8;
        }
        c->sent_p = v->sent_pkts;
        c->sent_b = v->sent_bytes;
        uint64_t unit = c->avg;
        acked_wire += sat(v->acked_pkts, c->acked_p) * unit;
        c->acked_p = v->acked_pkts;
        lost_bytes_new += sat(v->lost, c->lost) * unit;
        c->lost = v->lost;
        uint64_t inflight = v->inflight_pkts * unit;
        if (c->t == 0) {
            c->t = now; c->acked = v->acked_bytes;
        } else if (sat(now, c->t) >= 10000000ull) {
            uint64_t el = now - c->t;
            uint64_t d = sat(v->acked_bytes, c->acked);
            uint64_t inst = u128_muldiv(d, 1000000000u, el);
            uint64_t a = umin(el, 1000000000ull);
            c->rate_bps = u128_lo(u128_div64(u128_add(u128_mul(c->rate_bps, 1000000000ull - a), u128_mul(inst, a)), 1000000000u));
            c->t = now; c->acked = v->acked_bytes;
        }
        if (v->inflight_pkts > 0) inflight_any = true;
        if (!v->active) continue;
        if (v->inflight_pkts > 0) {
            uint64_t r = v->srtt_ns > 0 ? v->srtt_ns : v->base_ns;
            if (r > 0) { r_min = umin(r_min, r); r_max = umax(r_max, r); }
        }
        active++;
        rate_sum += c->rate_bps;
        bool aged = inflight > 0 && sat(now, v->last_ack_ns) > PW_AGE_NS;
        if (!aged) {
            flight += inflight;
            uint64_t pipe = u128_muldiv(c->rate_bps, v->base_ns, 1000000000u);
            b += sat(inflight, pipe);
        }
        if (v->base_ns > 0) {
            uint64_t wgt = umax(c->rate_bps, 1);
            dw += wgt;
            dsum = u128_add(dsum, u128_mul(wgt, v->base_ns));
            uint64_t fresh = umax(v->srtt_ns, 200000000ull);
            if (v->srtt_ns > 0 && sat(now, v->last_ack_ns) < fresh) {
                qw += wgt;
                qsum = u128_add(qsum, u128_mul(wgt, sat(v->srtt_ns, v->base_ns)));
            }
        }
    }
    /* conns.retain(seen == now) */
    size_t k = 0;
    for (size_t i = 0; i < w->nconns; i++) if (w->conns[i].seen == now) w->conns[k++] = w->conns[i];
    w->nconns = k;
    if (r_max > 0) { w->r_min = r_min; w->r_max = r_max; }
    uint64_t d_ns = dw > 0 ? u128_lo(u128_div64(dsum, dw)) : 0;
    uint64_t q_mean = qw > 0 ? u128_lo(u128_div64(qsum, qw)) : 0;
    if (active >= 2) {
        if (!w->was_pooled) w->w = umax(w->w, b);
        w->was_pooled = true;
    } else {
        if (w->was_pooled) { w->was_pooled = false; w->unpooled_since = now; }
        if (w->unpooled_since != 0 && sat(now, w->unpooled_since) >= PW_RESET_NS) {
            w->unpooled_since = 0;
            reset(w);
        }
    }
    if (acked == 0 && sat(now, w->last_ack) >= tm.hold) {
        if (w->held == 0 && lost_bytes_new > 0) w->hold_start = now;
        w->held += lost_bytes_new;
    } else if (acked > 0 && w->held > 0 && w->last_probe > w->hold_start) {
        w->held = 0;
    } else if (!w->silent || acked > 0) {
        uint64_t tau = umax(d_ns + PW_Q_NS, PW_HELD_TAU_NS);
        uint64_t decay = u128_muldiv(w->held, umin(dt, tau), tau);
        w->held = sat(w->held, acked + umax(decay, 1));
    }
    if (sat(now, w->last_ack) > PW_AGE_NS) w->held = 0;
    if (w->held > 0) {
        uint64_t any_rx = 0;
        for (size_t i = 0; i < nv; i++) any_rx = umax(any_rx, views[i].last_ack_ns);
        if (any_rx > w->hold_start) w->held = 0;
    }
    if (acked > 0) {
        if (w->silent && sat(now, w->last_ack) >= tm.silence_end) w->silence_end = now;
        w->silent = false;
        w->last_ack = now;
    } else if (!inflight_any && w->held == 0) {
        w->last_ack = now;
    } else if (sat(now, w->last_ack) >= tm.silent) {
        w->silent = true;
    }
    if (!w->silent) w->act_clock += dt;
    w->slot_bytes += acked_wire;
    if (sat(now, w->slot_t) >= 500000000ull) {
        uint64_t el = now - w->slot_t;
        uint64_t bps = u128_muldiv(w->slot_bytes, 1000000000u, el);
        if (bps > 0) est_push(w, w->act_clock, bps);
        w->slot_t = now;
        w->slot_bytes = 0;
        while (w->est_n && sat(w->act_clock, w->est_t[w->est_head]) > 10000000000ull) {
            w->est_head = (w->est_head + 1) % PW_EST_MAX;
            w->est_n--;
        }
        uint64_t m = 0;
        for (size_t i = 0; i < w->est_n; i++) m = umax(m, w->est_b[(w->est_head + i) % PW_EST_MAX]);
        w->e_bps = m;
    }
    uint64_t new_lost = sat(lost, w->lost_prev);
    w->lost_prev = lost;
    uint64_t cut_gap = umax(d_ns + PW_Q_NS, 50000000ull);
    bool near_silence = w->silent || sat(now, w->silence_end) < tm.near;
    bool q_sig = active >= 2 && qw > 0 && q_mean > PW_Q_NS;
    if (sat(now, w->lw_t) >= cut_gap) {
        w->lw_t = now;
        w->lw_lost[1] = w->lw_lost[0]; w->lw_lost[0] = 0;
        w->lw_acked[1] = w->lw_acked[0]; w->lw_acked[0] = 0;
    }
    w->lw_lost[0] += new_lost;
    w->lw_acked[0] += acked_pkts_new;
    bool share = pw_loss_share_ok(w->lw_lost[0] + w->lw_lost[1], w->lw_acked[0] + w->lw_acked[1]);
    bool l_sig = active >= 2 && new_lost >= 2 && !near_silence && share;
    if ((q_sig || l_sig) && sat(now, w->last_cut) >= cut_gap) {
        w->last_cut = now;
        w->slow_start = false;
        w->w = umax(w->w * PW_MD_PM / 1000, w->full * 4);
    } else if (bound && acked > 0) {
        if (w->slow_start) {
            w->w += acked;
        } else {
            uint64_t mult = umax((d_ns + q_mean) / PW_GROW_NS, 1);
            uint64_t per = umax(w->w, flight);
            w->w += u128_lo(u128_div64(u128_mulx(u128_mul(acked, w->full), mult), umax(per, 1)));
        }
    }
    uint64_t q_b = u128_muldiv(rate_sum, PW_Q_NS, 1000000000u);
    uint64_t floor = umin(PW_FLOOR_PKTS * active * w->full, umax(q_b, 4 * w->full));
    b += w->held;
    uint64_t win = umax(w->w, floor);
    if (acked > 0) { w->probe_k = 0; w->probe_w = 0; }
    uint64_t gap = tm.probe << (w->probe_k < 2 ? w->probe_k : 2);
    if (b >= win && sat(now, w->last_ack) >= tm.probe && sat(now, w->last_probe) >= gap) {
        w->last_probe = now;
        w->probe_k++;
        win = b + 2 * w->full;
        w->probe_w = win;
    } else if (w->probe_w > 0) {
        win = umax(win, w->probe_w);
    }
    w->last_active = active;
    if (active >= 2) { *budget = (int64_t)win - (int64_t)b; return true; }
    return false;
}
