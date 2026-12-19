/*
 * cc_pool.c -- congestion.rs (87a5023) rate_cap: RateLimits, ReceiveCap,
 * OutShare / OutTotal (pump-wide outgoing cap with a max-min fair level),
 * PoolGate / GateHold (the pool window's send gate), one to one.
 *
 * These are pump-wide: a single client association owns one cc_out_total
 * and one cc_pool_gate of its own (stp_tx), a multi-association server
 * pump owns one of each and passes every association's cc_state to them
 * (see stp_cc.h, "pump seams").
 */
#include <stdlib.h>
#include "stp_cc.h"

#define TOKEN 1000000000ull
#define OUT_WINDOW_NS 100000000ull

uint64_t cc_rate_limits_out_with(const cc_rate_limits *l, uint64_t max_pps)
{
    /* 0 = None */
    if (l->out_per_connection && max_pps) return l->out_per_connection < max_pps ? l->out_per_connection : max_pps;
    return l->out_per_connection ? l->out_per_connection : max_pps;
}

bool cc_receive_cap_admit(cc_receive_cap *c, uint64_t pps, uint64_t now)
{
    if (pps > 1000000000) pps = 1000000000;
    uint64_t credit, debt;
    if (pps == 0) { credit = 0; debt = TOKEN; }
    else {
        credit = (pps / 10 > 4 ? pps / 10 : 4) * TOKEN;
        debt = (pps / 10 > 8 ? pps / 10 : 8) * TOKEN;
    }
    if (!c->started) { c->started = true; c->level = debt + credit; c->last_ns = now; }
    uint64_t earned = cc_sat_mul(pps, cc_sat_sub(now, c->last_ns));
    if (now > c->last_ns) c->last_ns = now;
    uint64_t lv = cc_sat_add(c->level, earned);
    c->level = lv < debt + credit ? lv : debt + credit;
    bool within = c->level >= debt + TOKEN;
    c->level = cc_sat_sub(c->level, TOKEN);
    return within;
}

static void share_start(cc_out_share *s, uint64_t seq)
{
    s->mark = seq;
    s->used_upps[0] = s->used_upps[1] = 0;
}

static void share_roll(cc_out_share *s, uint64_t seq, uint64_t elapsed)
{
    uint64_t sent = cc_sat_sub(seq, s->mark);
    s->mark = seq;
    uint64_t rate = cc_mul_div(sent, 1000000000000000ull, elapsed ? elapsed : 1);
    s->used_upps[1] = s->used_upps[0];
    s->used_upps[0] = rate;
}

static uint64_t share_demand(const cc_out_share *s)
{
    uint64_t d = s->want_upps;
    if (s->used_upps[0] > d) d = s->used_upps[0];
    if (s->used_upps[1] > d) d = s->used_upps[1];
    return d;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

uint64_t cc_fair_level(uint64_t total, uint64_t *demands, size_t n)
{
    qsort(demands, n, sizeof *demands, cmp_u64);
    uint64_t left = total;
    for (size_t i = 0; i < n; i++) {
        uint64_t claimants = n - i;
        uint64_t fair = left / claimants;
        if (demands[i] >= fair || claimants == 1) return fair > 1 ? fair : 1;
        left -= demands[i];
    }
    return left > 1 ? left : 1;
}

void cc_out_total_init(cc_out_total *o)
{
    o->level_upps = UINT64_MAX;
    o->next_ns = 0;
    o->window_ns = 0;
    o->measured = false;
}

/* OutTotal::update. total_pps 0 = None; conns[i] are the pump's connected
 * associations (seq: sent packet count, outage: in an outage). */
void cc_out_total_update(cc_out_total *o, uint64_t total_pps, uint64_t now, cc_out_conn *conns, size_t n)
{
    if (!total_pps) {
        if (o->window_ns != 0) cc_out_total_init(o);
        return;
    }
    if (now < o->next_ns) return;
    o->next_ns = cc_sat_add(now, OUT_WINDOW_NS / 10);
    bool first = o->window_ns == 0;
    uint64_t elapsed = cc_sat_sub(now, o->window_ns);
    bool roll = !first && elapsed >= OUT_WINDOW_NS;
    if (first || roll) {
        o->window_ns = now > 1 ? now : 1;
        o->measured = roll;
    }
    uint64_t stackbuf[64], *d = n <= 64 ? stackbuf : malloc(n * sizeof *d);
    size_t nd = 0;
    for (size_t i = 0; i < n; i++) {
        cc_out_share *sh = conns[i].share;
        if (first) share_start(sh, conns[i].seq);
        else if (roll) share_roll(sh, conns[i].seq, elapsed);
        if (conns[i].outage) { sh->held = false; sh->want_upps = 0; }
        else if (d) d[nd++] = share_demand(sh);
    }
    uint64_t total = cc_sat_mul(total_pps, 1000000);
    if (o->measured) o->level_upps = cc_fair_level(total, d ? d : stackbuf, nd);
    else {
        uint64_t l = total / (nd ? nd : 1);
        o->level_upps = l > 1 ? l : 1;
    }
    if (d != stackbuf) free(d);
}

/* ------------------------------------------------------------ pool gate */

void cc_gate_pass_start(cc_pool_gate *g, uint32_t waiting_at_start)
{
    g->waiting_last = g->waiting_now > waiting_at_start ? g->waiting_now : waiting_at_start;
    g->waiting_now = 0;
}

void cc_gate_note_waiting(cc_pool_gate *g)
{
    if (g->waiting_now != UINT32_MAX) g->waiting_now++;
}

uint32_t cc_gate_waiting(const cc_pool_gate *g)
{
    return g->waiting_last > g->waiting_now ? g->waiting_last : g->waiting_now;
}

uint64_t cc_gate_share(const cc_pool_gate *g, uint64_t total, bool self_waiting)
{
    uint64_t n = cc_gate_waiting(g);
    n = self_waiting ? (n > 1 ? n : 1) : n + 1;
    uint64_t r = total / n;
    return r > 1 ? r : 1;
}

bool cc_gate_others_waiting(const cc_pool_gate *g, bool self_waiting)
{
    return cc_gate_waiting(g) > (uint32_t)self_waiting;
}

bool cc_gate_ready_now(const cc_pool_gate *g)
{
    return !g->has_budget || g->budget > 0;
}

bool cc_gate_admit(cc_pool_gate *g, uint64_t bytes)
{
    if (!cc_gate_ready_now(g)) return false;
    if (g->has_budget) g->budget -= (int64_t)bytes;
    return true;
}

bool cc_gate_ready(const cc_pool_gate *g, bool gated, bool took, bool *refused)
{
    if (!gated) return true;
    if (took) return false;
    if (cc_gate_ready_now(g)) return true;
    *refused = true;
    return false;
}

void cc_gate_take(cc_pool_gate *g, bool gated, uint64_t bytes, bool *took)
{
    if (!gated) return;
    cc_gate_admit(g, bytes);
    *took = true;
}

bool cc_hold_probe_defers(cc_gate_hold *h, bool gated, bool data_waiting, bool others_waiting, uint64_t now,
                          uint64_t due)
{
    if (!gated) return false;
    bool own = data_waiting && !h->probe_yielded;
    h->probe_deferred |= own;
    return own || (others_waiting && now < cc_sat_add(due, CC_POOL_PROBE_DEFER_NS));
}

bool cc_hold_tu_probe_defers(bool has_due, uint64_t due, uint64_t now)
{
    return has_due && now < cc_sat_add(due, CC_POOL_PROBE_DEFER_NS);
}

void cc_hold_service(cc_gate_hold *h, bool refused, uint64_t *refusals)
{
    h->refused = refused;
    h->probe_deferred = false;
    if (refused) (*refusals)++;
}
