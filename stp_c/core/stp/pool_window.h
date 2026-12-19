/*
 * pool_window.h -- V7-6 pool window, a port of Rust main 87a5023
 * src/pool_window.rs (60395f2 / e8f9630), with the ACK exemption of
 * ff2a99b (9.0.1).
 *
 * One window per pump over the connections it sends on. Every pump pass
 * builds one pw_view per connected association and calls pw_pass; with
 * two or more data-active connections it returns a byte budget for the
 * pass (the pool gate's budget, cc_pool_gate.budget), otherwise "none"
 * and the connections are untouched. A lone association (the client) is
 * never gated.
 *
 * Seams for a multi-association pump (the server endpoint):
 *   pw_pass         -> budget for cc_gate_pass_start / cc_gate_take
 *   pw_floor_pps    -> per-connection rate floor while gated (Rust
 *                      allowed_bandwidth_upps = max(rate, floor))
 *   pw_handoff_pps  -> rate handed to the survivor when pooling ends
 *                      (cc_pool_handoff)
 *
 * ACK-only datagrams are exempt from the pool window: they are never
 * gated, delayed or thinned by it, and feedback pages repeat as without
 * the window.
 */
#ifndef CX_STP_POOL_WINDOW_H
#define CX_STP_POOL_WINDOW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PW_Q_NS        100000000ull
#define PW_FLOOR_PKTS  2ull
#define PW_MD_PM       700ull
#define PW_PROBE_NS    1000000000ull
#define PW_AGE_NS      10000000000ull
#define PW_INIT_PKTS   32ull
#define PW_HELD_TAU_NS 1000000000ull
#define PW_RESET_NS    1000000000ull
#define PW_LOSS_PM     10ull
#define PW_GROW_NS     100000000ull
#define PW_PLAN_TOTAL  10000000ull
#define PW_EST_MAX     64

typedef struct pw_view {
    uint64_t key;
    bool active;
    uint64_t base_ns, srtt_ns, acked_bytes, lost, last_ack_ns;
    uint64_t sent_bytes, sent_pkts, inflight_pkts, acked_pkts;
} pw_view;

typedef struct pw_conn {
    uint64_t key;
    uint64_t acked, t, rate_bps, seen, lost, sent_b, sent_p, avg, acked_p;
} pw_conn;

typedef struct pw_window {
    uint64_t full, w;
    bool slow_start;
    pw_conn *conns; size_t nconns, cconns;
    uint64_t slot_t, slot_bytes;
    uint64_t est_t[PW_EST_MAX], est_b[PW_EST_MAX]; size_t est_head, est_n;
    uint64_t e_bps, act_clock, last_pass, acked_prev, lost_prev, last_ack, silence_end;
    bool silent;
    uint64_t last_cut, last_probe, refusals_prev, t0, held, hold_start;
    uint32_t probe_k;
    uint64_t probe_w;
    uint64_t last_active;
    bool was_pooled;
    uint64_t unpooled_since, acked_pkts_prev, lw_t, lw_lost[2], lw_acked[2];
    uint64_t r_min, r_max;
} pw_window;

typedef struct pw_timers { uint64_t hold, silent, silence_end, near, probe; } pw_timers;

pw_timers pw_timers_new(uint64_t r_min, uint64_t r_max);
void pw_init(pw_window *w, uint64_t full);
void pw_free(pw_window *w);
/* Returns true with *budget set when gated (two or more active). */
bool pw_pass(pw_window *w, uint64_t now, const pw_view *views, size_t n, uint64_t acked_total, uint64_t refusals,
             int64_t *budget);
bool pw_floor_pps(const pw_window *w, uint64_t *pps);
bool pw_handoff_pps(const pw_window *w, uint64_t *pps);
bool pw_loss_share_ok(uint64_t lost, uint64_t acked);

#endif
