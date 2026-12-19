/*
 * stp_fec.h -- Rust's adaptive FEC planning (src/fec.rs fec_adapt and
 * target_validation, 87a5023), ported in fec_plan.c.
 */
#ifndef STP_FEC_H
#define STP_FEC_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "stp_cc.h"
#include "stp_u128.h"

#define FEC_MIN_TU 175u
#define FEC_MIN_CONNECTED_PAYLOAD (FEC_MIN_TU - 6u - 16u)          /* 153 */
#define FEC_SEGMENT_FEC_HEADER 37u
#define FEC_SYMBOL_HEADER 21u                                       /* kinds 4/5 */
#define FEC_PLAIN_HEADER 15u
#define FEC_WHOLE_HEADER 3u
#define FEC_MIN_BLOCK_BYTES (FEC_MIN_CONNECTED_PAYLOAD - FEC_SEGMENT_FEC_HEADER) /* 116 */
#define FEC_ADAPTIVE_MIN_UNIT_LEN (FEC_MIN_BLOCK_BYTES + 1)         /* 117 */
#define FEC_SEGMENT_BYTES (2u << 20)
#define FEC_INLINE_MAX_BLOCKS 256u
#define FEC_ADAPTIVE_PREFIX_CAP (FEC_MIN_BLOCK_BYTES * FEC_INLINE_MAX_BLOCKS)
#define FEC_MAX_SOURCE_BLOCKS ((FEC_SEGMENT_BYTES + FEC_MIN_BLOCK_BYTES - 1) / FEC_MIN_BLOCK_BYTES)
#define FEC_MAX_JUMBOGRAM_LEN (1ull << 30)
#define FEC_MIX_SEED 0x5354505f544d0001ull
#define FEC_MAX_PLAN_K 32000u
#define FEC_BASE_EPS_ROOT 0.001
#define FEC_SPAN_WORDS 4096
#define FEC_SPAN_BINS 288

typedef struct {
    double eps, min_loss, initial_loss, max_redundancy;
    uint32_t extra_blocks;
    uint64_t bucket_ns, min_packets, slot_ns;
    size_t slots;
    uint64_t window_ns;
} fec_config;

/* ship::FEC */
#define FEC_SHIP_INIT {0.5, 0.005, 0.01, 1.0, 1, 1000000000ull, 500, 60000000000ull, 10, 600000000000ull}

typedef struct {
    fec_config cfg;
    uint64_t st_start_ns, st_finalized, st_lost;
    uint64_t ring[16][3];
    bool have_sample;
    double last_sample, cached, mean;
    uint64_t last_refresh_ns;
} fec_loss_tracker;

typedef struct {
    uint64_t data_sent[FEC_SPAN_WORDS];
    uint64_t history[1024];
    uint32_t counts[16];
    uint32_t hist[2][16][FEC_SPAN_BINS];
    uint64_t epochs[2];
    uint64_t seen, lost_total, sent_total, pending_peak;
} fec_span;

typedef struct {
    fec_loss_tracker tracker;
    uint64_t last_finalized, last_lost;
    double p;
    fec_span span;
    uint64_t data_generation, base_now_ns;
    bool has_base_horizon;
    uint64_t base_horizon;
    /* Rust AdaptiveFec::pieces: datagrams per PQ symbol (1 when unpieced);
     * p is the per-symbol loss symbol_loss(mean, pieces) */
    size_t pieces;
} fec_adaptive;

typedef struct {
    uint32_t src;
    double lo, hi, lo2, hi2, phi;
    bool has_eps;
    double eps;
    uint32_t step;
    bool has_hold;
    double hold_a, hold_b;
} fec_risk_config;

/* Design loss and risk (Rust ik-risk fec.rs target_validation; PROTOCOL.md
 * "Design loss and risk"): p = clamp(max(p_rate, p_queue), 1%, 15%). */
#define FEC_PHI_PQ 0.15
#define FEC_P_FLOOR_PQ 0.01
#define FEC_PQ_DUP_P 0.10
#define FEC_N_SUSTAIN 20
#define FEC_N_QUIET 50
#define FEC_RATCHET_SAMPLES 32
#define FEC_SLOW_FRACTION 0.5
#define FEC_PQ_APP_ROOT_SLACK 48

/* Rust AppEvidence: application-limited delivery evidence. */
typedef struct {
    u128 acc_units;
    uint64_t acc_span_ns, cur, prev, period_start_ns;
} fec_app_evidence;

/* Rust RiskRatchet: the risk anchor ratchet. */
typedef struct {
    uint64_t level, quiet_since_ns;
    bool has_run;
    uint64_t run_start_ns;
    uint64_t sample_end[FEC_RATCHET_SAMPLES], sample_rate[FEC_RATCHET_SAMPLES];
    uint32_t len;
} fec_ratchet;

/* Rust stp.rs RiskSendRate: the measured data send rate. */
#define FEC_SEND_HIST 260
typedef struct {
    uint64_t start_ns, packets, srtt_ns;
    bool limited, has_last, has_prev;
    uint64_t last_rate, last_end, prev;
    uint64_t hist_start[FEC_SEND_HIST];
    uint32_t hist_n[FEC_SEND_HIST];
    uint32_t hist_head, hist_len;
} fec_risk_send;

/* RiskState: one per connection (Rust shares it across the connection's
 * send queues) */
typedef struct {
    uint64_t rate, anchor, latest_rtt_ns, min_rtt_ns, qd_ref_ns;
    char mode;
    uint64_t smoothed_rtt_ns;
    bool has_latch, has_event;
    uint64_t latch_ns, event_ns;
    double rand_p, p_base;
    uint64_t bg_packets, bg_lost;
    uint64_t rand_guard_until_ns;
    /* design-loss model, set by the first fec_risk_rate */
    bool design;
    fec_ratchet ratchet;
    fec_app_evidence evidence;
    /* Rust AppSend (recent, allowed, tail): not backlogged */
    bool has_app;
    uint64_t app_recent, app_allowed;
    double app_tail[17];
    /* stp.rs state: the send-rate meter and !risk_window_limited
     * (Rust starts limited: false here is limited) */
    fec_risk_send send;
    bool window_clean;
    /* Rust RiskTraceInfo, the per-root planning part (fec_trace_root,
     * fec_trace_proactive, fec_trace_tail); ppm = fraction x 10^6 */
    struct {
        uint64_t roots, quiet_roots, slow_roots, dup_roots;
        uint64_t risk_sum_ppm, ratio_sum_ppm, p_eff_sum_ppm, proactive_sum, tail_sum;
        uint64_t last_risk_ppm, last_ratio_ppm, last_p_eff_ppm, last_proactive, last_tail;
        bool last_dup;
    } trace;
} fec_risk;

typedef struct {
    double risk, p_eff, rate_over_anchor, queue_delay_us, qd_ref_us;
    char mode;
    double p_base;
    /* Rust RiskAdmission::slow (trace only): an application-limited root
     * sent at <= FEC_SLOW_FRACTION of the risk anchor */
    bool slow;
} fec_admission;

typedef struct {
    uint32_t k, proactive, lower, upper;
    double upper_probability;
    uint64_t mix_threshold, mix_draw;
} fec_plan;

typedef struct {
    double risk;
    uint32_t k, added;
} fec_tail;

uint64_t fec_mean_repairs(uint64_t k, double p);
double fec_z_for_eps(double eps);
uint64_t fec_formula_repair_blocks(uint64_t k, double p, double z);
double fec_binomial_tail(uint64_t n, double p, uint64_t m);
uint64_t fec_min_repair_blocks(uint64_t k, double p, double z, double eps);
uint64_t fec_iid_count_quantile(uint64_t n, double p, double eps);
double fec_base_group_eps(size_t codecs);
uint64_t fec_budget_repair_limit_for_cap(uint64_t k, uint32_t cap_percent);
uint64_t fec_repair_blocks(uint64_t k, double p, double z, double eps, uint32_t extra, double max_redundancy);
void fec_loss_tracker_init(fec_loss_tracker *t, const fec_config *cfg, uint64_t now);
void fec_loss_tracker_tick(fec_loss_tracker *t, uint64_t now, uint64_t finalized_delta, uint64_t lost_delta);
void fec_span_init(fec_span *s);
uint64_t fec_span_unresolved(const fec_span *s);
void fec_span_on_data_sent(fec_span *s, uint64_t seq);
void fec_span_on_sequence_finalized(fec_span *s, uint64_t seq, bool lost, uint64_t now, uint64_t window_ns);
bool fec_span_tail_losses_now(const fec_span *s, uint64_t n, double eps, uint64_t now, uint64_t window_ns,
                              uint64_t *out);
void fec_adaptive_init(fec_adaptive *a, const fec_config *cfg, uint64_t now);
void fec_adaptive_tick(fec_adaptive *a, uint64_t now);
void fec_adaptive_on_data_sent(fec_adaptive *a, uint64_t seq);
void fec_adaptive_on_sequence_finalized(fec_adaptive *a, uint64_t seq, bool lost, uint64_t now);
uint64_t fec_budget_unresolved_span(const fec_adaptive *a, bool has_anchor, uint64_t gen, uint64_t anchor, uint64_t own,
                                    bool *fallback);
uint64_t fec_budget_tail_repairs(const fec_adaptive *a, uint64_t kg, uint64_t start, uint64_t d, uint64_t rs,
                                 uint64_t ug, double eps, uint64_t uc, bool *over);
uint64_t fec_budget_tail_for_codecs(const fec_adaptive *a, uint64_t kg, uint64_t start, uint64_t d, uint64_t rs,
                                    uint64_t ug, size_t codecs, uint64_t uc, uint64_t whole_k, bool *over);
void fec_adaptive_set_base_context(fec_adaptive *a, uint64_t now, uint64_t rate_upps, bool has_timeout,
                                   uint64_t timeout_ns);
uint64_t fec_base_count_quantile(const fec_adaptive *a, uint64_t n, double eps);
uint64_t fec_base_initial_repairs(const fec_adaptive *a, uint64_t kg, double eps, bool *over);
uint64_t fec_base_tail_repairs(const fec_adaptive *a, uint64_t kg, uint64_t start, uint64_t d, uint64_t rs, uint64_t ug,
                               double eps, bool *over);

/* Rust AppSend: (recent, allowed, tail) of a sender not backlogged */
typedef struct {
    uint64_t recent, allowed;
    double tail[17];
} fec_app_send;

void fec_risk_rate(fec_risk *s, uint64_t rate, uint64_t anchor, char mode, uint64_t smoothed_rtt_ns,
                   const fec_app_send *app, uint64_t now);
void fec_risk_delivery(fec_risk *s, uint64_t rate, uint64_t span_ns, bool limited, uint64_t now);
void fec_risk_event(fec_risk *s, uint64_t anchor, uint64_t now);
void fec_risk_rescale(fec_risk *s, uint64_t old_charge, uint64_t new_charge);
uint64_t fec_pq_app_window_ns(uint64_t srtt_ns);
uint64_t fec_risk_feedback_ns(uint64_t srtt_ns);
double fec_pq_p(const fec_risk *s);
uint64_t fec_root_send_rate(const double tail[17], uint64_t allowed, uint64_t packets, uint64_t srtt_ns);
uint64_t fec_app_evidence_level(const fec_app_evidence *e);
void fec_app_evidence_sample(fec_app_evidence *e, uint64_t now, uint64_t span_ns, uint64_t rate, uint64_t srtt_ns);
void fec_app_evidence_clear(fec_app_evidence *e, uint64_t now);
void fec_ratchet_start(fec_ratchet *r, uint64_t now);
void fec_ratchet_congestion(fec_ratchet *r, uint64_t now, uint64_t anchor);
void fec_ratchet_rescale(fec_ratchet *r, uint64_t old, uint64_t new_);
bool fec_ratchet_sample(fec_ratchet *r, uint64_t now, uint64_t span_ns, uint64_t rate, bool limited, uint64_t srtt_ns);
void fec_risk_send_sent(fec_risk_send *m, uint64_t now, uint64_t srtt_ns, bool limited);
bool fec_risk_send_rate(const fec_risk_send *m, uint64_t now, uint64_t *out);
uint64_t fec_risk_send_recent(const fec_risk_send *m, uint64_t now);
void fec_risk_send_tail(const fec_risk_send *m, uint64_t now, double out[17]);
void fec_risk_rtt(fec_risk *s, uint64_t sample_ns, uint64_t min_rtt_ns, uint64_t now);
void fec_risk_congestion(fec_risk *s, uint64_t anchor, uint64_t rtt_ns, double guard_rtts, uint64_t recovery_rtts,
                         bool queue_signal, uint64_t now);
bool fec_rand_background(fec_risk *s, bool outage, uint64_t now);
void fec_rand_resolved(fec_risk *s, bool background, bool lost);
bool fec_duplicate_now(fec_risk *s, uint64_t now);
fec_admission fec_risk_admission(fec_risk *s, uint64_t root_packets, uint64_t now);

uint32_t fec_max_tail_plan_k(void);
uint64_t fec_draw(uint64_t sequence);
bool fec_plan_with_max(uint32_t k, uint32_t selector, uint64_t mix_draw, bool has_loss, double lp, bool has_eps,
                       double leps, uint32_t max_k, fec_plan *out);
bool fec_plan_at_admission(uint32_t k, uint32_t selector, uint64_t mix_draw, const fec_admission *a, fec_plan *out);
bool fec_plan_at_unit_admission(uint32_t k, uint32_t selector, uint64_t root_draw, const fec_admission *a,
                                uint32_t unit_offset, uint32_t unit_len, uint32_t root_total, fec_plan *out);
bool fec_adaptive_unit_packet_upper(uint32_t k, const fec_admission *a, uint32_t root_total, uint32_t *out);
bool fec_tail_plan(fec_risk *s, uint32_t k, uint32_t remaining, uint32_t selector, uint64_t mix_draw, double root_base,
                   uint64_t now, fec_tail *out);

/* Per-root risk trace (Rust target_validation trace_root / trace_proactive
 * / trace_tail): call fec_trace_root once per new logical root with its
 * fec_risk_admission, fec_trace_proactive with the proactive repairs of a
 * unit's first plan (or pq slice settle), fec_trace_tail with tail.added. */
void fec_trace_root(fec_risk *s, const fec_admission *a, uint64_t now);
void fec_trace_proactive(fec_risk *s, uint64_t proactive);
void fec_trace_tail(fec_risk *s, uint64_t added);

/* ------------------------------------------------------ PQ repair planning
 * Rust fec.rs target_validation (b0547a2), PROTOCOL.md "PQ repair curve".
 *
 * How the PQ send path uses this (Rust stp.rs, FecSendSlot):
 *  - a PQ unit of k sources (k <= FEC_PQ_MAX_PLAN_K) covers root bytes
 *    [unit_offset, unit_offset + unit_len) of a root of root_total bytes;
 *    root_draw is the root's target draw, a = fec_risk_admission(root).
 *  - When the selector != 0, the unit is not a restart and has one group:
 *      fec_pq_slice_open(&risk, k, unit_len, root_packets, now, &sl)
 *    true: slice planning. The unit plans no repair yet (a zero plan);
 *    after each source id is sent (next_id = id + 1) call
 *      fec_pq_slice_advance(&sl, &risk, next_id, k, unit_len, unit_offset, now)
 *    and at the last source (next_id == k)
 *      fec_pq_slice_settle(&sl, k, selector, root_draw, unit_offset,
 *                          unit_len, root_total, &plan)
 *    gives the plan (false: use a zero plan and count a counter overflow),
 *    then fec_trace_proactive(&risk, plan.proactive).
 *    false: plan the whole unit at once with fec_pq_plan_at_unit_admission.
 *  - The end-of-message tail: fec_pq_tail_plan (sym_bytes = S of the unit).
 *  - Pieced symbols: fec_adaptive_set_pieces(&ad, pieces) so the adaptive
 *    loss is per symbol (fec_symbol_loss). */
#define FEC_PQ_MAX_PLAN_K 60000u
#define FEC_PQ_FULL_SUM_K 12u
#define FEC_PQ_FREE_BYTES_P 512.0
#define FEC_PQ_BLEND_LO 200u
#define FEC_PQ_BLEND_HI 1000u
#define FEC_PQ_SLICE_MIN_BYTES (64ull << 10)
#define FEC_PQ_SLICE_MAX_BYTES (1ull << 20)
#define FEC_SLOW_FRACTION 0.5

/* Rust stp.rs PqSlice: the open slice [start, end), the admission at its
 * start, the curve of the closed slices and sum of p x sources over them */
typedef struct {
    uint64_t root_packets;
    uint32_t start, end;
    fec_admission a;
    double e, p_sources;
} fec_pq_slice;

double fec_ln_det(double x);
double fec_symbol_loss(double p, size_t n);
uint32_t fec_symbol_loss_ppm(uint32_t ppm, size_t n);
void fec_adaptive_set_pieces(fec_adaptive *a, size_t pieces);
double fec_pq_curve(uint32_t k, double p, uint64_t offset, uint64_t len);
double fec_pq_blend(uint32_t k, double e, double m);
double fec_plan_mean(const fec_plan *plan);
fec_plan fec_pq_resolve(uint32_t k, double e, uint64_t d);
/* plan_with_policy_max with the pq flag: pq above FEC_PQ_FULL_SUM_K uses the
 * truncated-sum guess-and-refine search (fec_pq_reserve); pq=false is
 * fec_plan_with_max. */
bool fec_plan_with_policy_max(uint32_t k, uint32_t selector, uint64_t mix_draw, bool has_loss, double lp,
                              bool has_eps, double leps, uint32_t max_k, bool pq, fec_plan *out);
/* pq_reserve: (r, cdf(r - 1), cdf(r)) of the smallest r with 1 - cdf(r) <= target */
bool fec_pq_reserve(uint32_t k, double p, double target, uint32_t max_k, uint32_t *hi, double *dlo, double *dhi);
bool fec_pq_plan_at_unit_admission(uint32_t k, uint32_t selector, uint64_t root_draw, const fec_admission *a,
                                   uint32_t unit_offset, uint32_t unit_len, uint32_t root_total, fec_plan *out);
bool fec_pq_plan_at_unit_slices(uint32_t k, uint32_t selector, uint64_t root_draw, const fec_admission *a, double e,
                                uint32_t unit_offset, uint32_t unit_len, uint32_t root_total, fec_plan *out);
bool fec_pq_tail_plan(fec_risk *s, uint32_t k, uint32_t remaining, uint32_t selector, uint64_t mix_draw,
                      uint32_t sym_bytes, uint64_t now, fec_tail *out);
uint32_t fec_pq_slice_symbols(const fec_risk *s, uint64_t symbol_bytes);
bool fec_pq_slice_open(fec_risk *s, uint32_t k, uint64_t unit_len, uint64_t root_packets, uint64_t now,
                       fec_pq_slice *out);
void fec_pq_slice_advance(fec_pq_slice *sl, fec_risk *s, uint32_t next_id, uint32_t k, uint64_t unit_len,
                          uint32_t unit_offset, uint64_t now);
bool fec_pq_slice_settle(const fec_pq_slice *sl, uint32_t k, uint32_t selector, uint64_t root_draw,
                         uint32_t unit_offset, uint32_t unit_len, uint32_t root_total, fec_plan *out);

#endif
