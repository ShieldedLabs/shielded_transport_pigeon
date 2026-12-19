/*
 * wh3_codec.h -- Wirehair V3 codec, C port of the Rust STP top level
 * src/wirehair3.rs (descriptor, EncoderPlan/EncoderPlanJob, Encoder,
 * EncoderJob, Decoder with in-place / deferred / plan-solve paths,
 * profile WHV3K001). Bit-exact with the Rust codec. wh3.h (the STP interface) is
 * implemented on top of this in wh3.c.
 *
 * Naming: Rust X::y -> wh3c_x_y. Functions returning wh3c_err give
 * WH3C_OK (0) or an error named as Rust's Error.
 */
#ifndef CX_STP_WH3_CODEC_H
#define CX_STP_WH3_CODEC_H

#include "wh3_solver.h"

#define WH3C_DESCRIPTOR_BYTES 32u
#define WH3C_ENCODING_VERSION 1u
/* "WHV3K001", the only profile upstream accepts since 1f4e601: PRF keys from
 * m0 = profile, m1 = seed | K << 32, so the code depends on (K, seed) alone
 * and one plan per (K, seed) serves every message length and block size.
 * STANDARD_2026_12 and PQ_2026_12 are aliases of it (PQ = K001 with the
 * seed fixed per K; before the K001 update it was STP's own "WHV3PQ26"). */
#define WH3C_PROFILE_K001 0x574856334B303031ull
#define WH3C_PROFILE_STANDARD_2026_12 WH3C_PROFILE_K001
#define WH3C_PROFILE_PQ_2026_12 WH3C_PROFILE_K001
#define WH3C_PQ_SEED 0u
#define WH3C_MIN_BLOCKS 2u
#define WH3C_MAX_BLOCKS WH3_PRF_MAX_K
#define WH3C_BLOCK_ALIGN 64u
#define WH3C_MAX_BLOCK_BYTES (64u * 1024u * 1024u)
#define WH3C_DEFAULT_MAX_EXTRA_REPAIRS 16u
#define WH3C_MAX_EXTRA_REPAIRS 1024u
#define WH3C_PLAN_STEP_UNITS 70000
#define WH3C_JOB_STEP_WORDS (16u << 10)
#define WH3C_JOB_STAGE_ROWS 4096u
#define WH3C_PLAN_SOLVE_MAX_MISSING 32u
#define WH3C_JOB_EMIT_BLOCKS 1024u

typedef enum {
    WH3C_OK = 0,
    WH3C_E_INVALID_INPUT,
    WH3C_E_INVALID_SIZE,
    WH3C_E_UNSUPPORTED_VERSION,
    WH3C_E_UNSUPPORTED_PROFILE,
    WH3C_E_BUFFER_TOO_SMALL,
    WH3C_E_POOL_FULL,
    WH3C_E_DUPLICATE_CONFLICT,
    WH3C_E_BAD_SEED,
    WH3C_E_NOT_READY,
    WH3C_E_NOMEM, /* C only: an up-front allocation failed */
} wh3c_err;

typedef enum { WH3C_NEED_MORE = 0, WH3C_DECODED = 1 } wh3c_status;

const char *wh3c_err_name(wh3c_err e);
uint32_t wh3c_pq_seed(uint32_t k);

typedef struct wh3c_desc {
    uint64_t profile, message_bytes;
    uint32_t block_bytes, seed, block_count, final_block_bytes;
} wh3c_desc;

wh3c_err wh3c_desc_new(uint64_t message_bytes, uint32_t block_bytes, uint32_t seed, wh3c_desc *out);
wh3c_err wh3c_desc_new_pq(uint64_t message_bytes, uint32_t block_bytes, wh3c_desc *out);
void wh3c_desc_serialize(const wh3c_desc *d, uint8_t out[WH3C_DESCRIPTOR_BYTES]);
wh3c_err wh3c_desc_validate(const uint8_t *bytes, size_t len, wh3c_desc *out);
static inline uint32_t wh3c_desc_packet_bytes(const wh3c_desc *d, uint32_t id)
{
    return id + 1 == d->block_count ? d->final_block_bytes : d->block_bytes;
}

typedef struct wh3c_requirements {
    uint64_t arena_bytes, message_bytes;
    uint32_t block_bytes, final_block_bytes, block_count, intermediate_count;
} wh3c_requirements;

/* ---- EncoderPlan: refcounted, immutable once built (Rust Arc/Clone). */
typedef struct wh3c_plan {
    int refs;
    wh3c_desc desc;
    wh3_graph graph;
    const wh3_kernel_table *kern;
    uint8_t *coef; /* n x sym_bytes(K), NULL when solved on data */
    size_t coef_len;
    wh3_tape *tape;           /* NULL when symbolic */
    wh3_direct_form *direct;  /* NULL when symbolic */
} wh3c_plan;

wh3c_err wh3c_plan_new(const wh3c_desc *desc, wh3c_plan **out);
static inline bool wh3c_plan_is_symbolic(const wh3c_plan *p) { return p->coef_len != 0; }
wh3c_plan *wh3c_plan_ref(wh3c_plan *p);
void wh3c_plan_unref(wh3c_plan *p);
/* Heap bytes the plan holds (for cache accounting). */
size_t wh3c_plan_bytes(const wh3c_plan *p);

/* ---- EncoderPlanJob. */
typedef struct wh3c_plan_job {
    wh3c_desc desc;
    const wh3_kernel_table *kern;
    wh3_prf_pc_params pm;
    wh3_prf_keys keys;
    wh3_prf_precode pre;
    bool has_pre_job;
    wh3_prf_precode_job pre_job;
    bool has_graph;
    wh3_graph graph;
    wh3_u32v ids;
    wh3_workspace ws;
    wh3_plan_job job;
    bool done;
} wh3c_plan_job;

wh3c_err wh3c_plan_job_new(const wh3c_desc *desc, wh3c_plan_job **out);
/* One bounded step (PLAN_STEP_UNITS). Returns 0 while pending; 1 when
 * finished: *plan set (ok) or *err set. */
int wh3c_plan_job_step(wh3c_plan_job *j, wh3c_plan **plan, wh3c_err *err);
int wh3c_plan_job_run_units(wh3c_plan_job *j, int64_t *budget, wh3c_plan **plan, wh3c_err *err);
void wh3c_plan_job_free(wh3c_plan_job *j);

/* ---- Encoder over a borrowed message (kept alive by the caller). */
typedef struct wh3c_encoder {
    wh3c_desc desc;
    const uint8_t *msg;
    wh3c_plan *plan; /* one reference */
    wh3_strips d;
    uint8_t *last;
} wh3c_encoder;

wh3c_requirements wh3c_encoder_requirements(const wh3c_desc *desc);
wh3c_err wh3c_encoder_new(const wh3c_desc *desc, const uint8_t *msg, size_t len, wh3c_encoder **out);
wh3c_err wh3c_encoder_with_plan(wh3c_plan *plan, const uint8_t *msg, size_t len, wh3c_encoder **out);
wh3c_err wh3c_encoder_new_parallel(const wh3c_desc *desc, const uint8_t *msg, size_t len, const wh3_parallel_for *par,
                                   wh3c_encoder **out);
wh3c_err wh3c_encoder_with_pq_plan(wh3c_plan *plan, const wh3c_desc *desc, const uint8_t *msg, size_t len,
                                   wh3c_encoder **out);
/* Writes packet id to out; *len its length. */
wh3c_err wh3c_encoder_emit_packet_into(const wh3c_encoder *e, uint32_t id, uint8_t *out, size_t cap, size_t *len);
wh3c_err wh3c_encoder_emit_repair_into(const wh3c_encoder *e, uint32_t id, uint8_t *out, size_t cap, size_t *len);
void wh3c_encoder_free(wh3c_encoder *e);

/* ---- EncoderJob (sliced encoder setup). */
typedef enum { WH3C_JOB_PENDING = 0, WH3C_JOB_READY = 1, WH3C_JOB_FAILED = 2 } wh3c_job_state;

/* Rust crate::wirehair::EncodeBudget: at most `steps` steps and, with a
 * deadline, steps until now_ns() >= deadline_ns. */
typedef struct wh3c_budget {
    uint64_t steps;
    bool has_deadline;
    uint64_t deadline_ns;
    uint64_t (*now_ns)(void);
} wh3c_budget;
static inline wh3c_budget wh3c_budget_steps(uint64_t n) { wh3c_budget b = { n, false, 0, 0 }; return b; }
static inline wh3c_budget wh3c_budget_unlimited(void) { wh3c_budget b = { UINT64_MAX, false, 0, 0 }; return b; }
static inline wh3c_budget wh3c_budget_until(uint64_t deadline_ns, uint64_t (*now_ns)(void))
{
    wh3c_budget b = { UINT64_MAX, true, deadline_ns, now_ns };
    return b;
}
bool wh3c_budget_take(wh3c_budget *b);

typedef struct wh3c_encoder_job {
    wh3c_desc desc;
    const uint8_t *msg;
    wh3c_plan *plan; /* NULL until planned */
    wh3c_plan_job *plan_job;
    uint8_t *last;
    wh3_strips d;
    wh3_blkv scratch;
    size_t group, pos, staged;
    wh3c_job_state state;
    wh3c_err err;
    uint64_t steps;
} wh3c_encoder_job;

wh3c_err wh3c_encoder_job_new(const wh3c_desc *desc, const uint8_t *msg, size_t len, wh3c_encoder_job **out);
wh3c_err wh3c_encoder_job_with_plan(wh3c_plan *plan, const uint8_t *msg, size_t len, wh3c_encoder_job **out);
wh3c_job_state wh3c_encoder_job_run(wh3c_encoder_job *j, wh3c_budget *b);
/* Ready -> the encoder (the job is consumed and freed); else NULL. */
wh3c_encoder *wh3c_encoder_job_into_encoder(wh3c_encoder_job *j);
void wh3c_encoder_job_free(wh3c_encoder_job *j);

/* ---- Decoder. */
typedef struct wh3c_solve_job wh3c_solve_job;
typedef struct wh3c_decoder {
    wh3c_desc desc;
    wh3_graph graph;
    const wh3_kernel_table *kern;
    size_t cap;
    wh3_u32v ids;
    uint8_t *slots; /* cap * block_bytes */
    uint32_t *sys_row;
    uint32_t sys_count;
    uint32_t *rep_key, *rep_val; /* repair id -> row (open addressing) */
    size_t rep_mask;
    uint8_t *d;
    size_t d_len;
    wh3_strips strips;
    wh3_workspace ws;
    bool decoded;
    size_t sym_lanes;
    bool has_sym_emit;
    uint32_t sym_emit;
    wh3c_solve_job *job;
    size_t tried;
    bool has_pre_job;
    wh3_prf_precode_job pre_job;
    wh3_u8v row_ext;
    bool in_place;
    uint8_t out_mode;
    wh3_u32v miss;
    uint8_t *rec;
    size_t rec_len, rec_cap; /* logical length, allocated bytes */
    uint8_t *last_pad;
    size_t last_pad_len;
    bool plan_off;
    uint8_t *zero_row;
} wh3c_decoder;

wh3c_requirements wh3c_decoder_requirements(const wh3c_desc *desc, uint32_t max_extra_repairs);
wh3c_err wh3c_decoder_new(const wh3c_desc *desc, uint32_t max_extra_repairs, wh3c_decoder **out);
wh3c_err wh3c_decoder_new_deferred(const wh3c_desc *desc, uint32_t max_extra_repairs, wh3c_decoder **out);
void wh3c_decoder_free(wh3c_decoder *d);
static inline bool wh3c_decoder_is_decoded(const wh3c_decoder *d) { return d->decoded && !d->has_sym_emit; }
static inline size_t wh3c_decoder_received(const wh3c_decoder *d) { return d->ids.len; }
wh3c_err wh3c_decoder_push_packet(wh3c_decoder *d, uint32_t id, const uint8_t *data, size_t n, wh3c_status *st);
wh3c_err wh3c_decoder_push_packet_parallel(wh3c_decoder *d, uint32_t id, const uint8_t *data, size_t n,
                                           const wh3_parallel_for *par, wh3c_status *st);
wh3c_err wh3c_decoder_push_packet_deferred(wh3c_decoder *d, uint32_t id, const uint8_t *data, size_t n,
                                           wh3c_status *st);
bool wh3c_decoder_solve_pending(const wh3c_decoder *d);
wh3c_err wh3c_decoder_run_solve(wh3c_decoder *d, wh3c_budget *b, wh3c_status *st);
wh3c_err wh3c_decoder_push_in_place(wh3c_decoder *d, uint32_t id, wh3c_status *st);
wh3c_err wh3c_decoder_run_solve_in_place(wh3c_decoder *d, uint8_t *msg, size_t len, wh3c_budget *b, wh3c_status *st);
bool wh3c_decoder_solve_pending_with_plan(const wh3c_decoder *d);
wh3c_err wh3c_decoder_run_solve_with_plan(wh3c_decoder *d, const wh3c_plan *plan, wh3c_budget *b, wh3c_status *st);
wh3c_err wh3c_decoder_run_solve_in_place_with_plan(wh3c_decoder *d, const wh3c_plan *plan, uint8_t *msg, size_t len,
                                                   wh3c_budget *b, wh3c_status *st);
wh3c_err wh3c_decoder_solve_in_place(wh3c_decoder *d, uint8_t *msg, size_t len, wh3c_status *st);
wh3c_err wh3c_decoder_recover_block(const wh3c_decoder *d, uint32_t id, uint8_t *out, size_t cap);
wh3c_err wh3c_decoder_recover_into(const wh3c_decoder *d, uint8_t *out, size_t len);

#endif
