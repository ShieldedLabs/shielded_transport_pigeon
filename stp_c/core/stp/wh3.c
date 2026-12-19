/*
 * wh3.c -- Wirehair V3: the codec (C port of Rust STP src/wirehair3.rs,
 * declared in wh3_codec.h) and the STP interface wh3.h on top of it (the
 * semantics of Rust STP src/fec_pq.rs).
 */
#include "wh3_codec.h"

#include <stdio.h>

#define SYM_MAX_LANES_DEC 64u
#define SYM_MAX_WORK 48000u
#define SYM_EMIT_STEP_BYTES (1u << 20)
#define SYM_MAX_LANES_ENC 16u
#define SYM_MAX_LANES_ENC_FAST_MUL 32u
#define ZERO_ROW UINT32_MAX
#define PLAN_COPY_WORDS (1u << 16)
#define PLAN_ROWS_STEP (1u << 14)
#define OUT_D 0
#define OUT_REC 1
#define OUT_IN_PLACE 2
#define EMIT_PREFETCH 12u
#define EMIT_SRC_AHEAD 2u

static inline size_t min_sz(size_t a, size_t b) { return a < b ? a : b; }
static inline size_t max_sz(size_t a, size_t b) { return a > b ? a : b; }

static void *xcalloc(size_t n, size_t sz)
{
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p) {
        fprintf(stderr, "wh3: out of memory (%zu x %zu)\n", n, sz);
        abort();
    }
    return p;
}

const char *wh3c_err_name(wh3c_err e)
{
    switch (e) {
    case WH3C_OK: return "Ok";
    case WH3C_E_INVALID_INPUT: return "InvalidInput";
    case WH3C_E_INVALID_SIZE: return "InvalidSize";
    case WH3C_E_UNSUPPORTED_VERSION: return "UnsupportedVersion";
    case WH3C_E_UNSUPPORTED_PROFILE: return "UnsupportedProfile";
    case WH3C_E_BUFFER_TOO_SMALL: return "BufferTooSmall";
    case WH3C_E_POOL_FULL: return "PoolFull";
    case WH3C_E_DUPLICATE_CONFLICT: return "DuplicateConflict";
    case WH3C_E_BAD_SEED: return "BadSeed";
    case WH3C_E_NOT_READY: return "NotReady";
    case WH3C_E_NOMEM: return "NoMem";
    }
    return "?";
}

bool wh3c_budget_take(wh3c_budget *b)
{
    if (b->steps == 0) return false;
    if (b->has_deadline && b->now_ns() >= b->deadline_ns) {
        b->steps = 0;
        return false;
    }
    b->steps--;
    return true;
}

/* ---- Descriptor. */

uint32_t wh3c_pq_seed(uint32_t k)
{
    (void)k;
    return WH3C_PQ_SEED;
}

static wh3c_err desc_make(uint64_t profile, uint64_t message_bytes, uint32_t block_bytes, uint32_t seed,
                          wh3c_desc *out)
{
    if (block_bytes == 0 || block_bytes % WH3C_BLOCK_ALIGN != 0 || block_bytes > WH3C_MAX_BLOCK_BYTES ||
        message_bytes == 0)
        return WH3C_E_INVALID_SIZE;
    uint64_t sb = block_bytes;
    uint64_t k = (message_bytes + sb - 1) / sb;
    if (k < WH3C_MIN_BLOCKS || k > WH3C_MAX_BLOCKS || message_bytes > (uint64_t)SIZE_MAX) return WH3C_E_INVALID_SIZE;
    out->profile = profile;
    out->message_bytes = message_bytes;
    out->block_bytes = block_bytes;
    out->seed = seed;
    out->block_count = (uint32_t)k;
    out->final_block_bytes = (uint32_t)(message_bytes - (k - 1) * sb);
    return WH3C_OK;
}

wh3c_err wh3c_desc_new(uint64_t message_bytes, uint32_t block_bytes, uint32_t seed, wh3c_desc *out)
{
    return desc_make(WH3C_PROFILE_STANDARD_2026_12, message_bytes, block_bytes, seed, out);
}

wh3c_err wh3c_desc_new_pq(uint64_t message_bytes, uint32_t block_bytes, wh3c_desc *out)
{
    return desc_make(WH3C_PROFILE_PQ_2026_12, message_bytes, block_bytes, WH3C_PQ_SEED, out);
}

void wh3c_desc_serialize(const wh3c_desc *d, uint8_t o[WH3C_DESCRIPTOR_BYTES])
{
    memcpy(o, "WHV3", 4);
    for (int i = 0; i < 4; i++) o[4 + i] = (uint8_t)(WH3C_ENCODING_VERSION >> (8 * i));
    wh3_st64(o + 8, d->profile);
    wh3_st64(o + 16, d->message_bytes);
    for (int i = 0; i < 4; i++) o[24 + i] = (uint8_t)(d->block_bytes >> (8 * i));
    for (int i = 0; i < 4; i++) o[28 + i] = (uint8_t)(d->seed >> (8 * i));
}

static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

wh3c_err wh3c_desc_validate(const uint8_t *b, size_t len, wh3c_desc *out)
{
    if (len < WH3C_DESCRIPTOR_BYTES) return WH3C_E_INVALID_INPUT;
    if (memcmp(b, "WHV3", 4) != 0) return WH3C_E_INVALID_INPUT;
    if (le32(b + 4) != WH3C_ENCODING_VERSION) return WH3C_E_UNSUPPORTED_VERSION;
    uint64_t prof = wh3_ld64(b + 8);
    if (prof == WH3C_PROFILE_STANDARD_2026_12) return wh3c_desc_new(wh3_ld64(b + 16), le32(b + 24), le32(b + 28), out);
    if (prof == WH3C_PROFILE_PQ_2026_12) {
        wh3c_desc d;
        wh3c_err e = wh3c_desc_new_pq(wh3_ld64(b + 16), le32(b + 24), &d);
        if (e) return e;
        if (le32(b + 28) != d.seed) return WH3C_E_INVALID_INPUT;
        *out = d;
        return WH3C_OK;
    }
    return WH3C_E_UNSUPPORTED_PROFILE;
}

static wh3_prf_keys graph_keys(const wh3c_desc *d)
{
    if (d->profile == WH3C_PROFILE_PQ_2026_12)
        return wh3_prf_derive_prf_keys_m1(WH3C_PROFILE_PQ_2026_12, 0, d->seed, d->block_count);
    return wh3_prf_derive_prf_keys(WH3C_PROFILE_STANDARD_2026_12, d->message_bytes, d->block_bytes, d->seed,
                                   d->block_count);
}

static wh3c_err build_graph(const wh3c_desc *d, wh3_graph *g)
{
    memset(g, 0, sizeof *g);
    if (!wh3_prf_get_pc_params(d->block_count, &g->pm)) return WH3C_E_INVALID_SIZE;
    g->keys = graph_keys(d);
    int r = wh3_prf_build_precode_and_tags(&g->pm, &g->keys, &g->pre);
    if (r == WH3_PRF_STEP_OK) return WH3C_OK;
    wh3_prf_precode_free(&g->pre);
    return r == WH3_PRF_STEP_NOMEM ? WH3C_E_NOMEM : WH3C_E_BAD_SEED;
}

static wh3c_requirements requirements(const wh3c_desc *d, uint64_t extra_rows, bool include_rx)
{
    wh3_prf_pc_params pm;
    wh3_prf_get_pc_params(d->block_count, &pm);
    uint64_t n = pm.n, sb = d->block_bytes;
    uint64_t rows = d->block_count + extra_rows;
    uint64_t rx = include_rx ? rows * sb : sb;
    uint64_t graph = ((uint64_t)pm.s + 1) * 4 + n * 3 * 2 + n * 3 + 3 * (uint64_t)pm.tag_m * 16;
    uint64_t scratch = (rows + pm.s) * 32 + n * 40 + (3 * (uint64_t)pm.tag_m + 2 * (uint64_t)pm.h) * sb;
    wh3c_requirements r = { n * sb + rx + graph + scratch, d->message_bytes, d->block_bytes, d->final_block_bytes,
                            d->block_count, (uint32_t)pm.n };
    return r;
}

/* XOR of the strip-major intermediate blocks over packet id's support. */
static wh3c_err emit_from_strips(const wh3_graph *g, const wh3_strips *d, uint32_t id, uint8_t *out)
{
    uint16_t cols[WH3_PRF_MAX_SUPP_DEG];
    int deg = wh3_prf_sample_support(&g->pm, &g->keys, id, cols, 0);
    if (deg < 0) return WH3C_E_BAD_SEED;
    wh3_strips_xor_cols(d, cols, (size_t)deg, out);
    return WH3C_OK;
}

static wh3c_err emit_from_d(const wh3_graph *g, const wh3_kernel_table *k, const uint8_t *d, size_t sb, uint32_t id,
                            uint8_t *out)
{
    uint16_t cols[WH3_PRF_MAX_SUPP_DEG];
    int deg = wh3_prf_sample_support(&g->pm, &g->keys, id, cols, 0);
    if (deg < 0) return WH3C_E_BAD_SEED;
    memcpy(out, d + (size_t)cols[0] * sb, sb);
    for (int i = 1; i < deg; i++) k->xor_into(out, d + (size_t)cols[i] * sb, sb);
    return WH3C_OK;
}

static inline size_t sym_bytes(size_t lanes) { return (lanes + 7) / 8 * 64; }

typedef struct { uint8_t *data; size_t sbc; } unit_rows;
static const uint8_t *unit_row(const void *ctx, size_t i)
{
    const unit_rows *u = ctx;
    return u->data + i * u->sbc;
}
static void unit_rows_init(unit_rows *u, size_t lanes)
{
    u->sbc = sym_bytes(lanes);
    u->data = xcalloc(lanes, u->sbc);
    for (size_t j = 0; j < lanes; j++) u->data[j * u->sbc + j * 8] = 1;
}

static wh3c_err emit_from_coef(const wh3_graph *g, const wh3_kernel_table *k, const uint8_t *c, size_t sbc, size_t lanes,
                               const wh3_rows *rows, uint32_t id, uint8_t *cv, uint8_t *out, size_t sb)
{
    wh3c_err e = emit_from_d(g, k, c, sbc, id, cv);
    if (e) return e;
    memset(out, 0, sb);
    for (size_t j = 0; j < lanes; j++) {
        uint64_t w = wh3_ld64(cv + j * 8);
        if (w == 0) continue;
        if (w == 1) k->xor_into(out, rows->row(rows->ctx, j), sb);
        else k->muladd(out, rows->row(rows->ctx, j), sb, w);
    }
    return WH3C_OK;
}

/* The zero-padded final block of msg (checks its length). */
static wh3c_err last_block(const wh3c_desc *d, size_t len, const uint8_t *msg, uint8_t **out)
{
    if ((uint64_t)len != d->message_bytes) return WH3C_E_INVALID_SIZE;
    size_t sb = d->block_bytes, k = d->block_count;
    uint8_t *last = calloc(1, sb);
    if (!last) return WH3C_E_NOMEM;
    memcpy(last, msg + (k - 1) * sb, d->final_block_bytes);
    *out = last;
    return WH3C_OK;
}

typedef struct { const uint8_t *msg; size_t sb; const uint8_t *last; size_t k; } message_rows;
static const uint8_t *message_row(const void *ctx, size_t i)
{
    const message_rows *m = ctx;
    return i + 1 == m->k ? m->last : m->msg + i * m->sb;
}

/* ---- EncoderPlan. */

wh3c_plan *wh3c_plan_ref(wh3c_plan *p)
{
    __atomic_add_fetch(&p->refs, 1, __ATOMIC_RELAXED);
    return p;
}

void wh3c_plan_unref(wh3c_plan *p)
{
    if (!p || __atomic_sub_fetch(&p->refs, 1, __ATOMIC_ACQ_REL) != 0) return;
    wh3_prf_precode_free(&p->graph.pre);
    free(p->coef);
    if (p->tape) {
        wh3_tape_free(p->tape);
        free(p->tape);
    }
    if (p->direct) {
        wh3_direct_form_free(p->direct);
        free(p->direct);
    }
    free(p);
}

size_t wh3c_plan_bytes(const wh3c_plan *p)
{
    size_t b = sizeof *p + p->coef_len;
    b += (p->graph.pm.s + 1) * 4 + p->graph.pre.cols_len * 2 + p->graph.pm.n * 3 + 3 * p->graph.pm.tag_m * 16;
    if (p->tape) b += p->tape->ops.cap * 4 + p->tape->consts.cap * 8 + p->tape->row_order.cap * 4;
    if (p->direct) b += wh3_direct_form_bytes(p->direct);
    return b;
}

wh3c_err wh3c_plan_new(const wh3c_desc *desc, wh3c_plan **out)
{
    wh3c_plan_job *j;
    wh3c_err e = wh3c_plan_job_new(desc, &j);
    if (e) return e;
    for (;;) {
        int64_t budget = INT64_MAX;
        if (wh3c_plan_job_run_units(j, &budget, out, &e)) break;
    }
    wh3c_plan_job_free(j);
    return e;
}

/* ---- EncoderPlanJob. */

wh3c_err wh3c_plan_job_new(const wh3c_desc *desc, wh3c_plan_job **out)
{
    wh3_prf_pc_params pm;
    if (!wh3_prf_get_pc_params(desc->block_count, &pm)) return WH3C_E_INVALID_SIZE;
    wh3c_plan_job *j = calloc(1, sizeof *j);
    if (!j) return WH3C_E_NOMEM;
    j->desc = *desc;
    j->kern = wh3_kernels_select();
    j->pm = pm;
    j->keys = graph_keys(desc);
    wh3_prf_precode_job_init(&j->pre_job, &j->pm, &j->keys);
    j->has_pre_job = true;
    wh3_plan_job_init(&j->job);
    *out = j;
    return WH3C_OK;
}

void wh3c_plan_job_free(wh3c_plan_job *j)
{
    if (!j) return;
    if (j->has_pre_job) wh3_prf_precode_job_free(&j->pre_job);
    wh3_prf_precode_free(&j->pre);
    if (j->has_graph) wh3_prf_precode_free(&j->graph.pre);
    wh3_u32v_free(&j->ids);
    wh3_workspace_free(&j->ws);
    wh3_plan_job_free(&j->job);
    free(j);
}

/* Returns 0 pending, 1 finished (*plan or *err). */
static int plan_job_inner(wh3c_plan_job *j, int64_t *budget, wh3c_plan **plan, wh3c_err *err)
{
    const wh3c_desc *desc = &j->desc;
    size_t k = desc->block_count;
    if (j->has_pre_job) {
        int r = wh3_prf_precode_job_step(&j->pre_job, &j->pre, budget);
        if (r == WH3_PRF_STEP_MORE) return 0;
        if (r != WH3_PRF_STEP_OK) {
            *err = r == WH3_PRF_STEP_NOMEM ? WH3C_E_NOMEM : WH3C_E_BAD_SEED;
            return 1;
        }
        wh3_prf_precode_job_free(&j->pre_job);
        j->has_pre_job = false;
        j->graph.pm = j->pm;
        j->graph.keys = j->keys;
        j->graph.pre = j->pre;
        memset(&j->pre, 0, sizeof j->pre);
        j->has_graph = true;
        j->ids.len = 0;
        for (size_t i = 0; i < k; i++) wh3_u32v_push(&j->ids, (uint32_t)i);
        if (*budget <= 0) return 0;
    }
    const wh3_graph *graph = &j->graph;
    const wh3_kernel_table *kern = j->kern;
    size_t sb = desc->block_bytes;
    size_t sym_max = kern->fast_mul ? SYM_MAX_LANES_ENC_FAST_MUL : SYM_MAX_LANES_ENC;
    uint8_t *coef = NULL;
    size_t coef_len = 0;
    wh3_tape *tape = NULL;
    wh3_direct_form *direct = NULL;
    if (k <= sym_max && sym_bytes(k) < sb) {
        unit_rows unit;
        unit_rows_init(&unit, k);
        wh3_rows rows = { unit_row, &unit };
        coef_len = graph->pm.n * unit.sbc;
        coef = calloc(1, coef_len);
        if (!coef) {
            free(unit.data);
            *err = WH3C_E_NOMEM;
            return 1;
        }
        int r = wh3_solve(graph, kern, j->ids.p, j->ids.len, &rows, unit.sbc, &j->ws, coef);
        free(unit.data);
        if (r != WH3_SOLVE_OK) {
            free(coef);
            *err = WH3C_E_BAD_SEED;
            return 1;
        }
    } else {
        int r = wh3_plan_job_step(&j->job, graph, j->ids.p, j->ids.len, &j->ws, budget);
        if (r == WH3_PLAN_MORE) return 0;
        if (r != WH3_SOLVE_OK) {
            *err = WH3C_E_BAD_SEED;
            return 1;
        }
        direct = xcalloc(1, sizeof *direct);
        wh3_plan_job_take_direct_form(&j->job, &j->ws, graph->pm.n, direct);
        tape = xcalloc(1, sizeof *tape);
        *tape = j->ws.tape;
        memset(&j->ws.tape, 0, sizeof j->ws.tape);
    }
    wh3c_plan *p = calloc(1, sizeof *p);
    if (!p) {
        free(coef);
        if (tape) { wh3_tape_free(tape); free(tape); }
        if (direct) { wh3_direct_form_free(direct); free(direct); }
        *err = WH3C_E_NOMEM;
        return 1;
    }
    p->refs = 1;
    p->desc = *desc;
    p->graph = j->graph;
    memset(&j->graph, 0, sizeof j->graph);
    j->has_graph = false;
    p->kern = kern;
    p->coef = coef;
    p->coef_len = coef_len;
    p->tape = tape;
    p->direct = direct;
    *plan = p;
    *err = WH3C_OK;
    return 1;
}

int wh3c_plan_job_run_units(wh3c_plan_job *j, int64_t *budget, wh3c_plan **plan, wh3c_err *err)
{
    *plan = NULL;
    if (j->done) {
        *err = WH3C_E_INVALID_INPUT;
        return 1;
    }
    int r = plan_job_inner(j, budget, plan, err);
    if (r) j->done = true;
    return r;
}

int wh3c_plan_job_step(wh3c_plan_job *j, wh3c_plan **plan, wh3c_err *err)
{
    int64_t budget = WH3C_PLAN_STEP_UNITS;
    return wh3c_plan_job_run_units(j, &budget, plan, err);
}

/* ---- Encoder. */

wh3c_requirements wh3c_encoder_requirements(const wh3c_desc *desc) { return requirements(desc, 0, false); }

/* Takes the plan reference. */
static wh3c_err encoder_from_plan(wh3c_plan *plan, const wh3c_desc *desc, const uint8_t *msg, size_t len,
                                  const wh3_parallel_for *par, wh3c_encoder **out)
{
    uint8_t *last;
    wh3c_err e = last_block(desc, len, msg, &last);
    if (e) {
        wh3c_plan_unref(plan);
        return e;
    }
    wh3c_encoder *enc = calloc(1, sizeof *enc);
    if (!enc) {
        free(last);
        wh3c_plan_unref(plan);
        return WH3C_E_NOMEM;
    }
    enc->desc = *desc;
    enc->msg = msg;
    enc->plan = plan;
    enc->last = last;
    if (plan->tape) {
        size_t sb = desc->block_bytes;
        message_rows mr = { msg, sb, last, desc->block_count };
        wh3_rows rows = { message_row, &mr };
        wh3_exec_tape(plan->tape, plan->kern, &rows, sb, plan->graph.pm.n, &enc->d, par);
    }
    *out = enc;
    return WH3C_OK;
}

wh3c_err wh3c_encoder_new(const wh3c_desc *desc, const uint8_t *msg, size_t len, wh3c_encoder **out)
{
    return wh3c_encoder_new_parallel(desc, msg, len, NULL, out);
}

wh3c_err wh3c_encoder_new_parallel(const wh3c_desc *desc, const uint8_t *msg, size_t len, const wh3_parallel_for *par,
                                   wh3c_encoder **out)
{
    wh3c_plan *plan;
    wh3c_err e = wh3c_plan_new(desc, &plan);
    if (e) return e;
    return encoder_from_plan(plan, desc, msg, len, par, out);
}

wh3c_err wh3c_encoder_with_plan(wh3c_plan *plan, const uint8_t *msg, size_t len, wh3c_encoder **out)
{
    return encoder_from_plan(wh3c_plan_ref(plan), &plan->desc, msg, len, NULL, out);
}

wh3c_err wh3c_encoder_with_pq_plan(wh3c_plan *plan, const wh3c_desc *desc, const uint8_t *msg, size_t len,
                                   wh3c_encoder **out)
{
    if (plan->desc.profile != WH3C_PROFILE_PQ_2026_12 || desc->profile != WH3C_PROFILE_PQ_2026_12 ||
        plan->desc.block_count != desc->block_count)
        return WH3C_E_INVALID_INPUT;
    return encoder_from_plan(wh3c_plan_ref(plan), desc, msg, len, NULL, out);
}

void wh3c_encoder_free(wh3c_encoder *e)
{
    if (!e) return;
    wh3c_plan_unref(e->plan);
    wh3_strips_free(&e->d);
    free(e->last);
    free(e);
}

wh3c_err wh3c_encoder_emit_packet_into(const wh3c_encoder *e, uint32_t id, uint8_t *out, size_t cap, size_t *outlen)
{
    size_t sb = e->desc.block_bytes;
    size_t len = wh3c_desc_packet_bytes(&e->desc, id);
    if (cap < len) return WH3C_E_BUFFER_TOO_SMALL;
    if (id < e->desc.block_count) {
        memcpy(out, e->msg + (size_t)id * sb, len);
        *outlen = len;
        return WH3C_OK;
    }
    const wh3c_plan *p = e->plan;
    wh3c_err r;
    if (wh3c_plan_is_symbolic(p)) {
        size_t k = e->desc.block_count;
        message_rows mr = { e->msg, sb, e->last, k };
        wh3_rows rows = { message_row, &mr };
        uint8_t cv[SYM_MAX_LANES_DEC * 8];
        r = emit_from_coef(&p->graph, p->kern, p->coef, sym_bytes(k), k, &rows, id, cv, out, sb);
    } else {
        r = emit_from_strips(&p->graph, &e->d, id, out);
    }
    if (r) return r;
    *outlen = sb;
    return WH3C_OK;
}

wh3c_err wh3c_encoder_emit_repair_into(const wh3c_encoder *e, uint32_t id, uint8_t *out, size_t cap, size_t *len)
{
    if (id < e->desc.block_count) return WH3C_E_INVALID_INPUT;
    return wh3c_encoder_emit_packet_into(e, id, out, cap, len);
}

/* ---- EncoderJob. */

static wh3c_err encoder_job_make(const wh3c_desc *desc, const uint8_t *msg, size_t len, wh3c_plan *plan,
                                 wh3c_encoder_job **out)
{
    uint8_t *last;
    wh3c_err e = last_block(desc, len, msg, &last);
    if (e) return e;
    wh3c_encoder_job *j = calloc(1, sizeof *j);
    if (!j) {
        free(last);
        return WH3C_E_NOMEM;
    }
    j->desc = *desc;
    j->msg = msg;
    j->plan = plan ? wh3c_plan_ref(plan) : NULL;
    j->last = last;
    *out = j;
    return WH3C_OK;
}

wh3c_err wh3c_encoder_job_new(const wh3c_desc *desc, const uint8_t *msg, size_t len, wh3c_encoder_job **out)
{
    return encoder_job_make(desc, msg, len, NULL, out);
}

wh3c_err wh3c_encoder_job_with_plan(wh3c_plan *plan, const uint8_t *msg, size_t len, wh3c_encoder_job **out)
{
    return encoder_job_make(&plan->desc, msg, len, plan, out);
}

static void encoder_job_step(wh3c_encoder_job *j)
{
    if (!j->plan) {
        if (!j->plan_job) {
            wh3c_err e = wh3c_plan_job_new(&j->desc, &j->plan_job);
            if (e) {
                j->state = WH3C_JOB_FAILED;
                j->err = e;
                return;
            }
        }
        wh3c_plan *p;
        wh3c_err e;
        if (wh3c_plan_job_step(j->plan_job, &p, &e)) {
            if (e) {
                j->state = WH3C_JOB_FAILED;
                j->err = e;
            } else {
                j->plan = p;
                wh3c_plan_job_free(j->plan_job);
                j->plan_job = NULL;
            }
        }
        return;
    }
    const wh3c_plan *plan = j->plan;
    const wh3_tape *t = plan->tape;
    if (!t) {
        j->state = WH3C_JOB_READY;
        return;
    }
    size_t sb = j->desc.block_bytes;
    size_t strips = sb / WH3_STRIP;
    size_t n = plan->graph.pm.n;
    wh3_layout lay = { n, strips };
    if (!j->d.sized) {
        j->d.sized = true;
        j->d.lay = lay;
        j->d.blocks.len = 0;
        wh3_blkv_reserve(&j->d.blocks, n * strips);
        return;
    }
    size_t g = j->group;
    size_t gs = wh3_lay_group_strips(&lay, g);
    size_t d0 = wh3_lay_group_start(&lay, g), d1 = d0 + n * gs;
    if (j->d.blocks.len < d1) {
        wh3_blkv_resize(&j->d.blocks, min_sz(d1, j->d.blocks.len + WH3C_JOB_STEP_WORDS));
        return;
    }
    size_t sl = wh3_tape_stage_len(t, &lay, g), xl = wh3_tape_extra_len(t, &lay, g);
    if (j->scratch.len < sl + xl) {
        wh3_blkv_resize(&j->scratch, min_sz(sl + xl, j->scratch.len + WH3C_JOB_STEP_WORDS));
        return;
    }
    size_t k = j->desc.block_count;
    message_rows mr = { j->msg, sb, j->last, k };
    wh3_rows rows = { message_row, &mr };
    wh3_blk *stage = j->scratch.p, *x = j->scratch.p + sl;
    size_t nst = t->row_order.len;
    if (j->staged < nst) {
        size_t to = min_sz(nst, j->staged + WH3C_JOB_STAGE_ROWS);
        wh3_tape_stage_rows(t, &rows, &lay, g, stage, j->staged, to);
        j->staged = to;
        return;
    }
    size_t end = wh3_tape_advance(t, j->pos, WH3C_JOB_STEP_WORDS);
    wh3_tape_exec_group(t, plan->kern, &lay, g, stage, j->d.blocks.p + d0, x, j->pos, end);
    j->pos = end;
    if (end == wh3_tape_len(t)) {
        j->group++;
        j->pos = 0;
        j->staged = 0;
        if (j->group == wh3_lay_groups(&lay)) j->state = WH3C_JOB_READY;
    }
}

wh3c_job_state wh3c_encoder_job_run(wh3c_encoder_job *j, wh3c_budget *b)
{
    while (j->state == WH3C_JOB_PENDING && wh3c_budget_take(b)) {
        j->steps++;
        encoder_job_step(j);
    }
    return j->state;
}

wh3c_encoder *wh3c_encoder_job_into_encoder(wh3c_encoder_job *j)
{
    if (j->state != WH3C_JOB_READY) return NULL;
    wh3c_encoder *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    e->desc = j->desc;
    e->msg = j->msg;
    e->plan = j->plan;
    j->plan = NULL;
    e->d = j->d;
    memset(&j->d, 0, sizeof j->d);
    e->last = j->last;
    j->last = NULL;
    wh3c_encoder_job_free(j);
    return e;
}

void wh3c_encoder_job_free(wh3c_encoder_job *j)
{
    if (!j) return;
    if (j->plan) wh3c_plan_unref(j->plan);
    if (j->plan_job) wh3c_plan_job_free(j->plan_job);
    free(j->last);
    wh3_strips_free(&j->d);
    wh3_blkv_free(&j->scratch);
    free(j);
}

/* ---- Decoder. */

struct wh3c_solve_job {
    size_t rows;
    wh3_plan_job plan;
    bool planned;
    wh3_blkv scratch;
    size_t group, pos, staged, emitted, copied;
    uint8_t via;
    wh3_u32v reps;
    wh3_u64v missing;
    wh3_u32v upos;
    uint32_t rho0;
    wh3_u64v mat;
};

static void solve_job_free(wh3c_solve_job *j)
{
    if (!j) return;
    wh3_plan_job_free(&j->plan);
    wh3_blkv_free(&j->scratch);
    wh3_u32v_free(&j->reps);
    wh3_u64v_free(&j->missing);
    wh3_u32v_free(&j->upos);
    wh3_u64v_free(&j->mat);
    free(j);
}

static void drop_job(wh3c_decoder *d)
{
    solve_job_free(d->job);
    d->job = NULL;
}

/* Repair id -> row map (open addressing; rep_val = row + 1, 0 empty). */
static inline size_t rep_hash(uint32_t id, size_t mask) { return (size_t)((id * 0x9E3779B1u) >> 7) & mask; }
static bool rep_get(const wh3c_decoder *d, uint32_t id, uint32_t *row)
{
    for (size_t i = rep_hash(id, d->rep_mask);; i = (i + 1) & d->rep_mask) {
        if (!d->rep_val[i]) return false;
        if (d->rep_key[i] == id) {
            *row = d->rep_val[i] - 1;
            return true;
        }
    }
}
static void rep_put(wh3c_decoder *d, uint32_t id, uint32_t row)
{
    size_t i = rep_hash(id, d->rep_mask);
    while (d->rep_val[i]) i = (i + 1) & d->rep_mask;
    d->rep_key[i] = id;
    d->rep_val[i] = row + 1;
}

wh3c_requirements wh3c_decoder_requirements(const wh3c_desc *desc, uint32_t max_extra_repairs)
{
    uint32_t e = max_extra_repairs < 1 ? 1 : max_extra_repairs > WH3C_MAX_EXTRA_REPAIRS ? WH3C_MAX_EXTRA_REPAIRS : max_extra_repairs;
    return requirements(desc, e, true);
}

static wh3c_err decoder_make(const wh3c_desc *desc, uint32_t max_extra_repairs, wh3c_decoder **out)
{
    if (max_extra_repairs > WH3C_MAX_EXTRA_REPAIRS) return WH3C_E_INVALID_INPUT;
    uint32_t extra = max_extra_repairs == 0 ? WH3C_DEFAULT_MAX_EXTRA_REPAIRS : max_extra_repairs;
    size_t sb = desc->block_bytes, k = desc->block_count;
    size_t cap = k + extra;
    wh3c_decoder *d = calloc(1, sizeof *d);
    if (!d) return WH3C_E_NOMEM;
    d->desc = *desc;
    d->kern = wh3_kernels_select();
    d->cap = cap;
    d->slots = calloc(cap, sb);
    d->sys_row = calloc(k, sizeof(uint32_t));
    size_t hs = 16;
    while (hs < cap * 2) hs <<= 1; /* every row may be a repair row */
    d->rep_mask = hs - 1;
    d->rep_key = calloc(hs, sizeof(uint32_t));
    d->rep_val = calloc(hs, sizeof(uint32_t));
    if (!d->slots || !d->sys_row || !d->rep_key || !d->rep_val) {
        free(d->slots);
        free(d->sys_row);
        free(d->rep_key);
        free(d->rep_val);
        free(d);
        return WH3C_E_NOMEM;
    }
    wh3_u32v_reserve(&d->ids, cap);
    wh3_u8v_reserve(&d->row_ext, cap);
    d->out_mode = OUT_D;
    *out = d;
    return WH3C_OK;
}

wh3c_err wh3c_decoder_new(const wh3c_desc *desc, uint32_t max_extra_repairs, wh3c_decoder **out)
{
    wh3_graph g;
    wh3c_err e = build_graph(desc, &g);
    if (e) return e;
    e = decoder_make(desc, max_extra_repairs, out);
    if (e) {
        wh3_prf_precode_free(&g.pre);
        return e;
    }
    (*out)->graph = g;
    return WH3C_OK;
}

wh3c_err wh3c_decoder_new_deferred(const wh3c_desc *desc, uint32_t max_extra_repairs, wh3c_decoder **out)
{
    wh3_prf_pc_params pm;
    if (!wh3_prf_get_pc_params(desc->block_count, &pm)) return WH3C_E_INVALID_SIZE;
    wh3c_err e = decoder_make(desc, max_extra_repairs, out);
    if (e) return e;
    wh3c_decoder *d = *out;
    d->graph.pm = pm;
    d->graph.keys = graph_keys(desc);
    wh3_prf_precode_job_init(&d->pre_job, &d->graph.pm, &d->graph.keys);
    d->has_pre_job = true;
    return WH3C_OK;
}

void wh3c_decoder_free(wh3c_decoder *d)
{
    if (!d) return;
    if (d->has_pre_job) wh3_prf_precode_job_free(&d->pre_job);
    wh3_prf_precode_free(&d->graph.pre);
    drop_job(d);
    wh3_u32v_free(&d->ids);
    free(d->slots);
    free(d->sys_row);
    free(d->rep_key);
    free(d->rep_val);
    free(d->d);
    wh3_strips_free(&d->strips);
    wh3_workspace_free(&d->ws);
    wh3_u8v_free(&d->row_ext);
    wh3_u32v_free(&d->miss);
    free(d->rec);
    free(d->last_pad);
    free(d->zero_row);
    free(d);
}

/* Finishes the deferred precode graph: 1 once built, 0 not yet, <0 error. */
static int build_step(wh3c_decoder *d, int64_t *units, wh3c_err *err)
{
    if (!d->has_pre_job) return 1;
    int r = wh3_prf_precode_job_step(&d->pre_job, &d->graph.pre, units);
    if (r == WH3_PRF_STEP_MORE) return 0;
    if (r != WH3_PRF_STEP_OK) {
        *err = r == WH3_PRF_STEP_NOMEM ? WH3C_E_NOMEM : WH3C_E_BAD_SEED;
        return -1;
    }
    wh3_prf_precode_job_free(&d->pre_job);
    d->has_pre_job = false;
    return 1;
}

static inline const uint8_t *dec_row(const wh3c_decoder *d, size_t i) { return d->slots + i * d->desc.block_bytes; }

static inline bool finished(const wh3c_decoder *d) { return d->decoded && !d->has_sym_emit; }
static inline wh3c_status fin_status(const wh3c_decoder *d) { return finished(d) ? WH3C_DECODED : WH3C_NEED_MORE; }
static wh3c_err insert(wh3c_decoder *d, uint32_t id, const uint8_t *data, size_t n, bool *added);
static wh3c_err try_decode(wh3c_decoder *d, const wh3_parallel_for *par, wh3c_status *st);
static wh3c_err solve_step(wh3c_decoder *d, uint8_t *msg, size_t msg_len, const wh3c_plan *plan);

static wh3c_err push_packet_with(wh3c_decoder *d, uint32_t id, const uint8_t *data, size_t n,
                                 const wh3_parallel_for *par, wh3c_status *st)
{
    bool added;
    wh3c_err e = insert(d, id, data, n, &added);
    if (e) return e;
    if (!added) {
        *st = fin_status(d);
        return WH3C_OK;
    }
    if (d->ids.len < d->desc.block_count || d->in_place) {
        *st = WH3C_NEED_MORE;
        return WH3C_OK;
    }
    drop_job(d);
    int64_t u = INT64_MAX;
    if (build_step(d, &u, &e) < 0) return e;
    return try_decode(d, par, st);
}

wh3c_err wh3c_decoder_push_packet(wh3c_decoder *d, uint32_t id, const uint8_t *data, size_t n, wh3c_status *st)
{
    return push_packet_with(d, id, data, n, NULL, st);
}

wh3c_err wh3c_decoder_push_packet_parallel(wh3c_decoder *d, uint32_t id, const uint8_t *data, size_t n,
                                           const wh3_parallel_for *par, wh3c_status *st)
{
    return push_packet_with(d, id, data, n, par, st);
}

wh3c_err wh3c_decoder_push_packet_deferred(wh3c_decoder *d, uint32_t id, const uint8_t *data, size_t n,
                                           wh3c_status *st)
{
    bool added;
    wh3c_err e = insert(d, id, data, n, &added);
    if (e) return e;
    *st = fin_status(d);
    return WH3C_OK;
}

bool wh3c_decoder_solve_pending(const wh3c_decoder *d)
{
    return d->has_sym_emit ||
           (!d->decoded && (d->has_pre_job || d->job ||
                            (d->ids.len >= d->desc.block_count && d->ids.len > d->tried)));
}

bool wh3c_decoder_solve_pending_with_plan(const wh3c_decoder *d)
{
    return d->has_sym_emit ||
           (!d->decoded && (d->job || (d->ids.len >= d->desc.block_count && d->ids.len > d->tried)));
}

wh3c_err wh3c_decoder_run_solve(wh3c_decoder *d, wh3c_budget *b, wh3c_status *st)
{
    if (d->in_place && !d->decoded) return WH3C_E_INVALID_INPUT;
    while (wh3c_decoder_solve_pending(d) && wh3c_budget_take(b)) {
        wh3c_err e = solve_step(d, NULL, 0, NULL);
        if (e) return e;
    }
    *st = fin_status(d);
    return WH3C_OK;
}

wh3c_err wh3c_decoder_push_in_place(wh3c_decoder *d, uint32_t id, wh3c_status *st)
{
    if (id >= d->desc.block_count) return WH3C_E_INVALID_INPUT;
    if (d->decoded) {
        *st = fin_status(d);
        return WH3C_OK;
    }
    *st = WH3C_NEED_MORE;
    if (d->sys_row[id] != 0) return WH3C_OK;
    if (d->ids.len >= d->cap) return WH3C_E_POOL_FULL;
    wh3_u32v_push(&d->ids, id);
    wh3_u8v_push(&d->row_ext, 1);
    d->sys_row[id] = (uint32_t)d->ids.len;
    d->sys_count++;
    d->in_place = true;
    return WH3C_OK;
}

wh3c_err wh3c_decoder_run_solve_in_place(wh3c_decoder *d, uint8_t *msg, size_t len, wh3c_budget *b, wh3c_status *st)
{
    if ((uint64_t)len != d->desc.message_bytes) return WH3C_E_INVALID_SIZE;
    while (wh3c_decoder_solve_pending(d) && wh3c_budget_take(b)) {
        wh3c_err e = solve_step(d, msg, len, NULL);
        if (e) return e;
    }
    *st = fin_status(d);
    return WH3C_OK;
}

wh3c_err wh3c_decoder_run_solve_with_plan(wh3c_decoder *d, const wh3c_plan *plan, wh3c_budget *b, wh3c_status *st)
{
    if (d->in_place && !d->decoded) return WH3C_E_INVALID_INPUT;
    while (wh3c_decoder_solve_pending_with_plan(d) && wh3c_budget_take(b)) {
        wh3c_err e = solve_step(d, NULL, 0, plan);
        if (e) return e;
    }
    *st = fin_status(d);
    return WH3C_OK;
}

wh3c_err wh3c_decoder_run_solve_in_place_with_plan(wh3c_decoder *d, const wh3c_plan *plan, uint8_t *msg, size_t len,
                                                   wh3c_budget *b, wh3c_status *st)
{
    if ((uint64_t)len != d->desc.message_bytes) return WH3C_E_INVALID_SIZE;
    while (wh3c_decoder_solve_pending_with_plan(d) && wh3c_budget_take(b)) {
        wh3c_err e = solve_step(d, msg, len, plan);
        if (e) return e;
    }
    *st = fin_status(d);
    return WH3C_OK;
}

wh3c_err wh3c_decoder_solve_in_place(wh3c_decoder *d, uint8_t *msg, size_t len, wh3c_status *st)
{
    if ((uint64_t)len != d->desc.message_bytes) return WH3C_E_INVALID_SIZE;
    wh3c_err e;
    if (finished(d)) {
        *st = WH3C_DECODED;
        return WH3C_OK;
    }
    if (!d->has_sym_emit) {
        if (d->ids.len < d->desc.block_count) {
            *st = WH3C_NEED_MORE;
            return WH3C_OK;
        }
        drop_job(d);
        int64_t u = INT64_MAX;
        if (build_step(d, &u, &e) < 0) return e;
        if ((e = solve_step(d, msg, len, NULL))) return e;
    }
    while (d->job || d->has_sym_emit)
        if ((e = solve_step(d, msg, len, NULL))) return e;
    *st = fin_status(d);
    return WH3C_OK;
}

/* The row source of a solve: msg is the in-place message buffer, if any. */
typedef struct {
    const uint8_t *slots;
    size_t sb;
    const uint32_t *ids;
    const uint8_t *ext;
    const uint8_t *msg;
    const uint8_t *last;
    size_t whole;
    const uint8_t *zero;
} mixed_rows;

static const uint8_t *mixed_row(const void *ctx, size_t i)
{
    const mixed_rows *m = ctx;
    if (i == ZERO_ROW) return m->zero;
    if (!m->ext[i]) return m->slots + i * m->sb;
    size_t id = m->ids[i];
    return id < m->whole ? m->msg + id * m->sb : m->last;
}

static mixed_rows make_mixed(const wh3c_decoder *d, const uint8_t *msg, size_t msg_len)
{
    size_t sb = d->desc.block_bytes;
    mixed_rows m = { d->slots, sb, d->ids.p, d->row_ext.p, msg, d->last_pad, msg ? msg_len / sb : 0, d->zero_row };
    return m;
}

static void pad_last(wh3c_decoder *d, const uint8_t *msg)
{
    size_t sb = d->desc.block_bytes, k = d->desc.block_count, len = d->desc.final_block_bytes;
    uint32_t r1 = d->sys_row[k - 1];
    bool ext = r1 != 0 && d->row_ext.p[r1 - 1];
    if (ext && len < sb) {
        if (d->last_pad_len < sb) {
            free(d->last_pad);
            d->last_pad = xcalloc(1, sb);
            d->last_pad_len = sb;
        }
        memcpy(d->last_pad, msg + (k - 1) * sb, len);
        memset(d->last_pad + len, 0, sb - len);
    }
}

static wh3c_err sym_emit_step(wh3c_decoder *d, uint8_t *msg, size_t msg_len)
{
    size_t sb = d->desc.block_bytes;
    if (!d->has_sym_emit) return WH3C_OK;
    uint32_t from = d->sym_emit;
    uint8_t *tmp = xcalloc(1, sb);
    uint8_t cv[SYM_MAX_LANES_DEC * 8];
    size_t sbc = sym_bytes(d->sym_lanes);
    size_t room = SYM_EMIT_STEP_BYTES;
    for (uint32_t id = from; id < d->desc.block_count; id++) {
        if (room == 0) {
            d->sym_emit = id;
            free(tmp);
            return WH3C_OK;
        }
        size_t len = wh3c_desc_packet_bytes(&d->desc, id);
        size_t home = (size_t)id * sb;
        uint32_t r1 = d->sys_row[id];
        if (r1 != 0) {
            if (!d->row_ext.p[r1 - 1]) memcpy(msg + home, dec_row(d, r1 - 1), len);
        } else {
            mixed_rows m = make_mixed(d, msg, msg_len);
            wh3_rows rows = { mixed_row, &m };
            wh3c_err e = emit_from_coef(&d->graph, d->kern, d->d, sbc, d->sym_lanes, &rows, id, cv, tmp, sb);
            if (e) {
                free(tmp);
                return e;
            }
            memcpy(msg + home, tmp, len);
            size_t c = d->sym_lanes * sb;
            room = room > c ? room - c : 0;
        }
    }
    free(tmp);
    d->has_sym_emit = false;
    d->out_mode = OUT_IN_PLACE;
    return WH3C_OK;
}

/* The plan of the solve in progress is made: sets up its data steps. */
static void begin_data(wh3c_decoder *d, const uint8_t *msg)
{
    size_t sb = d->desc.block_bytes, n = d->graph.pm.n, nmiss = d->miss.len;
    wh3_layout lay = { n, sb / WH3_STRIP };
    d->strips.sized = true;
    d->strips.lay = lay;
    d->strips.blocks.len = 0;
    wh3_blkv_reserve(&d->strips.blocks, n * wh3_lay_group(&lay));
    d->rec_len = 0;
    if (msg) {
        pad_last(d, msg);
    } else if (d->rec_cap < nmiss * sb) {
        /* Fresh zeroed memory comes lazily from the OS; a reused buffer is
         * cleared in bounded slices by the data steps. */
        free(d->rec);
        d->rec = xcalloc(nmiss ? nmiss : 1, sb);
        d->rec_cap = d->rec_len = nmiss * sb;
    }
    wh3c_solve_job *job = d->job;
    job->planned = true;
    job->group = job->pos = job->staged = job->emitted = 0;
    if (nmiss == 0) job->group = wh3_lay_groups(&lay);
}

static bool plan_solve_pays(size_t l, size_t groups, size_t k)
{
    return l >= 1 && l <= WH3C_PLAN_SOLVE_MAX_MISSING && l * l * groups <= 4 * k;
}

static bool desc_eq(const wh3c_desc *a, const wh3c_desc *b)
{
    return a->profile == b->profile && a->message_bytes == b->message_bytes && a->block_bytes == b->block_bytes &&
           a->seed == b->seed && a->block_count == b->block_count && a->final_block_bytes == b->final_block_bytes;
}

/* Starts a solve from encoder plan p over the first rows rows if it applies. */
static bool start_planned(wh3c_decoder *d, const wh3c_plan *p, size_t rows)
{
    uint32_t k = d->desc.block_count;
    bool pq = p->desc.profile == WH3C_PROFILE_PQ_2026_12 && d->desc.profile == WH3C_PROFILE_PQ_2026_12 &&
              p->desc.block_count == k && p->desc.seed == d->desc.seed;
    if (d->plan_off || !(pq || desc_eq(&p->desc, &d->desc)) || !p->direct || !p->tape) return false;
    size_t l = 0;
    for (size_t i = 0; i < k && l < WH3C_PLAN_SOLVE_MAX_MISSING + 1; i++) l += d->sys_row[i] == 0;
    size_t sb = d->desc.block_bytes;
    wh3_layout lay = { d->graph.pm.n, sb / WH3_STRIP };
    if (!plan_solve_pays(l, wh3_lay_groups(&lay), k)) return false;
    wh3c_solve_job *job = calloc(1, sizeof *job);
    if (!job) return false;
    for (uint32_t r = 0; r < rows && job->reps.len < l; r++)
        if (d->ids.p[r] >= k) wh3_u32v_push(&job->reps, r);
    if (job->reps.len < l) {
        solve_job_free(job);
        return false;
    }
    d->miss.len = 0;
    for (uint32_t i = 0; i < k; i++)
        if (d->sys_row[i] == 0) wh3_u32v_push(&d->miss, i);
    wh3_u64v_assign0(&job->missing, (k + 63) / 64);
    for (size_t t = 0; t < d->miss.len; t++) {
        uint32_t i = d->miss.p[t];
        job->missing.p[i / 64] |= (uint64_t)1 << (i % 64);
    }
    if (!d->zero_row) d->zero_row = xcalloc(1, sb);
    job->rows = rows;
    wh3_plan_job_with_outputs(&job->plan, NULL, 0);
    job->via = 1;
    drop_job(d);
    d->job = job;
    return true;
}

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

static bool planned_step(wh3c_decoder *d, const wh3c_plan *p, const uint8_t *msg)
{
    const wh3_tape *pt = p->tape;
    const wh3_direct_form *df = p->direct;
    if (!pt || !df) return false;
    wh3c_solve_job *job = d->job;
    size_t l = d->miss.len;
    size_t n = d->graph.pm.n;
    size_t sd = p->graph.pm.rule.max_supp_deg;
    wh3_tape *t = &d->ws.tape;
    switch (job->via) {
    case 1: {
        if (job->pos == 0) {
            wh3_tape_begin_copy(t, pt, 0);
            job->pos = 1;
        }
        size_t to = min_sz(pt->p2_start, wh3_tape_len(t) + PLAN_COPY_WORDS);
        wh3_tape_copy_ops(t, pt, to);
        if (to == pt->p2_start) {
            wh3_u32v_resize(&job->upos, l);
            for (size_t u = 0; u < l; u++) job->upos.p[u] = UINT32_MAX;
            job->via = 2;
            job->pos = 0;
        }
        break;
    }
    case 2: {
        size_t to = min_sz(pt->row_order.len, job->pos + PLAN_ROWS_STEP);
        for (size_t pos = job->pos; pos < to; pos++) {
            uint32_t i = pt->row_order.p[pos];
            if (job->missing.p[i / 64] >> (i % 64) & 1) {
                uint32_t *hit = bsearch(&i, d->miss.p, d->miss.len, sizeof(uint32_t), cmp_u32);
                if (!hit) return false;
                job->upos.p[hit - d->miss.p] = (uint32_t)pos;
                wh3_u32v_push(&t->row_order, ZERO_ROW);
            } else {
                wh3_u32v_push(&t->row_order, d->sys_row[i] - 1);
            }
        }
        job->pos = to;
        if (to == pt->row_order.len) {
            job->via = 3;
            job->pos = 0;
        }
        break;
    }
    case 3: {
        for (size_t u = 0; u < l; u++)
            if (job->upos.p[u] == UINT32_MAX) return false;
        uint32_t base = (uint32_t)t->row_order.len;
        wh3_u32v_extend(&t->row_order, job->reps.p, job->reps.len);
        t->nrows = t->row_order.len;
        uint32_t *ids = xcalloc(l, sizeof(uint32_t));
        for (size_t r = 0; r < l; r++) ids[r] = d->ids.p[job->reps.p[r]];
        uint16_t *cols = xcalloc(l * sd, sizeof(uint16_t));
        bool ok = wh3_prf_sample_support_batch(&p->graph.pm, &p->graph.keys, ids, 0, l, cols);
        free(ids);
        if (!ok) {
            free(cols);
            return false;
        }
        job->rho0 = wh3_tape_alloc(t, l);
        wh3_u64v mask = { 0 };
        for (size_t r = 0; r < l; r++) {
            size_t at = wh3_tape_begin(t, false, job->rho0 + (uint32_t)r);
            wh3_tape_push_src(t, WH3_SRC | (base + (uint32_t)r));
            wh3_direct_form_push_sum(df, t, cols + r * sd, sd, &mask);
            wh3_tape_end_srcs(t, at);
        }
        wh3_u64v_free(&mask);
        free(cols);
        wh3_u64v_assign0(&job->mat, l * l);
        job->via = 4;
        job->group = job->pos = job->staged = 0;
        break;
    }
    case 4: {
        wh3_layout lay = { n, (l + 7) / 8 };
        size_t g = job->group;
        size_t gs = wh3_lay_group_strips(&lay, g);
        size_t chunk = n * wh3_lay_group(&lay);
        if (d->strips.blocks.len < chunk) {
            wh3_blkv_resize(&d->strips.blocks, min_sz(chunk, d->strips.blocks.len + WH3C_JOB_STEP_WORDS));
            return true;
        }
        size_t need = wh3_tape_stage_len(t, &lay, 0) + wh3_tape_extra_len(t, &lay, 0);
        if (job->scratch.len < need) {
            wh3_blkv_resize(&job->scratch, min_sz(need, job->scratch.len + WH3C_JOB_STEP_WORDS));
            return true;
        }
        size_t sl = wh3_tape_stage_len(t, &lay, g);
        wh3_blk *stage = job->scratch.p, *x = job->scratch.p + sl;
        size_t first = g * wh3_lay_group(&lay) * 8;
        size_t uend = min_sz(l, first + gs * 8);
        if (job->staged == 0) {
            for (size_t u = first; u < uend; u++) stage[(size_t)job->upos.p[u] * gs + (u - first) / 8][u % 8] = 1;
            job->staged = 1;
        }
        if (job->pos < wh3_tape_len(t)) {
            size_t end = wh3_tape_advance(t, job->pos, WH3C_JOB_STEP_WORDS);
            wh3_tape_exec_group(t, d->kern, &lay, g, stage, d->strips.blocks.p, x, job->pos, end);
            job->pos = end;
            return true;
        }
        for (size_t r = 0; r < l; r++) {
            size_t s = (job->rho0 - t->ndata + r) * gs;
            for (size_t u = first; u < uend; u++) job->mat.p[r * l + u] = x[s + (u - first) / 8][u % 8];
        }
        for (size_t u = first; u < uend; u++) stage[(size_t)job->upos.p[u] * gs + (u - first) / 8][u % 8] = 0;
        job->group = g + 1;
        job->pos = job->staged = 0;
        if (job->group == wh3_lay_groups(&lay)) job->via = 5;
        break;
    }
    default: {
        size_t w = (2 * l * 8 + WH3_STRIP - 1) / WH3_STRIP * WH3_STRIP;
        uint8_t *a = xcalloc(l, w);
        uint8_t *piv = xcalloc(1, w);
        for (size_t r = 0; r < l; r++) {
            for (size_t c = 0; c < l; c++) wh3_st64(a + r * w + c * 8, job->mat.p[r * l + c]);
            a[r * w + (l + r) * 8] = 1;
        }
#define LANE(buf, r, c) wh3_ld64((buf) + (r) * w + (c) * 8)
        for (size_t c = 0; c < l; c++) {
            size_t pr = c;
            while (pr < l && LANE(a, pr, c) == 0) pr++;
            if (pr == l) {
                free(a);
                free(piv);
                return false;
            }
            memcpy(piv, a + pr * w, w);
            memmove(a + pr * w, a + c * w, w);
            uint64_t inv = wh3_kernels_gf64_inv(LANE(piv, 0, c));
            d->kern->mul_in_place(piv, w, inv);
            memcpy(a + c * w, piv, w);
            for (size_t r = 0; r < l; r++) {
                if (r == c) continue;
                uint64_t f = LANE(a, r, c);
                if (f) d->kern->muladd(a + r * w, piv, w, f);
            }
        }
        for (size_t u = 0; u < l; u++)
            for (size_t r = 0; r < l; r++) job->mat.p[u * l + r] = LANE(a, u, l + r);
#undef LANE
        free(a);
        free(piv);
        begin_data(d, msg);
    }
    }
    return true;
}

static bool sym_solve(const wh3c_decoder *d, size_t lanes)
{
    size_t sb = d->desc.block_bytes;
    if (!(lanes <= SYM_MAX_LANES_DEC && sym_bytes(lanes) < sb)) return false;
    size_t miss = 0;
    for (size_t i = 0; i < d->desc.block_count; i++) miss += d->sys_row[i] == 0;
    return miss * lanes * lanes <= SYM_MAX_WORK;
}

static wh3c_err solve_step(wh3c_decoder *d, uint8_t *msg, size_t msg_len, const wh3c_plan *plan)
{
    if (d->has_sym_emit) {
        if (!msg) return WH3C_E_INVALID_INPUT;
        return sym_emit_step(d, msg, msg_len);
    }
    size_t sb = d->desc.block_bytes, k = d->desc.block_count;
    uint8_t via = d->job ? d->job->via : 0;
    wh3c_err e = WH3C_OK;
    if (via != 0 && !d->job->planned) {
        if (!(plan && planned_step(d, plan, msg))) {
            drop_job(d);
            d->plan_off = true;
        }
        return WH3C_OK;
    }
    if (!d->job && plan) {
        size_t lanes = d->ids.len;
        if (lanes >= k && !sym_solve(d, lanes) && start_planned(d, plan, lanes)) return WH3C_OK;
    }
    if (d->has_pre_job && via == 0) {
        int64_t u = WH3C_PLAN_STEP_UNITS;
        if (build_step(d, &u, &e) < 0) return e;
        return WH3C_OK;
    }
    if (!d->job) {
        size_t lanes = d->ids.len;
        if (sym_solve(d, lanes)) {
            d->tried = lanes;
            wh3c_status st;
            if ((e = try_decode(d, NULL, &st))) return e;
            if (d->decoded && msg) {
                pad_last(d, msg);
                d->has_sym_emit = true;
                d->sym_emit = 0;
            }
            return WH3C_OK;
        }
        d->miss.len = 0;
        for (uint32_t i = 0; i < k; i++)
            if (d->sys_row[i] == 0) wh3_u32v_push(&d->miss, i);
        wh3c_solve_job *job = calloc(1, sizeof *job);
        if (!job) return WH3C_E_NOMEM;
        job->rows = lanes;
        wh3_plan_job_with_outputs(&job->plan, d->miss.p, d->miss.len);
        d->job = job;
        return WH3C_OK;
    }
    size_t n = d->graph.pm.n, nmiss = d->miss.len;
    wh3c_solve_job *job = d->job;
    if (!job->planned) {
        int64_t units = WH3C_PLAN_STEP_UNITS;
        int r = wh3_plan_job_step(&job->plan, &d->graph, d->ids.p, job->rows, &d->ws, &units);
        if (r == WH3_PLAN_MORE) return WH3C_OK;
        if (r == WH3_SOLVE_OK) {
            begin_data(d, msg);
            return WH3C_OK;
        }
        d->tried = job->rows;
        drop_job(d);
        return r == WH3_SOLVE_BAD_SEED ? WH3C_E_BAD_SEED : WH3C_OK;
    }
    wh3_layout lay = d->strips.lay;
    if (job->group == wh3_lay_groups(&lay)) {
        if (msg) {
            size_t room = WH3C_JOB_STEP_WORDS * WH3_STRIP / 2;
            while (job->copied < job->rows && room > 0) {
                size_t r = job->copied++;
                uint32_t id = d->ids.p[r];
                if (!d->row_ext.p[r] && id < k) {
                    size_t len = wh3c_desc_packet_bytes(&d->desc, id);
                    memcpy(msg + (size_t)id * sb, d->slots + r * sb, len);
                    room = room > len ? room - len : 0;
                }
            }
            if (job->copied < job->rows) return WH3C_OK;
        }
        d->out_mode = msg ? OUT_IN_PLACE : OUT_REC;
        drop_job(d);
        d->sym_lanes = 0;
        d->decoded = true;
        return WH3C_OK;
    }
    const wh3_tape *t = &d->ws.tape;
    size_t g = job->group;
    size_t gs = wh3_lay_group_strips(&lay, g);
    size_t chunk = n * wh3_lay_group(&lay);
    if (d->strips.blocks.len < chunk) {
        wh3_blkv_resize(&d->strips.blocks, min_sz(chunk, d->strips.blocks.len + WH3C_JOB_STEP_WORDS));
        return WH3C_OK;
    }
    if (!msg && d->rec_len < nmiss * sb) {
        size_t to = min_sz(nmiss * sb, d->rec_len + WH3C_JOB_STEP_WORDS * WH3_STRIP);
        memset(d->rec + d->rec_len, 0, to - d->rec_len);
        d->rec_len = to;
        return WH3C_OK;
    }
    size_t sl = wh3_tape_stage_len(t, &lay, g), xl = wh3_tape_extra_len(t, &lay, g);
    if (job->scratch.len < sl + xl) {
        wh3_blkv_resize(&job->scratch, min_sz(sl + xl, job->scratch.len + WH3C_JOB_STEP_WORDS));
        return WH3C_OK;
    }
    wh3_blk *stage = job->scratch.p, *x = job->scratch.p + sl;
    size_t nst = t->row_order.len;
    if (job->staged < nst) {
        size_t to = min_sz(nst, job->staged + WH3C_JOB_STAGE_ROWS);
        mixed_rows m = make_mixed(d, msg, msg_len);
        wh3_rows rows = { mixed_row, &m };
        wh3_tape_stage_rows(t, &rows, &lay, g, stage, job->staged, to);
        job->staged = to;
        return WH3C_OK;
    }
    wh3_blk *dd = d->strips.blocks.p;
    if (job->pos < wh3_tape_len(t)) {
        size_t end = wh3_tape_advance(t, job->pos, WH3C_JOB_STEP_WORDS);
        wh3_tape_exec_group(t, d->kern, &lay, g, stage, dd, x, job->pos, end);
        job->pos = end;
        return WH3C_OK;
    }
    if (job->emitted < nmiss) {
        size_t to = min_sz(nmiss, job->emitted + WH3C_JOB_EMIT_BLOCKS);
        size_t off = g * wh3_lay_group(&lay) * WH3_STRIP;
        size_t sd = d->graph.pm.rule.max_supp_deg;
        size_t gb = gs * WH3_STRIP;
        uint8_t rho[WH3C_PLAN_SOLVE_MAX_MISSING * WH3_GROUP_MAX * WH3_STRIP];
        if (job->via != 0) {
            for (size_t r = 0; r < nmiss; r++) {
                size_t s = (job->rho0 - t->ndata + r) * gs;
                wh3_tape_put_blocks(rho + r * gb, gb, x + s);
            }
        }
        for (size_t i = job->emitted; i < to; i++) {
            if (i + EMIT_PREFETCH < nmiss) {
                uint32_t ahead = d->miss.p[i + EMIT_PREFETCH];
                const uint8_t *at = msg ? msg + (size_t)ahead * sb + off : d->rec + (i + EMIT_PREFETCH) * sb + off;
                for (size_t j = 0; j < gs; j++) wh3_kernels_prefetch(at + j * WH3_STRIP);
            }
            uint32_t id = d->miss.p[i];
            size_t plen = wh3c_desc_packet_bytes(&d->desc, id);
            if (off >= plen) continue;
            size_t len = min_sz(gs * WH3_STRIP, plen - off);
            uint8_t *dst = msg ? msg + (size_t)id * sb + off : d->rec + i * sb + off;
            if (job->via != 0) {
                uint8_t acc[WH3_GROUP_MAX * WH3_STRIP];
                memset(acc, 0, sizeof acc);
                for (size_t r = 0; r < nmiss; r++) d->kern->muladd(acc, rho + r * gb, gb, job->mat.p[i * nmiss + r]);
                memcpy(dst, acc, len);
            } else if (t->nout != 0) {
                size_t s = (t->out0 - t->ndata + i) * gs;
                wh3_tape_put_blocks(dst, len, x + s);
            } else {
                wh3_blk acc[WH3_GROUP_MAX];
                if ((i + EMIT_SRC_AHEAD + 1) * sd <= d->ws.out_cols.len) {
                    const uint16_t *cs = d->ws.out_cols.p + (i + EMIT_SRC_AHEAD) * sd;
                    for (size_t c = 0; c < sd; c++) {
                        if (cs[c] != WH3_PRF_SENTINEL16) {
                            const uint8_t *at = (const uint8_t *)(dd + (size_t)cs[c] * gs);
                            wh3_kernels_prefetch(at);
                            if (gs > 2) wh3_kernels_prefetch(at + 2 * WH3_STRIP);
                        }
                    }
                }
                wh3_tape_sum_cols(dd, gs, d->ws.out_cols.p + i * sd, sd, acc);
                wh3_tape_put_blocks(dst, len, acc);
            }
        }
        job->emitted = to;
        if (to < nmiss) return WH3C_OK;
    }
    job->group++;
    job->pos = 0;
    job->staged = 0;
    job->emitted = 0;
    return WH3C_OK;
}

static const uint8_t *recovered(const wh3c_decoder *d, uint32_t id)
{
    const uint32_t *hit = bsearch(&id, d->miss.p, d->miss.len, sizeof(uint32_t), cmp_u32);
    if (!hit) abort(); /* "missing block" */
    return d->rec + (size_t)(hit - d->miss.p) * d->desc.block_bytes;
}

typedef struct { const uint8_t *data; size_t sb; } slot_rows;
static const uint8_t *slot_row(const void *ctx, size_t i)
{
    const slot_rows *s = ctx;
    return s->data + i * s->sb;
}

/* Forms block id (sb bytes) from the solved intermediates. */
static wh3c_err emit_decoded(const wh3c_decoder *d, uint32_t id, uint8_t *out)
{
    size_t sb = d->desc.block_bytes;
    if (d->sym_lanes == 0) return emit_from_strips(&d->graph, &d->strips, id, out);
    slot_rows sr = { d->slots, sb };
    wh3_rows rows = { slot_row, &sr };
    uint8_t cv[SYM_MAX_LANES_DEC * 8];
    return emit_from_coef(&d->graph, d->kern, d->d, sym_bytes(d->sym_lanes), d->sym_lanes, &rows, id, cv, out, sb);
}

wh3c_err wh3c_decoder_recover_block(const wh3c_decoder *d, uint32_t id, uint8_t *out, size_t cap)
{
    if (!d->decoded) return WH3C_E_NOT_READY;
    if (id >= d->desc.block_count) return WH3C_E_INVALID_INPUT;
    size_t sb = d->desc.block_bytes, len = wh3c_desc_packet_bytes(&d->desc, id);
    if (cap < len) return WH3C_E_BUFFER_TOO_SMALL;
    if (d->out_mode == OUT_IN_PLACE) return WH3C_E_NOT_READY;
    uint32_t r1 = d->sys_row[id];
    if (r1) {
        memcpy(out, dec_row(d, r1 - 1), len);
    } else if (d->out_mode == OUT_REC) {
        memcpy(out, recovered(d, id), len);
    } else if (cap >= sb) {
        return emit_decoded(d, id, out);
    } else {
        uint8_t *tmp = xcalloc(1, sb);
        wh3c_err e = emit_decoded(d, id, tmp);
        if (!e) memcpy(out, tmp, len);
        free(tmp);
        return e;
    }
    return WH3C_OK;
}

/* Stores packet id: *added when it is a new row; false for a consistent
 * duplicate or any packet after decoding. */
static wh3c_err insert(wh3c_decoder *d, uint32_t id, const uint8_t *data, size_t n, bool *added)
{
    *added = false;
    size_t len = wh3c_desc_packet_bytes(&d->desc, id);
    if (n != len) return WH3C_E_INVALID_SIZE;
    size_t sb = d->desc.block_bytes;
    uint32_t k = d->desc.block_count;
    if (d->decoded) {
        if (id < k && d->out_mode == OUT_D) {
            uint8_t *tmp = xcalloc(1, sb);
            wh3c_err e = emit_decoded(d, id, tmp);
            if (!e && memcmp(tmp, data, len) != 0) e = WH3C_E_DUPLICATE_CONFLICT;
            free(tmp);
            return e;
        }
        if (id < k && d->out_mode == OUT_REC) {
            uint32_t r1 = d->sys_row[id];
            const uint8_t *have = r1 ? dec_row(d, r1 - 1) : recovered(d, id);
            return memcmp(have, data, len) == 0 ? WH3C_OK : WH3C_E_DUPLICATE_CONFLICT;
        }
        return WH3C_OK;
    }
    bool has_prev;
    uint32_t r = 0;
    if (id < k) {
        has_prev = d->sys_row[id] != 0;
        r = d->sys_row[id] - 1;
    } else {
        has_prev = rep_get(d, id, &r);
    }
    if (has_prev) {
        if (d->row_ext.p[r]) return WH3C_OK;
        return memcmp(dec_row(d, r), data, len) == 0 ? WH3C_OK : WH3C_E_DUPLICATE_CONFLICT;
    }
    if (d->ids.len >= d->cap) return WH3C_E_POOL_FULL;
    size_t row = d->ids.len;
    wh3_u32v_push(&d->ids, id);
    wh3_u8v_push(&d->row_ext, 0);
    uint8_t *slot = d->slots + row * sb;
    memcpy(slot, data, len);
    memset(slot + len, 0, sb - len);
    if (id < k) {
        d->sys_row[id] = (uint32_t)row + 1;
        d->sys_count++;
    } else {
        rep_put(d, id, (uint32_t)row);
    }
    *added = true;
    return WH3C_OK;
}

static wh3c_err try_decode(wh3c_decoder *d, const wh3_parallel_for *par, wh3c_status *st)
{
    size_t sb = d->desc.block_bytes;
    size_t lanes = d->ids.len;
    bool sym = sym_solve(d, lanes);
    wh3c_err e;
    if (!sym && !par) {
        drop_job(d);
        if ((e = solve_step(d, NULL, 0, NULL))) return e;
        while (d->job)
            if ((e = solve_step(d, NULL, 0, NULL))) return e;
        *st = fin_status(d);
        return WH3C_OK;
    }
    size_t n = d->graph.pm.n;
    int r;
    if (sym) {
        unit_rows unit;
        unit_rows_init(&unit, lanes);
        wh3_rows rows = { unit_row, &unit };
        if (d->d_len < n * unit.sbc) {
            uint8_t *nd = realloc(d->d, n * unit.sbc);
            if (!nd) {
                free(unit.data);
                return WH3C_E_NOMEM;
            }
            memset(nd + d->d_len, 0, n * unit.sbc - d->d_len);
            d->d = nd;
            d->d_len = n * unit.sbc;
        }
        r = wh3_solve(&d->graph, d->kern, d->ids.p, d->ids.len, &rows, unit.sbc, &d->ws, d->d);
        free(unit.data);
    } else {
        r = wh3_plan(&d->graph, d->ids.p, d->ids.len, &d->ws);
        if (r == WH3_SOLVE_OK) {
            slot_rows sr = { d->slots, sb };
            wh3_rows rows = { slot_row, &sr };
            wh3_exec_tape(&d->ws.tape, d->kern, &rows, sb, n, &d->strips, par);
        }
    }
    if (r == WH3_SOLVE_OK) {
        d->sym_lanes = sym ? lanes : 0;
        d->out_mode = OUT_D;
        d->decoded = true;
        *st = WH3C_DECODED;
        return WH3C_OK;
    }
    if (r == WH3_SOLVE_BAD_SEED) return WH3C_E_BAD_SEED;
    *st = WH3C_NEED_MORE;
    return WH3C_OK;
}

wh3c_err wh3c_decoder_recover_into(const wh3c_decoder *d, uint8_t *out, size_t outlen)
{
    if (!d->decoded) return WH3C_E_NOT_READY;
    size_t total = (size_t)d->desc.message_bytes;
    if (outlen < total) return WH3C_E_BUFFER_TOO_SMALL;
    if (d->out_mode == OUT_IN_PLACE) return WH3C_E_NOT_READY;
    size_t sb = d->desc.block_bytes, k = d->desc.block_count;
    uint8_t *tmp = NULL;
    wh3c_err e = WH3C_OK;
    for (size_t i = 0; i < k && !e; i++) {
        size_t len = wh3c_desc_packet_bytes(&d->desc, (uint32_t)i);
        uint8_t *dst = out + i * sb;
        uint32_t r1 = d->sys_row[i];
        if (r1) {
            memcpy(dst, dec_row(d, r1 - 1), len);
        } else if (d->out_mode == OUT_REC) {
            memcpy(dst, recovered(d, (uint32_t)i), len);
        } else if (i + 1 < k) {
            e = emit_decoded(d, (uint32_t)i, dst);
        } else {
            if (!tmp) tmp = xcalloc(1, sb);
            e = emit_decoded(d, (uint32_t)i, tmp);
            if (!e) memcpy(dst, tmp, len);
        }
    }
    free(tmp);
    return e;
}

/* =====================================================================
 * The STP interface (wh3.h): Rust STP src/fec_pq.rs over the codec.
 * ===================================================================== */
#include "wh3.h"
#include "stp_pqfec.h"

#include <pthread.h>

#define INLINE_SOLVE_BYTES (256u << 10)
#define REGISTER_STEP_IDS (16u << 10)
#define INLINE_SYM_MAX_BYTES (2u << 20)
#define FEC_SYM_MAX_K 64u

bool wh3_has_repairs(void) { return true; }

static uint32_t k_of(uint32_t len, uint32_t s)
{
    size_t k = pqf_block_count(len, s);
    return k >= 2 ? (uint32_t)k : 0;
}

/* ---- Plan cache (fec_pq.rs PLANS: LRU, oldest first). */

static pthread_mutex_t plans_mu = PTHREAD_MUTEX_INITIALIZER;
static struct { uint32_t k; wh3c_plan *plan; } plans[WH3_PLAN_CACHE_ENTRIES];
static size_t nplans;
static uint64_t plan_hits, plan_misses;

void wh3_plan_cache_stats(uint64_t *hits, uint64_t *misses)
{
    *hits = __atomic_load_n(&plan_hits, __ATOMIC_RELAXED);
    *misses = __atomic_load_n(&plan_misses, __ATOMIC_RELAXED);
}

/* A new reference to the PQ plan for k (2..=PLAN_CACHE_MAX_K), cached. */
static wh3c_plan *cached_plan(uint32_t k)
{
    if (k < 2 || k > WH3_PLAN_CACHE_MAX_K) return NULL;
    pthread_mutex_lock(&plans_mu);
    for (size_t i = 0; i < nplans; i++) {
        if (plans[i].k == k) {
            wh3c_plan *p = plans[i].plan;
            memmove(&plans[i], &plans[i + 1], (nplans - i - 1) * sizeof plans[0]);
            plans[nplans - 1].k = k;
            plans[nplans - 1].plan = p;
            wh3c_plan_ref(p);
            pthread_mutex_unlock(&plans_mu);
            __atomic_add_fetch(&plan_hits, 1, __ATOMIC_RELAXED);
            return p;
        }
    }
    pthread_mutex_unlock(&plans_mu);
    __atomic_add_fetch(&plan_misses, 1, __ATOMIC_RELAXED);
    wh3c_desc desc;
    wh3c_plan *plan;
    if (wh3c_desc_new_pq((uint64_t)k * PQF_MIN_SYMBOL, PQF_MIN_SYMBOL, &desc) || wh3c_plan_new(&desc, &plan)) return NULL;
    wh3c_plan *evict = NULL;
    pthread_mutex_lock(&plans_mu);
    bool have = false;
    for (size_t i = 0; i < nplans; i++) have |= plans[i].k == k;
    if (!have) {
        if (nplans >= WH3_PLAN_CACHE_ENTRIES) {
            evict = plans[0].plan;
            memmove(&plans[0], &plans[1], (nplans - 1) * sizeof plans[0]);
            nplans--;
        }
        plans[nplans].k = k;
        plans[nplans].plan = wh3c_plan_ref(plan);
        nplans++;
    }
    pthread_mutex_unlock(&plans_mu);
    wh3c_plan_unref(evict);
    return plan;
}

/* Lookup only (no build, no LRU promotion), for K in SYM_MAX_K+1..=PLAN_CACHE_MAX_K. */
static wh3c_plan *peek_plan(uint32_t k)
{
    if (k <= FEC_SYM_MAX_K || k > WH3_PLAN_CACHE_MAX_K) return NULL;
    wh3c_plan *p = NULL;
    pthread_mutex_lock(&plans_mu);
    for (size_t i = 0; i < nplans; i++)
        if (plans[i].k == k) p = wh3c_plan_ref(plans[i].plan);
    pthread_mutex_unlock(&plans_mu);
    return p;
}

bool wh3_plan_warm(uint32_t k)
{
    wh3c_plan *p = cached_plan(k);
    wh3c_plan_unref(p);
    return p != NULL;
}

/* ---- Encoder (fec_pq.rs EncodeJob / Encoder). */

struct wh3_encoder {
    const uint8_t *unit;
    uint32_t len, s, k;
    int state; /* 0 start, 1 running, 2 done, -1 failed */
    wh3c_encoder_job *job;
    wh3c_encoder *enc;
};

cx_err wh3_encoder_begin(const uint8_t *unit, uint32_t len, uint32_t s, wh3_encoder **out)
{
    *out = NULL;
    uint32_t k = k_of(len, s);
    if (!k || !unit) return CX_E_ARG;
    wh3_encoder *e = calloc(1, sizeof *e);
    if (!e) return CX_E_NOMEM;
    e->unit = unit;
    e->len = len;
    e->s = s;
    e->k = k;
    *out = e;
    return CX_OK;
}

static uint64_t now_ns(void) { return cx_now(); }

static void encoder_start(wh3_encoder *e)
{
    wh3c_desc desc;
    if (wh3c_desc_new_pq(e->len, e->s, &desc)) {
        e->state = -1;
        return;
    }
    wh3c_plan *plan = cached_plan(e->k);
    if (plan) {
        wh3c_err r = wh3c_encoder_with_pq_plan(plan, &desc, e->unit, e->len, &e->enc);
        wh3c_plan_unref(plan);
        e->state = r ? -1 : 2;
        return;
    }
    e->state = wh3c_encoder_job_new(&desc, e->unit, e->len, &e->job) ? -1 : 1;
}

int wh3_encoder_step(wh3_encoder *e, cx_ns deadline)
{
    if (!e) return -1;
    wh3c_budget b = deadline == UINT64_MAX ? wh3c_budget_unlimited() : wh3c_budget_until(deadline, now_ns);
    for (;;) {
        switch (e->state) {
        case 2: return 1;
        case -1: return -1;
        case 1: {
            wh3c_job_state st = wh3c_encoder_job_run(e->job, &b);
            if (st == WH3C_JOB_PENDING) return 0;
            if (st == WH3C_JOB_FAILED) {
                wh3c_encoder_job_free(e->job);
                e->job = NULL;
                e->state = -1;
                return -1;
            }
            e->enc = wh3c_encoder_job_into_encoder(e->job);
            e->job = NULL;
            e->state = e->enc ? 2 : -1;
            continue;
        }
        default:
            if (!wh3c_budget_take(&b)) return 0;
            encoder_start(e);
        }
    }
}

bool wh3_encoder_ready(const wh3_encoder *e) { return e && e->state == 2; }

size_t wh3_encode(const wh3_encoder *e, uint32_t id, uint8_t *out, size_t cap)
{
    if (!e || e->state != 2 || cap < e->s) return 0;
    size_t n;
    return wh3c_encoder_emit_packet_into(e->enc, id, out, cap, &n) ? 0 : n;
}

void wh3_encoder_free(wh3_encoder *e)
{
    if (!e) return;
    wh3c_encoder_job_free(e->job);
    wh3c_encoder_free(e->enc);
    free(e);
}

/* ---- Decoder (fec_pq.rs Decoder). */

struct wh3_decoder {
    uint32_t len, s, k;
    uint8_t *out;   /* the caller's unit buffer */
    uint64_t *seen; /* systematic blocks present in out */
    uint32_t sys;
    wh3c_decoder *dec;
    wh3c_plan *plan;
    uint32_t replay;
    bool done, deferred;
};

size_t wh3_decoder_bound(uint32_t len, uint32_t s)
{
    uint32_t k = k_of(len, s);
    wh3c_desc desc;
    if (!k || wh3c_desc_new_pq(len, s, &desc)) return 0;
    wh3c_requirements r = wh3c_decoder_requirements(&desc, WH3_DECODER_EXTRA_ROWS);
    if (r.arena_bytes > SIZE_MAX - 4096 - sizeof(wh3_decoder)) return 0;
    return (size_t)r.arena_bytes + 4096;
}

cx_err wh3_decoder_new(uint32_t len, uint32_t s, uint8_t *out, wh3_decoder **res)
{
    *res = NULL;
    uint32_t k = k_of(len, s);
    wh3c_desc desc;
    if (!k || !out || wh3c_desc_new_pq(len, s, &desc)) return CX_E_ARG;
    wh3_decoder *d = calloc(1, sizeof *d);
    if (!d) return CX_E_NOMEM;
    d->seen = calloc((k + 63) / 64, sizeof(uint64_t));
    if (!d->seen) {
        free(d);
        return CX_E_NOMEM;
    }
    d->len = len;
    d->s = s;
    d->k = k;
    d->out = out;
    *res = d;
    return CX_OK;
}

void wh3_decoder_set_deferred(wh3_decoder *d, bool deferred) { d->deferred = deferred; }

static inline bool has(const wh3_decoder *d, uint32_t i) { return d->seen[i / 64] >> (i % 64) & 1; }

static wh3_result map_err(wh3c_err e)
{
    switch (e) {
    case WH3C_E_POOL_FULL:
    case WH3C_E_INVALID_SIZE:
    case WH3C_E_BAD_SEED:
    case WH3C_E_UNSUPPORTED_PROFILE:
    case WH3C_E_NOT_READY:
    case WH3C_E_NOMEM:
        return WH3_EXHAUSTED; /* PushError::Failed */
    default:
        return WH3_ERROR;     /* PushError::BadBlock */
    }
}

/* register / feed: a full row pool drops the row. */
static wh3c_err reg(wh3c_decoder *dec, uint32_t id)
{
    wh3c_status st;
    wh3c_err e = wh3c_decoder_push_in_place(dec, id, &st);
    return e == WH3C_E_POOL_FULL ? WH3C_OK : e;
}

static wh3c_err feed(wh3c_decoder *dec, uint32_t id, const uint8_t *data, size_t n)
{
    wh3c_status st;
    wh3c_err e = wh3c_decoder_push_packet_deferred(dec, id, data, n, &st);
    return e == WH3C_E_POOL_FULL ? WH3C_OK : e;
}

static void solver_drop(wh3_decoder *d)
{
    wh3c_decoder_free(d->dec);
    d->dec = NULL;
    wh3c_plan_unref(d->plan);
    d->plan = NULL;
}

bool wh3_decoder_pending(const wh3_decoder *d)
{
    if (!d->dec || d->done) return false;
    return d->replay < d->k ||
           (d->plan ? wh3c_decoder_solve_pending_with_plan(d->dec) : wh3c_decoder_solve_pending(d->dec));
}

static wh3_result run_budget(wh3_decoder *d, wh3c_budget *b)
{
    while (wh3_decoder_pending(d) && wh3c_budget_take(b)) {
        wh3c_decoder *dec = d->dec;
        if (d->replay < d->k) {
            uint32_t to = d->k < d->replay + REGISTER_STEP_IDS ? d->k : d->replay + REGISTER_STEP_IDS;
            for (uint32_t i = d->replay; i < to; i++) {
                if (has(d, i)) {
                    wh3c_err e = reg(dec, i);
                    if (e) return map_err(e);
                }
            }
            d->replay = to;
        } else {
            wh3c_budget step = wh3c_budget_steps(1);
            wh3c_status st;
            wh3c_err e = d->plan ? wh3c_decoder_run_solve_in_place_with_plan(dec, d->plan, d->out, d->len, &step, &st)
                                 : wh3c_decoder_run_solve_in_place(dec, d->out, d->len, &step, &st);
            if (e) return map_err(e);
            if (st == WH3C_DECODED) {
                solver_drop(d);
                d->done = true;
            }
        }
    }
    return d->done ? WH3_DONE : WH3_NEED_MORE;
}

wh3_result wh3_decoder_run(wh3_decoder *d, cx_ns deadline)
{
    wh3c_budget b = deadline == UINT64_MAX ? wh3c_budget_unlimited() : wh3c_budget_until(deadline, now_ns);
    return run_budget(d, &b);
}

wh3_result wh3_decode(wh3_decoder *d, uint32_t id, const uint8_t *data, size_t n)
{
    if (n != pqf_block_len(d->len, d->s, id)) return WH3_ERROR;
    if (id < d->k) {
        uint8_t *at = d->out + (size_t)id * d->s;
        if (d->done || has(d, id)) {
            /* A held block is compared, never rewritten: a pending in-place solve may read it. */
            if (memcmp(at, data, n) != 0) return WH3_ERROR;
            return d->done ? WH3_DONE : WH3_NEED_MORE;
        }
        memmove(at, data, n);
        d->seen[id / 64] |= 1ull << (id % 64);
        d->sys++;
        if (d->sys == d->k) {
            solver_drop(d);
            d->done = true;
            return WH3_DONE;
        }
        if (id < d->replay && d->dec) {
            wh3c_err e = reg(d->dec, id);
            if (e) return map_err(e);
        }
    } else {
        if (d->done) return WH3_DONE;
        if (!d->dec) {
            wh3c_desc desc;
            if (wh3c_desc_new_pq(d->len, d->s, &desc)) return WH3_EXHAUSTED;
            if (wh3c_decoder_new_deferred(&desc, WH3_DECODER_EXTRA_ROWS, &d->dec)) {
                d->dec = NULL;
                return WH3_EXHAUSTED;
            }
            d->plan = peek_plan(d->k);
            d->replay = 0;
        }
        wh3c_err e = feed(d->dec, id, data, n);
        if (e) return map_err(e);
    }
    size_t ks = (size_t)d->k * d->s;
    bool inl = ks <= INLINE_SOLVE_BYTES &&
               (d->k > FEC_SYM_MAX_K || (size_t)(d->k - d->sys) * ks <= INLINE_SYM_MAX_BYTES);
    if (!d->deferred || inl) {
        wh3c_budget b = wh3c_budget_unlimited();
        return run_budget(d, &b);
    }
    return d->done ? WH3_DONE : WH3_NEED_MORE;
}

cx_err wh3_recover(wh3_decoder *d, uint8_t *out)
{
    if (!d->done) return CX_E_STATE;
    if (out != d->out) memcpy(out, d->out, d->len);
    return CX_OK;
}

void wh3_decoder_free(wh3_decoder *d)
{
    if (!d) return;
    solver_drop(d);
    free(d->seen);
    free(d);
}

uint8_t *wh3_decoder_out(const wh3_decoder *d) { return d->out; }
