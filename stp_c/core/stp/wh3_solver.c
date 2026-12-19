/*
 * wh3_solver.c -- Wirehair V3 linear solver (C port of Rust STP
 * src/wirehair3/solver.rs). Ported decision for decision: the recorded tape
 * and the inactive count match the Rust plan for the same rows.
 */
#include "wh3_solver.h"
#include "wh3_pencil.h"

#include <stdio.h>

#define ACTIVE 0
#define PEELED 1
#define INACTIVE 2

#define PH_START 0
#define PH_ROWS 1
#define PH_PRE_ROWS 2
#define PH_COL_ALLOC 3
#define PH_COL_PREFIX 4
#define PH_COL_FILL 5
#define PH_PEEL_SETUP 7
#define PH_PEEL_DEG1 8
#define PH_PEEL_HUBS 9
#define PH_PEEL 10
#define PH_PEEL_TAIL 11
#define PH_UIDX 12
#define PH_SYMBOLIC 13
#define PH_PASS1_INIT 14
#define PH_PASS1 15
#define PH_RESID_SCAN 16
#define PH_RESID 17
#define PH_FWEIGHT 18
#define PH_HEAVY 19
#define PH_HEAVY_FIN 20
#define PH_HEAVY_RHS 21
#define PH_GJ_START 22
#define PH_GJ 23
#define PH_PENCIL 24
#define PH_PASS2 25
#define PH_DONE 26
#define PH_PIVROWS 27
#define PH_FBITS 28
#define PH_LOAD_POS 29
#define PH_BKT_COUNT 30
#define PH_BKT_FILL 31
#define PH_BKT_REC 32
#define PH_PASS1_END 33
#define PH_OUT_SUPP 34
#define PH_OUT_DIRECT 35

#define C_ROW 40
#define C_ENTRY 2
#define C_PEEL_ITER 20
#define C_PEEL_TOUCH 10
#define C_RECORD 25

#define DEAD UINT64_C(0xFFFF)

#define chunk_end wh3_prf_chunk_end

static inline size_t next_pow2(size_t x)
{
    size_t p = 1;
    while (p < x) p <<= 1;
    return p;
}

static inline size_t div_ceil(size_t a, size_t b) { return (a + b - 1) / b; }
static inline size_t min_sz(size_t a, size_t b) { return a < b ? a : b; }
static inline size_t max_sz(size_t a, size_t b) { return a > b ? a : b; }

/* Width (words) of F slab j for uw words per column. */
static inline size_t slab_w(size_t uw, size_t j) { return next_pow2(min_sz(uw - 8 * j, 8)); }

static inline size_t fbits_words(size_t uw) { return 8 * (div_ceil(uw, 8) - 1) + slab_w(uw, div_ceil(uw, 8) - 1); }

static inline void xor_frow(uint64_t *dst, const uint64_t *fbits, size_t n, size_t uw, size_t c)
{
    for (size_t j = 0; j < div_ceil(uw, 8); j++) {
        size_t sw = slab_w(uw, j);
        const uint64_t *src = fbits + n * 8 * j + c * sw;
        size_t e = min_sz(8 * j + 8, uw);
        for (size_t x = 8 * j, t = 0; x < e; x++, t++) dst[x] ^= src[t];
    }
}

#define BUCKET_SLAB(SW)                                                                        \
    static void bucket_slab_##SW(uint64_t *bb, const uint64_t *fb, const uint8_t *tc, size_t ntc, \
                                 size_t m, size_t c0)                                          \
    {                                                                                          \
        for (size_t i = 0; i < ntc / 3; i++) {                                                 \
            size_t c = c0 + i;                                                                 \
            uint64_t src[SW];                                                                  \
            memcpy(src, fb + c * SW, sizeof src);                                              \
            for (size_t axis = 0; axis < 3; axis++) {                                          \
                size_t b = axis * m + tc[3 * i + axis];                                        \
                uint64_t *dst = bb + b * SW;                                                   \
                for (size_t k = 0; k < SW; k++) dst[k] ^= src[k];                              \
            }                                                                                  \
        }                                                                                      \
    }
BUCKET_SLAB(1)
BUCKET_SLAB(2)
BUCKET_SLAB(4)
BUCKET_SLAB(8)

static void bucket_slab(size_t sw, uint64_t *bb, const uint64_t *fb, const uint8_t *tc, size_t ntc, size_t m, size_t c0)
{
    switch (sw) {
    case 1: bucket_slab_1(bb, fb, tc, ntc, m, c0); break;
    case 2: bucket_slab_2(bb, fb, tc, ntc, m, c0); break;
    case 4: bucket_slab_4(bb, fb, tc, ntc, m, c0); break;
    default: bucket_slab_8(bb, fb, tc, ntc, m, c0); break;
    }
}

#define SYM_SLAB(SW)                                                                           \
    static void sym_slab_##SW(uint64_t *fb, const wh3_pair32 *order, size_t norder,            \
                              const uint32_t *row_off, const uint32_t *row_cols)               \
    {                                                                                          \
        for (size_t o = 0; o < norder; o++) {                                                  \
            uint32_t v = order[o].a, r = order[o].b;                                           \
            uint64_t acc[SW] = { 0 };                                                          \
            for (uint32_t i = row_off[r]; i < row_off[r + 1]; i++) {                           \
                const uint64_t *src = fb + (size_t)row_cols[i] * SW;                           \
                for (size_t t = 0; t < SW; t++) acc[t] ^= src[t];                              \
            }                                                                                  \
            memcpy(fb + (size_t)v * SW, acc, sizeof acc);                                      \
        }                                                                                      \
    }
SYM_SLAB(1)
SYM_SLAB(2)
SYM_SLAB(4)
SYM_SLAB(8)

static void sym_slab(size_t sw, uint64_t *fb, const wh3_pair32 *order, size_t norder, const uint32_t *row_off,
                     const uint32_t *row_cols)
{
    switch (sw) {
    case 1: sym_slab_1(fb, order, norder, row_off, row_cols); break;
    case 2: sym_slab_2(fb, order, norder, row_off, row_cols); break;
    case 4: sym_slab_4(fb, order, norder, row_off, row_cols); break;
    default: sym_slab_8(fb, order, norder, row_off, row_cols); break;
    }
}

/* End of a chunk of order[lo..] whose rows cost base + per_entry * entries. */
static size_t chunk_order(const wh3_workspace *ws, size_t lo, int64_t *budget, int64_t base, int64_t per_entry)
{
    size_t len = ws->order.len, hi = lo;
    while (hi < len) {
        uint32_t r = ws->order.p[hi].b;
        *budget -= base + per_entry * (int64_t)(ws->row_off.p[r + 1] - ws->row_off.p[r]);
        hi++;
        if (*budget <= 0) break;
    }
    return hi;
}

/* ---- Peeling (exact port of upstream run_inactivation_peel). */

static size_t peel_find(wh3_peel_state *st, size_t x)
{
    int32_t *parent = st->parent.p;
    while (parent[x] >= 0) {
        size_t p = (size_t)parent[x];
        if (parent[p] >= 0) parent[x] = parent[p];
        x = (size_t)parent[x];
    }
    return x;
}

static uint32_t peel_kill(wh3_peel_state *st, wh3_workspace *ws, size_t v)
{
    ws->col_state.p[v] = INACTIVE;
    uint64_t *row_hot = ws->row_hot.p;
    for (uint32_t idx = ws->col_off.p[v]; idx < ws->col_off.p[v + 1]; idx++) {
        size_t r = ws->col_rows.p[idx];
        uint64_t hot = row_hot[r];
        uint64_t d = hot >> 32;
        if (d == 0 || d == DEAD) continue;
        uint64_t nd = d - 1;
        hot = (hot - (UINT64_C(1) << 32)) ^ (uint64_t)v;
        row_hot[r] = hot;
        if (nd == 1) {
            if (r < st->mrx) {
                st->deg1.p[st->pkt_tail++] = (uint32_t)r;
            } else {
                size_t m = st->deg1.len;
                st->deg1.p[m - 1 - st->pre_top] = (uint32_t)r;
                st->pre_top++;
            }
        } else if (nd == 2) {
            uint32_t a = UINT32_MAX;
            for (uint32_t i = ws->row_off.p[r]; i < ws->row_off.p[r + 1]; i++) {
                uint32_t c = ws->row_cols.p[i];
                if (ws->col_state.p[c] == ACTIVE) {
                    a = c;
                    break;
                }
            }
            uint32_t b = (uint32_t)(hot & 0xFFFFFFFFu) ^ a;
            size_t ra = peel_find(st, a), rb = peel_find(st, b);
            if (ra != rb) {
                if (st->parent.p[ra] > st->parent.p[rb]) {
                    size_t t = ra;
                    ra = rb;
                    rb = t;
                }
                st->parent.p[ra] += st->parent.p[rb];
                st->parent.p[rb] = (int32_t)ra;
                uint64_t sz = (uint64_t)(-(int64_t)st->parent.p[ra]);
                size_t bh = (size_t)(64 - __builtin_clzll(sz));
                size_t node = st->next.len;
                wh3_i32v_push(&st->next, st->bucket[bh]);
                wh3_u32v_push(&st->val, (uint32_t)ra);
                st->bucket[bh] = (int32_t)node;
                if (bh > st->peak) st->peak = bh;
            }
        }
    }
    return ws->col_off.p[v + 1] - ws->col_off.p[v];
}

/* -1 = continue later, 1 = finished, 0 = too many inactive. */
static int peel_run(wh3_peel_run *pr, wh3_workspace *ws, size_t n, size_t m_rows, size_t ucap, int64_t *budget)
{
    wh3_peel_state *st = &pr->st;
    for (;;) {
        if (*budget <= 0) return -1;
        *budget -= C_PEEL_ITER;
        if (ws->inactive.len > ucap) return 0;
        size_t deg1_row = SIZE_MAX;
        while (st->pkt_head < st->pkt_tail) {
            size_t r = st->deg1.p[st->pkt_head++];
            if (ws->row_hot.p[r] >> 32 == 1) {
                deg1_row = r;
                break;
            }
        }
        if (deg1_row == SIZE_MAX) {
            while (st->pre_top > 0) {
                st->pre_top--;
                size_t r = st->deg1.p[m_rows - 1 - st->pre_top];
                if (ws->row_hot.p[r] >> 32 == 1) {
                    deg1_row = r;
                    break;
                }
            }
        }
        if (deg1_row != SIZE_MAX) {
            size_t piv = (size_t)(ws->row_hot.p[deg1_row] & 0xFFFFFFFFu);
            ws->row_hot.p[deg1_row] = DEAD << 32;
            *budget -= C_PEEL_TOUCH * (int64_t)peel_kill(st, ws, piv);
            ws->col_state.p[piv] = PEELED;
            ws->row_used.p[deg1_row] = 1;
            wh3_p32v_push(&ws->order, (wh3_pair32){ (uint32_t)piv, (uint32_t)deg1_row });
            continue;
        }

        bool did_dsu = false;
        while (st->peak > 0) {
            int32_t node = st->bucket[st->peak];
            if (node < 0) {
                st->peak--;
                continue;
            }
            st->bucket[st->peak] = st->next.p[node];
            size_t v = st->val.p[node];
            if (ws->col_state.p[v] != ACTIVE || st->parent.p[v] >= 0) continue;
            wh3_u32v_push(&ws->inactive, (uint32_t)v);
            *budget -= C_PEEL_TOUCH * (int64_t)peel_kill(st, ws, v);
            did_dsu = true;
            break;
        }
        if (did_dsu) continue;

        size_t best_row = SIZE_MAX;
        uint64_t best_deg = DEAD;
        if (!pr->live_ready) {
            pr->live.len = 0;
            for (size_t r = 0; r < m_rows; r++) {
                uint64_t d = ws->row_hot.p[r] >> 32;
                if (d >= 2 && d != DEAD) {
                    wh3_u32v_push(&pr->live, (uint32_t)r);
                    if (d < best_deg) {
                        best_deg = d;
                        best_row = r;
                    }
                }
            }
            *budget -= (int64_t)m_rows;
            pr->live_ready = pr->live.len <= n;
        } else {
            *budget -= (int64_t)pr->live.len;
            size_t w = 0;
            for (size_t i = 0; i < pr->live.len; i++) {
                size_t r = pr->live.p[i];
                uint64_t d = ws->row_hot.p[r] >> 32;
                if (d >= 2 && d != DEAD) {
                    pr->live.p[w++] = (uint32_t)r;
                    if (d < best_deg) {
                        best_deg = d;
                        best_row = r;
                    }
                }
            }
            pr->live.len = w;
        }
        if (best_row == SIZE_MAX) return 1;
        if (ws->row_off.p[best_row + 1] - ws->row_off.p[best_row] > 64) pr->live_ready = false;
        wh3_u32v *ub = &pr->u_buf;
        ub->len = 0;
        for (uint32_t i = ws->row_off.p[best_row]; i < ws->row_off.p[best_row + 1]; i++) {
            uint32_t c = ws->row_cols.p[i];
            if (ws->col_state.p[c] == ACTIVE) wh3_u32v_push(ub, c);
        }
        const uint32_t *co = ws->col_off.p;
#define DEG(c) (co[(c) + 1] - co[(c)])
        for (size_t a = 1; a < ub->len; a++) {
            uint32_t key = ub->p[a], kd = DEG(key);
            size_t b = a;
            while (b > 0 && DEG(ub->p[b - 1]) > kd) {
                ub->p[b] = ub->p[b - 1];
                b--;
            }
            ub->p[b] = key;
        }
#undef DEG
        ws->row_hot.p[best_row] = DEAD << 32;
        for (size_t t = 1; t < ub->len; t++) *budget -= C_PEEL_TOUCH * (int64_t)peel_kill(st, ws, ub->p[t]);
        size_t piv = ub->p[0];
        *budget -= C_PEEL_TOUCH * (int64_t)peel_kill(st, ws, piv);
        ws->col_state.p[piv] = PEELED;
        for (size_t t = 1; t < ub->len; t++) wh3_u32v_push(&ws->inactive, ub->p[t]);
        ws->row_used.p[best_row] = 1;
        wh3_p32v_push(&ws->order, (wh3_pair32){ (uint32_t)piv, (uint32_t)best_row });
    }
}

static void peel_run_free(wh3_peel_run *pr)
{
    wh3_u32v_free(&pr->st.deg1);
    wh3_i32v_free(&pr->st.parent);
    wh3_i32v_free(&pr->st.next);
    wh3_u32v_free(&pr->st.val);
    wh3_u32v_free(&pr->live);
    wh3_u32v_free(&pr->u_buf);
}

/* tape.set_filtered: dst = first ^ XOR of cols c with c != v && state[c] != INACTIVE. */
static void set_filtered(wh3_tape *t, uint32_t dst, bool has_first, uint32_t first, const uint32_t *cols, size_t nc,
                         uint32_t v, const uint8_t *cs)
{
    size_t h = 2 + (size_t)has_first;
    wh3_u32v_reserve(&t->ops, h + nc);
    uint32_t *o = t->ops.p + t->ops.len;
    uint32_t *buf = o + h;
    size_t k = 0;
    for (size_t i = 0; i < nc; i++) {
        uint32_t c = cols[i];
        buf[k] = c;
        k += (c != v) & (cs[c] != INACTIVE);
    }
    o[0] = 0u | (uint32_t)(h - 2 + k) << 4;
    o[1] = dst;
    if (has_first) o[2] = first;
    t->ops.len += h + k;
}

/* set_filtered into the tape and, at once, the c != v op into other. */
static void set_filtered_dual(wh3_tape *t, wh3_u32v *other, uint32_t dst, bool has_first, uint32_t first,
                              const uint32_t *cols, size_t nc, uint32_t v, const uint8_t *cs)
{
    size_t h = 2 + (size_t)has_first;
    wh3_u32v_reserve(&t->ops, h + nc);
    wh3_u32v_reserve(other, h + nc);
    uint32_t *o = t->ops.p + t->ops.len, *o2 = other->p + other->len;
    uint32_t *buf = o + h, *buf2 = o2 + h;
    size_t k = 0, k2 = 0;
    for (size_t i = 0; i < nc; i++) {
        uint32_t c = cols[i];
        buf[k] = c;
        buf2[k2] = c;
        k += (c != v) & (cs[c] != INACTIVE);
        k2 += c != v;
    }
    o[0] = (uint32_t)(h - 2 + k) << 4;
    o[1] = dst;
    o2[0] = (uint32_t)(h - 2 + k2) << 4;
    o2[1] = dst;
    if (has_first) {
        o[2] = first;
        o2[2] = first;
    }
    t->ops.len += h + k;
    other->len += h + k2;
}

/* ---- The plan job. */

static inline void enter(wh3_plan_job *job, uint8_t phase)
{
    job->phase = phase;
    job->i = 0;
}

static int plan_run(wh3_plan_job *job, const wh3_graph *g, const uint32_t *ids, size_t mrx, wh3_workspace *ws,
                    wh3_tape *tape, int64_t *budget)
{
    const wh3_prf_pc_params *pm = &g->pm;
    size_t n = pm->n, s = pm->s, h = pm->h;
    size_t m_rows = mrx + s;
    size_t sd = pm->rule.max_supp_deg;
    size_t m = pm->tag_m;
    size_t nb = 3 * m;
    (void)h;
    (void)nb;
    for (;;) {
        switch (job->phase) {
        case PH_START: {
            wh3_tape_clear(tape, n);
            tape->nrows = mrx;
            ws->row_off.len = 0;
            ws->row_cols.len = 0;
            wh3_u32v_push(&ws->row_off, 0);
            wh3_u32v_reserve(&ws->row_off, m_rows + 1);
            wh3_u32v_reserve(&ws->row_cols, mrx * sd + g->pre.cols_len);
            ws->row_hot.len = 0;
            wh3_u64v_reserve(&ws->row_hot, m_rows);
            wh3_u32v_assign0(&ws->col_off, n + 2);
            enter(job, PH_ROWS);
            break;
        }
        case PH_ROWS: {
            size_t lo = job->i;
            size_t hi = chunk_end(lo, mrx, budget, C_ROW);
            wh3_u32v_assign0(&ws->tmp_cols, (hi - lo) * sd);
            if (!wh3_prf_sample_support_batch(pm, &g->keys, ids + lo, 0, hi - lo, ws->tmp_cols.p))
                return WH3_SOLVE_BAD_SEED;
            size_t len = ws->row_cols.len;
            wh3_u32v_resize(&ws->row_cols, len + (hi - lo) * sd);
            uint32_t *rc = ws->row_cols.p, *co = ws->col_off.p;
            for (size_t i = 0; i < hi - lo; i++) {
                uint32_t deg = 0, x = 0;
                const wh3_col *tc = ws->tmp_cols.p + i * sd;
                for (size_t t = 0; t < sd; t++) {
                    uint32_t ok = tc[t] != WH3_PRF_SENTINEL;
                    size_t c = min_sz(tc[t], n);
                    rc[len + t] = (uint32_t)c;
                    co[c + 1]++;
                    deg += ok;
                    x ^= (uint32_t)c & (0u - ok);
                }
                len += deg;
                wh3_u64v_push(&ws->row_hot, (uint64_t)deg << 32 | x);
                wh3_u32v_push(&ws->row_off, (uint32_t)len);
            }
            ws->row_cols.len = len;
            job->i = hi;
            if (hi == mrx) enter(job, PH_PRE_ROWS);
            break;
        }
        case PH_PRE_ROWS: {
            size_t lo = job->i;
            const uint32_t *off = g->pre.offsets;
            int64_t room64 = *budget / (6 * C_ENTRY);
            uint64_t room = (uint64_t)(room64 > 1 ? room64 : 1);
            uint64_t lim = (uint64_t)off[lo] + room;
            /* partition_point over off[lo+1..=s]: count of entries <= lim. */
            size_t a = lo + 1, b = s + 1;
            while (a < b) {
                size_t mid = a + (b - a) / 2;
                if ((uint64_t)off[mid] <= lim) a = mid + 1;
                else b = mid;
            }
            size_t pp = a - (lo + 1);
            size_t hi = min_sz(max_sz(lo + 1, lo + pp), s);
            *budget -= (int64_t)(off[hi] - off[lo]) * 6 * C_ENTRY + (int64_t)(hi - lo) * 4;
            for (size_t r = lo; r < hi; r++) {
                size_t bb = off[r], e = off[r + 1];
                uint32_t x = 0;
                for (size_t i = bb; i < e; i++) {
                    wh3_col c = g->pre.cols[i];
                    wh3_u32v_push(&ws->row_cols, c);
                    ws->col_off.p[c + 1]++;
                    x ^= c;
                }
                wh3_u64v_push(&ws->row_hot, (uint64_t)(e - bb) << 32 | x);
                wh3_u32v_push(&ws->row_off, (uint32_t)ws->row_cols.len);
            }
            job->i = hi;
            if (hi == s) enter(job, PH_COL_PREFIX);
            break;
        }
        case PH_COL_PREFIX: {
            for (size_t i = 0; i < n; i++) ws->col_off.p[i + 1] += ws->col_off.p[i];
            ws->col_fill.len = 0;
            wh3_u32v_extend(&ws->col_fill, ws->col_off.p, n);
            *budget -= 2 * (int64_t)n;
            ws->col_rows.len = 0;
            enter(job, PH_COL_ALLOC);
            break;
        }
        case PH_COL_ALLOC: {
            size_t total = ws->row_cols.len;
            size_t to = chunk_end(ws->col_rows.len, total, budget, 1);
            wh3_u32v_resize(&ws->col_rows, to);
            if (to == total) enter(job, PH_COL_FILL);
            break;
        }
        case PH_COL_FILL: {
            size_t lo = job->i;
            size_t hi = chunk_end(lo, m_rows, budget, 14 * C_ENTRY);
            for (size_t r = lo; r < hi; r++) {
                for (uint32_t idx = ws->row_off.p[r]; idx < ws->row_off.p[r + 1]; idx++) {
                    uint32_t c = ws->row_cols.p[idx];
                    uint32_t cur = ws->col_fill.p[c];
                    ws->col_rows.p[cur] = (uint32_t)r;
                    ws->col_fill.p[c] = cur + 1;
                }
            }
            job->i = hi;
            if (hi == m_rows) enter(job, PH_PEEL_SETUP);
            break;
        }
        case PH_PEEL_SETUP: {
            wh3_u8v_assign0(&ws->row_used, m_rows);
            wh3_u8v_assign0(&ws->col_state, n); /* ACTIVE == 0 */
            ws->order.len = 0;
            ws->inactive.len = 0;
            if (job->has_peel) peel_run_free(&job->peel);
            memset(&job->peel, 0, sizeof job->peel);
            wh3_peel_state *st = &job->peel.st;
            st->mrx = mrx;
            st->deg1 = ws->queue;
            memset(&ws->queue, 0, sizeof ws->queue);
            for (int i = 0; i < 24; i++) st->bucket[i] = -1;
            wh3_u32v_assign0(&st->deg1, m_rows);
            wh3_i32v_resize(&st->parent, n);
            for (size_t i = 0; i < n; i++) st->parent.p[i] = -1;
            *budget -= (int64_t)(m_rows + n) / 4;
            job->has_peel = true;
            enter(job, PH_PEEL_DEG1);
            break;
        }
        case PH_PEEL_DEG1: {
            wh3_peel_state *st = &job->peel.st;
            size_t lo = job->i;
            size_t hi = chunk_end(lo, m_rows, budget, 1);
            for (size_t r = lo; r < hi; r++) {
                if (ws->row_hot.p[r] >> 32 == 1) {
                    if (r < mrx) {
                        st->deg1.p[st->pkt_tail++] = (uint32_t)r;
                    } else {
                        st->deg1.p[m_rows - 1 - st->pre_top] = (uint32_t)r;
                        st->pre_top++;
                    }
                }
            }
            job->i = hi;
            if (hi == m_rows) {
                enter(job, PH_PEEL_HUBS);
                job->i = n - pm->p;
            }
            break;
        }
        case PH_PEEL_HUBS: {
            wh3_peel_state *st = &job->peel.st;
            while (job->i < n) {
                size_t v = job->i;
                *budget -= C_PEEL_ITER + C_PEEL_TOUCH * (int64_t)peel_kill(st, ws, v);
                wh3_u32v_push(&ws->inactive, (uint32_t)v);
                job->i++;
                if (*budget <= 0) break;
            }
            if (job->i == n) enter(job, PH_PEEL);
            break;
        }
        case PH_PEEL: {
            size_t ucap = pm->default_ucap;
            int r = peel_run(&job->peel, ws, n, m_rows, ucap, budget);
            if (r < 0) break;
            /* Give the deg1 buffer back to ws.queue. */
            wh3_u32v_free(&ws->queue);
            ws->queue = job->peel.st.deg1;
            memset(&job->peel.st.deg1, 0, sizeof job->peel.st.deg1);
            if (r == 0) {
                ws->last_inactive = ws->inactive.len;
                return WH3_SOLVE_TOO_MANY_INACTIVE;
            }
            peel_run_free(&job->peel);
            job->has_peel = false;
            enter(job, PH_PEEL_TAIL);
            break;
        }
        case PH_PEEL_TAIL: {
            for (size_t v = 0; v < n; v++) {
                if (ws->col_state.p[v] == ACTIVE) {
                    ws->col_state.p[v] = INACTIVE;
                    wh3_u32v_push(&ws->inactive, (uint32_t)v);
                }
            }
            *budget -= (int64_t)n / 2;
            size_t u = ws->inactive.len;
            ws->last_inactive = u;
            if (u > pm->default_ucap) return WH3_SOLVE_TOO_MANY_INACTIVE;
            job->u = u;
            job->uw = max_sz(div_ceil(u, 64), 1);
            enter(job, PH_UIDX);
            break;
        }
        case PH_UIDX: {
            wh3_u32v_resize(&ws->col_uidx, n);
            for (size_t i = 0; i < n; i++) ws->col_uidx.p[i] = UINT32_MAX;
            for (size_t i = 0; i < ws->inactive.len; i++) ws->col_uidx.p[ws->inactive.p[i]] = (uint32_t)i;
            ws->fbits.len = 0;
            *budget -= (int64_t)n / 2;
            enter(job, PH_FBITS);
            break;
        }
        case PH_FBITS: {
            size_t total = n * fbits_words(job->uw);
            size_t to = chunk_end(ws->fbits.len, total, budget, 1);
            wh3_u64v_resize(&ws->fbits, to);
            if (to == total) {
                for (size_t i = 0; i < ws->inactive.len; i++) {
                    size_t c = ws->inactive.p[i], j = i / 512;
                    ws->fbits.p[n * 8 * j + c * slab_w(job->uw, j) + (i % 512) / 64] |= (uint64_t)1 << (i % 64);
                }
                job->slab = 0;
                enter(job, PH_SYMBOLIC);
            }
            break;
        }
        case PH_SYMBOLIC: {
            size_t j = job->slab;
            size_t sw = slab_w(job->uw, j);
            size_t len = ws->order.len;
            size_t lo = job->i;
            size_t hi = chunk_order(ws, lo, budget, 6, 1 + (int64_t)sw / 2);
            sym_slab(sw, ws->fbits.p + n * 8 * j, ws->order.p + lo, hi - lo, ws->row_off.p, ws->row_cols.p);
            job->i = hi;
            if (hi == len) {
                job->i = 0;
                job->slab++;
                if (job->slab * 8 >= job->uw) enter(job, PH_LOAD_POS);
            }
            break;
        }
        case PH_LOAD_POS: {
            wh3_u32v_assign0(&ws->row_pos, mrx);
            tape->row_order.len = 0;
            for (size_t i = 0; i < ws->order.len; i++) {
                uint32_t r = ws->order.p[i].b;
                if (r < mrx) {
                    ws->row_pos.p[r] = WH3_SRC | (uint32_t)tape->row_order.len;
                    wh3_u32v_push(&tape->row_order, r);
                }
            }
            for (size_t r = 0; r < mrx; r++) {
                if (!ws->row_used.p[r]) {
                    ws->row_pos.p[r] = WH3_SRC | (uint32_t)tape->row_order.len;
                    wh3_u32v_push(&tape->row_order, (uint32_t)r);
                }
            }
            *budget -= (int64_t)(ws->order.len + mrx) * 3;
            enter(job, PH_PASS1_INIT);
            break;
        }
        case PH_PASS1_INIT: {
            job->use_buckets = ws->order.len > nb;
            job->bucket0 = wh3_tape_alloc(tape, nb);
            size_t pass = ws->row_cols.len + 3 * ws->order.len;
            wh3_tape_reserve(tape, 2 * pass + 3 * ws->order.len + 2 * nb);
            job->out_forced = job->want_outs && job->outs.len * (sd + job->u) <= ws->order.len;
            ws->pass2_ops.len = 0;
            if (!job->out_forced) wh3_u32v_reserve(&ws->pass2_ops, pass);
            wh3_u32v_assign0(&ws->bkt_off, nb + 1);
            enter(job, job->use_buckets ? PH_BKT_COUNT : PH_PASS1);
            break;
        }
        case PH_BKT_COUNT: {
            size_t len = ws->order.len, lo = job->i;
            size_t hi = chunk_end(lo, len, budget, 6);
            for (size_t i = lo; i < hi; i++) {
                size_t v = ws->order.p[i].a;
                const uint8_t *tc = g->pre.tag_coords_3 + v * 3;
                for (size_t axis = 0; axis < 3; axis++) ws->bkt_off.p[axis * m + tc[axis] + 1]++;
            }
            job->i = hi;
            if (hi == len) {
                for (size_t b = 0; b < nb; b++) ws->bkt_off.p[b + 1] += ws->bkt_off.p[b];
                wh3_u32v_assign0(&ws->bkt_cols, 3 * len);
                ws->bkt_cur.len = 0;
                wh3_u32v_extend(&ws->bkt_cur, ws->bkt_off.p, nb);
                enter(job, PH_PASS1);
            }
            break;
        }
        case PH_PASS1: {
            size_t len = ws->order.len, lo = job->i;
            size_t hi = chunk_order(ws, lo, budget, C_RECORD + 10, 9);
            const uint8_t *cs = ws->col_state.p;
            for (size_t i = lo; i < hi; i++) {
                uint32_t v = ws->order.p[i].a, r = ws->order.p[i].b;
                bool hf = r < mrx;
                uint32_t first = hf ? ws->row_pos.p[r] : 0;
                const uint32_t *cols = ws->row_cols.p + ws->row_off.p[r];
                size_t nc = ws->row_off.p[r + 1] - ws->row_off.p[r];
                if (job->out_forced) set_filtered(tape, v, hf, first, cols, nc, v, cs);
                else set_filtered_dual(tape, &ws->pass2_ops, v, hf, first, cols, nc, v, cs);
            }
            job->i = hi;
            if (hi == len) enter(job, job->use_buckets ? PH_BKT_FILL : PH_PASS1_END);
            break;
        }
        case PH_BKT_FILL: {
            size_t len = ws->order.len, lo = job->i;
            size_t hi = chunk_end(lo, len, budget, 8);
            for (size_t i = lo; i < hi; i++) {
                uint32_t v = ws->order.p[i].a;
                const uint8_t *tc = g->pre.tag_coords_3 + (size_t)v * 3;
                for (size_t axis = 0; axis < 3; axis++) {
                    size_t b = axis * m + tc[axis];
                    ws->bkt_cols.p[ws->bkt_cur.p[b]] = v;
                    ws->bkt_cur.p[b]++;
                }
            }
            job->i = hi;
            if (hi == len) enter(job, PH_BKT_REC);
            break;
        }
        case PH_BKT_REC: {
            size_t lo = job->i;
            int64_t per = (int64_t)(3 * ws->order.len / max_sz(nb, 1));
            size_t hi = chunk_end(lo, nb, budget, 10 + 2 * per);
            for (size_t b = lo; b < hi; b++) {
                size_t x0 = ws->bkt_off.p[b], x1 = ws->bkt_off.p[b + 1];
                if (x1 > x0) wh3_tape_set(tape, job->bucket0 + (uint32_t)b, ws->bkt_cols.p + x0, x1 - x0);
            }
            job->i = hi;
            if (hi == nb) enter(job, PH_PASS1_END);
            break;
        }
        case PH_PASS1_END: {
            enter(job, PH_RESID_SCAN);
            break;
        }
        case PH_RESID_SCAN: {
            ws->resid_rows.len = 0;
            for (size_t r = 0; r < m_rows; r++)
                if (!ws->row_used.p[r]) wh3_u32v_push(&ws->resid_rows, (uint32_t)r);
            *budget -= (int64_t)m_rows / 2;
            size_t q = ws->resid_rows.len;
            job->q = q;
            wh3_u64v_assign0(&ws->dense, q * job->uw);
            job->rhs0 = wh3_tape_alloc(tape, q + 2 * h);
            enter(job, PH_RESID);
            break;
        }
        case PH_RESID: {
            size_t uw = job->uw, lo = job->i;
            size_t hi = chunk_end(lo, job->q, budget, 8 * (4 + (int64_t)uw));
            for (size_t qi = lo; qi < hi; qi++) {
                size_t r = ws->resid_rows.p[qi];
                size_t at = wh3_tape_begin(tape, false, job->rhs0 + (uint32_t)qi);
                if (r < mrx) wh3_tape_push_src(tape, ws->row_pos.p[r]);
                uint64_t *row = ws->dense.p + qi * uw;
                for (uint32_t idx = ws->row_off.p[r]; idx < ws->row_off.p[r + 1]; idx++) {
                    size_t c = ws->row_cols.p[idx];
                    xor_frow(row, ws->fbits.p, n, uw, c);
                    if (ws->col_state.p[c] != INACTIVE) wh3_tape_push_src(tape, (uint32_t)c);
                }
                wh3_tape_end_srcs(tape, at);
            }
            job->i = hi;
            if (hi == job->q) enter(job, PH_FWEIGHT);
            break;
        }
        case PH_FWEIGHT: {
            size_t uw = job->uw;
            if (job->i == 0) job->fweight = 0;
            size_t lo = job->i, total = ws->fbits.len;
            size_t hi = chunk_end(lo, total, budget, 1);
            size_t fw = 0;
            for (size_t i = lo; i < hi; i++) fw += (size_t)__builtin_popcountll(ws->fbits.p[i]);
            job->fweight += fw;
            job->i = hi;
            if (hi == total) {
                wh3_u64v_assign0(&ws->heavy_a, h * uw);
                wh3_u64v_assign0(&ws->heavy_b, h * uw);
                job->per_col = job->fweight <= 3 * n * uw + nb * h * uw;
                if (job->per_col) wh3_p64v_assign0(&ws->hcol, uw * 64);
                else wh3_u64v_assign0(&ws->bucket_bits, nb * fbits_words(uw));
                job->slab = 0;
                enter(job, PH_HEAVY);
            }
            break;
        }
        case PH_HEAVY: {
            size_t uw = job->uw, lo = job->i;
            if (job->per_col) {
                int64_t avg = (int64_t)(job->fweight / max_sz(n, 1));
                size_t hi = chunk_end(lo, n, budget, 2 + (int64_t)uw / 2 + 2 * avg);
                uint64_t fstack[64];
                uint64_t *f = uw <= 64 ? fstack : malloc(uw * sizeof(uint64_t));
                if (!f) abort();
                for (size_t c = lo; c < hi; c++) {
                    memset(f, 0, uw * sizeof(uint64_t));
                    xor_frow(f, ws->fbits.p, n, uw, c);
                    bool any = false;
                    for (size_t w = 0; w < uw; w++) any |= f[w] != 0;
                    if (!any) continue;
                    const uint8_t *tc = g->pre.tag_coords_3 + c * 3;
                    wh3_prf_tag96 t0 = g->pre.tag_r[tc[0]], t1 = g->pre.tag_r[m + tc[1]], t2 = g->pre.tag_r[2 * m + tc[2]];
                    uint64_t ma = t0.a ^ t1.a ^ t2.a, mb = t0.b ^ t1.b ^ t2.b;
                    for (size_t w = 0; w < uw; w++) {
                        uint64_t bits = f[w];
                        while (bits) {
                            size_t j = wh3_ctz64(bits);
                            bits &= bits - 1;
                            wh3_pair64 *e = &ws->hcol.p[w * 64 + j];
                            e->a ^= ma;
                            e->b ^= mb;
                        }
                    }
                }
                if (f != fstack) free(f);
                job->i = hi;
            } else {
                size_t j = job->slab;
                size_t sw = slab_w(uw, j);
                size_t hi = chunk_end(lo, n, budget, 4 + (int64_t)sw);
                bucket_slab(sw, ws->bucket_bits.p + nb * 8 * j, ws->fbits.p + n * 8 * j, g->pre.tag_coords_3 + lo * 3,
                            (hi - lo) * 3, m, lo);
                job->i = hi;
                if (hi == n && (job->slab + 1) * 8 < uw) {
                    job->slab++;
                    job->i = 0;
                }
            }
            if (job->i == n) enter(job, PH_HEAVY_FIN);
            break;
        }
        case PH_HEAVY_FIN: {
            size_t uw = job->uw;
            if (job->per_col) {
                uint64_t blk[64];
                for (size_t w = 0; w < uw; w++) {
                    for (int part = 0; part < 2; part++) {
                        for (size_t j = 0; j < 64; j++) {
                            wh3_pair64 e = ws->hcol.p[w * 64 + j];
                            blk[j] = part == 0 ? e.a : e.b;
                        }
                        wh3_transpose64(blk);
                        uint64_t *dst = part == 0 ? ws->heavy_a.p : ws->heavy_b.p;
                        for (size_t r = 0; r < h; r++) dst[r * uw + w] = blk[r];
                    }
                }
                *budget -= (int64_t)uw * 1000;
            } else {
                uint64_t bstack[64];
                uint64_t *bits = uw <= 64 ? bstack : malloc(uw * sizeof(uint64_t));
                if (!bits) abort();
                for (size_t b = 0; b < nb; b++) {
                    wh3_prf_tag96 t = g->pre.tag_r[b];
                    memset(bits, 0, uw * sizeof(uint64_t));
                    xor_frow(bits, ws->bucket_bits.p, nb, uw, b);
                    uint64_t ma = t.a;
                    while (ma) {
                        size_t r = wh3_ctz64(ma);
                        ma &= ma - 1;
                        uint64_t *x = ws->heavy_a.p + r * uw;
                        for (size_t i = 0; i < uw; i++) x[i] ^= bits[i];
                    }
                    uint64_t mb = t.b;
                    while (mb) {
                        size_t r = wh3_ctz64(mb);
                        mb &= mb - 1;
                        uint64_t *x = ws->heavy_b.p + r * uw;
                        for (size_t i = 0; i < uw; i++) x[i] ^= bits[i];
                    }
                }
                if (bits != bstack) free(bits);
                *budget -= (int64_t)(nb * h * uw) / 2;
            }
            enter(job, PH_HEAVY_RHS);
            break;
        }
        case PH_HEAVY_RHS: {
            if (job->i == 0) {
                job->hgrp = 0;
                ws->hmask.len = 0;
                ws->hsrc.len = 0;
                if (job->use_buckets) {
                    for (size_t b = 0; b < nb; b++) {
                        if (ws->bkt_off.p[b + 1] > ws->bkt_off.p[b]) {
                            wh3_prf_tag96 t = g->pre.tag_r[b];
                            wh3_p64v_push(&ws->hmask, (wh3_pair64){ t.a, t.b });
                            wh3_u32v_push(&ws->hsrc, job->bucket0 + (uint32_t)b);
                        }
                    }
                } else {
                    for (size_t i = 0; i < ws->order.len; i++) {
                        size_t v = ws->order.p[i].a;
                        const uint8_t *tc = g->pre.tag_coords_3 + v * 3;
                        wh3_prf_tag96 t0 = g->pre.tag_r[tc[0]], t1 = g->pre.tag_r[m + tc[1]], t2 = g->pre.tag_r[2 * m + tc[2]];
                        wh3_p64v_push(&ws->hmask, (wh3_pair64){ t0.a ^ t1.a ^ t2.a, t0.b ^ t1.b ^ t2.b });
                        wh3_u32v_push(&ws->hsrc, (uint32_t)v);
                    }
                }
                size_t direct = 0;
                for (size_t i = 0; i < ws->hmask.len; i++)
                    direct += (size_t)(__builtin_popcountll(ws->hmask.p[i].a) + __builtin_popcountll(ws->hmask.p[i].b));
                size_t nc = div_ceil(ws->hmask.len, 4);
                wh3_u8v_assign0(&ws->hpat, 2 * h * nc);
                uint16_t *need = calloc(nc ? nc : 1, sizeof(uint16_t));
                if (!need) abort();
                size_t cost = 0;
                for (size_t j = 0; j < 2 * h; j++) {
                    for (size_t c = 0; c < nc; c++) {
                        uint8_t p = 0;
                        size_t e = min_sz(4 * c + 4, ws->hmask.len);
                        for (size_t t = 4 * c; t < e; t++) {
                            wh3_pair64 mk = ws->hmask.p[t];
                            uint64_t mm = j < h ? mk.a >> j : mk.b >> (j - h);
                            p |= (uint8_t)((mm & 1) << (t - 4 * c));
                        }
                        ws->hpat.p[j * nc + c] = p;
                        need[c] |= (uint16_t)(1u << p);
                        cost += p != 0;
                    }
                }
                for (size_t c = 0; c < nc; c++) {
                    uint16_t nd = need[c];
                    for (unsigned p = 15; p >= 1; p--)
                        if (nd >> p & 1) nd |= (uint16_t)(1u << (p & (p - 1)));
                    for (unsigned p = 1; p < 16; p++)
                        if ((nd >> p & 1) && __builtin_popcount(p) >= 2) cost += 2;
                    need[c] = nd;
                }
                if (cost < direct) {
                    job->hgrp = wh3_tape_alloc(tape, 16 * nc);
                    for (size_t c = 0; c < nc; c++) {
                        uint16_t nd = need[c];
                        for (uint32_t p = 3; p < 16; p++) {
                            if ((nd >> p & 1) && __builtin_popcount(p) >= 2) {
                                size_t at = wh3_tape_begin(tape, false, job->hgrp + 16 * (uint32_t)c + p);
                                uint32_t rest = p & (p - 1);
                                uint32_t src = __builtin_popcount(rest) == 1 ? ws->hsrc.p[4 * c + wh3_ctz64(rest)]
                                                                            : job->hgrp + 16 * (uint32_t)c + rest;
                                wh3_tape_push_src(tape, src);
                                wh3_tape_push_src(tape, ws->hsrc.p[4 * c + wh3_ctz64(p)]);
                                wh3_tape_end_srcs(tape, at);
                            }
                        }
                    }
                    *budget -= 4 * (int64_t)cost;
                }
                free(need);
            }
            if (job->hgrp != 0) {
                size_t nc = div_ceil(ws->hmask.len, 4);
                size_t lo = job->i;
                size_t hi = chunk_end(lo, 2 * h, budget, 4 + 3 * (int64_t)nc);
                for (size_t j = lo; j < hi; j++) {
                    size_t at = wh3_tape_begin(tape, false, job->rhs0 + (uint32_t)(job->q + j));
                    for (size_t c = 0; c < nc; c++) {
                        uint32_t p = ws->hpat.p[j * nc + c];
                        if (p)
                            wh3_tape_push_src(tape, __builtin_popcount(p) == 1 ? ws->hsrc.p[4 * c + wh3_ctz64(p)]
                                                                               : job->hgrp + 16 * (uint32_t)c + p);
                    }
                    wh3_tape_end_srcs(tape, at);
                }
                job->i = hi;
                if (hi == 2 * h) enter(job, PH_GJ_START);
                continue; /* as Rust: skips the budget check */
            }
            int64_t per = (int64_t)(job->use_buckets ? nb : ws->order.len);
            size_t lo = job->i;
            size_t hi = chunk_end(lo, 2 * h, budget, 4 + 5 * per);
            for (size_t j = lo; j < hi; j++) {
                size_t at = wh3_tape_begin(tape, false, job->rhs0 + (uint32_t)(job->q + j));
                bool part_b = j >= h;
                size_t r = j % h;
                if (!job->use_buckets) {
                    for (size_t i = 0; i < ws->order.len; i++) {
                        size_t v = ws->order.p[i].a;
                        const uint8_t *tc = g->pre.tag_coords_3 + v * 3;
                        wh3_prf_tag96 t0 = g->pre.tag_r[tc[0]], t1 = g->pre.tag_r[m + tc[1]], t2 = g->pre.tag_r[2 * m + tc[2]];
                        uint64_t mk = part_b ? t0.b ^ t1.b ^ t2.b : t0.a ^ t1.a ^ t2.a;
                        if (mk >> r & 1) wh3_tape_push_src(tape, (uint32_t)v);
                    }
                } else {
                    for (size_t b = 0; b < nb; b++) {
                        if (ws->bkt_off.p[b + 1] > ws->bkt_off.p[b]) {
                            wh3_prf_tag96 t = g->pre.tag_r[b];
                            uint64_t mk = part_b ? t.b : t.a;
                            if (mk >> r & 1) wh3_tape_push_src(tape, job->bucket0 + (uint32_t)b);
                        }
                    }
                }
                wh3_tape_end_srcs(tape, at);
            }
            job->i = hi;
            if (hi == 2 * h) enter(job, PH_GJ_START);
            break;
        }
        case PH_GJ_START: {
            size_t q = job->q, nrows = q + 2 * h;
            ws->dense.len = q * job->uw;
            wh3_u64v_extend(&ws->dense, ws->heavy_a.p, ws->heavy_a.len);
            wh3_u64v_extend(&ws->dense, ws->heavy_b.p, ws->heavy_b.len);
            job->pivots.len = 0;
            job->gj = wh3_gj_start(nrows, job->u, tape, &ws->gj);
            *budget -= (int64_t)(nrows * job->uw) / 4;
            enter(job, PH_GJ);
            break;
        }
        case PH_GJ: {
            size_t q = job->q, uw = job->uw, u = job->u;
            size_t nrows = q + 2 * h;
            bool done = wh3_gj_block(&job->gj, ws->dense.p, uw, u, nrows, q, tape, job->rhs0, &ws->gj, &job->pivots);
            size_t pl = job->pivots.len / 64;
            size_t left = max_sz(uw > pl ? uw - pl : 0, 1);
            *budget -= (int64_t)(WH3_GJ_BLOCK * nrows * 2 + nrows * 8 * left) * 2 / 3 + (int64_t)nrows * 16;
            if (done) enter(job, PH_PENCIL);
            break;
        }
        case PH_PENCIL: {
            size_t q = job->q, uw = job->uw, u = job->u;
            uint32_t rhs0 = job->rhs0;
            uint8_t *is_pivot = calloc(u ? u : 1, 1);
            if (!is_pivot) abort();
            for (size_t i = 0; i < job->pivots.len; i++) is_pivot[job->pivots.p[i].a] = 1;
            job->free_cols.len = 0;
            for (size_t c = 0; c < u; c++)
                if (!is_pivot[c]) wh3_szv_push(&job->free_cols, c);
            free(is_pivot);
            size_t f = job->free_cols.len;
            if (f > h) return WH3_SOLVE_RANK_DEFICIENT;
            uint64_t pa[64] = { 0 }, pb[64] = { 0 };
            const size_t *fr = job->free_cols.p;
            for (size_t r = 0; r < h; r++) {
                for (size_t j = 0; j < f; j++) {
                    size_t c = fr[j], w = c / 64;
                    uint64_t bit = (uint64_t)1 << (c % 64);
                    pa[r] |= (uint64_t)((ws->dense.p[(q + r) * uw + w] & bit) != 0) << j;
                    pb[r] |= (uint64_t)((ws->dense.p[(q + h + r) * uw + w] & bit) != 0) << j;
                }
            }
            if (f > 0)
                for (size_t r = 0; r < h; r++)
                    wh3_tape_mulx_xor(tape, rhs0 + (uint32_t)(q + r), rhs0 + (uint32_t)(q + h + r));
            uint32_t free_out = wh3_tape_alloc(tape, f);
            if (!wh3_pencil_solve(tape, h, f, pa, pb, rhs0 + (uint32_t)q, free_out)) return WH3_SOLVE_RANK_DEFICIENT;
            for (size_t j = 0; j < f; j++) wh3_tape_set1(tape, ws->inactive.p[fr[j]], free_out + (uint32_t)j);
            *budget -= (int64_t)(h * h * 64 + f * 32);
            enter(job, PH_PIVROWS);
            break;
        }
        case PH_PIVROWS: {
            size_t uw = job->uw;
            uint32_t rhs0 = job->rhs0;
            size_t nfree = job->free_cols.len;
            const size_t *fr = job->free_cols.p;
            size_t lo = job->i;
            size_t hi = chunk_end(lo, job->pivots.len, budget, 20 + 4 * (int64_t)nfree);
            for (size_t i = lo; i < hi; i++) {
                uint32_t col = job->pivots.p[i].a;
                size_t pr = job->pivots.p[i].b;
                uint32_t pphys = ws->gj.perm.p[pr];
                uint32_t dcol = ws->inactive.p[col];
                size_t at = wh3_tape_begin(tape, false, dcol);
                wh3_tape_push_src(tape, rhs0 + pphys);
                for (size_t t = 0; t < nfree; t++) {
                    size_t fc = fr[t];
                    if (ws->dense.p[pr * uw + fc / 64] & ((uint64_t)1 << (fc % 64)))
                        wh3_tape_push_src(tape, ws->inactive.p[fc]);
                }
                wh3_tape_end_srcs(tape, at);
            }
            job->i = hi;
            if (hi == job->pivots.len) enter(job, job->want_outs ? PH_OUT_SUPP : PH_PASS2);
            break;
        }
        case PH_OUT_SUPP: {
            size_t l = job->outs.len, uw = job->uw;
            size_t p2 = ws->pass2_ops.len > 2 * ws->order.len ? ws->pass2_ops.len - 2 * ws->order.len : 0;
            if (job->i == 0) {
                wh3_u32v_assign0(&ws->out_cols, l * sd);
                job->out_direct = job->out_forced || l * (job->u / 4 + 2) < p2;
                job->out_srcs = 0;
                ws->out_mask.len = 0;
                if (job->out_direct) wh3_u64v_resize(&ws->out_mask, l * uw);
            }
            size_t lo = job->i;
            size_t hi = chunk_end(lo, l, budget, C_ROW + (job->out_direct ? 2 * (int64_t)(sd * uw) : 0));
            if (hi > lo &&
                !wh3_prf_sample_support_batch(pm, &g->keys, job->outs.p + lo, 0, hi - lo, ws->out_cols.p + lo * sd))
                return WH3_SOLVE_BAD_SEED;
            if (job->out_direct) {
                for (size_t i = lo; i < hi; i++) {
                    uint64_t *mask = ws->out_mask.p + i * uw;
                    size_t cnt = 0;
                    const wh3_col *oc = ws->out_cols.p + i * sd;
                    for (size_t t = 0; t < sd; t++) {
                        wh3_col c = oc[t];
                        if (c != WH3_PRF_SENTINEL) {
                            xor_frow(mask, ws->fbits.p, n, uw, c);
                            cnt += ws->col_state.p[c] != INACTIVE;
                        }
                    }
                    for (size_t w = 0; w < uw; w++) cnt += (size_t)__builtin_popcountll(mask[w]);
                    job->out_srcs += cnt;
                }
            }
            job->i = hi;
            if (hi == l) {
                if (job->out_direct && (job->out_forced || job->out_srcs < p2)) {
                    tape->out0 = wh3_tape_alloc(tape, l);
                    tape->nout = l;
                    enter(job, PH_OUT_DIRECT);
                    if (l == 0) return WH3_SOLVE_OK;
                } else {
                    job->out_direct = false;
                    enter(job, PH_PASS2);
                }
            }
            break;
        }
        case PH_OUT_DIRECT: {
            size_t l = job->outs.len, uw = job->uw, lo = job->i;
            size_t hi = chunk_end(lo, l, budget, C_RECORD + 2 * (int64_t)job->u);
            for (size_t i = lo; i < hi; i++) {
                size_t at = wh3_tape_begin(tape, false, tape->out0 + (uint32_t)i);
                const wh3_col *oc = ws->out_cols.p + i * sd;
                for (size_t t = 0; t < sd; t++) {
                    wh3_col c = oc[t];
                    if (c != WH3_PRF_SENTINEL && ws->col_state.p[c] != INACTIVE) wh3_tape_push_src(tape, c);
                }
                const uint64_t *mw = ws->out_mask.p + i * uw;
                for (size_t w = 0; w < uw; w++) {
                    uint64_t mm = mw[w];
                    while (mm) {
                        wh3_tape_push_src(tape, ws->inactive.p[w * 64 + wh3_ctz64(mm)]);
                        mm &= mm - 1;
                    }
                }
                wh3_tape_end_srcs(tape, at);
            }
            job->i = hi;
            if (hi == l) return WH3_SOLVE_OK;
            break;
        }
        case PH_PASS2: {
            size_t len = ws->pass2_ops.len, lo = job->i;
            size_t room = (size_t)(*budget > 1 ? *budget : 1);
            size_t hi = min_sz(lo + min_sz(room, len), len);
            if (lo == 0) {
                wh3_tape_reserve(tape, len);
                tape->p2_start = wh3_tape_len(tape);
            }
            wh3_tape_append_raw(tape, ws->pass2_ops.p + lo, hi - lo);
            *budget -= (int64_t)(hi - lo);
            job->i = hi;
            if (hi == len) return WH3_SOLVE_OK;
            break;
        }
        default:
            return WH3_SOLVE_OK;
        }
        if (*budget <= 0) return WH3_PLAN_MORE;
    }
}

void wh3_plan_job_init(wh3_plan_job *job) { memset(job, 0, sizeof *job); }

void wh3_plan_job_with_outputs(wh3_plan_job *job, const uint32_t *outs, size_t n)
{
    memset(job, 0, sizeof *job);
    wh3_u32v_extend(&job->outs, outs, n);
    job->want_outs = true;
}

void wh3_plan_job_free(wh3_plan_job *job)
{
    if (job->has_peel) peel_run_free(&job->peel);
    wh3_p32v_free(&job->pivots);
    wh3_szv_free(&job->free_cols);
    wh3_u32v_free(&job->outs);
    memset(job, 0, sizeof *job);
}

int wh3_plan_job_step(wh3_plan_job *job, const wh3_graph *g, const uint32_t *ids, size_t nids, wh3_workspace *ws,
                      int64_t *budget)
{
    if (job->phase == PH_DONE) return WH3_SOLVE_OK;
    int r = plan_run(job, g, ids, nids, ws, &ws->tape, budget);
    if (r != WH3_PLAN_MORE) {
        job->phase = PH_DONE;
        if (job->has_peel) {
            /* Rust drops the peel run; its deg1 buffer was handed back to ws.queue already when finished. */
            peel_run_free(&job->peel);
            job->has_peel = false;
        }
    }
    return r;
}

void wh3_plan_job_take_direct_form(const wh3_plan_job *job, wh3_workspace *ws, size_t n, wh3_direct_form *out)
{
    out->fbits = ws->fbits;
    memset(&ws->fbits, 0, sizeof ws->fbits);
    out->uw = job->uw;
    out->n = n;
    out->inactive = ws->inactive;
    memset(&ws->inactive, 0, sizeof ws->inactive);
    out->col_state = ws->col_state;
    memset(&ws->col_state, 0, sizeof ws->col_state);
}

int wh3_plan(const wh3_graph *g, const uint32_t *ids, size_t nids, wh3_workspace *ws)
{
    wh3_plan_job job;
    wh3_plan_job_init(&job);
    int r;
    do {
        int64_t budget = INT64_MAX;
        r = wh3_plan_job_step(&job, g, ids, nids, ws, &budget);
    } while (r == WH3_PLAN_MORE);
    wh3_plan_job_free(&job);
    return r;
}

/* ---- DirectForm. */

void wh3_direct_form_push_sum(const wh3_direct_form *df, wh3_tape *tape, const wh3_col *cols, size_t ncols,
                              wh3_u64v *mask)
{
    wh3_u64v_assign0(mask, df->uw);
    for (size_t i = 0; i < ncols; i++) {
        wh3_col c = cols[i];
        if (c != WH3_PRF_SENTINEL) {
            xor_frow(mask->p, df->fbits.p, df->n, df->uw, c);
            if (df->col_state.p[c] != INACTIVE) wh3_tape_push_src(tape, c);
        }
    }
    for (size_t w = 0; w < df->uw; w++) {
        uint64_t mm = mask->p[w];
        while (mm) {
            wh3_tape_push_src(tape, df->inactive.p[w * 64 + wh3_ctz64(mm)]);
            mm &= mm - 1;
        }
    }
}

size_t wh3_direct_form_bytes(const wh3_direct_form *df)
{
    return df->fbits.len * 8 + df->inactive.len * 4 + df->col_state.len;
}

void wh3_direct_form_free(wh3_direct_form *df)
{
    wh3_u64v_free(&df->fbits);
    wh3_u32v_free(&df->inactive);
    wh3_u8v_free(&df->col_state);
}

/* ---- Workspace. */

void wh3_workspace_free(wh3_workspace *ws)
{
    wh3_u32v_free(&ws->pass2_ops);
    wh3_u32v_free(&ws->row_off);
    wh3_u32v_free(&ws->row_cols);
    wh3_u32v_free(&ws->col_off);
    wh3_u32v_free(&ws->col_rows);
    wh3_u64v_free(&ws->row_hot);
    wh3_u32v_free(&ws->col_fill);
    wh3_u8v_free(&ws->row_used);
    wh3_u8v_free(&ws->col_state);
    wh3_u32v_free(&ws->col_uidx);
    wh3_u32v_free(&ws->queue);
    wh3_p32v_free(&ws->order);
    wh3_u32v_free(&ws->inactive);
    wh3_u64v_free(&ws->fbits);
    wh3_p64v_free(&ws->hcol);
    wh3_p64v_free(&ws->hmask);
    wh3_u32v_free(&ws->hsrc);
    wh3_u8v_free(&ws->hpat);
    wh3_u32v_free(&ws->resid_rows);
    wh3_u64v_free(&ws->dense);
    wh3_u64v_free(&ws->heavy_a);
    wh3_u64v_free(&ws->heavy_b);
    wh3_gj_ws_free(&ws->gj);
    wh3_u64v_free(&ws->bucket_bits);
    wh3_u32v_free(&ws->tmp_cols);
    wh3_u32v_free(&ws->row_pos);
    wh3_u32v_free(&ws->bkt_off);
    wh3_u32v_free(&ws->bkt_cur);
    wh3_u32v_free(&ws->bkt_cols);
    wh3_blkv_free(&ws->scratch);
    wh3_tape_free(&ws->tape);
    wh3_u32v_free(&ws->out_cols);
    wh3_u64v_free(&ws->out_mask);
}

/* ---- Tape execution. */

typedef struct {
    const wh3_tape *t;
    const wh3_kernel_table *k;
    const wh3_rows *src;
    size_t strips;
    wh3_strips *d;
} exec_ctx;

static void exec_one(void *ctx, size_t gi)
{
    exec_ctx *e = ctx;
    wh3_blkv scratch = { 0 };
    wh3_tape_run_group(e->t, e->k, e->src, e->strips, gi, &scratch, wh3_strips_chunk(e->d, gi));
    wh3_blkv_free(&scratch);
}

void wh3_exec_tape(const wh3_tape *t, const wh3_kernel_table *k, const wh3_rows *src, size_t sb, size_t n,
                   wh3_strips *d, const wh3_parallel_for *par)
{
    size_t strips = sb / WH3_STRIP;
    wh3_strips_reset(d, n, strips);
    size_t ng = wh3_lay_groups(&d->lay);
    if (!par) {
        wh3_blkv scratch = { 0 };
        for (size_t gi = 0; gi < ng; gi++) wh3_tape_run_group(t, k, src, strips, gi, &scratch, wh3_strips_chunk(d, gi));
        wh3_blkv_free(&scratch);
    } else {
        exec_ctx e = { t, k, src, strips, d };
        par->run(par->self, ng, exec_one, &e);
    }
}

int wh3_solve(const wh3_graph *g, const wh3_kernel_table *k, const uint32_t *ids, size_t nids, const wh3_rows *src,
              size_t block_bytes, wh3_workspace *ws, uint8_t *d)
{
    int r = wh3_plan(g, ids, nids, ws);
    if (r != WH3_SOLVE_OK) return r;
    size_t n = g->pm.n, sb = block_bytes;
    wh3_strips strips = { 0 };
    wh3_strips_reset(&strips, n, sb / WH3_STRIP);
    size_t ng = wh3_lay_groups(&strips.lay);
    for (size_t gi = 0; gi < ng; gi++)
        wh3_tape_run_group(&ws->tape, k, src, sb / WH3_STRIP, gi, &ws->scratch, wh3_strips_chunk(&strips, gi));
    const wh3_layout *lay = &strips.lay;
    for (size_t st = 0; st < lay->strips; st++) {
        for (size_t c = 0; c < n; c++) {
            uint8_t *o = d + c * sb + st * WH3_STRIP;
            const uint64_t *b = strips.blocks.p[wh3_lay_at(lay, c, st)];
            for (int l = 0; l < 8; l++) wh3_st64(o + l * 8, b[l]);
        }
    }
    wh3_strips_free(&strips);
    return WH3_SOLVE_OK;
}
