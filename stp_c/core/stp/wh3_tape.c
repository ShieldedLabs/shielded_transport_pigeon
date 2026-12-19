/*
 * wh3_tape.c -- Wirehair V3 tape (C port of Rust STP src/wirehair3/tape.rs).
 */
#include "wh3_tape.h"
#include "wh3_kernels.h"

#include <stdio.h>

#define OP_SET 0u
#define OP_ACC 1u
#define OP_MULX_XOR 2u
#define OP_XTIME_XOR 3u
#define OP_MUL 4u
#define PF_ROWS 32u

void *wh3_vgrow(void *p, size_t *cap, size_t need, size_t esz)
{
    size_t c = *cap ? *cap : 4;
    while (c < need) c = c > SIZE_MAX / 2 ? need : c * 2;
    if (c > SIZE_MAX / esz) goto oom;
    void *q = realloc(p, c * esz);
    if (!q) goto oom;
    *cap = c;
    return q;
oom:
    fprintf(stderr, "wh3: out of memory (%zu x %zu bytes)\n", need, esz);
    abort();
}

void wh3_tape_free(wh3_tape *t)
{
    wh3_u32v_free(&t->ops);
    wh3_u64v_free(&t->consts);
    wh3_u32v_free(&t->row_order);
    memset(t, 0, sizeof *t);
}

void wh3_tape_clear(wh3_tape *t, size_t nslots)
{
    t->ops.len = 0;
    t->consts.len = 0;
    t->nslots = nslots;
    t->ndata = nslots;
    t->nrows = 0;
    t->row_order.len = 0;
    t->out0 = 0;
    t->nout = 0;
    t->p2_start = 0;
}

void wh3_tape_begin_copy(wh3_tape *t, const wh3_tape *src, size_t extra_words)
{
    wh3_tape_clear(t, src->nslots);
    t->ndata = src->ndata;
    wh3_u64v_extend(&t->consts, src->consts.p, src->consts.len);
    wh3_u32v_reserve(&t->ops, src->p2_start + extra_words);
}

void wh3_tape_copy_ops(wh3_tape *t, const wh3_tape *src, size_t to)
{
    size_t from = t->ops.len;
    wh3_u32v_extend(&t->ops, src->ops.p + from, to - from);
}

static inline void head(wh3_tape *t, uint32_t op, uint32_t dst, size_t n)
{
    wh3_u32v_reserve(&t->ops, 2 + n);
    t->ops.p[t->ops.len++] = op | (uint32_t)n << 4;
    t->ops.p[t->ops.len++] = dst;
}

void wh3_tape_set(wh3_tape *t, uint32_t dst, const uint32_t *srcs, size_t n)
{
    head(t, OP_SET, dst, n);
    wh3_u32v_extend(&t->ops, srcs, n);
}

void wh3_tape_set2(wh3_tape *t, uint32_t dst, uint32_t a, uint32_t b)
{
    uint32_t s[2] = { a, b };
    wh3_tape_set(t, dst, s, 2);
}

void wh3_tape_acc(wh3_tape *t, uint32_t dst, const uint32_t *srcs, size_t n)
{
    if (!n) return;
    head(t, OP_ACC, dst, n);
    wh3_u32v_extend(&t->ops, srcs, n);
}

size_t wh3_tape_begin(wh3_tape *t, bool accumulate, uint32_t dst)
{
    size_t at = t->ops.len;
    head(t, accumulate ? OP_ACC : OP_SET, dst, 0);
    return at;
}

void wh3_tape_end_srcs(wh3_tape *t, size_t at)
{
    size_t n = t->ops.len - at - 2;
    if (n == 0 && (t->ops.p[at] & 15) == OP_ACC) {
        t->ops.len = at;
        return;
    }
    t->ops.p[at] = (t->ops.p[at] & 15) | (uint32_t)n << 4;
}

void wh3_tape_append_raw(wh3_tape *t, const uint32_t *w, size_t n)
{
    wh3_u32v_extend(&t->ops, w, n);
}

void wh3_tape_mulx_xor(wh3_tape *t, uint32_t dst, uint32_t src)
{
    head(t, OP_MULX_XOR, dst, 1);
    wh3_u32v_push(&t->ops, src);
}

void wh3_tape_xtime_xor(wh3_tape *t, uint32_t dst, uint32_t src)
{
    head(t, OP_XTIME_XOR, dst, 1);
    wh3_u32v_push(&t->ops, src);
}

void wh3_tape_mul(wh3_tape *t, uint32_t dst, uint64_t c)
{
    head(t, OP_MUL, dst, 1);
    wh3_u32v_push(&t->ops, (uint32_t)t->consts.len);
    wh3_u64v_push(&t->consts, c);
}

size_t wh3_tape_advance(const wh3_tape *t, size_t pos, size_t cost)
{
    size_t spent = 0;
    while (pos < t->ops.len && spent < cost) {
        uint32_t w = t->ops.p[pos];
        size_t n = w >> 4;
        spent += (w & 15) == OP_MUL ? 16 : n + 1;
        pos += 2 + n;
    }
    return pos;
}

static inline uint64_t ld64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = v << 8 | p[i];
    return v;
}

static inline void st64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static inline void ld_row(wh3_blk out, const uint8_t *b)
{
    for (int l = 0; l < 8; l++) out[l] = ld64(b + 8 * l);
}

/* Runs tape words [from, to) for G adjacent strips. */
#define WH3_EXEC(G)                                                                         \
    static void exec_##G(const wh3_tape *t, const wh3_kernel_table *k,              \
                         const wh3_blk *stage, wh3_blk *d, wh3_blk *x, size_t n,          \
                         size_t from, size_t to)                                            \
    {                                                                                       \
        const uint32_t *ops = t->ops.p;                                                    \
        size_t pos = from;                                                                  \
        while (pos < to) {                                                                  \
            uint32_t w = ops[pos];                                                         \
            size_t cnt = w >> 4;                                                           \
            size_t dst = ops[pos + 1];                                                     \
            const uint32_t *srcs = ops + pos + 2;                                          \
            pos += 2 + cnt;                                                                 \
            wh3_blk *a = dst < n ? d + dst * G : x + (dst - n) * G;                        \
            switch (w & 15) {                                                               \
            case OP_SET:                                                                    \
            case OP_ACC: {                                                                  \
                wh3_blk acc[G];                                                             \
                if ((w & 15) == OP_ACC) memcpy(acc, a, sizeof acc);                        \
                else memset(acc, 0, sizeof acc);                                            \
                for (size_t i = 0; i < cnt; i++) {                                          \
                    uint32_t s = srcs[i];                                                   \
                    const wh3_blk *b = (s & WH3_SRC) ? stage + (size_t)(s & ~WH3_SRC) * G  \
                                     : s < n ? d + (size_t)s * G : x + (s - n) * G;        \
                    for (size_t j = 0; j < G; j++)                                          \
                        for (int l = 0; l < 8; l++) acc[j][l] ^= b[j][l];                   \
                }                                                                           \
                memcpy(a, acc, sizeof acc);                                                 \
                break;                                                                      \
            }                                                                               \
            case OP_MULX_XOR:                                                               \
            case OP_XTIME_XOR: {                                                            \
                uint32_t s = srcs[0];                                                       \
                const wh3_blk *b0 = (s & WH3_SRC) ? stage + (size_t)(s & ~WH3_SRC) * G     \
                                  : s < n ? d + (size_t)s * G : x + (s - n) * G;           \
                wh3_blk b[G];                                                               \
                memcpy(b, b0, sizeof b);                                                    \
                if ((w & 15) == OP_MULX_XOR) {                                              \
                    for (size_t j = 0; j < G; j++)                                          \
                        for (int l = 0; l < 8; l++) a[j][l] ^= wh3_kernels_gf64_mul_x(b[j][l]); \
                } else {                                                                    \
                    for (size_t j = 0; j < G; j++)                                          \
                        for (int l = 0; l < 8; l++)                                         \
                            a[j][l] = wh3_kernels_gf64_mul_x(a[j][l]) ^ b[j][l];            \
                }                                                                           \
                break;                                                                      \
            }                                                                               \
            default: {                                                                      \
                uint64_t c = t->consts.p[srcs[0]];                                          \
                for (size_t j = 0; j < G; j++) {                                            \
                    uint8_t by[64];                                                         \
                    for (int l = 0; l < 8; l++) st64(by + 8 * l, a[j][l]);                  \
                    k->mul_in_place(by, 64, c);                                             \
                    ld_row(a[j], by);                                                       \
                }                                                                           \
            }                                                                               \
            }                                                                               \
        }                                                                                   \
    }
WH3_EXEC(1)
WH3_EXEC(2)
WH3_EXEC(3)
WH3_EXEC(4)

void wh3_tape_exec_group(const wh3_tape *t, const wh3_kernel_table *k, const wh3_layout *lay, size_t g,
                         const wh3_blk *stage, wh3_blk *d, wh3_blk *x, size_t from, size_t to)
{
    size_t n = t->ndata;
    switch (wh3_lay_group_strips(lay, g)) {
    case 1: exec_1(t, k, stage, d, x, n, from, to); break;
    case 2: exec_2(t, k, stage, d, x, n, from, to); break;
    case 3: exec_3(t, k, stage, d, x, n, from, to); break;
    default: exec_4(t, k, stage, d, x, n, from, to); break;
    }
}

void wh3_tape_sum_cols(const wh3_blk *d, size_t gs, const uint32_t *cols, size_t ncols, wh3_blk out[WH3_GROUP_MAX])
{
    memset(out, 0, gs * sizeof(wh3_blk));
    for (size_t i = 0; i < ncols; i++) {
        uint32_t c = cols[i];
        if (c == 0xFFFFFFFFu) continue; /* WH3_PRF_SENTINEL */
        const wh3_blk *b = d + (size_t)c * gs;
        for (size_t j = 0; j < gs; j++)
            for (int l = 0; l < 8; l++) out[j][l] ^= b[j][l];
    }
}

void wh3_tape_put_blocks(uint8_t *out, size_t len, const wh3_blk *blks)
{
    size_t full = len / WH3_STRIP;
    for (size_t i = 0; i < full; i++)
        for (int l = 0; l < 8; l++) st64(out + i * WH3_STRIP + 8 * l, blks[i][l]);
    size_t rem = len - full * WH3_STRIP;
    if (rem) {
        uint8_t by[64];
        for (int l = 0; l < 8; l++) st64(by + 8 * l, blks[full][l]);
        memcpy(out + full * WH3_STRIP, by, rem);
    }
}

size_t wh3_tape_stage_len(const wh3_tape *t, const wh3_layout *lay, size_t g)
{
    return t->row_order.len * wh3_lay_group_strips(lay, g);
}

size_t wh3_tape_extra_len(const wh3_tape *t, const wh3_layout *lay, size_t g)
{
    return (t->nslots - t->ndata) * wh3_lay_group_strips(lay, g);
}

void wh3_tape_stage_rows(const wh3_tape *t, const wh3_rows *rows, const wh3_layout *lay, size_t g,
                         wh3_blk *stage, size_t from, size_t to)
{
    size_t gs = wh3_lay_group_strips(lay, g);
    size_t off = g * wh3_lay_group(lay) * WH3_STRIP;
    const uint32_t *order = t->row_order.p;
    for (size_t p = from; p < to; p++) {
        if (p + PF_ROWS < t->row_order.len) {
            const uint8_t *pr = rows->row(rows->ctx, order[p + PF_ROWS]);
#if defined(__GNUC__) || defined(__clang__)
            __builtin_prefetch(pr + off);
            if (gs > 1) __builtin_prefetch(pr + off + gs * WH3_STRIP - 1);
#else
            (void)pr;
#endif
        }
        const uint8_t *row = rows->row(rows->ctx, order[p]);
        for (size_t j = 0; j < gs; j++) ld_row(stage[p * gs + j], row + off + j * WH3_STRIP);
    }
}

void wh3_strips_reset(wh3_strips *s, size_t n, size_t strips)
{
    s->sized = true;
    s->lay.nslots = n;
    s->lay.strips = strips;
    size_t len = wh3_lay_len(&s->lay);
    if (s->blocks.cap < len) {
        /* Fresh zeroed allocation (calloc: zero pages supplied lazily). */
        free(s->blocks.p);
        s->blocks.p = calloc(len ? len : 1, sizeof(wh3_blk));
        if (!s->blocks.p) {
            fprintf(stderr, "wh3: out of memory (%zu blocks)\n", len);
            abort();
        }
        s->blocks.cap = len ? len : 1;
        s->blocks.len = len;
    } else {
        wh3_blkv_resize(&s->blocks, len);
    }
}

void wh3_strips_free(wh3_strips *s)
{
    wh3_blkv_free(&s->blocks);
    s->sized = false;
}

void wh3_strips_xor_cols(const wh3_strips *s, const uint32_t *cols, size_t ncols, uint8_t *out)
{
    const wh3_layout *lay = &s->lay;
    for (size_t st = 0; st < lay->strips; st++) {
        wh3_blk a;
        memcpy(a, s->blocks.p[wh3_lay_at(lay, cols[0], st)], sizeof a);
        for (size_t i = 1; i < ncols; i++) {
            const uint64_t *b = s->blocks.p[wh3_lay_at(lay, cols[i], st)];
            for (int l = 0; l < 8; l++) a[l] ^= b[l];
        }
        for (int l = 0; l < 8; l++) st64(out + st * WH3_STRIP + 8 * l, a[l]);
    }
}

void wh3_tape_run_group(const wh3_tape *t, const wh3_kernel_table *k, const wh3_rows *rows, size_t strips,
                        size_t g, wh3_blkv *scratch, wh3_blk *out)
{
    wh3_layout lay = { t->ndata, strips };
    size_t sl = wh3_tape_stage_len(t, &lay, g), xl = wh3_tape_extra_len(t, &lay, g);
    if (scratch->len < sl + xl) wh3_blkv_resize(scratch, sl + xl);
    wh3_blk *stage = scratch->p, *x = scratch->p + sl;
    wh3_tape_stage_rows(t, rows, &lay, g, stage, 0, t->row_order.len);
    wh3_tape_exec_group(t, k, &lay, g, stage, out, x, 0, wh3_tape_len(t));
}
