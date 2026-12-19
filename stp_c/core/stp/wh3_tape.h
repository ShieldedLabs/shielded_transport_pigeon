/*
 * wh3_tape.h -- Wirehair V3 (C port of Rust STP src/wirehair3/tape.rs):
 * the data half of a solve, a tape of block operations recorded by the
 * matrix-only plan (wh3_solver.h) and replayed per 64-byte strip.
 *
 * Every value the solve touches is a slot of one 64-byte strip: slots
 * 0..n are the intermediate blocks D, the rest are scratch. A slot id with
 * WH3_SRC set names staged input row id & ~WH3_SRC instead.
 *
 * Also the growable arrays the wh3 core modules share. Allocation failure
 * of internal growth aborts (as Rust's Vec does); callers bound memory up
 * front (wh3_decoder_bound / STP decoder charge).
 */
#ifndef CX_STP_WH3_TAPE_H
#define CX_STP_WH3_TAPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---- Growable arrays. */
void *wh3_vgrow(void *p, size_t *cap, size_t need, size_t esz);

#define WH3_VEC_DECL(name, T)                                                   \
    typedef struct name { T *p; size_t len, cap; } name;                        \
    static inline void name##_reserve(name *v, size_t extra) {                  \
        if (v->len + extra > v->cap)                                            \
            v->p = (T *)wh3_vgrow(v->p, &v->cap, v->len + extra, sizeof(T));    \
    }                                                                           \
    /* Resize to n, new elements zero. */                                       \
    static inline void name##_resize(name *v, size_t n) {                       \
        if (n > v->len) {                                                       \
            name##_reserve(v, n - v->len);                                      \
            memset(v->p + v->len, 0, (n - v->len) * sizeof(T));                 \
        }                                                                       \
        v->len = n;                                                             \
    }                                                                           \
    static inline void name##_assign0(name *v, size_t n) {                      \
        v->len = 0;                                                             \
        name##_resize(v, n);                                                    \
    }                                                                           \
    static inline void name##_extend(name *v, const T *s, size_t n) {           \
        name##_reserve(v, n);                                                   \
        if (n) memcpy(v->p + v->len, s, n * sizeof(T));                         \
        v->len += n;                                                            \
    }                                                                           \
    static inline void name##_free(name *v) {                                   \
        free(v->p);                                                             \
        v->p = NULL;                                                            \
        v->len = v->cap = 0;                                                    \
    }

#define WH3_VEC_PUSH(name, T)                                                   \
    static inline void name##_push(name *v, T x) {                              \
        if (v->len == v->cap) name##_reserve(v, 1);                             \
        v->p[v->len++] = x;                                                     \
    }

typedef uint64_t wh3_blk[8];
typedef struct { uint32_t a, b; } wh3_pair32;
typedef struct { uint64_t a, b; } wh3_pair64;

WH3_VEC_DECL(wh3_u8v, uint8_t)
WH3_VEC_PUSH(wh3_u8v, uint8_t)
WH3_VEC_DECL(wh3_u16v, uint16_t)
WH3_VEC_PUSH(wh3_u16v, uint16_t)
WH3_VEC_DECL(wh3_u32v, uint32_t)
WH3_VEC_PUSH(wh3_u32v, uint32_t)
WH3_VEC_DECL(wh3_i32v, int32_t)
WH3_VEC_PUSH(wh3_i32v, int32_t)
WH3_VEC_DECL(wh3_u64v, uint64_t)
WH3_VEC_PUSH(wh3_u64v, uint64_t)
WH3_VEC_DECL(wh3_szv, size_t)
WH3_VEC_PUSH(wh3_szv, size_t)
WH3_VEC_DECL(wh3_blkv, wh3_blk)
WH3_VEC_DECL(wh3_p32v, wh3_pair32)
WH3_VEC_PUSH(wh3_p32v, wh3_pair32)
WH3_VEC_DECL(wh3_p64v, wh3_pair64)
WH3_VEC_PUSH(wh3_p64v, wh3_pair64)

/* Supplies the right-hand side of received packet row i (block bytes,
 * whole strips readable). */
typedef struct wh3_rows {
    const uint8_t *(*row)(const void *ctx, size_t i);
    const void *ctx;
} wh3_rows;

#define WH3_STRIP 64u
#define WH3_SRC (1u << 31)

#define WH3_GROUP 2u
#define WH3_GROUP_WIDE 4u
#define WH3_GROUP_WIDE_SLOTS 40000u
#define WH3_GROUP_MAX 4u

typedef struct wh3_tape {
    wh3_u32v ops;
    wh3_u64v consts;
    size_t nslots;    /* slots per strip */
    size_t nrows;     /* input rows the tape reads */
    size_t ndata;     /* slots 0..ndata are D (the output) */
    wh3_u32v row_order; /* input row read at stage position p */
    uint32_t out0;    /* output slots of a with_outputs plan */
    size_t nout;
    size_t p2_start;  /* op words before pass 2 */
} wh3_tape;

void wh3_tape_free(wh3_tape *t);
void wh3_tape_clear(wh3_tape *t, size_t nslots);
void wh3_tape_begin_copy(wh3_tape *t, const wh3_tape *src, size_t extra_words);
void wh3_tape_copy_ops(wh3_tape *t, const wh3_tape *src, size_t to);
static inline uint32_t wh3_tape_alloc(wh3_tape *t, size_t count)
{
    size_t b = t->nslots;
    t->nslots += count;
    return (uint32_t)b;
}
static inline void wh3_tape_reserve(wh3_tape *t, size_t words) { wh3_u32v_reserve(&t->ops, words); }
static inline size_t wh3_tape_len(const wh3_tape *t) { return t->ops.len; }
void wh3_tape_set(wh3_tape *t, uint32_t dst, const uint32_t *srcs, size_t n);
static inline void wh3_tape_set1(wh3_tape *t, uint32_t dst, uint32_t s) { wh3_tape_set(t, dst, &s, 1); }
void wh3_tape_set2(wh3_tape *t, uint32_t dst, uint32_t a, uint32_t b);
void wh3_tape_acc(wh3_tape *t, uint32_t dst, const uint32_t *srcs, size_t n);
static inline void wh3_tape_acc1(wh3_tape *t, uint32_t dst, uint32_t s) { wh3_tape_acc(t, dst, &s, 1); }
size_t wh3_tape_begin(wh3_tape *t, bool accumulate, uint32_t dst);
static inline void wh3_tape_push_src(wh3_tape *t, uint32_t s) { wh3_u32v_push(&t->ops, s); }
void wh3_tape_end_srcs(wh3_tape *t, size_t at);
void wh3_tape_append_raw(wh3_tape *t, const uint32_t *w, size_t n);
void wh3_tape_mulx_xor(wh3_tape *t, uint32_t dst, uint32_t src);
void wh3_tape_xtime_xor(wh3_tape *t, uint32_t dst, uint32_t src);
void wh3_tape_mul(wh3_tape *t, uint32_t dst, uint64_t c);
size_t wh3_tape_advance(const wh3_tape *t, size_t pos, size_t cost);

/* Strip-major layout of blocks of `strips` strips. */
typedef struct wh3_layout { size_t nslots, strips; } wh3_layout;
static inline size_t wh3_lay_group(const wh3_layout *l) { return l->nslots <= WH3_GROUP_WIDE_SLOTS ? WH3_GROUP_WIDE : WH3_GROUP; }
static inline size_t wh3_lay_groups(const wh3_layout *l) { size_t g = wh3_lay_group(l); return (l->strips + g - 1) / g; }
static inline size_t wh3_lay_group_strips(const wh3_layout *l, size_t g)
{
    size_t gr = wh3_lay_group(l), r = l->strips - g * gr;
    return gr < r ? gr : r;
}
static inline size_t wh3_lay_group_start(const wh3_layout *l, size_t g) { return g * wh3_lay_group(l) * l->nslots; }
static inline size_t wh3_lay_len(const wh3_layout *l) { return l->strips * l->nslots; }
static inline size_t wh3_lay_at(const wh3_layout *l, size_t slot, size_t strip)
{
    size_t gr = wh3_lay_group(l), g = strip / gr;
    return wh3_lay_group_start(l, g) + slot * wh3_lay_group_strips(l, g) + strip % gr;
}

#include "wh3_kernels.h"
size_t wh3_tape_stage_len(const wh3_tape *t, const wh3_layout *lay, size_t g);
size_t wh3_tape_extra_len(const wh3_tape *t, const wh3_layout *lay, size_t g);
void wh3_tape_stage_rows(const wh3_tape *t, const wh3_rows *rows, const wh3_layout *lay, size_t g,
                         wh3_blk *stage, size_t from, size_t to);
void wh3_tape_exec_group(const wh3_tape *t, const wh3_kernel_table *k, const wh3_layout *lay, size_t g,
                         const wh3_blk *stage, wh3_blk *d, wh3_blk *x, size_t from, size_t to);
void wh3_tape_sum_cols(const wh3_blk *d, size_t gs, const uint32_t *cols, size_t ncols, wh3_blk out[WH3_GROUP_MAX]);
void wh3_tape_put_blocks(uint8_t *out, size_t len, const wh3_blk *blks);

/* Intermediate blocks D in strip-major groups (layout nslots = N). */
typedef struct wh3_strips {
    bool sized;
    wh3_layout lay;
    wh3_blkv blocks;
} wh3_strips;
void wh3_strips_reset(wh3_strips *s, size_t n, size_t strips);
void wh3_strips_free(wh3_strips *s);
/* First block of group g's chunk (chunks are disjoint, group 0 first). */
static inline wh3_blk *wh3_strips_chunk(wh3_strips *s, size_t g) { return s->blocks.p + wh3_lay_group_start(&s->lay, g); }
void wh3_strips_xor_cols(const wh3_strips *s, const uint32_t *cols, size_t ncols, uint8_t *out);

void wh3_tape_run_group(const wh3_tape *t, const wh3_kernel_table *k, const wh3_rows *rows, size_t strips,
                        size_t g, wh3_blkv *scratch, wh3_blk *out);

#endif
