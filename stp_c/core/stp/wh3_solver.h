/*
 * wh3_solver.h -- Wirehair V3 linear solver (C port of Rust STP
 * src/wirehair3/solver.rs): inactivation peeling over GF(2), symbolic
 * propagation over the inactive columns, GF(2) Gauss-Jordan on residual
 * rows, the binary pencil on the heavy rows, back substitution. The
 * matrix-only plan (wh3_plan_job) records every block operation on a tape
 * (wh3_tape.h); the data work is the tape run per strip group.
 */
#ifndef CX_STP_WH3_SOLVER_H
#define CX_STP_WH3_SOLVER_H

#include "wh3_gj.h"
#include "wh3_kernels.h"
#include "wh3_prf.h"
#include "wh3_tape.h"

/* Static per-descriptor graph: parameters, keys and the precode/tags. */
typedef struct wh3_graph {
    wh3_prf_pc_params pm;
    wh3_prf_keys keys;
    wh3_prf_precode pre;
} wh3_graph;

/* Reusable scratch for a plan; buffers keep their capacity. */
typedef struct wh3_workspace {
    wh3_u32v pass2_ops;
    wh3_u32v row_off, row_cols, col_off, col_rows, col_fill;
    wh3_u64v row_hot; /* peel row state: degree << 32 | xor of active columns */
    wh3_u8v row_used, col_state;
    wh3_u32v col_uidx, queue;
    wh3_p32v order;
    wh3_u32v inactive;
    wh3_u64v fbits;
    wh3_p64v hcol, hmask;
    wh3_u32v hsrc;
    wh3_u8v hpat;
    wh3_u32v resid_rows;
    wh3_u64v dense, heavy_a, heavy_b;
    wh3_gj_ws gj;
    wh3_u64v bucket_bits;
    wh3_u32v tmp_cols; /* wh3_col */
    wh3_u32v row_pos;
    wh3_u32v bkt_off, bkt_cur, bkt_cols;
    wh3_blkv scratch;
    wh3_tape tape;   /* the recorded data work of the last plan */
    size_t last_inactive;
    wh3_u32v out_cols; /* wh3_col supports of requested outputs (max_supp_deg each) */
    wh3_u64v out_mask;
} wh3_workspace;

void wh3_workspace_free(wh3_workspace *ws);

enum { WH3_SOLVE_OK = 0, WH3_SOLVE_RANK_DEFICIENT, WH3_SOLVE_BAD_SEED, WH3_SOLVE_TOO_MANY_INACTIVE };
/* PlanJob step results: WH3_PLAN_MORE, or a WH3_SOLVE_* outcome. */
#define WH3_PLAN_MORE (-1)

/* Final-D single blocks from the state before pass 2 (see Rust DirectForm). */
typedef struct wh3_direct_form {
    wh3_u64v fbits;
    size_t uw, n;
    wh3_u32v inactive;
    wh3_u8v col_state;
} wh3_direct_form;
void wh3_direct_form_push_sum(const wh3_direct_form *df, wh3_tape *tape, const wh3_col *cols, size_t ncols,
                              wh3_u64v *mask);
size_t wh3_direct_form_bytes(const wh3_direct_form *df);
void wh3_direct_form_free(wh3_direct_form *df);

typedef struct wh3_peel_state {
    size_t mrx;
    wh3_u32v deg1;
    size_t pkt_head, pkt_tail, pre_top;
    wh3_i32v parent, next;
    wh3_u32v val;
    int32_t bucket[24];
    size_t peak;
} wh3_peel_state;

typedef struct wh3_peel_run {
    wh3_peel_state st;
    wh3_u32v live;
    bool live_ready;
    wh3_u32v u_buf;
} wh3_peel_run;

/* The matrix plan as a resumable computation (Rust PlanJob). Zero-init
 * (or wh3_plan_job_init) for a full plan; wh3_plan_job_with_outputs for a
 * plan of single output blocks. */
typedef struct wh3_plan_job {
    uint8_t phase;
    size_t i;
    bool has_peel;
    wh3_peel_run peel;
    size_t u, uw;
    bool use_buckets;
    uint32_t hgrp;
    bool per_col;
    size_t fweight;
    uint32_t bucket0;
    size_t q;
    uint32_t rhs0;
    wh3_gj_run gj;
    wh3_p32v pivots;
    wh3_szv free_cols;
    size_t slab;
    wh3_u32v outs;
    bool want_outs, out_direct;
    size_t out_srcs;
    bool out_forced;
} wh3_plan_job;

void wh3_plan_job_init(wh3_plan_job *job);
/* Takes a copy of outs[0..n]. */
void wh3_plan_job_with_outputs(wh3_plan_job *job, const uint32_t *outs, size_t n);
void wh3_plan_job_free(wh3_plan_job *job);
static inline bool wh3_plan_job_done(const wh3_plan_job *job) { return job->phase == 26; }
/* Runs plan work until *budget is spent (at least one item). Returns
 * WH3_PLAN_MORE or a WH3_SOLVE_* result (then the job is done). */
int wh3_plan_job_step(wh3_plan_job *job, const wh3_graph *g, const uint32_t *ids, size_t nids, wh3_workspace *ws,
                      int64_t *budget);
/* After a finished plan that recorded pass 2: moves the direct form out of ws. */
void wh3_plan_job_take_direct_form(const wh3_plan_job *job, wh3_workspace *ws, size_t n, wh3_direct_form *out);

/* Whole plan. */
int wh3_plan(const wh3_graph *g, const uint32_t *ids, size_t nids, wh3_workspace *ws);

/* Runs f(ctx, i) for i in 0..n, possibly on several threads (caller-supplied). */
typedef struct wh3_parallel_for {
    void (*run)(void *self, size_t n, void (*f)(void *ctx, size_t i), void *ctx);
    void *self;
} wh3_parallel_for;

/* Runs a recorded tape into d (reset for sb-byte blocks), one strip group per task. */
void wh3_exec_tape(const wh3_tape *t, const wh3_kernel_table *k, const wh3_rows *src, size_t sb, size_t n,
                   wh3_strips *d, const wh3_parallel_for *par);
/* plan + tape over every strip into d (n*sb bytes, block-major). */
int wh3_solve(const wh3_graph *g, const wh3_kernel_table *k, const uint32_t *ids, size_t nids, const wh3_rows *src,
              size_t block_bytes, wh3_workspace *ws, uint8_t *d);

#endif
