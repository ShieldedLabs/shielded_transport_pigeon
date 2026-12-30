/*
 * wh3_prf.h -- Wirehair V3: parameter schedule, SipHash-2-4 PRF key
 * derivation, packet support sampler and precode/tag builder.
 * Port of Rust src/wirehair3/prf.rs (itself upstream codec/v3/wh3_prf.cpp,
 * serial; Pc16 paths plus regime E up to K 60000). Byte-identical to the Rust.
 *
 * Allocation is explicit: wh3_prf_precode owns malloc'd arrays (reused and
 * grown across builds, freed by wh3_prf_precode_free); a precode job owns
 * its scratch until it finishes or wh3_prf_precode_job_free.
 */
#ifndef STP_WH3_PRF_H
#define STP_WH3_PRF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Pc16 limit: upstream (WHV3K002) regime Pc16 covers K <= 58368; above it
 * is regime E (Pc32, 32-bit column ids). */
#define WH3_PRF_MAX_PC16_K 58368u
/* Largest K this port supports (STP's ceiling); upstream goes to 262144. */
#define WH3_PRF_MAX_K 60000u
#define WH3_PRF_MIN_BLOCKS 2u
/* Column id: 32-bit so Pc32 (N > 65535, K > 58368) fits; upstream uses
 * u16 for Pc16 and u32 for Pc32, with the same values. */
typedef uint32_t wh3_col;
#define WH3_PRF_SENTINEL ((wh3_col)0xFFFFFFFFu)
/* Largest rule.max_supp_deg: support rows are at most this many columns. */
#define WH3_PRF_MAX_SUPP_DEG 6u

typedef struct {
    uint32_t a, p, draw_w, max_supp_deg;
    uint8_t sel_t0, sel_t1, d0_a, d0_p, d1_a, d1_p, d2_a;
} wh3_prf_support_rule;

typedef struct {
    uint32_t k, s, h, n, p, a, tag_m, tag_dim, c0, c1, default_ucap;
    wh3_prf_support_rule rule;
} wh3_prf_pc_params;

typedef struct {
    uint64_t sup_k0, sup_k1, chk_k0, chk_k1, tag_k0, tag_k1;
} wh3_prf_keys;

/* 96-bit heavy tag: two 48-bit column masks. */
typedef struct {
    uint64_t a, b;
} wh3_prf_tag96;

/* get_pc_params: K in 2..=WH3_PRF_MAX_K (60000); false (out untouched) otherwise. */
bool wh3_prf_get_pc_params(uint32_t k, wh3_prf_pc_params *out);

/* SipHash-2-4 of one 8-byte little-endian message word. */
uint64_t wh3_prf_siphash24_u64(uint64_t k0, uint64_t k1, uint64_t m);

/* WHV3K002: m0 = profile, m1 = (seed ^ default_seed_offset(K)) | K << 32. */
wh3_prf_keys wh3_prf_derive_prf_keys_konly(uint64_t profile_id, uint32_t seed, uint32_t k);

/* sample_support: the support columns of packet pkt_id into out[0..deg),
 * unused slots of out set to WH3_PRF_SENTINEL. Returns the degree, or -1
 * where Rust returns None (bad rule / all 16 retries rejected). */
int wh3_prf_sample_support(const wh3_prf_pc_params *pm, const wh3_prf_keys *keys, uint32_t pkt_id, wh3_col out[WH3_PRF_MAX_SUPP_DEG], uint32_t start_retry);

/* sample_support_batch: out holds count rows of pm->rule.max_supp_deg
 * columns, for ids[i], or id_base + i (wrapping) when ids is NULL.
 * false where any row fails. */
bool wh3_prf_sample_support_batch(const wh3_prf_pc_params *pm, const wh3_prf_keys *keys, const uint32_t *ids, uint32_t id_base, size_t count, wh3_col *out);

/* Output of the precode/tag builder (Rust Precode). Lengths: offsets s+1,
 * cols nnz (= offsets[s]), tag_coords_3 3n, tag_r 3*tag_m. *_cap are the
 * allocated element counts. Zero-initialize before first use. */
typedef struct {
    uint32_t *offsets;
    wh3_col *cols;
    uint8_t *tag_coords_3;
    wh3_prf_tag96 *tag_r;
    size_t offsets_len, cols_len, tag_coords_3_len, tag_r_len;
    size_t offsets_cap, cols_cap, tag_coords_3_cap, tag_r_cap;
} wh3_prf_precode;

void wh3_prf_precode_free(wh3_prf_precode *p);

/* Step results (Rust Option<bool>: None = MORE, Some(false) = FAIL,
 * Some(true) = OK). NOMEM is C only: an allocation failed; the job is
 * finished (free it). */
enum {
    WH3_PRF_STEP_NOMEM = -2,
    WH3_PRF_STEP_MORE = -1,
    WH3_PRF_STEP_FAIL = 0,
    WH3_PRF_STEP_OK = 1,
};

/* Counter-mode SipHash stream (SipStream). */
typedef struct {
    uint64_t k0, k1, ctr;
    uint32_t cached_hi;
    bool has_hi;
} wh3_prf_sip_stream;

enum { WH3_PRF_TAG_START = 0, WH3_PRF_TAG_POOL = 1, WH3_PRF_TAG_LATTICE = 2 };

/* Resumable build_precode_and_tags (Rust PrecodeJob). */
typedef struct {
    wh3_prf_pc_params pm;
    wh3_prf_keys keys;
    uint8_t phase;
    size_t i;
    wh3_prf_sip_stream rng;
    wh3_col *col_rows; /* n * (c0 + c1), phases 1..3 */
    uint32_t *row_deg;  /* s, phases 1..3 */
    int tag;            /* WH3_PRF_TAG_* */
    wh3_col *pool;     /* TAG_POOL: tag_m^2 entries */
    uint8_t sb[3][128]; /* TAG_LATTICE state */
    uint32_t u, v, w, dx, dy, dz;
} wh3_prf_precode_job;

/* PrecodeJob::new. Allocates nothing. */
void wh3_prf_precode_job_init(wh3_prf_precode_job *job, const wh3_prf_pc_params *pm, const wh3_prf_keys *keys);
/* Frees the job's scratch (safe on a finished or never-stepped job). */
void wh3_prf_precode_job_free(wh3_prf_precode_job *job);
/* PrecodeJob::step: runs until *budget work units are spent (at least one
 * item). Returns WH3_PRF_STEP_*; the job's scratch is released on finish. */
int wh3_prf_precode_job_step(wh3_prf_precode_job *job, wh3_prf_precode *out, int64_t *budget);

/* build_precode_and_tags: whole build. WH3_PRF_STEP_OK / FAIL / NOMEM. */
int wh3_prf_build_precode_and_tags(const wh3_prf_pc_params *pm, const wh3_prf_keys *keys, wh3_prf_precode *out);

/* chunk_end: items of a loop over i..n that fit in *budget at cost each,
 * at least one; charges *budget. (Rust duplicates this in prf.rs and
 * solver.rs; shared here.) */
static inline size_t wh3_prf_chunk_end(size_t i, size_t n, int64_t *budget, int64_t cost)
{
    int64_t room = *budget / cost;
    if (room < 1)
        room = 1;
    size_t hi = (size_t)room > n - i ? n : i + (size_t)room;
    *budget -= (int64_t)(hi - i) * cost;
    return hi;
}

#endif
