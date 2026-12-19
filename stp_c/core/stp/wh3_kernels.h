/*
 * wh3_kernels.h -- Wirehair V3 kernel dispatch: bulk block operations
 * behind one function table selected once at run time, plus GF(2^64)
 * scalar arithmetic. Port of Rust src/wirehair3/kernels.rs,
 * kernels/scalar.rs (wh3_kernels.c) and kernels/neon.rs
 * (wh3_kernels_neon.c: PMULL via vmull_p64 on AArch64, detected at run
 * time; every backend produces the scalar bytes).
 *
 * Block data is a sequence of 8-byte little-endian words, each one
 * GF(2^64) element modulo x^64 + x^4 + x^3 + x + 1. Lengths are in bytes,
 * a multiple of 8 (xor_many: a multiple of 64).
 */
#ifndef STP_WH3_KERNELS_H
#define STP_WH3_KERNELS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Low bits of the reduction polynomial x^64 + x^4 + x^3 + x + 1. */
#define WH3_GF64_POLY ((uint64_t)0x1B)

/* Bulk operations on equal-length blocks (Rust KernelTable). */
typedef struct {
    const char *name;
    /* muladd runs on a hardware carry-less multiply (not the portable
     * table method): symbolic small-K encoding pays off for larger K. */
    bool fast_mul;
    /* dst ^= src */
    void (*xor_into)(uint8_t *dst, const uint8_t *src, size_t len);
    /* dst = XOR of srcs[0..nsrcs) (or dst ^= XOR of srcs when accumulate),
     * one 64-byte strip at a time so each destination strip is stored once.
     * nsrcs must be >= 1 unless accumulate. len a multiple of 64. */
    void (*xor_many)(uint8_t *dst, const uint8_t *const *srcs, size_t nsrcs, size_t len, bool accumulate);
    /* dst ^= x * src, word by word. */
    void (*mul_x_xor_into)(uint8_t *dst, const uint8_t *src, size_t len);
    /* dst = x * dst ^ src (Horner step). */
    void (*xtime_xor)(uint8_t *dst, const uint8_t *src, size_t len);
    /* dst ^= c * src in GF(2^64), word by word. */
    void (*muladd)(uint8_t *dst, const uint8_t *src, size_t len, uint64_t c);
    /* dst = c * dst in GF(2^64), word by word. */
    void (*mul_in_place)(uint8_t *dst, size_t len, uint64_t c);
} wh3_kernel_table;

/* The portable table (always available). */
extern const wh3_kernel_table wh3_kernels_scalar_table;

/* The NEON/PMULL table, or NULL where this build or CPU lacks PMULL. */
const wh3_kernel_table *wh3_kernels_neon_table(void);

/* select(): the best kernel table for this CPU (cached after first call). */
const wh3_kernel_table *wh3_kernels_select(void);

/* GF(2^64) product, square, inverse (a != 0). */
uint64_t wh3_kernels_gf64_mul(uint64_t a, uint64_t b);
uint64_t wh3_kernels_gf64_sqr(uint64_t a);
uint64_t wh3_kernels_gf64_inv(uint64_t a);
/* Reference inverse (Itoh-Tsujii chain), for tests. */
uint64_t wh3_kernels_gf64_inv_itoh_tsujii(uint64_t a);

static inline uint64_t wh3_kernels_gf64_mul_x(uint64_t a)
{
    return (a << 1) ^ (((uint64_t)0 - (a >> 63)) & WH3_GF64_POLY);
}

/* Reduces a 128-bit carry-less product (lo, hi) modulo the polynomial. */
static inline uint64_t wh3_kernels_gf64_reduce(uint64_t lo, uint64_t hi)
{
    uint64_t t = (hi >> 63) ^ (hi >> 61) ^ (hi >> 60);
    return lo ^ hi ^ (hi << 1) ^ (hi << 3) ^ (hi << 4) ^ t ^ (t << 1) ^ (t << 3) ^ (t << 4);
}

/* Hints the CPU to fetch the cache line at p (no effect where unsupported). */
static inline void wh3_kernels_prefetch(const void *p)
{
#if defined(__GNUC__) || defined(__clang__)
    __builtin_prefetch(p, 0, 3);
#else
    (void)p;
#endif
}

/* Little-endian 64-bit load/store (unaligned-safe). */
static inline uint64_t wh3_ld64(const uint8_t *b)
{
    return (uint64_t)b[0] | (uint64_t)b[1] << 8 | (uint64_t)b[2] << 16 | (uint64_t)b[3] << 24 |
           (uint64_t)b[4] << 32 | (uint64_t)b[5] << 40 | (uint64_t)b[6] << 48 | (uint64_t)b[7] << 56;
}
static inline void wh3_st64(uint8_t *b, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        b[i] = (uint8_t)(v >> (8 * i));
}

/* Count trailing zeros of a nonzero word. */
static inline unsigned wh3_ctz64(uint64_t x)
{
#if defined(__GNUC__) || defined(__clang__)
    return (unsigned)__builtin_ctzll(x);
#else
    unsigned n = 0;
    while (!(x & 1)) {
        x >>= 1;
        n++;
    }
    return n;
#endif
}

/* 128-bit row mask (Rust u128 masks; 32-bit targets have no __int128).
 * Bit r is (r < 64 ? lo : hi) bit r % 64. */
typedef struct {
    uint64_t lo, hi;
} wh3_m128;

static inline bool wh3_m128_test(wh3_m128 m, unsigned r)
{
    return ((r < 64 ? m.lo >> r : m.hi >> (r - 64)) & 1) != 0;
}
static inline void wh3_m128_set(wh3_m128 *m, unsigned r)
{
    if (r < 64)
        m->lo |= (uint64_t)1 << r;
    else
        m->hi |= (uint64_t)1 << (r - 64);
}
static inline bool wh3_m128_is_zero(wh3_m128 m) { return (m.lo | m.hi) == 0; }
/* Lowest set bit index of a nonzero mask; clears it. */
static inline unsigned wh3_m128_pop_low(wh3_m128 *m)
{
    if (m->lo) {
        unsigned r = wh3_ctz64(m->lo);
        m->lo &= m->lo - 1;
        return r;
    }
    unsigned r = 64 + wh3_ctz64(m->hi);
    m->hi &= m->hi - 1;
    return r;
}

#endif
