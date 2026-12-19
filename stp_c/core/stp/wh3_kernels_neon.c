/*
 * wh3_kernels_neon.c -- Wirehair V3 AArch64 kernel table: GF(2^64) muladd
 * and mul_in_place on PMULL (vmull_p64); the XOR kernels are the portable
 * ones. Port of Rust src/wirehair3/kernels/neon.rs. PMULL is detected at
 * run time (getauxval on Linux/Android; always on Apple and when the
 * compiler targets the crypto extension), as core/vendor/hqc/gf2x.c does.
 *
 * WH3_KERNELS_NEON_EMULATE (tests only): builds this table on any target
 * with a portable carry-less multiply in place of vmull_p64, so the
 * reduction logic is checked off-device.
 */
#include "wh3_kernels.h"

void wh3_kernels_scalar_xor_into(uint8_t *dst, const uint8_t *src, size_t len);
void wh3_kernels_scalar_xor_many(uint8_t *dst, const uint8_t *const *srcs, size_t nsrcs, size_t len, bool accumulate);
void wh3_kernels_scalar_mul_x_xor_into(uint8_t *dst, const uint8_t *src, size_t len);
void wh3_kernels_scalar_xtime_xor(uint8_t *dst, const uint8_t *src, size_t len);

#if defined(WH3_KERNELS_NEON_EMULATE)
#define WH3_NEON 1
#define WH3_PMULL_TARGET
static void pmull(uint64_t a, uint64_t b, uint64_t *lo, uint64_t *hi)
{
    uint64_t l = 0, h = 0;
    for (unsigned i = 0; i < 64; i++)
        if (b >> i & 1) {
            l ^= a << i;
            h ^= i ? a >> (64 - i) : 0;
        }
    *lo = l;
    *hi = h;
}
static int have_pmull(void) { return 1; }
#elif defined(__aarch64__) && (defined(__GNUC__) || defined(__clang__)) && \
    (defined(__ARM_FEATURE_AES) || defined(__ARM_FEATURE_CRYPTO) || defined(__APPLE__) || defined(__linux__))
#include <arm_neon.h>
#define WH3_NEON 1
#define WH3_PMULL_TARGET __attribute__((target("aes")))
WH3_PMULL_TARGET static inline void pmull(uint64_t a, uint64_t b, uint64_t *lo, uint64_t *hi)
{
    uint64x2_t v = vreinterpretq_u64_p128(vmull_p64((poly64_t)a, (poly64_t)b));
    *lo = vgetq_lane_u64(v, 0);
    *hi = vgetq_lane_u64(v, 1);
}
#if !defined(__ARM_FEATURE_AES) && !defined(__ARM_FEATURE_CRYPTO) && !defined(__APPLE__)
#include <sys/auxv.h>
#ifndef HWCAP_PMULL
#define HWCAP_PMULL (1 << 4)
#endif
static int have_pmull(void)
{
    static int have = -1;
    if (have < 0)
        have = (getauxval(AT_HWCAP) & HWCAP_PMULL) ? 1 : 0;
    return have;
}
#else
static int have_pmull(void) { return 1; }
#endif
#endif

#if defined(WH3_NEON)
/* c * a: one product, then two folds of the high half by the polynomial. */
WH3_PMULL_TARGET static inline uint64_t mul1(uint64_t a, uint64_t c)
{
    uint64_t lo, hi, tlo, thi, ulo, uhi;
    pmull(a, c, &lo, &hi);
    pmull(hi, WH3_GF64_POLY, &tlo, &thi);
    pmull(thi, WH3_GF64_POLY, &ulo, &uhi);
    (void)uhi;
    return lo ^ tlo ^ ulo;
}

WH3_PMULL_TARGET static void muladd_pmull(uint8_t *dst, const uint8_t *src, size_t len, uint64_t c)
{
    for (size_t o = 0; o + 8 <= len; o += 8)
        wh3_st64(dst + o, wh3_ld64(dst + o) ^ mul1(wh3_ld64(src + o), c));
}

WH3_PMULL_TARGET static void mul_in_place_pmull(uint8_t *dst, size_t len, uint64_t c)
{
    for (size_t o = 0; o + 8 <= len; o += 8)
        wh3_st64(dst + o, mul1(wh3_ld64(dst + o), c));
}

static void neon_muladd(uint8_t *dst, const uint8_t *src, size_t len, uint64_t c)
{
    if (c == 0)
        return;
    if (c == 1)
        wh3_kernels_scalar_xor_into(dst, src, len);
    else if (c == 2)
        wh3_kernels_scalar_mul_x_xor_into(dst, src, len);
    else
        muladd_pmull(dst, src, len, c);
}

static void neon_mul_in_place(uint8_t *dst, size_t len, uint64_t c)
{
    if (c != 1)
        mul_in_place_pmull(dst, len, c);
}

static const wh3_kernel_table neon_table = {
    "neon",
    true,
    wh3_kernels_scalar_xor_into,
    wh3_kernels_scalar_xor_many,
    wh3_kernels_scalar_mul_x_xor_into,
    wh3_kernels_scalar_xtime_xor,
    neon_muladd,
    neon_mul_in_place,
};

const wh3_kernel_table *wh3_kernels_neon_table(void) { return have_pmull() ? &neon_table : NULL; }
#else
const wh3_kernel_table *wh3_kernels_neon_table(void) { return NULL; }
#endif
