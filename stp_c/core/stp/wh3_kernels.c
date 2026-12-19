/*
 * wh3_kernels.c -- Wirehair V3 portable kernel table, run-time selection
 * and GF(2^64) arithmetic. Port of Rust src/wirehair3/kernels.rs and
 * kernels/scalar.rs (see wh3_kernels.h).
 */
#include "wh3_kernels.h"

#include <string.h>

/* ---- GF(2^64) ---- */

/* 64x64 -> 128 carry-less multiply, 4-bit windows of b. */
static void clmul64(uint64_t a, uint64_t b, uint64_t *rlo, uint64_t *rhi)
{
    uint64_t tlo[16], thi[16];
    tlo[0] = thi[0] = 0;
    for (unsigned n = 1; n < 16; n++) {
        uint64_t l = 0, h = 0;
        for (unsigned bit = 0; bit < 4; bit++)
            if (n >> bit & 1) {
                l ^= a << bit;
                h ^= bit ? a >> (64 - bit) : 0;
            }
        tlo[n] = l;
        thi[n] = h;
    }
    uint64_t lo = 0, hi = 0;
    for (int i = 15; i >= 0; i--) {
        /* (hi, lo) <<= 4 then add window i */
        hi = (hi << 4) | (lo >> 60);
        lo <<= 4;
        unsigned w = (unsigned)(b >> (4 * i)) & 15;
        lo ^= tlo[w];
        hi ^= thi[w];
    }
    *rlo = lo;
    *rhi = hi;
}

uint64_t wh3_kernels_gf64_mul(uint64_t a, uint64_t b)
{
    uint64_t lo, hi;
    clmul64(a, b, &lo, &hi);
    return wh3_kernels_gf64_reduce(lo, hi);
}

static uint64_t spread32(uint64_t x)
{
    x &= 0xFFFFFFFFu;
    x = (x | (x << 16)) & UINT64_C(0x0000FFFF0000FFFF);
    x = (x | (x << 8)) & UINT64_C(0x00FF00FF00FF00FF);
    x = (x | (x << 4)) & UINT64_C(0x0F0F0F0F0F0F0F0F);
    x = (x | (x << 2)) & UINT64_C(0x3333333333333333);
    return (x | (x << 1)) & UINT64_C(0x5555555555555555);
}

uint64_t wh3_kernels_gf64_sqr(uint64_t a) { return wh3_kernels_gf64_reduce(spread32(a), spread32(a >> 32)); }

/* 128-bit polynomial (lo, hi) helpers for the inverse. */
typedef struct {
    uint64_t lo, hi;
} p128;

static unsigned p128_deg(p128 x) /* x != 0 */
{
    if (x.hi) {
        unsigned d = 127;
        while (!(x.hi >> (d - 64)))
            d--;
        return d;
    }
    unsigned d = 63;
    while (!(x.lo >> d))
        d--;
    return d;
}

static p128 p128_shl(p128 x, unsigned j) /* j < 128 */
{
    p128 r;
    if (j == 0)
        return x;
    if (j >= 64) {
        r.hi = x.lo << (j - 64);
        r.lo = 0;
    } else {
        r.hi = (x.hi << j) | (x.lo >> (64 - j));
        r.lo = x.lo << j;
    }
    return r;
}

/* Binary extended Euclid (a != 0). */
uint64_t wh3_kernels_gf64_inv(uint64_t a)
{
    p128 u = { a, 0 }, v = { WH3_GF64_POLY, 1 };
    p128 g1 = { 1, 0 }, g2 = { 0, 0 };
    if (a == 0)
        return 0;
    while (!(u.lo == 1 && u.hi == 0)) {
        unsigned du = p128_deg(u), dv = p128_deg(v), j;
        if (du < dv) {
            p128 t = u;
            u = v;
            v = t;
            t = g1;
            g1 = g2;
            g2 = t;
            j = dv - du;
        } else {
            j = du - dv;
        }
        p128 s = p128_shl(v, j);
        u.lo ^= s.lo;
        u.hi ^= s.hi;
        s = p128_shl(g2, j);
        g1.lo ^= s.lo;
        g1.hi ^= s.hi;
    }
    return g1.lo;
}

static uint64_t sq_n(uint64_t x, unsigned n)
{
    while (n--)
        x = wh3_kernels_gf64_sqr(x);
    return x;
}

uint64_t wh3_kernels_gf64_inv_itoh_tsujii(uint64_t a)
{
    uint64_t b2 = wh3_kernels_gf64_mul(sq_n(a, 1), a);
    uint64_t b3 = wh3_kernels_gf64_mul(sq_n(b2, 1), a);
    uint64_t b6 = wh3_kernels_gf64_mul(sq_n(b3, 3), b3);
    uint64_t b7 = wh3_kernels_gf64_mul(sq_n(b6, 1), a);
    uint64_t b14 = wh3_kernels_gf64_mul(sq_n(b7, 7), b7);
    uint64_t b15 = wh3_kernels_gf64_mul(sq_n(b14, 1), a);
    uint64_t b30 = wh3_kernels_gf64_mul(sq_n(b15, 15), b15);
    uint64_t b31 = wh3_kernels_gf64_mul(sq_n(b30, 1), a);
    uint64_t b62 = wh3_kernels_gf64_mul(sq_n(b31, 31), b31);
    uint64_t b63 = wh3_kernels_gf64_mul(sq_n(b62, 1), a);
    return wh3_kernels_gf64_sqr(b63);
}

/* ---- scalar kernels (shared with the NEON table) ---- */

void wh3_kernels_scalar_xor_into(uint8_t *dst, const uint8_t *src, size_t len);
void wh3_kernels_scalar_xor_many(uint8_t *dst, const uint8_t *const *srcs, size_t nsrcs, size_t len, bool accumulate);
void wh3_kernels_scalar_mul_x_xor_into(uint8_t *dst, const uint8_t *src, size_t len);
void wh3_kernels_scalar_xtime_xor(uint8_t *dst, const uint8_t *src, size_t len);

void wh3_kernels_scalar_xor_into(uint8_t *dst, const uint8_t *src, size_t len)
{
    for (size_t o = 0; o + 8 <= len; o += 8)
        wh3_st64(dst + o, wh3_ld64(dst + o) ^ wh3_ld64(src + o));
}

void wh3_kernels_scalar_xor_many(uint8_t *dst, const uint8_t *const *srcs, size_t nsrcs, size_t len, bool accumulate)
{
    const uint8_t *first = accumulate ? NULL : srcs[0];
    const uint8_t *const *rest = accumulate ? srcs : srcs + 1;
    size_t nrest = accumulate ? nsrcs : nsrcs - 1;
    for (size_t off = 0; off + 64 <= len; off += 64) {
        uint64_t acc[8];
        const uint8_t *init = first ? first + off : dst + off;
        for (int w = 0; w < 8; w++)
            acc[w] = wh3_ld64(init + w * 8);
        for (size_t s = 0; s < nrest; s++) {
            const uint8_t *p = rest[s] + off;
            for (int w = 0; w < 8; w++)
                acc[w] ^= wh3_ld64(p + w * 8);
        }
        for (int w = 0; w < 8; w++)
            wh3_st64(dst + off + w * 8, acc[w]);
    }
}

void wh3_kernels_scalar_mul_x_xor_into(uint8_t *dst, const uint8_t *src, size_t len)
{
    for (size_t o = 0; o + 8 <= len; o += 8)
        wh3_st64(dst + o, wh3_ld64(dst + o) ^ wh3_kernels_gf64_mul_x(wh3_ld64(src + o)));
}

void wh3_kernels_scalar_xtime_xor(uint8_t *dst, const uint8_t *src, size_t len)
{
    for (size_t o = 0; o + 8 <= len; o += 8)
        wh3_st64(dst + o, wh3_kernels_gf64_mul_x(wh3_ld64(dst + o)) ^ wh3_ld64(src + o));
}

/* Nibble tables: t[i][n] = c * (n x^(4i)). */
static void tables(uint64_t c, uint64_t t[16][16])
{
    uint64_t base = c;
    for (int i = 0; i < 16; i++) {
        uint64_t b1 = base;
        uint64_t b2 = wh3_kernels_gf64_mul_x(b1);
        uint64_t b4 = wh3_kernels_gf64_mul_x(b2);
        uint64_t b8 = wh3_kernels_gf64_mul_x(b4);
        for (unsigned n = 0; n < 16; n++) {
            uint64_t v = 0;
            if (n & 1) v ^= b1;
            if (n & 2) v ^= b2;
            if (n & 4) v ^= b4;
            if (n & 8) v ^= b8;
            t[i][n] = v;
        }
        base = wh3_kernels_gf64_mul_x(b8);
    }
}

static uint64_t mul_tab(const uint64_t t[16][16], uint64_t s)
{
    uint64_t r = 0;
    for (int i = 0; i < 16; i++)
        r ^= t[i][(s >> (4 * i)) & 15];
    return r;
}

static void scalar_muladd(uint8_t *dst, const uint8_t *src, size_t len, uint64_t c)
{
    if (c == 0)
        return;
    if (c == 1) {
        wh3_kernels_scalar_xor_into(dst, src, len);
        return;
    }
    if (c == 2) {
        wh3_kernels_scalar_mul_x_xor_into(dst, src, len);
        return;
    }
    uint64_t t[16][16];
    tables(c, t);
    for (size_t o = 0; o + 8 <= len; o += 8)
        wh3_st64(dst + o, wh3_ld64(dst + o) ^ mul_tab((const uint64_t(*)[16])t, wh3_ld64(src + o)));
}

static void scalar_mul_in_place(uint8_t *dst, size_t len, uint64_t c)
{
    if (c == 1)
        return;
    uint64_t t[16][16];
    tables(c, t);
    for (size_t o = 0; o + 8 <= len; o += 8)
        wh3_st64(dst + o, mul_tab((const uint64_t(*)[16])t, wh3_ld64(dst + o)));
}

const wh3_kernel_table wh3_kernels_scalar_table = {
    "scalar",
    false,
    wh3_kernels_scalar_xor_into,
    wh3_kernels_scalar_xor_many,
    wh3_kernels_scalar_mul_x_xor_into,
    wh3_kernels_scalar_xtime_xor,
    scalar_muladd,
    scalar_mul_in_place,
};

const wh3_kernel_table *wh3_kernels_select(void)
{
    const wh3_kernel_table *t = wh3_kernels_neon_table();
    return t ? t : &wh3_kernels_scalar_table;
}
