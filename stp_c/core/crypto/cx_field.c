/*
 * cx_field.c -- arithmetic modulo p = 2^255 - 19 in radix 2^51,
 * shared by X25519 and Ed25519. All operations are constant time.
 */
#include "cx_internal.h"
#include "cx_crypto.h"

#define M51 ((uint64_t)0x7ffffffffffff)

void cx_fe_0(cx_fe h) { for (int i = 0; i < 5; i++) h[i] = 0; }
void cx_fe_1(cx_fe h) { cx_fe_0(h); h[0] = 1; }
void cx_fe_copy(cx_fe h, const cx_fe f) { for (int i = 0; i < 5; i++) h[i] = f[i]; }

void cx_fe_frombytes(cx_fe h, const uint8_t s[32])
{
    h[0] = cx_ld64(s) & M51;
    h[1] = (cx_ld64(s + 6) >> 3) & M51;
    h[2] = (cx_ld64(s + 12) >> 6) & M51;
    h[3] = (cx_ld64(s + 19) >> 1) & M51;
    h[4] = (cx_ld64(s + 24) >> 12) & M51; /* drops bit 255 */
}

/* One carry pass; afterwards limbs 1..4 < 2^51 and limb 0 < 2^51 + 2^18. */
static void carry(cx_fe h)
{
    uint64_t c;
    c = h[0] >> 51; h[0] &= M51; h[1] += c;
    c = h[1] >> 51; h[1] &= M51; h[2] += c;
    c = h[2] >> 51; h[2] &= M51; h[3] += c;
    c = h[3] >> 51; h[3] &= M51; h[4] += c;
    c = h[4] >> 51; h[4] &= M51; h[0] += c * 19;
}

void cx_fe_tobytes(uint8_t s[32], const cx_fe f)
{
    cx_fe h;
    cx_fe_copy(h, f);
    carry(h);
    carry(h);
    /* Now h < 2^255 + small. q = 1 iff h >= p, i.e. h + 19 >= 2^255. */
    uint64_t q = (h[0] + 19) >> 51;
    q = (h[1] + q) >> 51;
    q = (h[2] + q) >> 51;
    q = (h[3] + q) >> 51;
    q = (h[4] + q) >> 51;
    h[0] += 19 * q;           /* h - q*p = h + 19q - q*2^255 */
    uint64_t c;
    c = h[0] >> 51; h[0] &= M51; h[1] += c;
    c = h[1] >> 51; h[1] &= M51; h[2] += c;
    c = h[2] >> 51; h[2] &= M51; h[3] += c;
    c = h[3] >> 51; h[3] &= M51; h[4] += c;
    h[4] &= M51;              /* subtract q*2^255 */
    cx_st64(s, h[0] | (h[1] << 51));
    cx_st64(s + 8, (h[1] >> 13) | (h[2] << 38));
    cx_st64(s + 16, (h[2] >> 26) | (h[3] << 25));
    cx_st64(s + 24, (h[3] >> 39) | (h[4] << 12));
}

void cx_fe_add(cx_fe h, const cx_fe f, const cx_fe g)
{
    for (int i = 0; i < 5; i++) h[i] = f[i] + g[i];
}

/* h = f - g + 8p, then carried: requires g limbs < 2^54 - 152. */
void cx_fe_sub(cx_fe h, const cx_fe f, const cx_fe g)
{
    h[0] = f[0] + (uint64_t)0x3fffffffffff68 - g[0];
    h[1] = f[1] + (uint64_t)0x3ffffffffffff8 - g[1];
    h[2] = f[2] + (uint64_t)0x3ffffffffffff8 - g[2];
    h[3] = f[3] + (uint64_t)0x3ffffffffffff8 - g[3];
    h[4] = f[4] + (uint64_t)0x3ffffffffffff8 - g[4];
    carry(h);
}

void cx_fe_neg(cx_fe h, const cx_fe f)
{
    cx_fe z;
    cx_fe_0(z);
    cx_fe_sub(h, z, f);
}

static void reduce128(cx_fe h, cx_u128 r0, cx_u128 r1, cx_u128 r2,
                      cx_u128 r3, cx_u128 r4)
{
    r1 += r0 >> 51; h[0] = (uint64_t)r0 & M51;
    r2 += r1 >> 51; h[1] = (uint64_t)r1 & M51;
    r3 += r2 >> 51; h[2] = (uint64_t)r2 & M51;
    r4 += r3 >> 51; h[3] = (uint64_t)r3 & M51;
    cx_u128 t = (cx_u128)h[0] + (r4 >> 51) * 19;
    h[4] = (uint64_t)r4 & M51;
    h[0] = (uint64_t)t & M51;
    h[1] += (uint64_t)(t >> 51);
}

void cx_fe_mul(cx_fe h, const cx_fe f, const cx_fe g)
{
    uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    uint64_t g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
    uint64_t g1_19 = 19 * g1, g2_19 = 19 * g2, g3_19 = 19 * g3, g4_19 = 19 * g4;
    cx_u128 r0 = (cx_u128)f0 * g0 + (cx_u128)f1 * g4_19 + (cx_u128)f2 * g3_19 +
                 (cx_u128)f3 * g2_19 + (cx_u128)f4 * g1_19;
    cx_u128 r1 = (cx_u128)f0 * g1 + (cx_u128)f1 * g0 + (cx_u128)f2 * g4_19 +
                 (cx_u128)f3 * g3_19 + (cx_u128)f4 * g2_19;
    cx_u128 r2 = (cx_u128)f0 * g2 + (cx_u128)f1 * g1 + (cx_u128)f2 * g0 +
                 (cx_u128)f3 * g4_19 + (cx_u128)f4 * g3_19;
    cx_u128 r3 = (cx_u128)f0 * g3 + (cx_u128)f1 * g2 + (cx_u128)f2 * g1 +
                 (cx_u128)f3 * g0 + (cx_u128)f4 * g4_19;
    cx_u128 r4 = (cx_u128)f0 * g4 + (cx_u128)f1 * g3 + (cx_u128)f2 * g2 +
                 (cx_u128)f3 * g1 + (cx_u128)f4 * g0;
    reduce128(h, r0, r1, r2, r3, r4);
}

void cx_fe_sq(cx_fe h, const cx_fe f)
{
    uint64_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    uint64_t f0_2 = 2 * f0, f1_2 = 2 * f1;
    uint64_t f3_19 = 19 * f3, f4_19 = 19 * f4;
    cx_u128 r0 = (cx_u128)f0 * f0 + (cx_u128)(2 * f1) * f4_19 +
                 (cx_u128)(2 * f2) * f3_19;
    cx_u128 r1 = (cx_u128)f0_2 * f1 + (cx_u128)(2 * f2) * f4_19 +
                 (cx_u128)f3 * f3_19;
    cx_u128 r2 = (cx_u128)f0_2 * f2 + (cx_u128)f1 * f1 +
                 (cx_u128)(2 * f3) * f4_19;
    cx_u128 r3 = (cx_u128)f0_2 * f3 + (cx_u128)f1_2 * f2 +
                 (cx_u128)f4 * f4_19;
    cx_u128 r4 = (cx_u128)f0_2 * f4 + (cx_u128)f1_2 * f3 + (cx_u128)f2 * f2;
    reduce128(h, r0, r1, r2, r3, r4);
}

void cx_fe_mul_small(cx_fe h, const cx_fe f, uint32_t k)
{
    reduce128(h, (cx_u128)f[0] * k, (cx_u128)f[1] * k, (cx_u128)f[2] * k,
              (cx_u128)f[3] * k, (cx_u128)f[4] * k);
}

void cx_fe_cswap(cx_fe f, cx_fe g, uint64_t bit)
{
    uint64_t mask = (uint64_t)0 - bit;
    for (int i = 0; i < 5; i++) {
        uint64_t x = mask & (f[i] ^ g[i]);
        f[i] ^= x;
        g[i] ^= x;
    }
}

void cx_fe_cmov(cx_fe f, const cx_fe g, uint64_t bit)
{
    uint64_t mask = (uint64_t)0 - bit;
    for (int i = 0; i < 5; i++) f[i] ^= mask & (f[i] ^ g[i]);
}

static void sqn(cx_fe h, const cx_fe f, int n)
{
    cx_fe_sq(h, f);
    while (--n > 0) cx_fe_sq(h, h);
}

/* t = z^(2^250 - 1), z11 = z^11. */
static void pow_2_250_1(cx_fe t, cx_fe z11, const cx_fe z)
{
    cx_fe a, b, c;
    cx_fe_sq(a, z);            /* 2 */
    sqn(b, a, 2);              /* 8 */
    cx_fe_mul(b, b, z);        /* 9 */
    cx_fe_mul(z11, a, b);      /* 11 */
    cx_fe_sq(a, z11);          /* 22 */
    cx_fe_mul(b, b, a);        /* 2^5 - 1 */
    sqn(a, b, 5);
    cx_fe_mul(b, a, b);        /* 2^10 - 1 */
    sqn(a, b, 10);
    cx_fe_mul(a, a, b);        /* 2^20 - 1 */
    sqn(c, a, 20);
    cx_fe_mul(c, c, a);        /* 2^40 - 1 */
    sqn(c, c, 10);
    cx_fe_mul(b, c, b);        /* 2^50 - 1 */
    sqn(a, b, 50);
    cx_fe_mul(a, a, b);        /* 2^100 - 1 */
    sqn(c, a, 100);
    cx_fe_mul(c, c, a);        /* 2^200 - 1 */
    sqn(c, c, 50);
    cx_fe_mul(t, c, b);        /* 2^250 - 1 */
}

void cx_fe_invert(cx_fe out, const cx_fe z)
{
    cx_fe t, z11;
    pow_2_250_1(t, z11, z);
    sqn(t, t, 5);              /* 2^255 - 32 */
    cx_fe_mul(out, t, z11);    /* 2^255 - 21 = p - 2 */
}

void cx_fe_pow22523(cx_fe out, const cx_fe z)
{
    cx_fe t, z11;
    pow_2_250_1(t, z11, z);
    sqn(t, t, 2);              /* 2^252 - 4 */
    cx_fe_mul(out, t, z);      /* 2^252 - 3 */
}

int cx_fe_isnegative(const cx_fe f)
{
    uint8_t s[32];
    cx_fe_tobytes(s, f);
    return s[0] & 1;
}

int cx_fe_iszero(const cx_fe f)
{
    uint8_t s[32];
    cx_fe_tobytes(s, f);
    return cx_is_zero(s, 32);
}
