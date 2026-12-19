/*
 * cx_ed25519.c -- SHA-512 (FIPS 180-4) and Ed25519 (RFC 8032, 5.1).
 *
 * Signing and key derivation are constant time: the scalar
 * multiplication uses a fixed 4-bit window with a full-scan table
 * select, and reduction modulo L is bit-serial with masked subtraction.
 * Verification handles public data only and reuses the same code.
 */
#include "cx_internal.h"
#include "cx_crypto.h"

/* ------------------------------------------------------------ SHA-512 */

/* Fractional parts of the cube roots of the first 80 primes. */
static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

#define R64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

static void sha512_block(uint64_t st[8], const uint8_t *p)
{
    uint64_t w[80];
    for (int i = 0; i < 16; i++) w[i] = cx_ld64_be(p + 8 * i);
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = R64(w[i - 15], 1) ^ R64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = R64(w[i - 2], 19) ^ R64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint64_t e = st[4], f = st[5], g = st[6], h = st[7];
    for (int i = 0; i < 80; i++) {
        uint64_t t1 = h + (R64(e, 14) ^ R64(e, 18) ^ R64(e, 41)) +
                      ((e & f) ^ (~e & g)) + K512[i] + w[i];
        uint64_t t2 = (R64(a, 28) ^ R64(a, 34) ^ R64(a, 39)) +
                      ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
    cx_wipe(w, sizeof w);
}

void cx_sha512_init(cx_sha512_ctx *c)
{
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
    };
    for (int i = 0; i < 8; i++) c->h[i] = iv[i];
    c->len = 0;
    c->used = 0;
}

void cx_sha512_update(cx_sha512_ctx *c, const void *data, size_t n)
{
    const uint8_t *in = data;
    c->len += n;
    if (c->used) {
        size_t take = 128 - c->used;
        if (take > n) take = n;
        for (size_t i = 0; i < take; i++) c->buf[c->used + i] = in[i];
        c->used += take; in += take; n -= take;
        if (c->used < 128) return;
        sha512_block(c->h, c->buf);
        c->used = 0;
    }
    while (n >= 128) {
        sha512_block(c->h, in);
        in += 128; n -= 128;
    }
    for (size_t i = 0; i < n; i++) c->buf[i] = in[i];
    c->used = n;
}

void cx_sha512_final(cx_sha512_ctx *c, uint8_t out[64])
{
    uint64_t bits = c->len << 3, bits_hi = c->len >> 61;
    size_t u = c->used;
    c->buf[u++] = 0x80;
    if (u > 112) {
        while (u < 128) c->buf[u++] = 0;
        sha512_block(c->h, c->buf);
        u = 0;
    }
    while (u < 112) c->buf[u++] = 0;
    cx_st64_be(c->buf + 112, bits_hi);
    cx_st64_be(c->buf + 120, bits);
    sha512_block(c->h, c->buf);
    for (int i = 0; i < 8; i++) cx_st64_be(out + 8 * i, c->h[i]);
    cx_wipe(c, sizeof *c);
}

void cx_sha512(uint8_t out[64], const void *in, size_t n)
{
    cx_sha512_ctx c;
    cx_sha512_init(&c);
    cx_sha512_update(&c, in, n);
    cx_sha512_final(&c, out);
}

/* ------------------------------------------------- scalars modulo L */
/* L = 2^252 + 27742317777372353535851937790883648493 */

static const uint64_t Lw[4] = {
    0x5812631a5cf5d3edULL, 0x14def9dea2f79cd6ULL,
    0x0000000000000000ULL, 0x1000000000000000ULL,
};

/* r = r - L if r >= L, constant time; r < 2L. */
static void sc_condsub(uint64_t r[4])
{
    uint64_t t[4], borrow = 0;
    for (int i = 0; i < 4; i++) {
        cx_u128 d = (cx_u128)r[i] - Lw[i] - borrow;
        t[i] = (uint64_t)d;
        borrow = (uint64_t)(d >> 127); /* 1 when it wrapped */
    }
    uint64_t keep = 0 - borrow; /* all ones: r < L, keep r */
    for (int i = 0; i < 4; i++) r[i] = (r[i] & keep) | (t[i] & ~keep);
}

/* out = (x as an n-byte little-endian integer) mod L, bit-serial. */
static void sc_reduce(uint64_t out[4], const uint8_t *x, size_t n)
{
    uint64_t r[4] = { 0, 0, 0, 0 };
    for (size_t i = n * 8; i-- > 0;) {
        uint64_t bit = (x[i >> 3] >> (i & 7)) & 1;
        r[3] = (r[3] << 1) | (r[2] >> 63);
        r[2] = (r[2] << 1) | (r[1] >> 63);
        r[1] = (r[1] << 1) | (r[0] >> 63);
        r[0] = (r[0] << 1) | bit;
        sc_condsub(r);
    }
    for (int i = 0; i < 4; i++) out[i] = r[i];
}

static void sc_tobytes(uint8_t s[32], const uint64_t r[4])
{
    for (int i = 0; i < 4; i++) cx_st64(s + 8 * i, r[i]);
}

/* s = (r + k * a) mod L; r, k < L; a any 256-bit value. */
static void sc_muladd(uint8_t s[32], const uint64_t r[4], const uint64_t k[4],
                      const uint8_t a_bytes[32])
{
    uint64_t a[4], p[8] = { 0 };
    uint8_t buf[64];
    for (int i = 0; i < 4; i++) a[i] = cx_ld64(a_bytes + 8 * i);
    for (int i = 0; i < 4; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < 4; j++) {
            cx_u128 t = (cx_u128)k[i] * a[j] + p[i + j] + carry;
            p[i + j] = (uint64_t)t;
            carry = (uint64_t)(t >> 64);
        }
        p[i + 4] = carry;
    }
    uint64_t carry = 0;
    for (int i = 0; i < 8; i++) {
        cx_u128 t = (cx_u128)p[i] + (i < 4 ? r[i] : 0) + carry;
        p[i] = (uint64_t)t;
        carry = (uint64_t)(t >> 64);
    }
    for (int i = 0; i < 8; i++) cx_st64(buf + 8 * i, p[i]);
    uint64_t out[4];
    sc_reduce(out, buf, 64);
    sc_tobytes(s, out);
    cx_wipe(a, sizeof a); cx_wipe(p, sizeof p);
    cx_wipe(buf, sizeof buf); cx_wipe(out, sizeof out);
}

/* 1 if the 32-byte s is below L (public data). */
static int sc_canonical(const uint8_t s[32])
{
    for (int i = 3; i >= 0; i--) {
        uint64_t w = cx_ld64(s + 8 * i);
        if (w < Lw[i]) return 1;
        if (w > Lw[i]) return 0;
    }
    return 0;
}

/* ------------------------------------------------------------- points */
/* Extended twisted Edwards coordinates, a = -1 (RFC 8032, 5.1.4). */

typedef struct { cx_fe X, Y, Z, T; } ge;

static const uint8_t D_bytes[32] = {
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41,
    0x4d, 0x0a, 0x70, 0x00, 0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c,
    0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
};
static const uint8_t D2_bytes[32] = {
    0x59, 0xf1, 0xb2, 0x26, 0x94, 0x9b, 0xd6, 0xeb, 0x56, 0xb1, 0x83, 0x82,
    0x9a, 0x14, 0xe0, 0x00, 0x30, 0xd1, 0xf3, 0xee, 0xf2, 0x80, 0x8e, 0x19,
    0xe7, 0xfc, 0xdf, 0x56, 0xdc, 0xd9, 0x06, 0x24,
};
static const uint8_t SQRTM1_bytes[32] = {
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad,
    0x06, 0x18, 0x43, 0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b,
    0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b,
};
static const uint8_t BX_bytes[32] = {
    0x1a, 0xd5, 0x25, 0x8f, 0x60, 0x2d, 0x56, 0xc9, 0xb2, 0xa7, 0x25, 0x95,
    0x60, 0xc7, 0x2c, 0x69, 0x5c, 0xdc, 0xd6, 0xfd, 0x31, 0xe2, 0xa4, 0xc0,
    0xfe, 0x53, 0x6e, 0xcd, 0xd3, 0x36, 0x69, 0x21,
};
static const uint8_t BY_bytes[32] = {
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
};

static void ge_identity(ge *p)
{
    cx_fe_0(p->X); cx_fe_1(p->Y); cx_fe_1(p->Z); cx_fe_0(p->T);
}

static void ge_base(ge *p)
{
    cx_fe_frombytes(p->X, BX_bytes);
    cx_fe_frombytes(p->Y, BY_bytes);
    cx_fe_1(p->Z);
    cx_fe_mul(p->T, p->X, p->Y);
}

static void ge_add(ge *r, const ge *p, const ge *q)
{
    cx_fe a, b, c, d, e, f, g, h, d2;
    cx_fe_frombytes(d2, D2_bytes);
    cx_fe_sub(a, p->Y, p->X);
    cx_fe_sub(b, q->Y, q->X);
    cx_fe_mul(a, a, b);
    cx_fe_add(b, p->Y, p->X);
    cx_fe_add(c, q->Y, q->X);
    cx_fe_mul(b, b, c);
    cx_fe_mul(c, p->T, q->T);
    cx_fe_mul(c, c, d2);
    cx_fe_mul(d, p->Z, q->Z);
    cx_fe_add(d, d, d);
    cx_fe_sub(e, b, a);
    cx_fe_sub(f, d, c);
    cx_fe_add(g, d, c);
    cx_fe_add(h, b, a);
    cx_fe_mul(r->X, e, f);
    cx_fe_mul(r->Y, g, h);
    cx_fe_mul(r->T, e, h);
    cx_fe_mul(r->Z, f, g);
}

static void ge_double(ge *r, const ge *p)
{
    cx_fe a, b, c, e, f, g, h;
    cx_fe_sq(a, p->X);
    cx_fe_sq(b, p->Y);
    cx_fe_sq(c, p->Z);
    cx_fe_add(c, c, c);
    cx_fe_add(h, a, b);
    cx_fe_add(e, p->X, p->Y);
    cx_fe_sq(e, e);
    cx_fe_sub(e, h, e);
    cx_fe_sub(g, a, b);
    cx_fe_add(f, c, g);
    cx_fe_mul(r->X, e, f);
    cx_fe_mul(r->Y, g, h);
    cx_fe_mul(r->T, e, h);
    cx_fe_mul(r->Z, f, g);
}

static void ge_cmov(ge *r, const ge *p, uint64_t bit)
{
    cx_fe_cmov(r->X, p->X, bit);
    cx_fe_cmov(r->Y, p->Y, bit);
    cx_fe_cmov(r->Z, p->Z, bit);
    cx_fe_cmov(r->T, p->T, bit);
}

/* r = [s]p, s a 256-bit little-endian scalar; constant time in s. */
static void ge_scalarmult(ge *r, const ge *p, const uint8_t s[32])
{
    ge table[16], q, acc;
    ge_identity(&table[0]);
    table[1] = *p;
    for (int i = 2; i < 16; i++) ge_add(&table[i], &table[i - 1], p);
    ge_identity(&acc);
    for (int i = 63; i >= 0; i--) {
        ge_double(&acc, &acc);
        ge_double(&acc, &acc);
        ge_double(&acc, &acc);
        ge_double(&acc, &acc);
        uint32_t nib = (s[i >> 1] >> ((i & 1) * 4)) & 15;
        ge_identity(&q);
        for (uint32_t j = 1; j < 16; j++) {
            uint64_t eq = (uint64_t)(((j ^ nib) - 1) >> 31) & 1;
            ge_cmov(&q, &table[j], eq);
        }
        ge_add(&acc, &acc, &q);
    }
    *r = acc;
    cx_wipe(table, sizeof table);
    cx_wipe(&q, sizeof q);
    cx_wipe(&acc, sizeof acc);
}

static void ge_tobytes(uint8_t s[32], const ge *p)
{
    cx_fe zi, x, y;
    cx_fe_invert(zi, p->Z);
    cx_fe_mul(x, p->X, zi);
    cx_fe_mul(y, p->Y, zi);
    cx_fe_tobytes(s, y);
    s[31] |= (uint8_t)(cx_fe_isnegative(x) << 7);
}

/* RFC 8032 5.1.3 decoding; returns -1 for a non-canonical y, a y with
 * no x on the curve, or x = 0 with the sign bit set. Public data. */
static int ge_frombytes(ge *p, const uint8_t s[32])
{
    uint8_t chk[32];
    cx_fe u, v, v3, x, vx2, t, d;
    int sign = s[31] >> 7;
    cx_fe_frombytes(p->Y, s);
    cx_fe_tobytes(chk, p->Y);
    chk[31] |= (uint8_t)(sign << 7);
    if (!cx_equal(chk, s, 32)) return -1;          /* y >= p */
    cx_fe_frombytes(d, D_bytes);
    cx_fe_1(p->Z);
    cx_fe_sq(u, p->Y);
    cx_fe_mul(v, u, d);
    cx_fe_sub(u, u, p->Z);                         /* u = y^2 - 1   */
    cx_fe_add(v, v, p->Z);                         /* v = d y^2 + 1 */
    cx_fe_sq(v3, v);
    cx_fe_mul(v3, v3, v);                          /* v^3 */
    cx_fe_sq(x, v3);
    cx_fe_mul(x, x, v);
    cx_fe_mul(x, x, u);                            /* u v^7 */
    cx_fe_pow22523(x, x);
    cx_fe_mul(x, x, v3);
    cx_fe_mul(x, x, u);                            /* u v^3 (u v^7)^((p-5)/8) */
    cx_fe_sq(vx2, x);
    cx_fe_mul(vx2, vx2, v);
    cx_fe_sub(t, vx2, u);
    if (!cx_fe_iszero(t)) {
        cx_fe_add(t, vx2, u);
        if (!cx_fe_iszero(t)) return -1;
        cx_fe sm1;
        cx_fe_frombytes(sm1, SQRTM1_bytes);
        cx_fe_mul(x, x, sm1);
    }
    if (cx_fe_iszero(x) && sign) return -1;
    if (cx_fe_isnegative(x) != sign) cx_fe_neg(x, x);
    cx_fe_copy(p->X, x);
    cx_fe_mul(p->T, p->X, p->Y);
    return 0;
}

/* --------------------------------------------------------------- API */

static void expand_seed(uint8_t az[64], const uint8_t seed[32])
{
    cx_sha512(az, seed, 32);
    az[0] &= 248;
    az[31] &= 127;
    az[31] |= 64;
}

void cx_ed25519_public(uint8_t pub[32], const uint8_t seed[32])
{
    uint8_t az[64];
    ge b, a;
    expand_seed(az, seed);
    ge_base(&b);
    ge_scalarmult(&a, &b, az);
    ge_tobytes(pub, &a);
    cx_wipe(az, sizeof az);
    cx_wipe(&a, sizeof a);
}

int cx_ed25519_keypair(uint8_t pub[32], uint8_t seed[32])
{
    if (cx_random(seed, 32) != 0) {
        cx_wipe(pub, 32);
        return -1;
    }
    cx_ed25519_public(pub, seed);
    return 0;
}

void cx_ed25519_sign(uint8_t sig[64], const uint8_t seed[32],
                     const uint8_t pub[32], const void *msg, size_t n)
{
    uint8_t az[64], nonce[64], hram[64], rb[32], pk[32];
    uint64_t r[4], k[4];
    cx_sha512_ctx c;
    ge b, rp;

    expand_seed(az, seed);
    if (pub) {
        for (int i = 0; i < 32; i++) pk[i] = pub[i];
    } else {
        cx_ed25519_public(pk, seed);
    }
    cx_sha512_init(&c);
    cx_sha512_update(&c, az + 32, 32);
    cx_sha512_update(&c, msg, n);
    cx_sha512_final(&c, nonce);
    sc_reduce(r, nonce, 64);
    sc_tobytes(rb, r);
    ge_base(&b);
    ge_scalarmult(&rp, &b, rb);
    ge_tobytes(sig, &rp);                          /* R */

    cx_sha512_init(&c);
    cx_sha512_update(&c, sig, 32);
    cx_sha512_update(&c, pk, 32);
    cx_sha512_update(&c, msg, n);
    cx_sha512_final(&c, hram);
    sc_reduce(k, hram, 64);
    sc_muladd(sig + 32, r, k, az);                 /* S = r + k a */

    cx_wipe(az, sizeof az); cx_wipe(nonce, sizeof nonce);
    cx_wipe(rb, sizeof rb); cx_wipe(r, sizeof r);
    cx_wipe(&rp, sizeof rp);
}

int cx_ed25519_check_public(const uint8_t pub[32])
{
    ge a;
    return ge_frombytes(&a, pub);
}

int cx_ed25519_verify(const uint8_t sig[64], const uint8_t pub[32],
                      const void *msg, size_t n)
{
    uint8_t hram[64], kb[32], chk[32];
    uint64_t k[4];
    cx_sha512_ctx c;
    ge a, b, sb, ka;

    if (!sc_canonical(sig + 32)) return -1;
    if (ge_frombytes(&a, pub) != 0) return -1;
    cx_sha512_init(&c);
    cx_sha512_update(&c, sig, 32);
    cx_sha512_update(&c, pub, 32);
    cx_sha512_update(&c, msg, n);
    cx_sha512_final(&c, hram);
    sc_reduce(k, hram, 64);
    sc_tobytes(kb, k);
    /* negate A, then check [S]B + [k](-A) == R */
    cx_fe_neg(a.X, a.X);
    cx_fe_neg(a.T, a.T);
    ge_base(&b);
    ge_scalarmult(&sb, &b, sig + 32);
    ge_scalarmult(&ka, &a, kb);
    ge_add(&sb, &sb, &ka);
    ge_tobytes(chk, &sb);
    return cx_equal(chk, sig, 32) ? 0 : -1;
}
