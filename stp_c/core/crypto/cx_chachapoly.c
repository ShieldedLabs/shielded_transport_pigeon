/*
 * cx_chachapoly.c -- ChaCha20, Poly1305 and the IETF AEAD (RFC 8439).
 */
#include "cx_internal.h"
#include "cx_crypto.h"

/* ------------------------------------------------------------ ChaCha20 */

#define ROTL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define QR(a, b, c, d)                          \
    a += b; d ^= a; d = ROTL32(d, 16);          \
    c += d; b ^= c; b = ROTL32(b, 12);          \
    a += b; d ^= a; d = ROTL32(d, 8);           \
    c += d; b ^= c; b = ROTL32(b, 7)

static void chacha_core(uint32_t out[16], const uint32_t in[16])
{
    uint32_t x0 = in[0], x1 = in[1], x2 = in[2], x3 = in[3];
    uint32_t x4 = in[4], x5 = in[5], x6 = in[6], x7 = in[7];
    uint32_t x8 = in[8], x9 = in[9], x10 = in[10], x11 = in[11];
    uint32_t x12 = in[12], x13 = in[13], x14 = in[14], x15 = in[15];
    for (int i = 0; i < 10; i++) {
        QR(x0, x4, x8, x12);
        QR(x1, x5, x9, x13);
        QR(x2, x6, x10, x14);
        QR(x3, x7, x11, x15);
        QR(x0, x5, x10, x15);
        QR(x1, x6, x11, x12);
        QR(x2, x7, x8, x13);
        QR(x3, x4, x9, x14);
    }
    out[0] = x0 + in[0];   out[1] = x1 + in[1];
    out[2] = x2 + in[2];   out[3] = x3 + in[3];
    out[4] = x4 + in[4];   out[5] = x5 + in[5];
    out[6] = x6 + in[6];   out[7] = x7 + in[7];
    out[8] = x8 + in[8];   out[9] = x9 + in[9];
    out[10] = x10 + in[10]; out[11] = x11 + in[11];
    out[12] = x12 + in[12]; out[13] = x13 + in[13];
    out[14] = x14 + in[14]; out[15] = x15 + in[15];
}

/* Four blocks in parallel with 128-bit vectors (NEON on arm64, SSE2 on
 * x86_64): lane j of vector i is word i of block counter+j. Same output
 * as four chacha_core calls; little-endian targets only. GCC has
 * __builtin_shufflevector since 12. */
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__ && \
    (defined(__aarch64__) || defined(__SSE2__)) && \
    (defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 12))
#define CX_CHACHA_X4 1
#include <string.h>
typedef uint32_t v4u __attribute__((vector_size(16)));
typedef uint8_t v16b __attribute__((vector_size(16)));
#define VROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
/* rotations by whole bytes are one byte shuffle (tbl / pshufb); GCC with
 * plain SSE2 (no pshufb) would expand a byte shuffle, so it shifts */
#if defined(__clang__) || defined(__aarch64__) || defined(__SSSE3__)
#define vrot8(x) ((v4u)__builtin_shufflevector((v16b)(x), (v16b)(x), 3, 0, 1, 2, 7, 4, 5, 6, \
                                               11, 8, 9, 10, 15, 12, 13, 14))
#else
#define vrot8(x) VROTL(x, 8)
#endif
#define VQR(a, b, c, d)                         \
    a += b; d ^= a; d = VROTL(d, 16);           \
    c += d; b ^= c; b = VROTL(b, 12);           \
    a += b; d ^= a; d = vrot8(d);              \
    c += d; b ^= c; b = VROTL(b, 7)
#define VROUNDS(x)                                              \
    for (int i = 0; i < 10; i++) {                              \
        VQR(x[0], x[4], x[8], x[12]);                           \
        VQR(x[1], x[5], x[9], x[13]);                           \
        VQR(x[2], x[6], x[10], x[14]);                          \
        VQR(x[3], x[7], x[11], x[15]);                          \
        VQR(x[0], x[5], x[10], x[15]);                          \
        VQR(x[1], x[6], x[11], x[12]);                          \
        VQR(x[2], x[7], x[8], x[13]);                           \
        VQR(x[3], x[4], x[9], x[14]);                           \
    }

static void chacha_x4(uint8_t ks[256], const uint32_t st[16])
{
    v4u s[16], x[16];
    for (int i = 0; i < 16; i++) s[i] = (v4u){ st[i], st[i], st[i], st[i] };
    s[12] += (v4u){ 0, 1, 2, 3 };
    for (int i = 0; i < 16; i++) x[i] = s[i];
    VROUNDS(x)
    for (int i = 0; i < 16; i++) x[i] += s[i];
    /* transpose each group of four words into the four blocks */
    for (int j = 0; j < 4; j++) {
        v4u a = x[4 * j], b = x[4 * j + 1], c = x[4 * j + 2], d = x[4 * j + 3];
        v4u t0 = __builtin_shufflevector(a, b, 0, 4, 1, 5);
        v4u t1 = __builtin_shufflevector(a, b, 2, 6, 3, 7);
        v4u t2 = __builtin_shufflevector(c, d, 0, 4, 1, 5);
        v4u t3 = __builtin_shufflevector(c, d, 2, 6, 3, 7);
        v4u r0 = __builtin_shufflevector(t0, t2, 0, 1, 4, 5);
        v4u r1 = __builtin_shufflevector(t0, t2, 2, 3, 6, 7);
        v4u r2 = __builtin_shufflevector(t1, t3, 0, 1, 4, 5);
        v4u r3 = __builtin_shufflevector(t1, t3, 2, 3, 6, 7);
        memcpy(ks + 16 * j, &r0, 16);
        memcpy(ks + 64 + 16 * j, &r1, 16);
        memcpy(ks + 128 + 16 * j, &r2, 16);
        memcpy(ks + 192 + 16 * j, &r3, 16);
    }
}

/* Eight blocks in 256-bit AVX2 vectors on x86_64, chosen at run time
 * (cpuid + xgetbv) so the build needs no -mavx2: lane j of vector i is
 * word i of block counter+j. Encrypts n <= 512 bytes of in to out. */
#if defined(__x86_64__)
#define CX_CHACHA_X8 1
#include <cpuid.h>
typedef uint32_t v8u __attribute__((vector_size(32)));
typedef uint8_t v32b __attribute__((vector_size(32)));
#define vrot8x8(x) ((v8u)__builtin_shufflevector((v32b)(x), (v32b)(x), \
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,           \
        19, 16, 17, 18, 23, 20, 21, 22, 27, 24, 25, 26, 31, 28, 29, 30))
#define VQR8(a, b, c, d)                        \
    a += b; d ^= a; d = VROTL(d, 16);           \
    c += d; b ^= c; b = VROTL(b, 12);           \
    a += b; d ^= a; d = vrot8x8(d);            \
    c += d; b ^= c; b = VROTL(b, 7)

__attribute__((target("avx2")))
static void chacha_x8_xor(uint8_t *out, const uint8_t *in, size_t n, const uint32_t st[16])
{
    v8u s[16], x[16];
    uint8_t ks[512];
    for (int i = 0; i < 16; i++) s[i] = (v8u){ st[i], st[i], st[i], st[i], st[i], st[i], st[i], st[i] };
    s[12] += (v8u){ 0, 1, 2, 3, 4, 5, 6, 7 };
    for (int i = 0; i < 16; i++) x[i] = s[i];
    for (int i = 0; i < 10; i++) {
        VQR8(x[0], x[4], x[8], x[12]);
        VQR8(x[1], x[5], x[9], x[13]);
        VQR8(x[2], x[6], x[10], x[14]);
        VQR8(x[3], x[7], x[11], x[15]);
        VQR8(x[0], x[5], x[10], x[15]);
        VQR8(x[1], x[6], x[11], x[12]);
        VQR8(x[2], x[7], x[8], x[13]);
        VQR8(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) x[i] += s[i];
    /* 4x4 transposes inside each 128-bit half: the low half of rk holds
     * words 4j..4j+3 of block k, the high half those of block k + 4 */
    for (int j = 0; j < 4; j++) {
        v8u a = x[4 * j], b = x[4 * j + 1], c = x[4 * j + 2], d = x[4 * j + 3];
        v8u t0 = __builtin_shufflevector(a, b, 0, 8, 1, 9, 4, 12, 5, 13);
        v8u t1 = __builtin_shufflevector(a, b, 2, 10, 3, 11, 6, 14, 7, 15);
        v8u t2 = __builtin_shufflevector(c, d, 0, 8, 1, 9, 4, 12, 5, 13);
        v8u t3 = __builtin_shufflevector(c, d, 2, 10, 3, 11, 6, 14, 7, 15);
        v8u r[4];
        r[0] = __builtin_shufflevector(t0, t2, 0, 1, 8, 9, 4, 5, 12, 13);
        r[1] = __builtin_shufflevector(t0, t2, 2, 3, 10, 11, 6, 7, 14, 15);
        r[2] = __builtin_shufflevector(t1, t3, 0, 1, 8, 9, 4, 5, 12, 13);
        r[3] = __builtin_shufflevector(t1, t3, 2, 3, 10, 11, 6, 7, 14, 15);
        for (int k = 0; k < 4; k++) {
            memcpy(ks + 64 * k + 16 * j, &r[k], 16);
            memcpy(ks + 64 * (k + 4) + 16 * j, (const uint8_t *)&r[k] + 16, 16);
        }
    }
    size_t i = 0;
    for (; i + 32 <= n; i += 32) {
        v8u m, k;
        memcpy(&m, in + i, 32);
        memcpy(&k, ks + i, 32);
        m ^= k;
        memcpy(out + i, &m, 32);
    }
    for (; i < n; i++) out[i] = in[i] ^ ks[i];
    cx_wipe(ks, sizeof ks);
    cx_wipe(s, sizeof s);
    cx_wipe(x, sizeof x);
}

static int cpu_avx2(void)
{
    unsigned a, b, c, d;
    if (!__get_cpuid(1, &a, &b, &c, &d)) return 0;
    if (!(c & (1u << 27)) || !(c & (1u << 28))) return 0;     /* OSXSAVE, AVX */
    unsigned lo, hi;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    (void)hi;
    if ((lo & 6) != 6) return 0;                                /* OS saves XMM+YMM */
    if (!__get_cpuid_count(7, 0, &a, &b, &c, &d)) return 0;
    return (b >> 5) & 1;                                        /* AVX2 */
}
#endif
#endif

int cx_cpu_avx2(void)
{
#if CX_CHACHA_X8
    static int v = -1;
    int r = __atomic_load_n(&v, __ATOMIC_RELAXED);
    if (r < 0) { r = cpu_avx2(); __atomic_store_n(&v, r, __ATOMIC_RELAXED); }
    return r;
#else
    return 0;
#endif
}

/* Implementation level: 0 scalar, 1 four blocks (128-bit), 2 eight blocks
 * (AVX2); -1 until detected. Every level gives identical bytes. */
static int chacha_level = -1;

static int chacha_detect(void)
{
    int l = __atomic_load_n(&chacha_level, __ATOMIC_RELAXED);
    if (l >= 0) return l;
    l = 0;
#if CX_CHACHA_X4
    l = 1;
#endif
#if CX_CHACHA_X8
    if (cx_cpu_avx2()) l = 2;
#endif
    __atomic_store_n(&chacha_level, l, __ATOMIC_RELAXED);
    return l;
}

int cx_chacha_level(int force)
{
    int best = chacha_detect();
    if (force >= 0) {
        chacha_level = -1;
        best = chacha_detect();
        __atomic_store_n(&chacha_level, force < best ? force : best, __ATOMIC_RELAXED);
    }
    return __atomic_load_n(&chacha_level, __ATOMIC_RELAXED);
}

static void chacha_setup(uint32_t st[16], const uint8_t key[32],
                         uint32_t counter, const uint8_t nonce[12])
{
    st[0] = 0x61707865; st[1] = 0x3320646e; /* "expand 32-byte k" */
    st[2] = 0x79622d32; st[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) st[4 + i] = cx_ld32(key + 4 * i);
    st[12] = counter;
    st[13] = cx_ld32(nonce);
    st[14] = cx_ld32(nonce + 4);
    st[15] = cx_ld32(nonce + 8);
}

void cx_chacha20_block(uint8_t out[64], const uint8_t key[32],
                       uint32_t counter, const uint8_t nonce[12])
{
    uint32_t st[16], x[16];
    chacha_setup(st, key, counter, nonce);
    chacha_core(x, st);
    for (int i = 0; i < 16; i++) cx_st32(out + 4 * i, x[i]);
    cx_wipe(st, sizeof st);
    cx_wipe(x, sizeof x);
}

void cx_chacha20_xor(uint8_t *out, const uint8_t *in, size_t len,
                     const uint8_t key[32], uint32_t counter,
                     const uint8_t nonce[12])
{
    uint32_t st[16], x[16];
    chacha_setup(st, key, counter, nonce);
#if CX_CHACHA_X4
    int level = chacha_detect();
#endif
#if CX_CHACHA_X8
    if (level >= 2)
        while (len > 256) {             /* the last group covers any tail */
            size_t n = len < 512 ? len : 512;
            chacha_x8_xor(out, in, n, st);
            st[12] += 8;
            in += n; out += n; len -= n;
        }
#endif
#if CX_CHACHA_X4
    if (level >= 1 && len > 128) {
        /* Four blocks at a time; the last group covers any tail (its
         * unused keystream is discarded, as the scalar tail does). */
        uint8_t ks[256];
        while (len > 0) {
            chacha_x4(ks, st);
            st[12] += 4;
            size_t n = len < 256 ? len : 256, i = 0;
            for (; i + 16 <= n; i += 16) {
                v4u a, k;
                memcpy(&a, in + i, 16);
                memcpy(&k, ks + i, 16);
                a ^= k;
                memcpy(out + i, &a, 16);
            }
            for (; i < n; i++) out[i] = in[i] ^ ks[i];
            in += n; out += n; len -= n;
        }
        cx_wipe(ks, sizeof ks);
    }
#endif
    while (len >= 64) {
        chacha_core(x, st);
        for (int i = 0; i < 16; i++)
            cx_st32(out + 4 * i, cx_ld32(in + 4 * i) ^ x[i]);
        st[12]++;
        in += 64; out += 64; len -= 64;
    }
    if (len > 0) {
        uint8_t ks[64];
        chacha_core(x, st);
        for (int i = 0; i < 16; i++) cx_st32(ks + 4 * i, x[i]);
        for (size_t i = 0; i < len; i++) out[i] = in[i] ^ ks[i];
        cx_wipe(ks, sizeof ks);
    }
    cx_wipe(st, sizeof st);
    cx_wipe(x, sizeof x);
}

/* ------------------------------------------------------------ Poly1305 */
/* Radix 2^64 (h = h2:h1:h0 with h2 a few bits; r = r1:r0, r[2] holds
 * s1 = r1 + r1/4): 4 64x64->128 products per block instead of 9 in radix
 * 2^44. The clamped r1 has its low two bits clear, so 2^130 = 5 mod p
 * folds h1*r1*2^128 into h1*s1 exactly. */

void cx_poly1305_init(cx_poly1305_ctx *c, const uint8_t key[32])
{
    c->r[0] = cx_ld64(key) & (uint64_t)0x0ffffffc0fffffff;
    c->r[1] = cx_ld64(key + 8) & (uint64_t)0x0ffffffc0ffffffc;
    c->r[2] = c->r[1] + (c->r[1] >> 2);
    c->h[0] = c->h[1] = c->h[2] = 0;
    c->pad[0] = cx_ld64(key + 16);
    c->pad[1] = cx_ld64(key + 24);
    c->used = 0;
}

/* hibit is 2^128 (1 in h2) for full blocks, 0 for the padded final block
 * (which carries its own 0x01 byte). */
static void poly_blocks(cx_poly1305_ctx *c, const uint8_t *m, size_t nblocks,
                        uint64_t hibit)
{
    uint64_t r0 = c->r[0], r1 = c->r[1], s1 = c->r[2];
    uint64_t h0 = c->h[0], h1 = c->h[1], h2 = c->h[2];
    while (nblocks--) {
        cx_u128 d0 = (cx_u128)h0 + cx_ld64(m);
        cx_u128 d1 = (cx_u128)h1 + (uint64_t)(d0 >> 64) + cx_ld64(m + 8);
        h0 = (uint64_t)d0;
        h1 = (uint64_t)d1;
        h2 += (uint64_t)(d1 >> 64) + hibit;
        d0 = (cx_u128)h0 * r0 + (cx_u128)h1 * s1;
        d1 = (cx_u128)h0 * r1 + (cx_u128)h1 * r0 + h2 * s1;
        h2 = h2 * r0;
        h0 = (uint64_t)d0;
        d1 += (uint64_t)(d0 >> 64);
        h1 = (uint64_t)d1;
        h2 += (uint64_t)(d1 >> 64);
        /* fold the bits above 2^130: c = 5 * (h2 >> 2) */
        uint64_t k = (h2 >> 2) + (h2 & ~(uint64_t)3);
        h2 &= 3;
        d0 = (cx_u128)h0 + k;
        h0 = (uint64_t)d0;
        d1 = (cx_u128)h1 + (uint64_t)(d0 >> 64);
        h1 = (uint64_t)d1;
        h2 += (uint64_t)(d1 >> 64);
        m += 16;
    }
    c->h[0] = h0; c->h[1] = h1; c->h[2] = h2;
}

void cx_poly1305_update(cx_poly1305_ctx *c, const uint8_t *m, size_t n)
{
    if (c->used) {
        size_t take = 16 - c->used;
        if (take > n) take = n;
        for (size_t i = 0; i < take; i++) c->buf[c->used + i] = m[i];
        c->used += take; m += take; n -= take;
        if (c->used < 16) return;
        poly_blocks(c, c->buf, 1, 1);
        c->used = 0;
    }
    if (n >= 16) {
        poly_blocks(c, m, n / 16, 1);
        m += n & ~(size_t)15;
        n &= 15;
    }
    for (size_t i = 0; i < n; i++) c->buf[i] = m[i];
    c->used = n;
}

void cx_poly1305_final(cx_poly1305_ctx *c, uint8_t tag[16])
{
    if (c->used) {
        c->buf[c->used] = 1;
        for (size_t i = c->used + 1; i < 16; i++) c->buf[i] = 0;
        poly_blocks(c, c->buf, 1, 0);
    }
    uint64_t h0 = c->h[0], h1 = c->h[1], h2 = c->h[2];
    /* h < 2p: g = h + 5 reaches 2^130 exactly when h >= p; then use g */
    cx_u128 t = (cx_u128)h0 + 5;
    uint64_t g0 = (uint64_t)t;
    t = (cx_u128)h1 + (uint64_t)(t >> 64);
    uint64_t g1 = (uint64_t)t;
    uint64_t g2 = h2 + (uint64_t)(t >> 64);
    uint64_t use_g = (uint64_t)0 - (g2 >> 2);
    h0 = (h0 & ~use_g) | (g0 & use_g);
    h1 = (h1 & ~use_g) | (g1 & use_g);
    /* h mod 2^128 + pad */
    t = (cx_u128)h0 + c->pad[0];
    uint64_t lo = (uint64_t)t;
    uint64_t hi = h1 + c->pad[1] + (uint64_t)(t >> 64);
    cx_st64(tag, lo);
    cx_st64(tag + 8, hi);
    cx_wipe(c, sizeof *c);
}

void cx_poly1305(uint8_t tag[16], const uint8_t *m, size_t n,
                 const uint8_t key[32])
{
    cx_poly1305_ctx c;
    cx_poly1305_init(&c, key);
    cx_poly1305_update(&c, m, n);
    cx_poly1305_final(&c, tag);
}

/* ---------------------------------------------------------------- AEAD */

static void aead_tag(uint8_t tag[16], const uint8_t key[32],
                     const uint8_t nonce[12], const uint8_t *ad, size_t adlen,
                     const uint8_t *ct, size_t len)
{
    static const uint8_t zeros[16] = { 0 };
    uint8_t block[64], lens[16];
    cx_poly1305_ctx c;
    cx_chacha20_block(block, key, 0, nonce);
    cx_poly1305_init(&c, block);
    if (adlen) cx_poly1305_update(&c, ad, adlen);
    cx_poly1305_update(&c, zeros, (16 - (adlen & 15)) & 15);
    if (len) cx_poly1305_update(&c, ct, len);
    cx_poly1305_update(&c, zeros, (16 - (len & 15)) & 15);
    cx_st64(lens, (uint64_t)adlen);
    cx_st64(lens + 8, (uint64_t)len);
    cx_poly1305_update(&c, lens, 16);
    cx_poly1305_final(&c, tag);
    cx_wipe(block, sizeof block);
}

void cx_aead_seal(uint8_t *out, const uint8_t key[32],
                     const uint8_t nonce[12], const uint8_t *ad, size_t adlen,
                     const uint8_t *pt, size_t len)
{
    cx_chacha20_xor(out, pt, len, key, 1, nonce);
    aead_tag(out + len, key, nonce, ad, adlen, out, len);
}

int cx_aead_open(uint8_t *out, const uint8_t key[32],
                    const uint8_t nonce[12], const uint8_t *ad, size_t adlen,
                    const uint8_t *in, size_t inlen)
{
    uint8_t tag[16];
    if (inlen < 16) return -1;
    size_t len = inlen - 16;
    aead_tag(tag, key, nonce, ad, adlen, in, len);
    int ok = cx_equal(tag, in + len, 16);
    cx_wipe(tag, sizeof tag);
    if (!ok) {
        /* out is not written before the check, but wipe the caller's
         * buffer anyway so a failed call never leaves stale plaintext. */
        if (out != in) cx_wipe(out, len);
        return -1;
    }
    cx_chacha20_xor(out, in, len, key, 1, nonce);
    return 0;
}

void cx_aead_nonce(uint8_t nonce[12], uint64_t n)
{
    nonce[0] = nonce[1] = nonce[2] = nonce[3] = 0;
    cx_st64(nonce + 4, n);
}
