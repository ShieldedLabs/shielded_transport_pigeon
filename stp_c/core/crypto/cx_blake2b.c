/*
 * cx_blake2b.c -- BLAKE2b (RFC 7693), HMAC-BLAKE2b and the two-output
 * HKDF of the Cursus spec 3.3.
 */
#include "cx_internal.h"
#include "cx_crypto.h"

static const uint64_t blake2b_iv[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};

/* Message schedule of RFC 7693 section 2.7 (public, not secret-indexed). */
static const uint8_t sigma[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
};

#define ROTR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define G(a, b, c, d, x, y)                         \
    a = a + b + x; d = ROTR64(d ^ a, 32);           \
    c = c + d;     b = ROTR64(b ^ c, 24);           \
    a = a + b + y; d = ROTR64(d ^ a, 16);           \
    c = c + d;     b = ROTR64(b ^ c, 63)

static void compress(cx_blake2b_ctx *c, const uint8_t *block, int last)
{
    uint64_t m[16], v[16];
    for (int i = 0; i < 16; i++) m[i] = cx_ld64(block + 8 * i);
    for (int i = 0; i < 8; i++) { v[i] = c->h[i]; v[i + 8] = blake2b_iv[i]; }
    v[12] ^= c->t[0];
    v[13] ^= c->t[1];
    if (last) v[14] = ~v[14];
    for (int r = 0; r < 12; r++) {
        const uint8_t *s = sigma[r];
        G(v[0], v[4], v[8],  v[12], m[s[0]],  m[s[1]]);
        G(v[1], v[5], v[9],  v[13], m[s[2]],  m[s[3]]);
        G(v[2], v[6], v[10], v[14], m[s[4]],  m[s[5]]);
        G(v[3], v[7], v[11], v[15], m[s[6]],  m[s[7]]);
        G(v[0], v[5], v[10], v[15], m[s[8]],  m[s[9]]);
        G(v[1], v[6], v[11], v[12], m[s[10]], m[s[11]]);
        G(v[2], v[7], v[8],  v[13], m[s[12]], m[s[13]]);
        G(v[3], v[4], v[9],  v[14], m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; i++) c->h[i] ^= v[i] ^ v[i + 8];
}

static void add_count(cx_blake2b_ctx *c, uint64_t n)
{
    c->t[0] += n;
    c->t[1] += (c->t[0] < n);
}

int cx_blake2b_init(cx_blake2b_ctx *c, size_t outlen,
                    const uint8_t *key, size_t keylen)
{
    if (outlen < 1 || outlen > 64 || keylen > 64 || (keylen && !key))
        return -1;
    for (int i = 0; i < 8; i++) c->h[i] = blake2b_iv[i];
    c->h[0] ^= 0x01010000ULL ^ ((uint64_t)keylen << 8) ^ (uint64_t)outlen;
    c->t[0] = c->t[1] = 0;
    c->used = 0;
    c->outlen = outlen;
    for (size_t i = 0; i < sizeof c->buf; i++) c->buf[i] = 0;
    if (keylen) {
        for (size_t i = 0; i < keylen; i++) c->buf[i] = key[i];
        c->used = 128; /* the padded key is one full (non-final) block */
    }
    return 0;
}

void cx_blake2b_update(cx_blake2b_ctx *c, const void *data, size_t n)
{
    const uint8_t *in = data;
    if (n == 0) return;
    /* A full buffer is compressed only once more input arrives, so the
     * final block is always the one left in buf. */
    if (c->used == 128) {
        add_count(c, 128);
        compress(c, c->buf, 0);
        c->used = 0;
    }
    if (c->used) {
        size_t take = 128 - c->used;
        if (take > n) take = n;
        for (size_t i = 0; i < take; i++) c->buf[c->used + i] = in[i];
        c->used += take; in += take; n -= take;
        if (n == 0) return;
        add_count(c, 128);
        compress(c, c->buf, 0);
        c->used = 0;
    }
    while (n > 128) {
        add_count(c, 128);
        compress(c, in, 0);
        in += 128; n -= 128;
    }
    for (size_t i = 0; i < n; i++) c->buf[i] = in[i];
    c->used = n;
}

void cx_blake2b_final(cx_blake2b_ctx *c, uint8_t *out)
{
    uint8_t full[64];
    add_count(c, c->used);
    for (size_t i = c->used; i < 128; i++) c->buf[i] = 0;
    compress(c, c->buf, 1);
    for (int i = 0; i < 8; i++) cx_st64(full + 8 * i, c->h[i]);
    for (size_t i = 0; i < c->outlen; i++) out[i] = full[i];
    cx_wipe(full, sizeof full);
    cx_wipe(c, sizeof *c);
}

int cx_blake2b(uint8_t *out, size_t outlen, const uint8_t *key, size_t keylen,
               const void *in, size_t n)
{
    cx_blake2b_ctx c;
    if (cx_blake2b_init(&c, outlen, key, keylen) != 0) return -1;
    cx_blake2b_update(&c, in, n);
    cx_blake2b_final(&c, out);
    return 0;
}

void cx_blake2b_512(uint8_t out[64], const void *in, size_t n)
{
    (void)cx_blake2b(out, 64, NULL, 0, in, n);
}

/* ------------------------------------------------------------- HMAC */

void cx_hmac_init(cx_hmac_ctx *c, const uint8_t *key, size_t keylen)
{
    uint8_t k[128], pad[128];
    for (int i = 0; i < 128; i++) k[i] = 0;
    if (keylen > 128) {
        cx_blake2b_512(k, key, keylen);
    } else {
        for (size_t i = 0; i < keylen; i++) k[i] = key[i];
    }
    for (int i = 0; i < 128; i++) pad[i] = k[i] ^ 0x36;
    cx_blake2b_init(&c->inner, 64, NULL, 0);
    cx_blake2b_update(&c->inner, pad, 128);
    for (int i = 0; i < 128; i++) pad[i] = k[i] ^ 0x5c;
    cx_blake2b_init(&c->outer, 64, NULL, 0);
    cx_blake2b_update(&c->outer, pad, 128);
    cx_wipe(k, sizeof k);
    cx_wipe(pad, sizeof pad);
}

void cx_hmac_update(cx_hmac_ctx *c, const void *m, size_t n)
{
    cx_blake2b_update(&c->inner, m, n);
}

void cx_hmac_final(cx_hmac_ctx *c, uint8_t out[64])
{
    uint8_t ih[64];
    cx_blake2b_final(&c->inner, ih);
    cx_blake2b_update(&c->outer, ih, 64);
    cx_blake2b_final(&c->outer, out);
    cx_wipe(ih, sizeof ih);
}

void cx_hmac(uint8_t out[64], const uint8_t *key, size_t keylen,
             const void *m, size_t n)
{
    cx_hmac_ctx c;
    cx_hmac_init(&c, key, keylen);
    cx_hmac_update(&c, m, n);
    cx_hmac_final(&c, out);
}

void cx_hkdf2(uint8_t out1[64], uint8_t out2[64], const uint8_t ck[64],
              const uint8_t *input, size_t inlen)
{
    static const uint8_t one = 0x01, two = 0x02;
    uint8_t temp[64], o1[64], o2[64];
    cx_hmac_ctx c;
    cx_hmac(temp, ck, 64, input, inlen);
    cx_hmac(o1, temp, 64, &one, 1);
    cx_hmac_init(&c, temp, 64);
    cx_hmac_update(&c, o1, 64);
    cx_hmac_update(&c, &two, 1);
    cx_hmac_final(&c, o2);
    for (int i = 0; i < 64; i++) { out1[i] = o1[i]; out2[i] = o2[i]; }
    cx_wipe(temp, sizeof temp);
    cx_wipe(o1, sizeof o1);
    cx_wipe(o2, sizeof o2);
}
