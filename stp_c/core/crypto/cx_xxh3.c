/*
 * cx_xxh3.c -- XXH3_64bits with seed 0 and the default secret, as the
 * Cursus spec 4.8.3 uses it for the check value of a text key. Written
 * from the published XXH3 algorithm description. Not a cryptographic
 * hash: it only detects typing errors.
 */
#include "cx_internal.h"
#include "cx_crypto.h"

#define P32_1 0x9E3779B1U
#define P32_2 0x85EBCA77U
#define P32_3 0xC2B2AE3DU
#define P64_1 0x9E3779B185EBCA87ULL
#define P64_2 0xC2B2AE3D27D4EB4FULL
#define P64_3 0x165667B19E3779F9ULL
#define P64_4 0x85EBCA77C2B2AE63ULL
#define P64_5 0x27D4EB2F165667C5ULL
#define PMX_1 0x165667919E3779F9ULL
#define PMX_2 0x9FB21C651E98DF25ULL

/* The 192-byte default secret of XXH3. */
static const uint8_t ksecret[192] = {
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
    0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
};

static uint64_t rotl64(uint64_t x, int n) { return (x << n) | (x >> (64 - n)); }

static uint64_t swap64(uint64_t x)
{
    uint64_t r = 0;
    for (int i = 0; i < 8; i++) { r = (r << 8) | (x & 0xff); x >>= 8; }
    return r;
}

static uint64_t fold64(uint64_t a, uint64_t b)
{
    cx_u128 p = (cx_u128)a * b;
    return (uint64_t)p ^ (uint64_t)(p >> 64);
}

static uint64_t xxh64_avalanche(uint64_t h)
{
    h ^= h >> 33; h *= P64_2;
    h ^= h >> 29; h *= P64_3;
    h ^= h >> 32;
    return h;
}

static uint64_t xxh3_avalanche(uint64_t h)
{
    h ^= h >> 37; h *= PMX_1;
    h ^= h >> 32;
    return h;
}

static uint64_t rrmxmx(uint64_t h, uint64_t len)
{
    h ^= rotl64(h, 49) ^ rotl64(h, 24);
    h *= PMX_2;
    h ^= (h >> 35) + len;
    h *= PMX_2;
    h ^= h >> 28;
    return h;
}

static uint64_t mix16(const uint8_t *in, const uint8_t *sec)
{
    return fold64(cx_ld64(in) ^ cx_ld64(sec), cx_ld64(in + 8) ^ cx_ld64(sec + 8));
}

static void accumulate512(uint64_t acc[8], const uint8_t *in, const uint8_t *sec)
{
    for (int i = 0; i < 8; i++) {
        uint64_t v = cx_ld64(in + 8 * i);
        uint64_t k = v ^ cx_ld64(sec + 8 * i);
        acc[i ^ 1] += v;
        acc[i] += (uint64_t)(uint32_t)k * (k >> 32);
    }
}

static void scramble(uint64_t acc[8], const uint8_t *sec)
{
    for (int i = 0; i < 8; i++) {
        uint64_t a = acc[i];
        a ^= a >> 47;
        a ^= cx_ld64(sec + 8 * i);
        acc[i] = a * P32_1;
    }
}

static uint64_t hash_long(const uint8_t *in, size_t len)
{
    uint64_t acc[8] = { P32_3, P64_1, P64_2, P64_3, P64_4, P32_2, P64_5, P32_1 };
    const size_t stripes_per_block = (sizeof ksecret - 64) / 8; /* 16 */
    const size_t block = stripes_per_block * 64;                /* 1024 */
    size_t nblocks = (len - 1) / block;
    for (size_t b = 0; b < nblocks; b++) {
        for (size_t s = 0; s < stripes_per_block; s++)
            accumulate512(acc, in + b * block + s * 64, ksecret + s * 8);
        scramble(acc, ksecret + sizeof ksecret - 64);
    }
    size_t nstripes = ((len - 1) - block * nblocks) / 64;
    for (size_t s = 0; s < nstripes; s++)
        accumulate512(acc, in + nblocks * block + s * 64, ksecret + s * 8);
    accumulate512(acc, in + len - 64, ksecret + sizeof ksecret - 64 - 7);
    uint64_t r = (uint64_t)len * P64_1;
    for (int i = 0; i < 4; i++)
        r += fold64(acc[2 * i] ^ cx_ld64(ksecret + 11 + 16 * i),
                    acc[2 * i + 1] ^ cx_ld64(ksecret + 11 + 16 * i + 8));
    return xxh3_avalanche(r);
}

uint64_t cx_xxh3_64(const void *data, size_t len)
{
    const uint8_t *in = data;
    const uint8_t *s = ksecret;
    if (len == 0)
        return xxh64_avalanche(cx_ld64(s + 56) ^ cx_ld64(s + 64));
    if (len <= 3) {
        uint32_t c = ((uint32_t)in[0] << 16) | ((uint32_t)in[len >> 1] << 24) |
                     (uint32_t)in[len - 1] | ((uint32_t)len << 8);
        uint64_t flip = (uint64_t)(cx_ld32(s) ^ cx_ld32(s + 4));
        return xxh64_avalanche((uint64_t)c ^ flip);
    }
    if (len <= 8) {
        uint64_t flip = cx_ld64(s + 8) ^ cx_ld64(s + 16);
        uint64_t v = (uint64_t)cx_ld32(in + len - 4) +
                     ((uint64_t)cx_ld32(in) << 32);
        return rrmxmx(v ^ flip, len);
    }
    if (len <= 16) {
        uint64_t lo = cx_ld64(in) ^ (cx_ld64(s + 24) ^ cx_ld64(s + 32));
        uint64_t hi = cx_ld64(in + len - 8) ^ (cx_ld64(s + 40) ^ cx_ld64(s + 48));
        uint64_t acc = (uint64_t)len + swap64(lo) + hi + fold64(lo, hi);
        return xxh3_avalanche(acc);
    }
    if (len <= 128) {
        uint64_t acc = (uint64_t)len * P64_1;
        if (len > 32) {
            if (len > 64) {
                if (len > 96) {
                    acc += mix16(in + 48, s + 96);
                    acc += mix16(in + len - 64, s + 112);
                }
                acc += mix16(in + 32, s + 64);
                acc += mix16(in + len - 48, s + 80);
            }
            acc += mix16(in + 16, s + 32);
            acc += mix16(in + len - 32, s + 48);
        }
        acc += mix16(in, s);
        acc += mix16(in + len - 16, s + 16);
        return xxh3_avalanche(acc);
    }
    if (len <= 240) {
        uint64_t acc = (uint64_t)len * P64_1;
        size_t rounds = len / 16;
        for (size_t i = 0; i < 8; i++) acc += mix16(in + 16 * i, s + 16 * i);
        acc = xxh3_avalanche(acc);
        for (size_t i = 8; i < rounds; i++)
            acc += mix16(in + 16 * i, s + 16 * (i - 8) + 3);
        acc += mix16(in + len - 16, s + 136 - 17);
        return xxh3_avalanche(acc);
    }
    return hash_long(in, len);
}
