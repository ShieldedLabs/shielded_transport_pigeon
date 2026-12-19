/* wirehair.c — Wirehair erasure code (spec appendix W; coded units 3.11).
 * Package: WP-WIREHAIR. Bit-exact with W: parameters (W.5), row plans
 * (W.6), dense rows (W.7), heavy rows (W.8), the W.9.3 reduction order and
 * the W.10 admission limits. Tables: wirehair_tables.c (generated).
 *
 * Solve outline (W.9.3), arranged so a rank-deficient attempt touches no
 * block bytes: (1) peel the retained symbol rows; (2) express every peeled
 * column as a bit vector over the residual unknowns (deferred columns, then
 * mixing columns); (3) build the residual coefficient matrix (dense rows via
 * the window replay of W.7.1, heavy rows, unused symbol rows); (4) eliminate
 * coefficients only, logging every row operation; on full rank (5) compute
 * the peeled constants and residual right-hand sides, (6) replay the log on
 * the block bytes, back-substitute, and re-evaluate the peeled equations.
 */
#include "wirehair_internal.h"
#include "cx_crypto.h"          /* cx_cpu_avx2 */

#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>
#define WH_NEON 1
#elif defined(__SSSE3__)
#include <tmmintrin.h>
#define WH_SSSE3 1
#endif

/* ---------------------------------------------------------------- field */

uint8_t cx_wh_gf_mul(uint8_t a, uint8_t b)
{
    if (a == 0 || b == 0) return 0;
    unsigned e = (unsigned)cx_wh_log[a] + cx_wh_log[b];
    if (e >= 255) e -= 255;
    return cx_wh_exp[e];
}

uint8_t cx_wh_gf_inv(uint8_t a)
{
    unsigned l = cx_wh_log[a];
    return cx_wh_exp[l ? 255 - l : 0];
}

/* dst ^= src over n bytes: 16-byte vectors (SSE2 / NEON; GCC spilled the
 * old uint64_t[4] temporaries to the stack), and on x86_64 32-byte AVX2
 * chosen at run time (cx_cpu_avx2). */
typedef uint64_t wh_v16 __attribute__((vector_size(16), aligned(1)));
#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
#define WH_XOR_AVX2 1
typedef uint64_t wh_v32 __attribute__((vector_size(32), aligned(1)));
__attribute__((target("avx2")))
static size_t wh_xor_avx2(uint8_t *restrict dst, const uint8_t *restrict src, size_t n)
{
    size_t i = 0;
    for (; i + 64 <= n; i += 64) {
        wh_v32 a0 = *(const wh_v32 *)(dst + i), a1 = *(const wh_v32 *)(dst + i + 32);
        a0 ^= *(const wh_v32 *)(src + i);
        a1 ^= *(const wh_v32 *)(src + i + 32);
        *(wh_v32 *)(dst + i) = a0;
        *(wh_v32 *)(dst + i + 32) = a1;
    }
    return i;
}
#endif

static void wh_xor(uint8_t *restrict dst, const uint8_t *restrict src, size_t n)
{
    size_t i = 0;
#if WH_XOR_AVX2
    static int avx2 = -1;
    int v = __atomic_load_n(&avx2, __ATOMIC_RELAXED);
    if (v < 0) { v = cx_cpu_avx2(); __atomic_store_n(&avx2, v, __ATOMIC_RELAXED); }
    if (v) i = wh_xor_avx2(dst, src, n);
#endif
    for (; i + 32 <= n; i += 32) {
        wh_v16 a0 = *(const wh_v16 *)(dst + i), a1 = *(const wh_v16 *)(dst + i + 16);
        a0 ^= *(const wh_v16 *)(src + i);
        a1 ^= *(const wh_v16 *)(src + i + 16);
        *(wh_v16 *)(dst + i) = a0;
        *(wh_v16 *)(dst + i + 16) = a1;
    }
    for (; i + 8 <= n; i += 8) {
        uint64_t a, b;
        memcpy(&a, dst + i, 8);
        memcpy(&b, src + i, 8);
        a ^= b;
        memcpy(dst + i, &a, 8);
    }
    for (; i < n; i++) dst[i] ^= src[i];
}

/* dst ^= f * src over n bytes (dst != src). */
static void wh_muladd(uint8_t *restrict dst, const uint8_t *restrict src, uint8_t f, size_t n)
{
    if (f == 0) return;
    if (f == 1) { wh_xor(dst, src, n); return; }
    uint8_t lo[16], hi[16];
    for (unsigned i = 0; i < 16; i++) {
        lo[i] = cx_wh_gf_mul(f, (uint8_t)i);
        hi[i] = cx_wh_gf_mul(f, (uint8_t)(i << 4));
    }
    size_t i = 0;
#if defined(WH_NEON)
    {
        uint8x16_t tl = vld1q_u8(lo), th = vld1q_u8(hi), m = vdupq_n_u8(15);
        for (; i + 16 <= n; i += 16) {
            uint8x16_t x = vld1q_u8(src + i);
            uint8x16_t p = veorq_u8(vqtbl1q_u8(tl, vandq_u8(x, m)), vqtbl1q_u8(th, vshrq_n_u8(x, 4)));
            vst1q_u8(dst + i, veorq_u8(vld1q_u8(dst + i), p));
        }
    }
#elif defined(WH_SSSE3)
    {
        __m128i tl = _mm_loadu_si128((const __m128i *)lo), th = _mm_loadu_si128((const __m128i *)hi);
        __m128i m = _mm_set1_epi8(15);
        for (; i + 16 <= n; i += 16) {
            __m128i x = _mm_loadu_si128((const __m128i *)(src + i));
            __m128i p = _mm_xor_si128(_mm_shuffle_epi8(tl, _mm_and_si128(x, m)),
                                      _mm_shuffle_epi8(th, _mm_and_si128(_mm_srli_epi64(x, 4), m)));
            __m128i d = _mm_loadu_si128((const __m128i *)(dst + i));
            _mm_storeu_si128((__m128i *)(dst + i), _mm_xor_si128(d, p));
        }
    }
#endif
    for (; i < n; i++) dst[i] ^= (uint8_t)(lo[src[i] & 15] ^ hi[src[i] >> 4]);
}

/* dst = f * dst. */
static void wh_scale(uint8_t *dst, uint8_t f, size_t n)
{
    if (f == 1) return;
    uint8_t lo[16], hi[16];
    for (unsigned i = 0; i < 16; i++) {
        lo[i] = cx_wh_gf_mul(f, (uint8_t)i);
        hi[i] = cx_wh_gf_mul(f, (uint8_t)(i << 4));
    }
    for (size_t i = 0; i < n; i++) dst[i] = (uint8_t)(lo[dst[i] & 15] ^ hi[dst[i] >> 4]);
}

/* ---------------------------------------------------------------- PCG, shuffle */

uint32_t cx_wh_pcg_next(cx_wh_pcg *g)
{
    uint64_t old = g->state;
    g->state = old * 6364136223846793005ull + g->inc;
    uint32_t x = (uint32_t)(((old >> 18) ^ old) >> 27);
    uint32_t r = (uint32_t)(old >> 59);
    return (x >> r) | (x << ((32 - r) & 31));
}

void cx_wh_pcg_seed(cx_wh_pcg *g, uint64_t y, uint64_t x)
{
    g->state = 0;
    g->inc = (y << 1) | 1u;
    (void)cx_wh_pcg_next(g);
    g->state += x;
    (void)cx_wh_pcg_next(g);
}

void cx_wh_shuffle(cx_wh_pcg *g, uint16_t *deck, uint32_t count)
{
    if (count == 0) return;
    deck[0] = 0;
    uint32_t i = 1;
    while (i < count) {
        uint32_t rv = cx_wh_pcg_next(g);
        uint32_t remaining = count - i, shift = 0, width, take;
        if (count <= 256) {
            width = 8;
            take = 4;
            if (remaining < 4) {
                take = remaining;
                shift = (3 - remaining) * 8;
            }
        } else {
            width = 16;
            take = 2;
        }
        if (take > remaining) take = remaining;
        for (uint32_t k = 0; k < take; k++) {
            uint32_t j = ((rv >> shift) & ((1u << width) - 1)) % i;
            deck[i] = deck[j];
            deck[j] = (uint16_t)i;
            i++;
            shift += width;
        }
    }
    if ((count <= 256 && count % 4 == 1) || (count > 256 && count % 2 == 1)) (void)cx_wh_pcg_next(g);
}

/* ---------------------------------------------------------------- SipHash */

static inline uint64_t rotl64(uint64_t x, unsigned r) { return (x << r) | (x >> (64 - r)); }

#define SIPROUND                                                         \
    do {                                                                 \
        v0 += v1; v1 = rotl64(v1, 13) ^ v0; v0 = rotl64(v0, 32);         \
        v2 += v3; v3 = rotl64(v3, 16) ^ v2;                              \
        v0 += v3; v3 = rotl64(v3, 21) ^ v0;                              \
        v2 += v1; v1 = rotl64(v1, 17) ^ v2; v2 = rotl64(v2, 32);         \
    } while (0)

static inline uint64_t wh_load64(const uint8_t *p)
{
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    uint64_t w;
    memcpy(&w, p, 8);
    return w;
#else
    uint64_t w = 0;
    for (unsigned b = 0; b < 8; b++) w |= (uint64_t)p[b] << (8 * b);
    return w;
#endif
}

uint64_t cx_wh_siphash(uint64_t k0, uint64_t k1, const uint8_t *m, size_t len)
{
    uint64_t v0 = 0x736F6D6570736575ull ^ k0, v1 = 0x646F72616E646F6Dull ^ k1;
    uint64_t v2 = 0x6C7967656E657261ull ^ k0, v3 = 0x7465646279746573ull ^ k1;
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t w = wh_load64(m + i);
        v3 ^= w;
        SIPROUND; SIPROUND;
        v0 ^= w;
    }
    uint64_t tail = (uint64_t)(len & 255) << 56;
    for (unsigned b = 0; i + b < len; b++) tail |= (uint64_t)m[i + b] << (8 * b);
    v3 ^= tail;
    SIPROUND; SIPROUND;
    v0 ^= tail;
    v2 ^= 255;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}

/* Both W.11 fingerprints in one pass (two independent SipHash states, for
 * instruction-level parallelism); equal to two cx_wh_siphash calls. */
void cx_wh_fingerprint(const uint8_t *m, size_t len, uint64_t *fp0, uint64_t *fp1)
{
    const uint64_t a0 = 0x8F3F73B5CF1C9ADEull, a1 = 0x2D4B6A9817E5C043ull;
    const uint64_t b0 = 0xC6A4A7935BD1E995ull, b1 = 0x9E3779B97F4A7C15ull;
    uint64_t v0 = 0x736F6D6570736575ull ^ a0, v1 = 0x646F72616E646F6Dull ^ a1;
    uint64_t v2 = 0x6C7967656E657261ull ^ a0, v3 = 0x7465646279746573ull ^ a1;
    uint64_t u0 = 0x736F6D6570736575ull ^ b0, u1 = 0x646F72616E646F6Dull ^ b1;
    uint64_t u2 = 0x6C7967656E657261ull ^ b0, u3 = 0x7465646279746573ull ^ b1;
#define SIPROUND2                                                        \
    do {                                                                 \
        SIPROUND;                                                        \
        u0 += u1; u1 = rotl64(u1, 13) ^ u0; u0 = rotl64(u0, 32);         \
        u2 += u3; u3 = rotl64(u3, 16) ^ u2;                              \
        u0 += u3; u3 = rotl64(u3, 21) ^ u0;                              \
        u2 += u1; u1 = rotl64(u1, 17) ^ u2; u2 = rotl64(u2, 32);         \
    } while (0)
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t w = wh_load64(m + i);
        v3 ^= w; u3 ^= w;
        SIPROUND2; SIPROUND2;
        v0 ^= w; u0 ^= w;
    }
    uint64_t tail = (uint64_t)(len & 255) << 56;
    for (unsigned b = 0; i + b < len; b++) tail |= (uint64_t)m[i + b] << (8 * b);
    v3 ^= tail; u3 ^= tail;
    SIPROUND2; SIPROUND2;
    v0 ^= tail; u0 ^= tail;
    v2 ^= 255; u2 ^= 255;
    SIPROUND2; SIPROUND2; SIPROUND2; SIPROUND2;
#undef SIPROUND2
    *fp0 = v0 ^ v1 ^ v2 ^ v3;
    *fp1 = u0 ^ u1 ^ u2 ^ u3;
}

/* ---------------------------------------------------------------- parameters */

uint32_t cx_wh_next_prime(uint32_t n)
{
    if (n <= 2) return 2;
    uint32_t c = n | 1u;
    for (;; c += 2) {
        int prime = 1;
        for (uint32_t d = 3; d * d <= c; d += 2)
            if (c % d == 0) { prime = 0; break; }
        if (prime) return c;
    }
}

uint32_t cx_wh_dense_count(uint32_t n)
{
    if (n < 65) return cx_wh_dtiny[n];
    int32_t ln, ld, hn, hd;
    if (n <= 500) { ln = 64; ld = 26; hn = 500; hd = 35; }
    else if (n <= 1000) { ln = 500; ld = 35; hn = 1000; hd = 48; }
    else if (n < 2048) { ln = 1000; ld = 48; hn = 2048; hd = 62; }
    else {
        unsigned i = 1;
        while (i < 63 && cx_wh_dense_points[2 * i] < n) i++;
        ln = cx_wh_dense_points[2 * (i - 1)]; ld = cx_wh_dense_points[2 * (i - 1) + 1];
        hn = cx_wh_dense_points[2 * i]; hd = cx_wh_dense_points[2 * i + 1];
    }
    int32_t diff = hd >= ld ? hd - ld : ld - hd;
    int32_t mag = (int32_t)(((int64_t)((int32_t)n - ln) * diff) / (hn - ln));
    int32_t count = hd >= ld ? ld + mag : ld - mag;
    static const int8_t add[4] = { 2, 1, 0, 3 };
    return (uint32_t)(count + add[count & 3]);
}

static int wh_fix_lookup(const uint16_t *pairs, unsigned count, uint32_t n, uint32_t *out)
{
    for (unsigned i = 0; i < count; i++)
        if (pairs[2 * i] == n) { *out = pairs[2 * i + 1]; return 1; }
    return 0;
}

int cx_wh_params_init(cx_wh_params *p, uint32_t n)
{
    if (n < CX_WH_K_MIN || n > CX_WH_K_MAX) return -1;
    p->n = n;
    p->d = cx_wh_dense_count(n);
    p->m = p->d + 6;
    p->t = n + p->m;
    if (!wh_fix_lookup(cx_wh_peel_fix, 768, n, &p->peel_seed))
        p->peel_seed = n < 2048 ? cx_wh_pseed_small[n] : cx_wh_pseed_large[n % 2048];
    if (!wh_fix_lookup(cx_wh_dense_fix, 163, n, &p->dense_seed)) {
        if (n < 65) p->dense_seed = cx_wh_dseed_tiny[n];
        else if (n < 2048) p->dense_seed = cx_wh_dseed_small[n - 65];
        else p->dense_seed = cx_wh_dseed_large[p->d / 4];
    }
    p->p = cx_wh_next_prime(n);
    p->q = cx_wh_next_prime(p->m);
    return 0;
}

uint64_t cx_wh_param_fingerprint(uint32_t k)
{
    cx_wh_params p;
    if (cx_wh_params_init(&p, k) != 0) return 0;
    const uint32_t v[6] = { p.d, p.m, p.peel_seed, p.dense_seed, p.p, p.q };
    uint8_t b[24];
    for (unsigned i = 0; i < 6; i++)
        for (unsigned j = 0; j < 4; j++) b[4 * i + j] = (uint8_t)(v[i] >> (8 * j));
    return cx_wh_siphash(0x8F3F73B5CF1C9ADEull, 0x2D4B6A9817E5C043ull, b, sizeof b);
}

/* ---------------------------------------------------------------- rows */

static inline uint32_t wh_next_col(uint32_t x, uint32_t a, uint32_t b, uint32_t p)
{
    do {
        x += a;
        if (x >= p) x -= p;
    } while (x >= b);
    return x;
}

void cx_wh_row_plan(const cx_wh_params *p, uint32_t id, cx_wh_rowplan *r)
{
    cx_wh_pcg g;
    cx_wh_pcg_seed(&g, id, p->peel_seed);
    uint32_t rv = cx_wh_pcg_next(&g), w = 0;
    if (p->n <= 2048) {
        if (rv < 33554431u) w = 1;
        else rv -= 33554431u;
    }
    if (w == 0) {
        w = 2;
        while (w < 64 && rv > cx_wh_weight_cdf[w - 1]) w++;
    }
    if (w > p->n / 2) w = p->n / 2;
    r->w = w;
    rv = cx_wh_pcg_next(&g);
    r->a = (rv & 65535) % (p->n - 1) + 1;
    r->x = (rv >> 16) % p->n;
    rv = cx_wh_pcg_next(&g);
    r->ma = (rv & 65535) % (p->m - 1) + 1;
    r->mx = (rv >> 16) % p->m;
}

uint32_t cx_wh_row_columns(const cx_wh_params *p, const cx_wh_rowplan *r, uint32_t *src, uint32_t mix[3])
{
    uint32_t x = r->x;
    for (uint32_t i = 0; i < r->w; i++) {
        src[i] = x;
        if (i + 1 < r->w) x = wh_next_col(x, r->a, p->n, p->p);
    }
    x = r->mx;
    for (unsigned i = 0; i < 3; i++) {
        mix[i] = p->n + x;
        if (i < 2) x = wh_next_col(x, r->ma, p->m, p->q);
    }
    return r->w;
}

/* Window replay of W.7.1. For every contribution, toggle(ctx, col) is called
 * for each toggled in-range column, then emit(ctx, dense_row). */
typedef void (*wh_toggle_fn)(void *ctx, uint32_t col);
typedef void (*wh_emit_fn)(void *ctx, uint32_t row);
typedef void (*wh_reset_fn)(void *ctx);

static int wh_dense_replay(const cx_wh_params *p, void *ctx, wh_reset_fn reset, wh_toggle_fn toggle, wh_emit_fn emit)
{
    const uint32_t d = p->d, n = p->n;
    uint16_t *rows = malloc(2 * (size_t)d * sizeof *rows);
    if (!rows) return -1;
    uint16_t *bits = rows + d;
    cx_wh_pcg g;
    cx_wh_pcg_seed(&g, p->dense_seed, 0);
    const uint32_t set_count = (d + 1) / 2;
    for (uint32_t base = 0; base < n; base += d) {
        cx_wh_shuffle(&g, rows, d);
        cx_wh_shuffle(&g, bits, d);
        reset(ctx);
        for (uint32_t i = 0; i < set_count; i++)
            if (base + bits[i] < n) toggle(ctx, base + bits[i]);
        uint32_t ri = 0;
        emit(ctx, rows[ri++]);
        for (unsigned pass = 0; pass < 2; pass++) {
            cx_wh_shuffle(&g, bits, d);
            uint32_t count = d / 2;
            if (pass) count = count - 1 + (d & 1);
            for (uint32_t i = 0; i < count; i++) {
                uint32_t c0 = base + bits[i], c1 = base + bits[set_count + i];
                if (c0 < n) toggle(ctx, c0);
                if (c1 < n) toggle(ctx, c1);
                emit(ctx, rows[ri++]);
            }
        }
    }
    free(rows);
    return 0;
}

/* Calls toggle_aug(ctx, row, j) for every set augmentation bit (W.7.2). */
static void wh_augment(const cx_wh_params *p, void *ctx, void (*set)(void *ctx, uint32_t row, uint32_t j))
{
    cx_wh_pcg g;
    cx_wh_pcg_seed(&g, cx_wh_matrix_seed[p->d], 0);
    uint64_t word = 0;
    for (uint32_t r = 0; r < p->d; r++)
        for (uint32_t j = 0; j < p->d; j++) {
            if (j % 64 == 0) {
                uint64_t lo = cx_wh_pcg_next(&g);
                word = lo | ((uint64_t)cx_wh_pcg_next(&g) << 32);
            }
            if ((word >> (j % 64)) & 1) set(ctx, r, j);
        }
}

typedef struct { const cx_wh_params *p; uint8_t *out, *temp; } wh_dm_ctx;
static void dm_reset(void *c) { wh_dm_ctx *x = c; memset(x->temp, 0, x->p->n); }
static void dm_toggle(void *c, uint32_t col) { wh_dm_ctx *x = c; x->temp[col] ^= 1; }
static void dm_emit(void *c, uint32_t row)
{
    wh_dm_ctx *x = c;
    for (uint32_t i = 0; i < x->p->n; i++) x->out[(size_t)row * x->p->t + i] ^= x->temp[i];
}
static void dm_aug(void *c, uint32_t row, uint32_t j)
{
    wh_dm_ctx *x = c;
    x->out[(size_t)row * x->p->t + x->p->n + j] ^= 1;
}

int cx_wh_dense_matrix(const cx_wh_params *p, uint8_t *out)
{
    wh_dm_ctx x = { p, out, malloc(p->n) };
    if (!x.temp) return -1;
    memset(out, 0, (size_t)p->d * p->t);
    int rc = wh_dense_replay(p, &x, dm_reset, dm_toggle, dm_emit);
    wh_augment(p, &x, dm_aug);
    free(x.temp);
    return rc;
}

/* ---------------------------------------------------------------- codec */

#define WH_SYS UINT32_MAX

typedef struct wh_row {
    uint32_t id;
    uint32_t pool;      /* the slot's repair storage index, or WH_SYS when it has none */
    cx_wh_rowplan plan;
} wh_row;

typedef struct wh_codec {
    cx_wh_params p;
    size_t bb;          /* block bytes W */
    uint32_t fin;       /* final block bytes F */
    uint32_t msg_bytes;
    uint32_t nrows, cap;
    wh_row *rows;
    uint8_t *src;       /* N*W padded systematic blocks */
    uint8_t *pool;      /* repair blocks */
    uint32_t pool_used, pool_cap;
    uint8_t *c;         /* T*W solved intermediate blocks */
    int64_t replace;    /* replaceable extra slot after the last solve, or -1 */
} wh_codec;

static inline const uint8_t *wh_row_data(const wh_codec *c, const wh_row *r)
{
    return r->id < c->p.n ? c->src + (size_t)r->id * c->bb : c->pool + (size_t)r->pool * c->bb;
}

static int wh_codec_init(wh_codec *c, uint32_t message_bytes, uint32_t block_bytes, uint32_t cap_extra)
{
    memset(c, 0, sizeof *c);
    c->replace = -1;
    if (message_bytes == 0 || block_bytes == 0) return -2;
    uint32_t n = message_bytes / block_bytes + (message_bytes % block_bytes != 0);
    if (cx_wh_params_init(&c->p, n) != 0) return -2;
    c->bb = block_bytes;
    c->fin = message_bytes - (n - 1) * block_bytes;
    c->msg_bytes = message_bytes;
    c->cap = n + cap_extra;
    c->rows = malloc((size_t)c->cap * sizeof *c->rows);
    c->src = calloc(n, c->bb);
    if (!c->rows || !c->src) return -1;
    return 0;
}

static void wh_codec_free(wh_codec *c)
{
    free(c->rows);
    free(c->src);
    free(c->pool);
    free(c->c);
    memset(c, 0, sizeof *c);
}

/* Evaluates row plan into out (W bytes) from the solved blocks. */
static void wh_eval(const wh_codec *c, const cx_wh_rowplan *plan, uint8_t *out)
{
    uint32_t cols[64], mix[3];
    uint32_t w = cx_wh_row_columns(&c->p, plan, cols, mix);
    memcpy(out, c->c + (size_t)cols[0] * c->bb, c->bb);
    for (uint32_t i = 1; i < w; i++) wh_xor(out, c->c + (size_t)cols[i] * c->bb, c->bb);
    for (unsigned i = 0; i < 3; i++) wh_xor(out, c->c + (size_t)mix[i] * c->bb, c->bb);
}

/* Workspace: every allocation of one solve, freed together. */
typedef struct wh_ws {
    void *ptr[40];
    unsigned n;
    int failed;
} wh_ws;

static void *ws_alloc(wh_ws *ws, size_t count, size_t size)
{
    if (ws->failed) return NULL;
    void *p = calloc(count ? count : 1, size);
    if (!p || ws->n == sizeof ws->ptr / sizeof ws->ptr[0]) {
        free(p);
        ws->failed = 1;
        return NULL;
    }
    ws->ptr[ws->n++] = p;
    return p;
}

static void ws_free(wh_ws *ws)
{
    for (unsigned i = 0; i < ws->n; i++) free(ws->ptr[i]);
    ws->n = 0;
}

typedef struct wh_op {
    uint32_t dst, src;  /* residual rows; dst == src: scale */
    uint8_t f;
} wh_op;

/* Solve state shared with the dense replay callbacks. */
typedef struct wh_solve {
    wh_codec *c;
    uint32_t n, R, J, ncols, nw;
    uint32_t *rstart;   /* R+1 offsets into cols */
    uint32_t *cols;     /* source columns of every row */
    uint32_t *mix;      /* 3 mixing indices (0..M-1) per row */
    uint8_t *state;     /* 0 active, 1 peeled, 2 deferred */
    uint32_t *cmap;     /* deferred index of a deferred column */
    uint64_t *bv;       /* n*nw residual expression of peeled columns */
    uint64_t *temp;     /* nw */
    uint64_t *dbits;    /* D*nw */
    uint8_t *tval;      /* W bytes, constant replay temp */
    uint8_t *rhs;       /* nres*W */
} wh_solve_t;

static inline void bv_colvec(wh_solve_t *s, uint64_t *v, uint32_t col)
{
    if (s->state[col] == 1) {
        const uint64_t *b = s->bv + (size_t)col * s->nw;
        for (uint32_t k = 0; k < s->nw; k++) v[k] ^= b[k];
    } else {
        uint32_t i = s->cmap[col];
        v[i >> 6] ^= 1ull << (i & 63);
    }
}

static void sb_reset(void *x) { wh_solve_t *s = x; memset(s->temp, 0, s->nw * sizeof *s->temp); }
static void sb_toggle(void *x, uint32_t col) { wh_solve_t *s = x; bv_colvec(s, s->temp, col); }
static void sb_emit(void *x, uint32_t row)
{
    wh_solve_t *s = x;
    uint64_t *d = s->dbits + (size_t)row * s->nw;
    for (uint32_t k = 0; k < s->nw; k++) d[k] ^= s->temp[k];
}
static void sv_reset(void *x) { wh_solve_t *s = x; memset(s->tval, 0, s->c->bb); }
static void sv_toggle(void *x, uint32_t col)
{
    wh_solve_t *s = x;
    if (s->state[col] == 1) wh_xor(s->tval, s->c->c + (size_t)col * s->c->bb, s->c->bb);
}
static void sv_emit(void *x, uint32_t row) { wh_solve_t *s = x; wh_xor(s->rhs + (size_t)row * s->c->bb, s->tval, s->c->bb); }

typedef struct { uint8_t *coef; uint32_t stride, J; } wh_aug_ctx;
static void sa_set(void *x, uint32_t row, uint32_t j)
{
    wh_aug_ctx *a = x;
    a->coef[(size_t)row * a->stride + a->J + j] ^= 1;
}

/* The solve as a resumable job (V7-2 early encode): every local of the former
 * one-shot solve lives here, and wh_job_step runs one bounded step of the
 * current phase, in the same order, so the result is bit-identical. The
 * encoder drives it a time slice at a time from the send pump; the decoder
 * runs it to the end (wh_solve_rows). */
enum {
    WJ_EXPAND_ALLOC, WJ_EXPAND, WJ_PEEL, WJ_BV_ALLOC, WJ_BV, WJ_COEF_A, WJ_COEF_ROWS, WJ_ELIM_A, WJ_ELIM,
    WJ_CONST_A, WJ_CONST, WJ_RHS_A, WJ_RHS, WJ_REPLAY_A, WJ_REPLAY, WJ_BACK, WJ_REEVAL, WJ_DONE
};

typedef struct wh_job {
    wh_codec *c;
    int phase, rc;
    wh_ws ws;
    wh_solve_t s;
    uint32_t n, M, D, R;
    size_t bb, edges;
    uint32_t *head, *enext, *erow, *deg, *axor, *w2, *refs, *queue, *peel_col, *peel_row, *defcol;
    uint8_t *used;
    uint32_t qw, qr, e, pn, J, rem_col, cur;   /* cur: the phase's loop cursor */
    uint32_t nres, stride, ncols, nw, ri;      /* ri: next residual row index */
    uint8_t *coef, *pivot;
    int64_t *origin;
    uint32_t *perm;
    wh_op *ops;
    size_t opcap, nops;
    uint32_t rank, col;
} wh_job;

static void wh_job_init(wh_job *j, wh_codec *c)
{
    memset(j, 0, sizeof *j);
    j->c = c;
    j->n = c->p.n;
    j->M = c->p.m;
    j->D = c->p.d;
    j->R = c->nrows;
    j->bb = c->bb;
    j->s.c = c;
    j->s.n = j->n;
    j->s.R = j->R;
    j->rem_col = UINT32_MAX;
    j->phase = WJ_EXPAND_ALLOC;
}

static void wh_job_free(wh_job *j)
{
    free(j->ops);
    j->ops = NULL;
    ws_free(&j->ws);
}

static void wh_job_end(wh_job *j, int rc)
{
    if (j->ws.failed && rc != -2) rc = -1;
    j->rc = rc;
    j->phase = WJ_DONE;
    wh_job_free(j);
}

/* Remove column col (W.9.3 step 3). */
static void wh_job_remove(wh_job *j, uint32_t col)
{
    wh_solve_t *s = &j->s;
    for (uint32_t ed = j->head[col]; ed; ed = j->enext[ed - 1]) {
        uint32_t r = j->erow[ed - 1], old = j->deg[r];
        if (!old) continue;
        j->deg[r] = old - 1;
        j->axor[r] ^= col;
        if (old == 2 || old == 3)
            for (uint32_t k = s->rstart[r]; k < s->rstart[r + 1]; k++) {
                uint32_t x = s->cols[k];
                if (s->state[x] == 0) {
                    if (old == 2) j->w2[x]--;
                    else j->w2[x]++;
                }
            }
        if (old == 2) j->queue[j->qw++] = r;
    }
}

#define WJ_CHUNK 64u

/* One bounded step. Returns 1 when the job is done (rc in j->rc). */
static int wh_job_step(wh_job *j)
{
    wh_codec *c = j->c;
    const cx_wh_params *p = &c->p;
    wh_solve_t *s = &j->s;
    const uint32_t n = j->n, M = j->M, D = j->D, R = j->R;
    const size_t bb = j->bb;
    wh_ws *ws = &j->ws;
    switch (j->phase) {
    case WJ_EXPAND_ALLOC: {
        /* (1) Expand rows and peel. */
        s->rstart = ws_alloc(ws, R + 1, sizeof *s->rstart);
        s->mix = ws_alloc(ws, (size_t)R * 3, sizeof *s->mix);
        if (ws->failed) { wh_job_end(j, -1); return 1; }
        size_t edges = 0;
        for (uint32_t r = 0; r < R; r++) { s->rstart[r] = (uint32_t)edges; edges += c->rows[r].plan.w; }
        s->rstart[R] = (uint32_t)edges;
        j->edges = edges;
        s->cols = ws_alloc(ws, edges, sizeof *s->cols);
        j->head = ws_alloc(ws, n, sizeof *j->head);
        j->enext = ws_alloc(ws, edges, sizeof *j->enext);
        j->erow = ws_alloc(ws, edges, sizeof *j->erow);
        j->deg = ws_alloc(ws, R, sizeof *j->deg);
        j->axor = ws_alloc(ws, R, sizeof *j->axor);
        j->w2 = ws_alloc(ws, n, sizeof *j->w2);
        j->refs = ws_alloc(ws, n, sizeof *j->refs);
        j->queue = ws_alloc(ws, R, sizeof *j->queue);
        j->peel_col = ws_alloc(ws, n, sizeof *j->peel_col);
        j->peel_row = ws_alloc(ws, n, sizeof *j->peel_row);
        j->defcol = ws_alloc(ws, n, sizeof *j->defcol);
        j->used = ws_alloc(ws, R, 1);
        s->state = ws_alloc(ws, n, 1);
        s->cmap = ws_alloc(ws, n, sizeof *s->cmap);
        if (ws->failed) { wh_job_end(j, -1); return 1; }
        j->cur = 0;
        j->phase = WJ_EXPAND;
        return 0;
    }
    case WJ_EXPAND: {
        uint32_t end = j->cur + 4 * WJ_CHUNK < R ? j->cur + 4 * WJ_CHUNK : R;
        for (uint32_t r = j->cur; r < end; r++) {
            uint32_t mix[3];
            uint32_t w = cx_wh_row_columns(p, &c->rows[r].plan, s->cols + s->rstart[r], mix);
            for (unsigned k = 0; k < 3; k++) s->mix[3 * r + k] = mix[k] - n;
            j->deg[r] = w;
            for (uint32_t k = 0; k < w; k++, j->e++) {
                uint32_t col = s->cols[s->rstart[r] + k];
                j->erow[j->e] = r;
                j->enext[j->e] = j->head[col];
                j->head[col] = j->e + 1;
                j->axor[r] ^= col;
                j->refs[col]++;
                if (w == 2) j->w2[col]++;
            }
            if (w == 1) j->queue[j->qw++] = r;
        }
        j->cur = end;
        if (end == R) j->phase = WJ_PEEL;
        return 0;
    }
    case WJ_PEEL:
        /* The cascade, then a deferral when it runs dry, until every column
         * is peeled or deferred: WJ_CHUNK column removals per step. */
        for (uint32_t done = 0; done < WJ_CHUNK; done++) {
            if (j->pn + j->J == n) { j->phase = WJ_BV_ALLOC; return 0; }
            uint32_t col;
            if (j->qr < j->qw) {
                uint32_t r = j->queue[j->qr++];
                if (j->deg[r] != 1) continue;
                col = j->axor[r];
                s->state[col] = 1;
                j->used[r] = 1;
                j->peel_col[j->pn] = col;
                j->peel_row[j->pn] = r;
                j->pn++;
            } else {
                uint32_t best = n;
                for (uint32_t x = 0; x < n; x++)
                    if (s->state[x] == 0 && (best == n || j->w2[x] > j->w2[best] ||
                                             (j->w2[x] == j->w2[best] && j->refs[x] >= j->refs[best])))
                        best = x;
                if (best == n) { wh_job_end(j, -2); return 1; }
                s->state[best] = 2;
                s->cmap[best] = j->J;
                j->defcol[j->J++] = best;
                col = best;
            }
            wh_job_remove(j, col);
        }
        return 0;
    case WJ_BV_ALLOC:
        s->J = j->J;
        s->ncols = j->ncols = j->J + M;
        s->nw = j->nw = (j->ncols + 63) / 64;
        /* (2) Residual expressions of the peeled columns, in peel order. */
        s->bv = ws_alloc(ws, (size_t)n * j->nw, sizeof *s->bv);
        s->temp = ws_alloc(ws, j->nw, sizeof *s->temp);
        s->dbits = ws_alloc(ws, (size_t)D * j->nw, sizeof *s->dbits);
        if (ws->failed) { wh_job_end(j, -1); return 1; }
        j->cur = 0;
        j->phase = WJ_BV;
        return 0;
    case WJ_BV: {
        uint32_t end = j->cur + WJ_CHUNK < j->pn ? j->cur + WJ_CHUNK : j->pn;
        for (uint32_t i = j->cur; i < end; i++) {
            uint32_t pc = j->peel_col[i], r = j->peel_row[i];
            uint64_t *v = s->bv + (size_t)pc * j->nw;
            for (uint32_t k = s->rstart[r]; k < s->rstart[r + 1]; k++)
                if (s->cols[k] != pc) bv_colvec(s, v, s->cols[k]);
            for (unsigned k = 0; k < 3; k++) {
                uint32_t b = j->J + s->mix[3 * r + k];
                v[b >> 6] ^= 1ull << (b & 63);
            }
        }
        j->cur = end;
        if (end == j->pn) j->phase = WJ_COEF_A;
        return 0;
    }
    case WJ_COEF_A: {
        /* (3) Residual coefficient matrix. */
        const uint32_t ncols = j->ncols, nw = j->nw, J = j->J;
        j->nres = D + 6 + (R - j->pn);
        j->stride = ncols;
        j->coef = ws_alloc(ws, (size_t)j->nres * j->stride, 1);
        j->origin = ws_alloc(ws, j->nres, sizeof *j->origin);
        j->perm = ws_alloc(ws, j->nres, sizeof *j->perm);
        if (ws->failed) { wh_job_end(j, -1); return 1; }
        if (wh_dense_replay(p, s, sb_reset, sb_toggle, sb_emit) != 0) { ws->failed = 1; wh_job_end(j, -1); return 1; }
        for (uint32_t r = 0; r < D; r++) {
            const uint64_t *b = s->dbits + (size_t)r * nw;
            for (uint32_t k = 0; k < ncols; k++)
                j->coef[(size_t)r * j->stride + k] = (uint8_t)((b[k >> 6] >> (k & 63)) & 1);
            j->origin[r] = -1;
        }
        {
            wh_aug_ctx ax = { j->coef, j->stride, J };
            wh_augment(p, &ax, sa_set);
        }
        const uint32_t H = M < 18 ? M : 18;
        for (uint32_t h = 0; h < 6; h++) {
            uint8_t *row = j->coef + (size_t)(D + h) * j->stride;
            for (uint32_t x = 0; x < H; x++) row[J + M - H + x] = cx_wh_heavy[h * 18 + x];
            j->origin[D + h] = -1;
        }
        j->ri = D + 6;
        j->cur = 0;
        j->phase = WJ_COEF_ROWS;
        return 0;
    }
    case WJ_COEF_ROWS: {
        const uint32_t ncols = j->ncols, nw = j->nw, J = j->J;
        uint32_t end = j->cur + WJ_CHUNK < R ? j->cur + WJ_CHUNK : R;
        for (uint32_t r = j->cur; r < end; r++) {
            if (j->used[r]) continue;
            if (j->ri >= j->nres) { wh_job_end(j, -2); return 1; }
            memset(s->temp, 0, nw * sizeof *s->temp);
            for (uint32_t k = s->rstart[r]; k < s->rstart[r + 1]; k++) bv_colvec(s, s->temp, s->cols[k]);
            for (unsigned k = 0; k < 3; k++) {
                uint32_t b = J + s->mix[3 * r + k];
                s->temp[b >> 6] ^= 1ull << (b & 63);
            }
            uint8_t *row = j->coef + (size_t)j->ri * j->stride;
            for (uint32_t k = 0; k < ncols; k++) row[k] = (uint8_t)((s->temp[k >> 6] >> (k & 63)) & 1);
            j->origin[j->ri] = r;
            j->ri++;
        }
        j->cur = end;
        if (end == R) {
            if (j->ri != j->nres) { wh_job_end(j, -2); return 1; }
            j->phase = WJ_ELIM_A;
        }
        return 0;
    }
    case WJ_ELIM_A:
        /* (4) Coefficient elimination with an operation log. */
        for (uint32_t i = 0; i < j->nres; i++) j->perm[i] = i;
        j->opcap = (size_t)j->ncols * 8 + 64;
        j->nops = 0;
        j->ops = malloc(j->opcap * sizeof *j->ops);
        if (!j->ops) { wh_job_end(j, -1); return 1; }
        j->rank = 0;
        j->col = 0;
        j->phase = WJ_ELIM;
        return 0;
    case WJ_ELIM: {
        const uint32_t ncols = j->ncols, nres = j->nres, stride = j->stride;
        for (uint32_t done = 0; done < 4 && j->col < ncols && j->rank < nres; done++, j->col++) {
            uint32_t col = j->col, i = j->rank;
            while (i < nres && j->coef[(size_t)j->perm[i] * stride + col] == 0) i++;
            if (i == nres) continue;
            uint32_t t = j->perm[i]; j->perm[i] = j->perm[j->rank]; j->perm[j->rank] = t;
            uint8_t *prow = j->coef + (size_t)t * stride;
            if (j->nops + nres + 1 > j->opcap) {
                size_t cap = 2 * j->opcap + nres + 1;
                wh_op *no = realloc(j->ops, cap * sizeof *j->ops);
                if (!no) { wh_job_end(j, -1); return 1; }
                j->ops = no;
                j->opcap = cap;
            }
            uint8_t pv = prow[col];
            if (pv != 1) {
                uint8_t inv = cx_wh_gf_inv(pv);
                wh_scale(prow + col, inv, ncols - col);
                j->ops[j->nops++] = (wh_op){ t, t, inv };
            }
            for (uint32_t k = j->rank + 1; k < nres; k++) {
                uint8_t *row = j->coef + (size_t)j->perm[k] * stride;
                uint8_t f = row[col];
                if (!f) continue;
                wh_muladd(row + col, prow + col, f, ncols - col);
                j->ops[j->nops++] = (wh_op){ j->perm[k], t, f };
            }
            j->rank++;
        }
        if (j->col < ncols && j->rank < nres) return 0;
        if (j->rank < ncols) {
            c->replace = -1;
            for (uint32_t i = j->rank; i < nres; i++)
                if (j->origin[j->perm[i]] >= (int64_t)n) { c->replace = j->origin[j->perm[i]]; break; }
            wh_job_end(j, 1);
            return 1;
        }
        j->phase = WJ_CONST_A;
        return 0;
    }
    case WJ_CONST_A:
        /* (5) Constants: peeled blocks in terms of the received data, then the
         * residual right-hand sides. Deferred and mixing blocks are zero. */
        if (!c->c) {
            c->c = malloc((size_t)p->t * bb);
            if (!c->c) { wh_job_end(j, -1); return 1; }
        }
        for (uint32_t k = 0; k < j->J; k++) memset(c->c + (size_t)j->defcol[k] * bb, 0, bb);
        j->cur = 0;
        j->phase = WJ_CONST;
        return 0;
    case WJ_CONST: {
        uint32_t end = j->cur + WJ_CHUNK < j->pn ? j->cur + WJ_CHUNK : j->pn;
        for (uint32_t i = j->cur; i < end; i++) {
            uint32_t pc = j->peel_col[i], r = j->peel_row[i];
            uint8_t *dst = c->c + (size_t)pc * bb;
            memcpy(dst, wh_row_data(c, &c->rows[r]), bb);
            for (uint32_t k = s->rstart[r]; k < s->rstart[r + 1]; k++) {
                uint32_t x = s->cols[k];
                if (x != pc && s->state[x] == 1) wh_xor(dst, c->c + (size_t)x * bb, bb);
            }
        }
        j->cur = end;
        if (end == j->pn) j->phase = WJ_RHS_A;
        return 0;
    }
    case WJ_RHS_A:
        s->rhs = ws_alloc(ws, (size_t)j->nres, bb);
        s->tval = ws_alloc(ws, 1, bb);
        if (ws->failed) { wh_job_end(j, -1); return 1; }
        if (wh_dense_replay(p, s, sv_reset, sv_toggle, sv_emit) != 0) { ws->failed = 1; wh_job_end(j, -1); return 1; }
        j->cur = D + 6;
        j->phase = WJ_RHS;
        return 0;
    case WJ_RHS: {
        uint32_t end = j->cur + WJ_CHUNK < j->nres ? j->cur + WJ_CHUNK : j->nres;
        for (uint32_t i = j->cur; i < end; i++) {
            uint32_t r = (uint32_t)j->origin[i];
            uint8_t *dst = s->rhs + (size_t)i * bb;
            memcpy(dst, wh_row_data(c, &c->rows[r]), bb);
            for (uint32_t k = s->rstart[r]; k < s->rstart[r + 1]; k++)
                if (s->state[s->cols[k]] == 1) wh_xor(dst, c->c + (size_t)s->cols[k] * bb, bb);
        }
        j->cur = end;
        if (end == j->nres) j->phase = WJ_REPLAY_A;
        return 0;
    }
    case WJ_REPLAY_A:
        /* (6) Replay the log onto the pivot rows' right-hand sides. Rows that
         * never become pivots are never sources, so their updates are skipped. */
        j->pivot = ws_alloc(ws, j->nres, 1);
        if (ws->failed) { wh_job_end(j, -1); return 1; }
        for (uint32_t i = 0; i < j->ncols; i++) j->pivot[j->perm[i]] = 1;
        j->cur = 0;
        j->phase = WJ_REPLAY;
        return 0;
    case WJ_REPLAY: {
        size_t end = (size_t)j->cur + 4 * WJ_CHUNK < j->nops ? (size_t)j->cur + 4 * WJ_CHUNK : j->nops;
        for (size_t k = j->cur; k < end; k++) {
            const wh_op *o = &j->ops[k];
            if (!j->pivot[o->dst]) continue;
            uint8_t *dst = s->rhs + (size_t)o->dst * bb;
            if (o->dst == o->src) wh_scale(dst, o->f, bb);
            else wh_muladd(dst, s->rhs + (size_t)o->src * bb, o->f, bb);
        }
        j->cur = (uint32_t)end;
        if (end == j->nops) {
            free(j->ops);
            j->ops = NULL;
            j->cur = j->ncols;               /* back-substitution counts down */
            j->phase = WJ_BACK;
        }
        return 0;
    }
    case WJ_BACK: {
        /* Back-substitution: residual column k lives at C[defcol[k]] or C[N+k-J]. */
        const uint32_t ncols = j->ncols, J = j->J;
        for (uint32_t done = 0; done < 4 && j->cur > 0; done++) {
            uint32_t i = --j->cur;
            uint32_t row = j->perm[i];
            uint8_t *acc = s->rhs + (size_t)row * bb;
            const uint8_t *cr = j->coef + (size_t)row * j->stride;
            for (uint32_t k = i + 1; k < ncols; k++) {
                if (!cr[k]) continue;
                uint32_t colk = k < J ? j->defcol[k] : n + (k - J);
                wh_muladd(acc, c->c + (size_t)colk * bb, cr[k], bb);
            }
            uint32_t coli = i < J ? j->defcol[i] : n + (i - J);
            memcpy(c->c + (size_t)coli * bb, acc, bb);
        }
        if (j->cur == 0) j->phase = WJ_REEVAL;
        return 0;
    }
    case WJ_REEVAL: {
        /* Re-evaluate the peeled equations in peel order. */
        uint32_t end = j->cur + WJ_CHUNK < j->pn ? j->cur + WJ_CHUNK : j->pn;
        for (uint32_t i = j->cur; i < end; i++) {
            uint32_t pc = j->peel_col[i], r = j->peel_row[i];
            uint8_t *dst = c->c + (size_t)pc * bb;
            memcpy(dst, wh_row_data(c, &c->rows[r]), bb);
            for (uint32_t k = s->rstart[r]; k < s->rstart[r + 1]; k++)
                if (s->cols[k] != pc) wh_xor(dst, c->c + (size_t)s->cols[k] * bb, bb);
            for (unsigned k = 0; k < 3; k++) wh_xor(dst, c->c + (size_t)(n + s->mix[3 * r + k]) * bb, bb);
        }
        j->cur = end;
        if (end == j->pn) { wh_job_end(j, 0); return 1; }
        return 0;
    }
    default:
        return 1;
    }
}

/* Returns 0 solved (c->c holds C), 1 rank deficient (c->replace updated),
 * -1 out of memory, -2 internal invariant failure. */
static int wh_solve_rows(wh_codec *c)
{
    wh_job j;
    wh_job_init(&j, c);
    while (!wh_job_step(&j)) {}
    return j.rc;
}

static int wh_refs_admit(const wh_codec *c, uint8_t *refs, const cx_wh_rowplan *plan)
{
    uint32_t cols[64], mix[3];
    uint32_t w = cx_wh_row_columns(&c->p, plan, cols, mix);
    for (uint32_t i = 0; i < w; i++)
        if (refs[cols[i]] >= 32) return 0;
    for (uint32_t i = 0; i < w; i++) refs[cols[i]]++;
    return 1;
}

/* ---------------------------------------------------------------- encoder */

/* An encoder is built in stages so the send pump can spread the work over
 * time slices (V7-2 early encode): copy the message, plan the rows, solve. */
enum { WE_COPY, WE_PLAN, WE_SOLVE, WE_READY, WE_FAILED };

struct cx_wh_encoder {
    wh_codec c;
    int stage;
    cx_err err;                 /* WE_FAILED: why */
    const uint8_t *msg;         /* building: the caller's message, kept alive by it */
    uint32_t len, cur;
    uint8_t *refs;
    wh_job job;
};

cx_err cx_wh_encoder_begin(const uint8_t *message, uint32_t message_bytes, uint16_t block_bytes, cx_wh_encoder **out)
{
    *out = NULL;
    if (!message) return CX_E_ARG;
    cx_wh_encoder *e = calloc(1, sizeof *e);
    if (!e) return CX_E_NOMEM;
    int rc = wh_codec_init(&e->c, message_bytes, block_bytes, 0);
    if (rc != 0) {
        wh_codec_free(&e->c);
        free(e);
        return rc == -1 ? CX_E_NOMEM : CX_E_ARG;
    }
    e->refs = calloc(e->c.p.n, 1);
    if (!e->refs) { cx_wh_encoder_free(e); return CX_E_NOMEM; }
    e->msg = message;
    e->len = message_bytes;
    e->stage = WE_COPY;
    *out = e;
    return CX_OK;
}

static void we_fail(cx_wh_encoder *e, cx_err err)
{
    e->stage = WE_FAILED;
    e->err = err;
    e->msg = NULL;
    free(e->refs);
    e->refs = NULL;
}

/* One bounded step; true when the encoder is settled (ready or failed). */
static bool we_step(cx_wh_encoder *e)
{
    wh_codec *c = &e->c;
    switch (e->stage) {
    case WE_COPY: {
        uint32_t n = e->len - e->cur < 65536 ? e->len - e->cur : 65536;
        memcpy(c->src + e->cur, e->msg + e->cur, n);
        e->cur += n;
        if (e->cur == e->len) { e->msg = NULL; e->cur = 0; e->stage = WE_PLAN; }
        return false;
    }
    case WE_PLAN: {
        uint32_t end = e->cur + 256 < c->p.n ? e->cur + 256 : c->p.n;
        for (uint32_t id = e->cur; id < end; id++) {
            c->rows[id].id = id;
            c->rows[id].pool = WH_SYS;
            cx_wh_row_plan(&c->p, id, &c->rows[id].plan);
            if (!wh_refs_admit(c, e->refs, &c->rows[id].plan)) { we_fail(e, CX_E_STATE); return true; } /* bad peel seed */
        }
        e->cur = end;
        if (end == c->p.n) {
            free(e->refs);
            e->refs = NULL;
            c->nrows = c->p.n;
            wh_job_init(&e->job, c);
            e->stage = WE_SOLVE;
        }
        return false;
    }
    case WE_SOLVE:
        if (!wh_job_step(&e->job)) return false;
        if (e->job.rc != 0) { we_fail(e, e->job.rc == -1 ? CX_E_NOMEM : CX_E_STATE); return true; }
        free(c->rows);
        c->rows = NULL;
        e->stage = WE_READY;
        return true;
    default:
        return true;
    }
}

int cx_wh_encoder_step(cx_wh_encoder *e, cx_ns deadline)
{
    if (!e) return -1;
    while (e->stage < WE_READY) {
        if (we_step(e)) break;
        if (deadline != UINT64_MAX && cx_now() >= deadline) break;
    }
    return e->stage == WE_READY ? 1 : e->stage == WE_FAILED ? -1 : 0;
}

bool cx_wh_encoder_ready(const cx_wh_encoder *e) { return e && e->stage == WE_READY; }

cx_err cx_wh_encoder_new(const uint8_t *message, uint32_t message_bytes, uint16_t block_bytes, cx_wh_encoder **out)
{
    cx_err err = cx_wh_encoder_begin(message, message_bytes, block_bytes, out);
    if (err != CX_OK) return err;
    if (cx_wh_encoder_step(*out, UINT64_MAX) == 1) return CX_OK;
    err = (*out)->err;
    cx_wh_encoder_free(*out);
    *out = NULL;
    return err;
}

size_t cx_wh_encode(const cx_wh_encoder *e, uint32_t block_id, uint8_t *out, size_t cap)
{
    if (!e || !out || cap < e->c.bb || e->stage != WE_READY) return 0;
    const wh_codec *c = &e->c;
    if (block_id < c->p.n) {
        size_t len = block_id + 1 == c->p.n ? c->fin : c->bb;
        memcpy(out, c->src + (size_t)block_id * c->bb, len);
        return len;
    }
    cx_wh_rowplan plan;
    cx_wh_row_plan(&c->p, block_id, &plan);
    wh_eval(c, &plan, out);
    return c->bb;
}

const uint8_t *cx_wh_encoder_block(const cx_wh_encoder *e, uint32_t col)
{
    return e->stage == WE_READY && col < e->c.p.t ? e->c.c + (size_t)col * e->c.bb : NULL;
}

void cx_wh_encoder_free(cx_wh_encoder *e)
{
    if (!e) return;
    if (e->stage == WE_SOLVE) wh_job_free(&e->job);
    free(e->refs);
    wh_codec_free(&e->c);
    free(e);
}

/* ---------------------------------------------------------------- decoder */

typedef struct wh_ident {
    uint32_t id;
    uint32_t present;
    uint64_t fp0, fp1;
} wh_ident;

struct cx_wh_decoder {
    wh_codec c;
    uint8_t *refs;      /* admission source-column references (first N slots) */
    uint8_t *have;      /* systematic block present in src */
    wh_ident *ident;
    uint32_t ident_mask, ident_count;
    int original_only;
    int done, failed;
};

/* Mirrors the decoder's allocations: cx_wh_decoder_new (src, rows, ident,
 * refs, have), the repair pool growth in cx_wh_decode (capped at N+32
 * blocks) and the solved intermediate blocks of wh_solve_rows (T*W, kept
 * after a failed solve until the decoder is freed). Each large allocation
 * is padded by a 16 KiB page for allocator rounding.
 *
 * The sum is taken in 64 bits (N <= CX_WH_K_MAX and W <= 65535 keep every
 * term far below 2^64) and saturates at SIZE_MAX: with a 32-bit size_t a
 * unit near the codec ceiling (e.g. M = 64000 * 65535) would otherwise wrap
 * to a small charge. A SIZE_MAX charge never fits a receive budget, so the
 * caller withholds the unit.
 *
 * Returns 0 for parameters the codec rejects (W = 0, K outside
 * [CX_WH_K_MIN, CX_WH_K_MAX]). That under-charge is harmless only because
 * cx_wh_decoder_new rejects the same parameters (wh_codec_init runs the same
 * cx_wh_params_init) and allocates nothing; keep the two checks in step. */
size_t cx_wh_decoder_bound(uint32_t message_bytes, uint16_t block_bytes)
{
    cx_wh_params p;
    if (message_bytes == 0 || block_bytes == 0) return 0;
    uint32_t n = message_bytes / block_bytes + (message_bytes % block_bytes != 0);
    if (cx_wh_params_init(&p, n) != 0) return 0;
    uint64_t slots = 1, cap = (uint64_t)n + 32, pad = 16384, bb = block_bytes;
    while (slots < 2 * ((uint64_t)n + 1024)) slots <<= 1;
    uint64_t total = sizeof(cx_wh_decoder) + pad
         + (uint64_t)n * bb + pad                    /* src: systematic blocks */
         + cap * bb + pad                            /* pool: repair blocks */
         + (uint64_t)p.t * bb + pad                  /* c: solved intermediate blocks */
         + cap * sizeof(wh_row) + pad                /* rows */
         + slots * sizeof(wh_ident) + pad            /* ident */
         + 2 * ((uint64_t)n + 64);                   /* refs, have */
    return total > SIZE_MAX ? SIZE_MAX : (size_t)total;
}

cx_err cx_wh_decoder_new(uint32_t message_bytes, uint16_t block_bytes, cx_wh_decoder **out)
{
    *out = NULL;
    cx_wh_decoder *d = calloc(1, sizeof *d);
    if (!d) return CX_E_NOMEM;
    int rc = wh_codec_init(&d->c, message_bytes, block_bytes, 32);
    if (rc != 0) {
        wh_codec_free(&d->c);
        free(d);
        return rc == -1 ? CX_E_NOMEM : CX_E_ARG;
    }
    uint32_t n = d->c.p.n, slots = 1;
    while (slots < 2 * (n + 1024)) slots <<= 1;
    d->ident_mask = slots - 1;
    d->ident = calloc(slots, sizeof *d->ident);
    d->refs = calloc(n, 1);
    d->have = calloc(n, 1);
    d->original_only = 1;
    if (!d->ident || !d->refs || !d->have) {
        cx_wh_decoder_free(d);
        return CX_E_NOMEM;
    }
    *out = d;
    return CX_OK;
}

static wh_ident *wh_ident_slot(cx_wh_decoder *d, uint32_t id)
{
    uint64_t x = id;
    x ^= x >> 16;
    x *= 2146121005ull;
    x ^= x >> 15;
    x *= 2221713035ull;
    x ^= x >> 16;
    uint32_t slot = (uint32_t)(x & d->ident_mask);
    while (d->ident[slot].present && d->ident[slot].id != id) slot = (slot + 1) & d->ident_mask;
    return &d->ident[slot];
}

/* Releases solve-only storage after completion. */
static void wh_dec_finish(cx_wh_decoder *d)
{
    wh_codec *c = &d->c;
    d->done = 1;
    free(c->rows); c->rows = NULL;
    free(c->pool); c->pool = NULL;
    free(c->c); c->c = NULL;
    free(d->refs); d->refs = NULL;
}

cx_wh_result cx_wh_decode(cx_wh_decoder *d, uint32_t block_id, const uint8_t *data, size_t len)
{
    if (!d || d->failed || !data) return CX_WH_ERROR;
    wh_codec *c = &d->c;
    const uint32_t n = c->p.n;
    size_t want = block_id + 1 == n ? c->fin : c->bb;
    if (len != want) return CX_WH_ERROR;
    uint64_t fp0, fp1;
    cx_wh_fingerprint(data, len, &fp0, &fp1);
    wh_ident *slot = wh_ident_slot(d, block_id);
    if (slot->present) {
        if (slot->fp0 != fp0 || slot->fp1 != fp1) return CX_WH_ERROR;
        return d->done ? CX_WH_DONE : CX_WH_NEED_MORE;
    }
    if (d->ident_count == n + 1024) return CX_WH_EXHAUSTED;
    if (!d->done) {
        uint32_t r = c->nrows;
        if (r == c->cap) {
            if (c->replace < 0) return CX_WH_EXHAUSTED;
            r = (uint32_t)c->replace;
        }
        wh_row *row = &c->rows[r];
        cx_wh_rowplan plan;
        cx_wh_row_plan(&c->p, block_id, &plan);
        if (r < n && !wh_refs_admit(c, d->refs, &plan)) return CX_WH_NEED_MORE;
        uint32_t old_pool = r < c->nrows ? row->pool : WH_SYS;
        row->id = block_id;
        row->plan = plan;
        if (block_id < n) {
            memcpy(c->src + (size_t)block_id * c->bb, data, len);
            d->have[block_id] = 1;
            row->pool = old_pool;       /* a replaced slot keeps its storage: the pool has cap blocks */
        } else {
            d->original_only = 0;
            uint32_t pi = old_pool;
            if (pi == WH_SYS) {
                if (c->pool_used == c->pool_cap) {
                    uint32_t ncap = c->pool_cap ? 2 * c->pool_cap : 16;
                    if (ncap > c->cap) ncap = c->cap;
                    uint8_t *np = realloc(c->pool, (size_t)ncap * c->bb);
                    if (!np) { d->failed = 1; return CX_WH_ERROR; }
                    c->pool = np;
                    c->pool_cap = ncap;
                }
                pi = c->pool_used++;
            }
            memcpy(c->pool + (size_t)pi * c->bb, data, len);
            row->pool = pi;
        }
        if (r == c->nrows) c->nrows++;
    }
    slot->present = 1;
    slot->id = block_id;
    slot->fp0 = fp0;
    slot->fp1 = fp1;
    d->ident_count++;
    if (d->done) return CX_WH_DONE;
    if (c->nrows < n) return CX_WH_NEED_MORE;
    if (d->original_only) {
        wh_dec_finish(d);
        return CX_WH_DONE;
    }
    int rc = wh_solve_rows(c);
    if (rc == 1) return CX_WH_NEED_MORE;
    if (rc != 0) { d->failed = 1; return CX_WH_ERROR; }
    for (uint32_t id = 0; id < n; id++) {
        if (d->have[id]) continue;
        cx_wh_rowplan plan;
        cx_wh_row_plan(&c->p, id, &plan);
        wh_eval(c, &plan, c->src + (size_t)id * c->bb);
    }
    wh_dec_finish(d);
    return CX_WH_DONE;
}

cx_err cx_wh_recover(cx_wh_decoder *d, uint8_t *out)
{
    if (!d || !out) return CX_E_ARG;
    if (!d->done) return CX_E_STATE;
    memcpy(out, d->c.src, d->c.msg_bytes);
    return CX_OK;
}

void cx_wh_decoder_free(cx_wh_decoder *d)
{
    if (!d) return;
    wh_codec_free(&d->c);
    free(d->refs);
    free(d->have);
    free(d->ident);
    free(d);
}
