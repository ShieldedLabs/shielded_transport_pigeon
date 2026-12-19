/*
 * test_wh3_leaf.c -- byte-exactness of the Wirehair V3 leaf modules
 * (wh3_prf, wh3_kernels, wh3_fr) against the Rust reference.
 *
 * ref.txt was dumped by a scratch copy of the Rust src/wirehair3/{prf,
 * kernels,fr}.rs (gen_ref.rs in this directory). This program regenerates
 * every line from the same xorshift stream and compares text line by line:
 * SipHash, PRF keys (PQ and standard profile), the parameter schedule for
 * every K 0..=60001 (hashed) and a K sample in full, packet supports
 * (single + batch, retries) and precode/tags (whole and stepped, with the
 * step count) per sampled K up to 60000, GF(2^64) values, kernel outputs
 * and Four-Russians apply on random blocks. Plus the Rust unit tests of
 * kernels.rs. Kernel and fr lines are checked with the scalar table and
 * with wh3_kernels_select() (the NEON table when built with
 * -DWH3_KERNELS_NEON_EMULATE or on an AArch64 with PMULL).
 *
 * usage: test_wh3_leaf ref.txt
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wh3_fr.h"
#include "wh3_kernels.h"
#include "wh3_prf.h"

#define PQ UINT64_C(0x5748563350513236)
#define STD UINT64_C(0x5748563332303236)

static int fails;
#define CHECK(c, ...)                                                   \
    do {                                                                \
        if (!(c)) {                                                     \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);       \
            fprintf(stderr, __VA_ARGS__);                               \
            fprintf(stderr, "\n");                                      \
            if (++fails > 20)                                           \
                exit(1);                                                \
        }                                                               \
    } while (0)

static uint64_t xs(uint64_t *x)
{
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    return *x;
}

static uint64_t fnv_b(uint64_t h, const void *p, size_t n)
{
    const uint8_t *s = (const uint8_t *)p;
    for (size_t i = 0; i < n; i++) {
        h ^= s[i];
        h *= UINT64_C(0x100000001b3);
    }
    return h;
}
#define FNV0 UINT64_C(0xcbf29ce484222325)
static uint64_t fnv_u16(uint64_t h, uint16_t v)
{
    uint8_t b[2] = { (uint8_t)v, (uint8_t)(v >> 8) };
    return fnv_b(h, b, 2);
}
static uint64_t fnv_u32(uint64_t h, uint32_t v)
{
    uint8_t b[4];
    for (int i = 0; i < 4; i++)
        b[i] = (uint8_t)(v >> (8 * i));
    return fnv_b(h, b, 4);
}
static uint64_t fnv_u64(uint64_t h, uint64_t v)
{
    uint8_t b[8];
    wh3_st64(b, v);
    return fnv_b(h, b, 8);
}

/* ---- reference text comparison ---- */

static FILE *ref;
static long lineno;
static char got[512];

static void emit(void)
{
    char want[512];
    lineno++;
    if (!fgets(want, sizeof want, ref)) {
        CHECK(0, "ref.txt ended at line %ld; C has: %s", lineno, got);
        return;
    }
    want[strcspn(want, "\n")] = 0;
    CHECK(strcmp(want, got) == 0, "line %ld\n  rust: %s\n  c:    %s", lineno, want, got);
}

static void params_line(uint32_t k, char *buf, size_t n)
{
    wh3_prf_pc_params p;
    if (!wh3_prf_get_pc_params(k, &p)) {
        snprintf(buf, n, "none");
        return;
    }
    const wh3_prf_support_rule *r = &p.rule;
    snprintf(buf, n, "%u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u", p.k, p.s, p.h, p.n, p.p, p.a, p.tag_m,
             p.tag_dim, p.c0, p.c1, p.default_ucap, r->a, r->p, r->draw_w, r->max_supp_deg, r->sel_t0, r->sel_t1, r->d0_a, r->d0_p,
             r->d1_a, r->d1_p, r->d2_a);
}

static uint64_t hash_precode(const wh3_prf_precode *pc)
{
    uint64_t h = FNV0;
    for (size_t i = 0; i < pc->offsets_len; i++)
        h = fnv_u32(h, pc->offsets[i]);
    for (size_t i = 0; i < pc->cols_len; i++)
        h = fnv_u16(h, pc->cols[i]);
    h = fnv_b(h, pc->tag_coords_3, pc->tag_coords_3_len);
    for (size_t i = 0; i < pc->tag_r_len; i++) {
        h = fnv_u64(h, pc->tag_r[i].a);
        h = fnv_u64(h, pc->tag_r[i].b);
    }
    return h;
}

static size_t ks(uint32_t *v)
{
    size_t n = 0;
    for (uint32_t k = 2; k <= 300; k++)
        v[n++] = k;
    for (uint32_t k = 301; k <= 60000; k += 97)
        v[n++] = k;
    static const uint32_t b[] = { 16, 63, 128, 256, 512, 1024, 2048, 3840, 4096, 4352, 6144, 8192, 16384, 32768 };
    for (size_t i = 0; i < sizeof b / sizeof b[0]; i++) {
        v[n++] = b[i];
        v[n++] = b[i] + 1;
    }
    v[n++] = 59999;
    v[n++] = 60000;
    /* sort + dedup */
    for (size_t i = 1; i < n; i++)
        for (size_t j = i; j > 0 && v[j - 1] > v[j]; j--) {
            uint32_t t = v[j];
            v[j] = v[j - 1];
            v[j - 1] = t;
        }
    size_t m = 0;
    for (size_t i = 0; i < n; i++)
        if (m == 0 || v[m - 1] != v[i])
            v[m++] = v[i];
    return m;
}

static void rb(uint64_t *x, uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        b[i] = (uint8_t)xs(x);
}

static uint64_t hv(const uint8_t *b, size_t n) { return fnv_b(FNV0, b, n); }

/* The reference walk; kernel/fr lines use table t. */
static void reference(const wh3_kernel_table *t)
{
    uint64_t x = UINT64_C(0x0123456789abcdef);
    for (int i = 0; i < 50; i++) {
        uint64_t a = xs(&x), b = xs(&x), m = xs(&x);
        snprintf(got, sizeof got, "sip %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64, a, b, m, wh3_prf_siphash24_u64(a, b, m));
        emit();
    }
    for (int i = 0; i < 60; i++) {
        uint32_t seed = (uint32_t)xs(&x);
        uint32_t k = 2 + (uint32_t)(xs(&x) % 59999);
        wh3_prf_keys kk;
        if (i % 2 == 0) {
            kk = wh3_prf_derive_prf_keys_m1(PQ, 0, seed, k);
        } else {
            uint64_t mb = xs(&x) >> 20;
            uint32_t bb = (uint32_t)(xs(&x) % 70000);
            wh3_prf_keys q = wh3_prf_derive_prf_keys(STD, mb, bb, seed, k);
            snprintf(got, sizeof got, "keysstd %" PRIu64 " %u %u %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64, mb, bb,
                     seed, k, q.sup_k0, q.sup_k1, q.chk_k0, q.chk_k1, q.tag_k0, q.tag_k1);
            emit();
            kk = wh3_prf_derive_prf_keys_m1(STD, mb, seed, k);
        }
        snprintf(got, sizeof got, "keys %d %u %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64, i % 2, seed, k, kk.sup_k0,
                 kk.sup_k1, kk.chk_k0, kk.chk_k1, kk.tag_k0, kk.tag_k1);
        emit();
    }
    char pl[256];
    uint64_t h = FNV0;
    for (uint32_t k = 0; k <= 60001; k++) {
        params_line(k, pl, sizeof pl);
        h = fnv_b(h, pl, strlen(pl));
        h = fnv_b(h, "\n", 1);
    }
    snprintf(got, sizeof got, "paramsall %" PRIu64, h);
    emit();
    static uint32_t ksv[1000];
    size_t nk = ks(ksv);
    for (size_t i = 0; i < nk; i++) {
        params_line(ksv[i], pl, sizeof pl);
        snprintf(got, sizeof got, "params %u %s", ksv[i], pl);
        emit();
    }
    static const uint32_t bad[] = { 0, 1, 60001, 70000 };
    for (int i = 0; i < 4; i++) {
        params_line(bad[i], pl, sizeof pl);
        snprintf(got, sizeof got, "params %u %s", bad[i], pl);
        emit();
    }
    wh3_prf_precode pc, pc2;
    memset(&pc, 0, sizeof pc);
    memset(&pc2, 0, sizeof pc2);
    for (size_t ki = 0; ki < nk; ki++) {
        uint32_t k = ksv[ki];
        wh3_prf_pc_params pm;
        CHECK(wh3_prf_get_pc_params(k, &pm), "params %u", k);
        uint32_t seed = (uint32_t)xs(&x);
        wh3_prf_keys keys = ki % 3 == 2 ? wh3_prf_derive_prf_keys(STD, xs(&x) >> 24, 1024, seed, k) : wh3_prf_derive_prf_keys_m1(PQ, 0, seed, k);
        uint64_t hs = FNV0;
        unsigned nnone = 0;
        size_t nid = pm.n + 300 + 300;
        uint32_t *ids = (uint32_t *)malloc(nid * sizeof *ids);
        for (uint32_t i = 0; i < pm.n + 300; i++)
            ids[i] = i;
        for (size_t i = pm.n + 300; i < nid; i++)
            ids[i] = (uint32_t)xs(&x);
        static const uint32_t retries[3] = { 0, 3, 15 };
        for (size_t i = 0; i < nid; i++)
            for (int r = 0; r < 3; r++) {
                uint16_t out[6];
                int d = wh3_prf_sample_support(&pm, &keys, ids[i], out, retries[r]);
                if (d < 0) {
                    hs = fnv_u32(hs, 0xFFFFFFFFu);
                    nnone++;
                } else {
                    hs = fnv_u32(hs, (uint32_t)d);
                    for (int c = 0; c < 6; c++)
                        hs = fnv_u16(hs, out[c]);
                }
            }
        free(ids);
        size_t md = pm.rule.max_supp_deg;
        uint64_t hb = FNV0;
        uint16_t *bo = (uint16_t *)malloc(600 * md * sizeof *bo);
        if (wh3_prf_sample_support_batch(&pm, &keys, NULL, 0xFFFFFF00u, 600, bo))
            for (size_t i = 0; i < 600 * md; i++)
                hb = fnv_u16(hb, bo[i]);
        else
            hb = fnv_u32(hb, 0xFFFFFFFFu);
        uint32_t rid[300];
        for (int i = 0; i < 300; i++)
            rid[i] = (uint32_t)xs(&x);
        if (wh3_prf_sample_support_batch(&pm, &keys, rid, 0, 300, bo))
            for (size_t i = 0; i < 300 * md; i++)
                hb = fnv_u16(hb, bo[i]);
        else
            hb = fnv_u32(hb, 0xFFFFFFFFu);
        /* single-sample cross-check of the batch rows */
        for (int i = 0; i < 300; i++) {
            uint16_t one[6];
            int d = wh3_prf_sample_support(&pm, &keys, rid[i], one, 0);
            CHECK(d >= 0 && memcmp(one, bo + (size_t)i * md, md * 2) == 0, "batch row k=%u id=%u", k, rid[i]);
        }
        free(bo);
        int ok = wh3_prf_build_precode_and_tags(&pm, &keys, &pc);
        CHECK(ok == WH3_PRF_STEP_OK || ok == WH3_PRF_STEP_FAIL, "build rc %d", ok);
        uint64_t hp = hash_precode(&pc);
        wh3_prf_precode_job job;
        wh3_prf_precode_job_init(&job, &pm, &keys);
        unsigned steps = 0;
        int ok2;
        for (;;) {
            int64_t budget = 5000;
            steps++;
            ok2 = wh3_prf_precode_job_step(&job, &pc2, &budget);
            if (ok2 != WH3_PRF_STEP_MORE)
                break;
        }
        wh3_prf_precode_job_free(&job);
        CHECK(ok2 == ok && hash_precode(&pc2) == hp, "stepped precode k=%u", k);
        snprintf(got, sizeof got,
                 "k %u %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %u %" PRIu64 " %d %zu %" PRIu64 " %u", k,
                 seed, keys.sup_k0, keys.sup_k1, keys.chk_k0, keys.chk_k1, keys.tag_k0, keys.tag_k1, hs, nnone, hb, ok == WH3_PRF_STEP_OK,
                 pc.cols_len, hp, steps);
        emit();
    }
    wh3_prf_precode_free(&pc);
    wh3_prf_precode_free(&pc2);
    for (int i = 0; i < 300; i++) {
        uint64_t a = xs(&x), b = xs(&x);
        snprintf(got, sizeof got, "gf %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64, a, b, wh3_kernels_gf64_mul(a, b),
                 wh3_kernels_gf64_sqr(a), wh3_kernels_gf64_inv(a));
        emit();
    }
    static const size_t lens[4] = { 64, 192, 576, 4096 };
    static uint8_t src[4096], base[4096], d[4096], srcs[5][4096];
    for (int li = 0; li < 4; li++) {
        size_t len = lens[li];
        rb(&x, src, len);
        rb(&x, base, len);
        uint64_t c4 = xs(&x), c5 = xs(&x);
        uint64_t cs[9] = { 0, 1, 2, 3, c4, c5, UINT64_MAX, 0x1B, UINT64_C(1) << 63 };
        memcpy(d, base, len);
        t->xor_into(d, src, len);
        snprintf(got, sizeof got, "kern xor_into %zu 0 %" PRIu64, len, hv(d, len));
        emit();
        memcpy(d, base, len);
        t->mul_x_xor_into(d, src, len);
        snprintf(got, sizeof got, "kern mul_x_xor_into %zu 0 %" PRIu64, len, hv(d, len));
        emit();
        memcpy(d, base, len);
        t->xtime_xor(d, src, len);
        snprintf(got, sizeof got, "kern xtime_xor %zu 0 %" PRIu64, len, hv(d, len));
        emit();
        for (int ci = 0; ci < 9; ci++) {
            memcpy(d, base, len);
            t->muladd(d, src, len, cs[ci]);
            snprintf(got, sizeof got, "kern muladd %zu %" PRIu64 " %" PRIu64, len, cs[ci], hv(d, len));
            emit();
            memcpy(d, base, len);
            t->mul_in_place(d, len, cs[ci]);
            snprintf(got, sizeof got, "kern mul_in_place %zu %" PRIu64 " %" PRIu64, len, cs[ci], hv(d, len));
            emit();
        }
        for (int s = 0; s < 5; s++)
            rb(&x, srcs[s], len);
        const uint8_t *refs[5] = { srcs[0], srcs[1], srcs[2], srcs[3], srcs[4] };
        for (size_t ns = 1; ns <= 5; ns++)
            for (int acc = 0; acc < 2; acc++) {
                memcpy(d, base, len);
                t->xor_many(d, refs, ns, len, acc != 0);
                snprintf(got, sizeof got, "kern xor_many%d %zu %zu %" PRIu64, acc, len, ns, hv(d, len));
                emit();
            }
    }
    wh3_fr4 fr4 = { NULL, 0 };
    static const size_t sbs[4] = { 64, 128, 576, 1024 };
    static const size_t ninss[12] = { 0, 1, 3, 4, 5, 23, 24, 25, 64, 65, 100, 130 };
    static const size_t nouts[5] = { 1, 7, 64, 100, 128 };
    static uint8_t insbuf[130 * 1024], outs[128 * 1024];
    const uint8_t *ins[130];
    wh3_m128 masks[130];
    for (int a = 0; a < 4; a++)
        for (int b = 0; b < 12; b++)
            for (int c = 0; c < 5; c++) {
                size_t sb = sbs[a], nins = ninss[b], nout = nouts[c];
                uint64_t seed = xs(&x), y = seed;
                for (size_t i = 0; i < nins; i++) {
                    rb(&y, insbuf + i * sb, sb);
                    ins[i] = insbuf + i * sb;
                }
                wh3_m128 om = { nout >= 64 ? UINT64_MAX : (UINT64_C(1) << nout) - 1, nout == 128 ? UINT64_MAX : nout > 64 ? (UINT64_C(1) << (nout - 64)) - 1 : 0 };
                for (size_t i = 0; i < nins; i++) {
                    uint64_t alo = xs(&y), ahi = xs(&y), blo = xs(&y), bhi = xs(&y);
                    if (xs(&y) % 5 == 0) {
                        masks[i].lo = masks[i].hi = 0;
                    } else {
                        masks[i].lo = alo & blo & om.lo;
                        masks[i].hi = ahi & bhi & om.hi;
                    }
                }
                uint64_t zlo = xs(&y), zhi = xs(&y);
                wh3_m128 zm = { zlo & om.lo, zhi & om.hi };
                rb(&y, outs, nout * sb);
                CHECK(wh3_fr_apply(t, sb, outs, nout * sb, ins, masks, nins, zm, &fr4), "fr alloc");
                snprintf(got, sizeof got, "fr %zu %zu %zu %" PRIu64 " %" PRIu64, sb, nins, nout, seed, hv(outs, nout * sb));
                emit();
            }
    wh3_fr4_free(&fr4);
    char rest[8];
    CHECK(!fgets(rest, sizeof rest, ref), "ref.txt has lines past %ld", lineno);
}

/* ---- ports of the kernels.rs unit tests ---- */

static void selected_kernels_match_scalar(const wh3_kernel_table *k)
{
    const wh3_kernel_table *s = &wh3_kernels_scalar_table;
    uint64_t x = UINT64_C(0x0123456789abcdef);
    for (int it = 0; it < 200; it++) {
        uint8_t src[192], base[192], a[192], b[192];
        for (int i = 0; i < 192; i++)
            src[i] = (uint8_t)xs(&x);
        for (int i = 0; i < 192; i++)
            base[i] = (uint8_t)xs(&x);
        uint64_t cs[7];
        cs[0] = 0;
        cs[1] = 1;
        cs[2] = 2;
        cs[3] = 3;
        cs[4] = xs(&x);
        cs[5] = xs(&x);
        cs[6] = UINT64_MAX;
        for (int ci = 0; ci < 7; ci++) {
            uint64_t c = cs[ci];
            memcpy(a, base, 192);
            memcpy(b, base, 192);
            k->muladd(a, src, 192, c);
            s->muladd(b, src, 192, c);
            CHECK(memcmp(a, b, 192) == 0, "muladd c=%" PRIx64 " (%s)", c, k->name);
            if (c != 0) {
                k->mul_in_place(a, 192, c);
                s->mul_in_place(b, 192, c);
                CHECK(memcmp(a, b, 192) == 0, "mul_in_place c=%" PRIx64, c);
            }
        }
    }
}

static void inv_matches_itoh_tsujii(void)
{
    uint64_t x = UINT64_C(0x0123456789abcdef);
    for (uint64_t i = 0; i < 20000; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        uint64_t as[4] = { x, i + 1, UINT64_C(1) << (i % 64), UINT64_MAX - i };
        for (int j = 0; j < 4; j++) {
            uint64_t a = as[j], inv = wh3_kernels_gf64_inv(a);
            CHECK(inv == wh3_kernels_gf64_inv_itoh_tsujii(a), "inv a=%" PRIx64, a);
            CHECK(wh3_kernels_gf64_mul(a, inv) == 1, "a*inv a=%" PRIx64, a);
        }
    }
}

static uint64_t ref_mul(uint64_t a, uint64_t b)
{
    uint64_t r = 0;
    while (b) {
        if (b & 1)
            r ^= a;
        b >>= 1;
        a = wh3_kernels_gf64_mul_x(a);
    }
    return r;
}

static void gf64_inverse_and_kernels(const wh3_kernel_table *k)
{
    uint64_t x = UINT64_C(0x9E3779B97F4A7C15);
    for (int i = 0; i < 2000; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        uint64_t y = ((x << 29) | (x >> 35)) ^ 0x5555;
        CHECK(wh3_kernels_gf64_mul(x, y) == ref_mul(x, y), "mul");
        CHECK(wh3_kernels_gf64_sqr(x) == ref_mul(x, x), "sqr");
    }
    static const uint64_t as[7] = { 1, 2, 3, 0x1B, UINT64_C(0x8000000000000000), UINT64_C(0xDEADBEEF01234567), UINT64_MAX };
    for (int i = 0; i < 7; i++)
        CHECK(wh3_kernels_gf64_mul(as[i], wh3_kernels_gf64_inv(as[i])) == 1, "inv %" PRIx64, as[i]);
    uint8_t src[64], d[64], xx[64], s2[64], m1[64], m2[64], e[64];
    for (unsigned i = 0; i < 64; i++)
        src[i] = (uint8_t)(i * 37 + 11);
    uint64_t c = UINT64_C(0x0123456789ABCDEF);
    memset(d, 0, 64);
    k->muladd(d, src, 64, c);
    memset(xx, 0, 64);
    k->mul_x_xor_into(xx, src, 64);
    for (int w = 0; w < 8; w++) {
        uint64_t s = wh3_ld64(src + w * 8);
        CHECK(wh3_ld64(d + w * 8) == wh3_kernels_gf64_mul(c, s), "muladd word");
        CHECK(wh3_ld64(xx + w * 8) == wh3_kernels_gf64_mul(2, s), "mul_x word");
    }
    for (int i = 0; i < 64; i++)
        s2[i] = (uint8_t)(src[i] * 7);
    const uint8_t *two[2] = { s2, src };
    memcpy(m1, src, 64);
    k->xor_many(m1, two, 2, 64, true);
    CHECK(memcmp(m1, s2, 64) == 0, "xor_many accumulate");
    k->xor_many(m1, two, 2, 64, false);
    memcpy(m2, s2, 64);
    k->xor_into(m2, src, 64);
    CHECK(memcmp(m1, m2, 64) == 0, "xor_many");
    memcpy(e, src, 64);
    k->mul_in_place(e, 64, c);
    CHECK(memcmp(e, d, 64) == 0, "mul_in_place");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s ref.txt\n", argv[0]);
        return 2;
    }
    const wh3_kernel_table *sel = wh3_kernels_select();
    printf("kernels: %s (fast_mul %d)\n", sel->name, sel->fast_mul);
    selected_kernels_match_scalar(sel);
    inv_matches_itoh_tsujii();
    gf64_inverse_and_kernels(&wh3_kernels_scalar_table);
    gf64_inverse_and_kernels(sel);
    const wh3_kernel_table *tabs[2] = { &wh3_kernels_scalar_table, sel };
    for (int i = 0; i < (sel == &wh3_kernels_scalar_table ? 1 : 2); i++) {
        ref = fopen(argv[1], "r");
        if (!ref) {
            perror(argv[1]);
            return 2;
        }
        lineno = 0;
        reference(tabs[i]);
        fclose(ref);
        printf("reference (%s): %ld lines compared\n", tabs[i]->name, lineno);
    }
    if (fails) {
        printf("FAILED: %d\n", fails);
        return 1;
    }
    printf("ok\n");
    return 0;
}
