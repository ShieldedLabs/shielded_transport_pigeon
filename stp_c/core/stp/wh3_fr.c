/*
 * wh3_fr.c -- Wirehair V3 "Four Russians" matrix application. Port of Rust
 * src/wirehair3/fr.rs (see wh3_fr.h).
 */
#include "wh3_fr.h"

#include <stdlib.h>
#include <string.h>

void wh3_fr4_free(wh3_fr4 *fr)
{
    free(fr->tab);
    fr->tab = NULL;
    fr->cap = 0;
}

/* apply for one 64-byte strip: per output, accumulate the selected inputs
 * in registers (no tables, no kernel calls). */
static void apply64(uint8_t *outs, size_t outs_len, const uint8_t *const *ins, const wh3_m128 *masks, size_t nins, wh3_m128 zero_mask)
{
    size_t nout = outs_len / 64;
    wh3_m128 touched = { 0, 0 };
    uint64_t rmask[128];
    for (size_t c0 = 0; c0 < nins; c0 += 64) {
        size_t c1 = c0 + 64 < nins ? c0 + 64 : nins;
        memset(rmask, 0, (nout < 128 ? nout : 128) * sizeof(uint64_t));
        for (size_t i = 0; i < c1 - c0; i++) {
            wh3_m128 rows = masks[c0 + i];
            while (!wh3_m128_is_zero(rows)) {
                unsigned r = wh3_m128_pop_low(&rows);
                rmask[r] |= (uint64_t)1 << i;
            }
        }
        for (size_t r = 0; r < nout; r++) {
            uint64_t bits = rmask[r];
            if (bits == 0)
                continue;
            uint8_t *out = outs + r * 64;
            uint64_t acc[8];
            if (wh3_m128_test(touched, (unsigned)r))
                memcpy(acc, out, 64);
            else
                memset(acc, 0, sizeof acc);
            wh3_m128_set(&touched, (unsigned)r);
            while (bits != 0) {
                unsigned i = wh3_ctz64(bits);
                bits &= bits - 1;
                uint64_t x[8];
                memcpy(x, ins[c0 + i], 64);
                for (int l = 0; l < 8; l++)
                    acc[l] ^= x[l];
            }
            memcpy(out, acc, 64);
        }
    }
    wh3_m128 z = { zero_mask.lo & ~touched.lo, zero_mask.hi & ~touched.hi };
    while (!wh3_m128_is_zero(z)) {
        unsigned r = wh3_m128_pop_low(&z);
        memset(outs + (size_t)r * 64, 0, 64);
    }
}

bool wh3_fr_apply(const wh3_kernel_table *k, size_t sb, uint8_t *outs, size_t outs_len, const uint8_t *const *ins, const wh3_m128 *masks, size_t nins, wh3_m128 zero_mask, wh3_fr4 *fr)
{
    if (sb == 64) {
        apply64(outs, outs_len, ins, masks, nins, zero_mask);
        return true;
    }
    size_t need_bytes = WH3_FR_BATCH_GROUPS * 16 * sb;
    if (fr->cap < need_bytes) {
        uint8_t *t = (uint8_t *)realloc(fr->tab, need_bytes);
        if (!t)
            return false;
        memset(t + fr->cap, 0, need_bytes - fr->cap);
        fr->tab = t;
        fr->cap = need_bytes;
    }
    wh3_m128 touched = { 0, 0 };
    const size_t per_batch = 4 * WH3_FR_BATCH_GROUPS;
    size_t b0 = 0;
    while (b0 < nins) {
        size_t b1 = b0 + per_batch < nins ? b0 + per_batch : nins;
        size_t ngroups = (b1 - b0 + 3) / 4;
        wh3_m128 any = { 0, 0 };
        /* nib[gi][r] = which inputs of group gi feed output r. */
        uint8_t nib[WH3_FR_BATCH_GROUPS][128];
        memset(nib, 0, sizeof nib);
        for (size_t gi = 0; gi < ngroups; gi++) {
            size_t g0 = b0 + 4 * gi;
            size_t g1 = g0 + 4 < b1 ? g0 + 4 : b1;
            wh3_m128 gany = { 0, 0 };
            for (size_t i = 0; i < g1 - g0; i++) {
                wh3_m128 rows = masks[g0 + i];
                gany.lo |= rows.lo;
                gany.hi |= rows.hi;
                while (!wh3_m128_is_zero(rows)) {
                    unsigned r = wh3_m128_pop_low(&rows);
                    nib[gi][r] |= (uint8_t)(1u << i);
                }
            }
            any.lo |= gany.lo;
            any.hi |= gany.hi;
            uint32_t need = 0;
            wh3_m128 rows = gany;
            while (!wh3_m128_is_zero(rows)) {
                unsigned r = wh3_m128_pop_low(&rows);
                need |= (uint32_t)1 << nib[gi][r];
            }
            for (size_t v = 15; v >= 3; v--)
                if ((need & ((uint32_t)1 << v)) && (v & (v - 1)) != 0)
                    need |= (uint32_t)1 << (v & (v - 1));
            uint8_t *tab = fr->tab + gi * 16 * sb;
            for (size_t v = 3; v < 16; v++) {
                if (!(need & ((uint32_t)1 << v)) || (v & (v - 1)) == 0)
                    continue;
                size_t base = v & (v - 1);
                unsigned low = wh3_ctz64(v);
                const uint8_t *srcs[2];
                if ((base & (base - 1)) == 0)
                    srcs[0] = ins[g0 + wh3_ctz64(base)];
                else
                    srcs[0] = tab + base * sb;
                srcs[1] = ins[g0 + low];
                k->xor_many(tab + v * sb, srcs, 2, sb, false);
            }
        }
        wh3_m128 rows = any;
        while (!wh3_m128_is_zero(rows)) {
            unsigned r = wh3_m128_pop_low(&rows);
            const uint8_t *srcs[WH3_FR_BATCH_GROUPS];
            size_t ns = 0;
            for (size_t gi = 0; gi < ngroups; gi++) {
                size_t g0 = b0 + 4 * gi;
                size_t v = nib[gi][r];
                if (v == 0)
                    continue;
                srcs[ns++] = (v & (v - 1)) == 0 ? ins[g0 + wh3_ctz64(v)] : fr->tab + (gi * 16 + v) * sb;
            }
            k->xor_many(outs + (size_t)r * sb, srcs, ns, sb, wh3_m128_test(touched, r));
            wh3_m128_set(&touched, r);
        }
        b0 = b1;
    }
    wh3_m128 z = { zero_mask.lo & ~touched.lo, zero_mask.hi & ~touched.hi };
    while (!wh3_m128_is_zero(z)) {
        unsigned r = wh3_m128_pop_low(&z);
        memset(outs + (size_t)r * sb, 0, sb);
    }
    return true;
}
