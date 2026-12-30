/*
 * wh3_prf.c -- Wirehair V3 parameter schedule, PRF keys, support sampler and
 * precode/tag builder. Port of Rust src/wirehair3/prf.rs (see wh3_prf.h).
 * Formulas are kept in upstream form.
 */
#include "wh3_prf.h"

#include <stdlib.h>
#include <string.h>

static uint32_t align_up(uint32_t x, uint32_t a) { return (x + a - 1) & ~(a - 1); }
static uint32_t min_u32(uint32_t a, uint32_t b) { return a < b ? a : b; }
static uint32_t max_u32(uint32_t a, uint32_t b) { return a > b ? a : b; }


// WHV3K002 certified per-K seed offsets (upstream wh3k002_seed_table.hpp).
static const uint16_t seed1_page_off[5] = {
    0x0000, 0x0098, 0x00b8, 0x0112, 0x01a1,
};

static const uint16_t seed1_lo16[417] = {
    0x001a, 0x0027, 0x0033, 0x0035, 0x0038, 0x003c, 0x003e, 0x0040, 0x004e, 0x0057, 0x005e, 0x006a,
    0x006b, 0x006d, 0x0071, 0x0074, 0x0078, 0x007a, 0x007c, 0x009f, 0x00b7, 0x00b8, 0x00d4, 0x00d5,
    0x00d8, 0x00e0, 0x00e2, 0x00e5, 0x00e8, 0x00ea, 0x00ed, 0x00ee, 0x00ef, 0x00f0, 0x00f1, 0x00f6,
    0x01ee, 0x0202, 0x0205, 0x021a, 0x0226, 0x0227, 0x0239, 0x0245, 0x024a, 0x024d, 0x0262, 0x0271,
    0x02ae, 0x02af, 0x02b4, 0x02cf, 0x02d2, 0x02dc, 0x02dd, 0x02de, 0x02e3, 0x02ea, 0x02f1, 0x02f4,
    0x02f6, 0x0301, 0x0310, 0x0314, 0x0318, 0x031c, 0x031f, 0x0323, 0x0326, 0x032e, 0x032f, 0x0332,
    0x0337, 0x0338, 0x033b, 0x033e, 0x0341, 0x0345, 0x034b, 0x0353, 0x0355, 0x035f, 0x0360, 0x0366,
    0x0368, 0x036c, 0x0379, 0x037c, 0x037d, 0x0381, 0x0386, 0x0387, 0x038a, 0x0391, 0x0392, 0x0393,
    0x0394, 0x0397, 0x039a, 0x039e, 0x03a5, 0x03a7, 0x03a8, 0x03ab, 0x03b9, 0x03bf, 0x03c3, 0x03c5,
    0x03c9, 0x03cb, 0x03cc, 0x03cd, 0x03d1, 0x03d2, 0x03d5, 0x03d7, 0x03d8, 0x03d9, 0x03de, 0x03df,
    0x03e1, 0x03e6, 0x03e9, 0x03ea, 0x03ee, 0x03ef, 0x03f0, 0x03f4, 0x03f5, 0x03f7, 0x03f8, 0x03fd,
    0x055d, 0x0646, 0x070c, 0x07ad, 0x07c7, 0x0d8f, 0x14bd, 0x17ec, 0x1a80, 0x1b9a, 0x1bb6, 0x1c1e,
    0x1d2a, 0x1e07, 0x1eaa, 0x1faf, 0xb3cf, 0xda4a, 0xe54e, 0xeca3, 0x126e, 0x3a3d, 0x4c32, 0x4f64,
    0x5226, 0x5b24, 0x5e70, 0x5fd1, 0x632f, 0x6434, 0x792e, 0x7af5, 0x80d1, 0x9df6, 0xa897, 0xaeb3,
    0xb818, 0xc3d1, 0xd27e, 0xd8de, 0xda89, 0xdd2a, 0xdd94, 0xe70f, 0xe857, 0xeb0f, 0xec48, 0xed31,
    0xf82b, 0xf83a, 0xfd80, 0xff0d, 0x0bec, 0x1096, 0x1187, 0x1b55, 0x1e52, 0x1fd8, 0x22ab, 0x2472,
    0x25d2, 0x27e5, 0x2ce4, 0x30e8, 0x32f4, 0x3a2b, 0x4118, 0x4adf, 0x4b23, 0x4e5d, 0x5001, 0x5133,
    0x5629, 0x5769, 0x581e, 0x5cad, 0x615d, 0x63d4, 0x64a5, 0x6ab8, 0x74d5, 0x77e5, 0x786e, 0x78cf,
    0x79a2, 0x7cad, 0x7e63, 0x82f4, 0x85b8, 0x866b, 0x8705, 0x88b7, 0x8efb, 0x8f50, 0x9017, 0x91a4,
    0x93ba, 0x94ef, 0x9526, 0x9786, 0x9849, 0x9f2c, 0x9f3a, 0xa34d, 0xa3fa, 0xa5d2, 0xa8ef, 0xad9d,
    0xaf36, 0xafc0, 0xb04e, 0xb10e, 0xb4f3, 0xb53c, 0xb683, 0xc122, 0xc5e0, 0xc83c, 0xcc6c, 0xccb3,
    0xd735, 0xd7ea, 0xdb3c, 0xe280, 0xe662, 0xe6a9, 0xe9a8, 0xe9c7, 0xebc1, 0xedb3, 0xf1f3, 0xf371,
    0xf3c2, 0xf51b, 0xf69b, 0xf6a9, 0xf75e, 0xf7dc, 0xf954, 0xfa10, 0xfa64, 0xfc15, 0x0004, 0x0380,
    0x0896, 0x0ba4, 0x0d0f, 0x0e47, 0x0e88, 0x109a, 0x1144, 0x125b, 0x17ea, 0x192d, 0x1d80, 0x1f06,
    0x1f22, 0x2085, 0x231e, 0x25a8, 0x266f, 0x28e3, 0x2a39, 0x2aa9, 0x2bd4, 0x2daa, 0x3243, 0x32d8,
    0x3744, 0x3906, 0x3923, 0x3f56, 0x42d4, 0x42fe, 0x4378, 0x43cc, 0x4609, 0x4800, 0x48c2, 0x4b8b,
    0x4c32, 0x4d4b, 0x4daf, 0x54c8, 0x5818, 0x5994, 0x59af, 0x5b72, 0x5b73, 0x5be0, 0x67dd, 0x67f9,
    0x68f9, 0x696d, 0x6ba7, 0x6c2f, 0x6c78, 0x6cd7, 0x6d32, 0x6de5, 0x6ead, 0x6f36, 0x70bb, 0x789a,
    0x78c6, 0x79df, 0x7a49, 0x7efa, 0x7f9d, 0x8015, 0x8054, 0x8336, 0x84bc, 0x884f, 0x88e5, 0x8b2a,
    0x8bce, 0x8bec, 0x9165, 0x93d9, 0x93eb, 0x94ea, 0x96be, 0x99b6, 0x9e47, 0xa073, 0xa103, 0xa111,
    0xa63c, 0xab16, 0xab2b, 0xac21, 0xadcc, 0xaf01, 0xaf8e, 0xafdc, 0xb10a, 0xb4ed, 0xb65c, 0xb6c0,
    0xb76c, 0xbef1, 0xbf5f, 0xc1e7, 0xc326, 0xc560, 0xc61c, 0xc71d, 0xc75c, 0xc7a3, 0xc92f, 0xc94a,
    0xcabd, 0xd0c1, 0xd37e, 0xd780, 0xdb03, 0xdde4, 0xdded, 0xe1bd, 0xe26e, 0xe27f, 0xe40b, 0xe47b,
    0xe4b1, 0xe56f, 0xe685, 0xe73d, 0xe8db, 0xec1d, 0xecb4, 0xee44, 0xef12, 0xf053, 0xf0da, 0xf0ff,
    0xf196, 0xf1a8, 0xf2a4, 0xf2f9, 0xf378, 0xf51f, 0xf6dc, 0xf8ad, 0xff42,
};

static const uint16_t seed_gt1_small[68] = {
    0x011a, 0x02a2, 0x0385, 0x0392, 0x039b, 0x03bf, 0x03fb, 0x0402, 0x068e, 0x06da, 0x070a, 0x0723,
    0x073a, 0x07a2, 0x07aa, 0x07be, 0x07dc, 0x07f2, 0x0803, 0x10da, 0x13da, 0x1402, 0x143a, 0x14c2,
    0x1602, 0x164a, 0x1662, 0x16db, 0x1776, 0x177a, 0x1823, 0x1842, 0x18aa, 0x18ea, 0x18f2, 0x195c,
    0x19a2, 0x19cb, 0x19eb, 0x1a92, 0x1aa2, 0x1ab3, 0x1b0a, 0x1b52, 0x1b6b, 0x1b73, 0x1b9a, 0x1baa,
    0x1c12, 0x1c22, 0x1c74, 0x1c7a, 0x1d0b, 0x1d92, 0x1e03, 0x1e3a, 0x1e43, 0x1e72, 0x1ea2, 0x1ed2,
    0x1eec, 0x1f07, 0x1f13, 0x1f2c, 0x1f5a, 0x1f9a, 0x1ff2, 0x1ffb,
};

static uint32_t default_seed_offset(uint32_t k)
{
    if (k < 2 || k > 262144) return 0;
    if (k <= 1024) {
        uint32_t lo = 0, hi = 68;
        while (lo < hi) {
            uint32_t mid = (lo + hi) >> 1;
            uint32_t entry = seed_gt1_small[mid], ek = entry >> 3;
            if (ek < k) lo = mid + 1;
            else if (ek > k) hi = mid;
            else return entry & 7;
        }
    } else if (k == 258412) return 2;
    uint32_t page = k >> 16;
    if (page >= 4) return 0;
    uint16_t target = (uint16_t)(k & 0xffff);
    uint32_t lo = seed1_page_off[page], hi = seed1_page_off[page + 1];
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        uint16_t v = seed1_lo16[mid];
        if (v < target) lo = mid + 1;
        else if (v > target) hi = mid;
        else return 1;
    }
    return 0;
}

bool wh3_prf_get_pc_params(uint32_t k, wh3_prf_pc_params *out)
{
    if (k < WH3_PRF_MIN_BLOCKS || k > WH3_PRF_MAX_K)
        return false;
    wh3_prf_pc_params p;
    memset(&p, 0, sizeof p);
    p.k = k;
    p.h = 48;
    p.tag_dim = 3;
    wh3_prf_support_rule *r = &p.rule;
    if (k <= 16) {
        p.h = 32;
        p.s = k <= 8 ? 26 + 2 * (k - 2) : 38;
        p.p = k <= 8 ? 20 : 24;
        p.tag_m = 21;
        p.c0 = 9;
        p.c1 = 1;
        p.default_ucap = k <= 3 ? 64 : 80;
        r->draw_w = 20;
        r->max_supp_deg = 6;
        r->sel_t0 = k <= 8 ? 16 : 13; r->d0_a = 4; r->d0_p = 2;
        r->sel_t1 = k <= 8 ? 29 : 27; r->d1_a = 5; r->d1_p = 1;
        r->d2_a = 6;
    } else if (k <= 63) {
        p.h = 32;
        p.s = k <= 57 ? 38 : 95 - k;
        p.p = 24;
        p.tag_m = 21;
        p.c0 = k <= 32 ? 9 : k <= 48 ? 7 : 6;
        p.c1 = 1;
        p.default_ucap = 80;
        r->draw_w = 20;
        r->max_supp_deg = 6;
        r->sel_t0 = 10; r->d0_a = 4; r->d0_p = 2;
        r->sel_t1 = 24; r->d1_a = 5; r->d1_p = 1;
        r->d2_a = 6;
    } else if (k <= 128) {
        p.h = 32;
        p.s = 32;
        p.p = k <= 68 ? 24 : k <= 96 ? 28 : 32;
        p.tag_m = 21;
        p.c0 = 5;
        p.c1 = 1;
        p.default_ucap = 96;
        r->draw_w = 20;
        r->max_supp_deg = 6;
        r->sel_t0 = 9; r->d0_a = 4; r->d0_p = 2;
        r->sel_t1 = 23; r->d1_a = 5; r->d1_p = 1;
        r->d2_a = 6;
    } else if (k <= 256) {
        p.h = 32;
        p.s = k <= 192 ? 36 : 40;
        p.p = 48;
        p.tag_m = 29;
        p.c0 = 4;
        p.c1 = 1;
        p.default_ucap = 112;
        r->draw_w = 20;
        r->max_supp_deg = 6;
        r->sel_t0 = 13; r->d0_a = 2; r->d0_p = 4;
        r->sel_t1 = 23; r->d1_a = 3; r->d1_p = 3;
        r->d2_a = 6;
    } else if (k <= 512) {
        p.h = 48;
        p.s = align_up(36 + ((k - 256) * 12) / 256, 4);
        p.p = align_up(60 + ((k - 256) * 28) / 256, 4);
        p.tag_m = 31;
        p.c0 = 2;
        p.c1 = 1;
        p.default_ucap = align_up(p.p + 52, 8);
        r->draw_w = 20;
        r->max_supp_deg = 6;
        r->sel_t0 = 16; r->d0_a = 2; r->d0_p = 4;
        r->sel_t1 = 24; r->d1_a = 3; r->d1_p = 3;
        r->d2_a = 6;
    } else if (k <= 1024) {
        p.h = 32;
        p.s = k == 513 ? 64 : align_up(64 + ((k - 512) * 8) / 512, 4);
        p.p = align_up(80 + ((k - 512) * 8) / 512, 4);
        p.default_ucap = 144;
        p.tag_m = 31;
        p.c0 = 2;
        p.c1 = 1;
        r->draw_w = 20;
        r->max_supp_deg = 6;
        r->sel_t0 = 16; r->d0_a = 2; r->d0_p = 4;
        r->sel_t1 = 22; r->d1_a = 3; r->d1_p = 3;
        r->d2_a = 6;
    } else if (k <= 2048) {
        p.h = 32;
        p.s = align_up(72 + ((k - 1024) * 96) / 1024, 4);
        p.p = align_up(128 + ((k - 1024) * 48) / 1024, 4);
        p.default_ucap = align_up(p.p + 48, 8);
        p.tag_m = 31;
        p.c0 = 2;
        p.c1 = 1;
        r->draw_w = 24;
        r->max_supp_deg = 5;
        r->sel_t0 = 14; r->d0_a = 2; r->d0_p = 3;
        r->sel_t1 = 21; r->d1_a = 3; r->d1_p = 2;
        r->d2_a = 5;
    } else if (k <= 4096) {
        p.s = align_up((uint32_t)(((uint64_t)k * 96 + 1023) / 1024), 8);
        if (k > 3840)
            p.s += 8;
        p.p = align_up(180 + ((k - 2048) * 44) / 2048, 8);
        p.tag_m = 47;
        p.c0 = 2;
        p.c1 = 1;
        p.default_ucap = align_up(p.p + 48, 16);
        r->draw_w = 24;
        r->max_supp_deg = 5;
        r->sel_t0 = 17; r->d0_a = 2; r->d0_p = 3;
        r->sel_t1 = 22; r->d1_a = 3; r->d1_p = 2;
        r->d2_a = 5;
    } else if (k <= 16384) {
        /* WHV3K002: h=48 closes the D-lo one-/two-loss pencil collisions. */
        p.h = 48;
        p.s = align_up(408 + (uint32_t)(((uint64_t)(k - 4096) * 1256) / 12288), 8);
        p.p = align_up(192 + ((k - 4096) * 64) / 12288, 8);
        p.tag_m = k <= 6144 ? 47 : 55;
        p.c0 = 2;
        p.c1 = 1;
        p.default_ucap = 16 + (k <= 4352 ? 272 : align_up(272 + (uint32_t)(((uint64_t)(k - 4352) * 304) / 12032), 16));
        r->draw_w = 24;
        r->max_supp_deg = 5;
        r->sel_t0 = 17; r->d0_a = 2; r->d0_p = 3;
        r->sel_t1 = 22; r->d1_a = 3; r->d1_p = 2;
        r->d2_a = 5;
    } else if (k <= WH3_PRF_MAX_PC16_K) {
        /* Regime D-hi (unclamped since 1f4e601; the old clamp never bit at K <= 58368). */
        p.h = 48;
        p.s = align_up((uint32_t)(((uint64_t)k * 104 + 1023) / 1024), 32);
        p.p = 256;
        p.tag_m = k <= 32768 ? 80 : 87;
        p.c0 = 2;
        p.c1 = 1;
        r->draw_w = 24;
        r->max_supp_deg = 5;
        r->sel_t0 = 17; r->d0_a = 2; r->d0_p = 3;
        r->sel_t1 = 22; r->d1_a = 3; r->d1_p = 2;
        r->d2_a = 5;
        p.default_ucap = align_up(320 + (uint32_t)(((uint64_t)k * 15) / 1024), 64);
    } else {
        /* Regime E (Pc32, 32-bit column ids), K in 58369..=WH3_PRF_MAX_K here. */
        p.s = align_up((uint32_t)(((uint64_t)k * 104 + 1023) / 1024), 64);
        p.p = k <= 131072 ? 256 : 320;
        p.tag_m = 87;
        p.c0 = 2;
        p.c1 = 1;
        uint32_t ucap_base = k <= 131072 ? 384 : 640;
        uint32_t ucap_e = align_up(ucap_base + (uint32_t)(((uint64_t)k * 88) / 8192), 32);
        p.default_ucap = max_u32(ucap_e, 1280);
        r->draw_w = 24;
        r->max_supp_deg = 5;
        r->sel_t0 = 17; r->d0_a = 2; r->d0_p = 3;
        r->sel_t1 = 22; r->d1_a = 3; r->d1_p = 2;
        r->d2_a = 5;
    }
    p.n = p.k + p.s + p.h;
    p.a = p.n - p.p;
    p.rule.a = p.a;
    p.rule.p = p.p;
    *out = p;
    return true;
}

#define ROTL64(x, b) (((x) << (b)) | ((x) >> (64 - (b))))

#define SIPROUND(v0, v1, v2, v3)  \
    do {                          \
        v0 += v1;                 \
        v1 = ROTL64(v1, 13) ^ v0; \
        v0 = ROTL64(v0, 32);      \
        v2 += v3;                 \
        v3 = ROTL64(v3, 16) ^ v2; \
        v0 += v3;                 \
        v3 = ROTL64(v3, 21) ^ v0; \
        v2 += v1;                 \
        v1 = ROTL64(v1, 17) ^ v2; \
        v2 = ROTL64(v2, 32);      \
    } while (0)

uint64_t wh3_prf_siphash24_u64(uint64_t k0, uint64_t k1, uint64_t m)
{
    uint64_t v0 = UINT64_C(0x736f6d6570736575) ^ k0;
    uint64_t v1 = UINT64_C(0x646f72616e646f6d) ^ k1;
    uint64_t v2 = UINT64_C(0x6c7967656e657261) ^ k0;
    uint64_t v3 = UINT64_C(0x7465646279746573) ^ k1;
    v3 ^= m;
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    v0 ^= m;
    const uint64_t b = (uint64_t)8 << 56;
    v3 ^= b;
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    v0 ^= b;
    v2 ^= 0xFF;
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

/* WHV3K002: m1 = (seed ^ default_seed_offset(K)) | K << 32. */
wh3_prf_keys wh3_prf_derive_prf_keys_konly(uint64_t profile_id, uint32_t seed, uint32_t k)
{
    uint64_t m0 = profile_id;
    uint64_t m1 = (uint64_t)(seed ^ default_seed_offset(k)) | ((uint64_t)k << 32);
    static const uint64_t master[2] = { UINT64_C(0x5748334D53545230), UINT64_C(0x5748334D53545231) };
    static const uint64_t sub[6] = {
        UINT64_C(0x5748335355504B30), UINT64_C(0x5748335355504B31), UINT64_C(0x57483343484B4B30),
        UINT64_C(0x57483343484B4B31), UINT64_C(0x5748335441474B30), UINT64_C(0x5748335441474B31),
    };
    uint64_t mk0 = wh3_prf_siphash24_u64(m0, m1, master[0]);
    uint64_t mk1 = wh3_prf_siphash24_u64(m0, m1, master[1]);
    uint64_t o[6];
    for (int i = 0; i < 6; i++)
        o[i] = wh3_prf_siphash24_u64(mk0, mk1, sub[i]);
    wh3_prf_keys r = { o[0], o[1], o[2], o[3], o[4], o[5] };
    return r;
}

/* ---- SipStream ---- */

static void sip_stream_init(wh3_prf_sip_stream *s, uint64_t k0, uint64_t k1)
{
    s->k0 = k0;
    s->k1 = k1;
    s->ctr = 0;
    s->cached_hi = 0;
    s->has_hi = false;
}

static inline uint64_t sip_next_u64(wh3_prf_sip_stream *s)
{
    uint64_t v = wh3_prf_siphash24_u64(s->k0, s->k1, s->ctr);
    s->ctr++;
    return v;
}

static inline uint32_t sip_next_u32(wh3_prf_sip_stream *s)
{
    if (s->has_hi) {
        s->has_hi = false;
        return s->cached_hi;
    }
    uint64_t w = sip_next_u64(s);
    s->cached_hi = (uint32_t)(w >> 32);
    s->has_hi = true;
    return (uint32_t)w;
}

static inline uint32_t sip_next_uniform_pre(wh3_prf_sip_stream *s, uint32_t m, uint32_t thresh)
{
    if (m <= 1)
        return 0;
    for (;;) {
        uint32_t x = sip_next_u32(s);
        uint64_t prod = (uint64_t)x * m;
        if ((uint32_t)prod >= thresh)
            return (uint32_t)(prod >> 32);
    }
}

static inline uint32_t sip_next_uniform(wh3_prf_sip_stream *s, uint32_t m)
{
    if (m <= 1)
        return 0;
    uint32_t thresh = (uint32_t)(((uint64_t)1 << 32) % m);
    return sip_next_uniform_pre(s, m, thresh);
}

static inline uint64_t make_inv42(uint32_t d) { return (((uint64_t)1 << 42) + d - 1) / d; }
static inline uint32_t div_inv42(uint32_t x, uint64_t inv42) { return (uint32_t)(((uint64_t)x * inv42) >> 42); }

/* ---- support sampler ---- */

/* Per-degree-class constants (independent of the id). */
typedef struct {
    bool valid[3];
    uint32_t take[3][2];
    uint32_t pre_thresh[3][6];
} support_classes;

static bool support_class(const wh3_prf_pc_params *pm, uint32_t w_pow32, uint32_t d, uint32_t hp, uint32_t take[2], uint32_t pre_thresh[6])
{
    if (d > pm->a || hp > pm->p || d + hp > pm->rule.max_supp_deg)
        return false;
    uint32_t pops[2] = { pm->a, pm->p };
    take[0] = d;
    take[1] = hp;
    memset(pre_thresh, 0, 6 * sizeof(uint32_t));
    unsigned ti = 0;
    for (int seg = 0; seg < 2; seg++)
        for (uint32_t j = pops[seg] - take[seg]; j < pops[seg]; j++)
            pre_thresh[ti++] = w_pow32 % (j + 1);
    return true;
}

static bool support_classes_new(const wh3_prf_pc_params *pm, support_classes *cl)
{
    const wh3_prf_support_rule *rule = &pm->rule;
    if (rule->draw_w == 0 || rule->draw_w > 24 || rule->max_supp_deg == 0 || rule->max_supp_deg > 6 ||
        5 + rule->max_supp_deg * rule->draw_w > 128)
        return false;
    uint32_t w_pow32 = (uint32_t)1 << rule->draw_w;
    cl->valid[0] = support_class(pm, w_pow32, rule->d0_a, rule->d0_p, cl->take[0], cl->pre_thresh[0]);
    cl->valid[1] = support_class(pm, w_pow32, rule->d1_a, rule->d1_p, cl->take[1], cl->pre_thresh[1]);
    cl->valid[2] = support_class(pm, w_pow32, rule->d2_a, 0, cl->take[2], cl->pre_thresh[2]);
    return true;
}

/* The sampler given the retry-0 hashes (lo_0 always; hi_0 if has_hi0). */
static int sample_support_with(const wh3_prf_pc_params *pm, const wh3_prf_keys *keys, const support_classes *cl, uint32_t pkt_id,
                               wh3_col out[WH3_PRF_MAX_SUPP_DEG], uint32_t start_retry, uint64_t lo_0, bool has_hi0, uint64_t hi_0)
{
    const wh3_prf_support_rule *rule = &pm->rule;
    uint64_t w_mask = ((uint64_t)1 << rule->draw_w) - 1;
    uint32_t bases[2] = { 0, pm->a };
    uint32_t pops[2] = { pm->a, pm->p };
    uint32_t fixed_sel = (uint32_t)(lo_0 & 0x1F);
    int cls = fixed_sel < rule->sel_t0 ? 0 : fixed_sel < rule->sel_t1 ? 1 : 2;
    if (!cl->valid[cls])
        return -1;
    const uint32_t *take = cl->take[cls];
    const uint32_t *pre_thresh = cl->pre_thresh[cls];
    for (uint32_t retry = start_retry; retry < 16; retry++) {
        uint64_t ctr_lo = (uint64_t)pkt_id | ((uint64_t)retry << 33);
        uint64_t ctr_hi = ctr_lo | ((uint64_t)1 << 32);
        uint64_t lo = retry == 0 ? lo_0 : wh3_prf_siphash24_u64(keys->sup_k0, keys->sup_k1, ctr_lo);
        uint64_t hi = (has_hi0 && retry == 0) ? hi_0 : wh3_prf_siphash24_u64(keys->sup_k0, keys->sup_k1, ctr_hi);
        unsigned cnt = 0;
        bool ok = true;
        for (int seg = 0; seg < 2 && ok; seg++) {
            uint32_t base = bases[seg];
            uint32_t m_pop = pops[seg];
            unsigned seg_start = cnt;
            for (uint32_t j = m_pop - take[seg]; j < m_pop; j++) {
                uint32_t bit_off = 5 + (uint32_t)cnt * rule->draw_w;
                uint64_t x_t;
                if (bit_off < 64) {
                    x_t = lo >> bit_off;
                    if (bit_off + rule->draw_w > 64)
                        x_t |= hi << (64 - bit_off);
                } else {
                    x_t = hi >> (bit_off - 64);
                }
                x_t &= w_mask;
                uint64_t prod = x_t * ((uint64_t)j + 1);
                uint32_t r_mod = (uint32_t)(prod & w_mask);
                if (r_mod < pre_thresh[cnt]) {
                    ok = false;
                    break;
                }
                wh3_col pos = (wh3_col)(base + (uint32_t)(prod >> rule->draw_w));
                bool exists = false;
                for (unsigned q = seg_start; q < cnt; q++)
                    if (out[q] == pos) {
                        exists = true;
                        break;
                    }
                out[cnt] = exists ? (wh3_col)(base + j) : pos;
                cnt++;
            }
        }
        if (ok) {
            for (unsigned q = cnt; q < WH3_PRF_MAX_SUPP_DEG; q++)
                out[q] = WH3_PRF_SENTINEL;
            return (int)cnt;
        }
    }
    return -1;
}

int wh3_prf_sample_support(const wh3_prf_pc_params *pm, const wh3_prf_keys *keys, uint32_t pkt_id, wh3_col out[WH3_PRF_MAX_SUPP_DEG], uint32_t start_retry)
{
    support_classes cl;
    if (!support_classes_new(pm, &cl))
        return -1;
    uint64_t lo_0 = wh3_prf_siphash24_u64(keys->sup_k0, keys->sup_k1, pkt_id);
    return sample_support_with(pm, keys, &cl, pkt_id, out, start_retry, lo_0, false, 0);
}

bool wh3_prf_sample_support_batch(const wh3_prf_pc_params *pm, const wh3_prf_keys *keys, const uint32_t *ids, uint32_t id_base, size_t count, wh3_col *out)
{
    support_classes cl;
    if (!support_classes_new(pm, &cl))
        return false;
    size_t stride = pm->rule.max_supp_deg;
    for (size_t i = 0; i < count; i++) {
        uint32_t id = ids ? ids[i] : id_base + (uint32_t)i;
        uint64_t lo = wh3_prf_siphash24_u64(keys->sup_k0, keys->sup_k1, id);
        uint64_t hi = wh3_prf_siphash24_u64(keys->sup_k0, keys->sup_k1, (uint64_t)id | ((uint64_t)1 << 32));
        wh3_col cols[WH3_PRF_MAX_SUPP_DEG];
        if (sample_support_with(pm, keys, &cl, id, cols, 0, lo, true, hi) < 0)
            return false;
        memcpy(out + i * stride, cols, stride * sizeof(wh3_col));
    }
    return true;
}

/* ---- precode / tags ---- */

void wh3_prf_precode_free(wh3_prf_precode *p)
{
    free(p->offsets);
    free(p->cols);
    free(p->tag_coords_3);
    free(p->tag_r);
    memset(p, 0, sizeof *p);
}

/* Resizes *arr to len elements of size sz, zero-filled (Vec clear+resize). */
static bool resize_zero(void **arr, size_t *cap, size_t len, size_t sz)
{
    if (len > *cap) {
        void *n = realloc(*arr, len * sz);
        if (!n)
            return false;
        *arr = n;
        *cap = len;
    }
    if (len)
        memset(*arr, 0, len * sz);
    return true;
}

/* Approximate cost (work units ~ ns) per column of each job loop. */
#define COST_GEN 14
#define COST_FILL 4
#define COST_TAG 6

void wh3_prf_precode_job_init(wh3_prf_precode_job *job, const wh3_prf_pc_params *pm, const wh3_prf_keys *keys)
{
    memset(job, 0, sizeof *job);
    job->pm = *pm;
    job->keys = *keys;
    job->phase = 0;
    job->i = 0;
    sip_stream_init(&job->rng, keys->chk_k0, keys->chk_k1);
    job->tag = WH3_PRF_TAG_START;
}

static void job_free_scratch(wh3_prf_precode_job *job)
{
    free(job->col_rows);
    free(job->row_deg);
    free(job->pool);
    job->col_rows = NULL;
    job->row_deg = NULL;
    job->pool = NULL;
}

void wh3_prf_precode_job_free(wh3_prf_precode_job *job)
{
    job_free_scratch(job);
    job->tag = WH3_PRF_TAG_START;
}

#define SWAP32(a, b)        \
    do {                    \
        uint32_t t_ = (a);  \
        (a) = (b);          \
        (b) = t_;           \
    } while (0)

static void gen_cols(wh3_prf_precode_job *job, size_t lo, size_t hi)
{
    const wh3_prf_pc_params *pm = &job->pm;
    wh3_prf_sip_stream *rng = &job->rng;
    wh3_col *col_rows = job->col_rows;
    uint32_t *row_deg = job->row_deg;
    size_t max_d = pm->c0 + pm->c1;

    if (pm->c0 == 2 && pm->c1 == 1 && pm->s >= 4 && pm->s <= 32768) {
        bool bias_225 = pm->k >= 769 && pm->k <= 2048;
        uint64_t s0 = pm->s, s1 = (uint64_t)pm->s - 1, s2 = (uint64_t)pm->s - 2;
        for (size_t i = lo; i < hi; i++) {
            uint64_t w = sip_next_u64(rng);
            uint32_t has3 = bias_225 ? (uint32_t)((w >> 62) == 3) : (uint32_t)(w >> 63);
            uint32_t r0 = (uint32_t)(bias_225 ? ((w & 0xFFFFF) * s0) >> 20 : ((w & 0x1FFFFF) * s0) >> 21);
            uint32_t r1 = (uint32_t)(bias_225 ? (((w >> 20) & 0x1FFFFF) * s1) >> 21 : (((w >> 21) & 0x1FFFFF) * s1) >> 21);
            r1 += (uint32_t)(r1 >= r0);
            uint32_t r2 = (uint32_t)(bias_225 ? (((w >> 41) & 0x1FFFFF) * s2) >> 21 : (((w >> 42) & 0x1FFFFF) * s2) >> 21);
            uint32_t lo01 = min_u32(r0, r1);
            uint32_t hi01 = max_u32(r0, r1);
            r2 += (uint32_t)(r2 >= lo01);
            r2 += (uint32_t)(r2 >= hi01);
            wh3_col *cr = col_rows + i * 3;
            cr[0] = (wh3_col)r0;
            cr[1] = (wh3_col)r1;
            cr[2] = has3 ? (wh3_col)r2 : WH3_PRF_SENTINEL;
            row_deg[r0]++;
            row_deg[r1]++;
            if (has3)
                row_deg[r2]++;
        }
    } else if ((pm->c0 == 3 || pm->c0 == 4) && pm->c1 == 1 && pm->s >= 8 && pm->s <= 128) {
        uint64_t s0 = pm->s, s1 = s0 - 1, s2 = s0 - 2, s3 = s0 - 3, s4 = s0 - 4;
        for (size_t i = lo; i < hi; i++) {
            uint64_t w = sip_next_u64(rng);
            uint32_t extra = (uint32_t)(w >> 63);
            uint32_t draws = pm->c0 + extra;
            uint32_t r0 = (uint32_t)(((w & 0xFFF) * s0) >> 12);
            uint32_t r1 = (uint32_t)((((w >> 12) & 0xFFF) * s1) >> 12);
            r1 += (uint32_t)(r1 >= r0);
            uint32_t a0 = min_u32(r0, r1), a1 = max_u32(r0, r1);
            uint32_t r2 = (uint32_t)((((w >> 24) & 0xFFF) * s2) >> 12);
            r2 += (uint32_t)(r2 >= a0);
            r2 += (uint32_t)(r2 >= a1);
            uint32_t b0 = a0, b1 = a1, b2 = r2;
            if (b2 < b1) {
                SWAP32(b1, b2);
                if (b1 < b0)
                    SWAP32(b0, b1);
            }
            uint32_t r3 = (uint32_t)((((w >> 36) & 0xFFF) * s3) >> 12);
            r3 += (uint32_t)(r3 >= b0);
            r3 += (uint32_t)(r3 >= b1);
            r3 += (uint32_t)(r3 >= b2);
            wh3_col *cr = col_rows + i * max_d;
            cr[0] = (wh3_col)r0;
            cr[1] = (wh3_col)r1;
            cr[2] = (wh3_col)r2;
            row_deg[r0]++;
            row_deg[r1]++;
            row_deg[r2]++;
            if (draws >= 4) {
                cr[3] = (wh3_col)r3;
                row_deg[r3]++;
            } else {
                cr[3] = WH3_PRF_SENTINEL;
            }
            if (max_d >= 5) {
                if (draws >= 5) {
                    uint32_t c0s = b0, c1s = b1, c2s = b2, c3s = r3;
                    if (c3s < c2s) {
                        SWAP32(c2s, c3s);
                        if (c2s < c1s) {
                            SWAP32(c1s, c2s);
                            if (c1s < c0s)
                                SWAP32(c0s, c1s);
                        }
                    }
                    uint32_t r4 = (uint32_t)((((w >> 48) & 0xFFF) * s4) >> 12);
                    r4 += (uint32_t)(r4 >= c0s);
                    r4 += (uint32_t)(r4 >= c1s);
                    r4 += (uint32_t)(r4 >= c2s);
                    r4 += (uint32_t)(r4 >= c3s);
                    cr[4] = (wh3_col)r4;
                    row_deg[r4]++;
                } else {
                    cr[4] = WH3_PRF_SENTINEL;
                }
            }
        }
    } else if (pm->c0 == 5 && pm->c1 == 1 && pm->s >= 8 && pm->s <= 128) {
        uint64_t s0 = pm->s, s1 = s0 - 1, s2 = s0 - 2, s3 = s0 - 3, s4 = s0 - 4, s5 = s0 - 5;
        for (size_t i = lo; i < hi; i++) {
            uint64_t w = sip_next_u64(rng);
            uint32_t extra = (uint32_t)(w >> 63);
            uint32_t draws = 5 + extra;
            uint32_t r0 = (uint32_t)(((w & 0x3FF) * s0) >> 10);
            uint32_t r1 = (uint32_t)((((w >> 10) & 0x3FF) * s1) >> 10);
            r1 += (uint32_t)(r1 >= r0);
            uint32_t a0 = min_u32(r0, r1), a1 = max_u32(r0, r1);
            uint32_t r2 = (uint32_t)((((w >> 20) & 0x3FF) * s2) >> 10);
            r2 += (uint32_t)(r2 >= a0);
            r2 += (uint32_t)(r2 >= a1);
            uint32_t b0 = a0, b1 = a1, b2 = r2;
            if (b2 < b1) {
                SWAP32(b1, b2);
                if (b1 < b0)
                    SWAP32(b0, b1);
            }
            uint32_t r3 = (uint32_t)((((w >> 30) & 0x3FF) * s3) >> 10);
            r3 += (uint32_t)(r3 >= b0);
            r3 += (uint32_t)(r3 >= b1);
            r3 += (uint32_t)(r3 >= b2);
            uint32_t c0s = b0, c1s = b1, c2s = b2, c3s = r3;
            if (c3s < c2s) {
                SWAP32(c2s, c3s);
                if (c2s < c1s) {
                    SWAP32(c1s, c2s);
                    if (c1s < c0s)
                        SWAP32(c0s, c1s);
                }
            }
            uint32_t r4 = (uint32_t)((((w >> 40) & 0x3FF) * s4) >> 10);
            r4 += (uint32_t)(r4 >= c0s);
            r4 += (uint32_t)(r4 >= c1s);
            r4 += (uint32_t)(r4 >= c2s);
            r4 += (uint32_t)(r4 >= c3s);
            wh3_col *cr = col_rows + i * max_d;
            cr[0] = (wh3_col)r0;
            cr[1] = (wh3_col)r1;
            cr[2] = (wh3_col)r2;
            cr[3] = (wh3_col)r3;
            cr[4] = (wh3_col)r4;
            row_deg[r0]++;
            row_deg[r1]++;
            row_deg[r2]++;
            row_deg[r3]++;
            row_deg[r4]++;
            if (max_d >= 6) {
                if (draws >= 6) {
                    uint32_t d0s = c0s, d1s = c1s, d2s = c2s, d3s = c3s, d4s = r4;
                    if (d4s < d3s) {
                        SWAP32(d3s, d4s);
                        if (d3s < d2s) {
                            SWAP32(d2s, d3s);
                            if (d2s < d1s) {
                                SWAP32(d1s, d2s);
                                if (d1s < d0s)
                                    SWAP32(d0s, d1s);
                            }
                        }
                    }
                    uint32_t r5 = (uint32_t)((((w >> 50) & 0x3FF) * s5) >> 10);
                    r5 += (uint32_t)(r5 >= d0s);
                    r5 += (uint32_t)(r5 >= d1s);
                    r5 += (uint32_t)(r5 >= d2s);
                    r5 += (uint32_t)(r5 >= d3s);
                    r5 += (uint32_t)(r5 >= d4s);
                    cr[5] = (wh3_col)r5;
                    row_deg[r5]++;
                } else {
                    cr[5] = WH3_PRF_SENTINEL;
                }
            }
        }
    } else if (pm->c0 >= 6 && pm->c0 <= 11 && pm->c1 == 1 && pm->s >= 16 && pm->s <= 64) {
        /* 2-word branchless Lehmer unranking (10-bit chunks), K <= 63 (WHV3K002). */
        for (size_t i = lo; i < hi; i++) {
            uint64_t w0 = sip_next_u64(rng);
            uint64_t w1 = sip_next_u64(rng);
            uint32_t extra = (uint32_t)(w1 >> 63);
            uint32_t draws = pm->c0 + extra;
            wh3_col *cr = col_rows + i * max_d;
            uint32_t sorted[12] = { 0 };
            for (uint32_t d = 0; d < draws; d++) {
                uint32_t chunk10 = d < 6 ? (uint32_t)((w0 >> (d * 10)) & 0x3FF) : (uint32_t)((w1 >> ((d - 6) * 10)) & 0x3FF);
                uint32_t r = (uint32_t)(((uint64_t)chunk10 * (uint64_t)(pm->s - d)) >> 10);
                for (uint32_t q = 0; q < d; q++)
                    r += (uint32_t)(r >= sorted[q]);
                cr[d] = (wh3_col)r;
                row_deg[r]++;
                uint32_t pos = d;
                while (pos > 0 && sorted[pos - 1] > r) {
                    sorted[pos] = sorted[pos - 1];
                    pos--;
                }
                sorted[pos] = r;
            }
            if (extra == 0)
                cr[pm->c0] = WH3_PRF_SENTINEL;
        }
    } else {
        uint32_t c1_mask = ((uint32_t)1 << pm->c1) - 1;
        for (size_t i = lo; i < hi; i++) {
            uint32_t bits = sip_next_u32(rng) & c1_mask;
            uint32_t extra;
            if (pm->c1 <= 2) {
                extra = (bits & 1) + ((bits >> 1) & 1);
            } else {
                extra = 0;
                for (uint32_t b = bits; b; b &= b - 1)
                    extra++;
            }
            uint32_t draws = pm->c0 + extra <= pm->s ? pm->c0 + extra : pm->s;
            wh3_col *cr = col_rows + i * max_d;
            size_t cnt = 0;
            for (uint32_t j = pm->s - draws; j < pm->s; j++) {
                wh3_col pos = (wh3_col)sip_next_uniform(rng, j + 1);
                bool dup = false;
                for (size_t q = 0; q < cnt; q++)
                    if (cr[q] == pos) {
                        dup = true;
                        break;
                    }
                wh3_col r = dup ? (wh3_col)j : pos;
                cr[cnt++] = r;
                row_deg[r]++;
            }
            for (size_t q = cnt; q < max_d; q++)
                cr[q] = WH3_PRF_SENTINEL;
        }
    }
}

static uint32_t gcd_u32(uint32_t a, uint32_t b)
{
    while (b != 0) {
        uint32_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

/* Heavy tags, then the tag-coordinate generator setup (small tag sets run
 * whole). Returns WH3_PRF_STEP_OK / FAIL / NOMEM. */
static int tags_start(wh3_prf_precode_job *job, wh3_prf_precode *out)
{
    const wh3_prf_pc_params pm = job->pm;
    const wh3_prf_keys keys = job->keys;
    size_t n = pm.n;
    uint32_t m = pm.tag_m;
    size_t m3 = 3 * (size_t)m;
    uint64_t invm = make_inv42(m);
    wh3_prf_sip_stream rng;
    sip_stream_init(&rng, keys.tag_k0, keys.tag_k1);
    uint64_t h_mask = pm.h >= 64 ? ~(uint64_t)0 : ((uint64_t)1 << pm.h) - 1;
    if (!resize_zero((void **)&out->tag_r, &out->tag_r_cap, m3, sizeof(wh3_prf_tag96)))
        return WH3_PRF_STEP_NOMEM;
    out->tag_r_len = m3;
    if (pm.h <= 32) {
        for (size_t t = 0; t < m3; t++) {
            uint64_t w0 = sip_next_u64(&rng);
            out->tag_r[t].a = w0 & h_mask;
            out->tag_r[t].b = (w0 >> pm.h) & h_mask;
        }
    } else {
        for (size_t t = 0; t < m3; t++) {
            uint64_t w0 = sip_next_u64(&rng);
            uint64_t w1 = sip_next_u64(&rng);
            out->tag_r[t].a = w0 & h_mask;
            out->tag_r[t].b = ((w0 >> 48) | (w1 << 16)) & h_mask;
        }
    }
    if (!resize_zero((void **)&out->tag_coords_3, &out->tag_coords_3_cap, 3 * n, 1))
        return WH3_PRF_STEP_NOMEM;
    out->tag_coords_3_len = 3 * n;
    uint8_t *tc = out->tag_coords_3;
    if (pm.tag_dim == 2) {
        uint32_t pop = m * m;
        free(job->pool);
        job->pool = (wh3_col *)malloc((size_t)pop * sizeof(wh3_col));
        if (!job->pool)
            return WH3_PRF_STEP_NOMEM;
        for (uint32_t i = 0; i < pop; i++)
            job->pool[i] = (wh3_col)i;
        job->tag = WH3_PRF_TAG_POOL;
    } else {
        uint32_t m2 = m * m;
        uint32_t pop = m2 * m;
        uint64_t inv2 = make_inv42(m2);
        uint32_t pop_thresh = (uint32_t)(((uint64_t)1 << 32) % pop);
        if (pm.n <= 200) {
            uint32_t hcap = pm.n <= 128 ? 256 : 512;
            uint32_t hmask = hcap - 1;
            uint32_t htab[512];
            for (uint32_t q = 0; q < hcap; q++)
                htab[q] = UINT32_MAX;
            for (size_t i = 0; i < n; i++) {
                uint32_t j;
                for (;;) {
                    j = sip_next_uniform_pre(&rng, pop, pop_thresh);
                    uint32_t slot = (uint32_t)(((uint64_t)(j * UINT32_C(0x9E3779B1)) * hcap) >> 32) & hmask;
                    bool dup = false;
                    for (;;) {
                        uint32_t cur = htab[slot];
                        if (cur == UINT32_MAX) {
                            htab[slot] = j;
                            break;
                        }
                        if (cur == j) {
                            dup = true;
                            break;
                        }
                        slot = (slot + 1) & hmask;
                    }
                    if (!dup)
                        break;
                }
                uint32_t x = div_inv42(j, inv2);
                uint32_t rem = j - x * m2;
                uint32_t y = div_inv42(rem, invm);
                uint32_t z = rem - y * m;
                tc[i * 3] = (uint8_t)x;
                tc[i * 3 + 1] = (uint8_t)y;
                tc[i * 3 + 2] = (uint8_t)z;
            }
            job->tag = WH3_PRF_TAG_START;
        } else {
            if (m < 2 || m > 128)
                return WH3_PRF_STEP_FAIL;
            uint8_t *sb0 = job->sb[0], *sb1 = job->sb[1], *sb2 = job->sb[2];
            memset(job->sb, 0, sizeof job->sb);
            for (uint32_t q = 0; q < m; q++) {
                sb0[q] = (uint8_t)q;
                sb1[q] = (uint8_t)q;
                sb2[q] = (uint8_t)q;
            }
            for (uint32_t q = m - 1; q >= 1; q--) {
                uint8_t t;
                uint32_t j0 = sip_next_uniform(&rng, q + 1);
                t = sb0[q]; sb0[q] = sb0[j0]; sb0[j0] = t;
                uint32_t j1 = sip_next_uniform(&rng, q + 1);
                t = sb1[q]; sb1[q] = sb1[j1]; sb1[j1] = t;
                uint32_t j2 = sip_next_uniform(&rng, q + 1);
                t = sb2[q]; sb2[q] = sb2[j2]; sb2[j2] = t;
            }
            job->u = sip_next_uniform(&rng, m);
            job->v = sip_next_uniform(&rng, m);
            job->w = sip_next_uniform(&rng, m);
            job->dx = m > 2 ? 1 + sip_next_uniform(&rng, m - 1) : 1;
            job->dy = m > 2 ? 1 + sip_next_uniform(&rng, m - 1) : 1;
            uint32_t dz = m > 2 ? 1 + sip_next_uniform(&rng, m - 1) : 1;
            while (gcd_u32(dz, m) != 1) {
                dz++;
                if (dz >= m)
                    dz = 1;
            }
            job->dz = dz;
            job->tag = WH3_PRF_TAG_LATTICE;
        }
    }
    job->rng = rng;
    return WH3_PRF_STEP_OK;
}

static inline uint32_t addm(uint32_t a, uint32_t b, uint32_t m)
{
    uint32_t r = a + b;
    return r >= m ? r - m : r;
}

static void tags_run(wh3_prf_precode_job *job, wh3_prf_precode *out, size_t lo, size_t hi)
{
    const wh3_prf_pc_params *pm = &job->pm;
    uint32_t m = pm->tag_m;
    uint64_t invm = make_inv42(m);
    uint8_t *tc = out->tag_coords_3;
    wh3_prf_sip_stream *rng = &job->rng;
    if (job->tag == WH3_PRF_TAG_POOL) {
        wh3_col *pool = job->pool;
        uint32_t pop = m * m;
        for (size_t i = lo; i < hi; i++) {
            uint32_t j = sip_next_uniform(rng, pop - (uint32_t)i);
            uint32_t code = pool[j];
            pool[j] = pool[pop - (uint32_t)i - 1];
            uint32_t r0 = div_inv42(code, invm);
            uint32_t r1 = code - r0 * m;
            uint32_t r2 = r0 + r1;
            if (r2 >= m)
                r2 -= m;
            tc[i * 3] = (uint8_t)r0;
            tc[i * 3 + 1] = (uint8_t)r1;
            tc[i * 3 + 2] = (uint8_t)r2;
        }
    } else if (job->tag == WH3_PRF_TAG_LATTICE) {
        const uint8_t *sb0 = job->sb[0], *sb1 = job->sb[1], *sb2 = job->sb[2];
        uint32_t dx = job->dx, dy = job->dy, dz = job->dz;
        uint32_t u = job->u, v = job->v, w = job->w;
        for (size_t i = lo; i < hi; i++) {
            uint32_t u1 = addm(addm(u, sb0[v], m), sb1[w], m);
            uint32_t v1 = addm(addm(v, sb2[w], m), sb0[u1], m);
            uint32_t w1 = addm(addm(w, sb1[u1], m), sb2[v1], m);
            if (pm->n <= 8192) {
                uint32_t u2 = addm(addm(u1, sb2[v1], m), sb0[w1], m);
                uint32_t v2 = addm(addm(v1, sb1[w1], m), sb2[u2], m);
                tc[i * 3] = (uint8_t)u2;
                tc[i * 3 + 1] = (uint8_t)v2;
            } else {
                tc[i * 3] = (uint8_t)u1;
                tc[i * 3 + 1] = (uint8_t)v1;
            }
            tc[i * 3 + 2] = (uint8_t)w1;
            w += dz;
            uint32_t cy = (uint32_t)(w >= m);
            w -= cy * m;
            v += dy + cy;
            uint32_t cx = (uint32_t)(v >= m);
            v -= cx * m;
            u += dx + cx;
            if (u >= m)
                u -= m;
        }
        job->u = u;
        job->v = v;
        job->w = w;
    }
}

int wh3_prf_precode_job_step(wh3_prf_precode_job *job, wh3_prf_precode *out, int64_t *budget)
{
    size_t n = job->pm.n;
    size_t s = job->pm.s;
    size_t max_d = job->pm.c0 + job->pm.c1;
    for (;;) {
        switch (job->phase) {
        case 0:
            job_free_scratch(job);
            job->col_rows = (wh3_col *)calloc(n * max_d + 1, sizeof(wh3_col));
            job->row_deg = (uint32_t *)calloc(s + 1, sizeof(uint32_t));
            if (!job->col_rows || !job->row_deg) {
                job_free_scratch(job);
                return WH3_PRF_STEP_NOMEM;
            }
            job->phase = 1;
            job->i = 0;
            break;
        case 1: {
            size_t lo = job->i;
            size_t hi = wh3_prf_chunk_end(lo, n, budget, COST_GEN);
            gen_cols(job, lo, hi);
            job->i = hi;
            if (hi == n)
                job->phase = 2;
            break;
        }
        case 2: {
            uint32_t *row_deg = job->row_deg;
            if (!resize_zero((void **)&out->offsets, &out->offsets_cap, s + 1, sizeof(uint32_t))) {
                job_free_scratch(job);
                return WH3_PRF_STEP_NOMEM;
            }
            out->offsets_len = s + 1;
            uint32_t total = 0;
            for (size_t r = 0; r < s; r++) {
                uint32_t d = row_deg[r];
                out->offsets[r] = total;
                row_deg[r] = total;
                total += d;
            }
            out->offsets[s] = total;
            if (!resize_zero((void **)&out->cols, &out->cols_cap, total, sizeof(wh3_col))) {
                job_free_scratch(job);
                return WH3_PRF_STEP_NOMEM;
            }
            out->cols_len = total;
            *budget -= (int64_t)s * 2 + (int64_t)total;
            job->phase = 3;
            job->i = 0;
            break;
        }
        case 3: {
            size_t lo = job->i;
            size_t hi = wh3_prf_chunk_end(lo, n, budget, COST_FILL);
            const wh3_col *col_rows = job->col_rows;
            uint32_t *row_deg = job->row_deg;
            for (size_t i = lo; i < hi; i++) {
                const wh3_col *cr = col_rows + i * max_d;
                for (size_t q = 0; q < max_d; q++) {
                    wh3_col r = cr[q];
                    if (r == WH3_PRF_SENTINEL)
                        break;
                    out->cols[row_deg[r]] = (wh3_col)i;
                    row_deg[r]++;
                }
            }
            job->i = hi;
            if (hi == n) {
                job_free_scratch(job);
                job->phase = 4;
            }
            break;
        }
        case 4: {
            int rc = tags_start(job, out);
            if (rc != WH3_PRF_STEP_OK) {
                job_free_scratch(job);
                job->tag = WH3_PRF_TAG_START;
                return rc;
            }
            *budget -= 3 * (int64_t)job->pm.tag_m * 20;
            job->i = 0;
            job->phase = 5;
            if (job->tag == WH3_PRF_TAG_START)
                return WH3_PRF_STEP_OK;
            break;
        }
        default: {
            size_t lo = job->i;
            size_t hi = wh3_prf_chunk_end(lo, n, budget, COST_TAG);
            tags_run(job, out, lo, hi);
            job->i = hi;
            if (hi == n) {
                job_free_scratch(job);
                job->tag = WH3_PRF_TAG_START;
                return WH3_PRF_STEP_OK;
            }
            break;
        }
        }
        if (*budget <= 0)
            return WH3_PRF_STEP_MORE;
    }
}

int wh3_prf_build_precode_and_tags(const wh3_prf_pc_params *pm, const wh3_prf_keys *keys, wh3_prf_precode *out)
{
    wh3_prf_precode_job job;
    wh3_prf_precode_job_init(&job, pm, keys);
    for (;;) {
        int64_t budget = INT64_MAX;
        int rc = wh3_prf_precode_job_step(&job, out, &budget);
        if (rc != WH3_PRF_STEP_MORE) {
            wh3_prf_precode_job_free(&job);
            return rc;
        }
    }
}
