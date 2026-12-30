//! Parameter schedule, SipHash-2-4 PRF key derivation, packet support sampler
//! and precode/tag builder.  Port of upstream `codec/v3/wh3_prf.cpp`
//! (serial, Pc16 paths only). Formulas are kept in upstream form.
#![allow(clippy::manual_div_ceil)]

/// Pc16 limit: upstream (WHV3K002) regime Pc16 covers K <= 58368; above it
/// is regime E (Pc32, 32-bit column ids).
pub const MAX_PC16_K: u32 = 58368;
/// Largest K this port supports (STP's ceiling); upstream goes to 262144.
pub const MAX_K: u32 = 60000;
pub const MIN_BLOCKS: u32 = 2;

/// Column id: 32-bit so Pc32 (N > 65535, K > 58368) fits; upstream uses
/// u16 for Pc16 and u32 for Pc32, with the same values.
pub type Col = u32;
pub const SENTINEL: Col = Col::MAX;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SupportRule {
    pub a: u32,
    pub p: u32,
    pub draw_w: u32,
    pub max_supp_deg: u32,
    pub sel_t0: u8,
    pub sel_t1: u8,
    pub d0_a: u8,
    pub d0_p: u8,
    pub d1_a: u8,
    pub d1_p: u8,
    pub d2_a: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PcParams {
    pub k: u32,
    pub s: u32,
    pub h: u32,
    pub n: u32,
    pub p: u32,
    pub a: u32,
    pub tag_m: u32,
    pub tag_dim: u32,
    pub c0: u32,
    pub c1: u32,
    pub default_ucap: u32,
    pub rule: SupportRule,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrfKeys {
    pub sup_k0: u64,
    pub sup_k1: u64,
    pub chk_k0: u64,
    pub chk_k1: u64,
    pub tag_k0: u64,
    pub tag_k1: u64,
}

/// 96-bit heavy tag: two 48-bit column masks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tag96 {
    pub a: u64,
    pub b: u64,
}

// WHV3K002 certified per-K default seed offsets, from upstream
// `codec/v3/wh3k002_seed_table.hpp` (980 bytes of table data).
const SEED1_PAGE_OFF: [u16; 5] = [0x0000, 0x0098, 0x00b8, 0x0112, 0x01a1];

const SEED1_LO16: [u16; 417] = [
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
];

const SEED_GT1_SMALL: [u16; 68] = [
    0x011a, 0x02a2, 0x0385, 0x0392, 0x039b, 0x03bf, 0x03fb, 0x0402, 0x068e, 0x06da, 0x070a, 0x0723,
    0x073a, 0x07a2, 0x07aa, 0x07be, 0x07dc, 0x07f2, 0x0803, 0x10da, 0x13da, 0x1402, 0x143a, 0x14c2,
    0x1602, 0x164a, 0x1662, 0x16db, 0x1776, 0x177a, 0x1823, 0x1842, 0x18aa, 0x18ea, 0x18f2, 0x195c,
    0x19a2, 0x19cb, 0x19eb, 0x1a92, 0x1aa2, 0x1ab3, 0x1b0a, 0x1b52, 0x1b6b, 0x1b73, 0x1b9a, 0x1baa,
    0x1c12, 0x1c22, 0x1c74, 0x1c7a, 0x1d0b, 0x1d92, 0x1e03, 0x1e3a, 0x1e43, 0x1e72, 0x1ea2, 0x1ed2,
    0x1eec, 0x1f07, 0x1f13, 0x1f2c, 0x1f5a, 0x1f9a, 0x1ff2, 0x1ffb,
];

/// Upstream `wh3_default_seed_offset`, complete through K = 262144.
pub fn default_seed_offset(k: u32) -> u32 {
    if !(2..=262144).contains(&k) {
        return 0;
    }
    if k <= 1024 {
        let mut lo = 0usize;
        let mut hi = SEED_GT1_SMALL.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            let entry = u32::from(SEED_GT1_SMALL[mid]);
            let ek = entry >> 3;
            if ek < k {
                lo = mid + 1;
            } else if ek > k {
                hi = mid;
            } else {
                return entry & 7;
            }
        }
    } else if k == 258412 {
        return 2;
    }
    let page = (k >> 16) as usize;
    if page >= 4 {
        return 0;
    }
    let target = (k & 0xffff) as u16;
    let mut lo = usize::from(SEED1_PAGE_OFF[page]);
    let mut hi = usize::from(SEED1_PAGE_OFF[page + 1]);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let v = SEED1_LO16[mid];
        if v < target {
            lo = mid + 1;
        } else if v > target {
            hi = mid;
        } else {
            return 1;
        }
    }
    0
}

#[inline]
fn align_up(x: u32, a: u32) -> u32 {
    (x + a - 1) & !(a - 1)
}

/// `wh3_get_pc_params`, restricted to K in 2..=MAX_K (60000).
pub fn get_pc_params(k: u32) -> Option<PcParams> {
    if !(MIN_BLOCKS..=MAX_K).contains(&k) {
        return None;
    }
    let mut p = PcParams { k, h: 48, tag_dim: 3, ..Default::default() };
    let r = &mut p.rule;
    if k <= 16 {
        p.h = 32;
        p.s = if k <= 8 { 26 + 2 * (k - 2) } else { 38 };
        p.p = if k <= 8 { 20 } else { 24 };
        p.tag_m = 21;
        p.c0 = 9;
        p.c1 = 1;
        p.default_ucap = if k <= 3 { 64 } else { 80 };
        r.draw_w = 20;
        r.max_supp_deg = 6;
        r.sel_t0 = if k <= 8 { 16 } else { 13 }; r.d0_a = 4; r.d0_p = 2;
        r.sel_t1 = if k <= 8 { 29 } else { 27 }; r.d1_a = 5; r.d1_p = 1;
        r.d2_a = 6;
    } else if k <= 63 {
        p.h = 32;
        p.s = if k <= 57 { 38 } else { 95 - k };
        p.p = 24;
        p.tag_m = 21;
        p.c0 = if k <= 32 { 9 } else if k <= 48 { 7 } else { 6 };
        p.c1 = 1;
        p.default_ucap = 80;
        r.draw_w = 20;
        r.max_supp_deg = 6;
        r.sel_t0 = 10; r.d0_a = 4; r.d0_p = 2;
        r.sel_t1 = 24; r.d1_a = 5; r.d1_p = 1;
        r.d2_a = 6;
    } else if k <= 128 {
        p.h = 32;
        p.s = 32;
        p.p = if k <= 68 { 24 } else if k <= 96 { 28 } else { 32 };
        p.tag_m = 21;
        p.c0 = 5;
        p.c1 = 1;
        p.default_ucap = 96;
        r.draw_w = 20;
        r.max_supp_deg = 6;
        r.sel_t0 = 9; r.d0_a = 4; r.d0_p = 2;
        r.sel_t1 = 23; r.d1_a = 5; r.d1_p = 1;
        r.d2_a = 6;
    } else if k <= 256 {
        p.h = 32;
        p.s = if k <= 192 { 36 } else { 40 };
        p.p = 48;
        p.tag_m = 29;
        p.c0 = 4;
        p.c1 = 1;
        p.default_ucap = 112;
        r.draw_w = 20;
        r.max_supp_deg = 6;
        r.sel_t0 = 13; r.d0_a = 2; r.d0_p = 4;
        r.sel_t1 = 23; r.d1_a = 3; r.d1_p = 3;
        r.d2_a = 6;
    } else if k <= 512 {
        p.h = 48;
        p.s = align_up(36 + ((k - 256) * 12) / 256, 4);
        p.p = align_up(60 + ((k - 256) * 28) / 256, 4);
        p.tag_m = 31;
        p.c0 = 2;
        p.c1 = 1;
        p.default_ucap = align_up(p.p + 52, 8);
        r.draw_w = 20;
        r.max_supp_deg = 6;
        r.sel_t0 = 16; r.d0_a = 2; r.d0_p = 4;
        r.sel_t1 = 24; r.d1_a = 3; r.d1_p = 3;
        r.d2_a = 6;
    } else if k <= 1024 {
        p.h = 32;
        p.s = if k == 513 { 64 } else { align_up(64 + ((k - 512) * 8) / 512, 4) };
        p.p = align_up(80 + ((k - 512) * 8) / 512, 4);
        p.default_ucap = 144;
        p.tag_m = 31;
        p.c0 = 2;
        p.c1 = 1;
        r.draw_w = 20;
        r.max_supp_deg = 6;
        r.sel_t0 = 16; r.d0_a = 2; r.d0_p = 4;
        r.sel_t1 = 22; r.d1_a = 3; r.d1_p = 3;
        r.d2_a = 6;
    } else if k <= 2048 {
        p.h = 32;
        p.s = align_up(72 + ((k - 1024) * 96) / 1024, 4);
        p.p = align_up(128 + ((k - 1024) * 48) / 1024, 4);
        p.default_ucap = align_up(p.p + 48, 8);
        p.tag_m = 31;
        p.c0 = 2;
        p.c1 = 1;
        r.draw_w = 24;
        r.max_supp_deg = 5;
        r.sel_t0 = 14; r.d0_a = 2; r.d0_p = 3;
        r.sel_t1 = 21; r.d1_a = 3; r.d1_p = 2;
        r.d2_a = 5;
    } else if k <= 4096 {
        p.s = align_up(((k as u64 * 96 + 1023) / 1024) as u32, 8);
        if k > 3840 {
            p.s += 8;
        }
        p.p = align_up(180 + ((k - 2048) * 44) / 2048, 8);
        p.tag_m = 47;
        p.c0 = 2;
        p.c1 = 1;
        p.default_ucap = align_up(p.p + 48, 16);
        r.draw_w = 24;
        r.max_supp_deg = 5;
        r.sel_t0 = 17; r.d0_a = 2; r.d0_p = 3;
        r.sel_t1 = 22; r.d1_a = 3; r.d1_p = 2;
        r.d2_a = 5;
    } else if k <= 16384 {
        // WHV3K002: h=48 closes the D-lo one-/two-loss pencil collisions.
        p.h = 48;
        p.s = align_up(408 + ((u64::from(k - 4096) * 1256) / 12288) as u32, 8);
        p.p = align_up(192 + ((k - 4096) * 64) / 12288, 8);
        p.tag_m = if k <= 6144 { 47 } else { 55 };
        p.c0 = 2;
        p.c1 = 1;
        p.default_ucap = 16 + if k <= 4352 {
            272
        } else {
            align_up(272 + ((u64::from(k - 4352) * 304) / 12032) as u32, 16)
        };
        r.draw_w = 24;
        r.max_supp_deg = 5;
        r.sel_t0 = 17; r.d0_a = 2; r.d0_p = 3;
        r.sel_t1 = 22; r.d1_a = 3; r.d1_p = 2;
        r.d2_a = 5;
    } else if k <= MAX_PC16_K {
        // Regime D-hi (unclamped since 1f4e601; the old clamp never bit at K <= 58368).
        p.h = 48;
        p.s = align_up(((k as u64 * 104 + 1023) / 1024) as u32, 32);
        p.p = 256;
        p.tag_m = if k <= 32768 { 80 } else { 87 };
        p.c0 = 2;
        p.c1 = 1;
        r.draw_w = 24;
        r.max_supp_deg = 5;
        r.sel_t0 = 17; r.d0_a = 2; r.d0_p = 3;
        r.sel_t1 = 22; r.d1_a = 3; r.d1_p = 2;
        r.d2_a = 5;
        p.default_ucap = align_up(320 + ((k as u64 * 15) / 1024) as u32, 64);
    } else {
        // Regime E (Pc32, 32-bit column ids), K in 58369..=MAX_K here.
        p.s = align_up(((k as u64 * 104 + 1023) / 1024) as u32, 64);
        p.p = if k <= 131072 { 256 } else { 320 };
        p.tag_m = 87;
        p.c0 = 2;
        p.c1 = 1;
        let ucap_base = if k <= 131072 { 384 } else { 640 };
        let ucap_e = align_up(ucap_base + ((k as u64 * 88) / 8192) as u32, 32);
        p.default_ucap = ucap_e.max(1280);
        r.draw_w = 24;
        r.max_supp_deg = 5;
        r.sel_t0 = 17; r.d0_a = 2; r.d0_p = 3;
        r.sel_t1 = 22; r.d1_a = 3; r.d1_p = 2;
        r.d2_a = 5;
    }
    p.n = p.k + p.s + p.h;
    p.a = p.n - p.p;
    p.rule.a = p.a;
    p.rule.p = p.p;
    Some(p)
}

#[inline(always)]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v2 = v2.rotate_left(32);
}

/// SipHash-2-4 of one 8-byte little-endian message word.
#[inline]
pub fn siphash24_u64(k0: u64, k1: u64, m: u64) -> u64 {
    let mut v0 = 0x736f6d6570736575u64 ^ k0;
    let mut v1 = 0x646f72616e646f6du64 ^ k1;
    let mut v2 = 0x6c7967656e657261u64 ^ k0;
    let mut v3 = 0x7465646279746573u64 ^ k1;
    v3 ^= m;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= m;
    let b = 8u64 << 56;
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;
    v2 ^= 0xFF;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^ v1 ^ v2 ^ v3
}

/// `wh3_derive_prf_keys_konly` (WHV3K002): the per-K offset preserves a
/// bijection from caller seeds while selecting upstream's certified defaults.
pub fn derive_prf_keys_konly(profile_id: u64, seed: u32, k: u32) -> PrfKeys {
    let effective_seed = seed ^ default_seed_offset(k);
    derive_prf_keys_m(profile_id, effective_seed as u64 | ((k as u64) << 32))
}

fn derive_prf_keys_m(m0: u64, m1: u64) -> PrfKeys {
    const MASTER: [u64; 2] = [0x5748334D53545230, 0x5748334D53545231];
    const SUB: [u64; 6] = [
        0x5748335355504B30,
        0x5748335355504B31,
        0x57483343484B4B30,
        0x57483343484B4B31,
        0x5748335441474B30,
        0x5748335441474B31,
    ];
    let mk0 = siphash24_u64(m0, m1, MASTER[0]);
    let mk1 = siphash24_u64(m0, m1, MASTER[1]);
    let o: [u64; 6] = core::array::from_fn(|i| siphash24_u64(mk0, mk1, SUB[i]));
    PrfKeys { sup_k0: o[0], sup_k1: o[1], chk_k0: o[2], chk_k1: o[3], tag_k0: o[4], tag_k1: o[5] }
}

/// Counter-mode SipHash stream (`SipStreamBatch`); batching does not change
/// the produced sequence, so this generates one word at a time.
struct SipStream {
    k0: u64,
    k1: u64,
    ctr: u64,
    cached_hi: u32,
    has_hi: bool,
}

impl SipStream {
    fn new(k0: u64, k1: u64) -> Self {
        SipStream { k0, k1, ctr: 0, cached_hi: 0, has_hi: false }
    }
    #[inline]
    fn next_u64(&mut self) -> u64 {
        let v = siphash24_u64(self.k0, self.k1, self.ctr);
        self.ctr += 1;
        v
    }
    #[inline]
    fn next_u32(&mut self) -> u32 {
        if self.has_hi {
            self.has_hi = false;
            return self.cached_hi;
        }
        let w = self.next_u64();
        self.cached_hi = (w >> 32) as u32;
        self.has_hi = true;
        w as u32
    }
    #[inline]
    fn next_uniform_pre(&mut self, m: u32, thresh: u32) -> u32 {
        if m <= 1 {
            return 0;
        }
        loop {
            let x = self.next_u32();
            let prod = x as u64 * m as u64;
            if prod as u32 >= thresh {
                return (prod >> 32) as u32;
            }
        }
    }
    #[inline]
    fn next_uniform(&mut self, m: u32) -> u32 {
        if m <= 1 {
            return 0;
        }
        let thresh = ((1u64 << 32) % m as u64) as u32;
        self.next_uniform_pre(m, thresh)
    }
}

#[inline]
fn make_inv42(d: u32) -> u64 {
    ((1u64 << 42) + d as u64 - 1) / d as u64
}

#[inline]
fn div_inv42(x: u32, inv42: u64) -> u32 {
    ((x as u64 * inv42) >> 42) as u32
}

/// SipHash-2-4 of `L` independent message words, interleaved for ILP.
#[inline(always)]
fn siphash24_xl<const L: usize>(k0: u64, k1: u64, m: [u64; L]) -> [u64; L] {
    let mut v0 = [0x736f6d6570736575u64 ^ k0; L];
    let mut v1 = [0x646f72616e646f6du64 ^ k1; L];
    let mut v2 = [0x6c7967656e657261u64 ^ k0; L];
    let mut v3 = [0x7465646279746573u64 ^ k1; L];
    for l in 0..L {
        v3[l] ^= m[l];
    }
    #[inline(always)]
    fn r<const L: usize>(v0: &mut [u64; L], v1: &mut [u64; L], v2: &mut [u64; L], v3: &mut [u64; L]) {
        for l in 0..L {
            v0[l] = v0[l].wrapping_add(v1[l]);
            v2[l] = v2[l].wrapping_add(v3[l]);
            v1[l] = v1[l].rotate_left(13) ^ v0[l];
            v3[l] = v3[l].rotate_left(16) ^ v2[l];
            v0[l] = v0[l].rotate_left(32);
            v2[l] = v2[l].wrapping_add(v1[l]);
            v0[l] = v0[l].wrapping_add(v3[l]);
            v1[l] = v1[l].rotate_left(17) ^ v2[l];
            v3[l] = v3[l].rotate_left(21) ^ v0[l];
            v2[l] = v2[l].rotate_left(32);
        }
    }
    r(&mut v0, &mut v1, &mut v2, &mut v3);
    r(&mut v0, &mut v1, &mut v2, &mut v3);
    let b = 8u64 << 56;
    for l in 0..L {
        v0[l] ^= m[l];
        v3[l] ^= b;
    }
    r(&mut v0, &mut v1, &mut v2, &mut v3);
    r(&mut v0, &mut v1, &mut v2, &mut v3);
    for l in 0..L {
        v0[l] ^= b;
        v2[l] ^= 0xFF;
    }
    r(&mut v0, &mut v1, &mut v2, &mut v3);
    r(&mut v0, &mut v1, &mut v2, &mut v3);
    r(&mut v0, &mut v1, &mut v2, &mut v3);
    r(&mut v0, &mut v1, &mut v2, &mut v3);
    let mut out = [0u64; L];
    for l in 0..L {
        out[l] = v0[l] ^ v1[l] ^ v2[l] ^ v3[l];
    }
    out
}

/// Per-degree-class constants of the support sampler (independent of the id).
struct SupportClasses {
    /// (take per segment, rejection thresholds), or None for an invalid class.
    cls: [Option<([u32; 2], [u32; 6])>; 3],
}

impl SupportClasses {
    fn new(pm: &PcParams) -> Option<Self> {
        let rule = &pm.rule;
        if rule.draw_w == 0 || rule.draw_w > 24 || rule.max_supp_deg == 0 || rule.max_supp_deg > 6
            || 5 + rule.max_supp_deg * rule.draw_w > 128
        {
            return None;
        }
        let w_pow32: u32 = 1u32 << rule.draw_w;
        let pops = [pm.a, pm.p];
        let mk = |d: u32, hp: u32| {
            if d > pm.a || hp > pm.p || d + hp > rule.max_supp_deg {
                return None;
            }
            let take = [d, hp];
            let mut pre_thresh = [0u32; 6];
            let mut ti = 0;
            for seg in 0..2 {
                for j in pops[seg] - take[seg]..pops[seg] {
                    pre_thresh[ti] = w_pow32 % (j + 1);
                    ti += 1;
                }
            }
            Some((take, pre_thresh))
        };
        Some(SupportClasses {
            cls: [mk(rule.d0_a as u32, rule.d0_p as u32), mk(rule.d1_a as u32, rule.d1_p as u32), mk(rule.d2_a as u32, 0)],
        })
    }
}

/// `sample_pc_support_impl<uint16_t>`: the support columns of packet `pkt_id`.
/// Unused slots of `out` are set to `SENTINEL`; returns the degree.
pub fn sample_support(pm: &PcParams, keys: &PrfKeys, pkt_id: u32, out: &mut [Col; 6], start_retry: u32) -> Option<u32> {
    let cl = SupportClasses::new(pm)?;
    let lo_0 = siphash24_u64(keys.sup_k0, keys.sup_k1, pkt_id as u64);
    sample_support_with(pm, keys, &cl, pkt_id, out, start_retry, lo_0, None)
}

/// The sampler given the retry-0 hashes (`lo_0` always; `hi_0` if known).
#[inline]
#[allow(clippy::too_many_arguments)]
fn sample_support_with(pm: &PcParams, keys: &PrfKeys, cl: &SupportClasses, pkt_id: u32, out: &mut [Col; 6], start_retry: u32, lo_0: u64, hi_0: Option<u64>) -> Option<u32> {
    let rule = &pm.rule;
    let w_mask: u64 = (1u64 << rule.draw_w) - 1;
    let bases = [0u32, pm.a];
    let pops = [pm.a, pm.p];
    let fixed_sel = (lo_0 & 0x1F) as u32;
    let class = if fixed_sel < rule.sel_t0 as u32 {
        0
    } else if fixed_sel < rule.sel_t1 as u32 {
        1
    } else {
        2
    };
    let (take, pre_thresh) = cl.cls[class]?;
    for retry in start_retry..16 {
        let ctr_lo = pkt_id as u64 | ((retry as u64) << 33);
        let ctr_hi = ctr_lo | (1u64 << 32);
        let lo = if retry == 0 { lo_0 } else { siphash24_u64(keys.sup_k0, keys.sup_k1, ctr_lo) };
        let hi = match hi_0 {
            Some(h) if retry == 0 => h,
            _ => siphash24_u64(keys.sup_k0, keys.sup_k1, ctr_hi),
        };
        let mut cnt = 0usize;
        let mut ok = true;
        'segs: for seg in 0..2 {
            let base = bases[seg];
            let m_pop = pops[seg];
            let seg_start = cnt;
            for j in m_pop - take[seg]..m_pop {
                let bit_off = 5 + cnt as u32 * rule.draw_w;
                let mut x_t = if bit_off < 64 {
                    let mut x = lo >> bit_off;
                    if bit_off + rule.draw_w > 64 {
                        x |= hi << (64 - bit_off);
                    }
                    x
                } else {
                    hi >> (bit_off - 64)
                };
                x_t &= w_mask;
                let prod = x_t * (j as u64 + 1);
                let r_mod = (prod & w_mask) as u32;
                if r_mod < pre_thresh[cnt] {
                    ok = false;
                    break 'segs;
                }
                let pos = (base + (prod >> rule.draw_w) as u32) as Col;
                let exists = out[seg_start..cnt].contains(&pos);
                out[cnt] = if exists { (base + j) as Col } else { pos };
                cnt += 1;
            }
        }
        if ok {
            for slot in out.iter_mut().skip(cnt) {
                *slot = SENTINEL;
            }
            return Some(cnt as u32);
        }
    }
    None
}

/// Batched support sampler (`wh3_sample_pc_support_batch_u16`), serial.
/// `out` is `count * max_supp_deg` columns, rows for ids `ids[i]` or
/// `id_base + i` when `ids` is `None`.
pub fn sample_support_batch(pm: &PcParams, keys: &PrfKeys, ids: Option<&[u32]>, id_base: u32, count: usize, out: &mut [Col]) -> bool {
    let Some(cl) = SupportClasses::new(pm) else { return false };
    let stride = pm.rule.max_supp_deg as usize;
    let id_of = |i: usize| match ids {
        Some(v) => v[i],
        None => id_base.wrapping_add(i as u32),
    };
    const L: usize = 1;
    let mut i = 0;
    while i < count {
        let nl = (count - i).min(L);
        let mut m = [0u64; 2 * L];
        for l in 0..nl {
            let id = id_of(i + l) as u64;
            m[l] = id;
            m[L + l] = id | (1u64 << 32);
        }
        let hs = siphash24_xl::<{ 2 * L }>(keys.sup_k0, keys.sup_k1, m);
        for l in 0..nl {
            let mut cols = [0 as Col; 6];
            if sample_support_with(pm, keys, &cl, id_of(i + l), &mut cols, 0, hs[l], Some(hs[L + l])).is_none() {
                return false;
            }
            out[(i + l) * stride..(i + l + 1) * stride].copy_from_slice(&cols[..stride]);
        }
        i += nl;
    }
    true
}

/// Output of the precode/tag builder.
#[derive(Clone)]
pub struct Precode {
    /// CSR row offsets, length s+1.
    pub offsets: Vec<u32>,
    /// CSR columns, length nnz.
    pub cols: Vec<Col>,
    /// 3 tag coordinates per column, length 3n.
    pub tag_coords_3: Vec<u8>,
    /// 3*tag_m heavy tags.
    pub tag_r: Vec<Tag96>,
}

/// Tag-coordinate generator state carried between `PrecodeJob` steps.
enum TagState {
    Start,
    Pool(Vec<Col>),
    Lattice { sb: [[u8; 128]; 3], u: u32, v: u32, w: u32, dx: u32, dy: u32, dz: u32 },
}

/// Resumable `build_precode_and_tags`: the same computation in bounded slices.
pub struct PrecodeJob {
    pm: PcParams,
    keys: PrfKeys,
    phase: u8,
    i: usize,
    rng: SipStream,
    col_rows: Vec<Col>,
    row_deg: Vec<u32>,
    tag: TagState,
}

/// Approximate cost (work units ~ ns) per column of each `PrecodeJob` loop.
const COST_GEN: i64 = 14;
const COST_FILL: i64 = 4;
const COST_TAG: i64 = 6;

/// Items of a loop over `i..n` that fit in `budget`, at least one.
#[inline]
fn chunk_end(i: usize, n: usize, budget: &mut i64, cost: i64) -> usize {
    let room = (*budget / cost).max(1) as usize;
    let hi = n.min(i.saturating_add(room));
    *budget -= (hi - i) as i64 * cost;
    hi
}

impl PrecodeJob {
    pub fn new(pm: &PcParams, keys: &PrfKeys) -> Self {
        PrecodeJob {
            pm: *pm,
            keys: *keys,
            phase: 0,
            i: 0,
            rng: SipStream::new(keys.chk_k0, keys.chk_k1),
            col_rows: Vec::new(),
            row_deg: Vec::new(),
            tag: TagState::Start,
        }
    }

    /// Runs until `budget` work units are spent (at least one item).
    /// Returns `Some(ok)` when finished.
    pub fn step(&mut self, out: &mut Precode, budget: &mut i64) -> Option<bool> {
        let n = self.pm.n as usize;
        let s = self.pm.s as usize;
        let max_d = (self.pm.c0 + self.pm.c1) as usize;
        loop {
            match self.phase {
                0 => {
                    self.col_rows = vec![0 as Col; n * max_d];
                    self.row_deg = vec![0u32; s];
                    self.phase = 1;
                    self.i = 0;
                }
                1 => {
                    let lo = self.i;
                    let hi = chunk_end(lo, n, budget, COST_GEN);
                    self.gen_cols(lo, hi);
                    self.i = hi;
                    if hi == n {
                        self.phase = 2;
                    }
                }
                2 => {
                    let row_deg = &mut self.row_deg;
                    out.offsets.clear();
                    out.offsets.resize(s + 1, 0);
                    let mut total = 0u32;
                    for r in 0..s {
                        let d = row_deg[r];
                        out.offsets[r] = total;
                        row_deg[r] = total;
                        total += d;
                    }
                    out.offsets[s] = total;
                    out.cols.clear();
                    out.cols.resize(total as usize, 0);
                    *budget -= s as i64 * 2 + total as i64;
                    self.phase = 3;
                    self.i = 0;
                }
                3 => {
                    let lo = self.i;
                    let hi = chunk_end(lo, n, budget, COST_FILL);
                    let (col_rows, row_deg) = (&self.col_rows, &mut self.row_deg);
                    for i in lo..hi {
                        let cr = &col_rows[i * max_d..(i + 1) * max_d];
                        for &r in cr {
                            if r == SENTINEL {
                                break;
                            }
                            let cur = &mut row_deg[r as usize];
                            out.cols[*cur as usize] = i as Col;
                            *cur += 1;
                        }
                    }
                    self.i = hi;
                    if hi == n {
                        self.col_rows = Vec::new();
                        self.row_deg = Vec::new();
                        self.phase = 4;
                    }
                }
                4 => {
                    if !self.tags_start(out) {
                        return Some(false);
                    }
                    *budget -= 3 * self.pm.tag_m as i64 * 20;
                    self.i = 0;
                    self.phase = 5;
                    if matches!(self.tag, TagState::Start) {
                        return Some(true);
                    }
                }
                _ => {
                    let lo = self.i;
                    let hi = chunk_end(lo, n, budget, COST_TAG);
                    self.tags_run(out, lo, hi);
                    self.i = hi;
                    if hi == n {
                        self.tag = TagState::Start;
                        return Some(true);
                    }
                }
            }
            if *budget <= 0 {
                return None;
            }
        }
    }

    fn gen_cols(&mut self, lo: usize, hi: usize) {
        let PrecodeJob { pm, rng, col_rows, row_deg, .. } = self;
        let max_d = (pm.c0 + pm.c1) as usize;

    if pm.c0 == 2 && pm.c1 == 1 && pm.s >= 4 && pm.s <= 32768 {
        let bias_225 = pm.k >= 769 && pm.k <= 2048;
        let s0 = pm.s as u64;
        let s1 = pm.s as u64 - 1;
        let s2 = pm.s as u64 - 2;
        for i in lo..hi {
            let w = rng.next_u64();
            let has3 = if bias_225 { ((w >> 62) == 3) as u32 } else { (w >> 63) as u32 };
            let r0 = if bias_225 { ((w & 0xFFFFF) * s0) >> 20 } else { ((w & 0x1FFFFF) * s0) >> 21 } as u32;
            let mut r1 = if bias_225 { (((w >> 20) & 0x1FFFFF) * s1) >> 21 } else { (((w >> 21) & 0x1FFFFF) * s1) >> 21 } as u32;
            r1 += (r1 >= r0) as u32;
            let mut r2 = if bias_225 { (((w >> 41) & 0x1FFFFF) * s2) >> 21 } else { (((w >> 42) & 0x1FFFFF) * s2) >> 21 } as u32;
            let lo01 = r0.min(r1);
            let hi01 = r0.max(r1);
            r2 += (r2 >= lo01) as u32;
            r2 += (r2 >= hi01) as u32;
            let cr = &mut col_rows[i * 3..i * 3 + 3];
            cr[0] = r0 as Col;
            cr[1] = r1 as Col;
            cr[2] = if has3 != 0 { r2 as Col } else { SENTINEL };
            row_deg[r0 as usize] += 1;
            row_deg[r1 as usize] += 1;
            if has3 != 0 {
                row_deg[r2 as usize] += 1;
            }
        }
    } else if (pm.c0 == 3 || pm.c0 == 4) && pm.c1 == 1 && pm.s >= 8 && pm.s <= 128 {
        let s0 = pm.s as u64;
        let s1 = s0 - 1;
        let s2 = s0 - 2;
        let s3 = s0 - 3;
        let s4 = s0 - 4;
        for i in lo..hi {
            let w = rng.next_u64();
            let extra = (w >> 63) as u32;
            let draws = pm.c0 + extra;
            let r0 = (((w & 0xFFF) * s0) >> 12) as u32;
            let mut r1 = ((((w >> 12) & 0xFFF) * s1) >> 12) as u32;
            r1 += (r1 >= r0) as u32;
            let a0 = r0.min(r1);
            let a1 = r0.max(r1);
            let mut r2 = ((((w >> 24) & 0xFFF) * s2) >> 12) as u32;
            r2 += (r2 >= a0) as u32;
            r2 += (r2 >= a1) as u32;
            let (mut b0, mut b1, mut b2) = (a0, a1, r2);
            if b2 < b1 {
                core::mem::swap(&mut b1, &mut b2);
                if b1 < b0 {
                    core::mem::swap(&mut b0, &mut b1);
                }
            }
            let mut r3 = ((((w >> 36) & 0xFFF) * s3) >> 12) as u32;
            r3 += (r3 >= b0) as u32;
            r3 += (r3 >= b1) as u32;
            r3 += (r3 >= b2) as u32;
            let cr = &mut col_rows[i * max_d..(i + 1) * max_d];
            cr[0] = r0 as Col;
            cr[1] = r1 as Col;
            cr[2] = r2 as Col;
            row_deg[r0 as usize] += 1;
            row_deg[r1 as usize] += 1;
            row_deg[r2 as usize] += 1;
            if draws >= 4 {
                cr[3] = r3 as Col;
                row_deg[r3 as usize] += 1;
            } else {
                cr[3] = SENTINEL;
            }
            if max_d >= 5 {
                if draws >= 5 {
                    let (mut c0s, mut c1s, mut c2s, mut c3s) = (b0, b1, b2, r3);
                    if c3s < c2s {
                        core::mem::swap(&mut c2s, &mut c3s);
                        if c2s < c1s {
                            core::mem::swap(&mut c1s, &mut c2s);
                            if c1s < c0s {
                                core::mem::swap(&mut c0s, &mut c1s);
                            }
                        }
                    }
                    let mut r4 = ((((w >> 48) & 0xFFF) * s4) >> 12) as u32;
                    r4 += (r4 >= c0s) as u32;
                    r4 += (r4 >= c1s) as u32;
                    r4 += (r4 >= c2s) as u32;
                    r4 += (r4 >= c3s) as u32;
                    cr[4] = r4 as Col;
                    row_deg[r4 as usize] += 1;
                } else {
                    cr[4] = SENTINEL;
                }
            }
        }
    } else if pm.c0 == 5 && pm.c1 == 1 && pm.s >= 8 && pm.s <= 128 {
        let s0 = pm.s as u64;
        let s1 = s0 - 1;
        let s2 = s0 - 2;
        let s3 = s0 - 3;
        let s4 = s0 - 4;
        let s5 = s0 - 5;
        for i in lo..hi {
            let w = rng.next_u64();
            let extra = (w >> 63) as u32;
            let draws = 5 + extra;
            let r0 = (((w & 0x3FF) * s0) >> 10) as u32;
            let mut r1 = ((((w >> 10) & 0x3FF) * s1) >> 10) as u32;
            r1 += (r1 >= r0) as u32;
            let a0 = r0.min(r1);
            let a1 = r0.max(r1);
            let mut r2 = ((((w >> 20) & 0x3FF) * s2) >> 10) as u32;
            r2 += (r2 >= a0) as u32;
            r2 += (r2 >= a1) as u32;
            let (mut b0, mut b1, mut b2) = (a0, a1, r2);
            if b2 < b1 {
                core::mem::swap(&mut b1, &mut b2);
                if b1 < b0 {
                    core::mem::swap(&mut b0, &mut b1);
                }
            }
            let mut r3 = ((((w >> 30) & 0x3FF) * s3) >> 10) as u32;
            r3 += (r3 >= b0) as u32;
            r3 += (r3 >= b1) as u32;
            r3 += (r3 >= b2) as u32;
            let (mut c0s, mut c1s, mut c2s, mut c3s) = (b0, b1, b2, r3);
            if c3s < c2s {
                core::mem::swap(&mut c2s, &mut c3s);
                if c2s < c1s {
                    core::mem::swap(&mut c1s, &mut c2s);
                    if c1s < c0s {
                        core::mem::swap(&mut c0s, &mut c1s);
                    }
                }
            }
            let mut r4 = ((((w >> 40) & 0x3FF) * s4) >> 10) as u32;
            r4 += (r4 >= c0s) as u32;
            r4 += (r4 >= c1s) as u32;
            r4 += (r4 >= c2s) as u32;
            r4 += (r4 >= c3s) as u32;
            let cr = &mut col_rows[i * max_d..(i + 1) * max_d];
            cr[0] = r0 as Col;
            cr[1] = r1 as Col;
            cr[2] = r2 as Col;
            cr[3] = r3 as Col;
            cr[4] = r4 as Col;
            for r in [r0, r1, r2, r3, r4] {
                row_deg[r as usize] += 1;
            }
            if max_d >= 6 {
                if draws >= 6 {
                    let (mut d0s, mut d1s, mut d2s, mut d3s, mut d4s) = (c0s, c1s, c2s, c3s, r4);
                    if d4s < d3s {
                        core::mem::swap(&mut d3s, &mut d4s);
                        if d3s < d2s {
                            core::mem::swap(&mut d2s, &mut d3s);
                            if d2s < d1s {
                                core::mem::swap(&mut d1s, &mut d2s);
                                if d1s < d0s {
                                    core::mem::swap(&mut d0s, &mut d1s);
                                }
                            }
                        }
                    }
                    let mut r5 = ((((w >> 50) & 0x3FF) * s5) >> 10) as u32;
                    r5 += (r5 >= d0s) as u32;
                    r5 += (r5 >= d1s) as u32;
                    r5 += (r5 >= d2s) as u32;
                    r5 += (r5 >= d3s) as u32;
                    r5 += (r5 >= d4s) as u32;
                    cr[5] = r5 as Col;
                    row_deg[r5 as usize] += 1;
                } else {
                    cr[5] = SENTINEL;
                }
            }
        }
    } else if (6..=11).contains(&pm.c0) && pm.c1 == 1 && (16..=64).contains(&pm.s) {
        // 2-word branchless Lehmer unranking (10-bit chunks), K <= 63 (WHV3K002).
        for i in lo..hi {
            let w0 = rng.next_u64();
            let w1 = rng.next_u64();
            let extra = (w1 >> 63) as u32;
            let draws = pm.c0 + extra;
            let cr = &mut col_rows[i * max_d..(i + 1) * max_d];
            let mut sorted = [0u32; 12];
            for d in 0..draws {
                let chunk10 = if d < 6 { ((w0 >> (d * 10)) & 0x3FF) as u32 } else { ((w1 >> ((d - 6) * 10)) & 0x3FF) as u32 };
                let mut r = ((chunk10 as u64 * (pm.s - d) as u64) >> 10) as u32;
                for &sp in &sorted[..d as usize] {
                    r += (r >= sp) as u32;
                }
                cr[d as usize] = r as Col;
                row_deg[r as usize] += 1;
                let mut pos = d as usize;
                while pos > 0 && sorted[pos - 1] > r {
                    sorted[pos] = sorted[pos - 1];
                    pos -= 1;
                }
                sorted[pos] = r;
            }
            if extra == 0 {
                cr[pm.c0 as usize] = SENTINEL;
            }
        }
    } else {
        let c1_mask = (1u32 << pm.c1) - 1;
        for i in lo..hi {
            let bits = rng.next_u32() & c1_mask;
            let extra = if pm.c1 <= 2 { (bits & 1) + ((bits >> 1) & 1) } else { bits.count_ones() };
            let draws = if pm.c0 + extra <= pm.s { pm.c0 + extra } else { pm.s };
            let cr = &mut col_rows[i * max_d..(i + 1) * max_d];
            let mut cnt = 0usize;
            for j in pm.s - draws..pm.s {
                let pos = rng.next_uniform(j + 1) as Col;
                let dup = cr[..cnt].contains(&pos);
                let r = if dup { j as Col } else { pos };
                cr[cnt] = r;
                cnt += 1;
                row_deg[r as usize] += 1;
            }
            for slot in cr.iter_mut().skip(cnt) {
                *slot = SENTINEL;
            }
        }
    }

    }

    /// Heavy tags, then the tag-coordinate generator setup (small tag sets run whole).
    fn tags_start(&mut self, out: &mut Precode) -> bool {
        let pm = self.pm;
        let keys = self.keys;
        let n = pm.n as usize;
        let m = pm.tag_m;
        let m3 = 3 * m as usize;
        let invm = make_inv42(m);
        let mut rng = SipStream::new(keys.tag_k0, keys.tag_k1);
        let h_mask: u64 = if pm.h >= 64 { !0 } else { (1u64 << pm.h) - 1 };
        out.tag_r.clear();
        out.tag_r.resize(m3, Tag96::default());
        if pm.h <= 32 {
            for t in out.tag_r.iter_mut() {
                let w0 = rng.next_u64();
                t.a = w0 & h_mask;
                t.b = (w0 >> pm.h) & h_mask;
            }
        } else {
            for t in out.tag_r.iter_mut() {
                let w0 = rng.next_u64();
                let w1 = rng.next_u64();
                t.a = w0 & h_mask;
                t.b = ((w0 >> 48) | (w1 << 16)) & h_mask;
            }
        }
        out.tag_coords_3.clear();
        out.tag_coords_3.resize(3 * n, 0);
        let tc = &mut out.tag_coords_3;
        if pm.tag_dim == 2 {
            let pop = m * m;
            self.tag = TagState::Pool((0..pop).map(|i| i as Col).collect());
        } else {
            let m2 = m * m;
            let pop = m2 * m;
            let inv2 = make_inv42(m2);
            let pop_thresh = ((1u64 << 32) % pop as u64) as u32;

        if pm.n <= 200 {
            let hcap: u32 = if pm.n <= 128 { 256 } else { 512 };
            let hmask = hcap - 1;
            let mut htab = vec![u32::MAX; hcap as usize];
            for i in 0..n {
                let j = loop {
                    let j = rng.next_uniform_pre(pop, pop_thresh);
                    let mut slot = ((j.wrapping_mul(0x9E3779B1) as u64 * hcap as u64) >> 32) as u32 & hmask;
                    let mut dup = false;
                    loop {
                        let cur = htab[slot as usize];
                        if cur == u32::MAX {
                            htab[slot as usize] = j;
                            break;
                        }
                        if cur == j {
                            dup = true;
                            break;
                        }
                        slot = (slot + 1) & hmask;
                    }
                    if !dup {
                        break j;
                    }
                };
                let x = div_inv42(j, inv2);
                let rem = j - x * m2;
                let y = div_inv42(rem, invm);
                let z = rem - y * m;
                tc[i * 3] = x as u8;
                tc[i * 3 + 1] = y as u8;
                tc[i * 3 + 2] = z as u8;
            }
                self.tag = TagState::Start;
            } else {
                if !(2..=128).contains(&m) {
                    return false;
                }

            let mut sb0 = [0u8; 128];
            let mut sb1 = [0u8; 128];
            let mut sb2 = [0u8; 128];
            for k in 0..m as usize {
                sb0[k] = k as u8;
                sb1[k] = k as u8;
                sb2[k] = k as u8;
            }
            for k in (1..m).rev() {
                let j0 = rng.next_uniform(k + 1) as usize;
                sb0.swap(k as usize, j0);
                let j1 = rng.next_uniform(k + 1) as usize;
                sb1.swap(k as usize, j1);
                let j2 = rng.next_uniform(k + 1) as usize;
                sb2.swap(k as usize, j2);
            }
            let mut u = rng.next_uniform(m);
            let mut v = rng.next_uniform(m);
            let mut w = rng.next_uniform(m);
            let dx = if m > 2 { 1 + rng.next_uniform(m - 1) } else { 1 };
            let dy = if m > 2 { 1 + rng.next_uniform(m - 1) } else { 1 };
            let mut dz = if m > 2 { 1 + rng.next_uniform(m - 1) } else { 1 };
            fn gcd(mut a: u32, mut b: u32) -> u32 {
                while b != 0 {
                    let t = a % b;
                    a = b;
                    b = t;
                }
                a
            }
            while gcd(dz, m) != 1 {
                dz += 1;
                if dz >= m {
                    dz = 1;
                }
            }
                let _ = invm;
                self.tag = TagState::Lattice { sb: [sb0, sb1, sb2], u, v, w, dx, dy, dz };
            }
        }
        self.rng = rng;
        true
    }

    fn tags_run(&mut self, out: &mut Precode, lo: usize, hi: usize) {
        let pm = self.pm;
        let m = pm.tag_m;
        let invm = make_inv42(m);
        let tc = &mut out.tag_coords_3;
        let rng = &mut self.rng;
        match &mut self.tag {
            TagState::Start => {}
            TagState::Pool(pool) => {
                let pop = m * m;
                for i in lo..hi {

            let j = rng.next_uniform(pop - i as u32) as usize;
            let code = pool[j] as u32;
            pool[j] = pool[(pop - i as u32 - 1) as usize];
            let r0 = div_inv42(code, invm);
            let r1 = code - r0 * m;
            let mut r2 = r0 + r1;
            if r2 >= m {
                r2 -= m;
            }
            tc[i * 3] = r0 as u8;
            tc[i * 3 + 1] = r1 as u8;
            tc[i * 3 + 2] = r2 as u8;
                }
            }
            TagState::Lattice { sb, u: pu, v: pv, w: pw, dx, dy, dz } => {
                let [sb0, sb1, sb2] = &*sb;
                let (dx, dy, dz) = (*dx, *dy, *dz);
                let (mut u, mut v, mut w) = (*pu, *pv, *pw);
                let addm = |a: u32, b: u32| -> u32 {
                    let r = a + b;
                    if r >= m { r - m } else { r }
                };
                for i in lo..hi {

            let u1 = addm(addm(u, sb0[v as usize] as u32), sb1[w as usize] as u32);
            let v1 = addm(addm(v, sb2[w as usize] as u32), sb0[u1 as usize] as u32);
            let w1 = addm(addm(w, sb1[u1 as usize] as u32), sb2[v1 as usize] as u32);
            if pm.n <= 8192 {
                let u2 = addm(addm(u1, sb2[v1 as usize] as u32), sb0[w1 as usize] as u32);
                let v2 = addm(addm(v1, sb1[w1 as usize] as u32), sb2[u2 as usize] as u32);
                tc[i * 3] = u2 as u8;
                tc[i * 3 + 1] = v2 as u8;
            } else {
                tc[i * 3] = u1 as u8;
                tc[i * 3 + 1] = v1 as u8;
            }
            tc[i * 3 + 2] = w1 as u8;
            w += dz;
            let cy = (w >= m) as u32;
            w -= cy * m;
            v += dy + cy;
            let cx = (v >= m) as u32;
            v -= cx * m;
            u += dx + cx;
            if u >= m {
                u -= m;
            }
                }
                (*pu, *pv, *pw) = (u, v, w);
            }
        }
    }
}

/// `build_precode_and_tags_impl<uint16_t>`, serial path.
pub fn build_precode_and_tags(pm: &PcParams, keys: &PrfKeys, out: &mut Precode) -> bool {
    let mut job = PrecodeJob::new(pm, keys);
    loop {
        let mut budget = i64::MAX;
        if let Some(ok) = job.step(out, &mut budget) {
            return ok;
        }
    }
}

#[cfg(test)]
mod seed_table_tests {
    use super::default_seed_offset;

    #[test]
    fn k002_seed_table_matches_upstream_exhaustively() {
        let mut hash = 0xcbf29ce484222325u64;
        let mut counts = [0u32; 8];
        for k in 2..=262144u32 {
            let offset = default_seed_offset(k);
            assert!(offset <= 7);
            counts[offset as usize] += 1;
            hash ^= u64::from((k << 3) | offset);
            hash = hash.wrapping_mul(0x100000001b3);
        }
        assert_eq!(counts, [261657, 417, 42, 16, 5, 1, 3, 2]);
        assert_eq!(hash, 0xb90551b49d39a3c3);
        assert_eq!(default_seed_offset(0), 0);
        assert_eq!(default_seed_offset(262145), 0);
    }
}
