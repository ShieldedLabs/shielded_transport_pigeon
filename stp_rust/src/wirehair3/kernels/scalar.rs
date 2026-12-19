//! Portable scalar kernels (upstream `wh3_kernels_scalar.cpp` role).

use super::{gf64_mul_x, KernelTable};

pub static TABLE: KernelTable = KernelTable {
    name: "scalar",
    fast_mul: false,
    xor_into,
    xor_many,
    mul_x_xor_into,
    xtime_xor,
    muladd,
    mul_in_place,
};

#[inline(always)]
fn ld(b: &[u8]) -> u64 {
    u64::from_le_bytes(b.try_into().unwrap())
}

pub(crate) fn xor_into(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    for (d, s) in dst.chunks_exact_mut(8).zip(src.chunks_exact(8)) {
        let v = ld(d) ^ ld(s);
        d.copy_from_slice(&v.to_le_bytes());
    }
}

pub(crate) fn xor_many(dst: &mut [u8], srcs: &[&[u8]], accumulate: bool) {
    let (first, rest) = if accumulate {
        (None, srcs)
    } else {
        (Some(srcs[0]), &srcs[1..])
    };
    for (si, d) in dst.chunks_exact_mut(64).enumerate() {
        let off = si * 64;
        let mut acc = [0u64; 8];
        let init: &[u8] = match first {
            Some(f) => &f[off..off + 64],
            None => d,
        };
        for w in 0..8 {
            acc[w] = ld(&init[w * 8..w * 8 + 8]);
        }
        for s in rest {
            let s: &[u8; 64] = s[off..off + 64].try_into().unwrap();
            for w in 0..8 {
                acc[w] ^= ld(&s[w * 8..w * 8 + 8]);
            }
        }
        for w in 0..8 {
            d[w * 8..w * 8 + 8].copy_from_slice(&acc[w].to_le_bytes());
        }
    }
}

pub(crate) fn mul_x_xor_into(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    for (d, s) in dst.chunks_exact_mut(8).zip(src.chunks_exact(8)) {
        let v = ld(d) ^ gf64_mul_x(ld(s));
        d.copy_from_slice(&v.to_le_bytes());
    }
}

pub(crate) fn xtime_xor(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    for (d, s) in dst.chunks_exact_mut(8).zip(src.chunks_exact(8)) {
        let v = gf64_mul_x(ld(d)) ^ ld(s);
        d.copy_from_slice(&v.to_le_bytes());
    }
}

/// Nibble tables: `t[i][n] = c * (n << 4i)`.
fn tables(c: u64) -> [[u64; 16]; 16] {
    let mut t = [[0u64; 16]; 16];
    let mut base = c; // c * x^(4i)
    for row in t.iter_mut() {
        let b1 = base;
        let b2 = gf64_mul_x(b1);
        let b4 = gf64_mul_x(b2);
        let b8 = gf64_mul_x(b4);
        for (n, e) in row.iter_mut().enumerate() {
            let mut v = 0;
            if n & 1 != 0 { v ^= b1; }
            if n & 2 != 0 { v ^= b2; }
            if n & 4 != 0 { v ^= b4; }
            if n & 8 != 0 { v ^= b8; }
            *e = v;
        }
        base = gf64_mul_x(b8);
    }
    t
}

#[inline(always)]
fn mul_tab(t: &[[u64; 16]; 16], s: u64) -> u64 {
    let mut r = 0u64;
    for (i, row) in t.iter().enumerate() {
        r ^= row[((s >> (4 * i)) & 15) as usize];
    }
    r
}

fn muladd(dst: &mut [u8], src: &[u8], c: u64) {
    debug_assert_eq!(dst.len(), src.len());
    match c {
        0 => {}
        1 => xor_into(dst, src),
        2 => mul_x_xor_into(dst, src),
        _ => {
            let t = tables(c);
            for (d, s) in dst.chunks_exact_mut(8).zip(src.chunks_exact(8)) {
                let v = ld(d) ^ mul_tab(&t, ld(s));
                d.copy_from_slice(&v.to_le_bytes());
            }
        }
    }
}

fn mul_in_place(dst: &mut [u8], c: u64) {
    if c == 1 {
        return;
    }
    let t = tables(c);
    for d in dst.chunks_exact_mut(8) {
        let v = mul_tab(&t, ld(d));
        d.copy_from_slice(&v.to_le_bytes());
    }
}
