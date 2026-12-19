//! Kernel dispatch for the Wirehair V3 port (the role of upstream
//! `wh3_kernels.hpp`): bulk block operations behind one function table that
//! is selected once at runtime.
//!
//! Only the portable scalar backend exists today. A SIMD backend (NEON,
//! AVX2) goes in its own file under `kernels/`, gets its own
//! `KernelTable`, and is returned by [`select`] behind runtime feature
//! detection. Every backend must produce the same bytes as the scalar one.
//!
//! Block data is a sequence of 8-byte little-endian words. Each word is one
//! GF(2^64) element modulo `x^64 + x^4 + x^3 + x + 1` (upstream `0x1B`).

pub mod scalar;
#[cfg(target_arch = "aarch64")]
pub mod neon;

/// Hints the CPU to fetch the cache line at `p` (no effect where unsupported).
#[inline(always)]
pub fn prefetch(p: *const u8) {
    #[cfg(target_arch = "aarch64")]
    // SAFETY: a prefetch hint never faults (any address) and has no architectural effect.
    unsafe {
        core::arch::asm!("prfm pldl1keep, [{0}]", in(reg) p, options(nostack, readonly, preserves_flags));
    }
    #[cfg(not(target_arch = "aarch64"))]
    let _ = p;
}

/// Low bits of the reduction polynomial `x^64 + x^4 + x^3 + x + 1`.
pub const GF64_POLY: u64 = 0x1B;

/// Bulk operations on equal-length blocks (length a multiple of 8 bytes).
pub struct KernelTable {
    pub name: &'static str,
    /// `muladd` runs on a hardware carry-less multiply (not the portable
    /// table method): symbolic small-K encoding pays off for larger K.
    pub fast_mul: bool,
    /// `dst ^= src`
    pub xor_into: fn(dst: &mut [u8], src: &[u8]),
    /// `dst = XOR of srcs` (or `dst ^= XOR of srcs` when `accumulate`), one
    /// 64-byte strip at a time so each destination strip is stored once.
    /// `srcs` must be non-empty unless `accumulate`.
    pub xor_many: fn(dst: &mut [u8], srcs: &[&[u8]], accumulate: bool),
    /// `dst ^= theta * src`, with `theta = x`, word by word.
    pub mul_x_xor_into: fn(dst: &mut [u8], src: &[u8]),
    /// `dst = theta * dst ^ src` (Horner step).
    pub xtime_xor: fn(dst: &mut [u8], src: &[u8]),
    /// `dst ^= c * src` in GF(2^64), word by word.
    pub muladd: fn(dst: &mut [u8], src: &[u8], c: u64),
    /// `dst = c * dst` in GF(2^64), word by word.
    pub mul_in_place: fn(dst: &mut [u8], c: u64),
}

/// Returns the best kernel table for this CPU.
pub fn select() -> &'static KernelTable {
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("aes") {
        return &neon::TABLE;
    }
    &scalar::TABLE
}

/// Reduces a 128-bit carryless product modulo `x^64 + x^4 + x^3 + x + 1`.
#[inline(always)]
fn gf64_reduce(lo: u64, hi: u64) -> u64 {
    let t = (hi >> 63) ^ (hi >> 61) ^ (hi >> 60);
    lo ^ hi ^ (hi << 1) ^ (hi << 3) ^ (hi << 4) ^ t ^ (t << 1) ^ (t << 3) ^ (t << 4)
}

/// 64x64 -> 128-bit carryless product (portable 4-bit windows).
#[inline]
fn clmul64(a: u64, b: u64) -> (u64, u64) {
    // tab[n] = a * n as a 67-bit value: (lo, hi bits 64..67).
    let mut tlo = [0u64; 16];
    let mut thi = [0u64; 16];
    let a2 = a << 1;
    let a4 = a << 2;
    let a8 = a << 3;
    let h2 = a >> 63;
    let h4 = a >> 62;
    let h8 = a >> 61;
    for n in 1..16usize {
        let mut l = 0;
        let mut h = 0;
        if n & 1 != 0 { l ^= a; }
        if n & 2 != 0 { l ^= a2; h ^= h2; }
        if n & 4 != 0 { l ^= a4; h ^= h4; }
        if n & 8 != 0 { l ^= a8; h ^= h8; }
        tlo[n] = l;
        thi[n] = h;
    }
    let mut lo = tlo[(b & 15) as usize];
    let mut hi = thi[(b & 15) as usize];
    for i in 1..16 {
        let nib = ((b >> (4 * i)) & 15) as usize;
        lo ^= tlo[nib] << (4 * i);
        hi ^= (tlo[nib] >> (64 - 4 * i)) ^ (thi[nib] << (4 * i));
    }
    (lo, hi)
}

/// GF(2^64) product.
#[inline]
pub fn gf64_mul(a: u64, b: u64) -> u64 {
    let (lo, hi) = clmul64(a, b);
    gf64_reduce(lo, hi)
}

#[inline(always)]
fn spread32(x: u64) -> u64 {
    // Interleave zeros between the low 32 bits.
    let mut x = x & 0xFFFF_FFFF;
    x = (x | (x << 16)) & 0x0000_FFFF_0000_FFFF;
    x = (x | (x << 8)) & 0x00FF_00FF_00FF_00FF;
    x = (x | (x << 4)) & 0x0F0F_0F0F_0F0F_0F0F;
    x = (x | (x << 2)) & 0x3333_3333_3333_3333;
    (x | (x << 1)) & 0x5555_5555_5555_5555
}

/// GF(2^64) square.
#[inline]
pub fn gf64_sqr(a: u64) -> u64 {
    gf64_reduce(spread32(a), spread32(a >> 32))
}

#[inline(always)]
pub fn gf64_mul_x(a: u64) -> u64 {
    (a << 1) ^ ((((a as i64) >> 63) as u64) & GF64_POLY)
}

/// GF(2^64) inverse by the binary-polynomial extended Euclidean algorithm
/// (Hankerson-Menezes-Vanstone Alg. 2.48); `a` must be nonzero. About 3x
/// faster than an Itoh-Tsujii chain with the portable carry-less multiply.
pub fn gf64_inv(a: u64) -> u64 {
    debug_assert!(a != 0);
    let mut u = a as u128;
    let mut v = (1u128 << 64) | GF64_POLY as u128;
    let (mut g1, mut g2) = (1u128, 0u128);
    while u != 1 {
        let du = 127 - u.leading_zeros();
        let dv = 127 - v.leading_zeros();
        if du < dv {
            std::mem::swap(&mut u, &mut v);
            std::mem::swap(&mut g1, &mut g2);
            let j = dv - du;
            u ^= v << j;
            g1 ^= g2 << j;
        } else {
            let j = du - dv;
            u ^= v << j;
            g1 ^= g2 << j;
        }
    }
    g1 as u64
}

#[cfg(test)]
pub(crate) fn gf64_inv_itoh_tsujii(a: u64) -> u64 {
    let sq_n = |mut x: u64, n: u32| {
        for _ in 0..n {
            x = gf64_sqr(x);
        }
        x
    };
    let b2 = gf64_mul(sq_n(a, 1), a);
    let b3 = gf64_mul(sq_n(b2, 1), a);
    let b6 = gf64_mul(sq_n(b3, 3), b3);
    let b7 = gf64_mul(sq_n(b6, 1), a);
    let b14 = gf64_mul(sq_n(b7, 7), b7);
    let b15 = gf64_mul(sq_n(b14, 1), a);
    let b30 = gf64_mul(sq_n(b15, 15), b15);
    let b31 = gf64_mul(sq_n(b30, 1), a);
    let b62 = gf64_mul(sq_n(b31, 31), b31);
    let b63 = gf64_mul(sq_n(b62, 1), a);
    gf64_sqr(b63)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_kernels_match_scalar() {
        let k = select();
        let mut x = 0x0123_4567_89ab_cdefu64;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..200 {
            let src: Vec<u8> = (0..192).map(|_| rnd() as u8).collect();
            let base: Vec<u8> = (0..192).map(|_| rnd() as u8).collect();
            for c in [0, 1, 2, 3, rnd(), rnd(), u64::MAX] {
                let (mut a, mut b) = (base.clone(), base.clone());
                (k.muladd)(&mut a, &src, c);
                (scalar::TABLE.muladd)(&mut b, &src, c);
                assert_eq!(a, b, "muladd c={c:#x} ({})", k.name);
                if c != 0 {
                    (k.mul_in_place)(&mut a, c);
                    (scalar::TABLE.mul_in_place)(&mut b, c);
                    assert_eq!(a, b, "mul_in_place c={c:#x}");
                }
            }
        }
    }

    #[test]
    fn inv_matches_itoh_tsujii() {
        let mut x = 0x0123_4567_89ab_cdefu64;
        for i in 0..20000u64 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            for a in [x, i + 1, 1u64 << (i % 64), u64::MAX - i] {
                let inv = gf64_inv(a);
                assert_eq!(inv, gf64_inv_itoh_tsujii(a), "a={a:#x}");
                assert_eq!(gf64_mul(a, inv), 1);
            }
        }
    }

    fn ref_mul(mut a: u64, mut b: u64) -> u64 {
        let mut r = 0u64;
        while b != 0 {
            if b & 1 != 0 {
                r ^= a;
            }
            b >>= 1;
            a = gf64_mul_x(a);
        }
        r
    }

    #[test]
    fn gf64_inverse_and_kernels() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..2000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let y = x.rotate_left(29) ^ 0x5555;
            assert_eq!(gf64_mul(x, y), ref_mul(x, y));
            assert_eq!(gf64_sqr(x), ref_mul(x, x));
        }
        for a in [1u64, 2, 3, 0x1B, 0x8000_0000_0000_0000, 0xDEAD_BEEF_0123_4567, u64::MAX] {
            assert_eq!(gf64_mul(a, gf64_inv(a)), 1, "a={a:#x}");
        }
        let k = select();
        let src: Vec<u8> = (0..64u32).map(|i| (i * 37 + 11) as u8).collect();
        let c = 0x0123_4567_89AB_CDEFu64;
        let mut d = vec![0u8; 64];
        (k.muladd)(&mut d, &src, c);
        let mut x = vec![0u8; 64];
        (k.mul_x_xor_into)(&mut x, &src);
        for w in 0..8 {
            let s = u64::from_le_bytes(src[w * 8..w * 8 + 8].try_into().unwrap());
            assert_eq!(u64::from_le_bytes(d[w * 8..w * 8 + 8].try_into().unwrap()), gf64_mul(c, s));
            assert_eq!(u64::from_le_bytes(x[w * 8..w * 8 + 8].try_into().unwrap()), gf64_mul(2, s));
        }
        let s2: Vec<u8> = src.iter().map(|x| x.wrapping_mul(7)).collect();
        let mut m1 = src.clone();
        (k.xor_many)(&mut m1, &[&s2, &src], true);
        assert_eq!(m1, s2);
        (k.xor_many)(&mut m1, &[&s2, &src], false);
        let mut m2 = s2.clone();
        (k.xor_into)(&mut m2, &src);
        assert_eq!(m1, m2);
        let mut e = src.clone();
        (k.mul_in_place)(&mut e, c);
        assert_eq!(e, d);
    }
}
