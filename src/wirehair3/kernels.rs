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

/// Low bits of the reduction polynomial `x^64 + x^4 + x^3 + x + 1`.
pub const GF64_POLY: u64 = 0x1B;

/// Bulk operations on equal-length blocks (length a multiple of 8 bytes).
pub struct KernelTable {
    pub name: &'static str,
    /// `dst ^= src`
    pub xor_into: fn(dst: &mut [u8], src: &[u8]),
    /// `dst ^= theta * src`, with `theta = x`, word by word.
    pub mul_x_xor_into: fn(dst: &mut [u8], src: &[u8]),
    /// `dst ^= c * src` in GF(2^64), word by word.
    pub muladd: fn(dst: &mut [u8], src: &[u8], c: u64),
    /// `dst = c * dst` in GF(2^64), word by word.
    pub mul_in_place: fn(dst: &mut [u8], c: u64),
}

/// Returns the best kernel table for this CPU (scalar for now).
pub fn select() -> &'static KernelTable {
    &scalar::TABLE
}

/// GF(2^64) product (shift-and-add; used on matrix scalars only).
pub fn gf64_mul(a: u64, b: u64) -> u64 {
    let mut a = a;
    let mut b = b;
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

#[inline(always)]
pub fn gf64_mul_x(a: u64) -> u64 {
    (a << 1) ^ ((((a as i64) >> 63) as u64) & GF64_POLY)
}

/// GF(2^64) inverse via `a^(2^64 - 2)`; `a` must be nonzero.
pub fn gf64_inv(a: u64) -> u64 {
    debug_assert!(a != 0);
    // 2^64 - 2 = 0b111...10: square-and-multiply over 63 ones then a square.
    let mut r = 1u64;
    let mut base = a;
    let mut e: u64 = u64::MAX - 1;
    while e != 0 {
        if e & 1 != 0 {
            r = gf64_mul(r, base);
        }
        base = gf64_mul(base, base);
        e >>= 1;
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf64_inverse_and_kernels() {
        for a in [1u64, 2, 3, 0x1B, 0x8000_0000_0000_0000, 0xDEAD_BEEF_0123_4567] {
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
        let mut e = src.clone();
        (k.mul_in_place)(&mut e, c);
        assert_eq!(e, d);
    }
}
