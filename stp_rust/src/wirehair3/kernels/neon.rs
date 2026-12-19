//! AArch64 kernels: GF(2^64) multiplies through the PMULL carry-less
//! multiply (`aes` feature, detected at run time). The XOR kernels are the
//! portable ones, which LLVM already vectorizes to NEON.

use super::scalar;
use super::KernelTable;
use core::arch::aarch64::vmull_p64;

pub static TABLE: KernelTable = KernelTable {
    name: "neon-pmull",
    fast_mul: true,
    xor_into: scalar::xor_into,
    xor_many: scalar::xor_many,
    mul_x_xor_into: scalar::mul_x_xor_into,
    xtime_xor: scalar::xtime_xor,
    muladd,
    mul_in_place,
};

/// `a * c mod (x^64 + x^4 + x^3 + x + 1)`.
#[inline(always)]
unsafe fn mul1(a: u64, c: u64) -> u64 {
    // SAFETY (caller): PMULL is available.
    unsafe {
        let p = vmull_p64(a, c);
        let (lo, hi) = (p as u64, (p >> 64) as u64);
        let t = vmull_p64(hi, super::GF64_POLY);
        let (tlo, thi) = (t as u64, (t >> 64) as u64);
        lo ^ tlo ^ vmull_p64(thi, super::GF64_POLY) as u64
    }
}

#[target_feature(enable = "neon,aes")]
unsafe fn muladd_pmull(dst: &mut [u8], src: &[u8], c: u64) {
    for (d, s) in dst.chunks_exact_mut(8).zip(src.chunks_exact(8)) {
        let x = u64::from_le_bytes(s.try_into().unwrap());
        let v = u64::from_le_bytes((&*d).try_into().unwrap()) ^ unsafe { mul1(x, c) };
        d.copy_from_slice(&v.to_le_bytes());
    }
}

#[target_feature(enable = "neon,aes")]
unsafe fn mul_in_place_pmull(dst: &mut [u8], c: u64) {
    for d in dst.chunks_exact_mut(8) {
        let v = unsafe { mul1(u64::from_le_bytes((&*d).try_into().unwrap()), c) };
        d.copy_from_slice(&v.to_le_bytes());
    }
}

fn muladd(dst: &mut [u8], src: &[u8], c: u64) {
    debug_assert_eq!(dst.len(), src.len());
    match c {
        0 => {}
        1 => scalar::xor_into(dst, src),
        2 => scalar::mul_x_xor_into(dst, src),
        // SAFETY: this table is only selected when `aes` (PMULL) is present.
        _ => unsafe { muladd_pmull(dst, src, c) },
    }
}

fn mul_in_place(dst: &mut [u8], c: u64) {
    if c != 1 {
        // SAFETY: as above.
        unsafe { mul_in_place_pmull(dst, c) }
    }
}
