//! Poly1305 (RFC 8439 §2.5) for `crypto::aead` on aarch64, where the
//! RustCrypto `poly1305` crate (0.8, 0.9.1) only has its 32-bit "soft" code,
//! and on x86_64, where its AVX2 backend is slower than the scalar engine
//! here for packet-sized messages (see `crypto::aead`).
//!
//! Two engines share one state, `h` in base 2^64 (`h[2]` holds bits 128 and
//! up, always below 8):
//! - a scalar engine on 64-bit limbs with 64x64->128 multiplies, OpenSSL's
//!   `POLY1305_64` arithmetic (crypto/poly1305/poly1305.c), for short inputs,
//!   tails, the AD and the length block;
//! - a NEON engine for long runs of blocks: four blocks per step, one per
//!   lane, in two independent chains (eight blocks per step), in base 2^26
//!   (the poly1305-donna-32 limb layout). Each lane does Horner's rule with
//!   r^8, and the last step multiplies the lanes by r^8 .. r, so the lane sum
//!   is the sequential result.
//!
//! The only `unsafe` code is the NEON engine (`neon::blocks`): intrinsics and
//! one `vld4q_u32` load from a 64-byte chunk. Neither engine branches on or
//! indexes by secret data. Correctness evidence: `crypto_aead_tests.rs`
//! (differential against the `poly1305` crate, RFC 8439 and Wycheproof).

const KEY_R0: u64 = 0x0fff_fffc_0fff_ffff;
const KEY_R1: u64 = 0x0fff_fffc_0fff_fffc;

/// Inputs at least this long (bytes) take the NEON engine for their whole
/// 128-byte chunks. Below it the r^2..r^4 setup costs more than it saves.
#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
pub(crate) const NEON_MIN: usize = 256;

fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}

/// One Poly1305 computation. Not `Clone`: it holds the one-time key.
pub(crate) struct Poly1305 {
    h: [u64; 3],
    r: [u64; 2],
    /// r1 + r1/4 = 5 * r1 / 4 (r1 is a multiple of 4 after clamping).
    s1: u64,
    pad: [u64; 2],
}

impl Poly1305 {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        let r0 = le64(&key[0..]) & KEY_R0;
        let r1 = le64(&key[8..]) & KEY_R1;
        Poly1305 {
            h: [0; 3],
            r: [r0, r1],
            s1: r1 + (r1 >> 2),
            pad: [le64(&key[16..]), le64(&key[24..])],
        }
    }

    /// h = (h + m + hibit * 2^128) * r, partially reduced (h[2] <= 4 after).
    #[inline(always)]
    fn block(&mut self, m0: u64, m1: u64, hibit: u64) {
        let [h0, h1, h2] = self.h;
        let (h0, c0) = h0.overflowing_add(m0);
        let (h1, c1) = h1.overflowing_add(m1);
        let (h1, c2) = h1.overflowing_add(c0 as u64);
        // h2 <= 4 + 1 + 1.
        let h2 = h2 + c1 as u64 + c2 as u64 + hibit;
        self.h = mul([h0, h1, h2], self.r, self.s1);
    }

    /// Absorbs `data` zero-padded to a multiple of 16 bytes (the AEAD's
    /// pad16), every block with the 2^128 bit set.
    pub(crate) fn update_padded(&mut self, data: &[u8]) {
        let mut data = data;
        #[cfg(all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        ))]
        if data.len() >= NEON_MIN {
            let bulk = data.len() & !127;
            neon::blocks(&mut self.h, self.r, &data[..bulk]);
            data = &data[bulk..];
        }
        let mut blocks = data.chunks_exact(16);
        for b in &mut blocks {
            self.block(le64(b), le64(&b[8..]), 1);
        }
        let rest = blocks.remainder();
        if !rest.is_empty() {
            let mut b = [0u8; 16];
            b[..rest.len()].copy_from_slice(rest);
            self.block(le64(&b), le64(&b[8..]), 1);
        }
    }

    /// The AEAD's final block: le64(ad length) || le64(ciphertext length).
    pub(crate) fn lengths(&mut self, ad: usize, ct: usize) {
        self.block(ad as u64, ct as u64, 1);
    }

    /// The tag: (h mod p + s) mod 2^128, in constant time.
    pub(crate) fn finalize(self) -> [u8; 16] {
        let [h0, h1, h2] = self.h;
        // h < 2p here (h[2] <= 4, and h[2] == 4 only after a carry that left
        // h0 and h1 small), so one conditional subtraction of p suffices:
        // g = h + 5 - 2^130 is used when h + 5 reaches 2^130.
        let (g0, c) = h0.overflowing_add(5);
        let (g1, c) = h1.overflowing_add(c as u64);
        let g2 = h2 + c as u64;
        let use_g = 0u64.wrapping_sub(g2 >> 2);
        let h0 = (h0 & !use_g) | (g0 & use_g);
        let h1 = (h1 & !use_g) | (g1 & use_g);
        let (t0, c) = h0.overflowing_add(self.pad[0]);
        let t1 = h1.wrapping_add(self.pad[1]).wrapping_add(c as u64);
        let mut tag = [0u8; 16];
        tag[..8].copy_from_slice(&t0.to_le_bytes());
        tag[8..].copy_from_slice(&t1.to_le_bytes());
        tag
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        // Best-effort wipe of r, s and the accumulator.
        wipe(&mut self.h);
        wipe(&mut self.r);
        wipe(&mut self.pad);
        self.s1 = core::hint::black_box(0);
    }
}

fn wipe<const N: usize>(v: &mut [u64; N]) {
    *v = [0; N];
    core::hint::black_box(v);
}

/// (h0 + h1 2^64 + h2 2^128) * (r0 + r1 2^64) mod 2^130 - 5, partially
/// reduced. Requires h2 < 8 and clamped r; returns h2 <= 4.
#[inline(always)]
fn mul([h0, h1, h2]: [u64; 3], [r0, r1]: [u64; 2], s1: u64) -> [u64; 3] {
    // h1 r1 2^128 = h1 (r1/4) 2^130 == 5 h1 r1 / 4 = h1 s1, and likewise for
    // h2 r1 2^192. Bounds: d0 < 2^126, d1 < 2^126, h2 r0 < 2^63.
    let d0 = (h0 as u128) * (r0 as u128) + (h1 as u128) * (s1 as u128);
    let d1 =
        (h0 as u128) * (r1 as u128) + (h1 as u128) * (r0 as u128) + (h2 as u128) * (s1 as u128);
    let d1 = d1 + (d0 >> 64);
    let h0 = d0 as u64;
    let h1 = d1 as u64;
    let h2 = h2 * r0 + (d1 >> 64) as u64;
    // Fold bits 130 and up: 2^130 == 5.
    let c = (h2 >> 2) + (h2 & !3);
    let h2 = h2 & 3;
    let (h0, c0) = h0.overflowing_add(c);
    let (h1, c1) = h1.overflowing_add(c0 as u64);
    [h0, h1, h2 + c1 as u64]
}

#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
mod neon {
    use core::arch::aarch64::*;

    const M26: u64 = (1 << 26) - 1;

    /// Base 2^64 (h2 < 8) to five base-2^26 limbs; limb 4 < 2^28.
    fn to26([h0, h1, h2]: [u64; 3]) -> [u64; 5] {
        [
            h0 & M26,
            (h0 >> 26) & M26,
            ((h0 >> 52) | (h1 << 12)) & M26,
            (h1 >> 14) & M26,
            (h1 >> 40) | (h2 << 24),
        ]
    }

    /// Carries base-2^26 limbs (each < 2^60) so limbs 0, 2, 3, 4 are < 2^26
    /// and limb 1 < 2^26 + 2^11 (< 2^26 + 2 when the input limbs are < 2^28).
    fn carry26(mut l: [u64; 5]) -> [u64; 5] {
        for i in 0..4 {
            l[i + 1] += l[i] >> 26;
            l[i] &= M26;
        }
        let c = l[4] >> 26;
        l[4] &= M26;
        l[0] += c * 5;
        l[1] += l[0] >> 26;
        l[0] &= M26;
        l
    }

    /// Base-2^26 limbs (each < 2^60) back to base 2^64 with h2 <= 4.
    fn from26(l: [u64; 5]) -> [u64; 3] {
        let l = carry26(l);
        let lo = l[0] as u128 + ((l[1] as u128) << 26) + ((l[2] as u128) << 52);
        let hi = (lo >> 64) + ((l[3] as u128) << 14) + ((l[4] as u128) << 40);
        [lo as u64, hi as u64, (hi >> 64) as u64]
    }

    /// Absorbs `data` (a nonzero multiple of 128 bytes, all full blocks with
    /// the 2^128 bit) into `h`. Two independent four-lane chains, so the
    /// multiply-and-carry latency of one hides behind the other: chain A
    /// takes blocks 8g..8g+3, chain B blocks 8g+4..8g+7.
    pub(super) fn blocks(h: &mut [u64; 3], r: [u64; 2], data: &[u8]) {
        debug_assert!(data.len() >= 128 && data.len().is_multiple_of(128));
        let s1 = r[1] + (r[1] >> 2);
        // pw[k] = r^(k + 1), k = 0..8.
        let mut pw = [[r[0], r[1], 0]; 8];
        for k in 1..8 {
            pw[k] = super::mul(pw[k - 1], r, s1);
        }
        let p: [[u32; 5]; 8] = pw.map(|x| carry26(to26(x)).map(|v| v as u32));
        let h26 = carry26(to26(*h));
        // SAFETY: NEON is enabled at compile time (the module's cfg), so the
        // intrinsics are available. The memory accesses are `vld1q_u32` of
        // local four-element arrays and `vld4q_u32` of the two 64-byte halves
        // of a `chunks_exact(128)` chunk, which read exactly those bytes and
        // need only byte alignment.
        let sums = unsafe {
            let mask = vdupq_n_u64(M26);
            let hibit = vdupq_n_u32(1 << 24);
            let m26 = vdupq_n_u32(M26 as u32);
            let lanes = |e: [usize; 4]| -> [uint32x4_t; 5] {
                core::array::from_fn(|i| {
                    let v = [
                        p[e[0] - 1][i],
                        p[e[1] - 1][i],
                        p[e[2] - 1][i],
                        p[e[3] - 1][i],
                    ];
                    vld1q_u32(v.as_ptr())
                })
            };
            // Every step but the last multiplies all lanes by r^8. In the
            // last, block 8g + j needs r^(8 - j).
            let rmid = lanes([8, 8, 8, 8]);
            let times5 = |v: &[uint32x4_t; 5]| v.map(|v| vaddq_u32(v, vshlq_n_u32::<2>(v)));
            let smid = times5(&rmid);
            // h enters in lane 0 of chain A, added to the first block.
            let mut ha: [uint32x4_t; 5] = core::array::from_fn(|i| {
                let v = [h26[i] as u32, 0, 0, 0];
                vld1q_u32(v.as_ptr())
            });
            let mut hb = [vdupq_n_u32(0); 5];
            // Four blocks, de-interleaved by vld4q_u32 (w.0 holds word 0 of
            // each block, and so on), as base-2^26 limbs.
            let load = |at: *const u8| -> [uint32x4_t; 5] {
                let w = vld4q_u32(at.cast::<u32>());
                [
                    vandq_u32(w.0, m26),
                    vandq_u32(
                        vorrq_u32(vshrq_n_u32::<26>(w.0), vshlq_n_u32::<6>(w.1)),
                        m26,
                    ),
                    vandq_u32(
                        vorrq_u32(vshrq_n_u32::<20>(w.1), vshlq_n_u32::<12>(w.2)),
                        m26,
                    ),
                    vandq_u32(
                        vorrq_u32(vshrq_n_u32::<14>(w.2), vshlq_n_u32::<18>(w.3)),
                        m26,
                    ),
                    vorrq_u32(vshrq_n_u32::<8>(w.3), hibit),
                ]
            };
            let (body, last) = data.split_at(data.len() - 128);
            for chunk in body.chunks_exact(128) {
                let ma = load(chunk.as_ptr());
                let mb = load(chunk[64..].as_ptr());
                // Limbs < 2^26 + 2^10 plus < 2^26: below 2^27.
                let a: [uint32x4_t; 5] = core::array::from_fn(|i| vaddq_u32(ha[i], ma[i]));
                let b: [uint32x4_t; 5] = core::array::from_fn(|i| vaddq_u32(hb[i], mb[i]));
                ha = mul4(&a, &rmid, &smid, mask);
                hb = mul4(&b, &rmid, &smid, mask);
            }
            let ma = load(last.as_ptr());
            let mb = load(last[64..].as_ptr());
            let a: [uint32x4_t; 5] = core::array::from_fn(|i| vaddq_u32(ha[i], ma[i]));
            let b: [uint32x4_t; 5] = core::array::from_fn(|i| vaddq_u32(hb[i], mb[i]));
            let (rlast_a, rlast_b) = (lanes([8, 7, 6, 5]), lanes([4, 3, 2, 1]));
            ha = mul4(&a, &rlast_a, &times5(&rlast_a), mask);
            hb = mul4(&b, &rlast_b, &times5(&rlast_b), mask);
            core::array::from_fn(|i| vaddlvq_u32(ha[i]) + vaddlvq_u32(hb[i]))
        };
        *h = from26(sums);
    }

    /// Four lanes of a * r mod 2^130 - 5 in base 2^26, lazily carried: limbs
    /// < 2^26 + 2^10. Inputs: a < 2^27, r < 2^26 + 2^9, s = 5r. Each column
    /// sums five products below 2^27 * 2^29, so stays below 2^59.
    #[inline(always)]
    fn mul4(
        a: &[uint32x4_t; 5],
        r: &[uint32x4_t; 5],
        s: &[uint32x4_t; 5],
        mask: uint64x2_t,
    ) -> [uint32x4_t; 5] {
        // SAFETY: register-only NEON intrinsics; NEON is enabled at compile time.
        unsafe {
            // Column i: sum over j of a[j] * (r[i - j] if j <= i else s[5 + i - j]).
            let lo = |v: uint32x4_t| vget_low_u32(v);
            let col_lo = |i: usize| {
                let f = |j: usize| if j <= i { r[i - j] } else { s[5 + i - j] };
                let mut d = vmull_u32(lo(a[0]), lo(f(0)));
                for j in 1..5 {
                    d = vmlal_u32(d, lo(a[j]), lo(f(j)));
                }
                d
            };
            let col_hi = |i: usize| {
                let f = |j: usize| if j <= i { r[i - j] } else { s[5 + i - j] };
                let mut d = vmull_high_u32(a[0], f(0));
                for j in 1..5 {
                    d = vmlal_high_u32(d, a[j], f(j));
                }
                d
            };
            let lo5 = carry_lazy(core::array::from_fn(col_lo), mask);
            let hi5 = carry_lazy(core::array::from_fn(col_hi), mask);
            core::array::from_fn(|i| vmovn_high_u64(vmovn_u64(lo5[i]), hi5[i]))
        }
    }

    /// Two interleaved carry chains (OpenSSL's NEON order). In: limbs < 2^59.
    /// Out: limbs 0, 2, 3 < 2^26; limbs 1 and 4 < 2^26 + 2^10.
    #[inline(always)]
    fn carry_lazy(mut d: [uint64x2_t; 5], mask: uint64x2_t) -> [uint64x2_t; 5] {
        // SAFETY: register-only NEON intrinsics; NEON is enabled at compile time.
        unsafe {
            let step = |d: &mut [uint64x2_t; 5], from: usize, to: usize| {
                let c = vshrq_n_u64::<26>(d[from]);
                d[from] = vandq_u64(d[from], mask);
                d[to] = vaddq_u64(d[to], c);
            };
            step(&mut d, 3, 4);
            step(&mut d, 0, 1);
            // 4 -> 0 carries times 5.
            let c = vshrq_n_u64::<26>(d[4]);
            d[4] = vandq_u64(d[4], mask);
            d[0] = vaddq_u64(d[0], vaddq_u64(c, vshlq_n_u64::<2>(c)));
            step(&mut d, 1, 2);
            step(&mut d, 2, 3);
            step(&mut d, 0, 1);
            step(&mut d, 3, 4);
            d
        }
    }
}
