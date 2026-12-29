//! Review-only targeted tests (uncommitted). Independent bignum Poly1305 reference.
use crate::crypto::poly1305::Poly1305;

// ---- tiny bignum: little-endian u32 limbs in a Vec<u64> (each < 2^32) ----
type Big = Vec<u64>;

fn norm(mut a: Big) -> Big {
    let mut c = 0u64;
    for x in a.iter_mut() {
        let v = *x + c;
        *x = v & 0xffff_ffff;
        c = v >> 32;
    }
    while c != 0 {
        a.push(c & 0xffff_ffff);
        c >>= 32;
    }
    while a.len() > 1 && *a.last().unwrap() == 0 {
        a.pop();
    }
    a
}
fn from_bytes(b: &[u8]) -> Big {
    let mut v = vec![0u64; b.len().div_ceil(4) + 1];
    for (i, &x) in b.iter().enumerate() {
        v[i / 4] |= (x as u64) << (8 * (i % 4));
    }
    norm(v)
}
fn add(a: &Big, b: &Big) -> Big {
    let n = a.len().max(b.len());
    let mut r = vec![0u64; n + 1];
    for i in 0..n {
        r[i] = a.get(i).copied().unwrap_or(0) + b.get(i).copied().unwrap_or(0);
    }
    norm(r)
}
fn mul(a: &Big, b: &Big) -> Big {
    let mut r = vec![0u128; a.len() + b.len() + 1];
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            r[i + j] += (x as u128) * (y as u128);
        }
    }
    let mut out = vec![0u64; r.len() + 2];
    let mut c = 0u128;
    for i in 0..r.len() {
        let v = r[i] + c;
        out[i] = (v & 0xffff_ffff) as u64;
        c = v >> 32;
    }
    let mut k = r.len();
    while c != 0 {
        out[k] = (c & 0xffff_ffff) as u64;
        c >>= 32;
        k += 1;
    }
    norm(out)
}
fn bit_len(a: &Big) -> usize {
    let a = norm(a.clone());
    let top = *a.last().unwrap();
    if top == 0 {
        return 0;
    }
    (a.len() - 1) * 32 + (64 - top.leading_zeros() as usize)
}
fn shr(a: &Big, s: usize) -> Big {
    let (w, b) = (s / 32, s % 32);
    let mut r = vec![0u64; a.len().saturating_sub(w) + 1];
    for i in w..a.len() {
        let v = a[i] >> b;
        r[i - w] |= v;
        if b != 0 && i + 1 < a.len() {
            r[i - w] |= (a[i + 1] << (32 - b)) & 0xffff_ffff;
        }
    }
    norm(r)
}
fn low(a: &Big, bits: usize) -> Big {
    let mut r = a.clone();
    let w = bits / 32;
    if r.len() > w {
        r[w] &= (1u64 << (bits % 32)) - 1;
        r.truncate(w + 1);
    }
    norm(r)
}
fn cmp(a: &Big, b: &Big) -> core::cmp::Ordering {
    let (a, b) = (norm(a.clone()), norm(b.clone()));
    a.len().cmp(&b.len()).then_with(|| a.iter().rev().cmp(b.iter().rev()))
}
fn sub(a: &Big, b: &Big) -> Big {
    let mut r = a.clone();
    let mut borrow = 0i64;
    for i in 0..r.len() {
        let v = r[i] as i64 - b.get(i).copied().unwrap_or(0) as i64 - borrow;
        if v < 0 {
            r[i] = (v + (1i64 << 32)) as u64;
            borrow = 1;
        } else {
            r[i] = v as u64;
            borrow = 0;
        }
    }
    assert_eq!(borrow, 0);
    norm(r)
}
fn p() -> Big {
    let mut b = [0xffu8; 17];
    b[0] = 0xfb;
    b[16] = 3;
    from_bytes(&b)
}
fn modp(mut a: Big) -> Big {
    let five = vec![5u64];
    while bit_len(&a) > 130 {
        a = add(&low(&a, 130), &mul(&shr(&a, 130), &five));
    }
    while cmp(&a, &p()) != core::cmp::Ordering::Less {
        a = sub(&a, &p());
    }
    a
}
fn to16(a: &Big) -> [u8; 16] {
    let a = low(a, 128);
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = (a.get(i / 4).copied().unwrap_or(0) >> (8 * (i % 4))) as u8;
    }
    out
}

/// Plain Poly1305 over full 16-byte blocks (each with bit 128), raw (unclamped
/// check is done by caller): returns (h mod p + s) mod 2^128.
fn ref_blocks(key: &[u8; 32], blocks: &[[u8; 16]]) -> [u8; 16] {
    let mut rk = [0u8; 16];
    rk.copy_from_slice(&key[..16]);
    for i in [3, 7, 11, 15] {
        rk[i] &= 15;
    }
    for i in [4, 8, 12] {
        rk[i] &= 252;
    }
    let r = from_bytes(&rk);
    let s = from_bytes(&key[16..]);
    let mut h: Big = vec![0];
    for b in blocks {
        let mut m = b.to_vec();
        m.push(1);
        h = modp(mul(&add(&h, &from_bytes(&m)), &r));
    }
    to16(&add(&h, &s))
}

fn pad_blocks(data: &[u8], out: &mut Vec<[u8; 16]>) {
    for c in data.chunks(16) {
        let mut b = [0u8; 16];
        b[..c.len()].copy_from_slice(c);
        out.push(b);
    }
}
fn ref_aead_mac(key: &[u8; 32], ad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut bl = Vec::new();
    pad_blocks(ad, &mut bl);
    pad_blocks(ct, &mut bl);
    let mut l = [0u8; 16];
    l[..8].copy_from_slice(&(ad.len() as u64).to_le_bytes());
    l[8..].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    bl.push(l);
    ref_blocks(key, &bl)
}
fn ours_aead_mac(key: &[u8; 32], ad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(key);
    p.update_padded(ad);
    p.update_padded(ct);
    p.lengths(ad.len(), ct.len());
    p.finalize()
}
/// Same, forced through the scalar engine (pieces < 256 B, 16-aligned).
fn ours_scalar_mac(key: &[u8; 32], ad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(key);
    for d in [ad, ct] {
        let full = d.len() / 16 * 16;
        for c in d[..full].chunks(240) {
            p.update_padded(c);
        }
        p.update_padded(&d[full..]);
    }
    p.lengths(ad.len(), ct.len());
    p.finalize()
}
fn ours_blocks(key: &[u8; 32], blocks: &[[u8; 16]]) -> [u8; 16] {
    let mut p = Poly1305::new(key);
    let flat: Vec<u8> = blocks.iter().flatten().copied().collect();
    p.update_padded(&flat);
    p.finalize()
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn fill(&mut self, b: &mut [u8]) {
        for x in b {
            *x = self.next() as u8;
        }
    }
}

fn keys() -> Vec<[u8; 32]> {
    let mut v = Vec::new();
    let mut k = [0xffu8; 32];
    v.push(k); // r max clamped, s = 2^128-1
    k[16..].fill(0);
    v.push(k); // r max, s = 0
    let mut k = [0u8; 32];
    k[0] = 1;
    v.push(k); // r = 1, s = 0
    k[16..].fill(0xff);
    v.push(k); // r = 1, s max
    let mut k = [0u8; 32];
    v.push(k); // r = 0
    k[15] = 0x0f; // r = 2^124 * 15
    k[16..].fill(0xff);
    v.push(k);
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for _ in 0..4 {
        let mut k = [0u8; 32];
        rng.fill(&mut k);
        v.push(k);
    }
    v
}

#[test]
fn ref_sanity_rfc8439_2_5_2() {
    let key: [u8; 32] = [
        0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5, 0x06, 0xa8,
        0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf, 0x41, 0x49, 0xf5, 0x1b,
    ];
    // "Cryptographic Forum Research Group" is 34 bytes; reference raw (non-AEAD)
    // Poly1305 with a partial last block needs the hibit at 8*len, so check only
    // the first two full blocks against a manual computation instead: the
    // bignum is checked by the bignum-vs-ours tests on everything else.
    let msg = b"Cryptographic Forum Research Group";
    let mut rk = [0u8; 16];
    rk.copy_from_slice(&key[..16]);
    for i in [3, 7, 11, 15] {
        rk[i] &= 15;
    }
    for i in [4, 8, 12] {
        rk[i] &= 252;
    }
    let r = from_bytes(&rk);
    let mut h: Big = vec![0];
    for c in msg.chunks(16) {
        let mut m = c.to_vec();
        m.push(1);
        h = modp(mul(&add(&h, &from_bytes(&m)), &r));
    }
    let tag = to16(&add(&h, &from_bytes(&key[16..])));
    assert_eq!(
        tag,
        [0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01, 0x27, 0xa9]
    );
}

#[test]
fn every_len_0_1024_extremes_vs_bignum() {
    let mut rng = Rng(77);
    let mut fills: Vec<Box<dyn Fn(usize) -> u8>> = Vec::new();
    fills.push(Box::new(|_| 0xff));
    fills.push(Box::new(|_| 0));
    let mut rnd = vec![0u8; 1100];
    rng.fill(&mut rnd);
    let rnd2 = rnd.clone();
    fills.push(Box::new(move |i| rnd2[i]));
    for (ki, key) in keys().iter().enumerate() {
        for (fi, f) in fills.iter().enumerate() {
            let data: Vec<u8> = (0..1100).map(f).collect();
            for len in 0..=1024usize {
                for adlen in [0usize, 1, 13, 16, 255, 256, 300] {
                    if adlen != 0 && len % 37 != 0 && len > 40 {
                        continue;
                    }
                    let ad = &data[1100 - adlen..];
                    let ct = &data[..len];
                    let want = ref_aead_mac(key, ad, ct);
                    let got = ours_aead_mac(key, ad, ct);
                    let sc = ours_scalar_mac(key, ad, ct);
                    assert_eq!(got, want, "key {ki} fill {fi} len {len} ad {adlen}");
                    assert_eq!(sc, want, "scalar key {ki} fill {fi} len {len} ad {adlen}");
                }
            }
        }
    }
}

fn block_of(v: u128) -> [u8; 16] {
    v.to_le_bytes()
}

static HIT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
/// r = 1: h is just the sum of (m_i + 2^128), so we can steer h to exactly
/// p - 1, p, p + 1, 2^130 - 1, 2^130, ... before finalize, on both engines.
#[test]
fn h_on_and_around_p() {
    let mut key = [0u8; 32];
    key[0] = 1;
    let mut keys_s = vec![];
    for s in [0u128, 1, 4, 5, u128::MAX, u128::MAX - 4, 1u128 << 127] {
        let mut k = key;
        k[16..].copy_from_slice(&s.to_le_bytes());
        keys_s.push(k);
    }
    let two128: i128 = 0; // unused marker
    let _ = two128;
    // Total T = sum m_i + n * 2^128 with n blocks. Targets expressed as
    // offset from 2^130 (= p + 5).
    for nblocks in [2usize, 3, 4, 5, 8, 16, 17, 24, 32, 33] {
        // For n blocks, T ranges over [n*2^128, n*2^129 - n].
        for off in -12i64..=12 {
            for kmul in 1..=((nblocks as i64) / 4).max(1) {
                // Target T = kmul * 2^130 + off (needs n*2^128 <= T <= n*(2^129-1)).
                // Represent as base excess E = T - n*2^128 split across blocks of max 2^128-1.
                let n = nblocks as i128;
                // E = kmul*4*2^128 - n*2^128 + off, need 0 <= E <= n*(2^128-1)
                let k4 = 4 * kmul as i128;
                if k4 < n {
                    // E would be negative unless off >= (n-k4)*2^128: skip
                    continue;
                }
                if k4 > 2 * n {
                    continue;
                }
                // E = (k4 - n) * 2^128 + off
                let mut blocks = vec![[0u8; 16]; nblocks];
                let full = (k4 - n) as usize; // number of 2^128 units
                // distribute: `full` blocks get 2^128-1, i.e. (k4-n) units minus `full`, then fix with off + full.
                let mut rem: i128 = off as i128 + full as i128; // remainder to add after taking full*(2^128-1)
                if full > nblocks {
                    continue;
                }
                for b in blocks.iter_mut().take(full) {
                    *b = block_of(u128::MAX);
                }
                if rem < 0 {
                    // take from the first full block
                    if full == 0 {
                        continue;
                    }
                    blocks[0] = block_of(u128::MAX - (-rem) as u128);
                    rem = 0;
                }
                if rem > 0 {
                    if full == nblocks {
                        continue;
                    }
                    blocks[full] = block_of(rem as u128);
                }
                {
                    let mut t: Big = vec![0];
                    for b in &blocks { let mut m=b.to_vec(); m.push(1); t = add(&t,&from_bytes(&m)); }
                    let target = (kmul as i128, off);
                    let mut tt = from_bytes(&{let mut x=[0u8;17]; x[16]=4*kmul as u8; x});
                    if off >= 0 { tt = add(&tt, &vec![off as u64]); } else { tt = sub(&tt, &vec![(-off) as u64]); }
                    assert_eq!(cmp(&t,&tt), core::cmp::Ordering::Equal, "{target:?}");
                    if kmul == 1 && (-5..0).contains(&off) { HIT.fetch_add(1, core::sync::atomic::Ordering::Relaxed); }
                }
                for k in &keys_s {
                    let want = ref_blocks(k, &blocks);
                    let got = ours_blocks(k, &blocks);
                    assert_eq!(got, want, "n {nblocks} k {kmul} off {off}");
                }
            }
        }
    }
}

#[test]
fn h_on_and_around_p_hits() { h_on_and_around_p(); assert!(HIT.load(core::sync::atomic::Ordering::Relaxed) >= 10); }

/// Random many-block messages through NEON, vs the bignum, with extreme keys.
#[test]
fn random_long_vs_bignum() {
    let mut rng = Rng(99);
    for (ki, key) in keys().iter().enumerate() {
        for _ in 0..30 {
            let len = (rng.next() % 4200) as usize;
            let mut ct = vec![0u8; len];
            if rng.next().is_multiple_of(3) {
                ct.fill(0xff);
            } else {
                rng.fill(&mut ct);
            }
            let adlen = (rng.next() % 600) as usize;
            let mut ad = vec![0u8; adlen];
            rng.fill(&mut ad);
            assert_eq!(ours_aead_mac(key, &ad, &ct), ref_aead_mac(key, &ad, &ct), "key {ki} len {len} ad {adlen}");
        }
    }
}

/// Differential of the composed AEAD vs chacha20poly1305 0.10.1 at keystream
/// batch boundaries and unaligned in-place offsets.
#[test]
fn aead_boundaries_unaligned() {
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
    let mut rng = Rng(5);
    let mut lens: Vec<usize> = Vec::new();
    for b in [0usize, 64, 448, 512, 960, 1024, 1472, 4096, 4544, 65535 - 16] {
        for d in -3i64..=3 {
            let l = b as i64 + d;
            if l >= 0 {
                lens.push(l as usize);
            }
        }
    }
    for &len in &lens {
        for off in [0usize, 1, 3, 7] {
            let mut key = [0u8; 32];
            rng.fill(&mut key);
            let mut nonce = [0u8; 12];
            rng.fill(&mut nonce);
            let mut ad = vec![0u8; (rng.next() % 40) as usize];
            rng.fill(&mut ad);
            let mut buf = vec![0u8; len + off];
            rng.fill(&mut buf);
            let pt = buf[off..].to_vec();
            let mut theirs = pt.clone();
            let ttag = ChaCha20Poly1305::new((&key).into())
                .encrypt_in_place_detached((&nonce).into(), &ad, &mut theirs)
                .unwrap();
            let tag = crate::crypto::aead::seal_with_nonce(&key, nonce, &ad, &mut buf[off..]);
            assert_eq!(&buf[off..], &theirs[..], "len {len}");
            assert_eq!(tag[..], ttag[..], "len {len}");
            let mut bad = tag;
            bad[15] ^= 0x80;
            let ct = buf[off..].to_vec();
            assert!(crate::crypto::aead::open_with_nonce(&key, nonce, &ad, &mut buf[off..], &bad).is_err());
            assert_eq!(&buf[off..], &ct[..]);
            crate::crypto::aead::open_with_nonce(&key, nonce, &ad, &mut buf[off..], &tag).unwrap();
            assert_eq!(&buf[off..], &pt[..]);
        }
    }
}

/// Counter at the 32-bit edge is not reachable by STP; check that the
/// nonce maps to RFC layout for n = u64::MAX (REKEY) against the reference.
#[test]
fn rekey_nonce_matches_reference() {
    use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
    let key = [7u8; 32];
    let mut a = [0u8; 32];
    let t = crate::crypto::aead::seal(&key, u64::MAX, &[], &mut a);
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&u64::MAX.to_le_bytes());
    let mut b = [0u8; 32];
    let tb = ChaCha20Poly1305::new((&key).into())
        .encrypt_in_place_detached((&nonce).into(), &[], &mut b)
        .unwrap();
    assert_eq!(a, b);
    assert_eq!(t[..], tb[..]);
}
