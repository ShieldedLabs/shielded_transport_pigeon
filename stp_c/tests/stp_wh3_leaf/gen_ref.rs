#![allow(dead_code)]
mod wirehair3;
use wirehair3::{fr, kernels, prf};

const PQ: u64 = 0x5748_5633_5051_3236;
const STD: u64 = 0x5748_5633_3230_3236;

fn xs(x: &mut u64) -> u64 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x
}

struct H(u64);
impl H {
    fn new() -> Self { H(0xcbf29ce484222325) }
    fn b(&mut self, s: &[u8]) { for &c in s { self.0 ^= c as u64; self.0 = self.0.wrapping_mul(0x100000001b3); } }
    fn u16(&mut self, v: u16) { self.b(&v.to_le_bytes()) }
    fn u32(&mut self, v: u32) { self.b(&v.to_le_bytes()) }
    fn u64(&mut self, v: u64) { self.b(&v.to_le_bytes()) }
}

fn params_line(k: u32) -> String {
    match prf::get_pc_params(k) {
        None => format!("none"),
        Some(p) => {
            let r = p.rule;
            format!("{} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
                p.k, p.s, p.h, p.n, p.p, p.a, p.tag_m, p.tag_dim, p.c0, p.c1, p.default_ucap,
                r.a, r.p, r.draw_w, r.max_supp_deg, r.sel_t0, r.sel_t1, r.d0_a, r.d0_p, r.d1_a, r.d1_p, r.d2_a)
        }
    }
}

fn hash_precode(h: &mut H, pc: &prf::Precode) {
    for &v in &pc.offsets { h.u32(v); }
    for &v in &pc.cols { h.u16(v); }
    h.b(&pc.tag_coords_3);
    for t in &pc.tag_r { h.u64(t.a); h.u64(t.b); }
}

fn new_precode() -> prf::Precode {
    prf::Precode { offsets: Vec::new(), cols: Vec::new(), tag_coords_3: Vec::new(), tag_r: Vec::new() }
}

fn ks() -> Vec<u32> {
    let mut v: Vec<u32> = (2..=300).collect();
    let mut k = 301;
    while k <= 60000 { v.push(k); k += 97; }
    for b in [16u32, 63, 128, 256, 512, 1024, 2048, 3840, 4096, 4352, 6144, 8192, 16384, 32768] {
        v.push(b); v.push(b + 1);
    }
    v.extend([59999u32, 60000]);
    v.sort(); v.dedup();
    v
}

fn main() {
    let mut x = 0x0123_4567_89ab_cdefu64;
    // siphash
    for _ in 0..50 {
        let (a, b, m) = (xs(&mut x), xs(&mut x), xs(&mut x));
        println!("sip {a} {b} {m} {}", prf::siphash24_u64(a, b, m));
    }
    // keys
    for i in 0..60 {
        let seed = xs(&mut x) as u32;
        let k = 2 + (xs(&mut x) % 59999) as u32;
        let kk = if i % 2 == 0 { prf::derive_prf_keys_m1(PQ, 0, seed, k) } else {
            let mb = xs(&mut x) >> 20; let bb = (xs(&mut x) % 70000) as u32;
            let q = prf::derive_prf_keys(STD, mb, bb, seed, k); println!("keysstd {mb} {bb} {seed} {k} {} {} {} {} {} {}", q.sup_k0, q.sup_k1, q.chk_k0, q.chk_k1, q.tag_k0, q.tag_k1);
            prf::derive_prf_keys_m1(STD, mb, seed, k)
        };
        println!("keys {} {seed} {k} {} {} {} {} {} {}", if i % 2 == 0 { 0 } else { 1 }, kk.sup_k0, kk.sup_k1, kk.chk_k0, kk.chk_k1, kk.tag_k0, kk.tag_k1);
    }
    // all-K params hash
    let mut h = H::new();
    for k in 0..=60001u32 { h.b(params_line(k).as_bytes()); h.b(b"\n"); }
    println!("paramsall {}", h.0);
    let ksv = ks();
    for &k in &ksv { println!("params {k} {}", params_line(k)); }
    for k in [0u32, 1, 60001, 70000] { println!("params {k} {}", params_line(k)); }
    // support + precode
    for (ki, &k) in ksv.iter().enumerate() {
        let pm = prf::get_pc_params(k).unwrap();
        let seed = xs(&mut x) as u32;
        let keys = if ki % 3 == 2 { prf::derive_prf_keys(STD, xs(&mut x) >> 24, 1024, seed, k) } else { prf::derive_prf_keys_m1(PQ, 0, seed, k) };
        let kline = format!("{} {} {} {} {} {}", keys.sup_k0, keys.sup_k1, keys.chk_k0, keys.chk_k1, keys.tag_k0, keys.tag_k1);
        let mut h = H::new();
        let mut ids: Vec<u32> = (0..pm.n + 300).collect();
        for _ in 0..300 { ids.push(xs(&mut x) as u32); }
        let mut nnone = 0;
        for &id in &ids {
            for retry in [0u32, 3, 15] {
                let mut out = [0u16; 6];
                match prf::sample_support(&pm, &keys, id, &mut out, retry) {
                    None => { h.u32(0xFFFF_FFFF); nnone += 1; }
                    Some(d) => { h.u32(d); for c in out { h.u16(c); } }
                }
            }
        }
        let md = pm.rule.max_supp_deg as usize;
        let mut hb = H::new();
        let base = 0xFFFF_FF00u32;
        let mut out = vec![0u16; 600 * md];
        if prf::sample_support_batch(&pm, &keys, None, base, 600, &mut out) { for c in &out { hb.u16(*c); } } else { hb.u32(0xFFFF_FFFF); }
        let rid: Vec<u32> = (0..300).map(|_| xs(&mut x) as u32).collect();
        let mut out = vec![0u16; 300 * md];
        if prf::sample_support_batch(&pm, &keys, Some(&rid), 0, 300, &mut out) { for c in &out { hb.u16(*c); } } else { hb.u32(0xFFFF_FFFF); }
        let mut pc = new_precode();
        let ok = prf::build_precode_and_tags(&pm, &keys, &mut pc);
        let mut hp = H::new();
        hash_precode(&mut hp, &pc);
        // stepped with a small budget must match
        let mut pc2 = new_precode();
        let mut job = prf::PrecodeJob::new(&pm, &keys);
        let mut steps = 0u32;
        let ok2 = loop {
            let mut budget = 5000i64;
            steps += 1;
            if let Some(r) = job.step(&mut pc2, &mut budget) { break r; }
        };
        let mut hp2 = H::new();
        hash_precode(&mut hp2, &pc2);
        assert_eq!(hp.0, hp2.0);
        assert_eq!(ok, ok2);
        println!("k {k} {seed} {kline} {} {nnone} {} {} {} {} {steps}", h.0, hb.0, ok as u32, pc.cols.len(), hp.0);
    }
    // gf
    for _ in 0..300 {
        let a = xs(&mut x); let b = xs(&mut x);
        println!("gf {a} {b} {} {} {}", kernels::gf64_mul(a, b), kernels::gf64_sqr(a), kernels::gf64_inv(a));
    }
    // kernels
    let t = &kernels::scalar::TABLE;
    let rb = |x: &mut u64, n: usize| -> Vec<u8> { (0..n).map(|_| xs(x) as u8).collect() };
    for len in [64usize, 192, 576, 4096] {
        let src = rb(&mut x, len);
        let base = rb(&mut x, len);
        let cs = [0u64, 1, 2, 3, xs(&mut x), xs(&mut x), u64::MAX, 0x1B, 1 << 63];
        let hv = |v: &[u8]| { let mut h = H::new(); h.b(v); h.0 };
        let mut d = base.clone(); (t.xor_into)(&mut d, &src); println!("kern xor_into {len} 0 {}", hv(&d));
        let mut d = base.clone(); (t.mul_x_xor_into)(&mut d, &src); println!("kern mul_x_xor_into {len} 0 {}", hv(&d));
        let mut d = base.clone(); (t.xtime_xor)(&mut d, &src); println!("kern xtime_xor {len} 0 {}", hv(&d));
        for c in cs {
            let mut d = base.clone(); (t.muladd)(&mut d, &src, c); println!("kern muladd {len} {c} {}", hv(&d));
            let mut d = base.clone(); (t.mul_in_place)(&mut d, c); println!("kern mul_in_place {len} {c} {}", hv(&d));
        }
        let srcs: Vec<Vec<u8>> = (0..5).map(|_| rb(&mut x, len)).collect();
        for ns in 1..=5usize {
            for acc in [false, true] {
                let refs: Vec<&[u8]> = srcs[..ns].iter().map(|v| v.as_slice()).collect();
                let mut d = base.clone(); (t.xor_many)(&mut d, &refs, acc);
                println!("kern xor_many{} {len} {ns} {}", acc as u32, hv(&d));
            }
        }
    }
    // fr
    let mut fr4 = fr::Fr4::default();
    for sb in [64usize, 128, 576, 1024] {
        for nins in [0usize, 1, 3, 4, 5, 23, 24, 25, 64, 65, 100, 130] {
            for nout in [1usize, 7, 64, 100, 128] {
                let seed = xs(&mut x);
                let mut y = seed;
                let ins: Vec<Vec<u8>> = (0..nins).map(|_| rb(&mut y, sb)).collect();
                let om: u128 = if nout == 128 { !0 } else { (1u128 << nout) - 1 };
                let masks: Vec<u128> = (0..nins).map(|_| {
                    let a = xs(&mut y) as u128 | (xs(&mut y) as u128) << 64;
                    let b = xs(&mut y) as u128 | (xs(&mut y) as u128) << 64;
                    if xs(&mut y) % 5 == 0 { 0 } else { a & b & om }
                }).collect();
                let zm = (xs(&mut y) as u128 | (xs(&mut y) as u128) << 64) & om;
                let mut outs = rb(&mut y, nout * sb);
                let refs: Vec<&[u8]> = ins.iter().map(|v| v.as_slice()).collect();
                fr::apply(t, sb, &mut outs, &refs, &masks, zm, &mut fr4);
                let mut h = H::new(); h.b(&outs);
                println!("fr {sb} {nins} {nout} {seed} {}", h.0);
            }
        }
    }
}
