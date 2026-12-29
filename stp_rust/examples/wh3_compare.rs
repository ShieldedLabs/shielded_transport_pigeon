//! Wirehair V3 (PQ profile) comparison numbers, to run on two builds of STP (e.g. before and after an upstream
//! update): decode failure rate vs overhead, and encode/decode speed.
//!
//!   cargo run --release --example wh3_compare -- fail [K,K,..] [trials-scale]
//!   cargo run --release --example wh3_compare -- speed [K,K,..] [S,S,..]
//!
//! fail: per trial, packets ids 0,1,2,.. are each lost with probability 1/2 (WH3_LOSS=percent; WH3_REPAIRS_ONLY=1
//! also drops every systematic packet) and the survivors are pushed in order until `Decoded`; the trial records how many it took beyond K.
//! Printed: P(not decoded with K+0), K+1, K+2 received, with a 95% Wilson upper bound when zero failures.
//! The PQ code is fixed per K (K-only keys, fixed seed), so trials differ only in the loss pattern; S = 64.
//!
//! speed: single thread. Encoder::new (systematic solve) and emitting K/4 repairs; decode of a 10% loss pattern
//! (lost systematic packets replaced by repairs) including recover_into. MB/s are of message bytes.
use shielded_transport_pigeon::wirehair3::{DecodeStatus, Decoder, Descriptor, Encoder};
use std::time::Instant;

struct Xs(u64);
impl Xs {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn trials_for(k: u32, scale: f64) -> u32 {
    let t = match k {
        0..=128 => 20000,
        129..=1000 => 4000,
        1001..=10000 => 600,
        _ => 120,
    };
    ((t as f64 * scale) as u32).max(10)
}

fn fail(ks: &[u32], scale: f64) {
    println!("K trials P(fail@K+0) P(fail@K+1) P(fail@K+2) mean_extra max_extra beyond16 secs");
    for &k in ks {
        let s = 64u32;
        let len = k as u64 * s as u64;
        let desc = Descriptor::new_pq(len, s).unwrap();
        let mut rng = Xs(0x9E37_79B9_7F4A_7C15 ^ k as u64);
        let msg: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let enc = Encoder::new(desc, &msg).unwrap();
        let trials = trials_for(k, scale);
        let mut hist = [0u64; 18]; // extra 0..16, 17 = beyond
        let t0 = Instant::now();
        let mut buf = vec![0u8; s as usize];
        let mut dec_prev: Option<Decoder> = None;
        let loss_pct: u64 = std::env::var("WH3_LOSS").ok().and_then(|v| v.parse().ok()).unwrap_or(50);
        let repairs_only = std::env::var("WH3_REPAIRS_ONLY").is_ok();
        for t in 0..trials {
            let mut lr = Xs((t as u64 + 1).wrapping_mul(0xD1B5_4A32_D192_ED03) ^ ((k as u64) << 32) | 1);
            let mut dec = match dec_prev.take() {
                Some(p) => Decoder::new_reusing(desc, 16, p).unwrap(),
                None => Decoder::new(desc, 16).unwrap(),
            };
            let mut pushed = 0u32;
            let mut id = 0u32;
            let extra = loop {
                if (lr.next() % 100) < loss_pct || (repairs_only && id < k) {
                    id += 1;
                    continue;
                }
                let n = enc.emit_packet_into(id, &mut buf).unwrap();
                id += 1;
                pushed += 1;
                match dec.push_packet(id - 1, &buf[..n]) {
                    Ok(DecodeStatus::Decoded) => break (pushed - k) as usize,
                    Ok(DecodeStatus::NeedMore) => {}
                    Err(_) => break 17,
                }
                if pushed >= k + 17 {
                    break 17;
                }
            };
            hist[extra.min(17)] += 1;
            dec_prev = Some(dec);
        }
        let secs = t0.elapsed().as_secs_f64();
        let n = trials as f64;
        let p = |e: usize| {
            let f: u64 = hist[e + 1..].iter().sum();
            if f == 0 { format!("0(<{:.2e})", 3.0 / n) } else { format!("{:.2e}", f as f64 / n) }
        };
        let mean: f64 = hist[..17].iter().enumerate().map(|(e, &c)| e as f64 * c as f64).sum::<f64>() / n;
        let max = hist.iter().rposition(|&c| c > 0).unwrap_or(0);
        println!("{k} {trials} {} {} {} {mean:.4} {max} {} {secs:.1}", p(0), p(1), p(2), hist[17]);
    }
}

fn speed(ks: &[u32], ss: &[u32]) {
    println!("K S enc_new_ms enc_MB/s repair_emit_MB/s dec_ms dec_MB/s reps");
    for &s in ss {
        for &k in ks {
            let len = k as u64 * s as u64;
            let desc = Descriptor::new_pq(len, s).unwrap();
            let mut rng = Xs(0x1234_5678_9ABC_DEF1 ^ k as u64);
            let msg: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            let reps = ((1_000_000_000u64 / len.max(1)) as u32).clamp(9, 4000);
            // encode
            let mut enc_t = Vec::new();
            for _ in 0..reps {
                let t = Instant::now();
                let e = Encoder::new(desc, &msg).unwrap();
                enc_t.push(t.elapsed().as_secs_f64());
                std::hint::black_box(&e);
            }
            let enc = Encoder::new(desc, &msg).unwrap();
            let nrep = (k / 4).max(1);
            let mut buf = vec![0u8; s as usize];
            let t = Instant::now();
            let mut rr = 0u32;
            while t.elapsed().as_secs_f64() < 0.3 || rr < nrep {
                for i in 0..nrep {
                    enc.emit_packet_into(k + i, &mut buf).unwrap();
                }
                rr += nrep;
            }
            let emit_mbs = rr as f64 * s as f64 / t.elapsed().as_secs_f64() / 1e6;
            // decode: 10% systematic loss, repairs fill in
            let mut lr = Xs(0xABCD_EF01_2345_6789 ^ k as u64);
            let mut ids: Vec<u32> = (0..k).filter(|_| !lr.next().is_multiple_of(10)).collect();
            let lost = k - ids.len() as u32;
            ids.extend(k..k + lost + 20);
            let pk: Vec<(u32, Vec<u8>)> = ids
                .iter()
                .map(|&i| {
                    let n = enc.emit_packet_into(i, &mut buf).unwrap();
                    (i, buf[..n].to_vec())
                })
                .collect();
            let mut out = vec![0u8; len as usize];
            let mut dec_t = Vec::new();
            for _ in 0..reps {
                let t = Instant::now();
                let mut d = Decoder::new(desc, 16).unwrap();
                for (i, p) in &pk {
                    if d.push_packet(*i, p).unwrap() == DecodeStatus::Decoded {
                        break;
                    }
                }
                d.recover_into(&mut out).unwrap();
                dec_t.push(t.elapsed().as_secs_f64());
            }
            assert!(out == msg);
            let med = |v: &mut Vec<f64>| {
                v.sort_by(|a, b| a.partial_cmp(b).unwrap());
                v[v.len() / 2]
            };
            let (e, d) = (med(&mut enc_t), med(&mut dec_t));
            println!(
                "{k} {s} {:.3} {:.0} {:.0} {:.3} {:.0} {reps}",
                e * 1e3,
                len as f64 / e / 1e6,
                emit_mbs,
                d * 1e3,
                len as f64 / d / 1e6
            );
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let list = |i: usize, def: &str| -> Vec<u32> { a.get(i).map_or(def, |s| s.as_str()).split(',').map(|x| x.parse().unwrap()).collect() };
    match a.first().map(String::as_str) {
        Some("fail") => fail(&list(1, "2,16,128,1000,10000,60000"), a.get(2).map_or(1.0, |s| s.parse().unwrap())),
        Some("speed") => speed(&list(1, "2,16,128,1000,10000,60000"), &list(2, "576,1408")),
        _ => eprintln!("usage: wh3_compare fail [Ks] [scale] | speed [Ks] [Ss]"),
    }
}
