//! PQ profile: WHV3K001 (keys from K and the seed alone) with the seed fixed per K.

use super::*;

fn upstream_msg(k: u32, s: u32, seed: u32, len: usize) -> Vec<u8> {
    let mut st = (k as u64 * 1000003 + s as u64 * 7 + seed as u64) | 1;
    (0..len)
        .map(|_| {
            st ^= st << 13;
            st ^= st >> 7;
            st ^= st << 17;
            st as u8
        })
        .collect()
}

fn fnv(b: &[u8]) -> u64 {
    b.iter().fold(1469598103934665603u64, |h, &x| (h ^ x as u64).wrapping_mul(1099511628211))
}

/// Byte-for-byte against upstream catid/wirehair 431f9c4 (WHV3K001, seed 0).
#[test]
fn pq_matches_patched_upstream() {
    let data = include_str!("../../tests/data/wirehair3/pq_vectors.txt");
    let mut cur: Option<((u32, u32, usize), Vec<u8>)> = None;
    let mut checked = 0;
    let mut enc_cache: Option<((u32, u32, usize), Descriptor)> = None;
    for line in data.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (k, s, len): (u32, u32, usize) = (f[0].parse().unwrap(), f[1].parse().unwrap(), f[2].parse().unwrap());
        let id: u32 = f[3].parse().unwrap();
        let want = u64::from_str_radix(f[4], 16).unwrap();
        if cur.as_ref().map(|c| c.0) != Some((k, s, len)) {
            cur = Some(((k, s, len), upstream_msg(k, s, PQ_SEED, len)));
            let d = Descriptor::new_pq(len as u64, s).unwrap();
            assert_eq!(d.block_count(), k);
            assert_eq!(d.seed(), pq_seed(k));
            enc_cache = Some(((k, s, len), d));
        }
        let m = &cur.as_ref().unwrap().1;
        let desc = enc_cache.as_ref().unwrap().1;
        let enc = Encoder::new(desc, m).unwrap();
        let mut buf = vec![0u8; s as usize];
        let n = enc.emit_packet_into(id, &mut buf).unwrap();
        assert_eq!(fnv(&buf[..n]), want, "K={k} S={s} len={len} id={id}");
        checked += 1;
    }
    assert!(checked >= 80);
}

/// The PQ code graph depends on K only.
#[test]
fn pq_graph_independent_of_length_and_block_size() {
    for k in [2u32, 33, 700] {
        let a = build_graph(&Descriptor::new_pq(k as u64 * 64, 64).unwrap()).unwrap();
        let b = build_graph(&Descriptor::new_pq(k as u64 * 1408 - 1000, 1408).unwrap()).unwrap();
        assert_eq!(a.keys, b.keys);
        assert!(a.pre.cols == b.pre.cols && a.pre.offsets == b.pre.offsets);
        let d = Descriptor::new_pq(k as u64 * 1408 - 1000, 1408).unwrap();
        assert_eq!(Descriptor::validate(&d.serialize()).unwrap(), d);
    }
}

/// One PQ plan per K encodes any length and block size bit-identically.
#[test]
fn pq_plan_reused_across_sizes() {
    for k in [5u32, 40, 900] {
        let plan = EncoderPlan::new(Descriptor::new_pq(k as u64 * 64, 64).unwrap()).unwrap();
        for (s, cut) in [(64u32, 3u64), (640, 100), (1216, 1)] {
            let desc = Descriptor::new_pq(k as u64 * s as u64 - cut, s).unwrap();
            let m = upstream_msg(k, s, 1, desc.message_bytes() as usize);
            let a = Encoder::new(desc, &m).unwrap();
            let b = Encoder::with_pq_plan(&plan, desc, &m).unwrap();
            let (mut x, mut y) = (vec![0u8; s as usize], vec![0u8; s as usize]);
            for id in [0, k - 1, k, k + 9, 77_777] {
                let n = a.emit_packet_into(id, &mut x).unwrap();
                assert_eq!(b.emit_packet_into(id, &mut y).unwrap(), n);
                assert_eq!(x[..n], y[..n], "K={k} S={s} id={id}");
            }
        }
    }
}

/// Offline sweep: for every K, the PQ precode/tags build and the systematic
/// encoder solve (ids 0..K) succeed with the fixed seed. Prints failures
/// (candidates for `PQ_SEED_EXCEPTIONS`). WH3_SWEEP=lo..hi narrows it.
#[test]
#[ignore]
fn pq_sweep() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let (lo, hi) = std::env::var("WH3_SWEEP")
        .ok()
        .and_then(|v| v.split_once("..").map(|(a, b)| (a.parse().unwrap(), b.parse().unwrap())))
        .unwrap_or((MIN_BLOCKS, MAX_BLOCKS));
    let next = AtomicU32::new(lo);
    let fails = std::sync::Mutex::new(Vec::new());
    let maxu = std::sync::Mutex::new((0usize, 0u32, 0u32));
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let t0 = std::time::Instant::now();
    std::thread::scope(|sc| {
        for _ in 0..threads {
            sc.spawn(|| {
                let mut ws = Workspace::default();
                loop {
                    // Large K first is better for balance; simple counter is fine.
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    if k > hi {
                        break;
                    }
                    let desc = Descriptor::new_pq(k as u64 * 64, 64).unwrap();
                    let r = match build_graph(&desc) {
                        Err(_) => Err("precode/tags"),
                        Ok(g) => {
                            let ids: Vec<u32> = (0..k).collect();
                            let r = solver::plan(&g, &ids, &mut ws);
                            let u = ws.last_inactive;
                            let mut m = maxu.lock().unwrap();
                            if u > m.0 {
                                *m = (u, k, g.pm.default_ucap);
                            }
                            match r {
                                Ok(()) => Ok(()),
                                Err(solver::SolveError::TooManyInactive) => Err("u > ucap"),
                                Err(solver::SolveError::RankDeficient) => Err("rank deficient"),
                                Err(solver::SolveError::BadSeed) => Err("support sampler"),
                            }
                        }
                    };
                    if let Err(e) = r {
                        fails.lock().unwrap().push((k, e));
                    }
                }
            });
        }
    });
    let mut f = fails.into_inner().unwrap();
    f.sort();
    println!("PQ sweep K={lo}..={hi}, seed {PQ_SEED}: {} failures in {:.1} s; max u {:?} (u, K, ucap)", f.len(), t0.elapsed().as_secs_f64(), maxu.into_inner().unwrap());
    for (k, e) in &f {
        println!("  FAIL K={k}: {e}");
    }
}
