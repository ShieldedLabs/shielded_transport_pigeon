//! Resumable encoder setup and caller-driven strip parallelism.

use super::*;
use crate::wirehair::EncodeBudget;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

fn msg(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// `f(0..n)` on `threads` scoped threads pulling indices from a counter.
fn scoped(threads: usize) -> impl Fn(usize, &(dyn Fn(usize) + Sync)) + Sync {
    move |n, f| {
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    f(i);
                });
            }
        });
    }
}

fn same_output(a: &Encoder, b: &Encoder, k: u32) {
    let sb = a.descriptor().block_bytes as usize;
    let (mut x, mut y) = (vec![0u8; sb], vec![0u8; sb]);
    for id in (0..k + 40).step_by(7) {
        let n = a.emit_packet_into(id, &mut x).unwrap();
        assert_eq!(b.emit_packet_into(id, &mut y).unwrap(), n);
        assert_eq!(x[..n], y[..n], "id {id}");
    }
    assert!(a.d.blocks == b.d.blocks);
}

#[test]
fn job_matches_blocking_encoder() {
    for &(k, s) in &[(2u32, 1216u32), (40, 1216), (300, 64), (1748, 1216), (5000, 192), (20000, 64)] {
        let m = msg((k * s) as usize - 3, k as u64);
        let desc = Descriptor::new(m.len() as u64, s, 5).unwrap();
        let reference = Encoder::new(desc, &m).unwrap();
        let mut job = EncoderJob::new(desc, &m).unwrap();
        let mut calls = 0;
        while job.run(&mut EncodeBudget::steps(1)) == JobPoll::Pending {
            calls += 1;
        }
        assert_eq!(job.poll(), JobPoll::Ready);
        let enc = job.into_encoder().unwrap();
        same_output(&reference, &enc, k);
        let plan = EncoderPlan::new(desc).unwrap();
        let mut job = EncoderJob::with_plan(&plan, &m).unwrap();
        while job.run(&mut EncodeBudget::steps(3)) == JobPoll::Pending {}
        same_output(&reference, &job.into_encoder().unwrap(), k);
        assert!(calls >= 1);
    }
}

/// The sliced plan (one bounded step at a time) gives the blocking plan's tape.
#[test]
fn plan_job_matches_blocking_plan() {
    for desc in [
        Descriptor::new(1748 * 1216 - 5, 1216, 2).unwrap(),
        Descriptor::new(30000 * 64, 64, 11).unwrap(),
        Descriptor::new_pq(3000 * 1408 - 77, 1408).unwrap(),
        Descriptor::new_pq(40 * 1408, 1408).unwrap(),
    ] {
        let reference = EncoderPlan::new(desc).unwrap();
        let mut job = EncoderPlanJob::new(desc).unwrap();
        let mut steps = 0;
        let plan = loop {
            steps += 1;
            if let Some(r) = job.step() {
                break r.unwrap();
            }
        };
        assert!(job.step().is_some());
        assert!(plan.coef == reference.coef);
        assert_eq!(plan.tape.is_some(), reference.tape.is_some());
        if let (Some(a), Some(b)) = (&plan.tape, &reference.tape) {
            assert!(**a == **b, "tape differs for K={}", desc.block_count);
            assert!(steps > 1);
        }
    }
}

#[test]
fn four_threads_bit_exact() {
    let par = scoped(4);
    for &(k, s) in &[(300u32, 1216u32), (1748, 1216), (4000, 640)] {
        let m = msg((k * s) as usize - 11, 3 * k as u64);
        let desc = Descriptor::new(m.len() as u64, s, 9).unwrap();
        let reference = Encoder::new(desc, &m).unwrap();
        let enc = Encoder::new_parallel(desc, &m, &par).unwrap();
        same_output(&reference, &enc, k);
        // Decoder: lose a few systematic blocks, repair them, parallel solve.
        let sb = s as usize;
        let mut dec = Decoder::new(desc, 0).unwrap();
        let mut buf = vec![0u8; sb];
        let mut st = DecodeStatus::NeedMore;
        for id in (0..k).filter(|i| i % 97 != 5).chain(k..k + 60) {
            let n = enc.emit_packet_into(id, &mut buf).unwrap();
            st = dec.push_packet_parallel(id, &buf[..n], &par).unwrap();
            if st == DecodeStatus::Decoded {
                break;
            }
        }
        assert_eq!(st, DecodeStatus::Decoded);
        let mut out = vec![0u8; m.len()];
        dec.recover_into(&mut out).unwrap();
        assert!(out == m);
    }
}

/// Slice times of the resumable setup and 4-thread speedup at large K.
#[test]
#[ignore]
fn jobs_report() {
    let s: u32 = std::env::var("WH3_BENCH_S").ok().and_then(|v| v.parse().ok()).unwrap_or(1216);
    for k in std::env::var("WH3_BENCH_K").unwrap_or("60000".into()).split(',').map(|x| x.parse::<u32>().unwrap()) {
        let m = msg((k * s) as usize, 7);
        let desc = Descriptor::new(m.len() as u64, s, 5).unwrap();
        let t = Instant::now();
        let plan = EncoderPlan::new(desc).unwrap();
        let tplan = t.elapsed();
        let mut times = Vec::new();
        let t0 = Instant::now();
        let mut job = EncoderJob::with_plan(&plan, &m).unwrap();
        loop {
            let t = Instant::now();
            let r = job.run(&mut EncodeBudget::steps(1));
            times.push(t.elapsed().as_secs_f64() * 1e6);
            if r != JobPoll::Pending {
                break;
            }
        }
        let total = t0.elapsed().as_secs_f64() * 1e3;
        let mut full = Vec::new();
        let t1 = Instant::now();
        let mut job = EncoderJob::new(desc, &m).unwrap();
        loop {
            let t = Instant::now();
            let r = job.run(&mut EncodeBudget::steps(1));
            full.push(t.elapsed().as_secs_f64() * 1e6);
            if r != JobPoll::Pending {
                break;
            }
        }
        let ftotal = t1.elapsed().as_secs_f64() * 1e3;
        // Per-phase maximum plan step.
        let mut pj = EncoderPlanJob::new(desc).unwrap();
        let mut per: std::collections::BTreeMap<u8, (usize, f64)> = Default::default();
        loop {
            let ph = pj.phase();
            let t = Instant::now();
            let r = pj.step();
            let us = t.elapsed().as_secs_f64() * 1e6;
            let e = per.entry(ph).or_insert((0, 0.0));
            e.0 += 1;
            e.1 = e.1.max(us);
            if r.is_some() {
                break;
            }
        }
        println!("  plan steps by phase (phase: count/max us): {:?}", per.iter().map(|(k, v)| format!("{k}:{}/{:.0}", v.0, v.1)).collect::<Vec<_>>().join(" "));
        full.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let q = |v: &Vec<f64>, x: f64| v[((v.len() - 1) as f64 * x) as usize];
        println!(
            "K={k} S={s}: full EncoderJob::new {} steps, total {ftotal:.2} ms, step us p50 {:.0} p99 {:.0} max {:.0}",
            full.len(),
            q(&full, 0.5),
            q(&full, 0.99),
            q(&full, 1.0)
        );
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p = |q: f64| times[((times.len() - 1) as f64 * q) as usize];
        println!(
            "K={k} S={s}: plan {:.2} ms; job with plan {} steps, total {total:.2} ms, step us p50 {:.0} p99 {:.0} max {:.0}",
            tplan.as_secs_f64() * 1e3,
            times.len(),
            p(0.5),
            p(0.99),
            p(1.0)
        );
        let par = scoped(4);
        let mut best1 = f64::MAX;
        let mut best4 = f64::MAX;
        for _ in 0..3 {
            let t = Instant::now();
            let _e = Encoder::with_plan(&plan, &m).unwrap();
            best1 = best1.min(t.elapsed().as_secs_f64() * 1e3);
            let t = Instant::now();
            let _e = Encoder::with_plan_parallel(&plan, &m, &par).unwrap();
            best4 = best4.min(t.elapsed().as_secs_f64() * 1e3);
        }
        // Decoder: one loss.
        let enc = Encoder::with_plan(&plan, &m).unwrap();
        let sb = s as usize;
        let mut pk = vec![0u8; sb];
        let pkts: Vec<(u32, Vec<u8>)> = (1..=k)
            .map(|id| {
                let n = enc.emit_packet_into(id, &mut pk).unwrap();
                (id, pk[..n].to_vec())
            })
            .collect();
        let mut dbest = [f64::MAX; 2];
        for _ in 0..3 {
            for (i, threads) in [1usize, 4].iter().enumerate() {
                let par = scoped(*threads);
                let mut dec = Decoder::new(desc, 0).unwrap();
                for (id, p) in &pkts[..pkts.len() - 1] {
                    dec.push_packet(*id, p).unwrap();
                }
                let (id, p) = pkts.last().unwrap();
                let t = Instant::now();
                assert_eq!(dec.push_packet_parallel(*id, p, &par).unwrap(), DecodeStatus::Decoded);
                dbest[i] = dbest[i].min(t.elapsed().as_secs_f64() * 1e3);
            }
        }
        println!(
            "  encoder data (with plan): 1 thread {best1:.2} ms, 4 threads {best4:.2} ms ({:.2}x); decode solve 1T {:.2} ms, 4T {:.2} ms ({:.2}x)",
            best1 / best4,
            dbest[0],
            dbest[1],
            dbest[0] / dbest[1]
        );
    }
}
