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

/// Packets for a pocket of `lost` consecutive systematic blocks starting at `at`,
/// made up by `lost + extra` repairs: systematic first, then repairs.
fn pocket_packets(enc: &Encoder, k: u32, at: u32, lost: u32, extra: u32) -> Vec<(u32, Vec<u8>)> {
    let desc = enc.descriptor();
    let mut out = Vec::new();
    let mut buf = vec![0u8; desc.block_bytes as usize];
    for id in (0..k).filter(|i| *i < at || *i >= at + lost).chain(k..k + lost + extra) {
        let n = enc.emit_packet_into(id, &mut buf).unwrap();
        out.push((id, buf[..n].to_vec()));
    }
    out
}

/// Up to 64 rows are solved on coefficient vectors only while few blocks are missing:
/// combining many missing blocks from the rows costs more than a solve on data.
#[test]
fn decoder_small_k_many_missing_solves_on_data() {
    for (k, lost, sym) in [(64u32, 1u32, true), (64, 11, true), (64, 12, false), (64, 64, false), (48, 19, true), (48, 21, false), (32, 32, true), (16, 16, true)] {
        let desc = Descriptor::new_pq(k as u64 * 1408 - 3, 1408).unwrap();
        let m = msg(desc.message_bytes as usize, k as u64 * 131 + lost as u64);
        let enc = Encoder::new(desc, &m).unwrap();
        let pk = pocket_packets(&enc, k, 0, lost, 3);
        let mut c = Decoder::new(desc, 8).unwrap();
        for (id, p) in &pk {
            if c.push_packet(*id, p).unwrap() == DecodeStatus::Decoded {
                break;
            }
        }
        assert_eq!(c.sym_lanes != 0, sym, "K={k} lost={lost}");
        let mut rc = vec![0u8; m.len()];
        c.recover_into(&mut rc).unwrap();
        assert!(rc == m, "K={k} lost={lost}");
        // Deferred, one step at a time.
        let mut d = Decoder::new_deferred(desc, 8).unwrap();
        let mut st = DecodeStatus::NeedMore;
        for (id, p) in &pk {
            d.push_packet_deferred(*id, p).unwrap();
            while d.solve_pending() {
                st = d.run_solve(&mut EncodeBudget::steps(1)).unwrap();
            }
            if st == DecodeStatus::Decoded {
                break;
            }
        }
        assert_eq!(d.sym_lanes != 0, sym, "deferred K={k} lost={lost}");
        rc.fill(0);
        d.recover_into(&mut rc).unwrap();
        assert!(rc == m, "deferred K={k} lost={lost}");
        // With the encoder's plan offered (symbolic itself up to 32 blocks): the same.
        let plan = EncoderPlan::new(desc).unwrap();
        for (in_place, steps) in [(true, 0), (false, 0), (true, 1), (false, 1)] {
            let (d, out) = decode_with_plan(desc, &plan, &pk, in_place, steps);
            assert!(out == m, "with plan K={k} lost={lost} in_place={in_place} steps={steps}");
            // (One step per packet: more than K rows are in before the solve starts.)
            if steps == 0 {
                assert_eq!(d.sym_lanes != 0, sym, "with plan K={k} lost={lost} in_place={in_place}");
            }
        }
    }
}

/// The resumable solve (one bounded step per call, packets pushed while it runs)
/// recovers exactly what the blocking solve does.
#[test]
fn decoder_solve_job_matches_blocking() {
    for (desc, at, lost) in [
        (Descriptor::new(1748 * 1216 - 5, 1216, 2).unwrap(), 100, 40),
        (Descriptor::new_pq(3000 * 1408 - 77, 1408).unwrap(), 2900, 100),
        (Descriptor::new_pq(400 * 1408 - 77, 1408).unwrap(), 0, 30),
        (Descriptor::new_pq(40 * 1408, 1408).unwrap(), 5, 5),
        (Descriptor::new_pq(41000 * 576 - 9, 576).unwrap(), 20000, 300),
    ] {
        let k = desc.block_count;
        let m = msg(desc.message_bytes as usize, k as u64);
        let enc = Encoder::new(desc, &m).unwrap();
        let pk = pocket_packets(&enc, k, at, lost, 3);
        let mut a = Decoder::new(desc, 8).unwrap();
        let mut done_a = false;
        for (id, p) in &pk {
            if a.push_packet(*id, p).unwrap() == DecodeStatus::Decoded {
                done_a = true;
                break;
            }
        }
        assert!(done_a);
        let mut ra = vec![0u8; m.len()];
        a.recover_into(&mut ra).unwrap();
        assert!(ra == m);
        // Interleave: each packet push is followed by one bounded step.
        let mut b = Decoder::new_deferred(desc, 8).unwrap();
        let mut it = pk.iter();
        let mut steps = 0u64;
        loop {
            if let Some((id, p)) = it.next() {
                b.push_packet_deferred(*id, p).unwrap();
            }
            steps += 1;
            if b.run_solve(&mut EncodeBudget::steps(1)).unwrap() == DecodeStatus::Decoded {
                break;
            }
            assert!(steps < 10_000_000);
        }
        assert!(!b.solve_pending());
        let mut rb = vec![0u8; m.len()];
        b.recover_into(&mut rb).unwrap();
        assert!(rb == m, "K={k}");
        let sb = desc.block_bytes as usize;
        let mut blk = vec![0u8; sb];
        for id in [at, k - 1, 0] {
            let len = desc.packet_bytes(id) as usize;
            b.recover_block(id, &mut blk[..len]).unwrap();
            assert!(blk[..len] == m[id as usize * sb..id as usize * sb + len]);
        }
        // A consistent duplicate after decoding is accepted.
        assert_eq!(b.push_packet_deferred(pk[0].0, &pk[0].1).unwrap(), DecodeStatus::Decoded);
    }
}

/// In-place decoding: systematic blocks stay in the caller's message buffer, repairs are
/// copied, and the solve writes every other block to its home offset. Covers few losses
/// (outputs straight from pass 1), many losses and all-repair (pass 2), a lost and a
/// received short final block, the symbolic sizes, and systematic packets that were
/// copied instead of registered in place.
#[test]
fn decoder_in_place_matches_message() {
    for (desc, at, lost, direct) in [
        (Descriptor::new(1748 * 1216 - 5, 1216, 2).unwrap(), 100, 40, Some(true)),
        (Descriptor::new(1748 * 1216 - 5, 1216, 2).unwrap(), 0, 1748, Some(false)),
        (Descriptor::new(1748 * 1216, 1216, 2).unwrap(), 1740, 8, Some(true)),
        (Descriptor::new_pq(3000 * 1408 - 77, 1408).unwrap(), 2900, 100, Some(true)),
        (Descriptor::new_pq(400 * 1408 - 77, 1408).unwrap(), 0, 30, None),
        (Descriptor::new_pq(400 * 1408 - 77, 1408).unwrap(), 100, 300, Some(false)),
        (Descriptor::new_pq(40 * 1408, 1408).unwrap(), 5, 5, None),
        (Descriptor::new_pq(40 * 1408 - 1000, 1408).unwrap(), 30, 10, None),
        (Descriptor::new_pq(2 * 1408 - 1, 1408).unwrap(), 1, 1, None),
        // Small K with many blocks missing: solved on data, not on coefficient vectors.
        (Descriptor::new_pq(64 * 1408, 1408).unwrap(), 0, 64, None),
        (Descriptor::new_pq(64 * 1408 - 100, 1408).unwrap(), 20, 30, None),
        (Descriptor::new_pq(48 * 1408 - 7, 1408).unwrap(), 10, 21, None),
        (Descriptor::new_pq(41000 * 576 - 9, 576).unwrap(), 20000, 300, Some(true)),
    ] {
        let k = desc.block_count;
        let sb = desc.block_bytes as usize;
        let m = msg(desc.message_bytes as usize, k as u64 + lost as u64);
        let enc = Encoder::new(desc, &m).unwrap();
        let pk = pocket_packets(&enc, k, at, lost, 3);
        // The classic path recovers the same blocks (it shares the solve).
        let mut c = Decoder::new(desc, 8).unwrap();
        for (id, p) in &pk {
            if c.push_packet(*id, p).unwrap() == DecodeStatus::Decoded {
                break;
            }
        }
        let mut rc = vec![0u8; m.len()];
        c.recover_into(&mut rc).unwrap();
        assert!(rc == m, "classic K={k} lost={lost}");
        if let Some(direct) = direct {
            assert_eq!(c.ws.tape.nout != 0, direct, "K={k} lost={lost}");
        }
        let mut blk = vec![0u8; sb];
        for id in [at, k - 1, 0] {
            let len = desc.packet_bytes(id) as usize;
            c.recover_block(id, &mut blk[..len]).unwrap();
            assert!(blk[..len] == m[id as usize * sb..id as usize * sb + len]);
            let mut bad = blk[..len].to_vec();
            assert_eq!(c.push_packet(id, &bad).unwrap(), DecodeStatus::Decoded);
            bad[0] ^= 1;
            assert_eq!(c.push_packet(id, &bad), Err(Error::DuplicateConflict));
        }
        for mode in 0..3 {
            // Garbage where blocks are missing: the solve must overwrite all of it.
            let mut buf = vec![0xA5u8; m.len()];
            let mut d = Decoder::new_deferred(desc, 8).unwrap();
            let mut done = false;
            let mut steps = 0u64;
            for (id, p) in &pk {
                let copied = *id >= k || (mode == 2 && id % 3 == 0);
                if copied {
                    d.push_packet_deferred(*id, p).unwrap();
                } else {
                    let home = *id as usize * sb;
                    buf[home..home + p.len()].copy_from_slice(p);
                    assert_eq!(d.push_in_place(*id).unwrap(), DecodeStatus::NeedMore);
                    // A second registration is ignored.
                    assert_eq!(d.push_in_place(*id).unwrap(), DecodeStatus::NeedMore);
                }
                let st = if mode == 1 {
                    d.solve_in_place(&mut buf).unwrap()
                } else {
                    steps += 1;
                    d.run_solve_in_place(&mut buf, &mut EncodeBudget::steps(1)).unwrap()
                };
                if st == DecodeStatus::Decoded {
                    done = true;
                    break;
                }
            }
            while !done {
                steps += 1;
                assert!(steps < 10_000_000);
                done = d.run_solve_in_place(&mut buf, &mut EncodeBudget::steps(1)).unwrap() == DecodeStatus::Decoded;
                assert!(done || d.solve_pending(), "K={k} lost={lost} mode={mode}");
            }
            assert!(buf == m, "in place K={k} lost={lost} mode={mode}");
            assert!(d.is_decoded() && !d.solve_pending());
            // The decoder holds no decoded data of its own.
            assert_eq!(d.recover_into(&mut vec![0u8; m.len()]), Err(Error::NotReady));
            assert_eq!(d.recover_block(0, &mut blk), Err(Error::NotReady));
            assert_eq!(d.push_in_place(0).unwrap(), DecodeStatus::Decoded);
            assert_eq!(d.push_packet_deferred(pk[0].0, &pk[0].1).unwrap(), DecodeStatus::Decoded);
        }
        // Without the buffer an in-place decoder cannot solve.
        let mut d = Decoder::new(desc, 8).unwrap();
        d.push_in_place(0).unwrap();
        assert_eq!(d.run_solve(&mut EncodeBudget::unlimited()), Err(Error::InvalidInput));
        assert_eq!(d.push_in_place(k), Err(Error::InvalidInput));
        assert_eq!(d.solve_in_place(&mut vec![0u8; m.len() + 1]), Err(Error::InvalidSize));
    }
}

/// A systematic block that was missing arrives while the in-place solve runs: the
/// caller stores it at home and registers it, as a transport would. The solve neither
/// needs nor disturbs it, and the buffer ends up as the message.
#[test]
fn decoder_in_place_late_systematic() {
    for (desc, at, lost) in [
        (Descriptor::new(1748 * 1216 - 5, 1216, 2).unwrap(), 100, 40),
        (Descriptor::new_pq(400 * 1408 - 77, 1408).unwrap(), 100, 300),
        (Descriptor::new_pq(3000 * 1408 - 77, 1408).unwrap(), 2990, 10),
    ] {
        let k = desc.block_count;
        let sb = desc.block_bytes as usize;
        let m = msg(desc.message_bytes as usize, k as u64 + 17);
        let enc = Encoder::new(desc, &m).unwrap();
        let pk = pocket_packets(&enc, k, at, lost, 0);
        let mut buf = vec![0x5Au8; m.len()];
        let mut d = Decoder::new_deferred(desc, 8).unwrap();
        for (id, p) in &pk {
            if *id < k {
                let home = *id as usize * sb;
                buf[home..home + p.len()].copy_from_slice(p);
                d.push_in_place(*id).unwrap();
            } else {
                d.push_packet_deferred(*id, p).unwrap();
            }
        }
        let mut late = (at..at + lost).chain([k - 1]);
        let mut steps = 0u64;
        while d.run_solve_in_place(&mut buf, &mut EncodeBudget::steps(1)).unwrap() != DecodeStatus::Decoded {
            steps += 1;
            assert!(steps < 10_000_000 && d.solve_pending(), "K={k}");
            // Every third step one of the lost blocks (and the final block again) shows up.
            if steps % 3 == 0 {
                if let Some(id) = late.next() {
                    let home = id as usize * sb;
                    let len = desc.packet_bytes(id) as usize;
                    buf[home..home + len].copy_from_slice(&m[home..home + len]);
                    // A full row pool refuses it, which a transport ignores: the solve
                    // writes that block anyway.
                    let r = d.push_in_place(id);
                    assert!(matches!(r, Ok(DecodeStatus::NeedMore) | Err(Error::PoolFull)), "K={k}: {r:?}");
                }
            }
        }
        assert!(steps > 3, "K={k}: the solve took steps");
        assert!(buf == m, "K={k}");
    }
}

/// A symbolic (coefficient-vector) in-place solve writes its output sums in bounded
/// steps: the solve is not reported done before the last one, a late systematic block
/// written home meanwhile is harmless, and stepped and blocking give the message.
#[test]
fn decoder_in_place_symbolic_steps() {
    for (k, lost) in [(40u32, 25u32), (32, 32), (16, 9)] {
        let desc = Descriptor::new_pq(k as u64 * 9152 - 77, 9152).unwrap();
        let sb = desc.block_bytes as usize;
        let m = msg(desc.message_bytes as usize, k as u64 * 7 + lost as u64);
        let enc = Encoder::new(desc, &m).unwrap();
        let pk = pocket_packets(&enc, k, 0, lost, 2);
        for blocking in [false, true] {
            let mut buf = vec![0x5Au8; m.len()];
            let mut d = Decoder::new_deferred(desc, 8).unwrap();
            for (id, p) in &pk {
                if *id < k {
                    let home = *id as usize * sb;
                    buf[home..home + p.len()].copy_from_slice(p);
                    d.push_in_place(*id).unwrap();
                } else {
                    d.push_packet_deferred(*id, p).unwrap();
                }
            }
            if blocking {
                assert_eq!(d.solve_in_place(&mut buf).unwrap(), DecodeStatus::Decoded);
            } else {
                let mut steps = 0u64;
                while d.run_solve_in_place(&mut buf, &mut EncodeBudget::steps(1)).unwrap() != DecodeStatus::Decoded {
                    steps += 1;
                    assert!(steps < 10_000 && d.solve_pending() && !d.is_decoded(), "K={k}");
                    if steps == 2 {
                        let id = lost / 2;
                        let home = id as usize * sb;
                        let len = desc.packet_bytes(id) as usize;
                        buf[home..home + len].copy_from_slice(&m[home..home + len]);
                        let r = d.push_in_place(id);
                        assert!(matches!(r, Ok(DecodeStatus::NeedMore) | Err(Error::PoolFull)), "K={k}: {r:?}");
                    }
                }
                // Coefficient solve, then at least two steps of output sums (1 MiB each).
                assert!(lost < 20 || steps >= 3, "K={k}: {steps} steps");
            }
            assert!(d.is_decoded() && !d.solve_pending(), "K={k}");
            assert!(buf == m, "K={k} blocking={blocking}");
        }
    }
}

/// Decodes `pk` with the encoder plan at hand, in place or not, `steps` budget steps per
/// packet once K rows are in (0: all at once). Returns the decoder and the message.
fn decode_with_plan(desc: Descriptor, plan: &EncoderPlan, pk: &[(u32, Vec<u8>)], in_place: bool, steps: u64) -> (Decoder, Vec<u8>) {
    let k = desc.block_count;
    let sb = desc.block_bytes as usize;
    let mut buf = vec![0xA5u8; desc.message_bytes as usize];
    let mut d = Decoder::new_deferred(desc, 8).unwrap();
    let mut done = false;
    for (id, p) in pk {
        if in_place && *id < k {
            let home = *id as usize * sb;
            buf[home..home + p.len()].copy_from_slice(p);
            d.push_in_place(*id).unwrap();
        } else {
            d.push_packet_deferred(*id, p).unwrap();
        }
        let mut b = if steps == 0 { EncodeBudget::unlimited() } else { EncodeBudget::steps(steps) };
        let r = if in_place { d.run_solve_in_place_with_plan(plan, &mut buf, &mut b) } else { d.run_solve_with_plan(plan, &mut b) };
        if r.unwrap() == DecodeStatus::Decoded {
            done = true;
            break;
        }
    }
    let mut n = 0u64;
    while !done {
        n += 1;
        assert!(n < 10_000_000 && d.solve_pending_with_plan());
        let mut b = EncodeBudget::steps(1);
        let r = if in_place { d.run_solve_in_place_with_plan(plan, &mut buf, &mut b) } else { d.run_solve_with_plan(plan, &mut b) };
        done = r.unwrap() == DecodeStatus::Decoded;
    }
    assert!(!d.solve_pending_with_plan() && !d.solve_pending());
    if !in_place {
        d.recover_into(&mut buf).unwrap();
    }
    (d, buf)
}

/// With the encoder plan at hand, a few missing blocks are solved from it (no decoder
/// plan, no precode graph): bit-exact, in place or not, stepped or at once, for every
/// impulse layout (1..4 strips, and two groups where groups are two strips wide), with
/// the short final block among the missing. More missing blocks take the decoder's own plan.
#[test]
fn decoder_solve_with_plan() {
    let std_desc = Descriptor::new(1748 * 1216 - 5, 1216, 2).unwrap();
    let cases: [(Descriptor, Option<Descriptor>, &[u32]); 4] = [
        (std_desc, None, &[1, 8, 9, 32, 33]),
        (Descriptor::new_pq(300 * 1408 - 77, 1408).unwrap(), Some(Descriptor::new_pq(300 * 64, 64).unwrap()), &[1, 2, 7, 16, 17, 31]),
        (Descriptor::new_pq(1834 * 9152 - 3000, 9152).unwrap(), Some(Descriptor::new_pq(1834 * 64, 64).unwrap()), &[3, 14, 15]),
        (Descriptor::new_pq(41000 * 64 - 9, 64).unwrap(), None, &[1, 17, 20, 32]),
    ];
    for (desc, plan_desc, losses) in cases {
        let k = desc.block_count;
        let m = msg(desc.message_bytes as usize, k as u64 + 5);
        let enc = Encoder::new(desc, &m).unwrap();
        let plan = EncoderPlan::new(plan_desc.unwrap_or(desc)).unwrap();
        for (j, &lost) in losses.iter().enumerate() {
            // The lost run ends with the final block every other time.
            let at = if j % 2 == 0 { k - lost } else { k / 3 };
            let pk = pocket_packets(&enc, k, at, lost, 2);
            for (in_place, steps) in [(true, 1), (true, 0), (false, 1), (false, 0)] {
                let (d, out) = decode_with_plan(desc, &plan, &pk, in_place, steps);
                assert!(out == m, "K={k} lost={lost} in_place={in_place} steps={steps}");
                // From the plan when that pays: the deferred graph was never built.
                let groups = tape::Layout { nslots: d.graph.pm.n as usize, strips: desc.block_bytes as usize / tape::STRIP }.groups();
                assert_eq!(d.pre_job.is_some(), plan_solve_pays(lost as usize, groups, k as usize), "K={k} lost={lost}");
                assert!(!d.plan_off);
            }
        }
    }
}

/// A plan of another code is not used, and a solve from the plan that finds its matrix
/// singular hands over to the decoder's own plan: both still decode.
#[test]
fn decoder_solve_with_plan_falls_back() {
    let desc = Descriptor::new(900 * 640 - 1, 640, 2).unwrap();
    let k = desc.block_count;
    let m = msg(desc.message_bytes as usize, 99);
    let enc = Encoder::new(desc, &m).unwrap();
    let pk = pocket_packets(&enc, k, 100, 5, 2);
    let other = EncoderPlan::new(Descriptor::new(900 * 640 - 1, 640, 3).unwrap()).unwrap();
    for in_place in [true, false] {
        let (d, out) = decode_with_plan(desc, &other, &pk, in_place, 1);
        assert!(out == m && d.pre_job.is_none() && !d.plan_off);
    }
    let plan = EncoderPlan::new(desc).unwrap();
    PLAN_SOLVE_FAIL.with(|c| c.set(true));
    for in_place in [true, false] {
        let (d, out) = decode_with_plan(desc, &plan, &pk, in_place, 1);
        assert!(out == m && d.pre_job.is_none() && d.plan_off);
    }
    PLAN_SOLVE_FAIL.with(|c| c.set(false));
    let (d, out) = decode_with_plan(desc, &plan, &pk, true, 1);
    assert!(out == m && d.pre_job.is_some() && !d.plan_off);
}

/// A rejected resumable attempt waits for a new row, then solves.
#[test]
fn decoder_solve_job_retries_after_more_rows() {
    let desc = Descriptor::new_pq(3000 * 1408, 1408).unwrap();
    let k = desc.block_count;
    let m = msg(desc.message_bytes as usize, 3);
    let enc = Encoder::new(desc, &m).unwrap();
    // Exactly K rows (often enough), then more repairs one at a time.
    let pk = pocket_packets(&enc, k, 10, 50, 6);
    let mut d = Decoder::new(desc, 8).unwrap();
    let mut i = 0;
    // A deferred graph is finished by the blocking push path too.
    let mut e = Decoder::new_deferred(desc, 8).unwrap();
    for (id, p) in &pk {
        if e.push_packet(*id, p).unwrap() == DecodeStatus::Decoded {
            break;
        }
    }
    assert!(e.is_decoded());
    while i < pk.len() {
        d.push_packet_deferred(pk[i].0, &pk[i].1).unwrap();
        i += 1;
        if d.run_solve(&mut EncodeBudget::unlimited()).unwrap() == DecodeStatus::Decoded {
            break;
        }
        assert!(!d.solve_pending());
    }
    assert!(i >= k as usize);
    let mut out2 = vec![0u8; m.len()];
    e.recover_into(&mut out2).unwrap();
    assert!(out2 == m);
    let mut out = vec![0u8; m.len()];
    d.recover_into(&mut out).unwrap();
    assert!(out == m);
}

/// Step times of the resumable decoder solve at large K (and Decoder::new).
#[test]
#[ignore]
fn decoder_solve_job_report() {
    let s: u32 = std::env::var("WH3_BENCH_S").ok().and_then(|v| v.parse().ok()).unwrap_or(576);
    for k in std::env::var("WH3_BENCH_K").unwrap_or("58000".into()).split(',').map(|x| x.parse::<u32>().unwrap()) {
        let desc = Descriptor::new_pq(k as u64 * s as u64, s).unwrap();
        let m = msg(desc.message_bytes as usize, 7);
        let enc = Encoder::new(desc, &m).unwrap();
        // WH3_LOST: lost systematic packets (default K/50).
        let lost = std::env::var("WH3_LOST").ok().and_then(|v| v.parse().ok()).unwrap_or((k / 50).max(4)).min(k);
        let at = (k / 3).min(k - lost);
        let pk = pocket_packets(&enc, k, at, lost, 4);
        let t = Instant::now();
        let mut d = Decoder::new_deferred(desc, 64).unwrap();
        let tnew = t.elapsed().as_secs_f64() * 1e6;
        let t = Instant::now();
        for (id, p) in &pk {
            d.push_packet_deferred(*id, p).unwrap();
        }
        let tpush = t.elapsed().as_secs_f64() * 1e3;
        let mut times = Vec::new();
        let t0 = Instant::now();
        loop {
            let t = Instant::now();
            let r = d.run_solve(&mut EncodeBudget::steps(1)).unwrap();
            times.push(t.elapsed().as_secs_f64() * 1e6);
            if r == DecodeStatus::Decoded {
                break;
            }
        }
        let total = t0.elapsed().as_secs_f64() * 1e3;
        let mut blk = vec![0u8; s as usize];
        let mut emax = 0f64;
        for id in at..at + lost {
            let t = Instant::now();
            d.recover_block(id, &mut blk).unwrap();
            emax = emax.max(t.elapsed().as_secs_f64() * 1e6);
        }
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p = |q: f64| times[((times.len() - 1) as f64 * q) as usize];
        println!(
            "K={k} S={s} lost={lost}: Decoder::new {tnew:.0} us, push all {tpush:.1} ms; solve {} steps total {total:.2} ms, step us p50 {:.0} p99 {:.0} max {:.0}; recover_block max {emax:.0} us",
            times.len(),
            p(0.5),
            p(0.99),
            p(1.0)
        );
        // In place: systematic blocks at home in the message buffer, missing ones written there.
        let mut buf = vec![0u8; m.len()];
        let mut d = Decoder::new_deferred(desc, 64).unwrap();
        for (id, p) in &pk {
            if *id < k {
                let home = *id as usize * s as usize;
                buf[home..home + p.len()].copy_from_slice(p);
                d.push_in_place(*id).unwrap();
            } else {
                d.push_packet_deferred(*id, p).unwrap();
            }
        }
        let mut times = Vec::new();
        let t0 = Instant::now();
        loop {
            let t = Instant::now();
            let r = d.run_solve_in_place(&mut buf, &mut EncodeBudget::steps(1)).unwrap();
            times.push(t.elapsed().as_secs_f64() * 1e6);
            if r == DecodeStatus::Decoded {
                break;
            }
        }
        let total = t0.elapsed().as_secs_f64() * 1e3;
        assert!(buf == m);
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p = |q: f64| times[((times.len() - 1) as f64 * q) as usize];
        println!("  in place: solve {} steps total {total:.2} ms, step us p50 {:.0} p99 {:.0} max {:.0}", times.len(), p(0.5), p(0.99), p(1.0));
        // In place with the encoder's plan at hand.
        let plan = EncoderPlan::new(desc).unwrap();
        buf.fill(0);
        let mut d = Decoder::new_deferred(desc, 64).unwrap();
        for (id, p) in &pk {
            if *id < k {
                let home = *id as usize * s as usize;
                buf[home..home + p.len()].copy_from_slice(p);
                d.push_in_place(*id).unwrap();
            } else {
                d.push_packet_deferred(*id, p).unwrap();
            }
        }
        let mut times = Vec::new();
        let t0 = Instant::now();
        loop {
            let t = Instant::now();
            let r = d.run_solve_in_place_with_plan(&plan, &mut buf, &mut EncodeBudget::steps(1)).unwrap();
            times.push(t.elapsed().as_secs_f64() * 1e6);
            if r == DecodeStatus::Decoded {
                break;
            }
        }
        let total = t0.elapsed().as_secs_f64() * 1e3;
        assert!(buf == m);
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p = |q: f64| times[((times.len() - 1) as f64 * q) as usize];
        println!(
            "  in place, encoder plan{} (tape {} KiB + {} KiB for this): solve {} steps total {total:.2} ms, step us p50 {:.0} p99 {:.0} max {:.0}",
            if d.pre_job.is_some() { "" } else { " (not used)" },
            plan.tape.as_ref().map_or(0, |t| t.len() * 4 / 1024),
            plan.direct.as_ref().map_or(0, |f| f.bytes() / 1024),
            times.len(),
            p(0.5),
            p(0.99),
            p(1.0)
        );
    }
}

/// Encoders and decoders built on a previous one's buffers (sizes up and
/// down, different data) give exactly what fresh ones give.
#[test]
fn reusing_matches_fresh() {
    let descs = [
        Descriptor::new(1748 * 1216 - 5, 1216, 2).unwrap(),
        Descriptor::new_pq(3000 * 1408 - 77, 1408).unwrap(),
        Descriptor::new_pq(3000 * 1408, 1408).unwrap(),
        Descriptor::new_pq(400 * 1408 - 77, 1408).unwrap(),
        Descriptor::new_pq(40 * 1408, 1408).unwrap(),
        Descriptor::new_pq(2 * 576 - 1, 576).unwrap(),
        Descriptor::new_pq(1834 * 1408, 1408).unwrap(),
    ];
    let mut old_enc: Option<Encoder<'static>> = None;
    let mut old_dec: Option<Decoder> = None;
    let mut old_def: Option<Decoder> = None;
    for (i, desc) in descs.into_iter().enumerate() {
        let k = desc.block_count;
        let m: &'static [u8] = Box::leak(msg(desc.message_bytes as usize, 77 + i as u64).into_boxed_slice());
        let fresh = Encoder::new(desc, m).unwrap();
        let enc = match old_enc.take() {
            Some(p) => Encoder::new_reusing(desc, m, p).unwrap(),
            None => Encoder::new(desc, m).unwrap(),
        };
        same_output(&fresh, &enc, k);
        let (at, lost) = (k / 3, (k / 10).max(1));
        let pk = pocket_packets(&enc, k, at, lost, 3);
        let mut a = match old_dec.take() {
            Some(p) => Decoder::new_reusing(desc, 8, p).unwrap(),
            None => Decoder::new(desc, 8).unwrap(),
        };
        let mut done = false;
        for (id, p) in &pk {
            if a.push_packet(*id, p).unwrap() == DecodeStatus::Decoded {
                done = true;
                break;
            }
        }
        assert!(done, "K={k}");
        let mut r = vec![0u8; m.len()];
        a.recover_into(&mut r).unwrap();
        assert!(r == m, "K={k}");
        let mut b = match old_def.take() {
            Some(p) => Decoder::new_deferred_reusing(desc, 8, p).unwrap(),
            None => Decoder::new_deferred(desc, 8).unwrap(),
        };
        for (id, p) in &pk {
            b.push_packet_deferred(*id, p).unwrap();
        }
        while b.run_solve(&mut EncodeBudget::steps(1)).unwrap() != DecodeStatus::Decoded {}
        let mut r = vec![0u8; m.len()];
        b.recover_into(&mut r).unwrap();
        assert!(r == m, "deferred K={k}");
        old_enc = Some(enc);
        old_dec = Some(a);
        old_def = Some(b);
    }
}
