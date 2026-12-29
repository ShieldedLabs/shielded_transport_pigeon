//! Receiver-only PQ decode timing (ignored): one unit with sparse pocket losses (a few
//! short windows of 30-40 symbols, drops at about 0.3 inside, none outside), decoded
//! deferred in single-step `run` calls as the pump's decode service does.
//! `cargo test --release --lib pq_rx_decode_bench -- --ignored --nocapture`
//! (`PQRX_CASES=len@S,...`, `PQRX_REPS`, `PQRX_P`).
use crate::fec_pq::{block_count, Decoder, EncodeJob, Push};
use crate::wirehair::{EncodeBudget, JobPoll};
use std::sync::Arc;
use std::time::Instant;

fn rng(x: &mut u64) -> u64 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x
}

#[test]
#[ignore]
fn pq_rx_decode_bench() {
    let cases = std::env::var("PQRX_CASES").unwrap_or("16777216@9152,33554432@9152,33554432@576,292864@9152,366080@9152".into());
    // PQRX_P: drop probability inside a pocket, in tenths (default 3).
    let p10: u64 = std::env::var("PQRX_P").ok().and_then(|v| v.parse().ok()).unwrap_or(3);
    let reps: usize = std::env::var("PQRX_REPS").ok().and_then(|v| v.parse().ok()).unwrap_or(5);
    for c in cases.split(',') {
        let (len, s) = c.split_once('@').unwrap();
        let (len, s): (usize, usize) = (len.parse().unwrap(), s.parse().unwrap());
        let k = block_count(len, s).unwrap();
        let mut x = len as u64 ^ 0x9e37_79b9;
        let msg: Arc<Vec<u8>> = Arc::new((0..len).map(|_| rng(&mut x) as u8).collect());
        let mut job = EncodeJob::new(msg.clone(), 0, len, s).unwrap();
        assert!(matches!(job.run(&mut EncodeBudget::unlimited()), JobPoll::Ready));
        let enc = job.finish().unwrap();
        let blocks: Vec<Vec<u8>> = (0..k as u32 + 200)
            .map(|id| {
                let mut b = vec![0u8; s];
                let n = enc.block_into(id, &mut b).unwrap();
                b.truncate(n);
                b
            })
            .collect();
        let (mut adds, mut decs, mut maxs, mut nsteps, mut miss) = (Vec::new(), Vec::new(), 0f64, 0, 0);
        for rep in 0..reps {
            // Pockets: small K one window over the unit, large K three windows.
            let mut lost = vec![false; k];
            let mut y = 0x5eed ^ (rep as u64 * 7919 + 1);
            let windows = if k < 64 { 1 } else { 3 };
            for w in 0..windows {
                let n = 30 + (rng(&mut y) % 11) as usize;
                let at = if k < 64 { 0 } else { (k / windows) * w + (rng(&mut y) as usize % (k / windows - n)) };
                for l in &mut lost[at..(at + n).min(k)] {
                    *l = rng(&mut y) % 10 < p10;
                }
            }
            let m = lost.iter().filter(|&&l| l).count();
            if m == 0 {
                continue;
            }
            miss = m;
            let mut dec = Decoder::new(len, s).unwrap();
            dec.set_deferred(true);
            let t = Instant::now();
            for i in (0..k).filter(|&i| !lost[i]) {
                assert_eq!(dec.add(i as u32, &blocks[i]), Ok(Push::NeedMore));
            }
            adds.push(t.elapsed().as_secs_f64() * 1e6);
            let t = Instant::now();
            let mut r = k;
            let mut done = false;
            for _ in 0..=m {
                done |= dec.add(r as u32, &blocks[r]).unwrap() == Push::Done;
                r += 1;
            }
            while !done {
                if !dec.pending() {
                    done |= dec.add(r as u32, &blocks[r]).unwrap() == Push::Done;
                    r += 1;
                    continue;
                }
                let ts = Instant::now();
                done = dec.run(&mut EncodeBudget::steps(1)).unwrap() == Push::Done;
                maxs = f64::max(maxs, ts.elapsed().as_secs_f64() * 1e6);
                nsteps += 1;
            }
            decs.push(t.elapsed().as_secs_f64() * 1e6);
            if std::env::var("PQRX_VERBOSE").is_ok() {
                println!("  rep {rep}: missing {m}, decode {:.0} us, max step so far {maxs:.0} us", decs[decs.len() - 1]);
            }
            let mut out = vec![0u8; len];
            assert!(dec.recover_into(&mut out) && out == msg[..]);
        }
        adds.sort_by(f64::total_cmp);
        decs.sort_by(f64::total_cmp);
        println!(
            "PQRX len={len} S={s} K={k} missing~{miss}: systematic adds {:.0} us, decode (repairs+steps) median {:.0} us min {:.0}, max step {:.0} us, steps/rep {}",
            adds[adds.len() / 2],
            decs[decs.len() / 2],
            decs[0],
            maxs,
            nsteps / decs.len().max(1)
        );
    }
}

/// Encoder-plan numbers for the plan-cache decision (ignored): stepped build time and
/// longest step, and a w3 in-place decode with pocket losses with and without the plan.
/// `PQRX_CASES` as above.
#[test]
#[ignore]
fn pq_rx_plan_bench() {
    use crate::wirehair3 as w3;
    let cases = std::env::var("PQRX_CASES").unwrap_or("16777216@9152,33554432@9152,33554432@576".into());
    for c in cases.split(',') {
        let (len, s) = c.split_once('@').unwrap();
        let (len, s): (usize, usize) = (len.parse().unwrap(), s.parse().unwrap());
        let desc = w3::Descriptor::new_pq(len as u64, s as u32).unwrap();
        let k = desc.block_count();
        let (mut build, mut maxs, mut steps) = (Vec::new(), 0f64, 0);
        let mut plan = None;
        for _ in 0..3 {
            let t = Instant::now();
            let mut job = w3::EncoderPlanJob::new(desc).unwrap();
            let p = loop {
                let ts = Instant::now();
                let r = job.step();
                maxs = f64::max(maxs, ts.elapsed().as_secs_f64() * 1e6);
                steps += 1;
                if let Some(r) = r {
                    break r.unwrap();
                }
            };
            build.push(t.elapsed().as_secs_f64() * 1e6);
            plan = Some(p);
        }
        let plan = plan.unwrap();
        build.sort_by(f64::total_cmp);
        let mut x = len as u64 ^ 0x51;
        let msg: Vec<u8> = (0..len).map(|_| rng(&mut x) as u8).collect();
        let enc = w3::Encoder::with_pq_plan(&plan, desc, &msg).unwrap();
        // Pockets: three windows of 30-40 at 0.3 inside.
        let mut lost = vec![false; k as usize];
        let mut y = 77u64;
        for w in 0..3usize {
            let n = 30 + (rng(&mut y) % 11) as usize;
            let at = (k as usize / 3) * w + rng(&mut y) as usize % (k as usize / 3 - n);
            for l in &mut lost[at..at + n] {
                *l = rng(&mut y) % 10 < 3;
            }
        }
        let m = lost.iter().filter(|&&l| l).count() as u32;
        let mut res = [Vec::new(), Vec::new()];
        let mut pb = vec![0u8; s];
        for rep in 0..6 {
            let with = rep % 2 == 1;
            let mut buf = vec![0u8; len];
            let mut d = w3::Decoder::new_deferred(desc, 24).unwrap();
            for id in (0..k).filter(|&i| !lost[i as usize]) {
                let n = enc.emit_packet_into(id, &mut pb).unwrap();
                buf[id as usize * s..id as usize * s + n].copy_from_slice(&pb[..n]);
                d.push_in_place(id).unwrap();
            }
            for id in k..k + m + 1 {
                let n = enc.emit_packet_into(id, &mut pb).unwrap();
                d.push_packet_deferred(id, &pb[..n]).unwrap();
            }
            let t = Instant::now();
            let st = if with {
                d.run_solve_in_place_with_plan(&plan, &mut buf, &mut EncodeBudget::unlimited())
            } else {
                d.run_solve_in_place(&mut buf, &mut EncodeBudget::unlimited())
            };
            res[with as usize].push(t.elapsed().as_secs_f64() * 1e6);
            assert_eq!(st.unwrap(), w3::DecodeStatus::Decoded);
            assert!(buf == msg);
        }
        for r in &mut res {
            r.sort_by(f64::total_cmp);
        }
        println!(
            "PLAN K={k} S={s}: build median {:.0} us (max step {maxs:.0} us, {} steps), missing {m}: in place {:.0} us, with plan {:.0} us",
            build[1],
            steps / 3,
            res[0][1],
            res[1][1]
        );
    }
}
