//! Timing comparison against the V1 port. Run with
//! `cargo test --release --lib wirehair3::bench -- --ignored --nocapture`
//! (`WH3_BENCH_K=2,16,...` and `WH3_BENCH_S=1216` override the grid).

use super::{DecodeStatus, Decoder, Descriptor, Encoder};
use crate::wirehair;
use std::sync::Arc;
use std::time::Instant;

fn reps_for(k: u32) -> u32 {
    (200_000 / k).clamp(3, 20_000)
}

fn per_op_us<F: FnMut()>(reps: u32, mut f: F) -> f64 {
    f();
    let t = Instant::now();
    for _ in 0..reps {
        f();
    }
    t.elapsed().as_secs_f64() * 1e6 / reps as f64
}

/// Fresh `new` against `new_reusing` (a caller-held previous coder, like the
/// C++ arena). Same K list/S env as `wirehair3_vs_v1`.
#[test]
#[ignore]
fn wirehair3_reuse() {
    let ks: Vec<u32> = std::env::var("WH3_BENCH_K")
        .map(|v| v.split(',').map(|x| x.parse().unwrap()).collect())
        .unwrap_or_else(|_| vec![2, 16, 256, 1748, 16384, 60000]);
    let s: u32 = std::env::var("WH3_BENCH_S").map(|v| v.parse().unwrap()).unwrap_or(1216);
    println!("{:>6} | {:>10} {:>10} | {:>10} {:>10}", "K", "enc new", "dec new", "enc reuse", "dec reuse");
    for &k in &ks {
        let len = k as usize * s as usize - 3;
        let msg: Vec<u8> = (0..len).map(|i| (i as u32).wrapping_mul(2654435761) as u8 ^ (i >> 9) as u8).collect();
        let reps = reps_for(k);
        let desc = Descriptor::new(len as u64, s, 1).unwrap();
        let mut buf = vec![0u8; s as usize];
        let enc = Encoder::new(desc, &msg).unwrap();
        let pkts: Vec<(u32, Vec<u8>)> = (1..k + 6)
            .map(|i| {
                let n = enc.emit_packet_into(i, &mut buf).unwrap();
                (i, buf[..n].to_vec())
            })
            .collect();
        let mut out = vec![0u8; len];
        let mut run_dec = |mut dec: Decoder, out: &mut [u8]| -> Decoder {
            for (i, p) in &pkts {
                if dec.push_packet(*i, p).unwrap() == DecodeStatus::Decoded {
                    break;
                }
            }
            dec.recover_into(out).unwrap();
            dec
        };
        let enc_us = per_op_us(reps, || {
            std::hint::black_box(Encoder::new(desc, &msg).unwrap());
        });
        let dec_us = per_op_us(reps, || {
            std::hint::black_box(run_dec(Decoder::new(desc, 0).unwrap(), &mut out));
        });
        let mut held = Some(enc);
        let renc_us = per_op_us(reps, || {
            held = Some(Encoder::new_reusing(desc, &msg, held.take().unwrap()).unwrap());
        });
        let mut hd = Some(Decoder::new(desc, 0).unwrap());
        let rdec_us = per_op_us(reps, || {
            hd = Some(run_dec(Decoder::new_reusing(desc, 0, hd.take().unwrap()).unwrap(), &mut out));
        });
        assert!(out == msg);
        println!("{:>6} | {:>10.1} {:>10.1} | {:>10.1} {:>10.1}", k, enc_us, dec_us, renc_us, rdec_us);
    }
}

#[test]
#[ignore]
fn wirehair3_vs_v1() {
    let ks: Vec<u32> = std::env::var("WH3_BENCH_K")
        .map(|v| v.split(',').map(|x| x.parse().unwrap()).collect())
        .unwrap_or_else(|_| vec![2, 16, 256, 1748, 16384, 60000]);
    let s: u32 = std::env::var("WH3_BENCH_S").map(|v| v.parse().unwrap()).unwrap_or(1216);
    println!("S={s} kernels={}  times in us; emit = one repair packet; decode = new + K packets (id 0 lost, one repair) + recover", super::kernels::select().name);
    println!("{:>6} | {:>10} {:>8} {:>10} {:>10} | {:>10} {:>8} {:>10} | {:>6}", "K", "v3 enc", "v3 emit", "v3 dec", "v3 dec-ip (-plan: NO_V1)", "v1 enc", "v1 emit", "v1 dec", "inact");
    for &k in &ks {
        let len = k as usize * s as usize - 3;
        let msg: Vec<u8> = (0..len).map(|i| (i as u32).wrapping_mul(2654435761) as u8 ^ (i >> 9) as u8).collect();
        let reps = reps_for(k);
        let desc = Descriptor::new(len as u64, s, 1).unwrap();
        let mut buf = vec![0u8; s as usize];

        let enc_us = per_op_us(reps, || {
            std::hint::black_box(Encoder::new(desc, &msg).unwrap());
        });
        let enc = Encoder::new(desc, &msg).unwrap();
        let emit_reps = 20_000u32;
        let mut id = k;
        let emit_us = per_op_us(emit_reps, || {
            id += 1;
            enc.emit_packet_into(id, &mut buf).unwrap();
            std::hint::black_box(&buf);
        });
        // WH3_LOST: systematic packets 0..lost are lost (default 1), made up by repairs.
        let lost: u32 = std::env::var("WH3_LOST").ok().and_then(|v| v.parse().ok()).unwrap_or(1).min(k);
        let pkts: Vec<(u32, Vec<u8>)> = (lost..k + lost + 6)
            .map(|i| {
                let n = enc.emit_packet_into(i, &mut buf).unwrap();
                (i, buf[..n].to_vec())
            })
            .collect();
        let mut out = vec![0u8; len];
        let mut inact = 0;
        // WH3_REUSE: each decoder takes over the buffers of the one before
        // (`Decoder::new_reusing`), as the C++ bench reuses its arena.
        let reuse = std::env::var("WH3_REUSE").is_ok();
        let mut held: Option<Decoder> = None;
        let dec_us = per_op_us(reps, || {
            let mut dec = match held.take() {
                Some(p) => Decoder::new_reusing(desc, 0, p).unwrap(),
                None => Decoder::new(desc, 0).unwrap(),
            };
            let mut done = false;
            for (i, p) in &pkts {
                if dec.push_packet(*i, p).unwrap() == DecodeStatus::Decoded {
                    done = true;
                    break;
                }
            }
            assert!(done);
            inact = dec.ws.last_inactive;
            dec.recover_into(&mut out).unwrap();
            if reuse {
                held = Some(dec);
            }
        });
        assert!(out == msg);
        // In place, as a transport would: each systematic packet is copied once to its
        // home in the message buffer; the solve reads it there and fills in the rest.
        let mut home = vec![0u8; len];
        let inp_us = per_op_us(reps, || {
            let mut dec = match held.take() {
                Some(p) => Decoder::new_reusing(desc, 0, p).unwrap(),
                None => Decoder::new(desc, 0).unwrap(),
            };
            let mut st = DecodeStatus::NeedMore;
            for (i, p) in &pkts {
                if *i < k {
                    let at = *i as usize * s as usize;
                    home[at..at + p.len()].copy_from_slice(p);
                    dec.push_in_place(*i).unwrap();
                } else {
                    dec.push_packet_deferred(*i, p).unwrap();
                }
                if dec.received() >= k as usize {
                    st = dec.solve_in_place(&mut home).unwrap();
                    if st == DecodeStatus::Decoded {
                        break;
                    }
                }
            }
            assert!(st == DecodeStatus::Decoded);
            if reuse {
                held = Some(dec);
            }
        });
        drop(held);
        assert!(home == msg);
        // The same with the encoder's plan at hand (cached by a transport that also sends):
        // few missing blocks are solved from it, with no decoder plan and no precode graph.
        let plan = super::EncoderPlan::new(desc).unwrap();
        home.fill(0);
        let pln_us = per_op_us(reps, || {
            let mut dec = Decoder::new_deferred(desc, 0).unwrap();
            let mut st = DecodeStatus::NeedMore;
            for (i, p) in &pkts {
                if *i < k {
                    let at = *i as usize * s as usize;
                    home[at..at + p.len()].copy_from_slice(p);
                    dec.push_in_place(*i).unwrap();
                } else {
                    dec.push_packet_deferred(*i, p).unwrap();
                }
                if dec.received() >= k as usize {
                    st = dec.run_solve_in_place_with_plan(&plan, &mut home, &mut crate::wirehair::EncodeBudget::unlimited()).unwrap();
                    if st == DecodeStatus::Decoded {
                        break;
                    }
                }
            }
            assert!(st == DecodeStatus::Decoded);
        });
        assert!(home == msg);
        if std::env::var("WH3_NO_V1").is_ok() {
            println!("{k:>6} | {enc_us:>10.1} {emit_us:>8.2} {dec_us:>10.1} {inp_us:>10.1} {pln_us:>10.1} | {inact:>6}");
            continue;
        }

        // V1.
        let arc = Arc::new(msg.clone());
        let v1_enc_us = per_op_us(reps, || {
            std::hint::black_box(wirehair::encoder_create(arc.clone(), 0, len, s).unwrap());
        });
        let v1 = wirehair::encoder_create(arc.clone(), 0, len, s).unwrap();
        let mut id = k;
        let v1_emit_us = per_op_us(emit_reps, || {
            id += 1;
            v1.wirehair_encode(id, &mut buf).unwrap();
            std::hint::black_box(&buf);
        });
        let v1_pkts: Vec<(u32, Vec<u8>)> = (1..k + 6)
            .map(|i| {
                let n = v1.wirehair_encode(i, &mut buf).unwrap() as usize;
                (i, buf[..n].to_vec())
            })
            .collect();
        let v1_dec_us = per_op_us(reps, || {
            let mut dec = wirehair::decoder_create_limited(len as u64, s, u64::MAX).unwrap();
            let mut done = false;
            for (i, p) in &v1_pkts {
                if dec.wirehair_decode(*i, p) == wirehair::WirehairResult::Success {
                    done = true;
                    break;
                }
            }
            assert!(done);
            assert_eq!(dec.wirehair_recover(&mut out), wirehair::WirehairResult::Success);
        });
        println!(
            "{k:>6} | {enc_us:>10.1} {emit_us:>8.2} {dec_us:>10.1} {inp_us:>10.1} | {v1_enc_us:>10.1} {v1_emit_us:>8.2} {v1_dec_us:>10.1} | {inact:>6}"
        );
    }
}

#[test]
#[ignore]
fn xor_speed() {
    let k = super::kernels::select();
    let a = vec![1u8; 1216];
    let mut b = vec![2u8; 1216];
    let n = 1_000_000;
    let t = Instant::now();
    for _ in 0..n {
        (k.xor_into)(std::hint::black_box(&mut b), std::hint::black_box(&a));
    }
    println!("xor_into 1216B: {:.2} ns", t.elapsed().as_nanos() as f64 / n as f64);
    let t = Instant::now();
    for _ in 0..n {
        (k.mul_x_xor_into)(std::hint::black_box(&mut b), std::hint::black_box(&a));
    }
    println!("mul_x_xor 1216B: {:.2} ns", t.elapsed().as_nanos() as f64 / n as f64);
    let t = Instant::now();
    for _ in 0..n / 10 {
        (k.muladd)(std::hint::black_box(&mut b), std::hint::black_box(&a), 0x1234_5678_9abc_def1);
    }
    println!("muladd 1216B: {:.2} ns", t.elapsed().as_nanos() as f64 / (n / 10) as f64);
}

#[test]
#[ignore]
fn xor_many_speed() {
    let k = super::kernels::select();
    let srcs: Vec<Vec<u8>> = (0..6).map(|i| vec![i as u8; 1216]).collect();
    let refs: Vec<&[u8]> = srcs.iter().map(|v| v.as_slice()).collect();
    let mut b = vec![2u8; 1216];
    let n = 1_000_000;
    let t = Instant::now();
    for _ in 0..n {
        (k.xor_many)(std::hint::black_box(&mut b), std::hint::black_box(&refs[..5]), false);
    }
    println!("xor_many 5 srcs 1216B: {:.2} ns", t.elapsed().as_nanos() as f64 / n as f64);
}

#[test]
#[ignore]
fn small_k_phases() {
    use super::*;
    for &k in &[2u64, 16, 256] {
        let s = 64u32;
        let msg = vec![7u8; (k * s as u64) as usize];
        let desc = Descriptor::new(msg.len() as u64, s, 1).unwrap();
        let n = 2000;
        let t = Instant::now();
        for _ in 0..n {
            std::hint::black_box(build_graph(&desc).ok());
        }
        let g_us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        let t = Instant::now();
        for _ in 0..n {
            std::hint::black_box(Encoder::new(desc, &msg).unwrap());
        }
        let e_us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        println!("K={k}: graph {g_us:.1} us, encoder total {e_us:.1} us");
    }
}

#[test]
#[ignore]
fn pencil_parts() {
    let k = super::kernels::select();
    let sb: usize = std::env::var("WH3_BENCH_S").ok().and_then(|v| v.parse().ok()).unwrap_or(64);
    let mut x = vec![3u8; sb];
    let y = vec![5u8; sb];
    let n = 200_000;
    let t = Instant::now();
    for i in 0..n {
        (k.mul_in_place)(std::hint::black_box(&mut x), 0x1234_5678_9abc_def0 ^ i as u64);
    }
    println!("mul_in_place 64B: {:.1} ns", t.elapsed().as_nanos() as f64 / n as f64);
    let t = Instant::now();
    for i in 0..n {
        std::hint::black_box(super::kernels::gf64_inv(0x1234_5678_9abc_def0 ^ i as u64));
    }
    println!("gf64_inv: {:.1} ns", t.elapsed().as_nanos() as f64 / n as f64);
    let t = Instant::now();
    for _ in 0..n {
        (k.xtime_xor)(std::hint::black_box(&mut x), &y);
    }
    println!("xtime_xor 64B: {:.1} ns", t.elapsed().as_nanos() as f64 / n as f64);
    let t = Instant::now();
    for _ in 0..n {
        (k.mul_x_xor_into)(std::hint::black_box(&mut x), &y);
    }
    println!("mul_x_xor_into 64B: {:.1} ns", t.elapsed().as_nanos() as f64 / n as f64);
    // whole pencil, random full-rank-ish 48x48
    let mut st = 0x9e3779b97f4a7c15u64;
    let mut rnd = || { st ^= st << 13; st ^= st >> 7; st ^= st << 17; st };
    let h = 48;
    let a0: Vec<u64> = (0..h).map(|_| rnd() & ((1 << h) - 1)).collect();
    let b0: Vec<u64> = (0..h).map(|_| rnd() & ((1 << h) - 1)).collect();
    let rows: Vec<Vec<u8>> = (0..h).map(|_| (0..sb).map(|_| rnd() as u8).collect()).collect();
    let rows: Vec<&[u8]> = rows.iter().map(|r| &r[..]).collect();
    let mut tape = super::tape::Tape::default();
    let reps = 20_000;
    let mut ok = 0;
    let mut buf = Vec::new();
    let t = Instant::now();
    for _ in 0..reps {
        let (mut a, mut b) = (a0.clone(), b0.clone());
        tape.clear(0);
        let rhs = tape.alloc(h);
        for r in 0..h {
            tape.set(rhs + r as u32, &[super::tape::SRC | r as u32]);
        }
        let out = tape.alloc(h);
        ok += super::pencil::solve(&mut tape, h, h, &mut a, &mut b, rhs, out).is_ok() as u32;
        tape.row_order = (0..h as u32).collect();
        let mut d = super::tape::Strips::default();
        d.reset(0, sb / 64);
        for (gi, chunk) in d.group_chunks().into_iter().enumerate() {
            super::tape::run_group(&tape, k, &rows[..], sb / 64, gi, &mut buf, chunk);
        }
    }
    println!("pencil 48x48 S={sb}: {:.2} us (ok {ok})", t.elapsed().as_secs_f64() * 1e6 / reps as f64);
}

/// Parent's small-K report: encoder setup + 2 repairs, and a one-loss
/// decode (K-1 systematic + 1 repair) + recover, at S (default 1216).
#[test]
#[ignore]
fn small_k_report() {
    use super::*;
    let s: u32 = std::env::var("WH3_BENCH_S").ok().and_then(|v| v.parse().ok()).unwrap_or(1216);
    for k in std::env::var("WH3_BENCH_K").unwrap_or("2,4,8,16,64".into()).split(',').map(|x| x.parse::<u32>().unwrap()) {
        let len = k as usize * s as usize - 7;
        let msg: Vec<u8> = (0..len).map(|i| (i * 131 + 7) as u8).collect();
        let desc = Descriptor::new(len as u64, s, 3).unwrap();
        let mut pk = vec![vec![0u8; s as usize]; k as usize + 2];
        {
            let enc = Encoder::new(desc, &msg).unwrap();
            for id in 0..k + 2 {
                let n = enc.emit_packet_into(id, &mut pk[id as usize]).unwrap();
                pk[id as usize].truncate(n);
            }
        }
        let n = 2000;
        let mut buf = vec![0u8; s as usize];
        let t = Instant::now();
        for _ in 0..n {
            let enc = Encoder::new(desc, std::hint::black_box(&msg)).unwrap();
            enc.emit_packet_into(k, &mut buf).unwrap();
            enc.emit_packet_into(k + 1, &mut buf).unwrap();
            std::hint::black_box(&buf);
        }
        let e = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        let mut out = vec![0u8; len];
        let t = Instant::now();
        for _ in 0..n {
            let mut dec = Decoder::new(desc, 0).unwrap();
            let mut st = DecodeStatus::NeedMore;
            for id in (1..k).chain(std::iter::once(k)) {
                st = dec.push_packet(id, &pk[id as usize]).unwrap();
            }
            if st != DecodeStatus::Decoded {
                st = dec.push_packet(k + 1, &pk[k as usize + 1]).unwrap();
            }
            assert_eq!(st, DecodeStatus::Decoded);
            dec.recover_into(&mut out).unwrap();
        }
        let d = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        assert_eq!(out, msg);
        println!("K={k:3} S={s}: enc+2 repairs {e:7.1} us   1-loss decode+recover {d:7.1} us");
    }
}

#[test]
fn plan_reuse_matches_new() {
    use super::*;
    for &(k, s) in &[(2u32, 1216u32), (5, 128), (16, 1216), (32, 1408), (100, 1216)] {
        let len = k as usize * s as usize - 5;
        let desc = Descriptor::new(len as u64, s, 7).unwrap();
        let plan = EncoderPlan::new(desc).unwrap();
        for m in 0..3u8 {
            let msg: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(m + 3) ^ m).collect();
            let a = Encoder::new(desc, &msg).unwrap();
            let b = Encoder::with_plan(&plan, &msg).unwrap();
            let (mut x, mut y) = (vec![0u8; s as usize], vec![0u8; s as usize]);
            for id in (0..k + 4).chain([1000, 54321]) {
                let n = a.emit_packet_into(id, &mut x).unwrap();
                assert_eq!(n, b.emit_packet_into(id, &mut y).unwrap());
                assert_eq!(x[..n], y[..n], "K={k} S={s} id={id}");
            }
        }
        assert!(Encoder::with_plan(&plan, &vec![0u8; len + 1]).is_err());
    }
}

#[test]
#[ignore]
fn plan_setup_speed() {
    use super::*;
    for k in [2u32, 8, 16, 32] {
        let s = 1216u32;
        let msg = vec![9u8; k as usize * s as usize];
        let desc = Descriptor::new(msg.len() as u64, s, 0).unwrap();
        let plan = EncoderPlan::new(desc).unwrap();
        let mut buf = vec![0u8; s as usize];
        let n = 20000;
        let t = Instant::now();
        for _ in 0..n {
            let e = Encoder::with_plan(&plan, std::hint::black_box(&msg)).unwrap();
            e.emit_packet_into(k, &mut buf).unwrap();
            e.emit_packet_into(k + 1, &mut buf).unwrap();
        }
        println!("K={k} S={s}: with_plan + 2 repairs {:.2} us", t.elapsed().as_secs_f64() * 1e6 / n as f64);
    }
}

/// Plan (matrix) vs tape execution time for the encoder system.
#[test]
#[ignore]
fn tape_phases() {
    use super::*;
    let s: usize = std::env::var("WH3_BENCH_S").ok().and_then(|v| v.parse().ok()).unwrap_or(1216);
    for k in std::env::var("WH3_BENCH_K").unwrap_or("60000".into()).split(',').map(|x| x.parse::<u32>().unwrap()) {
        let len = k as usize * s;
        let msg: Vec<u8> = (0..len).map(|i| (i * 131 + 7) as u8).collect();
        let desc = Descriptor::new(len as u64, s as u32, 3).unwrap();
        let g = build_graph(&desc).unwrap();
        // WH3_LOST: the row ids of a decode that lost the first systematic packets
        // (timing only: the row data is not that of those packets).
        let lost: u32 = std::env::var("WH3_LOST").ok().and_then(|v| v.parse().ok()).unwrap_or(0).min(k);
        let ids: Vec<u32> = (lost..k + lost + if lost > 0 { 2 } else { 0 }).collect();
        let mut ws = solver::Workspace::default();
        let kern = kernels::select();
        let rows: Vec<&[u8]> = (0..ids.len()).map(|i| i % k as usize).map(|i| &msg[i * s..(i + 1) * s]).collect();
        let reps: usize = std::env::var("WH3_REPS").ok().and_then(|v| v.parse().ok()).unwrap_or(3);
        if std::env::var("WH3_PLAN_ONLY").is_ok() {
            for _ in 0..reps {
                solver::plan(&g, &ids, &mut ws).unwrap();
            }
            continue;
        }
        for _ in 0..reps {
            let t0 = Instant::now();
            solver::plan(&g, &ids, &mut ws).unwrap();
            let t1 = Instant::now();
            let pr: Vec<String> = ws.prof.windows(2).map(|w| format!("{} {:.1}", w[0].0, (w[1].1 - w[0].1).as_secs_f64() * 1e6)).collect();
            println!("  plan (us): {}", pr.join(" | "));
            let ns = ws.tape.nslots;
            println!("  tape: {}", ws.tape.exp_sort_by_count(std::env::var("WH3_SORTN").is_ok()));
            let t = &ws.tape;
            let lay = tape::Layout { nslots: t.ndata, strips: s / 64 };
            let mut d = tape::Strips::default();
            d.reset(t.ndata, s / 64);
            let mut scratch = Vec::new();
            let t2 = Instant::now();
            for (gi, chunk) in d.group_chunks().into_iter().enumerate() {
                tape::run_group(t, kern, &rows[..], s / 64, gi, &mut scratch, chunk);
            }
            let t3 = Instant::now();
            println!(
                "K={k} S={s}: plan {:.2} ms, alloc {:.2} ms, exec {:.2} ms ({} slots, {} tape words, u={})",
                (t1 - t0).as_secs_f64() * 1e3,
                (t2 - t1).as_secs_f64() * 1e3,
                (t3 - t2).as_secs_f64() * 1e3,
                ns,
                t.len(),
                ws.last_inactive
            );
            // Per-segment exec time (summed over groups); segment 0 is staging.
            let mut cuts = vec![0usize];
            cuts.extend(t.marks.iter().copied());
            cuts.push(t.len());
            let mut seg = vec![0f64; cuts.len()];
            for (gi, chunk) in d.group_chunks().into_iter().enumerate() {
                let (sl, xl) = (tape::stage_len(t, &lay, gi), tape::extra_len(t, &lay, gi));
                let (stage, x) = scratch.split_at_mut(sl);
                let t4 = Instant::now();
                tape::stage_rows(t, &rows[..], &lay, gi, stage, 0, t.row_order.len());
                seg[0] += t4.elapsed().as_secs_f64() * 1e3;
                for si in 0..cuts.len() - 1 {
                    let t4 = Instant::now();
                    tape::exec_group(t, kern, &lay, gi, stage, chunk, &mut x[..xl], cuts[si], cuts[si + 1]);
                    seg[si + 1] += t4.elapsed().as_secs_f64() * 1e3;
                }
            }
            println!("  exec segments (ms, cut at marks): {:?}", seg.iter().map(|x| format!("{x:.3}")).collect::<Vec<_>>());
        }
    }
}

#[test]
#[ignore]
fn graph_speed() {
    let s: u64 = 1216;
    for k in std::env::var("WH3_BENCH_K").unwrap_or("1748,16384,60000".into()).split(',').map(|x| x.parse::<u64>().unwrap()) {
        let desc = Descriptor::new(k * s, s as u32, 3).unwrap();
        let mut best = f64::MAX;
        for _ in 0..5 {
            let t = Instant::now();
            std::hint::black_box(super::build_graph(&desc).unwrap());
            best = best.min(t.elapsed().as_secs_f64() * 1e3);
        }
        println!("K={k}: build_graph {best:.3} ms");
    }
}

/// Encoder setup split: plan, then data (`with_plan`), best of 5.
#[test]
#[ignore]
fn enc_split() {
    use super::*;
    let s: u32 = std::env::var("WH3_BENCH_S").ok().and_then(|v| v.parse().ok()).unwrap_or(1216);
    for k in std::env::var("WH3_BENCH_K").unwrap_or("16384,60000".into()).split(',').map(|x| x.parse::<u32>().unwrap()) {
        let len = k as usize * s as usize - 7;
        let msg: Vec<u8> = (0..len).map(|i| (i * 131 + 7) as u8).collect();
        let desc = Descriptor::new(len as u64, s, 3).unwrap();
        let (mut bp, mut bd, mut bg) = (f64::MAX, f64::MAX, f64::MAX);
        for _ in 0..if k <= 4096 { 200 } else { 5 } {
            let t = Instant::now();
            std::hint::black_box(super::build_graph(&desc).unwrap());
            bg = bg.min(t.elapsed().as_secs_f64() * 1e3);
            let t = Instant::now();
            let plan = EncoderPlan::new(desc).unwrap();
            bp = bp.min(t.elapsed().as_secs_f64() * 1e3);
            let t = Instant::now();
            std::hint::black_box(Encoder::with_plan(&plan, &msg).unwrap());
            bd = bd.min(t.elapsed().as_secs_f64() * 1e3);
        }
        println!("K={k} S={s}: graph {:.1} us, EncoderPlan::new {:.1} us, with_plan {:.1} us", bg * 1e3, bp * 1e3, bd * 1e3);
    }
}

/// Plan in a loop (for an external sampler): WH3_PROF_SECS seconds at K (default 60000).
#[test]
#[ignore]
fn plan_loop() {
    use super::*;
    let k: u32 = std::env::var("WH3_BENCH_K").ok().and_then(|v| v.parse().ok()).unwrap_or(60000);
    let secs: f64 = std::env::var("WH3_PROF_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(10.0);
    let desc = Descriptor::new(k as u64 * 1216, 1216, 3).unwrap();
    // WH3_PROF_FULL=1: whole Encoder::new (plan and data) instead.
    let full = std::env::var("WH3_PROF_FULL").is_ok();
    let msg: Vec<u8> = if full { (0..k as usize * 1216).map(|i| (i * 7 + 3) as u8).collect() } else { Vec::new() };
    let t = Instant::now();
    while t.elapsed().as_secs_f64() < secs {
        if full {
            std::hint::black_box(Encoder::new(desc, &msg).unwrap());
        } else {
            std::hint::black_box(EncoderPlan::new(desc).unwrap());
        }
    }
}

/// Support sampling alone (row ids 0..K), best of 5.
#[test]
#[ignore]
fn support_speed() {
    let k: u32 = std::env::var("WH3_BENCH_K").ok().and_then(|v| v.parse().ok()).unwrap_or(60000);
    let desc = Descriptor::new(k as u64 * 1216, 1216, 3).unwrap();
    let g = super::build_graph(&desc).unwrap();
    let sd = g.pm.rule.max_supp_deg as usize;
    let mut out = vec![0 as super::prf::Col; k as usize * sd];
    let mut best = f64::MAX;
    for _ in 0..5 {
        let t = Instant::now();
        assert!(super::prf::sample_support_batch(&g.pm, &g.keys, None, 0, k as usize, &mut out));
        best = best.min(t.elapsed().as_secs_f64() * 1e3);
    }
    println!("K={k}: sample_support_batch {best:.3} ms");
}

/// Micro: XOR of 6 random group blocks out of a chunk of `n` slots, by chunk size.
#[test]
#[ignore]
fn micro_random_xor() {
    use super::tape;
    for g in [1usize, 2, 4] {
        for n in [200usize, 500, 1000, 2000, 4000, 8000, 16000, 66000] {
            let d = vec![[1u64; 8]; n * g];
            let mut x = 88172645463325252u64;
            let cols: Vec<super::prf::Col> = (0..n * 6)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x % n as u64) as super::prf::Col
                })
                .collect();
            let mut acc = [[0u64; 8]; tape::GROUP_MAX];
            let mut sink = 0u64;
            let reps = (40_000_000 / (n * 6 * g)).max(1);
            let t = Instant::now();
            for _ in 0..reps {
                for c in cols.chunks_exact(6) {
                    tape::sum_cols(&d, g, c, &mut acc);
                    sink ^= acc[0][0];
                }
            }
            let ns = t.elapsed().as_secs_f64() * 1e9 / (reps * n * 6 * g) as f64;
            let mut res = vec![];
            for (ahead, lines) in [(2usize, 1usize), (4, 1), (8, 1), (4, 2), (8, 2), (4, 4), (8, 4), (16, 4)] {
                let t = Instant::now();
                for _ in 0..reps {
                    for (i, c) in cols.chunks_exact(6).enumerate() {
                        if let Some(p) = cols.get((i + ahead) * 6..(i + ahead) * 6 + 6) {
                            for &pc in p {
                                let at = d.as_ptr().wrapping_add(pc as usize * g) as *const u8;
                                for l in 0..lines.min(g) {
                                    super::kernels::prefetch(at.wrapping_add(l * 64 * g / lines.min(g)));
                                }
                            }
                        }
                        tape::sum_cols(&d, g, c, &mut acc);
                        sink ^= acc[0][0];
                    }
                }
                res.push(format!("{ahead}/{lines}: {:.2}", t.elapsed().as_secs_f64() * 1e9 / (reps * n * 6 * g) as f64));
            }
            println!("G={g} n={n:>6} chunk {:>7} KB: {ns:.2} ns per 64B source; prefetch ahead/lines {} ({sink})", n * g * 64 / 1024, res.join(" "));
        }
    }
}
