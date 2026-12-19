use shielded_transport_pigeon::wirehair::EncodeBudget;
use shielded_transport_pigeon::wirehair3::*;

fn fnv(b: &[u8]) -> u64 { let mut h = 0xcbf29ce484222325u64; for &x in b { h ^= x as u64; h = h.wrapping_mul(0x100000001b3); } h }
fn xs(s: &mut u64) -> u64 { *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17; *s }

fn case(pq: bool, k: u32, s: u32, seed: u32, loss: u64) {
    let len = k as u64 * s as u64 - (s as u64 / 3);
    let desc = if pq { Descriptor::new_pq(len, s).unwrap() } else { Descriptor::new(len, s, seed).unwrap() };
    let tag = format!("{} {} {} {} {}", if pq { "pq" } else { "std" }, k, s, seed, loss);
    let mut st = (k as u64) * 1000 + s as u64 + seed as u64;
    let msg: Vec<u8> = (0..len).map(|_| xs(&mut st) as u8).collect();
    let enc = Encoder::new(desc, &msg).unwrap();
    let mut buf = vec![0u8; s as usize];
    let mut h = 0xcbf29ce484222325u64;
    let nrep = k.min(64);
    for id in k..k + nrep { let n = enc.emit_packet_into(id, &mut buf).unwrap(); h ^= fnv(&buf[..n]); h = h.wrapping_mul(0x100000001b3); }
    let n = enc.emit_packet_into(4000000000, &mut buf).unwrap();
    println!("E {tag} rep={h:016x} big={:016x}", fnv(&buf[..n]));
    // loss pattern
    let mut rng = 0x9E3779B97F4A7C15u64 ^ (k as u64) << 7 ^ loss;
    let lost: Vec<bool> = (0..k).map(|_| xs(&mut rng) % 100 < loss).collect();
    // D1 plain decoder
    {
        let mut dec = Decoder::new(desc, 64).unwrap();
        let mut used = 0; let mut id = 0u32; let mut ok = false;
        while used < k as usize + 60 {
            if id >= k || !lost[id as usize] {
                let n = enc.emit_packet_into(id, &mut buf).unwrap(); used += 1;
                if dec.push_packet(id, &buf[..n]).unwrap() == DecodeStatus::Decoded { ok = true; break; }
            }
            id += 1;
        }
        let mut out = vec![0u8; len as usize];
        if ok { dec.recover_into(&mut out).unwrap(); }
        println!("D1 {tag} ok={} used={used} eq={}", ok as u8, (out == msg) as u8);
    }
    // D2/D3 deferred in place, with and without plan (STP style), steps(1)
    for mode in 0..2 {
        if mode == 0 && !(pq && (65..=256).contains(&k)) { continue; }
        let plan = if mode == 0 { Some(EncoderPlan::new(Descriptor::new_pq(k as u64 * 576, 576).unwrap()).unwrap()) } else { None };
        let mut dec = Decoder::new_deferred(desc, 24).unwrap();
        let mut out = vec![0u8; len as usize];
        let mut steps = 0u64; let mut ok = false; let mut id = 0u32; let mut pushed = 0;
        while pushed < k as usize + 24 {
            if id >= k || !lost[id as usize] {
                let n = enc.emit_packet_into(id, &mut buf).unwrap(); pushed += 1;
                if id < k { out[id as usize * s as usize..][..n].copy_from_slice(&buf[..n]); dec.push_in_place(id).unwrap(); }
                else { dec.push_packet_deferred(id, &buf[..n]).unwrap(); }
            }
            id += 1;
            loop {
                let pend = if plan.is_some() { dec.solve_pending_with_plan() } else { dec.solve_pending() };
                if !pend { break; }
                let mut b = EncodeBudget::steps(1);
                let r = match &plan { Some(p) => dec.run_solve_in_place_with_plan(p, &mut out, &mut b).unwrap(), None => dec.run_solve_in_place(&mut out, &mut b).unwrap() };
                steps += 1;
                if r == DecodeStatus::Decoded { ok = true; break; }
            }
            if ok { break; }
        }
        println!("D{} {tag} ok={} pushed={pushed} steps={steps} eq={}", 2 + mode, ok as u8, (out == msg) as u8);
    }
    // EncoderJob steps(1)
    {
        let mut job = EncoderJob::new(desc, &msg).unwrap();
        let mut steps = 0u64;
        loop { let mut b = EncodeBudget::steps(1); steps += 1; if !matches!(job.run(&mut b), JobPoll::Pending) { break; } }
        let e2 = job.into_encoder().unwrap();
        let mut h = 0xcbf29ce484222325u64;
        for id in k..k + nrep { let n = e2.emit_packet_into(id, &mut buf).unwrap(); h ^= fnv(&buf[..n]); h = h.wrapping_mul(0x100000001b3); }
        println!("J {tag} steps={steps} rep={h:016x}");
    }
    {
        let mut pj = EncoderPlanJob::new(desc).unwrap();
        let mut steps = 0u64;
        let p = loop { steps += 1; if let Some(r) = pj.step() { break r.unwrap(); } };
        println!("P {tag} steps={steps} sym={}", p.is_symbolic() as u8);
    }
}

fn main() {
    let ks = [2u32, 3, 9, 17, 32, 48, 64, 65, 100, 200, 256, 300, 1000, 2500, 4096, 22000];
    for &k in &ks {
        for &(s, seed) in &[(64u32, 7u32), (1216, 0)] {
            if k > 4096 && s == 64 { continue; }
            for &loss in &[0u64, 3, 20] {
                case(false, k, s, seed + loss as u32, loss);
                case(true, k, s, 0, loss);
            }
        }
    }
}
