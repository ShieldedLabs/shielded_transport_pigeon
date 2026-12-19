// Rust side of the C-vs-Rust PQ planning grid. To regenerate /tmp/pq_rust.txt:
// clone shielded_transport_pigeon at dd47e6c into a scratch dir, insert this module
// as the last item of mod target_validation in src/fec.rs, then
// cargo test --release --lib pq_dump; run.sh diffs it against the C pq_dump.
    #[cfg(test)]
    mod pq_dump {
        use super::*;
        use std::fmt::Write;
        const PPS: u64 = 1_000_000;
        const SRTT: u64 = 50_000_000;
        fn b(x: f64) -> String { format!("{:016x}", x.to_bits()) }
        fn pl(r: Result<Plan, String>) -> String {
            match r {
                Ok(p) => format!("{} {} {} {} {} {} {}", p.k, p.proactive, p.lower, p.upper, b(p.upper_probability), p.mix_threshold, p.mix_draw),
                Err(_) => "Err".into(),
            }
        }
        fn steady(pps: u64, srtt: u64) -> [f64; 17] {
            let w = pq_app_window_ns(srtt) as f64 / 1e9;
            std::array::from_fn(|k| pps as f64 * w * k as f64 / 16.)
        }
        fn state(rate_pps: u64, anchor_pps: u64, app: Option<(u64, u64)>, srtt: u64) -> RiskState {
            let st = RiskState::default();
            risk_rate(&st, rate_pps * PPS, anchor_pps * PPS, 'C', srtt, app.map(|(r, a)| (r * PPS, a * PPS, steady(r, srtt))));
            st
        }
        pub(crate) const PS: [f64; 9] = [0.001, 0.005, 0.01, 0.02, 0.0571, 0.1, 0.1666, 0.2, 0.3];
        pub(crate) const EPS: [f64; 4] = [0.002, 2e-4, 2e-7, 1e-12];
        pub(crate) const SS: [u64; 4] = [576, 1408, 9152, 65536];
        fn ks() -> Vec<u32> {
            let mut ks: Vec<u32> = (1..=64).collect();
            let mut x = 64f64;
            while x < 60000. { x *= 1.21; ks.push((x as u32).min(60000)); }
            ks.extend([200, 201, 230, 999, 1000, 1001, 1834, 25000, 32000, 32001, 58254, 60000, 60001]);
            ks.sort(); ks.dedup(); ks
        }
        #[test]
        fn dump() {
            let mut o = String::new();
            for (i, x) in [1e-300, 1e-20, 2e-6, 0.002, 0.3, 0.5, 0.7071, 1., 1.5, 2., 10., 1e10, 5e-324, 2.2e-308, 1.4142135623730951, 1.4142135623730954, 5., 300.].iter().enumerate() {
                writeln!(o, "ln {i} {}", b(ln_det(*x))).unwrap();
            }
            for (i, p) in [0., -0.1, 0.001, 0.01, 0.1, 0.3, 0.99, 1.0, 1.5, f64::NAN].iter().enumerate() {
                for n in 0..=9usize { writeln!(o, "sl {i} {n} {}", b(crate::fec_pq::symbol_loss(*p, n))).unwrap(); }
            }
            for ppm in [0u32, 1, 999, 1000, 10000, 123456, 300000, 999999, 1000000] {
                for n in 0..=8usize { writeln!(o, "slp {ppm} {n} {}", crate::fec_pq::symbol_loss_ppm(ppm, n)).unwrap(); }
            }
            let ks = ks();
            for &k in &ks { for (pi, &p) in PS.iter().enumerate() { for &s in &SS {
                for off in [0u64, 4096, 1 << 20, 32 << 20] {
                    let len = u64::from(k) * s;
                    writeln!(o, "cv {k} {pi} {s} {off} {}", b(pq_curve(k, p, off, len))).unwrap();
                }
            }}}
            for &k in &[1u32, 200, 201, 300, 999, 1000, 5000, 60000] { for (ei, e) in [0., 0.37, 3.5, 100.].iter().enumerate() { for (mi, m) in [0., 1.2, 50., 900.].iter().enumerate() {
                writeln!(o, "bl {k} {ei} {mi} {}", b(pq_blend(k, *e, *m))).unwrap();
            }}}
            for (ei, e) in [-1., 0., 0.365, 2.0, 2.5, 17.999999, 1e6].iter().enumerate() { for d in [0u64, 5, 1 << 62, 6733093969148473344, u64::MAX] {
                writeln!(o, "rs {ei} {d} {}", pl(Ok(pq_resolve(73, *e, d)))).unwrap();
            }}
            for &k in &ks { for (pi, &p) in PS.iter().enumerate() { for (ei, &eps) in EPS.iter().enumerate() {
                let r = pq_reserve(k, p, eps, PQ_MAX_PLAN_K);
                match r { Ok((h, dl, dh)) => writeln!(o, "rv {k} {pi} {ei} {h} {} {}", b(dl), b(dh)).unwrap(), Err(_) => writeln!(o, "rv {k} {pi} {ei} Err").unwrap() }
                writeln!(o, "pp {k} {pi} {ei} {}", pl(plan_with_policy(k, 2, CONFIG.0, draw(u64::from(k)), Some((p, Some(eps))), tv_override(), true))).unwrap();
                writeln!(o, "pt {k} {pi} {ei} {}", pl(plan_with_policy_max(k, 1, CONFIG.0, 7, Some((p, Some(eps))), tv_override(), MAX_TAIL_PLAN_K, true))).unwrap();
            }}}
            for &k in &ks { for (pi, &p) in PS.iter().enumerate() { for &s in &SS {
                let a = RiskAdmission { p_eff: p, ..Default::default() };
                let len = (u64::from(k) * s).min(u64::from(u32::MAX)) as u32;
                let total = 100u32 << 20;
                for (off, tot) in [(0u32, len), (0, total), (4096, total), (32 << 20, total)] {
                    writeln!(o, "ua {k} {pi} {s} {off} {tot} {}", pl(plan_at_unit_admission(k, 2, CONFIG.0, draw(9), a, off, len, tot, true))).unwrap();
                    writeln!(o, "us {k} {pi} {s} {off} {tot} {}", pl(plan_at_unit_slices(k, 2, CONFIG.0, draw(9), a, 0.73 * f64::from(k) * p, off, len, tot))).unwrap();
                }
            }}}
            // states: (rate, anchor, app, srtt)
            let sts: Vec<(u64, u64, Option<(u64, u64)>, u64)> = vec![
                (12_000, 10_000, None, SRTT), (10_000, 10_000, None, SRTT), (20_000, 10_000, None, SRTT),
                (1500, 10_000, Some((1500, 40_000)), SRTT), (0, 10_000, Some((0, 40_000)), SRTT),
                (4000, 10_000, Some((4000, 40_000)), SRTT), (700, 1000, None, 200_000_000), (90_000, 80_000, None, 1_000_000),
                (0, 0, None, 0), (12_000, 10_000, None, 0)];
            for (si, &(r, an, app, srtt)) in sts.iter().enumerate() {
                let st = state(r, an, app, srtt);
                for root in [3u64, 1000, 72_000] {
                    let a = risk_admission(&st, root);
                    writeln!(o, "ad {si} {root} {} {} {}", b(a.risk), b(a.p_eff), a.slow).unwrap();
                }
                for sym in [1u64, 576, 1408, 9152, 65536, 1 << 21] {
                    writeln!(o, "ss {si} {sym} {}", pq_slice_symbols(&st, sym)).unwrap();
                }
                for &k in &[1u32, 10, 100, 1000, 74_473, 100_000] { for rem in [0u32, 1, 5] { for sym in [0u32, 1408, 9152] {
                    match tail_plan(&st, k, rem, 2, draw(u64::from(k)), 0., true, sym) {
                        Ok(t) => writeln!(o, "tl {si} {k} {rem} {sym} {} {} {}", b(t.risk), t.k, t.added).unwrap(),
                        Err(_) => writeln!(o, "tl {si} {k} {rem} {sym} Err").unwrap(),
                    }
                }}}
            }
            // stp.rs pq slice walk (coding start, pq_slice_advance per sent source, pq_slice_settle)
            for (ci, &(k, len, off, total, r0, r1)) in [
                (5000u32, 7_040_000u64, 0u32, 7_040_000u32, 12_000u64, 15_000u64),
                (23_831, 33_554_432, 33_554_432, 104_857_600, 20_000, 9_000),
                (60_000, 33_554_432, 0, 104_857_600, 9_000, 30_000),
                (800, 1_126_400, 4096, 2_000_000, 11_000, 11_000),
                (100, 140_800, 0, 140_800, 0, 0),
            ].iter().enumerate() {
                let st = state(r0, 10_000, None, SRTT);
                let root_packets = u64::from(total).div_ceil(1408);
                let symbol = len.div_ceil(u64::from(k.max(1)));
                let slice = pq_slice_symbols(&st, symbol);
                if slice >= k { writeln!(o, "sw {ci} none").unwrap(); continue; }
                let (mut start, mut end, mut a, mut e, mut ps) = (0u32, slice, risk_admission(&st, root_packets), 0f64, 0f64);
                let (lf, kf) = (len as f64, f64::from(k));
                let byte = |id: u32| (f64::from(id) * lf / kf).round() as u64;
                let mut n = 0;
                for next_id in 1..=k {
                    if next_id == k / 2 { risk_rate(&st, r1 * PPS, 10_000 * PPS, 'C', SRTT, None); }
                    if next_id != end && next_id != k { continue; }
                    let (from, to) = (byte(start), byte(next_id));
                    let sources = next_id - start;
                    e += pq_curve(sources, a.p_eff, u64::from(off) + from, to - from);
                    ps += a.p_eff * f64::from(sources);
                    n += 1;
                    if next_id < k {
                        start = next_id;
                        end = next_id.saturating_add(pq_slice_symbols(&st, symbol)).min(k);
                        a = risk_admission(&st, root_packets);
                    }
                }
                let mut a2 = a;
                a2.p_eff = ps / f64::from(k.max(1));
                let plan = plan_at_unit_slices(k, 2, CONFIG.0, draw(ci as u64), a2, e, off, len as u32, total);
                writeln!(o, "sw {ci} {n} {} {} {}", b(e), b(ps), pl(plan)).unwrap();
            }
            std::fs::write("/tmp/pq_rust.txt", o).unwrap();
        }
    }
