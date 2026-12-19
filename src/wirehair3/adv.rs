//! Inactivation-bound experiments (ignored; run with --ignored --nocapture).

use super::prf;
use super::solver::{self, RowSource, SolveError, Workspace};
use super::{build_graph, kernels, Descriptor};

struct Zero([u8; 64]);
impl RowSource for Zero {
    fn row(&self, _i: usize) -> &[u8] {
        &self.0
    }
}

/// (u, result) of a solve over `ids` with 64-byte zero rows.
pub(crate) fn probe(g: &solver::Graph, ids: &[u32], ws: &mut Workspace) -> (usize, Result<(), SolveError>) {
    let mut d = vec![0u8; g.pm.n as usize * 64];
    let r = solver::solve(g, kernels::select(), ids, &Zero([0; 64]), 64, ws, &mut d);
    (ws.last_inactive, r)
}

#[test]
#[ignore]
fn adv_explore() {
    let ks: Vec<u32> = std::env::var("WH3_ADV_K")
        .map(|v| v.split(',').map(|x| x.parse().unwrap()).collect())
        .unwrap_or_else(|_| vec![2, 16, 64, 256, 1748, 4096, 16384, 60000]);
    for &k in &ks {
        let desc = Descriptor::new(k as u64 * 64, 64, 1).unwrap();
        let g = build_graph(&desc).unwrap();
        let pm = g.pm;
        let mut ws = Workspace::default();
        let mut cols = [0 as prf::Col; 6];
        let sup = |id: u32, cols: &mut [prf::Col; 6]| prf::sample_support(&pm, &g.keys, id, cols, 0).unwrap() as usize;
        let extra = 16u32;
        // repairs only
        let ids: Vec<u32> = (k..2 * k + extra).collect();
        let mut rep = Vec::new();
        for m in [k, k + 4, k + extra] {
            rep.push(probe(&g, &ids[..m as usize], &mut ws));
        }
        // no hub columns, degree max
        let hub0 = pm.n - pm.p;
        let mut nohub = Vec::new();
        let mut id = k;
        while nohub.len() < (k + extra) as usize {
            let d = sup(id, &mut cols);
            if cols[..d].iter().all(|&c| (c as u32) < hub0) {
                nohub.push(id);
            }
            id += 1;
        }
        let nh = probe(&g, &nohub, &mut ws);
        // only intermediate (precode) region heavy: supports with most columns >= K
        let mut hi = Vec::new();
        let mut id = k;
        while hi.len() < (k + extra) as usize && id < k + 50_000_000 {
            let d = sup(id, &mut cols);
            if cols[..d].iter().filter(|&&c| (c as u32) >= k / 2).count() == d {
                hi.push(id);
            }
            id += 1;
        }
        let t = std::time::Instant::now();
        let hh = if hi.len() == (k + extra) as usize { format!("{:?}", probe(&g, &hi, &mut ws)) } else { "n/a".into() };
        let hh = format!("{hh} {:.1}ms", t.elapsed().as_secs_f64() * 1e3);
        println!("K={k} n={} p={} ucap={} rep(K,K+4,K+16)={:?} nohub={:?} hihalf={}", pm.n, pm.p, pm.default_ucap, rep, nh, hh);
    }
}

struct Xs(u64);
impl Xs {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

/// Adversarial packet-id sequences for one code: repairs only, repairs mixed
/// with "no hub column" repair ids (which push the inactive count past
/// `default_ucap`) at several rates, and shuffled lossy systematic packets
/// followed by such a mix. Each runs past the pool capacity.
pub(crate) fn scenarios(desc: &Descriptor, extra: u32) -> Vec<(String, Vec<u32>)> {
    let g = build_graph(desc).unwrap();
    let pm = g.pm;
    let k = pm.k;
    let hub0 = pm.n - pm.p;
    let mut cols = [0 as prf::Col; 6];
    let mut nohub_next = k + 1_000_000;
    let mut next_nohub = || loop {
        let id = nohub_next;
        nohub_next += 1;
        let d = prf::sample_support(&pm, &g.keys, id, &mut cols, 0).unwrap() as usize;
        if cols[..d].iter().all(|&c| (c as u32) < hub0) {
            return id;
        }
    };
    let total = (k + if extra == 0 { 16 } else { extra }) as usize + 4;
    let mut scen: Vec<(String, Vec<u32>)> = Vec::new();
    scen.push(("rep".into(), (k..k + total as u32).collect()));
    for (pi, &pm1000) in [20u64, 50, 60, 70, 80, 100, 200, 300, 500, 1000].iter().enumerate() {
        let mut rng = Xs(0x9e37_79b9_7f4a_7c15 ^ (pi as u64 + 1) * 0x1234_5678);
        let mut seq = k;
        let mut v = Vec::new();
        while v.len() < total {
            if rng.next() % 1000 < pm1000 {
                v.push(next_nohub());
            } else {
                v.push(seq);
                seq += 1;
            }
        }
        scen.push((format!("mix{pm1000}"), v));
    }
    let mut rng = Xs(0xdead_beef_cafe_f00d);
    let mut sys: Vec<u32> = (0..k).filter(|_| rng.next() % 3 != 0).collect();
    for i in (1..sys.len()).rev() {
        let j = (rng.next() % (i as u64 + 1)) as usize;
        sys.swap(i, j);
    }
    let mut v = sys;
    while v.len() < total {
        v.push(if rng.next() % 2 == 0 { next_nohub() } else { 2 * k + v.len() as u32 });
    }
    scen.push(("sysmix".into(), v));
    scen
}

/// The codes this grid covers: (K, max_extra_repairs); S = 64, seed 7.
pub(crate) const ADV_GRID: &[(u32, u32)] = &[(2, 0), (16, 0), (64, 0), (128, 0), (256, 0), (1748, 0), (1748, 64), (4096, 0), (16384, 0), (58369, 0), (60000, 16)];

/// Writes the id lists to `WH3_ADV_OUT` as `k{K}_s64_seed7_len{len}_x{extra}_{name}.ids`;
/// the oracle (`gen ids K S seed len FILE extra`, see WH3_UPSTREAM_DIFF.md) gives upstream's per-push results.
#[test]
#[ignore]
fn adv_gen() {
    let out = std::env::var("WH3_ADV_OUT").expect("WH3_ADV_OUT");
    std::fs::create_dir_all(&out).unwrap();
    for &(k, extra) in ADV_GRID {
        let len = k as u64 * 64 - 5;
        let desc = Descriptor::new(len, 64, 7).unwrap();
        for (name, v) in scenarios(&desc, extra) {
            let v: Vec<String> = v.iter().map(|x| x.to_string()).collect();
            std::fs::write(format!("{out}/k{k}_s64_seed7_len{len}_x{extra}_{name}.ids"), v.join("\n") + "\n").unwrap();
        }
    }
}

/// Upstream result codes (0 Success, 1 NeedMore, 9 PoolFull, ...) of ours.
fn code(r: &super::Result<super::DecodeStatus>) -> u32 {
    use super::{DecodeStatus, Error};
    match r {
        Ok(DecodeStatus::Decoded) => 0,
        Ok(DecodeStatus::NeedMore) => 1,
        Err(Error::InvalidInput) => 2,
        Err(Error::InvalidSize) => 3,
        Err(Error::BufferTooSmall) => 7,
        Err(Error::PoolFull) => 9,
        Err(Error::DuplicateConflict) => 10,
        Err(Error::BadSeed) => 11,
        Err(Error::NotReady) => 12,
        Err(_) => 99,
    }
}

/// Replays every scenario against the per-push results upstream gave
/// (tests/data/wirehair3/adversarial.txt: `K extra name code*count ...`).
#[test]
fn adversarial_push_results_match_upstream() {
    let data = include_str!("../../tests/data/wirehair3/adversarial.txt");
    let mut checked = 0;
    let mut cur: Option<((u32, u32), Vec<(String, Vec<u32>)>, Descriptor, Vec<u8>)> = None;
    for line in data.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (k, extra): (u32, u32) = (f[0].parse().unwrap(), f[1].parse().unwrap());
        if cur.as_ref().map(|c| c.0) != Some((k, extra)) {
            let len = k as u64 * 64 - 5;
            let desc = Descriptor::new(len, 64, 7).unwrap();
            let msgseed = k as u64 * 1000003 + 64 * 7 + 7;
            let mut st = msgseed | 1;
            let msg: Vec<u8> = (0..len)
                .map(|_| {
                    st ^= st << 13;
                    st ^= st >> 7;
                    st ^= st << 17;
                    st as u8
                })
                .collect();
            cur = Some(((k, extra), scenarios(&desc, extra), desc, msg));
        }
        let (_, scen, desc, msg) = cur.as_ref().unwrap();
        let enc = super::Encoder::new(*desc, msg).unwrap();
        let ids = &scen.iter().find(|s| s.0 == f[2]).unwrap().1;
        let mut want = Vec::new();
        for t in &f[3..] {
            let (c, n) = t.split_once('*').unwrap();
            want.extend(std::iter::repeat(c.parse::<u32>().unwrap()).take(n.parse().unwrap()));
        }
        assert_eq!(want.len(), ids.len(), "{line}");
        let mut dec = super::Decoder::new(*desc, extra).unwrap();
        let mut buf = vec![0u8; 64];
        for (i, &id) in ids.iter().enumerate() {
            let n = enc.emit_packet_into(id, &mut buf).unwrap();
            let got = code(&dec.push_packet(id, &buf[..n]));
            assert_eq!(got, want[i], "K={k} extra={extra} {} push #{i} (id {id})", f[2]);
        }
        checked += 1;
    }
    assert!(checked >= 60, "{checked}");
}
