//! `--link-profile cell`: a model of the cellular (T-Mobile 5G/LTE home internet) uplink behind
//! the Raspberry Pi hub, fitted to the plain-UDP measurement in /tmp/stp-pool-uplink (r2).
//!
//! What it models (all in wire bytes, one shared FIFO, no per-flow isolation):
//! - an optional Wi-Fi hop in front of the cell queue (`wifi_bps`, no loss);
//! - service only on a slot grid (`slot_ns`, 5 ms): every slot carries a random byte budget
//!   (gamma distributed around the current rate x slot, shape `slot_shape`) or is skipped
//!   (probability `skip`); what a slot does not use is lost (not work conserving across slots);
//! - a rate process that changes over seconds: piecewise constant epochs (exponential length,
//!   mean `epoch_ns`) with a log-normal factor (sd `rate_sigma`, clamped to `rate_min..rate_max`);
//! - access delay: a packet that finds the link idle for `idle_ns` waits a geometric number of
//!   extra slots (probability `access_skip` per slot);
//! - tail drop by WAITING TIME: a packet whose service would end more than `drop_ns` after its
//!   arrival is dropped at enqueue (the queue has no byte limit);
//! - in-order hold releases: (a) stalls (rate `stall_per_s`, exponential length, mean `stall_ns`)
//!   during which served packets are held and then released in one clump; (b) from a tail drop
//!   on, until a packet waits less than `hold_ns` again, deliveries are held to the next point of
//!   a `hold_period_ns` grid (the 200 ms clumps seen whenever the queue sits at its limit).
//! The service process (slots, rate, stalls) depends only on the seed and on time, never on the
//! traffic, so the same seed replays the same link for every candidate.
//!
//! Optional rough-link events (all off by default, so default results are unchanged; fitted in
//! /tmp/stp-pool-cell2-REPORT.md part A to the Pi runs' ping and ctl.csv series):
//! - big stalls (`bigstall_per_min`, length min + exp(mean), capped): the link serves NOTHING
//!   (capacity is lost); queued packets are kept, the waiting-time drop limit is extended by the
//!   stall time a packet sits through (the Pi saw pings wait 1.8 s in a stall and arrive);
//! - slow episodes (`slow_per_min`, length min + exp(mean), capped): the rate is multiplied by a
//!   factor drawn uniformly in slow_lo..slow_hi;
//! - `drop_scale`: the drop limit is divided by the current rate factor of slow episodes and
//!   --rate-change (a byte-like cap: r2's 1.5 MB burst at 100 KB/s waited 6.4 s);
//! - deterministic stalls (`stall_at`: start s, length s) for controlled experiments; a
//!   deterministic rate step is --rate-change T:F (e.g. 5:0.5,8:1).
//! Presets (`--cell-preset`): smooth (default, = the r2 fit), calm, rough.

#![allow(dead_code)]

use std::collections::VecDeque;

#[derive(Clone, Debug)]
pub struct CellCfg {
    pub rate_bps: f64,
    pub slot_ns: u64,
    pub slot_shape: f64,
    pub skip: f64,
    pub epoch_ns: u64,
    pub rate_sigma: f64,
    pub rate_min: f64,
    pub rate_max: f64,
    pub access_skip: f64,
    pub idle_ns: u64,
    pub drop_ns: u64,
    /// The drop limit is redrawn uniformly in drop_ns..drop_hi_ns every `drop_epoch_ns`
    /// (exponential); drop_hi_ns <= drop_ns = a fixed limit.
    pub drop_hi_ns: u64,
    pub drop_epoch_ns: u64,
    pub hold_ns: u64,
    /// While held (the queue is at its limit) the drop limit is this much higher: sustained
    /// overload waits ~0.93 s while a fresh burst is cut at ~0.83 s and its few later survivors
    /// come out 200-400 ms after the prefix.
    pub hold_extra_ns: u64,
    pub hold_period_ns: u64,
    pub stall_per_s: f64,
    pub stall_ns: u64,
    pub wifi_bps: f64,
    /// First slot of a busy period carries `boost_bytes` extra with probability boost_p_warm when
    /// the link was busy within `warm_ns`, else boost_p_cold (big first grant: 10 KB bursts often
    /// arrive in one clump).
    pub boost_bytes: u64,
    pub boost_p_warm: f64,
    pub boost_p_cold: f64,
    pub warm_ns: u64,
    /// A busy period that starts after an idle time >= warm_ns ramps its rate from
    /// ramp_f0 x to 1 x over ramp_ns (cold bursts are slower than the sustained rate).
    pub ramp_f0: f64,
    pub ramp_ns: u64,
    /// Mean spacing of packets released in the same slot (uniform 0.5..1.5 x); packets of a
    /// hold or stall clump come out 5 us apart.
    pub intra_ns: u64,
    pub seed: u64,
    /// (seconds since start, factor of rate_bps), in time order (--rate-change).
    pub rate_change: Vec<(f64, f64)>,
    pub bigstall_per_min: f64,
    pub bigstall_min_ns: u64,
    pub bigstall_mean_ns: u64,
    pub bigstall_max_ns: u64,
    pub slow_per_min: f64,
    pub slow_min_ns: u64,
    pub slow_mean_ns: u64,
    pub slow_max_ns: u64,
    pub slow_lo: f64,
    pub slow_hi: f64,
    pub drop_scale: bool,
    /// (start s, length s) since start: deterministic complete stalls (--cell-stall-at).
    pub stall_at: Vec<(f64, f64)>,
    pub preset: String,
    /// Overload-triggered stall (experimental, off = 0): when the queue first hits its limit (the hold
    /// regime turns on), with probability ovl_p the link stops completely for min + exp(mean) (<= max),
    /// starting after the packets already queued; not again until ovl_cool after it ended. Models the
    /// Pi's 0.5-1.5 s stalls right after overshooting s2 openings (part C of the CELL2 report).
    pub ovl_p: f64,
    pub ovl_min_ns: u64,
    pub ovl_mean_ns: u64,
    pub ovl_max_ns: u64,
    pub ovl_cool_ns: u64,
}

/// One rough-link event: a complete stall (factor 0) or a slow episode, [start, end) ns since t0.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Event {
    pub start: u64,
    pub end: u64,
    pub factor: f64,
}

/// Generates the big-stall and slow-episode processes in time order (RNG streams 7 and 8: the
/// other streams, and so the default link, are untouched).
#[derive(Clone)]
struct EventGen {
    rng_big: Rng,
    rng_slow: Rng,
    next_big: u64,
    next_slow: u64,
    /// generated events (incl. deterministic stalls), in start order per kind
    big: Vec<Event>,
    slow: Vec<Event>,
    rng_ovl: Rng,
    ovl_on: bool,
    ovl_free_at: u64,
}

impl EventGen {
    fn new(cfg: &CellCfg) -> Self {
        let mut g = EventGen {
            rng_big: Rng::new(cfg.seed, 7),
            rng_slow: Rng::new(cfg.seed, 8),
            next_big: u64::MAX,
            next_slow: u64::MAX,
            big: Vec::new(),
            slow: Vec::new(),
            rng_ovl: Rng::new(cfg.seed, 9),
            ovl_on: cfg.ovl_p > 0.0,
            ovl_free_at: 0,
        };
        for &(s, d) in &cfg.stall_at {
            let st = (s * 1e9) as u64;
            g.big.push(Event { start: st, end: st + (d * 1e9) as u64, factor: 0.0 });
        }
        if cfg.bigstall_per_min > 0.0 {
            g.next_big = g.rng_big.exp(60e9 / cfg.bigstall_per_min) as u64;
        }
        if cfg.slow_per_min > 0.0 {
            g.next_slow = g.rng_slow.exp(60e9 / cfg.slow_per_min) as u64;
        }
        g
    }
    /// Generate every event that starts at or before `t` (ns since t0).
    fn extend_to(&mut self, cfg: &CellCfg, t: u64) {
        while self.next_big <= t {
            let len = (cfg.bigstall_min_ns as f64 + self.rng_big.exp(cfg.bigstall_mean_ns as f64)).min(cfg.bigstall_max_ns as f64) as u64;
            let s = self.next_big;
            self.big.push(Event { start: s, end: s + len, factor: 0.0 });
            // next one starts after this one ends (Poisson in the time between events)
            self.next_big = s + len + self.rng_big.exp(60e9 / cfg.bigstall_per_min) as u64;
        }
        while self.next_slow <= t {
            let len = (cfg.slow_min_ns as f64 + self.rng_slow.exp(cfg.slow_mean_ns as f64)).min(cfg.slow_max_ns as f64) as u64;
            let f = cfg.slow_lo + (cfg.slow_hi - cfg.slow_lo) * self.rng_slow.u01();
            let s = self.next_slow;
            self.slow.push(Event { start: s, end: s + len, factor: f });
            self.next_slow = s + len + self.rng_slow.exp(60e9 / cfg.slow_per_min) as u64;
        }
    }
    fn active(&self) -> bool {
        self.ovl_on || !self.big.is_empty() || !self.slow.is_empty() || self.next_big != u64::MAX || self.next_slow != u64::MAX
    }
    /// Rate factor at `t` (0 inside a stall); call extend_to(t) first.
    fn factor_at(&self, t: u64) -> f64 {
        if self.big.iter().any(|e| e.start <= t && t < e.end) {
            return 0.0;
        }
        let mut f = 1.0;
        for e in self.slow.iter().rev() {
            if e.start <= t && t < e.end {
                f = e.factor;
                break;
            }
        }
        f
    }
    /// Slow-episode factor only (1 inside stalls) at `t`.
    fn slow_at(&self, t: u64) -> f64 {
        for e in self.slow.iter().rev() {
            if e.start <= t && t < e.end {
                return e.factor;
            }
        }
        1.0
    }
    /// Stall time inside [a, b) (ns since t0).
    fn stall_overlap(&self, a: u64, b: u64) -> u64 {
        let mut o = 0;
        for e in &self.big {
            let (s, x) = (e.start.max(a), e.end.min(b));
            if x > s {
                o += x - s;
            }
        }
        o
    }
}

impl CellCfg {
    /// Defaults = the values validated against r2 (see BENCH.md 'Cell link profile').
    pub fn defaults(rate_bps: f64) -> Self {
        CellCfg {
            rate_bps,
            slot_ns: 5_000_000,
            slot_shape: 3.0,
            skip: 0.08,
            epoch_ns: 200_000_000,
            rate_sigma: 0.35,
            rate_min: 0.3,
            rate_max: 2.0,
            access_skip: 0.38,
            idle_ns: 12_000_000,
            drop_ns: 780_000_000,
            drop_hi_ns: 880_000_000,
            drop_epoch_ns: 30_000_000,
            hold_ns: 750_000_000,
            hold_extra_ns: 100_000_000,
            hold_period_ns: 200_000_000,
            stall_per_s: 0.4,
            stall_ns: 30_000_000,
            wifi_bps: 40e6,
            boost_bytes: 10_000,
            boost_p_warm: 0.85,
            boost_p_cold: 0.5,
            warm_ns: 2_000_000_000,
            ramp_f0: 0.6,
            ramp_ns: 500_000_000,
            intra_ns: 170_000,
            seed: 1,
            rate_change: Vec::new(),
            bigstall_per_min: 0.0,
            bigstall_min_ns: 400_000_000,
            bigstall_mean_ns: 600_000_000,
            bigstall_max_ns: 6_000_000_000,
            slow_per_min: 0.0,
            slow_min_ns: 2_000_000_000,
            slow_mean_ns: 3_000_000_000,
            slow_max_ns: 30_000_000_000,
            slow_lo: 0.2,
            slow_hi: 0.5,
            drop_scale: false,
            stall_at: Vec::new(),
            preset: "smooth".to_string(),
            ovl_p: 0.0,
            ovl_min_ns: 500_000_000,
            ovl_mean_ns: 400_000_000,
            ovl_max_ns: 2_000_000_000,
            ovl_cool_ns: 1_000_000_000,
        }
    }
    /// Applies a named preset on top of the defaults (smooth | calm | rough), see part A of
    /// /tmp/stp-pool-cell2-REPORT.md.
    pub fn apply_preset(&mut self, name: &str) {
        match name {
            "smooth" => {}
            // Pi batches 12-12 ctl pc1-pc3 and 12-13 05:44-09:00: held stalls 0.7/min, mostly
            // 0.45-0.75 s; slow episodes 0.7/min, ~4 s.
            "calm" => {
                self.bigstall_per_min = 0.7;
                self.bigstall_min_ns = 400_000_000;
                self.bigstall_mean_ns = 150_000_000;
                self.bigstall_max_ns = 1_500_000_000;
                self.slow_per_min = 0.7;
                self.slow_lo = 0.35;
                self.slow_hi = 0.7;
                self.drop_scale = true;
            }
            // Pi batches pc4, lq1, pe1, pbs2, pf1 (the ones with couple10 5/5/1 and v5 12.75% loss):
            // held stalls 2.7/min, p50 0.87 s, 11% >= 2 s; slow episodes 1.7/min p50 4 s at 0.15-0.5 x.
            "rough" => {
                self.bigstall_per_min = 2.7;
                self.bigstall_min_ns = 400_000_000;
                self.bigstall_mean_ns = 600_000_000;
                self.bigstall_max_ns = 6_000_000_000;
                self.slow_per_min = 1.7;
                self.slow_lo = 0.2;
                self.slow_hi = 0.5;
                self.drop_scale = true;
            }
            // rough + overload-triggered stalls (experimental; see the CELL2 report part C)
            "rough-ovl" => {
                self.apply_preset("rough");
                self.ovl_p = 0.8;
            }
            p => panic!("--cell-preset {p}: expected smooth, calm, rough or rough-ovl"),
        }
        self.preset = name.to_string();
    }
    /// The rough-link events (big stalls, deterministic stalls, slow episodes) starting in the first
    /// `secs` seconds: the same schedule CellLink uses for this cfg (seconds since t0).
    pub fn event_schedule(&self, secs: f64) -> Vec<Event> {
        let mut g = EventGen::new(self);
        g.extend_to(self, (secs * 1e9) as u64);
        let mut v: Vec<Event> = g.big.into_iter().chain(g.slow).filter(|e| (e.start as f64) < secs * 1e9).collect();
        v.sort_by_key(|e| e.start);
        v
    }
    /// Reads the `--cell-*` options (defaults as above; the mean rate comes from the caller).
    pub fn from_args(args: &[String], rate_bps: f64) -> Self {
        fn get(args: &[String], name: &str, d: f64) -> f64 {
            match args.iter().position(|a| a == name) {
                Some(i) => args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or_else(|| panic!("bad value for {name}")),
                None => d,
            }
        }
        let mut d = CellCfg::defaults(rate_bps);
        if let Some(i) = args.iter().position(|a| a == "--cell-preset") {
            d.apply_preset(args.get(i + 1).expect("--cell-preset NAME"));
        }
        let ms = |x: u64| x as f64 / 1e6;
        let pairs = |name: &str| -> Vec<(f64, f64)> {
            match args.iter().position(|a| a == name) {
                Some(i) => args.get(i + 1).expect(name).split(',').filter(|s| !s.is_empty()).map(|s| {
                    let (a, b) = s.split_once(':').unwrap_or_else(|| panic!("{name} T:D,..."));
                    (a.parse().unwrap(), b.parse().unwrap())
                }).collect(),
                None => Vec::new(),
            }
        };
        CellCfg {
            rate_bps,
            slot_ns: (get(args, "--cell-slot-ms", ms(d.slot_ns)) * 1e6) as u64,
            slot_shape: get(args, "--cell-slot-shape", d.slot_shape),
            skip: get(args, "--cell-skip", d.skip),
            epoch_ns: (get(args, "--cell-epoch-ms", ms(d.epoch_ns)) * 1e6) as u64,
            rate_sigma: get(args, "--cell-rate-sigma", d.rate_sigma),
            rate_min: get(args, "--cell-rate-min", d.rate_min),
            rate_max: get(args, "--cell-rate-max", d.rate_max),
            access_skip: get(args, "--cell-access-skip", d.access_skip),
            idle_ns: (get(args, "--cell-idle-ms", ms(d.idle_ns)) * 1e6) as u64,
            drop_ns: (get(args, "--cell-drop-ms", ms(d.drop_ns)) * 1e6) as u64,
            drop_hi_ns: (get(args, "--cell-drop-hi-ms", ms(d.drop_hi_ns)) * 1e6) as u64,
            drop_epoch_ns: (get(args, "--cell-drop-epoch-ms", ms(d.drop_epoch_ns)) * 1e6) as u64,
            hold_ns: (get(args, "--cell-hold-ms", ms(d.hold_ns)) * 1e6) as u64,
            hold_extra_ns: (get(args, "--cell-hold-extra-ms", ms(d.hold_extra_ns)) * 1e6) as u64,
            hold_period_ns: (get(args, "--cell-hold-period-ms", ms(d.hold_period_ns)) * 1e6) as u64,
            stall_per_s: get(args, "--cell-stall-per-s", d.stall_per_s),
            stall_ns: (get(args, "--cell-stall-ms", ms(d.stall_ns)) * 1e6) as u64,
            wifi_bps: get(args, "--cell-wifi-mbit", d.wifi_bps / 1e6) * 1e6,
            boost_bytes: (get(args, "--cell-boost-kb", d.boost_bytes as f64 / 1e3) * 1e3) as u64,
            boost_p_warm: get(args, "--cell-boost-p-warm", d.boost_p_warm),
            boost_p_cold: get(args, "--cell-boost-p-cold", d.boost_p_cold),
            warm_ns: (get(args, "--cell-warm-ms", ms(d.warm_ns)) * 1e6) as u64,
            ramp_f0: get(args, "--cell-ramp-f0", d.ramp_f0),
            ramp_ns: (get(args, "--cell-ramp-ms", ms(d.ramp_ns)) * 1e6) as u64,
            intra_ns: (get(args, "--cell-intra-us", d.intra_ns as f64 / 1e3) * 1e3) as u64,
            seed: get(args, "--cell-seed", d.seed as f64) as u64,
            rate_change: Vec::new(),
            bigstall_per_min: get(args, "--cell-bigstall-per-min", d.bigstall_per_min),
            bigstall_min_ns: (get(args, "--cell-bigstall-min-ms", ms(d.bigstall_min_ns)) * 1e6) as u64,
            bigstall_mean_ns: (get(args, "--cell-bigstall-mean-ms", ms(d.bigstall_mean_ns)) * 1e6) as u64,
            bigstall_max_ns: (get(args, "--cell-bigstall-max-ms", ms(d.bigstall_max_ns)) * 1e6) as u64,
            slow_per_min: get(args, "--cell-slow-per-min", d.slow_per_min),
            slow_min_ns: (get(args, "--cell-slow-min-ms", ms(d.slow_min_ns)) * 1e6) as u64,
            slow_mean_ns: (get(args, "--cell-slow-mean-ms", ms(d.slow_mean_ns)) * 1e6) as u64,
            slow_max_ns: (get(args, "--cell-slow-max-ms", ms(d.slow_max_ns)) * 1e6) as u64,
            slow_lo: get(args, "--cell-slow-lo", d.slow_lo),
            slow_hi: get(args, "--cell-slow-hi", d.slow_hi),
            drop_scale: get(args, "--cell-drop-scale", if d.drop_scale { 1.0 } else { 0.0 }) != 0.0,
            stall_at: { let v = pairs("--cell-stall-at"); if v.is_empty() { d.stall_at.clone() } else { v } },
            preset: d.preset.clone(),
            ovl_p: get(args, "--cell-ovl-p", d.ovl_p),
            ovl_min_ns: (get(args, "--cell-ovl-min-ms", ms(d.ovl_min_ns)) * 1e6) as u64,
            ovl_mean_ns: (get(args, "--cell-ovl-mean-ms", ms(d.ovl_mean_ns)) * 1e6) as u64,
            ovl_max_ns: (get(args, "--cell-ovl-max-ms", ms(d.ovl_max_ns)) * 1e6) as u64,
            ovl_cool_ns: (get(args, "--cell-ovl-cool-ms", ms(d.ovl_cool_ns)) * 1e6) as u64,
        }
    }
    pub fn describe(&self) -> String {
        format!(
            "cell rate={:.3}Mbit slot={}ms shape={} skip={} epoch={}ms sigma={} clamp={}..{} access_skip={} idle={}ms drop={}..{}ms/{}ms hold={}ms+{}ms/{}ms stall={}/s x {}ms wifi={}Mbit boost={}B p={}/{} warm={}ms ramp={}x/{}ms seed={} preset={} bigstall={}/min x {}+exp({})<={}ms slow={}/min x {}+exp({})<={}ms f={}..{} drop_scale={} stall_at={:?} ovl_p={} ovl={}+exp({})<={}ms cool={}ms",
            self.rate_bps / 1e6, self.slot_ns as f64 / 1e6, self.slot_shape, self.skip, self.epoch_ns as f64 / 1e6,
            self.rate_sigma, self.rate_min, self.rate_max, self.access_skip, self.idle_ns as f64 / 1e6,
            self.drop_ns as f64 / 1e6, self.drop_hi_ns.max(self.drop_ns) as f64 / 1e6, self.drop_epoch_ns as f64 / 1e6, self.hold_ns as f64 / 1e6, self.hold_extra_ns as f64 / 1e6, self.hold_period_ns as f64 / 1e6,
            self.stall_per_s, self.stall_ns as f64 / 1e6, self.wifi_bps / 1e6, self.boost_bytes, self.boost_p_warm,
            self.boost_p_cold, self.warm_ns as f64 / 1e6, self.ramp_f0, self.ramp_ns as f64 / 1e6, self.seed,
            self.preset, self.bigstall_per_min, self.bigstall_min_ns as f64 / 1e6, self.bigstall_mean_ns as f64 / 1e6, self.bigstall_max_ns as f64 / 1e6,
            self.slow_per_min, self.slow_min_ns as f64 / 1e6, self.slow_mean_ns as f64 / 1e6, self.slow_max_ns as f64 / 1e6, self.slow_lo, self.slow_hi,
            self.drop_scale, self.stall_at, self.ovl_p, self.ovl_min_ns as f64 / 1e6, self.ovl_mean_ns as f64 / 1e6,
            self.ovl_max_ns as f64 / 1e6, self.ovl_cool_ns as f64 / 1e6
        )
    }
}

/// splitmix64: small, seedable, independent streams per purpose.
#[derive(Clone)]
pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64, stream: u64) -> Self {
        let mut r = Rng(seed ^ stream.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        r.next();
        r
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// Uniform in (0, 1).
    pub fn u01(&mut self) -> f64 {
        ((self.next() >> 11) as f64 + 0.5) / (1u64 << 53) as f64
    }
    pub fn normal(&mut self) -> f64 {
        let (u, v) = (self.u01(), self.u01());
        (-2.0 * u.ln()).sqrt() * (2.0 * std::f64::consts::PI * v).cos()
    }
    pub fn exp(&mut self, mean: f64) -> f64 {
        -mean * self.u01().ln()
    }
    /// Gamma(shape, scale 1/shape): mean 1 (Marsaglia-Tsang).
    pub fn gamma1(&mut self, shape: f64) -> f64 {
        if !shape.is_finite() || shape <= 0.0 || shape > 1e6 {
            return 1.0;
        }
        if shape < 1.0 {
            let g = self.gamma1(shape + 1.0) * (shape + 1.0);
            return g * self.u01().powf(1.0 / shape) / shape;
        }
        let d = shape - 1.0 / 3.0;
        let c = 1.0 / (9.0 * d).sqrt();
        loop {
            let x = self.normal();
            let v = (1.0 + c * x).powi(3);
            if v <= 0.0 {
                continue;
            }
            let u = self.u01();
            if u.ln() < 0.5 * x * x + d - d * v + d * v.ln() {
                return d * v / shape;
            }
        }
    }
}

pub enum Admit {
    /// Delivered at `release` (absolute, same clock as `t`); `backlog` bytes queued incl. this one.
    Fwd { release: u64, backlog: u64 },
    /// Tail drop: the wait would have exceeded drop_ns.
    Drop { backlog: u64 },
}

pub struct CellLink {
    pub cfg: CellCfg,
    t0: u64,
    rng_slot: Rng,
    rng_rate: Rng,
    rng_stall: Rng,
    rng_access: Rng,
    rng_drop: Rng,
    rng_intra: Rng,
    drop_end: u64,
    drop_cur: u64,
    // rate process
    epoch_end: u64,
    factor: f64,
    // slots: budgets of generated slots [cache_base, cache_base + cache.len())
    cache_base: u64,
    cache: VecDeque<u64>,
    // service cursor: next byte is served in slot cur_k, which has cur_rem bytes left
    cur_k: u64,
    cur_rem: u64,
    // stalls: current stall window [stall_s, stall_e) (generated in time order)
    stall_s: u64,
    stall_e: u64,
    // release bookkeeping
    last_release: u64,
    last_release_k: u64,
    wifi_free: u64,
    /// slot index where the current cold ramp started (u64::MAX: none)
    ramp_k: u64,
    /// set by a drop, cleared by a packet whose service wait is below hold_ns
    hold_on: bool,
    inq: VecDeque<(u64, u64)>, // (service end, wire) for the backlog figure
    backlog: u64,
    pub served_slots: u64,
    ev: EventGen,
}

impl CellLink {
    pub fn new(cfg: CellCfg, t0: u64) -> Self {
        let s = cfg.seed;
        let mut l = CellLink {
            t0,
            rng_slot: Rng::new(s, 1),
            rng_rate: Rng::new(s, 2),
            rng_stall: Rng::new(s, 3),
            rng_access: Rng::new(s, 4),
            rng_drop: Rng::new(s, 5),
            rng_intra: Rng::new(s, 6),
            drop_end: 0,
            drop_cur: 0,
            epoch_end: 0,
            factor: 1.0,
            cache_base: 0,
            cache: VecDeque::new(),
            cur_k: 0,
            cur_rem: 0,
            stall_s: 0,
            stall_e: 0,
            last_release: 0,
            last_release_k: u64::MAX,
            wifi_free: 0,
            hold_on: false,
            ramp_k: u64::MAX,
            inq: VecDeque::new(),
            backlog: 0,
            served_slots: 0,
            ev: EventGen::new(&cfg),
            cfg,
        };
        l.next_stall(0);
        l
    }
    fn next_stall(&mut self, after: u64) {
        if self.cfg.stall_per_s <= 0.0 || self.cfg.stall_ns == 0 {
            self.stall_s = u64::MAX;
            self.stall_e = u64::MAX;
            return;
        }
        let gap = self.rng_stall.exp(1e9 / self.cfg.stall_per_s) as u64;
        let len = self.rng_stall.exp(self.cfg.stall_ns as f64) as u64;
        self.stall_s = after + gap;
        self.stall_e = self.stall_s + len.max(self.cfg.slot_ns);
    }
    fn change_factor(&self, since_s: f64) -> f64 {
        let mut f = 1.0;
        for &(t, x) in &self.cfg.rate_change {
            if since_s >= t {
                f = x;
            }
        }
        f
    }
    /// Budget (bytes) of slot k, generated in slot order so the process depends only on the seed.
    fn budget(&mut self, k: u64) -> u64 {
        while self.cache_base + (self.cache.len() as u64) <= k {
            let kk = self.cache_base + self.cache.len() as u64;
            let ts = kk * self.cfg.slot_ns; // relative to t0
            while ts >= self.epoch_end {
                self.epoch_end += (self.rng_rate.exp(self.cfg.epoch_ns as f64) as u64).max(self.cfg.slot_ns);
                let s = self.cfg.rate_sigma;
                self.factor = (s * self.rng_rate.normal() - 0.5 * s * s).exp().clamp(self.cfg.rate_min, self.cfg.rate_max);
            }
            let skip = self.rng_slot.u01() < self.cfg.skip;
            let ef = if self.ev.active() {
                self.ev.extend_to(&self.cfg, ts);
                self.ev.factor_at(ts)
            } else {
                1.0
            };
            let b = if skip {
                0
            } else {
                let mean = self.cfg.rate_bps / 8.0 * self.cfg.slot_ns as f64 / 1e9 * self.factor
                    * self.change_factor(ts as f64 / 1e9)
                    / (1.0 - self.cfg.skip);
                (mean * ef * self.rng_slot.gamma1(self.cfg.slot_shape)) as u64
            };
            self.cache.push_back(b);
        }
        // drop slots the cursor can no longer use
        while self.cache_base < self.cur_k.min(k) && !self.cache.is_empty() {
            self.cache.pop_front();
            self.cache_base += 1;
        }
        self.cache[(k - self.cache_base) as usize]
    }
    /// Budget of slot k as seen by the current busy period (cold ramp applied).
    fn avail(&mut self, k: u64) -> u64 {
        let b = self.budget(k);
        if self.ramp_k == u64::MAX || self.cfg.ramp_ns == 0 {
            return b;
        }
        let since = (k - self.ramp_k.min(k)) * self.cfg.slot_ns;
        if since >= self.cfg.ramp_ns {
            self.ramp_k = u64::MAX;
            return b;
        }
        let f = self.cfg.ramp_f0 + (1.0 - self.cfg.ramp_f0) * since as f64 / self.cfg.ramp_ns as f64;
        (b as f64 * f) as u64
    }
    fn slot_time(&self, k: u64) -> u64 {
        self.t0 + k * self.cfg.slot_ns
    }
    /// A packet of `wire` bytes reaches the shaper at `t` (ns, same clock as t0).
    pub fn admit(&mut self, t: u64, wire: usize) -> Admit {
        let wire = wire as u64;
        // Wi-Fi hop to the router (no loss).
        let ta = if self.cfg.wifi_bps > 0.0 {
            let fin = t.max(self.wifi_free) + (wire as f64 * 8e9 / self.cfg.wifi_bps) as u64;
            self.wifi_free = fin;
            fin
        } else {
            t
        };
        while let Some(&(e, w)) = self.inq.front() {
            if e <= ta {
                self.inq.pop_front();
                self.backlog -= w;
            } else {
                break;
            }
        }
        let rel = ta.saturating_sub(self.t0);
        // first slot boundary strictly after arrival
        let ka = rel / self.cfg.slot_ns + 1;
        let (mut k, mut rem) = (self.cur_k, self.cur_rem);
        if k < ka {
            // the link is idle (the cursor lies behind the arrival): start a new busy period
            let idle_for = rel.saturating_sub(self.cur_k * self.cfg.slot_ns);
            k = ka;
            if idle_for >= self.cfg.idle_ns {
                while self.rng_access.u01() < self.cfg.access_skip {
                    k += 1;
                }
            }
            if idle_for >= self.cfg.warm_ns {
                self.ramp_k = k;
            }
            rem = self.avail(k);
            if idle_for >= self.cfg.idle_ns && self.cfg.boost_bytes > 0 {
                let p = if idle_for < self.cfg.warm_ns { self.cfg.boost_p_warm } else { self.cfg.boost_p_cold };
                if self.rng_access.u01() < p {
                    rem += self.cfg.boost_bytes;
                }
            }
        }
        let mut need = wire;
        while need > rem {
            need -= rem;
            k += 1;
            rem = self.avail(k);
        }
        rem -= need;
        let fin = self.slot_time(k);
        // drop limit process (time-driven: independent of traffic)
        while rel >= self.drop_end {
            self.drop_end += (self.rng_drop.exp(self.cfg.drop_epoch_ns.max(1) as f64) as u64).max(1);
            let (lo, hi) = (self.cfg.drop_ns, self.cfg.drop_hi_ns.max(self.cfg.drop_ns));
            self.drop_cur = lo + ((hi - lo) as f64 * self.rng_drop.u01()) as u64;
        }
        let mut limit = self.drop_cur + if self.hold_on { self.cfg.hold_extra_ns } else { 0 };
        if self.ev.active() {
            // stall time the packet sits through does not count against the waiting-time limit
            let fin_rel = fin - self.t0;
            self.ev.extend_to(&self.cfg, fin_rel);
            limit += self.ev.stall_overlap(rel, fin_rel);
            if self.cfg.drop_scale {
                limit = (limit as f64 / self.ev.slow_at(rel).max(0.05)) as u64;
            }
        }
        if self.cfg.drop_scale {
            let f = self.change_factor(rel as f64 / 1e9);
            if f > 0.0 && f < 1.0 {
                limit = (limit as f64 / f) as u64;
            }
        }
        if fin - t > limit {
            // the queue is at its limit: deliveries go to the hold grid from now on
            if !self.hold_on && self.ev.ovl_on && rel >= self.ev.ovl_free_at && self.ev.rng_ovl.u01() < self.cfg.ovl_p {
                // overload-triggered stall, from the first slot not generated yet (generated slots keep
                // their budgets, so the stall starts after the packets already scheduled)
                let st = (self.cache_base + self.cache.len() as u64) * self.cfg.slot_ns;
                let len = (self.cfg.ovl_min_ns as f64 + self.ev.rng_ovl.exp(self.cfg.ovl_mean_ns as f64)).min(self.cfg.ovl_max_ns as f64) as u64;
                self.ev.big.push(Event { start: st, end: st + len, factor: 0.0 });
                self.ev.ovl_free_at = st + len + self.cfg.ovl_cool_ns;
                eprintln!("CELL-TRIGGER start_s={:.3} len_s={:.3} at_s={:.3}", st as f64 / 1e9, len as f64 / 1e9, rel as f64 / 1e9);
            }
            self.hold_on = true;
            return Admit::Drop { backlog: self.backlog };
        }
        if fin - t < self.cfg.hold_ns {
            self.hold_on = false;
        }
        self.cur_k = k;
        self.cur_rem = rem;
        self.inq.push_back((fin, wire));
        self.backlog += wire;
        // release: stalls and the hold grid keep order (no overtaking)
        let mut release = fin;
        while self.stall_e <= fin {
            let e = self.stall_e;
            self.next_stall(e);
        }
        if self.stall_s <= fin {
            release = self.stall_e;
        }
        if self.hold_on && self.cfg.hold_period_ns > 0 {
            let p = self.cfg.hold_period_ns;
            release = self.t0 + (release - self.t0).div_ceil(p) * p;
        }
        let clump = release != fin; // held (stall or hold grid): released together
        let gap = if clump { 5_000 } else { (self.cfg.intra_ns as f64 * (0.5 + self.rng_intra.u01())) as u64 };
        if release <= self.last_release {
            release = self.last_release + gap;
        } else if k == self.last_release_k && !clump {
            release = release.max(self.last_release + gap);
        }
        self.last_release = release;
        self.last_release_k = k;
        Admit::Fwd { release, backlog: self.backlog }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(cfg: CellCfg, pps: f64, secs: f64) -> (usize, usize, Vec<u64>) {
        let mut l = CellLink::new(cfg, 0);
        let n = (pps * secs) as u64;
        let (mut ok, mut drop) = (0, 0);
        let mut rel = Vec::new();
        for i in 0..n {
            let t = (i as f64 * 1e9 / pps) as u64;
            match l.admit(t, 1248) {
                Admit::Fwd { release, .. } => {
                    ok += 1;
                    rel.push(release - t);
                }
                Admit::Drop { .. } => drop += 1,
            }
        }
        (ok, drop, rel)
    }
    #[test]
    fn deterministic_and_seeded() {
        let c = CellCfg::defaults(4.4e6);
        let a = run(c.clone(), 625.0, 5.0);
        let b = run(c.clone(), 625.0, 5.0);
        assert_eq!(a.2, b.2);
        let mut c2 = c;
        c2.seed = 2;
        assert_ne!(run(c2, 625.0, 5.0).2, a.2);
    }
    #[test]
    fn overload_drops_by_time_and_rate_near_mean() {
        let c = CellCfg::defaults(4.4e6);
        let (ok, drop, rel) = run(c.clone(), 625.0, 20.0);
        assert!(drop > 0);
        // service waits never exceed the drop limit (+ hold period + a stall)
        let max = *rel.iter().max().unwrap();
        assert!(max <= c.drop_ns + c.hold_period_ns + 1_000_000_000, "max {max}");
        let rate = ok as f64 * 1248.0 / 20.0;
        let mean = 4.4e6 / 8.0;
        assert!(rate > 0.7 * mean && rate < 1.3 * mean, "rate {rate}");
    }
    #[test]
    fn default_has_no_rough_events() {
        let c = CellCfg::defaults(4.4e6);
        assert!(c.event_schedule(600.0).is_empty());
        let mut r = c.clone();
        r.apply_preset("rough");
        let ev = r.event_schedule(600.0);
        let big = ev.iter().filter(|e| e.factor == 0.0).count();
        let slow = ev.len() - big;
        // 2.7/min and 1.7/min over 10 min (Poisson, loose bounds)
        assert!(big > 12 && big < 45, "big {big}");
        assert!(slow > 6 && slow < 30, "slow {slow}");
        assert_eq!(ev, r.event_schedule(600.0));
    }
    #[test]
    fn deterministic_stall_holds_everything_then_resumes() {
        let mut c = CellCfg::defaults(4.4e6);
        c.stall_per_s = 0.0;
        c.stall_at = vec![(2.0, 1.0)];
        let mut l = CellLink::new(c, 0);
        let mut rel = Vec::new();
        for i in 0..100u64 {
            let t = i * 50_000_000;
            match l.admit(t, 1248) {
                Admit::Fwd { release, .. } => rel.push((t, release)),
                Admit::Drop { .. } => panic!("drop at {t}"),
            }
        }
        // nothing comes out inside the stall; packets sent in it wait until its end
        assert!(rel.iter().all(|&(_, r)| !(r > 2_000_000_000 + 5_000_000 && r < 3_000_000_000)));
        let waited = rel.iter().filter(|&&(t, r)| t >= 2_000_000_000 && t < 2_900_000_000 && r >= 3_000_000_000).count();
        assert!(waited >= 17, "waited {waited}");
    }
    #[test]
    fn slow_episode_cuts_throughput_and_drop_scale_keeps_packets() {
        let mut c = CellCfg::defaults(4.4e6);
        c.rate_change = vec![(0.0, 0.25)];
        let (ok_time, _, _) = run(c.clone(), 625.0, 10.0);
        c.drop_scale = true;
        let (ok_scale, _, rel) = run(c, 625.0, 10.0);
        let r = ok_time as f64 * 1248.0 / 10.0;
        assert!(r < 0.4 * 4.4e6 / 8.0, "rate {r}");
        // with the byte-like limit packets wait ~4x longer and are kept rather than dropped early
        assert!(*rel.iter().max().unwrap() > 2_000_000_000);
        assert!(ok_scale >= ok_time);
    }
    #[test]
    fn overload_triggers_one_stall_then_cooldown() {
        let mut c = CellCfg::defaults(4.4e6);
        c.stall_per_s = 0.0;
        c.ovl_p = 1.0;
        c.ovl_cool_ns = 60_000_000_000;
        let mut l = CellLink::new(c.clone(), 0);
        // 2x overload for 3 s
        let mut last = 0;
        let mut gap = 0;
        for i in 0..3000u64 {
            if let Admit::Fwd { release, .. } = l.admit(i * 1_000_000, 1248) {
                if last > 0 && release > last {
                    gap = gap.max(release - last);
                }
                last = last.max(release);
            }
        }
        assert_eq!(l.ev.big.len(), 1);
        let e = l.ev.big[0];
        assert!(e.end - e.start >= 500_000_000 && e.end - e.start <= 2_000_000_000);
        assert!(gap >= 450_000_000, "gap {gap}");
        // off by default: no trigger
        c.ovl_p = 0.0;
        let mut l = CellLink::new(c, 0);
        for i in 0..3000u64 {
            l.admit(i * 1_000_000, 1248);
        }
        assert!(l.ev.big.is_empty());
    }
    #[test]
    fn light_load_no_drop_small_delay() {
        let (_, drop, rel) = run(CellCfg::defaults(4.4e6), 20.0, 10.0);
        assert_eq!(drop, 0);
        let mut r = rel.clone();
        r.sort();
        assert!(r[r.len() / 2] < 40_000_000);
    }
}
