//! Uncached (first-contact) pqIK3 handshake across emulated links: KeyFetch, ClientHello,
//! ServerHello and the first client message through a loopback link-emulator relay, one
//! fresh client and server pump per trial (the client's key cache is cold), with the
//! Noise IK handshake on the same links for comparison.
//!
//!   cargo run --release --example pq_links -- [--only a,b] [--trials N] [--par K]
//!       [--ik-trials N] [--seed S] [--out DIR] [--list]
//!
//! `--only` takes comma-separated substrings of profile names. Raw per-trial records go
//! to DIR/trials.jsonl (default target/pq_links), the summary to DIR/summary.md.
//!
//! The relay emulates each direction independently (up = client -> server):
//! - a fixed-rate serialiser with a tail-drop queue limited by WAITING TIME (a datagram that
//!   would wait more than `queue_ms` before serialisation is dropped: queue overflow), or the
//!   fitted cellular uplink model of examples/support/cell_link.rs;
//! - fixed one-way delay; a path MTU in IP bytes (UDP payload + 28);
//! - loss on the link after the queue (the datagram still uses link time): RANDOM independent
//!   loss (labelled as such everywhere), Gilbert-Elliott burst loss per packet (loss 1 in the
//!   bad state, 0 in the good state) or in time (exponential good/bad periods);
//! - optional in-order hold (Wei's 5G uplink, /Users/sam/stpdiag/testlogs/wei_link_emu.py): a
//!   sequence gap makes the receiver side hold later datagrams for `hold_ms`, then burst;
//! - optional periodic outages in both directions (LEO handovers).
//! Datagrams are classified from their first six bytes (PROTOCOL.md packet catalogue), so
//! the relay knows message, fragment index and copy (n-th send of that fragment).

#[path = "support/cell_link.rs"]
mod cell_link;

use cell_link::{Admit, CellCfg, CellLink};
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::io::Write;
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MS: u64 = 1_000_000;
const IP_UDP: usize = 28;
const MAGIC1: u64 = 0x50c1_9a1d_bb89;
const KF_SEL: u64 = MAGIC1 + 60;
const IK_SEL: u64 = 0xa91a_aca6_f0f9;
/// Copy spacing of one 448-byte datagram at 20, 0.8 and 0.08 Mbit/s (pq_wire::COPY_SPACING_NS).
const SPACING_NS: [u64; 3] = [179_200, 4_480_000, 44_800_000];
/// Idle gap before copies 2 and 3 (pq_wire::COPY_GAP_NS).
const COPY_GAP_NS: u64 = 10 * MS;
const APP_KF_ATTEMPTS: usize = 3;
/// `--seed`: mixed into every trial's loss/outage seed (the same seed replays the same patterns).
static SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
fn now_ns() -> u64 {
    EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

// ------------------------------------------------------------------ link configuration
#[derive(Clone, Debug)]
enum Burst {
    /// Per-packet Gilbert-Elliott: good->bad with p_gb, bad->good with p_bg.
    Pkt { p_gb: f64, p_bg: f64 },
    /// In time: exponential good and bad periods with these means.
    Time { good_ns: f64, bad_ns: f64 },
}
impl Burst {
    fn pkt(avg: f64, mean_burst: f64) -> Self {
        let p_bg = 1.0 / mean_burst;
        Burst::Pkt { p_gb: avg * p_bg / (1.0 - avg), p_bg }
    }
    fn time(avg: f64, bad_ms: f64) -> Self {
        let bad_ns = bad_ms * 1e6;
        Burst::Time { good_ns: bad_ns * (1.0 - avg) / avg, bad_ns }
    }
}
#[derive(Clone, Debug)]
struct Dir {
    rate_bps: f64,
    delay_ns: u64,
    queue_ns: u64,
    mtu: usize,
    loss: f64,
    burst: Option<Burst>,
    hold_ns: u64,
    cell: Option<(f64, &'static str)>,
}
fn dir(mbit: f64, delay_ms: f64, queue_ms: f64) -> Dir {
    Dir {
        rate_bps: mbit * 1e6,
        delay_ns: (delay_ms * 1e6) as u64,
        queue_ns: (queue_ms * 1e6) as u64,
        mtu: 1500,
        loss: 0.0,
        burst: None,
        hold_ns: 0,
        cell: None,
    }
}
impl Dir {
    fn mtu(mut self, m: usize) -> Self {
        self.mtu = m;
        self
    }
    fn loss(mut self, p: f64) -> Self {
        self.loss = p;
        self
    }
    fn burst(mut self, b: Burst) -> Self {
        self.burst = Some(b);
        self
    }
    fn hold(mut self, ms: f64) -> Self {
        self.hold_ns = (ms * 1e6) as u64;
        self
    }
    fn cell(mut self, mbit: f64, preset: &'static str) -> Self {
        self.cell = Some((mbit * 1e6, preset));
        self
    }
    fn describe(&self) -> String {
        let mut s = if let Some((r, p)) = self.cell {
            format!("cell-model {} Mbit ({p})", r / 1e6)
        } else {
            format!("{} Mbit q{} ms", self.rate_bps / 1e6, self.queue_ns / MS)
        };
        s += &format!(" d{} ms", self.delay_ns as f64 / 1e6);
        if self.mtu != 1500 {
            s += &format!(" mtu{}", self.mtu);
        }
        if self.loss > 0.0 {
            s += &format!(" RANDOM {}%", self.loss * 100.0);
        }
        match self.burst {
            Some(Burst::Pkt { p_gb, p_bg }) => {
                s += &format!(" GE-pkt {:.1}% b{:.0}", 100.0 * p_gb / (p_gb + p_bg), 1.0 / p_bg)
            }
            Some(Burst::Time { good_ns, bad_ns }) => {
                s += &format!(" GE-time {:.1}% bad{:.0}ms", 100.0 * bad_ns / (good_ns + bad_ns), bad_ns / 1e6)
            }
            None => {}
        }
        if self.hold_ns > 0 {
            s += &format!(" hold{} ms", self.hold_ns / MS);
        }
        s
    }
}
#[derive(Clone, Debug)]
struct Outage {
    period_ns: u64,
    lo_ns: u64,
    hi_ns: u64,
    /// First blip uniformly in this window after connect (None: uniform phase in the period).
    window: Option<(u64, u64)>,
}
#[derive(Clone, Debug)]
struct Profile {
    name: &'static str,
    /// "" or a class label: RANDOM-LOSS, burst, ...
    class: &'static str,
    up: Dir,
    down: Dir,
    outage: Option<Outage>,
    trials: usize,
}
fn sym(name: &'static str, class: &'static str, d: Dir, trials: usize) -> Profile {
    Profile { name, class, up: d.clone(), down: d, outage: None, trials }
}
fn asym(name: &'static str, class: &'static str, down: Dir, up: Dir, trials: usize) -> Profile {
    Profile { name, class, up, down, outage: None, trials }
}

fn profiles(n: usize) -> Vec<Profile> {
    let slow = (n * 3 / 4).max(1);
    let leo = |name, window| Profile {
        name,
        class: "outage",
        up: dir(10.0, 20.0, 100.0),
        down: dir(50.0, 20.0, 100.0),
        outage: Some(Outage { period_ns: 15_000 * MS, lo_ns: 50 * MS, hi_ns: 100 * MS, window }),
        trials: n,
    };
    let base20 = || dir(20.0, 20.0, 100.0);
    vec![
        sym("lan", "", dir(1000.0, 1.0, 1000.0), n),
        asym("fibre-cable", "", dir(100.0, 10.0, 50.0), dir(20.0, 10.0, 50.0), n),
        sym("wifi", "", dir(50.0, 5.0, 100.0), n),
        sym("wifi-bursty", "burst", dir(50.0, 5.0, 100.0).burst(Burst::pkt(0.01, 5.0)), n),
        asym("lte", "", dir(20.0, 30.0, 500.0), dir(5.0, 30.0, 500.0), n),
        asym(
            "wei-5g",
            "",
            dir(100.0, 10.0, 1000.0).mtu(1431),
            dir(4.0, 10.0, 1000.0).mtu(1431).hold(200.0),
            n,
        ),
        asym("cell-model-smooth", "", dir(100.0, 10.0, 1000.0), dir(0.0, 10.0, 0.0).cell(4.4, "smooth"), n),
        asym("cell-model-rough", "", dir(100.0, 10.0, 1000.0), dir(0.0, 10.0, 0.0).cell(4.4, "rough"), n),
        asym("3g", "", dir(1.0, 100.0, 500.0), dir(0.384, 100.0, 500.0), slow),
        sym("shallow-4M-q50", "shallow", dir(4.0, 25.0, 50.0), n),
        sym("shallow-1M-q20", "shallow", dir(1.0, 25.0, 20.0), n),
        sym("shallow-2M-q5", "shallow", dir(2.0, 25.0, 5.0), n),
        asym("dsl-8down-1up-q30", "shallow", dir(8.0, 15.0, 30.0), dir(1.0, 15.0, 30.0), n),
        asym("geo", "", dir(10.0, 300.0, 1000.0), dir(2.0, 300.0, 1000.0), slow),
        leo("leo", None),
        leo("leo-blip-in-hs", Some((0, 700 * MS))),
        sym("mtu576", "", base20().mtu(576), n),
        sym("mtu1280", "", base20().mtu(1280), n),
        sym("rand-1%", "RANDOM-LOSS", base20().loss(0.01), n),
        sym("rand-5%", "RANDOM-LOSS", base20().loss(0.05), n),
        sym("rand-10%", "RANDOM-LOSS", base20().loss(0.10), n),
        sym("rand-20%", "RANDOM-LOSS", base20().loss(0.20), n),
        sym("ge-2%-b3", "burst", base20().burst(Burst::pkt(0.02, 3.0)), n),
        sym("ge-2%-b10", "burst", base20().burst(Burst::pkt(0.02, 10.0)), n),
        sym("ge-5%-b3", "burst", base20().burst(Burst::pkt(0.05, 3.0)), n),
        sym("ge-5%-b10", "burst", base20().burst(Burst::pkt(0.05, 10.0)), n),
        sym("getime-2%-20ms", "burst", base20().burst(Burst::time(0.02, 20.0)), n),
        sym("getime-5%-50ms", "burst", base20().burst(Burst::time(0.05, 50.0)), n),
    ]
}

// ------------------------------------------------------------------ datagram classes
const K_KFREQ: u8 = 0;
const K_KF: u8 = 1;
const K_CH: u8 = 2;
const K_SH: u8 = 3;
const K_DATA: u8 = 4;
const K_IKHELLO: u8 = 5;
const K_IKREPLY: u8 = 6;
const KIND_NAMES: [&str; 7] = ["kfreq", "kf", "ch", "sh", "data", "ikhello", "ikreply"];

fn classify(up: bool, d: &[u8]) -> (u8, u8) {
    if d.len() < 6 {
        return (K_DATA, 0);
    }
    if up {
        let mut b = [0u8; 8];
        b[..6].copy_from_slice(&d[..6]);
        let sel = u64::from_le_bytes(b);
        if sel == KF_SEL {
            (K_KFREQ, 0)
        } else if sel >= MAGIC1 && sel < MAGIC1 + 60 && (sel - MAGIC1) % 2 == 0 {
            (K_CH, ((sel - MAGIC1) / 2) as u8)
        } else if sel == IK_SEL {
            (K_IKHELLO, 0)
        } else {
            (K_DATA, 0)
        }
    } else if d[2..5] == [0xff; 3] {
        match d[5] {
            c @ 0..=25 => (K_SH, c),
            c @ 0x40..=0x47 => (K_KF, c - 0x40),
            0xff => (K_IKREPLY, 0),
            _ => (K_DATA, 0),
        }
    } else {
        (K_DATA, 0)
    }
}

// Fates.
const F_FWD: u8 = 0;
const F_QUEUE: u8 = 1;
const F_MTU: u8 = 2;
const F_RANDOM: u8 = 3;
const F_BURST: u8 = 4;
const F_OUTAGE: u8 = 5;
const FATE_NAMES: [&str; 6] = ["fwd", "queue", "mtu", "random", "burst", "outage"];

#[derive(Clone, Copy, Debug)]
struct Rec {
    t: u64,
    up: bool,
    kind: u8,
    idx: u8,
    /// n-th send of this fragment by its sender (KeyFetch: within the current fetch attempt).
    occ: u16,
    /// KeyFetch attempt this datagram belongs to (number of KeyFetchRequests seen before).
    kf_attempt: u8,
    len: u16,
    fate: u8,
    /// Delivery time to the far endpoint, 0 if never delivered.
    deliver: u64,
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn u01(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
    fn exp(&mut self, mean: f64) -> f64 {
        -mean * (1.0 - self.u01()).ln()
    }
}

// ------------------------------------------------------------------ relay
struct LinkState {
    cfg: Dir,
    link_free: u64,
    cell: Option<CellLink>,
    ge_bad: bool,
    ge_flip: u64,
    // in-order hold (wei_link_emu.py)
    sn: u64,
    rx_deliv: u64,
    rx_next: u64,
    rx_reord: Option<u64>,
    buf: BTreeMap<u64, usize>,
}
enum Ev {
    Deliver { rec: usize },
    LinkOut { up: bool, sn: u64, rec: usize },
    Expire { up: bool, reord: u64 },
}
#[derive(Default)]
struct RelayOut {
    recs: Vec<Rec>,
    /// Relay event lateness: max and count over 1 ms.
    late_max_ns: u64,
    late_over_1ms: u64,
    outages: Vec<(u64, u64)>,
}
struct Relay {
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<RelayOut>>,
    port: u16,
}
impl Relay {
    fn start(p: &Profile, seed: u64, t0: u64, client: SocketAddr, server: SocketAddr) -> Self {
        let sock = UdpSocket::bind("[::1]:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let p = p.clone();
        let join = std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || relay_loop(p, seed, t0, sock, client, server, st))
            .unwrap();
        Relay { stop, join: Some(join), port }
    }
    fn finish(mut self) -> RelayOut {
        self.stop.store(true, Ordering::Release);
        self.join.take().unwrap().join().unwrap()
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

struct RelayCore {
    links: [LinkState; 2], // [down, up]
    heap: BinaryHeap<Reverse<(u64, u64, usize)>>,
    evs: Vec<Option<Ev>>,
    free_evs: Vec<usize>,
    seq: u64,
    payloads: Vec<Option<Vec<u8>>>,
    out: RelayOut,
}
impl RelayCore {
    fn at(&mut self, t: u64, ev: Ev) {
        self.seq += 1;
        let slot = if let Some(s) = self.free_evs.pop() {
            self.evs[s] = Some(ev);
            s
        } else {
            self.evs.push(Some(ev));
            self.evs.len() - 1
        };
        self.heap.push(Reverse((t, self.seq, slot)));
    }
    fn send_up(&mut self, now: u64, up: bool, rec: usize) {
        let d = self.links[up as usize].cfg.delay_ns;
        self.at(now + d, Ev::Deliver { rec });
    }
    fn link_out(&mut self, now: u64, up: bool, sn: u64, rec: usize) {
        let l = &mut self.links[up as usize];
        if l.cfg.hold_ns == 0 {
            self.send_up(now, up, rec);
            return;
        }
        l.buf.insert(sn, rec);
        l.rx_next = l.rx_next.max(sn + 1);
        if sn == l.rx_deliv {
            self.flush(now, up);
        }
        let l = &mut self.links[up as usize];
        if l.rx_reord.is_some_and(|r| l.rx_deliv >= r) {
            l.rx_reord = None;
        }
        if l.rx_reord.is_none() && l.rx_deliv < l.rx_next {
            l.rx_reord = Some(l.rx_next);
            let (r, h) = (l.rx_next, l.cfg.hold_ns);
            self.at(now + h, Ev::Expire { up, reord: r });
        }
    }
    fn flush(&mut self, now: u64, up: bool) {
        loop {
            let l = &mut self.links[up as usize];
            let Some(rec) = l.buf.remove(&l.rx_deliv) else { break };
            l.rx_deliv += 1;
            self.send_up(now, up, rec);
        }
    }
    fn expire(&mut self, now: u64, up: bool, reord: u64) {
        let l = &mut self.links[up as usize];
        if l.rx_reord != Some(reord) {
            return;
        }
        let held: Vec<u64> = l.buf.range(..reord).map(|(k, _)| *k).collect();
        for sn in held {
            let rec = self.links[up as usize].buf.remove(&sn).unwrap();
            self.send_up(now, up, rec);
        }
        let l = &mut self.links[up as usize];
        l.rx_deliv = l.rx_deliv.max(reord);
        self.flush(now, up);
        let l = &mut self.links[up as usize];
        l.rx_reord = None;
        if l.rx_deliv < l.rx_next {
            l.rx_reord = Some(l.rx_next);
            let (r, h) = (l.rx_next, l.cfg.hold_ns);
            self.at(now + h, Ev::Expire { up, reord: r });
        }
    }
}

fn relay_loop(
    p: Profile,
    seed: u64,
    t0: u64,
    sock: UdpSocket,
    client: SocketAddr,
    server: SocketAddr,
    stop: Arc<AtomicBool>,
) -> RelayOut {
    let mut rng = Rng(seed);
    let mk = |cfg: &Dir, rng: &mut Rng| LinkState {
        cell: cfg.cell.map(|(r, preset)| {
            let mut c = CellCfg::defaults(r);
            if preset != "smooth" {
                c.apply_preset(preset);
            }
            c.seed = rng.next();
            CellLink::new(c, t0)
        }),
        cfg: cfg.clone(),
        link_free: 0,
        ge_bad: false,
        ge_flip: 0,
        sn: 0,
        rx_deliv: 0,
        rx_next: 0,
        rx_reord: None,
        buf: BTreeMap::new(),
    };
    let down = mk(&p.down, &mut rng);
    let up = mk(&p.up, &mut rng);
    let mut c = RelayCore {
        links: [down, up],
        heap: BinaryHeap::new(),
        evs: Vec::new(),
        free_evs: Vec::new(),
        seq: 0,
        payloads: Vec::new(),
        out: RelayOut::default(),
    };
    // Outage windows over the next 120 s.
    if let Some(o) = &p.outage {
        let mut s = match o.window {
            Some((a, b)) => t0 + a + (rng.u01() * (b - a) as f64) as u64,
            None => t0 + (rng.u01() * o.period_ns as f64) as u64,
        };
        while s < t0 + 120_000 * MS {
            let len = o.lo_ns + (rng.u01() * (o.hi_ns - o.lo_ns) as f64) as u64;
            c.out.outages.push((s, s + len));
            s += o.period_ns;
        }
    }
    let mut occ: HashMap<(bool, u8, u8), u16> = HashMap::new();
    let mut kf_attempt = 0u8;
    let mut buf = vec![0u8; 65536];
    let mut last_activity = now_ns();
    while !stop.load(Ordering::Relaxed) {
        let mut got = false;
        loop {
            let Ok((len, src)) = sock.recv_from(&mut buf) else { break };
            got = true;
            let t = now_ns();
            let up = if src == client {
                true
            } else if src == server {
                false
            } else {
                continue;
            };
            let d = &buf[..len];
            let (kind, idx) = classify(up, d);
            if kind == K_KFREQ {
                kf_attempt += 1;
                occ.retain(|k, _| k.1 != K_KF);
            }
            let o = occ.entry((up, kind, idx)).or_insert(0);
            *o += 1;
            let rec = Rec {
                t,
                up,
                kind,
                idx,
                occ: *o,
                kf_attempt,
                len: len as u16,
                fate: F_FWD,
                deliver: 0,
            };
            let ri = c.out.recs.len();
            c.out.recs.push(rec);
            c.payloads.push(None);
            let wire = len + IP_UDP;
            let outage = c.out.outages.iter().any(|&(a, b)| t >= a && t < b);
            let l = &mut c.links[up as usize];
            let fate;
            if outage {
                fate = F_OUTAGE;
            } else if wire > l.cfg.mtu {
                fate = F_MTU;
            } else {
                // Queue admission.
                let depart = if let Some(cell) = l.cell.as_mut() {
                    match cell.admit(t, wire) {
                        Admit::Fwd { release, .. } => Some(release),
                        Admit::Drop { .. } => None,
                    }
                } else if l.cfg.rate_bps > 0.0 {
                    let wait = l.link_free.saturating_sub(t);
                    if wait > l.cfg.queue_ns {
                        None
                    } else {
                        let fin = l.link_free.max(t) + (wire as f64 * 8e9 / l.cfg.rate_bps) as u64;
                        l.link_free = fin;
                        Some(fin)
                    }
                } else {
                    Some(t)
                };
                let sn = l.sn;
                l.sn += 1;
                match depart {
                    None => fate = F_QUEUE,
                    Some(dep) => {
                        // Loss on the link (after the queue).
                        let lost_burst = match l.cfg.burst {
                            Some(Burst::Pkt { p_gb, p_bg }) => {
                                let u = rng.u01();
                                l.ge_bad = if l.ge_bad { u >= p_bg } else { u < p_gb };
                                l.ge_bad
                            }
                            Some(Burst::Time { good_ns, bad_ns }) => {
                                if l.ge_flip == 0 {
                                    l.ge_bad = rng.u01() < bad_ns / (good_ns + bad_ns);
                                    let m = if l.ge_bad { bad_ns } else { good_ns };
                                    l.ge_flip = t0 + rng.exp(m) as u64;
                                }
                                while l.ge_flip <= dep {
                                    l.ge_bad = !l.ge_bad;
                                    let m = if l.ge_bad { bad_ns } else { good_ns };
                                    l.ge_flip += rng.exp(m).max(1.0) as u64;
                                }
                                l.ge_bad
                            }
                            None => false,
                        };
                        if lost_burst {
                            fate = F_BURST;
                        } else if l.cfg.loss > 0.0 && rng.u01() < l.cfg.loss {
                            fate = F_RANDOM;
                        } else {
                            fate = F_FWD;
                            c.payloads[ri] = Some(d.to_vec());
                            c.at(dep, Ev::LinkOut { up, sn, rec: ri });
                        }
                    }
                }
            }
            c.out.recs[ri].fate = fate;
        }
        let t = now_ns();
        while let Some(&Reverse((due, _, slot))) = c.heap.peek() {
            if due > t {
                break;
            }
            c.heap.pop();
            let late = t - due;
            c.out.late_max_ns = c.out.late_max_ns.max(late);
            if late > MS {
                c.out.late_over_1ms += 1;
            }
            let ev = c.evs[slot].take().unwrap();
            c.free_evs.push(slot);
            match ev {
                Ev::Deliver { rec } => {
                    let r = &mut c.out.recs[rec];
                    r.deliver = t;
                    let dst = if r.up { server } else { client };
                    if let Some(d) = c.payloads[rec].take() {
                        let _ = sock.send_to(&d, dst);
                    }
                }
                Ev::LinkOut { up, sn, rec } => c.link_out(t, up, sn, rec),
                Ev::Expire { up, reord } => c.expire(t, up, reord),
            }
            got = true;
        }
        if got {
            last_activity = now_ns();
        }
        // Spin while anything is pending or traffic was recent; otherwise nap briefly.
        let next_due = c.heap.peek().map(|r| r.0.0);
        let t = now_ns();
        let busy = t - last_activity < 60 * MS || next_due.is_some_and(|d| d < t + 2 * MS);
        if busy {
            std::hint::spin_loop();
        } else {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    c.out
}

// ------------------------------------------------------------------ pumps
static PORT_LOCK: Mutex<()> = Mutex::new(());
fn free_port() -> u16 {
    UdpSocket::bind("[::1]:0").unwrap().local_addr().unwrap().port()
}
fn make_pump(keys: Vec<IdentityKeyPair>) -> (Pump, LockfreeEndpoint, u16) {
    let _g = PORT_LOCK.lock().unwrap();
    let port = free_port();
    let (pump, mut ep) = new_pump_with_options(
        port,
        None,
        (1_000_000, 64 << 20, 64 << 20),
        1 << 20,
        NetworkThreadOptions {
            rings: RingConfig { send: 1024, control: 256, receive: 4096 },
            ..Default::default()
        },
    );
    for k in &keys {
        assert!(ep.try_listen(k));
    }
    (pump, ep, port)
}
struct Worker {
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}
impl Worker {
    fn start(mut pump: Pump, name: &str) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let join = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                while !s.load(Ordering::Acquire) {
                    pump.run_for(Duration::from_millis(20));
                }
            })
            .unwrap();
        Worker { stop, join: Some(join) }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

// ------------------------------------------------------------------ one trial
#[derive(Clone, Debug, Default)]
struct Trial {
    profile: String,
    class: String,
    proto: &'static str,
    trial: usize,
    /// "ok", "KeyFetchFailed", "TimedOut", "other:..."
    outcome: String,
    /// Outcome of the first connect call.
    first: String,
    attempts: usize,
    connect_ms: f64,
    server_confirm_ms: f64,
    /// From the successful attempt's connect call to delivery of the KeyFetch fragment that
    /// completed the blob at the client.
    kf_ms: f64,
    /// Copy (1..3, 4+ = resend/restart) whose datagram completed each message at its receiver.
    kf_copy: u16,
    ch_copy: u16,
    sh_copy: u16,
    ch_resends: u16,
    sh_restarts: u16,
    /// ServerHello datagrams held back behind ClientHello deliveries (the signature of the removed
    /// anti-amplification budget; a check that nothing holds the flight back), and total hold.
    budget_held: u32,
    budget_held_ms: f64,
    first_msg_fate: i8,
    /// Why each failed KeyFetch attempt failed: "req" (the single KeyFetchRequest was lost) or
    /// "fragN" (all three copies of KeyFetchResponse fragment N lost), joined with '+'.
    kf_fail_cause: String,
    bytes_up: u64,
    bytes_down: u64,
    dgrams_up: u64,
    dgrams_down: u64,
    /// Drops of handshake datagrams by fate (index = FATE_NAMES), up and down.
    drops_up: [u32; 6],
    drops_down: [u32; 6],
    /// ClientHello copy-1 send span at the relay (expected 10.4 ms for 30 at 0.358 ms).
    ch_copy1_span_ms: f64,
    late_max_ms: f64,
    late_over_1ms: u64,
}

fn trial(p: &Profile, proto: &'static str, n: usize) -> (Trial, RelayOut) {
    let pq = proto == "pq";
    let key = || {
        let m = if pq { CONNECT_MAGIC1_PQ3 } else { CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b };
        new_keypair_from_connect_magic1(m).unwrap()
    };
    let rx_key = key();
    let (rx_pump, mut rx, rx_port) = make_pump(vec![rx_key.clone()]);
    let rx_worker = Worker::start(rx_pump, "server");
    let tx_key = key();
    let (tx_pump, mut tx, tx_port) = make_pump(vec![tx_key.clone()]);
    let client = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), tx_port);
    let server = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rx_port);
    let mut h = std::collections::hash_map::DefaultHasher::new();
    std::hash::Hash::hash(&(p.name, proto, n, SEED.load(Ordering::Relaxed)), &mut h);
    let seed = std::hash::Hasher::finish(&h);
    let t0 = now_ns();
    let relay = Relay::start(p, seed, t0, client, server);
    let tx_worker = Worker::start(tx_pump, "client");
    std::thread::sleep(Duration::from_millis(5));
    let address = STPAddress::from(Ipv6Addr::LOCALHOST, relay.port, &rx_key);

    let mut r = Trial {
        profile: p.name.into(),
        class: p.class.into(),
        proto,
        trial: n,
        first_msg_fate: -1,
        ..Default::default()
    };
    let start = now_ns();
    let mut attempt_start = start;
    let mut connected_at = 0u64;
    let mut confirm_at = 0u64;
    assert!(tx.try_connect(&tx_key, address.clone()));
    r.attempts = 1;
    let hard = Instant::now() + Duration::from_secs(120);
    loop {
        let mut done = false;
        while let Some(ev) = tx.try_recv() {
            match ev {
                Event::Connected { .. } => {
                    connected_at = now_ns();
                    r.outcome = "ok".into();
                    done = true;
                }
                Event::ConnectFailed { reason, .. } => {
                    let s = format!("{reason:?}");
                    if r.first.is_empty() {
                        r.first = s.clone();
                    }
                    if reason == ConnectFailure::KeyFetchFailed && r.attempts < APP_KF_ATTEMPTS {
                        r.attempts += 1;
                        attempt_start = now_ns();
                        assert!(tx.try_connect(&tx_key, address.clone()));
                    } else {
                        r.outcome = s;
                        done = true;
                    }
                }
                _ => {}
            }
        }
        while let Some(ev) = rx.try_recv() {
            if let Event::Connected { .. } = ev {
                confirm_at = now_ns();
            }
        }
        if done {
            break;
        }
        if Instant::now() > hard {
            r.outcome = "harness-timeout".into();
            break;
        }
        std::thread::sleep(Duration::from_micros(100));
    }
    if r.first.is_empty() {
        r.first = r.outcome.clone();
    }
    // Let the server confirm and the remaining copies finish (only handshake datagrams count).
    if connected_at > 0 {
        let deadline = Instant::now() + Duration::from_secs(6);
        while confirm_at == 0 && Instant::now() < deadline {
            while let Some(ev) = rx.try_recv() {
                if let Event::Connected { .. } = ev {
                    confirm_at = now_ns();
                }
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        let rtt = p.up.delay_ns + p.down.delay_ns;
        std::thread::sleep(Duration::from_nanos((2 * rtt + 400 * MS).min(1500 * MS)));
    }
    drop(tx_worker);
    drop(rx_worker);
    let out = relay.finish();
    r.connect_ms = if connected_at > 0 { (connected_at - start) as f64 / 1e6 } else { f64::NAN };
    r.server_confirm_ms = if confirm_at > 0 { (confirm_at - start) as f64 / 1e6 } else { f64::NAN };
    analyse(&mut r, &out, attempt_start, connected_at);
    r.late_max_ms = out.late_max_ns as f64 / 1e6;
    r.late_over_1ms = out.late_over_1ms;
    (r, out)
}

fn analyse(r: &mut Trial, out: &RelayOut, attempt_start: u64, connected_at: u64) {
    let recs = &out.recs;
    let last_kf = recs.iter().filter(|x| x.kind == K_KFREQ).count() as u8;
    // Completion: the delivery that completes a message, and its copy.
    let complete = |kind: u8, n: usize, attempt: Option<u8>| -> Option<(u64, u16)> {
        let mut v: Vec<&Rec> = recs
            .iter()
            .filter(|x| x.kind == kind && x.deliver > 0 && attempt.is_none_or(|a| x.kf_attempt == a))
            .collect();
        v.sort_by_key(|x| x.deliver);
        let mut have = vec![false; n];
        let mut cnt = 0;
        for x in v {
            if !have[x.idx as usize] {
                have[x.idx as usize] = true;
                cnt += 1;
                if cnt == n {
                    return Some((x.deliver, x.occ));
                }
            }
        }
        None
    };
    if let Some((t, occ)) = complete(K_KF, 8, Some(last_kf)) {
        r.kf_ms = (t.saturating_sub(attempt_start)) as f64 / 1e6;
        r.kf_copy = occ;
    } else {
        r.kf_ms = f64::NAN;
    }
    r.ch_copy = complete(K_CH, 30, None).map_or(0, |c| c.1);
    r.sh_copy = complete(K_SH, 26, None).map_or(0, |c| c.1);
    if r.proto == "ik" {
        r.ch_copy = complete(K_IKHELLO, 1, None).map_or(0, |c| c.1);
        r.sh_copy = complete(K_IKREPLY, 1, None).map_or(0, |c| c.1);
    }
    let max_occ = |k: u8| recs.iter().filter(|x| x.kind == k).map(|x| x.occ).max().unwrap_or(0);
    r.ch_resends = max_occ(K_CH).saturating_sub(1) / 3;
    r.sh_restarts = max_occ(K_SH).saturating_sub(1) / 3;
    // First client message: the first up data datagram after Connected-side completion.
    if let Some(x) = recs.iter().find(|x| x.up && x.kind == K_DATA) {
        r.first_msg_fate = x.fate as i8;
    }
    // Bytes of handshake datagrams (all copies, resends, KeyFetch attempts, first message).
    let mut first_data_seen = false;
    for x in recs {
        let hs = match x.kind {
            K_DATA if x.up && !first_data_seen => {
                first_data_seen = true;
                true
            }
            K_DATA => false,
            _ => true,
        };
        if !hs {
            continue;
        }
        if x.up {
            r.bytes_up += x.len as u64;
            r.dgrams_up += 1;
            if x.fate != F_FWD {
                r.drops_up[x.fate as usize] += 1;
            }
        } else {
            r.bytes_down += x.len as u64;
            r.dgrams_down += 1;
            if x.fate != F_FWD {
                r.drops_down[x.fate as usize] += 1;
            }
        }
    }
    let ch1: Vec<u64> = recs.iter().filter(|x| x.kind == K_CH && x.occ == 1).map(|x| x.t).collect();
    if ch1.len() == 30 {
        r.ch_copy1_span_ms = (ch1[29] - ch1[0]) as f64 / 1e6;
    }
    // Held back: a ServerHello datagram counts if it left exactly when
    // the server's received ClientHello count reached its own sent count (within 1.5 ms of that
    // ClientHello delivery) and later than its pacing slot would have put it.
    let mut chd: Vec<u64> = recs.iter().filter(|x| x.kind == K_CH && x.deliver > 0).map(|x| x.deliver).collect();
    chd.sort();
    let sh: Vec<&Rec> = recs.iter().filter(|x| x.kind == K_SH).collect();
    for k in 1..sh.len() {
        let (prev, cur) = (sh[k - 1], sh[k]);
        let copy_of = |x: &Rec| ((x.occ as usize - 1) % 3).min(2);
        let expect = if cur.idx == 0 { SPACING_NS[copy_of(prev)] + COPY_GAP_NS } else { SPACING_NS[copy_of(cur)] };
        let gap = cur.t - prev.t;
        let before = chd.partition_point(|&d| d <= cur.t);
        let sent = k + 1;
        if before == sent && gap > expect + MS && cur.t - chd[sent - 1] < 1_500_000 {
            r.budget_held += 1;
            r.budget_held_ms += (gap - expect) as f64 / 1e6;
        }
    }
    let _ = connected_at;
    let mut causes = Vec::new();
    let attempts = if r.outcome == "ok" { last_kf.saturating_sub(1) } else { last_kf };
    for a in 1..=attempts {
        let req = recs.iter().find(|x| x.kind == K_KFREQ && x.kf_attempt == a);
        if req.is_some_and(|x| x.deliver == 0) {
            causes.push("req".to_string());
            continue;
        }
        let mut got = [false; 8];
        for x in recs.iter().filter(|x| x.kind == K_KF && x.kf_attempt == a && x.deliver > 0) {
            got[x.idx as usize] = true;
        }
        let lost: Vec<String> = (0..8).filter(|&i| !got[i]).map(|i| format!("frag{i}")).collect();
        causes.push(if lost.is_empty() { "none-lost".into() } else { lost.join("/") });
    }
    r.kf_fail_cause = causes.join("+");
}

fn json(r: &Trial) -> String {
    let f = |x: f64| if x.is_finite() { format!("{x:.3}") } else { "null".into() };
    format!(
        concat!(
            "{{\"profile\":\"{}\",\"class\":\"{}\",\"proto\":\"{}\",\"trial\":{},\"outcome\":\"{}\",\"first\":\"{}\",",
            "\"attempts\":{},\"connect_ms\":{},\"server_confirm_ms\":{},\"kf_ms\":{},\"kf_copy\":{},\"ch_copy\":{},",
            "\"sh_copy\":{},\"ch_resends\":{},\"sh_restarts\":{},\"budget_held\":{},\"budget_held_ms\":{},",
            "\"first_msg_fate\":{},\"bytes_up\":{},\"bytes_down\":{},\"dgrams_up\":{},\"dgrams_down\":{},",
            "\"drops_up\":{:?},\"drops_down\":{:?},\"ch_copy1_span_ms\":{},\"late_max_ms\":{},\"late_over_1ms\":{},\"kf_fail_cause\":\"{}\"}}"
        ),
        r.profile,
        r.class,
        r.proto,
        r.trial,
        r.outcome,
        r.first,
        r.attempts,
        f(r.connect_ms),
        f(r.server_confirm_ms),
        f(r.kf_ms),
        r.kf_copy,
        r.ch_copy,
        r.sh_copy,
        r.ch_resends,
        r.sh_restarts,
        r.budget_held,
        f(r.budget_held_ms),
        r.first_msg_fate,
        r.bytes_up,
        r.bytes_down,
        r.dgrams_up,
        r.dgrams_down,
        r.drops_up,
        r.drops_down,
        f(r.ch_copy1_span_ms),
        f(r.late_max_ms),
        r.late_over_1ms,
        r.kf_fail_cause
    )
}

// ------------------------------------------------------------------ summary
fn pct(v: &mut [f64], q: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let i = ((v.len() - 1) as f64 * q).round() as usize;
    v[i]
}
fn copy_hist(v: &[u16]) -> String {
    let mut h = [0usize; 4];
    for &c in v {
        if c > 0 {
            h[(c as usize - 1).min(3)] += 1;
        }
    }
    format!("{}/{}/{}/{}", h[0], h[1], h[2], h[3])
}
fn summarise(profiles: &[Profile], rs: &[Trial]) -> String {
    let mut s = String::new();
    s += "Times in ms from the first connect call. ok1 = first connect call succeeded; ok = within ";
    s += &format!("{APP_KF_ATTEMPTS} calls (the application retries KeyFetchFailed at once).\n");
    s += "Copy columns: how many trials completed the message with copy 1/2/3/resend (KF = KeyFetchResponse, ";
    s += "CH = ClientHello, SH = ServerHello). bytes = UDP payload of handshake datagrams, mean per trial.\n";
    s += "drops = handshake datagrams lost per trial (mean) by cause: q = queue overflow, b = burst (GE), ";
    s += "r = RANDOM, m = MTU, o = outage.\n\n";
    s += "| profile | class | link (down / up) | n | ok1 % | ok % | fail | p50 | p90 | max | KF p50 | KF copy | CH copy | SH copy | CH resends | budget-held trials | bytes up | bytes down | drops up q/b/r/m/o | drops down q/b/r/m/o | IK ok % | IK p50 | IK p90 |\n";
    s += "|---|---|---|---:|---:|---:|---|---:|---:|---:|---:|---|---|---|---:|---:|---:|---:|---|---|---:|---:|---:|\n";
    for p in profiles {
        let pq: Vec<&Trial> = rs.iter().filter(|r| r.profile == p.name && r.proto == "pq").collect();
        let ik: Vec<&Trial> = rs.iter().filter(|r| r.profile == p.name && r.proto == "ik").collect();
        if pq.is_empty() && ik.is_empty() {
            continue;
        }
        let n = pq.len().max(1) as f64;
        let ok = pq.iter().filter(|r| r.outcome == "ok").count();
        let ok1 = pq.iter().filter(|r| r.first == "ok").count();
        let mut fails: BTreeMap<String, usize> = BTreeMap::new();
        for r in &pq {
            if r.outcome != "ok" {
                *fails.entry(format!("{}[{}]", r.outcome, r.kf_fail_cause)).or_default() += 1;
            }
            if r.first != "ok" && r.outcome == "ok" {
                *fails.entry(format!("{}[{}](retried ok)", r.first, r.kf_fail_cause)).or_default() += 1;
            }
        }
        let fail = fails.iter().map(|(k, v)| format!("{k}×{v}")).collect::<Vec<_>>().join(" ");
        let mut ct: Vec<f64> = pq.iter().filter(|r| r.outcome == "ok").map(|r| r.connect_ms).collect();
        let mut kf: Vec<f64> = pq.iter().filter(|r| r.kf_ms.is_finite()).map(|r| r.kf_ms).collect();
        let okr: Vec<&&Trial> = pq.iter().filter(|r| r.outcome == "ok").collect();
        let kfc: Vec<u16> = okr.iter().map(|r| r.kf_copy).collect();
        let chc: Vec<u16> = okr.iter().map(|r| r.ch_copy).collect();
        let shc: Vec<u16> = okr.iter().map(|r| r.sh_copy).collect();
        let resend: f64 = pq.iter().map(|r| r.ch_resends as f64).sum::<f64>() / n;
        let held = pq.iter().filter(|r| r.budget_held > 0).count();
        let bu = pq.iter().map(|r| r.bytes_up as f64).sum::<f64>() / n;
        let bd = pq.iter().map(|r| r.bytes_down as f64).sum::<f64>() / n;
        let dr = |up: bool| {
            let idx = [F_QUEUE, F_BURST, F_RANDOM, F_MTU, F_OUTAGE];
            idx.iter()
                .map(|&i| {
                    let t: u32 = pq.iter().map(|r| if up { r.drops_up[i as usize] } else { r.drops_down[i as usize] }).sum();
                    format!("{:.1}", t as f64 / n)
                })
                .collect::<Vec<_>>()
                .join("/")
        };
        let ikn = ik.len();
        let ikok = ik.iter().filter(|r| r.outcome == "ok").count();
        let mut ikt: Vec<f64> = ik.iter().filter(|r| r.outcome == "ok").map(|r| r.connect_ms).collect();
        let max = ct.iter().cloned().fold(f64::NAN, f64::max);
        s += &format!(
            "| {} | {} | {} / {} | {} | {:.0} | {:.0} | {} | {:.0} | {:.0} | {:.0} | {:.0} | {} | {} | {} | {:.2} | {} | {:.0} | {:.0} | {} | {} | {} | {:.0} | {:.0} |\n",
            p.name,
            p.class,
            p.down.describe(),
            p.up.describe(),
            pq.len(),
            100.0 * ok1 as f64 / n,
            100.0 * ok as f64 / n,
            if fail.is_empty() { "-".into() } else { fail },
            pct(&mut ct, 0.5),
            pct(&mut ct, 0.9),
            max,
            pct(&mut kf, 0.5),
            copy_hist(&kfc),
            copy_hist(&chc),
            copy_hist(&shc),
            resend,
            held,
            bu,
            bd,
            dr(true),
            dr(false),
            if ikn > 0 { format!("{:.0}", 100.0 * ikok as f64 / ikn as f64) } else { "-".into() },
            pct(&mut ikt, 0.5),
            pct(&mut ikt, 0.9),
        );
    }
    let late_max = rs.iter().map(|r| r.late_max_ms).fold(0.0, f64::max);
    let late_n: u64 = rs.iter().map(|r| r.late_over_1ms).sum();
    let mut span: Vec<f64> = rs.iter().filter(|r| r.ch_copy1_span_ms > 0.0).map(|r| r.ch_copy1_span_ms).collect();
    s += &format!(
        "\nHarness health: relay event lateness max {late_max:.2} ms, events late > 1 ms: {late_n}; \
         ClientHello copy-1 send span p50 {:.2} ms / p99 {:.2} ms (ideal 10.39 ms).\n",
        pct(&mut span, 0.5),
        pct(&mut span, 0.99)
    );
    s
}

// ------------------------------------------------------------------ main
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get = |k: &str| args.iter().position(|a| a == k).map(|i| args[i + 1].clone());
    let trials: usize = get("--trials").map_or(40, |v| v.parse().unwrap());
    let ik_trials: usize = get("--ik-trials").map_or(trials / 2, |v| v.parse().unwrap());
    let par: usize = get("--par").map_or(4, |v| v.parse().unwrap());
    SEED.store(get("--seed").map_or(0, |v| v.parse().unwrap()), Ordering::Relaxed);
    let out_dir = get("--out").unwrap_or_else(|| "target/pq_links".into());
    let only: Option<Vec<String>> = get("--only").map(|v| v.split(',').map(String::from).collect());
    let mut ps = profiles(trials);
    if let Some(o) = &only {
        ps.retain(|p| o.iter().any(|s| p.name.contains(s.as_str())));
    }
    if args.iter().any(|a| a == "--list") {
        for p in &ps {
            println!("{:20} {:12} down {} | up {}", p.name, p.class, p.down.describe(), p.up.describe());
        }
        return;
    }
    std::fs::create_dir_all(&out_dir).unwrap();
    let _ = now_ns();
    let mut jobs: VecDeque<(Profile, &'static str, usize)> = VecDeque::new();
    // Interleave profiles so slow ones spread across workers.
    let maxn = ps.iter().map(|p| p.trials).max().unwrap_or(0);
    for i in 0..maxn {
        for p in &ps {
            if i < p.trials {
                jobs.push_back((p.clone(), "pq", i));
            }
            if i < ik_trials.min(p.trials) {
                jobs.push_back((p.clone(), "ik", i));
            }
        }
    }
    let total = jobs.len();
    let jobs = Arc::new(Mutex::new(jobs));
    let results = Arc::new(Mutex::new(Vec::<Trial>::new()));
    let file = Arc::new(Mutex::new(
        std::fs::OpenOptions::new().create(true).append(true).open(format!("{out_dir}/trials.jsonl")).unwrap(),
    ));
    let run_id = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let fails_dir = format!("{out_dir}/fail_logs");
    std::fs::create_dir_all(&fails_dir).unwrap();
    let started = Instant::now();
    let workers: Vec<_> = (0..par)
        .map(|_| {
            let (jobs, results, file, fails_dir) = (jobs.clone(), results.clone(), file.clone(), fails_dir.clone());
            std::thread::spawn(move || loop {
                let Some((p, proto, i)) = jobs.lock().unwrap().pop_front() else { break };
                let (r, out) = trial(&p, proto, i);
                let line = json(&r).replacen('{', &format!("{{\"run\":{run_id},"), 1);
                writeln!(file.lock().unwrap(), "{line}").unwrap();
                if r.outcome != "ok" || r.first != "ok" || r.ch_resends > 0 || r.ch_copy >= 3 || r.sh_copy >= 3 || i < 2 {
                    // Per-datagram log of the first two and of unusual trials: t_ms up kind idx occ len fate deliver_ms.
                    let mut f = std::fs::File::create(format!("{fails_dir}/{run_id}-{}-{proto}-{i}.txt", p.name.replace(['/', '%'], "_"))).unwrap();
                    let t0 = out.recs.first().map_or(0, |x| x.t);
                    for x in &out.recs {
                        let _ = writeln!(
                            f,
                            "{:.3} {} {} {} {} {} {} {}",
                            (x.t - t0) as f64 / 1e6,
                            if x.up { "up" } else { "down" },
                            KIND_NAMES[x.kind as usize],
                            x.idx,
                            x.occ,
                            x.len,
                            FATE_NAMES[x.fate as usize],
                            if x.deliver > 0 { format!("{:.3}", (x.deliver - t0) as f64 / 1e6) } else { "-".into() }
                        );
                    }
                }
                let mut res = results.lock().unwrap();
                res.push(r.clone());
                eprintln!(
                    "[{}/{} {:.0}s] {} {} #{}: {} {:.1} ms kf {:.1} copies kf{} ch{} sh{} resends {} held {}",
                    res.len(),
                    total,
                    started.elapsed().as_secs_f64(),
                    r.profile,
                    proto,
                    i,
                    r.outcome,
                    r.connect_ms,
                    r.kf_ms,
                    r.kf_copy,
                    r.ch_copy,
                    r.sh_copy,
                    r.ch_resends,
                    r.budget_held
                );
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    let rs = results.lock().unwrap().clone();
    let sum = summarise(&ps, &rs);
    let header = format!("# pqIK3 uncached handshake across emulated links (run {run_id}, par {par})\n\n");
    std::fs::write(format!("{out_dir}/summary-{run_id}.md"), format!("{header}{sum}")).unwrap();
    println!("{header}{sum}");
}
