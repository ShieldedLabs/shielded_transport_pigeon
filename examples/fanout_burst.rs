//! Fan-out burst reproduction.
//!
//! One hub pump holds N STP connections to N peer pumps (all on ::1, one
//! process). Every `--interval-ms` the hub sends one `--size`-byte message to
//! every peer in the same instant (or, with `--spread-ms W`, peer i at offset
//! i*W/N: the control that keeps the average rate but removes the burst).
//!
//! All hub->peer datagrams pass through a userspace shaper that models one
//! uplink: serialization at `--rate-mbit`, a drop-tail queue of `--queue-ms`
//! (or `--queue-bytes`), one-way propagation `--delay-ms`, and a path MTU of
//! `--mtu` bytes (IPv6+UDP header = 48 bytes is counted on the wire). The
//! reverse path is only delayed.
//!
//! Usage:
//!   cargo run --release --example fanout_burst -- run --n 40 --size 1000 [--out DIR]
//!   cargo run --release --example fanout_burst -- shaper-test
//!
//! Every run prints one line per pulse and a final `SUMMARY` line.

use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
#[path = "support/fanout_scen.rs"]
mod scen;
#[path = "support/cell_link.rs"]
mod cell_link;
use cell_link::{Admit, CellCfg, CellLink};
use scen::scen_run;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const WIRE_OVERHEAD: usize = 48; // IPv6 + UDP
const MAGIC_PULSE: u32 = 0x5055_4c53;
const MAGIC_BULK: u32 = 0x4255_4c4b;
const MAGIC_ECHO: u32 = 0x4543_484f;
/// Echoes of messages larger than this are repeated (byte 24 = repeat number, 0 = first send) at
/// these offsets after the first one, so one lost datagram does not lose the completion report.
/// Small (pulse-sized) messages are echoed once: their latency samples stay single-sample.
const ECHO_REPEAT_MIN_LEN: usize = 4096;
const ECHO_REPEAT_MS: [u64; 4] = [250, 500, 1000, 2000];
/// True for an echo that is a repeat (not the first send).
fn echo_is_repeat(d: &[u8]) -> bool {
    d.len() > 24 && d[24] > 0
}

static T0: OnceLock<Instant> = OnceLock::new();
fn now_ns() -> u64 {
    T0.get_or_init(Instant::now).elapsed().as_nanos() as u64
}
fn spin_until(t: u64) {
    loop {
        let n = now_ns();
        if n >= t {
            return;
        }
        if t - n > 2_000_000 {
            std::thread::sleep(Duration::from_nanos(t - n - 1_000_000));
        } else if t - n > 200_000 {
            std::thread::sleep(Duration::from_micros(50));
        } else {
            std::hint::spin_loop();
        }
    }
}

// ------------------------------------------------------------------ closed connections
// A closed association makes try_send drop the payload and return true, and
// queued_send_bytes return 0: a refill loop must notice that and stop. Every
// Disconnected event (hub or peer side) is printed with the time since the run
// started and listed in SUMMARY as conn_closed=/peer_closed=/closed=.
static TIMED_OUT: AtomicBool = AtomicBool::new(false);
static RUN_T0_NS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CLOSED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
fn run_t_s() -> f64 {
    let t0 = RUN_T0_NS.load(Ordering::Relaxed);
    (now_ns() as i64 - t0 as i64) as f64 / 1e9
}
fn note_disconnect(side: &str, who: &str, reason: &str) {
    let t = run_t_s();
    eprintln!(
        "{side} disconnected: {who} reason={reason} t_s={t:.3} unix_ms={}",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()
    );
    CLOSED.lock().unwrap().push(format!("{side}:{who}:{reason}@{t:.1}"));
}
static RECONN: std::sync::Mutex<(u32, u32)> = std::sync::Mutex::new((0, 0));
/// A Connected event after the run started: a re-handshake (e.g. after NetworkChanged).
fn note_reconnect(side: &str, who: &str) {
    eprintln!("{side} reconnected: {who} t_s={:.3}", run_t_s());
    let mut r = RECONN.lock().unwrap();
    if side == "hub" { r.0 += 1 } else { r.1 += 1 }
}
/// ` conn_closed=H peer_closed=P reconnects=R peer_reconnects=Q closed=[...]` (hub-side counts first).
fn closed_summary() -> String {
    let c = CLOSED.lock().unwrap();
    let hub = c.iter().filter(|s| s.starts_with("hub:")).count();
    let r = *RECONN.lock().unwrap();
    format!(" conn_closed={hub} peer_closed={} reconnects={} peer_reconnects={} closed=[{}]", c.len() - hub, r.0, r.1, c.join(","))
}
/// Keep `peer`'s send queue at >= `target` bytes. Returns false (and the caller must
/// stop refilling it) when the association is closed: try_send then consumes the
/// payload as send_dropped_unknown instead of queueing it.
fn refill(hub: &mut LockfreeEndpoint, peer: ConnectionKey, target: u64, mut make: impl FnMut() -> Vec<u8>) -> bool {
    while hub.queued_send_bytes(peer, 0) < target {
        let before = hub.stats().send_dropped_unknown;
        let mut m = make();
        if !hub.try_send(peer, 0, Dscp::BestEffort, &mut m) {
            return true;
        }
        if hub.stats().send_dropped_unknown != before {
            return false;
        }
    }
    true
}
/// Wall-clock limit: after `limit_s` the process prints what it has and exits 3.
fn start_watchdog(label: String, limit_s: f64) {
    std::thread::Builder::new()
        .name("watchdog".into())
        .spawn(move || {
            std::thread::sleep(Duration::from_secs_f64(limit_s));
            eprintln!("WATCHDOG wall-clock limit {limit_s:.0} s reached at t_s={:.1}: exiting", run_t_s());
            println!("TIMEOUT label={label} limit_s={limit_s:.0}{}", closed_summary());
            let _ = std::io::stdout().flush();
            std::process::exit(3);
        })
        .unwrap();
}

// ------------------------------------------------------------------ args
#[derive(Clone, Debug)]
struct Cfg {
    n: usize,
    size: usize,
    interval_ms: u64,
    duration_s: f64,
    warmup_s: f64,
    rate_mbit: f64,
    delay_ms: f64,
    queue_bytes: usize,
    mtu: usize,
    spread_ms: f64,
    bulk: usize,
    stats_ms: u64,
    out: Option<String>,
    label: String,
    preset: String,
    out_total_pps: Option<u64>,
    remote: Option<String>,
    /// Capacity schedule: (seconds since the shaper started, factor of rate_mbit).
    rate_change: Vec<(f64, f64)>,
    bad_peer_loss: f64,
    bad_peer_delay_ms: f64,
    /// Conns 0..far_peers-1: a constant extra one-way delay of far_ms in BOTH directions (a far peer).
    far_peers: usize,
    far_ms: f64,
    /// Per-peer last mile (after the shared queue). See ShaperCfg.
    bad_peers: usize,
    bad_peers_sync: bool,
    peer_rate_kbit: f64,
    peer_rate_first: usize,
    peer_rate_peers: usize,
    peer_queue_ms: f64,
    peer_loss_all: f64,
    cross_fill: f64,
    cross_start_s: f64,
    /// Bench scenarios (scen_run): "" = the pulse/bulk run, s1|s2|s3 = startup scenarios.
    scenario: String,
    join_at_s: f64,
    timeout_s: f64,
    /// `--link-profile cell`: the uplink is the cellular model (cell_link.rs) instead of the
    /// smooth byte-limited FIFO; queue_bytes is then unused.
    cell: Option<CellCfg>,
}
fn arg<T: std::str::FromStr>(args: &[String], name: &str, default: T) -> T {
    match args.iter().position(|a| a == name) {
        Some(i) => args
            .get(i + 1)
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("bad value for {name}")),
        None => default,
    }
}
/// Mean wire rate of `--link-profile cell` when --rate-mbit is not given (fitted to r2).
const CELL_RATE_MBIT: f64 = 4.6;
fn parse_cfg(args: &[String]) -> Cfg {
    let profile: String = arg(args, "--link-profile", "fifo".to_string());
    let is_cell = match profile.as_str() {
        "fifo" => false,
        "cell" => true,
        p => panic!("--link-profile {p}: expected fifo or cell"),
    };
    let rate_mbit: f64 = arg(args, "--rate-mbit", if is_cell { CELL_RATE_MBIT } else { 4.0 });
    let queue_ms: f64 = arg(args, "--queue-ms", 100.0);
    let qb_default = (rate_mbit * 1e6 / 8.0 * queue_ms / 1000.0) as usize;
    let queue_bytes: usize = arg(args, "--queue-bytes", qb_default);
    let n: usize = arg(args, "--n", 10);
    let size: usize = arg(args, "--size", 1000);
    let spread_ms: f64 = arg(args, "--spread-ms", 0.0);
    let bulk = arg::<usize>(args, "--bulk", 0);
    let preset: String = arg(args, "--preset", "single".to_string());
    let out_total: u64 = arg(args, "--out-total-pps", 0);
    let interval_ms: u64 = arg(args, "--interval-ms", window_ms_for(&preset, 1000));
    let label = arg(
        args,
        "--label",
        format!(
            "{preset}_n{n}_s{size}_r{rate_mbit}_q{queue_bytes}{}{}{}",
            if out_total > 0 { format!("_ot{out_total}") } else { String::new() },
            if spread_ms > 0.0 { format!("_spread{spread_ms}") } else { String::new() },
            match bulk { 0 => String::new(), 1 => "_bulk".to_string(), k => format!("_bulk{k}") }
        ),
    );
    let mut cfg = Cfg {
        n,
        size: size.max(24),
        interval_ms,
        duration_s: arg(args, "--duration-s", 30.0),
        warmup_s: arg(args, "--warmup-s", 5.0),
        rate_mbit,
        delay_ms: arg(args, "--delay-ms", 20.0),
        queue_bytes,
        mtu: arg(args, "--mtu", 1500),
        spread_ms,
        bulk,
        stats_ms: arg(args, "--stats-ms", 20),
        out: args
            .iter()
            .position(|a| a == "--out")
            .and_then(|i| args.get(i + 1).cloned()),
        label,
        preset,
        out_total_pps: if out_total > 0 { Some(out_total) } else { None },
        remote: args.iter().position(|a| a == "--remote").and_then(|i| args.get(i + 1).cloned()),
        rate_change: arg(args, "--rate-change", String::new())
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| {
                let (t, f) = s.split_once(':').expect("--rate-change T:F,...");
                (t.parse().unwrap(), f.parse().unwrap())
            })
            .collect(),
        bad_peer_loss: arg(args, "--bad-peer-loss", 0.0),
        bad_peer_delay_ms: arg(args, "--bad-peer-delay-ms", 0.0),
        far_peers: arg(args, "--far-peers", 0),
        far_ms: arg(args, "--far-ms", 0.0),
        bad_peers: arg(args, "--bad-peers", 1),
        bad_peers_sync: arg::<u32>(args, "--bad-peers-sync", 0) != 0,
        peer_rate_kbit: arg(args, "--peer-rate-kbit", 0.0),
        peer_rate_first: arg(args, "--peer-rate-first", 0),
        peer_rate_peers: arg(args, "--peer-rate-peers", 0),
        peer_queue_ms: arg(args, "--peer-queue-ms", 100.0),
        peer_loss_all: arg(args, "--peer-loss-all", 0.0),
        cross_fill: arg(args, "--cross-fill", 0.0),
        cross_start_s: arg(args, "--cross-start-s", 0.0),
        scenario: arg(args, "--scenario", String::new()),
        join_at_s: arg(args, "--join-at-s", 10.0),
        timeout_s: arg(args, "--timeout-s", 60.0),
        cell: None,
    };
    if is_cell {
        assert!(cfg.cross_fill == 0.0, "--cross-fill is not supported with --link-profile cell");
        let mut c = CellCfg::from_args(args, rate_mbit * 1e6);
        c.rate_change = cfg.rate_change.clone();
        cfg.cell = Some(c);
    }
    cfg
}

// ------------------------------------------------------------------ shaper
#[derive(Clone, Copy)]
struct PktRec {
    t: u64,
    conn: u16,
    wire: u32,
    wait_ns: u64,      // queueing delay before serialization starts
    backlog: u32,      // bytes in queue incl. this packet (0 if dropped)
    drop: u8,          // 0 forwarded, 1 queue overflow, 2 over MTU   (the SHARED uplink only)
    /// After the shared uplink (drop == 0 only), on the peer's own last mile:
    /// 0 delivered, 1 bad-peer loss, 2 path loss (--peer-loss-all), 3 peer queue overflow (--peer-rate-kbit).
    fate: u8,
    /// Wait in the peer's own queue (--peer-rate-kbit peers), ns, saturating.
    pwait_ns: u32,
}
const FATE_BADLOSS: u8 = 1;
const FATE_PATHLOSS: u8 = 2;
const FATE_PEERQ: u8 = 3;
struct ShaperCfg {
    rate_bps: f64,
    delay_ns: u64,
    queue_bytes: usize,
    mtu: usize,
    /// (seconds since start, factor of rate_bps), in time order.
    rate_change: Vec<(f64, f64)>,
    /// Conns 0..bad_peers-1 (default 1 = conn 0 only): forward loss probability after the
    /// queue, and extra forward delay switched on and off every 2 s; bad peer j's switch is
    /// shifted by j x 4 s / bad_peers (peer 0 unshifted) unless bad_peers_sync.
    bad_peer_loss: f64,
    bad_peer_delay_ns: u64,
    far_peers: usize,
    far_ns: u64,
    bad_peers: usize,
    bad_peers_sync: bool,
    /// Conns peer_rate_first..+peer_rate_peers each behind their own link of peer_rate_bps
    /// (0 = none) with a drop-tail queue of peer_queue_ns, after the shared uplink.
    peer_rate_bps: f64,
    peer_rate_first: usize,
    peer_rate_peers: usize,
    peer_queue_ns: u64,
    /// Independent loss on every conn after the shared queue.
    peer_loss_all: f64,
    /// A greedy phantom flow keeps the backlog at least this share of the queue.
    cross_fill: f64,
    /// ...from this many seconds after the shaper started.
    cross_start_s: f64,
    /// Some: the shared uplink is the cellular model instead of the smooth FIFO.
    cell: Option<CellCfg>,
}
impl ShaperCfg {
    /// The shaper of a `run` (pulse/bulk and scenarios) from the command line.
    fn from_cfg(cfg: &Cfg) -> Self {
        ShaperCfg {
            rate_bps: cfg.rate_mbit * 1e6,
            delay_ns: (cfg.delay_ms * 1e6) as u64,
            queue_bytes: cfg.queue_bytes,
            mtu: cfg.mtu,
            rate_change: cfg.rate_change.clone(),
            bad_peer_loss: cfg.bad_peer_loss,
            bad_peer_delay_ns: (cfg.bad_peer_delay_ms * 1e6) as u64,
            far_peers: cfg.far_peers,
            far_ns: (cfg.far_ms * 1e6) as u64,
            bad_peers: cfg.bad_peers,
            bad_peers_sync: cfg.bad_peers_sync,
            peer_rate_bps: cfg.peer_rate_kbit * 1e3,
            peer_rate_first: cfg.peer_rate_first,
            peer_rate_peers: if cfg.peer_rate_kbit > 0.0 { cfg.peer_rate_peers } else { 0 },
            peer_queue_ns: (cfg.peer_queue_ms * 1e6) as u64,
            peer_loss_all: cfg.peer_loss_all,
            cross_fill: cfg.cross_fill,
            cross_start_s: cfg.cross_start_s,
            cell: cfg.cell.clone(),
        }
    }
    /// A plain uplink with no per-peer impairment (shaper-test).
    fn plain(rate_bps: f64, delay_ns: u64, queue_bytes: usize, mtu: usize) -> Self {
        ShaperCfg {
            rate_bps,
            delay_ns,
            queue_bytes,
            mtu,
            rate_change: Vec::new(),
            bad_peer_loss: 0.0,
            bad_peer_delay_ns: 0,
            far_peers: 0,
            far_ns: 0,
            bad_peers: 1,
            bad_peers_sync: false,
            peer_rate_bps: 0.0,
            peer_rate_first: 0,
            peer_rate_peers: 0,
            peer_queue_ns: 0,
            peer_loss_all: 0.0,
            cross_fill: 0.0,
            cross_start_s: 0.0,
            cell: None,
        }
    }
    fn factor_at(&self, since_s: f64) -> f64 {
        let mut f = 1.0;
        for &(t, x) in &self.rate_change {
            if since_s >= t {
                f = x;
            }
        }
        f
    }
}
struct ShaperOut {
    recs: Vec<PktRec>,
    lateness_ns: Vec<u64>, // forward delivery lateness, sampled
    rev_pkts: u64,
    rev_mtu_drops: u64,
}
struct Shaper {
    socks: Vec<UdpSocket>,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<ShaperOut>>,
}
impl Shaper {
    /// `peers[i]` is the address the shaper forwards conn i to; `hub` gets the reverse path.
    fn start(cfg: ShaperCfg, hub: SocketAddr, peers: Vec<SocketAddr>) -> (Self, Vec<u16>) {
        let socks: Vec<UdpSocket> = peers
            .iter()
            .map(|_| {
                let s = UdpSocket::bind("[::1]:0").unwrap();
                s.set_nonblocking(true).unwrap();
                s
            })
            .collect();
        let ports = socks.iter().map(|s| s.local_addr().unwrap().port()).collect();
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let tsocks: Vec<UdpSocket> = socks.iter().map(|s| s.try_clone().unwrap()).collect();
        let join = std::thread::Builder::new()
            .name("shaper".into())
            .spawn(move || shaper_loop(cfg, hub, peers, tsocks, st))
            .unwrap();
        (
            Shaper {
                socks,
                stop,
                join: Some(join),
            },
            ports,
        )
    }
    fn finish(mut self) -> ShaperOut {
        self.stop.store(true, Ordering::Release);
        let out = self.join.take().unwrap().join().unwrap();
        drop(self.socks);
        out
    }
}
fn shaper_loop(
    cfg: ShaperCfg,
    hub: SocketAddr,
    peers: Vec<SocketAddr>,
    socks: Vec<UdpSocket>,
    stop: Arc<AtomicBool>,
) -> ShaperOut {
    let base_ns_per_byte = 8e9 / cfg.rate_bps;
    let t_begin = now_ns();
    let mut rng: u64 = 0x9e3779b97f4a7c15;
    let mut rand01 = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        (rng >> 11) as f64 / (1u64 << 53) as f64
    };
    let nconn = peers.len();
    // Per-peer last mile, precomputed per conn (O(1) per packet).
    let bad_phase: Vec<Option<u64>> = (0..nconn)
        .map(|i| {
            (i < cfg.bad_peers).then(|| if cfg.bad_peers_sync { 0 } else { i as u64 * 4_000_000_000 / cfg.bad_peers as u64 })
        })
        .collect();
    let (p0, p1) = (cfg.peer_rate_first.min(nconn), (cfg.peer_rate_first + cfg.peer_rate_peers).min(nconn));
    let peer_ns_per_byte = if cfg.peer_rate_bps > 0.0 { 8e9 / cfg.peer_rate_bps } else { 0.0 };
    let mut peer_free = vec![0u64; nconn];
    let mut pfwd: Vec<VecDeque<(u64, Vec<u8>)>> = (0..nconn).map(|i| VecDeque::with_capacity(if i >= p0 && i < p1 { 1024 } else { 0 })).collect();
    let mut pfwd_len = 0usize;
    // Datagram buffers are recycled: nothing is allocated per packet in the steady state.
    let mut spare: Vec<Vec<u8>> = Vec::with_capacity(8192);
    let mut bad: Vec<(u64, usize, Vec<u8>)> = Vec::new();
    // Far peers: constant extra delay, so each direction stays a time-ordered FIFO.
    let mut ffar: VecDeque<(u64, usize, Vec<u8>)> = VecDeque::new();
    let mut rfar: VecDeque<(u64, usize, Vec<u8>)> = VecDeque::new();
    let mut buf = vec![0u8; 65536];
    let mut inq: VecDeque<(u64, usize)> = VecDeque::new(); // (finish time, wire bytes)
    let mut backlog = 0usize;
    let mut link_free = 0u64;
    let mut cell = cfg.cell.clone().map(|c| CellLink::new(c, t_begin));
    if let Some(c) = cfg.cell.as_ref() {
        println!("CELL t0_unix_ms={} {}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis(), c.describe());
        for e in c.event_schedule(180.0) {
            println!("CELL-EVENT start_s={:.3} len_s={:.3} factor={:.2}", e.start as f64 / 1e9, (e.end - e.start) as f64 / 1e9, e.factor);
        }
    }
    let mut fwd: VecDeque<(u64, usize, Vec<u8>)> = VecDeque::new();
    let mut rev: VecDeque<(u64, usize, Vec<u8>)> = VecDeque::new();
    let mut out = ShaperOut {
        recs: Vec::with_capacity(1 << 20),
        lateness_ns: Vec::with_capacity(1 << 20),
        rev_pkts: 0,
        rev_mtu_drops: 0,
    };
    let mut idle_sweeps = 0u32;
    while !stop.load(Ordering::Relaxed) {
        let mut got = false;
        for (i, s) in socks.iter().enumerate() {
            loop {
                match s.recv_from(&mut buf) {
                    Ok((len, src)) => {
                        got = true;
                        let t = now_ns();
                        let wire = len + WIRE_OVERHEAD;
                        let copy = |spare: &mut Vec<Vec<u8>>| {
                            let mut v = spare.pop().unwrap_or_default();
                            v.clear();
                            v.extend_from_slice(&buf[..len]);
                            v
                        };
                        if src == hub {
                            if wire > cfg.mtu {
                                out.recs.push(PktRec { t, conn: i as u16, wire: wire as u32, wait_ns: 0, backlog: 0, drop: 2, fate: 0, pwait_ns: 0 });
                                continue;
                            }
                            let fin = if let Some(cl) = cell.as_mut() {
                                // Cellular model: release time (incl. slot grid, holds) or drop by waiting time.
                                match cl.admit(t, wire) {
                                    Admit::Drop { backlog: bl } => {
                                        out.recs.push(PktRec { t, conn: i as u16, wire: wire as u32, wait_ns: 0, backlog: bl.min(u32::MAX as u64) as u32, drop: 1, fate: 0, pwait_ns: 0 });
                                        continue;
                                    }
                                    Admit::Fwd { release, backlog: bl } => {
                                        // wait_ns + serialization at the mean rate = release (fanout_scen relies on it)
                                        let ser = (wire as f64 * base_ns_per_byte) as u64;
                                        out.recs.push(PktRec { t, conn: i as u16, wire: wire as u32, wait_ns: (release - t).saturating_sub(ser), backlog: bl.min(u32::MAX as u64) as u32, drop: 0, fate: 0, pwait_ns: 0 });
                                        release
                                    }
                                }
                            } else {
                                while let Some(&(fin, sz)) = inq.front() {
                                    if fin <= t {
                                        inq.pop_front();
                                        backlog -= sz;
                                    } else {
                                        break;
                                    }
                                }
                                if backlog + wire > cfg.queue_bytes {
                                    out.recs.push(PktRec { t, conn: i as u16, wire: wire as u32, wait_ns: 0, backlog: backlog as u32, drop: 1, fate: 0, pwait_ns: 0 });
                                    continue;
                                }
                                let ns_per_byte = base_ns_per_byte / cfg.factor_at((t - t_begin) as f64 / 1e9);
                                let start = t.max(link_free);
                                let fin = start + (wire as f64 * ns_per_byte) as u64;
                                link_free = fin;
                                inq.push_back((fin, wire));
                                backlog += wire;
                                out.recs.push(PktRec { t, conn: i as u16, wire: wire as u32, wait_ns: start - t, backlog: backlog as u32, drop: 0, fate: 0, pwait_ns: 0 });
                                fin
                            };
                            // The peer's own last mile, after the shared uplink.
                            let ri = out.recs.len() - 1;
                            if bad_phase[i].is_some() && cfg.bad_peer_loss > 0.0 && rand01() < cfg.bad_peer_loss {
                                out.recs[ri].fate = FATE_BADLOSS;
                                continue;
                            }
                            if cfg.peer_loss_all > 0.0 && rand01() < cfg.peer_loss_all {
                                out.recs[ri].fate = FATE_PATHLOSS;
                                continue;
                            }
                            // Own bottleneck: drop-tail queue of peer_queue_ns, fed at `fin`.
                            let mut arrive = fin;
                            let slow = i >= p0 && i < p1;
                            if slow {
                                let ser = (wire as f64 * peer_ns_per_byte) as u64;
                                let wait = peer_free[i].saturating_sub(fin);
                                if wait + ser > cfg.peer_queue_ns {
                                    out.recs[ri].fate = FATE_PEERQ;
                                    out.recs[ri].pwait_ns = wait.min(u32::MAX as u64) as u32;
                                    continue;
                                }
                                out.recs[ri].pwait_ns = wait.min(u32::MAX as u64) as u32;
                                arrive = fin + wait + ser;
                                peer_free[i] = arrive;
                            }
                            if let Some(ph) = bad_phase[i] {
                                if cfg.bad_peer_delay_ns > 0 && ((t - t_begin + ph) / 2_000_000_000) % 2 == 1 {
                                    bad.push((arrive + cfg.delay_ns + cfg.bad_peer_delay_ns, i, copy(&mut spare)));
                                    continue;
                                }
                            }
                            if slow {
                                pfwd[i].push_back((arrive + cfg.delay_ns, copy(&mut spare)));
                                pfwd_len += 1;
                            } else if i < cfg.far_peers {
                                ffar.push_back((fin + cfg.delay_ns + cfg.far_ns, i, copy(&mut spare)));
                            } else {
                                fwd.push_back((fin + cfg.delay_ns, i, copy(&mut spare)));
                            }
                        } else if src == peers[i] {
                            out.rev_pkts += 1;
                            if wire > cfg.mtu {
                                out.rev_mtu_drops += 1;
                                continue;
                            }
                            if i < cfg.far_peers {
                                rfar.push_back((t + cfg.delay_ns + cfg.far_ns, i, copy(&mut spare)));
                            } else {
                                rev.push_back((t + cfg.delay_ns, i, copy(&mut spare)));
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        let t = now_ns();
        if cfg.cross_fill > 0.0 && (t - t_begin) as f64 / 1e9 >= cfg.cross_start_s {
            // Greedy cross traffic: top the backlog up to cross_fill x queue
            // with phantom full-size packets (they occupy the link, go nowhere).
            while let Some(&(fin, sz)) = inq.front() {
                if fin <= t {
                    inq.pop_front();
                    backlog -= sz;
                } else {
                    break;
                }
            }
            let target = (cfg.queue_bytes as f64 * cfg.cross_fill) as usize;
            let ns_per_byte = base_ns_per_byte / cfg.factor_at((t - t_begin) as f64 / 1e9);
            while backlog + 1500 <= target {
                let start = t.max(link_free);
                let fin = start + (1500.0 * ns_per_byte) as u64;
                link_free = fin;
                inq.push_back((fin, 1500));
                backlog += 1500;
            }
        }
        if !bad.is_empty() {
            let mut k = 0;
            while k < bad.len() {
                if bad[k].0 <= t {
                    let (_, i, d) = bad.swap_remove(k);
                    let _ = socks[i].send_to(&d, peers[i]);
                    spare.push(d);
                } else {
                    k += 1;
                }
            }
        }
        while fwd.front().is_some_and(|p| p.0 <= t) {
            let (at, i, d) = fwd.pop_front().unwrap();
            out.lateness_ns.push(t - at);
            let _ = socks[i].send_to(&d, peers[i]);
            spare.push(d);
        }
        if pfwd_len > 0 {
            for i in p0..p1 {
                while pfwd[i].front().is_some_and(|p| p.0 <= t) {
                    let (at, d) = pfwd[i].pop_front().unwrap();
                    pfwd_len -= 1;
                    out.lateness_ns.push(t - at);
                    let _ = socks[i].send_to(&d, peers[i]);
                    spare.push(d);
                }
            }
        }
        while rev.front().is_some_and(|p| p.0 <= t) {
            let (_, i, d) = rev.pop_front().unwrap();
            let _ = socks[i].send_to(&d, hub);
            spare.push(d);
        }
        while ffar.front().is_some_and(|p| p.0 <= t) {
            let (at, i, d) = ffar.pop_front().unwrap();
            out.lateness_ns.push(t - at);
            let _ = socks[i].send_to(&d, peers[i]);
            spare.push(d);
        }
        while rfar.front().is_some_and(|p| p.0 <= t) {
            let (_, i, d) = rfar.pop_front().unwrap();
            let _ = socks[i].send_to(&d, hub);
            spare.push(d);
        }
        // Spin while anything is pending soon; yield briefly when fully idle.
        if got || !fwd.is_empty() || !rev.is_empty() || !bad.is_empty() || !ffar.is_empty() || !rfar.is_empty() || pfwd_len > 0 || cfg.cross_fill > 0.0 {
            idle_sweeps = 0;
        } else {
            idle_sweeps += 1;
            if idle_sweeps > 2000 {
                std::thread::yield_now();
            }
        }
    }
    out
}

// ------------------------------------------------------------------ STP plumbing
fn free_port() -> u16 {
    let p = UdpSocket::bind("[::1]:0").unwrap();
    p.local_addr().unwrap().port()
}
fn make_pump(port: u16, out_total: Option<u64>) -> (Pump, LockfreeEndpoint, IdentityKeyPair) {
    let key =
        new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap();
    let (pump, mut ep) = new_pump_with_options(
        port,
        None,
        (1_000_000, 32 << 20, 32 << 20),
        2_000_000,
        NetworkThreadOptions {
            rings: RingConfig { send: 1024, control: 256, receive: 4096 },
            rate_limits: RateLimits { out_total, ..Default::default() },
            ..Default::default()
        },
    );
    assert!(ep.try_listen(&key));
    (pump, ep, key)
}
struct Worker {
    cancel: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}
impl Worker {
    fn start(mut pump: Pump, name: String) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = cancel.clone();
        let join = std::thread::Builder::new()
            .name(name)
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    pump.run_for(Duration::from_millis(100));
                }
            })
            .unwrap();
        Worker { cancel, join: Some(join) }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

// ------------------------------------------------------------------ per-window stats
#[derive(Default, Clone)]
struct ConnWin {
    rate_start: u64, // pps at window start
    rate_min: u64,
    rate_end: u64,
    rtt_max_us: u64,
}
#[derive(Default, Clone)]
struct PulseStp {
    t: u64,
    conns: Vec<ConnWin>,
    d_lost: u64,
    d_spurious: u64,
    d_events: u64,
    conns_with_event: u64,
    d_dup: u64,
    d_pkts: u64,
    d_bytes: u64,
    d_repairs: u64,
    d_local_drops: u64,
    max_pacing_burst: u64,
    total_limited: u64,
    send_fail: u64,
}
fn events(s: &ConnectionStats) -> u64 {
    s.event_repair.accepted_early + s.event_repair.accepted_timeout + s.event_repair.accepted_ce
}
fn repairs(s: &ConnectionStats) -> u64 {
    s.budget_base.repairs_emitted + s.event_repair.repairs_emitted
}
fn pct(v: &mut [u64], p: f64) -> u64 {
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    let i = ((v.len() - 1) as f64 * p).round() as usize;
    v[i]
}
/// Header: magic u32 | seq u32 | peer u16 | stream u16 | pad | send_ns u64 at 16..24.
fn msg(magic: u32, seq: u32, peer: u16, stream: u16, size: usize) -> Vec<u8> {
    let mut v = vec![0u8; size.max(24)];
    v[0..4].copy_from_slice(&magic.to_le_bytes());
    v[4..8].copy_from_slice(&seq.to_le_bytes());
    v[8..10].copy_from_slice(&peer.to_le_bytes());
    v[10..12].copy_from_slice(&stream.to_le_bytes());
    v
}
fn stamp(v: &mut [u8]) {
    v[16..24].copy_from_slice(&now_ns().to_le_bytes());
}
fn hdr(d: &[u8]) -> (u32, u32, u16, u64) {
    (
        u32::from_le_bytes(d[0..4].try_into().unwrap()),
        u32::from_le_bytes(d[4..8].try_into().unwrap()),
        u16::from_le_bytes(d[8..10].try_into().unwrap()),
        u64::from_le_bytes(d[16..24].try_into().unwrap()),
    )
}

/// Receives on every peer endpoint. Local mode records one-way latency (same clock);
/// echo mode sends a 24-byte echo back so the hub measures it.
fn peer_loop(
    mut eps: Vec<LockfreeEndpoint>,
    stop: Arc<AtomicBool>,
    echo: bool,
    bulk_idx: Option<u16>,
    sleep_us: u64,
) -> (Vec<(u32, u16, u64)>, Vec<u64>, Vec<LockfreeEndpoint>, Vec<Vec<u64>>) {
    let mut lat: Vec<(u32, u16, u64)> = Vec::new();
    let mut bulk_bins: Vec<u64> = Vec::new();
    let mut bulk_each: Vec<Vec<u64>> = Vec::new();
    // Pending echo repeats: (endpoint index, destination, echo, first send time, repeats sent).
    let mut repeats: Vec<(usize, _, Vec<u8>, u64, usize)> = Vec::new();
    while !stop.load(Ordering::Acquire) {
        let mut any = false;
        if !repeats.is_empty() {
            let t = now_ns();
            repeats.retain_mut(|(pi, to, e, t0, n)| {
                if t < *t0 + ECHO_REPEAT_MS[*n] * 1_000_000 {
                    return true;
                }
                *n += 1;
                e[24] = *n as u8;
                let mut b = e.clone();
                let _ = eps[*pi].try_send(*to, 0, Dscp::BestEffort, &mut b);
                *n < ECHO_REPEAT_MS.len()
            });
        }
        for (pi, ep) in eps.iter_mut().enumerate() {
            while let Some(ev) = ep.try_recv() {
                any = true;
                if let Event::Disconnected { reason, .. } = &ev {
                    note_disconnect("peer", &format!("c{pi}"), &format!("{reason:?}"));
                    continue;
                }
                if let Event::Connected { .. } = &ev {
                    let who = format!("c{pi}");
                    let pre = format!("peer:{who}:");
                    if CLOSED.lock().unwrap().iter().any(|c| c.starts_with(&pre)) {
                        note_reconnect("peer", &who);
                    }
                    continue;
                }
                if let Event::Message { peer: from, data } = ev {
                    if data.len() < 24 {
                        continue;
                    }
                    let t = now_ns();
                    let (magic, seq, peer, sent) = hdr(&data);
                    if magic == MAGIC_PULSE {
                        if echo {
                            let mut e = data[..24].to_vec();
                            e[0..4].copy_from_slice(&MAGIC_ECHO.to_le_bytes());
                            e.push(0);
                            if data.len() > ECHO_REPEAT_MIN_LEN {
                                repeats.push((pi, from, e.clone(), now_ns(), 0));
                            }
                            let _ = ep.try_send(from, 0, Dscp::BestEffort, &mut e);
                        } else {
                            lat.push((seq, peer, t.saturating_sub(sent)));
                        }
                    } else if magic == MAGIC_BULK && bulk_idx.is_some_and(|b| peer >= b) {
                        let bin = (t / 10_000_000) as usize;
                        if bulk_bins.len() <= bin {
                            bulk_bins.resize(bin + 1, 0);
                        }
                        bulk_bins[bin] += data.len() as u64;
                        let j = (peer - bulk_idx.unwrap()) as usize;
                        if bulk_each.len() <= j {
                            bulk_each.resize(j + 1, Vec::new());
                        }
                        if bulk_each[j].len() <= bin {
                            bulk_each[j].resize(bin + 1, 0);
                        }
                        bulk_each[j][bin] += data.len() as u64;
                    }
                }
            }
        }
        if !any {
            std::thread::sleep(Duration::from_micros(sleep_us));
        }
    }
    (lat, bulk_bins, eps, bulk_each)
}

/// `fanout_burst peers --ip <public ipv6> --count K [--port0 P] [--addr-file F] [--seconds S]`
/// K peer pumps in one process, echoing pulse messages. Writes one STP address per line.
fn peers_main(args: &[String]) {
    let _ = now_ns();
    let ip: Ipv6Addr = arg(args, "--ip", Ipv6Addr::LOCALHOST);
    let count: usize = arg(args, "--count", 14);
    let port0: u16 = arg(args, "--port0", 47000);
    let seconds: u64 = arg(args, "--seconds", 3600);
    let file: String = arg(args, "--addr-file", "peers.txt".to_string());
    let mut eps = Vec::new();
    let mut workers = Vec::new();
    let mut lines = String::new();
    for i in 0..count {
        let port = port0 + i as u16;
        let (pump, ep, key) = make_pump(port, None);
        workers.push(Worker::start(pump, format!("peer{i}")));
        eps.push(ep);
        lines += &format!("{:?}\n", STPAddress::from(ip, port, &key));
    }
    std::fs::write(&file, &lines).unwrap();
    eprintln!("peers: {count} listening, addresses in {file}");
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    let j = std::thread::spawn(move || peer_loop(eps, st, true, None, 1000));
    // Stop after `seconds` or when the file is removed.
    let end = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < end && std::path::Path::new(&file).exists() {
        std::thread::sleep(Duration::from_millis(200));
    }
    stop.store(true, Ordering::Release);
    let (_, _, eps, _) = j.join().unwrap();
    // Validity: receiver-side local-service pauses (DigitalOcean vCPU throttling) and rx stats.
    let mut paused = 0u64;
    let mut late = 0u64;
    let mut rxm = 0u64;
    let mut rxlost = 0u64;
    for ep in eps.iter() {
        ep.request_protocol_stats();
    }
    std::thread::sleep(Duration::from_millis(300));
    for ep in eps.iter() {
        if let Some(p) = ep.try_protocol_stats() {
            for (_, s) in p.connection_stats.iter() {
                paused += s.cc_local_service_paused_ns;
                late += s.cc_local_service_late_entries;
                rxm += s.rx_messages_completed;
                rxlost += s.rx_lost;
            }
        }
    }
    println!("PEERS-END local_service_paused_ms={} late_entries={late} rx_messages={rxm} rx_lost_pkts={rxlost}", paused / 1_000_000);
    drop(workers);
}

#[derive(Clone, Copy)]
struct Stream {
    interval_ms: u64,
    size: usize,
}
fn streams_for(cfg: &Cfg) -> Vec<Stream> {
    match cfg.preset.as_str() {
        // PoW STATUS (~3.3 KB) + 9-byte BFT_STATUS to all peers every 4 s.
        "status" => vec![Stream { interval_ms: 4000, size: 3300 }, Stream { interval_ms: 4000, size: 9 }],
        // 1 datagram per peer every 2.5 s, attestation every 1.5 s.
        "gossip" => vec![Stream { interval_ms: 2500, size: 1000 }, Stream { interval_ms: 1500, size: 1191 }],
        // tenderlink: HAVE (200 B) every 250 ms, 20 KB per peer once per second.
        "bft" => vec![Stream { interval_ms: 250, size: 200 }, Stream { interval_ms: 1000, size: 20_000 }],
        _ => vec![Stream { interval_ms: cfg.interval_ms, size: cfg.size }],
    }
}
pub fn window_ms_for(preset: &str, interval_ms: u64) -> u64 {
    match preset {
        "status" => 4000,
        "gossip" => 1500,
        "bft" => 250,
        _ => interval_ms,
    }
}

// ------------------------------------------------------------------ run
fn run(cfg: Cfg) {
    let _ = now_ns();
    if !cfg.scenario.is_empty() {
        return scen_run(cfg);
    }
    let remote: Option<Vec<STPAddress>> = cfg.remote.as_ref().map(|f| {
        std::fs::read_to_string(f)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| STPAddress::parse(l.trim()).unwrap_or_else(|| panic!("bad address {l}")))
            .collect()
    });
    let n = match &remote {
        Some(r) => cfg.n.min(r.len() - cfg.bulk),
        None => cfg.n,
    };
    let nconn = n + cfg.bulk; // conn indices n.. are the bulk peers
    let interval_ns = cfg.interval_ms * 1_000_000;
    let streams = streams_for(&cfg);
    let echo = remote.is_some();

    let mut workers = Vec::new();
    let bulk_idx = if cfg.bulk > 0 { Some(n as u16) } else { None };
    let stop_peers = Arc::new(AtomicBool::new(false));
    let mut shaper = None;
    let mut peers_join = None;
    let hub_port = free_port();
    let mut t_shaper0 = now_ns();
    let targets: Vec<STPAddress> = if let Some(r) = &remote {
        // Bulk peer (if any) is the last address in the file.
        let mut t: Vec<STPAddress> = r[..n].to_vec();
        if cfg.bulk > 0 {
            t.extend(r[r.len() - cfg.bulk..].iter().cloned());
        }
        t
    } else {
        let mut peer_eps = Vec::new();
        let mut peer_addrs = Vec::new();
        let mut peer_keys = Vec::new();
        for i in 0..nconn {
            let port = free_port();
            let (pump, ep, key) = make_pump(port, None);
            workers.push(Worker::start(pump, format!("peer{i}")));
            peer_eps.push(ep);
            peer_addrs.push(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port));
            peer_keys.push(key);
        }
        let hub_sa = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), hub_port);
        t_shaper0 = now_ns();
        let (sh, sports) = Shaper::start(
            ShaperCfg::from_cfg(&cfg),
            hub_sa,
            peer_addrs,
        );
        shaper = Some(sh);
        let sp = stop_peers.clone();
        peers_join = Some(
            std::thread::Builder::new()
                .name("peers-app".into())
                .spawn(move || peer_loop(peer_eps, sp, false, bulk_idx, 100))
                .unwrap(),
        );
        (0..nconn).map(|i| STPAddress::from(Ipv6Addr::LOCALHOST, sports[i], &peer_keys[i])).collect()
    };
    let (hpump, mut hub, hkey) = make_pump(hub_port, cfg.out_total_pps);
    workers.push(Worker::start(hpump, "hub".into()));

    // Connect hub -> every peer.
    let keys: Vec<ConnectionKey> = targets
        .iter()
        .map(|a| {
            let dl = Instant::now() + Duration::from_secs(5);
            while !hub.try_connect(&hkey, a.clone()) {
                assert!(Instant::now() < dl, "control ring stuck");
                std::thread::sleep(Duration::from_millis(1));
            }
            a.connection_key()
        })
        .collect();
    let idx_of: HashMap<ConnectionKey, usize> = keys.iter().enumerate().map(|(i, k)| (*k, i)).collect();
    let mut connected = vec![false; nconn];
    let deadline = Instant::now() + Duration::from_secs(30);
    while connected.iter().any(|c| !c) {
        while let Some(ev) = hub.try_recv() {
            match ev {
                Event::Connected { peer, .. } => {
                    if let Some(&i) = idx_of.get(&peer) {
                        connected[i] = true;
                    }
                }
                Event::ConnectFailed { address, .. } => eprintln!("connect failed: {address:?}"),
                _ => {}
            }
        }
        assert!(Instant::now() < deadline, "connect timed out: {connected:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
    let t_start = now_ns() + 200_000_000;
    RUN_T0_NS.store(t_start, Ordering::Relaxed);
    let wall_margin_s: f64 = arg(&std::env::args().collect::<Vec<_>>(), "--wall-margin-s", 60.0);
    start_watchdog(cfg.label.clone(), cfg.warmup_s + cfg.duration_s + wall_margin_s + 30.0);
    let mut closed = vec![false; nconn];
    let unix_start_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 + 200;
    let nwin = ((cfg.warmup_s + cfg.duration_s) * 1000.0 / cfg.interval_ms as f64).round() as usize;
    let end = t_start + nwin as u64 * interval_ns;
    let hard_end = end + (wall_margin_s * 1e9) as u64;
    println!(
        "START label={} unix_ms={unix_start_ms} window_ms={} windows={nwin} conns={nconn} queue_B={} ({:.1} ms) streams={:?} start_after_shaper_s={:.3}",
        cfg.label,
        cfg.interval_ms,
        cfg.queue_bytes,
        cfg.queue_bytes as f64 * 8e3 / (cfg.rate_mbit * 1e6),
        streams.iter().map(|s| (s.interval_ms, s.size)).collect::<Vec<_>>(),
        t_start.saturating_sub(t_shaper0) as f64 / 1e9
    );

    // Schedule: (time, stream, peer). Spread control: peer i at offset i*W/N.
    let offset = |i: usize| -> u64 {
        if cfg.spread_ms > 0.0 { (cfg.spread_ms * 1e6 * i as f64 / n as f64) as u64 } else { 0 }
    };
    let mut order: Vec<(u64, usize, usize)> = Vec::new();
    for (si, s) in streams.iter().enumerate() {
        let iv = s.interval_ms * 1_000_000;
        let mut t = t_start;
        while t < end {
            for i in 0..n {
                order.push((t + offset(i), si, i));
            }
            t += iv;
        }
    }
    order.sort();

    let mut latest: Vec<Option<ConnectionStats>> = vec![None; nconn];
    let mut base: Vec<Option<ConnectionStats>> = vec![None; nconn];
    let mut wins: Vec<PulseStp> = Vec::new();
    let mut cur = PulseStp { conns: vec![ConnWin::default(); nconn], ..Default::default() };
    let mut cur_win: Option<usize> = None;
    let mut tl = cfg.out.as_ref().map(|d| {
        std::fs::create_dir_all(d).unwrap();
        let mut f = std::io::BufWriter::new(std::fs::File::create(format!("{d}/conn_timeline.csv")).unwrap());
        writeln!(f, "t_ms,conn,rate_pps,rtt_us,min_rtt_us,lost,spurious,events,undone,pkts_sent,repairs,dup,local_drops,compete,pacing_max_burst,total_limited,tu").unwrap();
        f
    });
    let mut sent: Vec<(u64, u16)> = Vec::new(); // per seq: (send_ns, peer)
    // Per seq: bulk bytes queued at the hub's application send ring.
    let mut sent_ctx: Vec<u64> = Vec::new();
    let mut echo_lat: Vec<(u32, u16, u64)> = Vec::new();
    let mut next_stats = now_ns();
    let mut oi = 0usize;
    let bulk_msg = 16 * 1024;
    let mut send_fail_total = 0u64;
    let finalize = |cur: &mut PulseStp, latest: &[Option<ConnectionStats>], base: &mut Vec<Option<ConnectionStats>>| {
        for i in 0..n {
            if let (Some(l), Some(b)) = (latest[i].as_ref(), base[i].as_ref()) {
                cur.d_lost += l.packets_lost.saturating_sub(b.packets_lost);
                cur.d_spurious += l.spurious_losses.saturating_sub(b.spurious_losses);
                let e = events(l).saturating_sub(events(b));
                cur.d_events += e;
                cur.conns_with_event += (e > 0) as u64;
                cur.d_dup += l.dup_datagrams.saturating_sub(b.dup_datagrams);
                cur.d_pkts += l.packets_sent.saturating_sub(b.packets_sent);
                cur.d_bytes += l.bytes_sent.saturating_sub(b.bytes_sent);
                cur.d_repairs += repairs(l).saturating_sub(repairs(b));
                cur.d_local_drops += l.local_send_drops.saturating_sub(b.local_send_drops);
                cur.conns[i].rate_end = l.cc_rate_upps / 1_000_000;
            }
        }
        base.copy_from_slice(latest);
    };
    // The end of warmup, and the application's send queue to the pulse peers
    // (bytes, after warmup).
    let warm_wins = (cfg.warmup_s * 1000.0 / cfg.interval_ms as f64).round() as usize;
    let mut warm = false;
    let mut acct0: Option<(u64, Vec<Option<ConnectionStats>>)> = None;
    let mut acct_t = 0u64;
    let (mut sendq_max, mut sendq_sum, mut sendq_samples) = (0u64, 0u64, 0u64);
    loop {
        let t = now_ns();
        let w_now = if t >= t_start { Some(((t - t_start) / interval_ns) as usize) } else { None };
        if w_now != cur_win && w_now.is_some() {
            if w_now.unwrap() >= warm_wins && !warm {
                warm = true;
                acct0 = Some((acct_t, latest.clone()));
            }
            if cur_win.is_some() {
                finalize(&mut cur, &latest, &mut base);
                wins.push(std::mem::take(&mut cur));
            } else {
                base.copy_from_slice(&latest);
            }
            cur_win = w_now;
            cur = PulseStp { t: t_start + w_now.unwrap() as u64 * interval_ns, conns: vec![ConnWin::default(); nconn], ..Default::default() };
            for i in 0..nconn {
                if let Some(l) = latest[i].as_ref() {
                    let r = l.cc_rate_upps / 1_000_000;
                    cur.conns[i] = ConnWin { rate_start: r, rate_min: r, rate_end: r, rtt_max_us: l.rtt_us };
                }
            }
            if w_now.unwrap() >= nwin {
                break;
            }
        }
        while oi < order.len() && order[oi].0 <= t {
            let (_, si, i) = order[oi];
            let mut m = msg(MAGIC_PULSE, sent.len() as u32, i as u16, si as u16, streams[si].size);
            stamp(&mut m);
            sent.push((now_ns(), i as u16));
            sent_ctx.push((n..nconn).map(|b| hub.queued_send_bytes(keys[b], 0)).sum());
            if !hub.try_send(keys[i], 0, Dscp::BestEffort, &mut m) {
                cur.send_fail += 1;
                send_fail_total += 1;
            }
            oi += 1;
        }
        if t >= hard_end {
            eprintln!("WALL-CLOCK limit: main loop still running {wall_margin_s:.0} s after the last window; stopping");
            TIMED_OUT.store(true, Ordering::Relaxed);
            break;
        }
        for b in (n..nconn).map(|b| b as u16) {
            if closed[b as usize] {
                continue;
            }
            let k = keys[b as usize];
            let open = refill(&mut hub, k, 2 * bulk_msg as u64, || {
                let mut m = msg(MAGIC_BULK, 0, b, 0, bulk_msg);
                stamp(&mut m);
                m
            });
            if !open {
                closed[b as usize] = true;
                eprintln!("hub: bulk peer c{b} is closed (try_send dropped as unknown) at t_s={:.3}; refill stopped", run_t_s());
            }
        }
        if let Some(pull) = hub.try_protocol_stats() {
            let ts = now_ns();
            if warm {
                let q: u64 = keys.iter().take(n).map(|k| hub.queued_send_bytes(*k, 0)).sum();
                sendq_max = sendq_max.max(q);
                sendq_sum += q;
                sendq_samples += 1;
            }
            for (k, s) in pull.connection_stats.iter() {
                if let Some(&i) = idx_of.get(k) {
                    latest[i] = Some(*s);
                    acct_t = ts;
                    let r = s.cc_rate_upps / 1_000_000;
                    let w = &mut cur.conns[i];
                    if w.rate_start == 0 && w.rate_min == 0 {
                        w.rate_start = r;
                        w.rate_min = r;
                    }
                    w.rate_min = w.rate_min.min(r);
                    w.rtt_max_us = w.rtt_max_us.max(s.rtt_us);
                    if i < n {
                        cur.max_pacing_burst = cur.max_pacing_burst.max(s.pacing_max_burst);
                        cur.total_limited += s.cc_out_total_limited as u64;
                    }
                    if let Some(f) = tl.as_mut() {
                        writeln!(
                            f,
                            "{:.1},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                            ts as f64 / 1e6, i, r, s.rtt_us, s.cc_min_rtt_ns / 1000, s.packets_lost, s.spurious_losses,
                            events(s), s.cc_loss_events_undone, s.packets_sent, repairs(s), s.dup_datagrams,
                            s.local_send_drops, s.cc_compete as u8, s.pacing_max_burst, s.cc_out_total_limited as u8, s.udp_payload_tu
                        )
                        .unwrap();
                    }
                }
            }
        }
        if t >= next_stats {
            hub.request_protocol_stats();
            next_stats = t + cfg.stats_ms * 1_000_000;
        }
        while let Some(ev) = hub.try_recv() {
            match ev {
                Event::ReceiveMaximum { .. } => {}
                Event::Message { data, .. } => {
                    if data.len() >= 24 {
                        let (magic, seq, peer, s) = hdr(&data);
                        if magic == MAGIC_ECHO && !echo_is_repeat(&data) {
                            echo_lat.push((seq, peer, now_ns().saturating_sub(s)));
                        }
                    }
                }
                Event::Disconnected { peer, reason } => {
                    let i = idx_of.get(&peer).copied();
                    if let Some(i) = i {
                        closed[i] = true;
                    }
                    note_disconnect("hub", &i.map_or(format!("{peer:?}"), |i| format!("c{i}")), &format!("{reason:?}"));
                }
                Event::Connected { peer, .. } => {
                    let i = idx_of.get(&peer).copied();
                    if let Some(i) = i {
                        closed[i] = false;
                    }
                    note_reconnect("hub", &i.map_or(format!("{peer:?}"), |i| format!("c{i}")));
                }
                Event::ConnectFailed { address, reason } => {
                    // A re-handshake after a disconnect (e.g. NetworkChanged) that failed:
                    // the association is gone for good unless the application reconnects.
                    let k = address.connection_key();
                    let w = idx_of.get(&k).map_or(format!("{k:?}"), |i| format!("c{i}"));
                    note_disconnect("hub", &w, &format!("ConnectFailed({reason:?})"));
                }
            }
        }
        let next = order.get(oi).map(|o| o.0).unwrap_or(end).min(next_stats).min(t + 1_000_000);
        spin_until(next.min(now_ns() + 1_000_000));
    }
    // Grace for in-flight deliveries (and echoes).
    let grace = Instant::now() + Duration::from_millis(if echo { 3000 } else { 1500 });
    while Instant::now() < grace {
        while let Some(ev) = hub.try_recv() {
            if let Event::Disconnected { peer, reason } = &ev {
                let w = idx_of.get(peer).map_or(format!("{peer:?}"), |i| format!("c{i}"));
                note_disconnect("hub", &w, &format!("{reason:?}"));
            }
            if let Event::Message { data, .. } = ev {
                if data.len() >= 24 {
                    let (magic, seq, peer, s) = hdr(&data);
                    if magic == MAGIC_ECHO && !echo_is_repeat(&data) {
                        echo_lat.push((seq, peer, now_ns().saturating_sub(s)));
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    stop_peers.store(true, Ordering::Release);
    let (lat, bulk_bins, bulk_each) = match peers_join {
        Some(j) => {
            let (l, b, _, e) = j.join().unwrap();
            (l, b, e)
        }
        None => (echo_lat, Vec::new(), Vec::new()),
    };
    if let Some(d) = cfg.out.as_ref() {
        // Per message: send time (now_ns clock, ms), latency (-1: not delivered), hub context.
        let mut lat_of = vec![-1.0f64; sent.len()];
        for &(seq, _, l) in &lat {
            if (seq as usize) < lat_of.len() {
                lat_of[seq as usize] = l as f64 / 1e6;
            }
        }
        std::fs::create_dir_all(d).unwrap();
        let mut f = std::io::BufWriter::new(std::fs::File::create(format!("{d}/msgs.csv")).unwrap());
        writeln!(f, "seq,peer,send_ms,lat_ms,bulk_q_B").unwrap();
        for (q, (&(ts, peer), &bq)) in sent.iter().zip(sent_ctx.iter()).enumerate() {
            writeln!(f, "{q},{peer},{:.3},{:.3},{bq}", ts as f64 / 1e6, lat_of[q]).unwrap();
        }
    }
    let sh = shaper.map(|s| s.finish());
    drop(workers);
    // The true link rate (full-size packets/s at the shaper's rate then).
    let true_pps_at = |ts: u64| {
        let since = ts.saturating_sub(t_shaper0) as f64 / 1e9;
        let mut f = 1.0;
        for &(t, x) in &cfg.rate_change {
            if since >= t {
                f = x;
            }
        }
        cfg.rate_mbit * f * 1e6 / 8.0 / 1500.0
    };
    let mut gate_part = format!(
        " sendq_B_mean={:.0} sendq_B_max={}",
        sendq_sum as f64 / sendq_samples.max(1) as f64,
        sendq_max,
    );
    // Each bulk connection's mean throughput over the measured windows.
    if cfg.bulk > 1 {
        let b0 = ((t_start + warm_wins as u64 * interval_ns) / 10_000_000) as usize;
        let b1 = ((t_start + nwin as u64 * interval_ns) / 10_000_000) as usize;
        let secs = (b1 - b0) as f64 / 100.0;
        let each: Vec<String> = (0..cfg.bulk)
            .map(|j| {
                let bytes: u64 = bulk_each.get(j).map_or(0, |v| (b0..b1).map(|i| v.get(i).copied().unwrap_or(0)).sum());
                format!("{:.2}", bytes as f64 * 8.0 / secs / 1e6)
            })
            .collect();
        gate_part += &format!(" bulk_each_mbit={}", each.join("/"));
    }
    // Shaper truth over the measured windows, ALL conns (pulse and bulk): the shared uplink
    // (hub's share of its capacity, 100 ms bins >= 90% busy, drops, wait) and each per-peer impairment.
    if let Some(sh) = sh.as_ref() {
        let t0 = t_start + warm_wins as u64 * interval_ns;
        let t1 = t_start + nwin as u64 * interval_ns;
        let (p0, p1) = if cfg.peer_rate_kbit > 0.0 { (cfg.peer_rate_first, cfg.peer_rate_first + cfg.peer_rate_peers) } else { (0, 0) };
        let nb = ((t1 - t0) / 100_000_000).max(1) as usize;
        let mut bin_b = vec![0u64; nb];
        let (mut up_drops, mut pq_drops, mut pl_drops, mut bl_drops) = (0u64, 0u64, 0u64, 0u64);
        let mut up_wait: Vec<u64> = Vec::new();
        let mut pq_wait: Vec<u64> = Vec::new();
        for r in sh.recs.iter().filter(|r| r.t >= t0 && r.t < t1) {
            match r.drop {
                0 => {
                    let b = ((r.t - t0) / 100_000_000) as usize;
                    if b < nb {
                        bin_b[b] += r.wire as u64;
                    }
                    up_wait.push(r.wait_ns);
                    match r.fate {
                        FATE_BADLOSS => bl_drops += 1,
                        FATE_PATHLOSS => pl_drops += 1,
                        FATE_PEERQ => pq_drops += 1,
                        _ => {
                            if (r.conn as usize) >= p0 && (r.conn as usize) < p1 {
                                pq_wait.push(r.pwait_ns as u64);
                            }
                        }
                    }
                }
                1 => up_drops += 1,
                _ => {}
            }
        }
        let cap_bin = |b: usize| {
            cfg.rate_mbit * 1e6 / 8.0 * 0.1 * true_pps_at(t0 + b as u64 * 100_000_000 + 50_000_000) / (cfg.rate_mbit * 1e6 / 8.0 / 1500.0)
        };
        let cap: f64 = (0..nb).map(cap_bin).sum();
        let util = bin_b.iter().sum::<u64>() as f64 / cap.max(1.0);
        let sat = (0..nb).filter(|&b| bin_b[b] as f64 >= 0.9 * cap_bin(b)).count() as f64 * 100.0 / nb as f64;
        gate_part += &format!(
            " uplink_util={util:.3} uplink_sat%={sat:.1} uplink_drops={up_drops} uplink_wait_p99_ms={:.1} peerq_drops={pq_drops} peerq_wait_p99_ms={:.1} pathloss_drops={pl_drops} badloss_drops={bl_drops} bad_peers={} peer_rate_kbit={} peer_rate_conns={}-{}",
            pct(&mut up_wait, 0.99) as f64 / 1e6,
            pct(&mut pq_wait, 0.99) as f64 / 1e6,
            if cfg.bad_peer_loss > 0.0 || cfg.bad_peer_delay_ms > 0.0 { cfg.bad_peers } else { 0 },
            cfg.peer_rate_kbit,
            p0,
            p1.max(1) - 1
        );
    }
    {
        let (t0, b) = acct0.clone().unwrap_or((acct_t, vec![None; nconn]));
        gate_part += &scen::ack_acct(&latest, &b, acct_t.saturating_sub(t0) as f64 / 1e9);
    }
    report(&cfg, t_start, interval_ns, nwin, n, &wins, &sent, &lat, &bulk_bins, sh.as_ref(), send_fail_total, &gate_part);
}

#[allow(clippy::too_many_arguments)]
fn report(
    cfg: &Cfg,
    t_start: u64,
    interval_ns: u64,
    nwin: usize,
    n: usize,
    wins: &[PulseStp],
    sent: &[(u64, u16)],
    lat: &[(u32, u16, u64)],
    bulk_bins: &[u64],
    sh: Option<&ShaperOut>,
    send_fail_total: u64,
    gate_part: &str,
) {
    let rate_bytes_s = cfg.rate_mbit * 1e6 / 8.0;
    let warm = (cfg.warmup_s * 1000.0 / cfg.interval_ms as f64).round() as usize;
    #[derive(Default, Clone)]
    struct W {
        pkts: u64,
        bytes: u64,
        burst100: u64, // wire bytes arriving in the first 100 ms of the window
        drops: u64,
        mtu_drops: u64,
        peak_backlog: u64,
    }
    let mut w = vec![W::default(); nwin];
    if let Some(sh) = sh {
        for r in &sh.recs {
            if r.t < t_start || (r.conn as usize) >= n {
                continue;
            }
            let p = ((r.t - t_start) / interval_ns) as usize;
            if p >= nwin {
                continue;
            }
            let x = &mut w[p];
            x.pkts += 1;
            x.bytes += r.wire as u64;
            if (r.t - t_start) % interval_ns < 100_000_000 {
                x.burst100 += r.wire as u64;
            }
            x.drops += (r.drop == 1) as u64;
            x.mtu_drops += (r.drop == 2) as u64;
            x.peak_backlog = x.peak_backlog.max(r.backlog as u64);
        }
    }
    let win_of = |seq: u32| -> usize { ((sent[seq as usize].0.saturating_sub(t_start)) / interval_ns) as usize };
    let mut exp_by_win = vec![0usize; nwin];
    for &(t, _) in sent {
        let p = ((t.saturating_sub(t_start)) / interval_ns) as usize;
        if p < nwin {
            exp_by_win[p] += 1;
        }
    }
    let mut lat_by_win: Vec<Vec<u64>> = vec![Vec::new(); nwin];
    for &(seq, _, l) in lat {
        if (seq as usize) < sent.len() {
            let p = win_of(seq);
            if p < nwin {
                lat_by_win[p].push(l);
            }
        }
    }
    let mut out = cfg.out.as_ref().map(|d| {
        std::fs::create_dir_all(d).unwrap();
        let mut f = std::io::BufWriter::new(std::fs::File::create(format!("{d}/pulses.csv")).unwrap());
        writeln!(f, "win,t_ms,fwd_pkts,fwd_wire_bytes,burst100_bytes,drops,mtu_drops,peak_q_bytes,peak_q_ms,sent,delivered,lat_p50_ms,lat_p99_ms,lat_max_ms,rate_sum_start,rate_sum_min,conns_cut,events,conns_event,lost,spurious,dup,repairs,stp_pkts,local_drops,rtt_max_ms,pacing_max_burst,total_limited,send_fail").unwrap();
        f
    });
    let lat_name = if cfg.remote.is_some() { "echo" } else { "oneway" };
    println!("win    t_s  fwdB   b100B drops qpk_ms  deliv   p50ms  p99ms  maxms  rateΣ->min   cut ev lost spur dup  rep  rttmax pburst");
    let mut all_lat: Vec<u64> = Vec::new();
    let (mut s_drops, mut s_pkts, mut s_bytes, mut s_b100) = (0u64, 0u64, 0u64, 0u64);
    let mut s_qpk = Vec::new();
    let mut s_cut = Vec::new();
    let mut s_cev = Vec::new();
    let (mut s_ev, mut s_lost, mut s_spur, mut s_dup, mut s_rep, mut s_stp_pkts, mut s_ldrops) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut s_rtt = Vec::new();
    let mut s_rate_start = Vec::new();
    let mut s_rate_min_ratio = Vec::new();
    let mut s_overflow = 0u64;
    let mut s_pburst = 0u64;
    let (mut delivered, mut expected) = (0usize, 0usize);
    for p in 0..nwin.min(wins.len()) {
        let x = &w[p];
        let st = &wins[p];
        let mut l = lat_by_win[p].clone();
        let rs: u64 = st.conns[..n].iter().map(|c| c.rate_start).sum();
        let rm: u64 = st.conns[..n].iter().map(|c| c.rate_min).sum();
        let cut = st.conns[..n].iter().filter(|c| c.rate_start > 0 && (c.rate_min as f64) < 0.8 * c.rate_start as f64).count();
        let rttmax = st.conns[..n].iter().map(|c| c.rtt_max_us).max().unwrap_or(0);
        let qms = x.peak_backlog as f64 / rate_bytes_s * 1e3;
        let (p50, p99, mx) = (pct(&mut l, 0.5), pct(&mut l, 0.99), pct(&mut l, 1.0));
        println!(
            "{p:4} {:6.2} {:6} {:6} {:4} {:6.1} {:4}/{:<4} {:6.1} {:6.1} {:6.1} {:5}->{:<5} {:3} {:3} {:4} {:3} {:3} {:4} {:6.1} {:4}{}",
            (st.t - t_start) as f64 / 1e9, x.bytes, x.burst100, x.drops, qms, l.len(), exp_by_win[p],
            p50 as f64 / 1e6, p99 as f64 / 1e6, mx as f64 / 1e6, rs, rm, cut, st.d_events, st.d_lost, st.d_spurious,
            st.d_dup, st.d_repairs, rttmax as f64 / 1e3, st.max_pacing_burst, if p < warm { "  (warmup)" } else { "" }
        );
        if let Some(f) = out.as_mut() {
            writeln!(f, "{p},{:.1},{},{},{},{},{},{},{:.2},{},{},{:.2},{:.2},{:.2},{},{},{},{},{},{},{},{},{},{},{},{:.2},{},{},{}",
                (st.t - t_start) as f64 / 1e6, x.pkts, x.bytes, x.burst100, x.drops, x.mtu_drops, x.peak_backlog, qms, exp_by_win[p], l.len(),
                p50 as f64 / 1e6, p99 as f64 / 1e6, mx as f64 / 1e6, rs, rm, cut, st.d_events, st.conns_with_event, st.d_lost, st.d_spurious,
                st.d_dup, st.d_repairs, st.d_pkts, st.d_local_drops, rttmax as f64 / 1e3, st.max_pacing_burst, st.total_limited, st.send_fail).unwrap();
        }
        if p < warm {
            continue;
        }
        all_lat.extend_from_slice(&l);
        delivered += l.len();
        expected += exp_by_win[p];
        s_drops += x.drops;
        s_pkts += x.pkts;
        s_bytes += x.bytes;
        s_b100 += x.burst100;
        s_overflow += (x.drops > 0) as u64;
        s_qpk.push((qms * 10.0) as u64);
        s_cut.push(cut as u64);
        s_cev.push(st.conns_with_event);
        s_ev += st.d_events;
        s_lost += st.d_lost;
        s_spur += st.d_spurious;
        s_dup += st.d_dup;
        s_rep += st.d_repairs;
        s_stp_pkts += st.d_pkts;
        s_ldrops += st.d_local_drops;
        s_pburst = s_pburst.max(st.max_pacing_burst);
        s_rtt.push(rttmax);
        s_rate_start.push(rs);
        if rs > 0 {
            s_rate_min_ratio.push(rm * 1000 / rs);
        }
    }
    if let (Some(d), Some(sh)) = (cfg.out.as_ref(), sh) {
        let mut f = std::io::BufWriter::new(std::fs::File::create(format!("{d}/shaper_packets.csv")).unwrap());
        writeln!(f, "t_ms,win,conn,wire,wait_ms,backlog,drop,fate,peer_wait_ms").unwrap();
        for r in &sh.recs {
            let win = if r.t >= t_start { ((r.t - t_start) / interval_ns) as i64 } else { -1 };
            writeln!(f, "{:.3},{},{},{},{:.3},{},{},{},{:.3}", r.t as f64 / 1e6, win, r.conn, r.wire, r.wait_ns as f64 / 1e6, r.backlog, r.drop, r.fate, r.pwait_ns as f64 / 1e6).unwrap();
        }
    }
    let np = s_qpk.len().max(1) as f64;
    let (late99, latemax) = match sh {
        Some(sh) => {
            let mut late = sh.lateness_ns.clone();
            (pct(&mut late, 0.99), pct(&mut late, 1.0))
        }
        None => (0, 0),
    };
    let bulk = if cfg.bulk > 0 && !bulk_bins.is_empty() {
        let b0 = ((t_start + warm as u64 * interval_ns) / 10_000_000) as usize;
        let b1 = ((t_start + nwin as u64 * interval_ns) / 10_000_000) as usize;
        let mut bins: Vec<u64> = (b0..b1).step_by(10).map(|b| (b..(b + 10).min(b1)).map(|j| bulk_bins.get(j).copied().unwrap_or(0)).sum()).collect();
        let mean = bins.iter().sum::<u64>() as f64 / bins.len().max(1) as f64 * 8.0 / 0.1 / 1e6;
        let p10 = pct(&mut bins, 0.10) as f64 * 8.0 / 0.1 / 1e6;
        let mn = pct(&mut bins, 0.0) as f64 * 8.0 / 0.1 / 1e6;
        format!(" bulk_mbit_mean={mean:.2} bulk_mbit_p10={p10:.2} bulk_mbit_min100ms={mn:.2}")
    } else {
        String::new()
    };
    let shaper_part = if sh.is_some() {
        format!(
            "fwd_wireB/win={:.0} burst100B={:.0} burst100/queue={:.2} wins_overflowing={} drops/win={:.2} drop%={:.2} qpeak_ms_p50={:.1} qpeak_ms_max={:.1} ",
            s_bytes as f64 / np, s_b100 as f64 / np, s_b100 as f64 / np / cfg.queue_bytes as f64, s_overflow,
            s_drops as f64 / np, s_drops as f64 * 100.0 / s_pkts.max(1) as f64,
            pct(&mut s_qpk.clone(), 0.5) as f64 / 10.0, pct(&mut s_qpk, 1.0) as f64 / 10.0
        )
    } else {
        String::new()
    };
    println!(
        "SUMMARY label={} preset={} n={} size={} window_ms={} spread_ms={} rate_mbit={} queue_B={} out_total={:?} wins={} {}msg_loss%={:.2} {lat_name}_p50_ms={:.1} {lat_name}_p99_ms={:.1} {lat_name}_max_ms={:.1} \
cc_events/win={:.2} conns_event/win={:.2} conns_event_max={} conns_cut/win={:.2} conns_cut_max={} rate_sum_pps_p50={} rate_min_ratio_p50={:.2} rtt_max_ms_p50={:.1} lost_pkts={} spurious={} dup={} repairs/win={:.1} stp_pkts/win={:.1} pacing_max_burst={} local_send_drops={} send_fail={} shaper_late_p99_us={:.0} shaper_late_max_us={:.0}{}{}{}{}",
        cfg.label, cfg.preset, n, cfg.size, cfg.interval_ms, cfg.spread_ms, cfg.rate_mbit, cfg.queue_bytes, cfg.out_total_pps, s_qpk.len(), shaper_part,
        (expected.saturating_sub(delivered)) as f64 * 100.0 / expected.max(1) as f64,
        pct(&mut all_lat.clone(), 0.5) as f64 / 1e6, pct(&mut all_lat.clone(), 0.99) as f64 / 1e6, pct(&mut all_lat, 1.0) as f64 / 1e6,
        s_ev as f64 / np, s_cev.iter().sum::<u64>() as f64 / np, s_cev.iter().max().copied().unwrap_or(0),
        s_cut.iter().sum::<u64>() as f64 / np, s_cut.iter().max().copied().unwrap_or(0),
        pct(&mut s_rate_start, 0.5), pct(&mut s_rate_min_ratio, 0.5) as f64 / 1000.0,
        pct(&mut s_rtt, 0.5) as f64 / 1e3, s_lost, s_spur, s_dup, s_rep as f64 / np, s_stp_pkts as f64 / np, s_pburst, s_ldrops, send_fail_total,
        late99 as f64 / 1e3, latemax as f64 / 1e3, bulk, gate_part,
        closed_summary(),
        if TIMED_OUT.load(Ordering::Relaxed) { " wall_timeout=1" } else { "" }
    );
    if TIMED_OUT.load(Ordering::Relaxed) {
        let _ = std::io::stdout().flush();
        std::process::exit(3);
    }
}

// ------------------------------------------------------------------ shaper self-test
/// Sends constant-rate 1452-byte datagrams through the shaper at 0.75x and 1.5x of the
/// link rate and checks output rate, queueing delay growth, drops and delivery lateness.
fn shaper_test(args: &[String]) {
    let _ = now_ns();
    let rate_mbit: f64 = arg(args, "--rate-mbit", 4.0);
    let delay_ms: f64 = arg(args, "--delay-ms", 20.0);
    let qbytes = (rate_mbit * 1e6 / 8.0 * 0.1) as usize;
    let sink = UdpSocket::bind("[::1]:0").unwrap();
    sink.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let src = UdpSocket::bind("[::1]:0").unwrap();
    let (shaper, ports) = Shaper::start(
        ShaperCfg::plain(rate_mbit * 1e6, (delay_ms * 1e6) as u64, qbytes, 1500),
        src.local_addr().unwrap(),
        vec![sink.local_addr().unwrap()],
    );
    let dst = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), ports[0]);
    let payload = 1452usize;
    let wire = payload + WIRE_OVERHEAD;
    for factor in [0.75f64, 1.5] {
        let secs = 3.0;
        let pps = rate_mbit * 1e6 * factor / 8.0 / wire as f64;
        let count = (pps * secs) as u64;
        let gap = (1e9 / pps) as u64;
        let sink2 = sink.try_clone().unwrap();
        let rx = std::thread::spawn(move || {
            let mut b = vec![0u8; 2000];
            let mut got: Vec<(u64, u64, u64)> = Vec::new(); // (seq, sent, recv)
            while let Ok((len, _)) = sink2.recv_from(&mut b) {
                if len >= 16 {
                    got.push((u64::from_le_bytes(b[0..8].try_into().unwrap()), u64::from_le_bytes(b[8..16].try_into().unwrap()), now_ns()));
                }
            }
            got
        });
        let t0 = now_ns() + 10_000_000;
        let mut buf = vec![0u8; payload];
        for k in 0..count {
            let at = t0 + k * gap;
            spin_until(at);
            buf[0..8].copy_from_slice(&k.to_le_bytes());
            buf[8..16].copy_from_slice(&now_ns().to_le_bytes());
            src.send_to(&buf, dst).unwrap();
        }
        let got = rx.join().unwrap();
        let first = got.first().map(|g| g.2).unwrap_or(0);
        let last = got.last().map(|g| g.2).unwrap_or(0);
        let out_mbit = (got.len().saturating_sub(1) * wire) as f64 * 8.0 / ((last - first) as f64 / 1e9) / 1e6;
        let mut owd: Vec<u64> = got.iter().map(|g| g.2 - g.1).collect();
        let min_owd = pct(&mut owd.clone(), 0.0) as f64 / 1e6;
        let max_owd = pct(&mut owd, 1.0) as f64 / 1e6;
        let exp_out = rate_mbit * factor.min(1.0);
        let exp_drop = if factor > 1.0 { 1.0 - 1.0 / factor } else { 0.0 };
        let qmax_ms = qbytes as f64 * 8.0 / (rate_mbit * 1e6) * 1e3;
        println!(
            "SHAPER-TEST in={:.2} Mbit/s sent={} recv={} drop={:.1}% (expect ~{:.1}%) out={:.3} Mbit/s (expect {:.3}) one-way min={:.2} ms (expect {:.2}) max={:.2} ms (expect <= {:.2})",
            rate_mbit * factor, count, got.len(), (count - got.len() as u64) as f64 * 100.0 / count as f64,
            exp_drop * 100.0, out_mbit, exp_out, min_owd, delay_ms + wire as f64 * 8.0 / (rate_mbit * 1e6) * 1e3, max_owd,
            delay_ms + qmax_ms + wire as f64 * 8.0 / (rate_mbit * 1e6) * 1e3
        );
        std::thread::sleep(Duration::from_millis(300));
    }
    let sh = shaper.finish();
    let mut late = sh.lateness_ns.clone();
    println!(
        "SHAPER-TEST delivery lateness p50={:.0} us p99={:.0} us max={:.0} us over {} packets",
        pct(&mut late.clone(), 0.5) as f64 / 1e3, pct(&mut late.clone(), 0.99) as f64 / 1e3, pct(&mut late, 1.0) as f64 / 1e3,
        sh.lateness_ns.len()
    );
}

// ------------------------------------------------------------------ cell link offline replay
/// `cell-replay --in A --out R [--rate-mbit M] [--cell-* ...]`: feeds packet arrivals through the
/// SAME CellLink model the shaper uses (`--link-profile cell`). Input lines: `t_ns wire_bytes`, in
/// time order (any clock, ns). Output: one line per input, `release_ns` (same clock) or `D` (drop).
/// Used to validate the model against the plain-UDP uplink measurement (stp-pool-uplink tools).
fn cell_replay(args: &[String]) {
    let rate_mbit: f64 = arg(args, "--rate-mbit", CELL_RATE_MBIT);
    let cfg = CellCfg::from_args(args, rate_mbit * 1e6);
    let inp: String = arg(args, "--in", String::new());
    let outp: String = arg(args, "--out", String::new());
    let text = std::fs::read_to_string(&inp).expect("--in");
    let mut lines = text.lines().filter(|l| !l.trim().is_empty()).peekable();
    let first: u64 = lines.peek().and_then(|l| l.split_whitespace().next()).map(|x| x.parse().unwrap()).unwrap_or(0);
    let mut link = CellLink::new(cfg.clone(), first);
    let mut o = std::io::BufWriter::new(std::fs::File::create(&outp).expect("--out"));
    let (mut n, mut d) = (0u64, 0u64);
    for l in lines {
        let mut it = l.split_whitespace();
        let t: u64 = it.next().unwrap().parse().unwrap();
        let wire: usize = it.next().unwrap().parse().unwrap();
        n += 1;
        match link.admit(t, wire) {
            Admit::Fwd { release, .. } => writeln!(o, "{release}").unwrap(),
            Admit::Drop { .. } => {
                d += 1;
                writeln!(o, "D").unwrap()
            }
        }
    }
    println!("CELL-REPLAY {} packets={} drops={}", cfg.describe(), n, d);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("run") => run(parse_cfg(&args[2..])),
        Some("shaper-test") => shaper_test(&args[2..]),
        Some("peers") => peers_main(&args[2..]),
        Some("cell-replay") => cell_replay(&args[2..]),
        _ => {
            eprintln!("usage: fanout_burst run [--n 10] [--size 1000] [--interval-ms 1000] [--duration-s 30] [--warmup-s 5]\n  [--rate-mbit 4] [--delay-ms 20] [--queue-ms 100 | --queue-bytes B]\n  [--link-profile fifo|cell [--cell-seed S] [--cell-* ... see support/cell_link.rs]] [--mtu 1500] [--spread-ms 0]\n  [--bulk K] [--stats-ms 20] [--out DIR] [--label L]\n  [--preset single|status|gossip|bft] [--out-total-pps P] [--remote ADDR_FILE (hub only, no shaper)]\n  per-peer last mile (after the shared queue): [--bad-peer-loss P] [--bad-peer-delay-ms D] [--bad-peers K (1)] [--bad-peers-sync 1]\n  [--peer-rate-kbit R --peer-rate-peers K [--peer-rate-first F (0)] [--peer-queue-ms Q (100)]] [--peer-loss-all P]\n       fanout_burst peers --ip IPV6 --count K [--port0 47000] [--addr-file F] [--seconds S]\n       fanout_burst shaper-test [--rate-mbit 4] [--delay-ms 20]\n       fanout_burst cell-replay --in ARRIVALS --out RELEASES [--rate-mbit 4.4] [--cell-* ...]");
            std::process::exit(2);
        }
    }
}
