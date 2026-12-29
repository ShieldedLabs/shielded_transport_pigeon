//! End-to-end comparison of the post-quantum magic1 (pqIK3, Wirehair V3 PQ profile) with the classical
//! Noise IK magic1 (Wirehair V1) on one build: latency, throughput, CPU per byte, bottleneck completion
//! times and small-TU completion times. Notes and results: ~/scratch/wh3/notes/BENCH.md.
//!
//!   cargo run --release --example pq_ik_e2e -- [--part 1,2,3] [--reps N] [--sizes 100,1K,..,100M]
//!       [--out FILE.csv] [--profile DIR --profile-size 16M --profile-secs 8]
//!       [--part 5 --sizes5 20K,64k,1M]  (first message on a fresh connection; WH3_MAGIC=pq|ik runs one magic)
//!       (WH3_LOSS_PCT=5: random loss of that % of sender-to-receiver datagrams in the relay;
//!        WH3_TIMEOUT_S=300 adds that many seconds to every message timeout)
//!       [--part 6 --sizes6 1000,4K,20K,100K --rates6 100,20 --secs6 3]  (startup message loss repro: from a cold
//!       connection, back-to-back messages on one queue through a 1 BDP drop-tail bottleneck, 50 ms RTT, no random
//!       loss; prints per run sent/delivered/LOST/B/B/latency and the lost id runs placed against the startup-exit
//!       drop burst, then `RESULT part6 ...: PASS|FAIL`; exits 1 when any message was lost or delivered twice.
//!       startup retention is on by default and the runs are labelled `retain`; STP_STARTUP_RETAIN=0 turns it off
//!       and labels them `base`)
//!
//! Three processes: this coordinator, a receiver child and a sender child (the same binary, `child rx|tx`), so
//! getrusage of each child is the CPU of one side only (pump thread, FEC decode workers, its own main thread)
//! and `sample <pid>` profiles one side. The children talk to the coordinator in lines over stdin/stdout and
//! timestamp with the system-wide monotonic clock, so send and receive times compare across processes.
//!
//! Paths. Part 1: direct UDP loopback, no relay. Parts 2 and 3: a relay in the coordinator with a bottleneck in
//! the data direction (rate limit and drop-tail queue) and a fixed one-way delay both ways, optionally
//! cross-traffic bursts of another flow that fill the queue for 60 ms at the link rate (PROTOCOL.md loss model:
//! the path is lossless, loss only arises when someone probes above capacity; never steady random loss).
//! Part 3 also clamps the path MTU so the TU falls to 512 or 1280.
//!
//! Runs are interleaved: each repetition starts fresh children for IK and for PQ, alternating which goes first.
//! The coordinator prints one `R` line per measurement and a median table at the end.

use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

// ------------------------------------------------------------------ clocks and CPU
mod sys {
    #[cfg(target_os = "macos")]
    unsafe extern "C" {
        fn clock_gettime_nsec_np(id: u32) -> u64;
    }
    #[cfg(not(target_os = "macos"))]
    #[repr(C)]
    struct Timespec {
        sec: i64,
        nsec: i64,
    }
    #[cfg(not(target_os = "macos"))]
    unsafe extern "C" {
        fn clock_gettime(id: i32, ts: *mut Timespec) -> i32;
    }
    #[cfg(not(target_os = "macos"))]
    fn clock(id: i32) -> u64 {
        let mut ts = Timespec { sec: 0, nsec: 0 };
        unsafe { clock_gettime(id, &mut ts) };
        ts.sec as u64 * 1_000_000_000 + ts.nsec as u64
    }
    /// System-wide monotonic nanoseconds (comparable across processes).
    pub fn now_ns() -> u64 {
        #[cfg(target_os = "macos")]
        return unsafe { clock_gettime_nsec_np(4) }; // CLOCK_MONOTONIC_RAW
        #[cfg(not(target_os = "macos"))]
        return clock(1);
    }
    /// CPU nanoseconds of the calling thread.
    pub fn thread_cpu_ns() -> u64 {
        #[cfg(target_os = "macos")]
        return unsafe { clock_gettime_nsec_np(16) }; // CLOCK_THREAD_CPUTIME_ID
        #[cfg(not(target_os = "macos"))]
        return clock(3);
    }
    #[repr(C)]
    struct Timeval {
        sec: i64,
        #[cfg(target_os = "macos")]
        usec: i32,
        #[cfg(not(target_os = "macos"))]
        usec: i64,
    }
    #[repr(C)]
    struct Rusage {
        utime: Timeval,
        stime: Timeval,
        rest: [i64; 14],
    }
    unsafe extern "C" {
        fn getrusage(who: i32, r: *mut Rusage) -> i32;
    }
    /// (user, system) CPU microseconds of this process, all threads.
    pub fn process_cpu_us() -> (u64, u64) {
        let mut r: Rusage = unsafe { std::mem::zeroed() };
        unsafe { getrusage(0, &mut r) };
        let us = |t: &Timeval| t.sec as u64 * 1_000_000 + t.usec as u64;
        (us(&r.utime), us(&r.stime))
    }
}
use sys::now_ns;

// ------------------------------------------------------------------ messages
/// `[id u64][len u64]` then word i = splitmix(id, i), so a receiver can check any word.
fn word(id: u64, i: u64) -> u64 {
    let mut z = id.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ i.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
fn build(id: u64, len: usize) -> Vec<u8> {
    let len = len.max(16);
    let mut v = vec![0u8; len];
    for (i, c) in v.chunks_mut(8).enumerate() {
        let w = word(id, i as u64).to_le_bytes();
        c.copy_from_slice(&w[..c.len()]);
    }
    v[..8].copy_from_slice(&id.to_le_bytes());
    v[8..16].copy_from_slice(&(len as u64).to_le_bytes());
    v
}
/// (id, ok): header, last word and 64 sampled words.
fn check(v: &[u8]) -> (u64, bool) {
    if v.len() < 16 {
        return (u64::MAX, false);
    }
    let id = u64::from_le_bytes(v[..8].try_into().unwrap());
    let len = u64::from_le_bytes(v[8..16].try_into().unwrap());
    if len != v.len() as u64 {
        return (id, false);
    }
    let words = v.len().div_ceil(8) as u64;
    let ok = (0..64u64).map(|k| 2 + (k * 0x9E37_79B9 % words.max(3))).chain([words - 1]).all(|i| {
        if i < 2 || i >= words {
            return true;
        }
        let s = i as usize * 8;
        let e = (s + 8).min(v.len());
        v[s..e] == word(id, i).to_le_bytes()[..e - s]
    });
    (id, ok)
}

// ------------------------------------------------------------------ children
const RX_SEED: u8 = 11;
const TX_SEED: u8 = 22;
fn magic1(name: &str) -> u64 {
    match name {
        "ik" => CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b,
        "pq" => CONNECT_MAGIC1_PQ3,
        _ => panic!("magic {name}"),
    }
}
fn keypair(magic: &str, seed: u8) -> IdentityKeyPair {
    new_keypair_from_connect_magic1_with_seed(magic1(magic), [seed; 32]).unwrap()
}
const MAX_MESSAGE: usize = 128 << 20;
fn make_pump(port: u16) -> (Pump, LockfreeEndpoint) {
    new_pump_with_options(
        port,
        None,
        (1_000_000, 64 << 20, 64 << 20),
        MAX_MESSAGE,
        NetworkThreadOptions {
            rings: RingConfig { send: 4096, control: 256, receive: 8192 },
            send_queue_count: 2,
            ..Default::default()
        },
    )
}
/// Drives the pump on its own thread; publishes that thread's CPU nanoseconds.
fn start_worker(mut pump: Pump, stop: Arc<AtomicBool>, cpu: Arc<AtomicU64>) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("pump".into())
        .spawn(move || {
            while !stop.load(Ordering::Acquire) {
                pump.run_for(Duration::from_millis(20));
                cpu.store(sys::thread_cpu_ns(), Ordering::Relaxed);
            }
        })
        .unwrap()
}
fn stdin_lines() -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("stdin".into())
        .spawn(move || {
            for l in std::io::stdin().lock().lines() {
                let Ok(l) = l else { break };
                if tx.send(l).is_err() {
                    break;
                }
            }
        })
        .unwrap();
    rx
}
fn say(s: String) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{s}");
    let _ = o.flush();
}
fn stats_line(ep: &LockfreeEndpoint) -> String {
    ep.request_protocol_stats();
    let t = now_ns() + 3_000_000_000;
    while now_ns() < t {
        if let Some(p) = ep.try_protocol_stats() {
            if let Some((_, s)) = p.connection_stats.first() {
                return format!(
                    "stats tu={} trains={} abandoned={} packets_sent={} bytes_sent={} lost={} rtt_us={} \
                     fec_tail_ns={} fec_peak_workers={} local_drops={} cc_rate_upps={} svc_paused_ns={} svc_episodes={} \
                     svc_reasons={} out_paused_ns={} rx_lost={} rx_evicted={} fec_ingress_dropped={} fec_timeouts={} \
                     fec_preempt={} spurious={} app_limited={} rx_packets={} \
                     rx_completed={} acks_rx={} \
                     compete={} regime_switches={} drain_probes={} min_rtt_ns={} startup_rtt_ns={} \
                     startup_active_ns={} pacing_max_burst={} loss_undone={} tu_probes_lost={} spurious_losses={}",
                    s.udp_payload_tu,
                    s.pq_piece_trains,
                    s.pq_piece_trains_abandoned,
                    s.packets_sent,
                    s.bytes_sent,
                    s.packets_lost,
                    s.rtt_us,
                    s.fec_decode_last_tail_ns,
                    s.fec_decode_peak_workers,
                    s.local_send_drops,
                    s.cc_rate_upps,
                    s.cc_local_service_paused_ns,
                    s.cc_local_service_episodes,
                    s.cc_local_service_reasons,
                    s.cc_out_total_paused_ns,
                    s.rx_lost,
                    s.rx_partial_evicted,
                    s.fec_ingress_dropped_blocks,
                    s.fec_decode_timeouts,
                    s.fec_decode_preemptions,
                    s.spurious_losses,
                    s.cc_app_limited_entries,
                    s.rx_packets,
                    s.rx_messages_completed,
                    s.ack_packets_received,
                    s.cc_compete as u64,
                    s.cc_regime_switches,
                    s.cc_drain_probes,
                    s.cc_min_rtt_ns,
                    s.startup_rtt_ns,
                    s.startup_active_time_ns,
                    s.pacing_max_burst,
                    s.cc_loss_events_undone,
                    s.tu_probes_lost,
                    s.spurious_losses
                ) + &format!(
                    " risk_roots={} risk_slow_roots={} risk_quiet_roots={} risk_dup_roots={} risk_sum_ppm={} risk_ratio_sum_ppm={} \
                     risk_p_eff_sum_ppm={} risk_proactive_sum={} risk_tail_sum={} risk_last_ppm={} \
                     risk_last_ratio_ppm={} risk_last_p_eff_ppm={} risk_last_proactive={} risk_last_tail={} \
                     risk_last_dup={} risk_anchor_upps={} ratchet_upps={} ratchet_rises={} ratchet_resets={} \
                     ratchet_samples={} ratchet_limited={} dup_datagrams={} dup_bytes={} \
                     risk_probe_ns={} risk_floor_ns={} risk_band0_ns={} risk_band1_ns={} risk_band2_ns={} \
                     risk_band3_ns={} risk_band4_ns={} risk_band5_ns={} risk_band6_ns={} risk_p_ppm_us={} \
                     risk_qd0_ns={} risk_qd1_ns={} risk_qd2_ns={} risk_qd3_ns={} risk_qd4_ns={} risk_qd5_ns={}",
                    s.risk_trace.roots,
                    s.risk_trace.slow_roots,
                    s.risk_trace.quiet_roots,
                    s.risk_trace.dup_roots,
                    s.risk_trace.risk_sum_ppm,
                    s.risk_trace.ratio_sum_ppm,
                    s.risk_trace.p_eff_sum_ppm,
                    s.risk_trace.proactive_sum,
                    s.risk_trace.tail_sum,
                    s.risk_trace.last_risk_ppm,
                    s.risk_trace.last_ratio_ppm,
                    s.risk_trace.last_p_eff_ppm,
                    s.risk_trace.last_proactive,
                    s.risk_trace.last_tail,
                    s.risk_trace.last_dup as u64,
                    s.risk_trace.risk_anchor_upps,
                    s.risk_trace.ratchet_upps,
                    s.risk_trace.ratchet_rises,
                    s.risk_trace.ratchet_resets,
                    s.risk_trace.ratchet_samples,
                    s.risk_trace.ratchet_limited_samples,
                    s.dup_datagrams,
                    s.dup_bytes,
                    s.risk_trace.probe_ns,
                    s.risk_trace.floor_ns,
                    s.risk_trace.ratio_band_ns[0],
                    s.risk_trace.ratio_band_ns[1],
                    s.risk_trace.ratio_band_ns[2],
                    s.risk_trace.ratio_band_ns[3],
                    s.risk_trace.ratio_band_ns[4],
                    s.risk_trace.ratio_band_ns[5],
                    s.risk_trace.ratio_band_ns[6],
                    s.risk_trace.p_ppm_us,
                    s.risk_trace.qd_band_ns[0],
                    s.risk_trace.qd_band_ns[1],
                    s.risk_trace.qd_band_ns[2],
                    s.risk_trace.qd_band_ns[3],
                    s.risk_trace.qd_band_ns[4],
                    s.risk_trace.qd_band_ns[5],
                ) + &format!(
                    " max_loop_gap_ns={} gaps_1ms={} gaps_10ms={} loop_iterations={} fec_decode_max_slice_ns={} pump_waits={}",
                    p.thread_stats.max_loop_gap_ns,
                    p.thread_stats.loop_gaps_over_1ms,
                    p.thread_stats.loop_gaps_over_10ms,
                    p.thread_stats.loop_iterations,
                    p.thread_stats.fec_decode_max_slice_ns,
                    p.thread_stats.waits
                ) + &format!(
                    " retain_peak_bytes={} retain_stalled={} retain_resends={} retain_topups={} retain_units={} \
                     retain_plain={} retain_unconfirmed={} retain_unretained={} retain_stall_ns={} retain_timed_out={}",
                    s.startup_retain.peak_bytes,
                    s.startup_retain.stalled as u64,
                    s.startup_retain.plain_resends,
                    s.startup_retain.topup_rounds,
                    s.startup_retain.fec_units,
                    s.startup_retain.plain_messages,
                    s.startup_retain.released_unconfirmed,
                    s.startup_retain.unretained,
                    s.startup_retain.stall_ns,
                    s.startup_retain.timed_out as u64
                );
            }
            ep.request_protocol_stats();
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    "stats none".into()
}
fn cpu_line(pump_cpu: &AtomicU64, main_cpu: u64) -> String {
    let (u, s) = sys::process_cpu_us();
    format!("cpu {u} {s} {} {}", pump_cpu.load(Ordering::Relaxed), main_cpu)
}

/// Receiver: `expect N` arms a batch (reply `ok`); after N messages it prints `done N bytes t_first t_last bad`.
/// `log 1|0` prints `m id len t` per message. `cpu`, `stats`, `quit`.
fn child_rx(magic: &str, port: u16, log_from_start: bool) {
    let (pump, mut ep) = make_pump(port);
    assert!(ep.try_listen(&keypair(magic, RX_SEED)));
    let (stop, pump_cpu) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
    let worker = start_worker(pump, stop.clone(), pump_cpu.clone());
    let cmds = stdin_lines();
    say("ready".into());
    let (mut expect, mut count, mut bytes, mut bad, mut t_first, mut t_last, mut log) =
        (0u64, 0u64, 0u64, 0u64, 0, 0, log_from_start);
    loop {
        let mut busy = false;
        while let Some(ev) = ep.try_recv() {
            busy = true;
            match ev {
                Event::Message { data, .. } => {
                    let t = now_ns();
                    let (id, ok) = check(&data);
                    if log {
                        say(format!("m {id} {} {t}", data.len()));
                    }
                    if count == 0 {
                        t_first = t;
                    }
                    count += 1;
                    bytes += data.len() as u64;
                    bad += !ok as u64;
                    t_last = t;
                    if expect > 0 && count == expect {
                        say(format!("done {count} {bytes} {t_first} {t_last} {bad}"));
                        expect = 0;
                    }
                }
                Event::Connected { .. } => say("connected".into()),
                Event::Disconnected { reason, .. } => say(format!("disconnected {reason:?}")),
                _ => {}
            }
        }
        while let Ok(c) = cmds.try_recv() {
            busy = true;
            let w: Vec<&str> = c.split_whitespace().collect();
            match w.first().copied() {
                Some("expect") => {
                    (expect, count, bytes, bad) = (w[1].parse().unwrap(), 0, 0, 0);
                    say("ok".into());
                }
                Some("report") => say(format!("partial {count} {bytes} {t_first} {t_last} {bad}")),
                Some("log") => {
                    log = w[1] == "1";
                    say("ok".into());
                }
                Some("cpu") => say(cpu_line(&pump_cpu, sys::thread_cpu_ns())),
                Some("stats") => say(stats_line(&ep)),
                Some("quit") | None => {
                    stop.store(true, Ordering::Release);
                    let _ = worker.join();
                    return;
                }
                _ => {}
            }
        }
        if !busy {
            std::thread::sleep(Duration::from_micros(30));
        }
    }
}

/// Sender: connects to `[::1]:to`. `prep LEN COUNT FIRST_ID` builds messages; `go Q` submits them on queue Q,
/// then prints `sent t_first t_last`. `ping ID LEN Q` submits one message at once and prints `s ID t`.
/// `cpu`, `stats`, `quit`. With `first` = Some(LEN) it submits message id 1 of LEN bytes on queue 0 as soon as
/// Connected arrives and prints `first t_connected t_submitted` (part 5).
fn child_tx(magic: &str, port: u16, to: u16, first: Option<usize>) {
    let (pump, mut ep) = make_pump(port);
    let my = keypair(magic, TX_SEED);
    assert!(ep.try_listen(&my));
    let (stop, pump_cpu) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
    let worker = start_worker(pump, stop.clone(), pump_cpu.clone());
    let cmds = stdin_lines();
    let address = STPAddress::from(Ipv6Addr::LOCALHOST, to, &keypair(magic, RX_SEED));
    let peer = address.connection_key();
    assert!(ep.try_connect(&my, address));
    say("ready".into());
    let mut prepped: Vec<Vec<u8>> = Vec::new();
    let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
    let (mut queue, mut t_first, mut sending) = (0usize, 0u64, false);
    loop {
        let mut busy = false;
        while let Some(ev) = ep.try_recv() {
            busy = true;
            match ev {
                Event::Connected { .. } => {
                    let t_conn = now_ns();
                    if let Some(len) = first {
                        let mut m = build(1, len);
                        while !ep.try_send(peer, 0, Dscp::BestEffort, &mut m) {
                            std::thread::yield_now();
                        }
                        say(format!("first {t_conn} {}", now_ns()));
                    }
                    say("connected".into());
                }
                Event::ConnectFailed { reason, .. } => say(format!("connectfailed {reason:?}")),
                Event::Disconnected { reason, .. } => say(format!("disconnected {reason:?}")),
                _ => {}
            }
        }
        while let Some(m) = pending.front_mut() {
            if !ep.try_send(peer, queue, Dscp::BestEffort, m) {
                break;
            }
            busy = true;
            pending.pop_front();
        }
        if sending && pending.is_empty() {
            sending = false;
            say(format!("sent {t_first} {}", now_ns()));
        }
        while let Ok(c) = cmds.try_recv() {
            busy = true;
            let w: Vec<&str> = c.split_whitespace().collect();
            match w.first().copied() {
                Some("prep") => {
                    let (len, n, first): (usize, u64, u64) = (w[1].parse().unwrap(), w[2].parse().unwrap(), w[3].parse().unwrap());
                    prepped = (0..n).map(|k| build(first + k, len)).collect();
                    say("ok".into());
                }
                Some("go") => {
                    queue = w[1].parse().unwrap();
                    pending.extend(prepped.drain(..));
                    (t_first, sending) = (now_ns(), true);
                }
                Some("ping") => {
                    let (id, len, q): (u64, usize, usize) = (w[1].parse().unwrap(), w[2].parse().unwrap(), w[3].parse().unwrap());
                    let mut m = build(id, len);
                    let t = now_ns();
                    let deadline = t + 30_000_000_000;
                    while !ep.try_send(peer, q, Dscp::BestEffort, &mut m) {
                        if now_ns() > deadline {
                            break;
                        }
                        std::thread::yield_now();
                    }
                    say(format!("s {id} {t}"));
                }
                Some("stream") => {
                    // stream LEN SECS FIRST_ID PATH [MAX_BYTES]: submit LEN-byte messages back to back on queue 0 for
                    // SECS (at most MAX_BYTES in total), writing "id submit_ns" per accepted message to PATH; then print `streamed N`.
                    let (len, secs, first): (usize, f64, u64) =
                        (w[1].parse().unwrap(), w[2].parse().unwrap(), w[3].parse().unwrap());
                    let end = now_ns() + (secs * 1e9) as u64;
                    let max_bytes: u64 = w.get(5).map_or(u64::MAX, |b| b.parse().unwrap());
                    let mut log = String::new();
                    let (mut id, mut m) = (first, build(first, len));
                    while now_ns() < end && (id - first) * (len as u64) < max_bytes {
                        if ep.try_send(peer, 0, Dscp::BestEffort, &mut m) {
                            log.push_str(&format!("{id} {}\n", now_ns()));
                            id += 1;
                            m = build(id, len);
                        } else {
                            while ep.try_recv().is_some() {}
                            std::thread::yield_now();
                        }
                    }
                    std::fs::write(w[4], log).unwrap();
                    say(format!("streamed {}", id - first));
                }
                Some("cpu") => say(cpu_line(&pump_cpu, sys::thread_cpu_ns())),
                Some("stats") => say(stats_line(&ep)),
                Some("quit") | None => {
                    stop.store(true, Ordering::Release);
                    let _ = worker.join();
                    return;
                }
                _ => {}
            }
        }
        if !busy {
            std::thread::sleep(Duration::from_micros(30));
        }
    }
}

// ------------------------------------------------------------------ coordinator: child handles
struct Child {
    proc: std::process::Child,
    stdin: std::process::ChildStdin,
    lines: mpsc::Receiver<String>,
    backlog: VecDeque<String>,
    name: String,
}
impl Child {
    fn spawn(args: &[String], name: &str) -> Self {
        let mut proc = Command::new(std::env::current_exe().unwrap())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = proc.stdin.take().unwrap();
        let out = proc.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines() {
                let Ok(l) = l else { break };
                if tx.send(l).is_err() {
                    break;
                }
            }
        });
        Child { proc, stdin, lines, backlog: VecDeque::new(), name: name.into() }
    }
    fn pid(&self) -> u32 {
        self.proc.id()
    }
    fn cmd(&mut self, s: &str) {
        writeln!(self.stdin, "{s}").unwrap();
        self.stdin.flush().unwrap();
    }
    /// The next line starting with `prefix` (earlier other lines are kept in the backlog); None on timeout.
    fn wait(&mut self, prefix: &str, timeout_s: f64) -> Option<Vec<String>> {
        if let Some(i) = self.backlog.iter().position(|l| l.split(' ').next() == Some(prefix)) {
            let l = self.backlog.remove(i).unwrap();
            return Some(l.split_whitespace().map(String::from).collect());
        }
        let deadline = now_ns() + (timeout_s * 1e9) as u64;
        loop {
            let left = deadline.saturating_sub(now_ns());
            if left == 0 {
                return None;
            }
            match self.lines.recv_timeout(Duration::from_nanos(left)) {
                Ok(l) => {
                    if l.starts_with("disconnected") || l.starts_with("connectfailed") {
                        eprintln!("{}: {l}", self.name);
                    }
                    if l.split(' ').next() == Some(prefix) {
                        return Some(l.split_whitespace().map(String::from).collect());
                    }
                    self.backlog.push_back(l);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => return None,
                Err(_) => panic!("{} exited", self.name),
            }
        }
    }
    /// Drains `m` lines: (id, len, t).
    fn take_messages(&mut self) -> Vec<(u64, u64, u64)> {
        while let Ok(l) = self.lines.try_recv() {
            self.backlog.push_back(l);
        }
        let mut out = vec![];
        self.backlog.retain(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.first() == Some(&"m") {
                out.push((w[1].parse().unwrap(), w[2].parse().unwrap(), w[3].parse().unwrap()));
                false
            } else {
                true
            }
        });
        out
    }
    fn cpu(&mut self) -> Cpu {
        self.cmd("cpu");
        let w = self.wait("cpu", 10.0).expect("cpu reply");
        let p = |i: usize| w[i].parse::<u64>().unwrap();
        Cpu { user_us: p(1), sys_us: p(2), pump_ns: p(3), main_ns: p(4) }
    }
    fn stats(&mut self) -> BTreeMap<String, u64> {
        self.cmd("stats");
        let w = self.wait("stats", 10.0).expect("stats reply");
        w[1..]
            .iter()
            .filter_map(|kv| kv.split_once('=').map(|(k, v)| (k.to_string(), v.parse().unwrap_or(0))))
            .collect()
    }
}
impl Drop for Child {
    fn drop(&mut self) {
        let _ = writeln!(self.stdin, "quit");
        let _ = self.stdin.flush();
        for _ in 0..200 {
            if let Ok(Some(_)) = self.proc.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.proc.kill();
        let _ = self.proc.wait();
    }
}
#[derive(Clone, Copy, Default, Debug)]
struct Cpu {
    user_us: u64,
    sys_us: u64,
    pump_ns: u64,
    main_ns: u64,
}
impl Cpu {
    /// (process total, of which system, pump thread, process minus the harness main thread) in ns.
    fn delta(&self, a: &Cpu) -> (f64, f64, f64, f64) {
        let total = ((self.user_us + self.sys_us) as f64 - (a.user_us + a.sys_us) as f64) * 1e3;
        let sys = (self.sys_us as f64 - a.sys_us as f64) * 1e3;
        let pump = self.pump_ns as f64 - a.pump_ns as f64;
        let main = self.main_ns as f64 - a.main_ns as f64;
        (total, sys, pump, total - main)
    }
}

// ------------------------------------------------------------------ relay
const WIRE_OVERHEAD: usize = 48;
const CROSS_LEN: usize = 1250;
#[derive(Clone, Copy)]
struct PathCfg {
    rate_bps: f64,
    delay_ns: u64,
    queue_bytes: usize,
    cross: bool,
}
#[derive(Default, Debug, Clone)]
struct RelayCounts {
    fwd: u64,
    rev: u64,
    queue_drops: u64,
    mtu_drops: u64,
    cross_sent: u64,
    cross_drops: u64,
    max_backlog: usize,
    /// Monotonic ns of the first and last bottleneck queue drop since the last `take` (part 6).
    first_drop_ns: u64,
    last_drop_ns: u64,
}
struct Relay {
    stop: Arc<AtomicBool>,
    mtu: Arc<AtomicUsize>,
    counts: Arc<Mutex<RelayCounts>>,
    join: Option<std::thread::JoinHandle<()>>,
    port: u16,
    /// (arrival ns, UDP payload bytes) of the first `SIZE_LOG_CAP` sender-to-receiver datagrams (part 5).
    sizes: Arc<Mutex<Vec<(u64, usize)>>>,
    /// Further (sender, receiver) pairs sharing the same bottleneck queue (competing flows).
    pairs: Arc<Mutex<Vec<(SocketAddr, SocketAddr)>>>,
}
const SIZE_LOG_CAP: usize = 16384;
impl Relay {
    fn start(cfg: PathCfg, sender: SocketAddr, receiver: SocketAddr) -> Self {
        let sock = UdpSocket::bind("[::1]:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let mtu = Arc::new(AtomicUsize::new(1500));
        let counts = Arc::new(Mutex::new(RelayCounts::default()));
        let sizes = Arc::new(Mutex::new(Vec::new()));
        let pairs = Arc::new(Mutex::new(vec![(sender, receiver)]));
        let (st, m, c, z, pr) = (stop.clone(), mtu.clone(), counts.clone(), sizes.clone(), pairs.clone());
        let join = std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || relay_loop(cfg, sock, pr, st, m, c, z))
            .unwrap();
        Relay { stop, mtu, counts, join: Some(join), port, sizes, pairs }
    }
    fn take(&self) -> RelayCounts {
        std::mem::take(&mut *self.counts.lock().unwrap())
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
/// Cross-traffic bursts: 60 ms at the link rate, the k-th starting at 1 s + 2 s k + a deterministic 0..1 s offset.
fn burst(k: u64) -> (u64, u64) {
    let jitter = (k.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40) % 1_000_000_000;
    (1_000_000_000 + 2_000_000_000 * k + jitter, 60_000_000)
}
fn relay_loop(
    cfg: PathCfg,
    sock: UdpSocket,
    pairs: Arc<Mutex<Vec<(SocketAddr, SocketAddr)>>>,
    stop: Arc<AtomicBool>,
    mtu: Arc<AtomicUsize>,
    counts: Arc<Mutex<RelayCounts>>,
    sizes: Arc<Mutex<Vec<(u64, usize)>>>,
) {
    let ns_per_byte = if cfg.rate_bps > 0.0 { 8e9 / cfg.rate_bps } else { 0.0 };
    let mut buf = vec![0u8; 65536];
    let mut inq: VecDeque<(u64, usize)> = VecDeque::new();
    let (mut backlog, mut link_free) = (0usize, 0u64);
    let mut fwd: VecDeque<(u64, Vec<u8>, SocketAddr)> = VecDeque::new();
    let mut rev: VecDeque<(u64, Vec<u8>, SocketAddr)> = VecDeque::new();
    let mut known: Vec<(SocketAddr, SocketAddr)> = pairs.lock().unwrap().clone();
    let primary = known[0].0;
    let t0 = now_ns();
    let (mut cross_k, mut cross_next) = (0u64, t0 + burst(0).0);
    let cross_gap = (CROSS_LEN as f64 * ns_per_byte) as u64;
    let mut idle = 0u32;
    // WH3_LOSS_PCT=<p>: drop each sender-to-receiver datagram with probability p % (deterministic xorshift),
    // a steady random loss for FEC comparisons; off by default (PROTOCOL.md loss model).
    let loss = std::env::var("WH3_LOSS_PCT").ok().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
    let loss_thr = (loss / 100.0 * u32::MAX as f64) as u64;
    let mut loss_rng = 0x2545_F491_4F6C_DD1Du64;
    while !stop.load(Ordering::Relaxed) {
        let t = now_ns();
        while inq.front().is_some_and(|p| p.0 <= t) {
            backlog -= inq.pop_front().unwrap().1;
        }
        if cfg.cross && cfg.rate_bps > 0.0 {
            while cross_next <= t {
                let (s, n) = burst(cross_k);
                if cross_next >= t0 + s + n {
                    cross_k += 1;
                    cross_next = cross_next.max(t0 + burst(cross_k).0);
                    continue;
                }
                let mut c = counts.lock().unwrap();
                if backlog + CROSS_LEN > cfg.queue_bytes {
                    c.cross_drops += 1;
                } else {
                    link_free = link_free.max(t) + cross_gap;
                    backlog += CROSS_LEN;
                    inq.push_back((link_free, CROSS_LEN));
                    c.cross_sent += 1;
                }
                cross_next += cross_gap;
            }
        }
        let mut got = false;
        while let Ok((len, src)) = sock.recv_from(&mut buf) {
            got = true;
            let wire = len + WIRE_OVERHEAD;
            let mut c = counts.lock().unwrap();
            if wire > mtu.load(Ordering::Relaxed) {
                c.mtu_drops += 1;
                continue;
            }
            if !known.iter().any(|p| p.0 == src || p.1 == src) {
                known = pairs.lock().unwrap().clone();
            }
            if let Some(&(_, dst)) = known.iter().find(|p| p.0 == src) {
                c.fwd += 1;
                if loss_thr > 0 {
                    loss_rng ^= loss_rng << 13;
                    loss_rng ^= loss_rng >> 7;
                    loss_rng ^= loss_rng << 17;
                    if (loss_rng >> 32) < loss_thr {
                        c.queue_drops += 1;
                        continue;
                    }
                }
                if src == primary {
                    let mut z = sizes.lock().unwrap();
                    if z.len() < SIZE_LOG_CAP {
                        z.push((t, len));
                    }
                }
                let fin = if cfg.rate_bps > 0.0 {
                    if backlog + wire > cfg.queue_bytes {
                        c.queue_drops += 1;
                        if c.first_drop_ns == 0 {
                            c.first_drop_ns = t;
                        }
                        c.last_drop_ns = t;
                        continue;
                    }
                    let fin = link_free.max(t) + (wire as f64 * ns_per_byte) as u64;
                    link_free = fin;
                    backlog += wire;
                    c.max_backlog = c.max_backlog.max(backlog);
                    inq.push_back((fin, wire));
                    fin
                } else {
                    t
                };
                fwd.push_back((fin + cfg.delay_ns, buf[..len].to_vec(), dst));
            } else if let Some(&(dst, _)) = known.iter().find(|p| p.1 == src) {
                c.rev += 1;
                rev.push_back((t + cfg.delay_ns, buf[..len].to_vec(), dst));
            }
        }
        let t = now_ns();
        while fwd.front().is_some_and(|p| p.0 <= t) {
            let p = fwd.pop_front().unwrap();
            let _ = sock.send_to(&p.1, p.2);
        }
        while rev.front().is_some_and(|p| p.0 <= t) {
            let p = rev.pop_front().unwrap();
            let _ = sock.send_to(&p.1, p.2);
        }
        if got || !fwd.is_empty() || !rev.is_empty() {
            idle = 0;
        } else {
            idle += 1;
            if idle > 2000 {
                std::thread::yield_now();
            }
        }
    }
}

// ------------------------------------------------------------------ coordinator: one connected pair
fn free_port() -> u16 {
    UdpSocket::bind("[::1]:0").unwrap().local_addr().unwrap().port()
}
struct Run {
    // Children drop (and quit) before the relay.
    tx: Child,
    rx: Child,
    relay: Option<Relay>,
    magic: &'static str,
    next_id: u64,
    path: Option<PathCfg>,
}
struct Batch {
    secs: f64,
    delivered: u64,
    expected: u64,
    bytes: u64,
    bad: u64,
    tx_cpu: (f64, f64, f64, f64),
    rx_cpu: (f64, f64, f64, f64),
}
impl Run {
    fn start(magic: &'static str, path: Option<PathCfg>) -> Self {
        Self::start_with(magic, path, None)
    }
    /// `first` = Some(LEN): the sender submits one LEN-byte message the moment it is Connected and the receiver
    /// logs `m id len t` from the start (part 5).
    fn start_with(magic: &'static str, path: Option<PathCfg>, first: Option<usize>) -> Self {
        let (tx_port, rx_port) = (free_port(), free_port());
        let a = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), tx_port);
        let b = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rx_port);
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let rx_log = if first.is_some() { "log" } else { "nolog" };
        let mut rx = Child::spawn(&s(&["child", "rx", magic, &rx_port.to_string(), rx_log]), &format!("{magic}-rx"));
        rx.wait("ready", 30.0).expect("rx ready");
        let relay = path.map(|p| Relay::start(p, a, b));
        let to = relay.as_ref().map_or(rx_port, |r| r.port);
        let mut tx_args = s(&["child", "tx", magic, &tx_port.to_string(), &to.to_string()]);
        if let Some(len) = first {
            tx_args.push(len.to_string());
        }
        let mut tx = Child::spawn(&tx_args, &format!("{magic}-tx"));
        tx.wait("ready", 30.0).expect("tx ready");
        tx.wait("connected", 40.0).expect("connect");
        Run { tx, rx, relay, magic, next_id: 1, path }
    }
    /// A second connected pair whose data direction shares `via`'s relay bottleneck (a competing flow).
    fn start_via(magic: &'static str, via: &Run) -> Self {
        let (tx_port, rx_port) = (free_port(), free_port());
        let a = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), tx_port);
        let b = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rx_port);
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let mut rx = Child::spawn(&s(&["child", "rx", magic, &rx_port.to_string(), "nolog"]), &format!("{magic}-rx2"));
        rx.wait("ready", 30.0).expect("rx2 ready");
        let relay = via.relay.as_ref().unwrap();
        relay.pairs.lock().unwrap().push((a, b));
        let mut tx = Child::spawn(&s(&["child", "tx", magic, &tx_port.to_string(), &relay.port.to_string()]), &format!("{magic}-tx2"));
        tx.wait("ready", 30.0).expect("tx2 ready");
        tx.wait("connected", 40.0).expect("connect2");
        Run { tx, rx, relay: None, magic, next_id: 1, path: via.path }
    }
    /// Generous completion bound for `bytes`.
    fn timeout(&self, bytes: u64) -> f64 {
        let rate = self.path.map_or(20e6, |p| if p.rate_bps > 0.0 { p.rate_bps / 8.0 / 4.0 } else { 20e6 });
        let extra = std::env::var("WH3_TIMEOUT_S").ok().and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
        30.0 + extra + bytes as f64 / rate
    }
    /// One message, nothing else in flight: seconds from submission to delivery, None if lost.
    fn latency(&mut self, len: usize) -> Option<f64> {
        let id = self.next_id;
        self.next_id += 1;
        self.rx.cmd("expect 1");
        self.rx.wait("ok", 10.0).unwrap();
        self.tx.cmd(&format!("ping {id} {len} 0"));
        let s = self.tx.wait("s", 60.0).expect("ping submitted");
        let t0: u64 = s[2].parse().unwrap();
        let d = self.rx.wait("done", self.timeout(len as u64));
        let Some(d) = d else {
            self.rx.cmd("expect 0");
            self.rx.wait("ok", 10.0);
            return None;
        };
        assert_eq!(d[5], "0", "{}: corrupt message", self.magic);
        let t1: u64 = d[4].parse().unwrap();
        Some((t1 - t0) as f64 / 1e9)
    }
    /// `count` messages of `len` submitted back to back on queue 0: wall time first submission to last delivery,
    /// and the CPU of each side over that window.
    fn batch(&mut self, len: usize, count: u64) -> Batch {
        let first = self.next_id;
        self.next_id += count;
        self.tx.cmd(&format!("prep {len} {count} {first}"));
        self.tx.wait("ok", 120.0).expect("prep");
        self.rx.cmd(&format!("expect {count}"));
        self.rx.wait("ok", 10.0).unwrap();
        let (tc0, rc0) = (self.tx.cpu(), self.rx.cpu());
        self.tx.cmd("go 0");
        let total = len as u64 * count;
        let d = self.rx.wait("done", self.timeout(total));
        let d = d.unwrap_or_else(|| {
            self.rx.cmd("report");
            let p = self.rx.wait("partial", 10.0).unwrap();
            self.rx.cmd("expect 0");
            self.rx.wait("ok", 10.0);
            p
        });
        let s = self.tx.wait("sent", 60.0).expect("sent");
        let (tc1, rc1) = (self.tx.cpu(), self.rx.cpu());
        let t0: u64 = s[1].parse().unwrap();
        let t1: u64 = d[4].parse().unwrap();
        Batch {
            secs: (t1.saturating_sub(t0)) as f64 / 1e9,
            delivered: d[1].parse().unwrap(),
            expected: count,
            bytes: d[2].parse().unwrap(),
            bad: d[5].parse().unwrap(),
            tx_cpu: tc1.delta(&tc0),
            rx_cpu: rc1.delta(&rc0),
        }
    }
    /// A bulk batch on queue 0 while `ping_len` messages go on queue 1 every `gap_ms`: the bulk time and every
    /// ping's latency (None = lost).
    fn bulk_with_pings(&mut self, len: usize, count: u64, ping_len: usize, gap_ms: u64) -> (f64, u64, Vec<Option<f64>>) {
        let first = self.next_id;
        self.next_id += count;
        self.tx.cmd(&format!("prep {len} {count} {first}"));
        self.tx.wait("ok", 120.0).expect("prep");
        self.rx.cmd("log 1");
        self.rx.wait("ok", 10.0).unwrap();
        self.rx.cmd(&format!("expect {}", u64::MAX));
        self.rx.wait("ok", 10.0).unwrap();
        self.rx.take_messages();
        let t_go = now_ns();
        self.tx.cmd("go 0");
        let mut pings: Vec<(u64, u64)> = vec![];
        let deadline = t_go + (self.timeout(len as u64 * count) * 1e9) as u64;
        let mut got: BTreeMap<u64, u64> = BTreeMap::new();
        let mut bulk_done = 0u64;
        let mut bulk_last = 0u64;
        let mut next_ping = t_go + gap_ms * 1_000_000;
        while bulk_done < count && now_ns() < deadline {
            if now_ns() >= next_ping {
                let id = self.next_id;
                self.next_id += 1;
                self.tx.cmd(&format!("ping {id} {ping_len} 1"));
                let s = self.tx.wait("s", 30.0).expect("ping");
                pings.push((id, s[2].parse().unwrap()));
                next_ping += gap_ms * 1_000_000;
            }
            std::thread::sleep(Duration::from_millis(2));
            for (id, _, t) in self.rx.take_messages() {
                if (first..first + count).contains(&id) {
                    bulk_done += 1;
                    bulk_last = t;
                } else {
                    got.insert(id, t);
                }
            }
        }
        // Late pings.
        std::thread::sleep(Duration::from_millis(500));
        for (id, _, t) in self.rx.take_messages() {
            got.insert(id, t);
        }
        let _ = self.tx.wait("sent", 30.0);
        self.rx.cmd("log 0");
        self.rx.wait("ok", 10.0);
        self.rx.cmd("expect 0");
        self.rx.wait("ok", 10.0);
        let lat = pings.iter().map(|(id, t0)| got.get(id).map(|t| (*t - t0) as f64 / 1e9)).collect();
        let secs = if bulk_done == count { (bulk_last - t_go) as f64 / 1e9 } else { f64::NAN };
        (secs, bulk_done, lat)
    }
    fn warmup(&mut self) {
        for _ in 0..20 {
            self.latency(5000);
            std::thread::sleep(Duration::from_millis(10));
        }
        self.batch(64 << 10, 64);
        // Let path-MTU probing settle (loopback climbs from 1452 towards 9216 over the first megabytes), so every
        // size is measured at the same TU: stop once the TU is unchanged over two further 16 MiB rounds.
        let (mut last, mut same) = (0u64, 0);
        for _ in 0..if self.path.is_none() { 12 } else { 0 } {
            self.batch(1 << 20, 16);
            let tu = self.tx.stats().get("tu").copied().unwrap_or(0);
            same = if tu == last { same + 1 } else { 0 };
            last = tu;
            if same >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

// ------------------------------------------------------------------ coordinator: records and tables
struct Rec {
    out: Option<std::fs::File>,
    rows: BTreeMap<(String, String, String), Vec<f64>>,
}
impl Rec {
    fn put(&mut self, part: &str, cond: &str, metric: &str, magic: &str, v: f64) {
        let line = format!("{part},{cond},{metric},{magic},{v}");
        println!("R {line}");
        if let Some(f) = &mut self.out {
            let _ = writeln!(f, "{line}");
        }
        self.rows.entry((format!("{part} {cond}"), metric.into(), magic.into())).or_default().push(v);
    }
    fn table(&self) {
        let med = |v: &Vec<f64>| {
            let mut v: Vec<f64> = v.iter().copied().filter(|x| x.is_finite()).collect();
            if v.is_empty() {
                return f64::NAN;
            }
            v.sort_by(f64::total_cmp);
            if v.len() % 2 == 1 { v[v.len() / 2] } else { (v[v.len() / 2 - 1] + v[v.len() / 2]) / 2.0 }
        };
        println!("\n| condition | metric | IK | PQ | PQ/IK | n |\n|---|---|---:|---:|---:|---:|");
        let mut seen = std::collections::BTreeSet::new();
        for (c, m, _) in self.rows.keys() {
            if !seen.insert((c.clone(), m.clone())) {
                continue;
            }
            let ik = self.rows.get(&(c.clone(), m.clone(), "ik".into()));
            let pq = self.rows.get(&(c.clone(), m.clone(), "pq".into()));
            let (a, b) = (ik.map_or(f64::NAN, med), pq.map_or(f64::NAN, med));
            let n = ik.map_or(0, |v| v.len()).max(pq.map_or(0, |v| v.len()));
            println!("| {c} | {m} | {} | {} | {:.2} | {n} |", fmt(a), fmt(b), b / a);
        }
    }
}
fn fmt(v: f64) -> String {
    if !v.is_finite() {
        "-".into()
    } else if v.abs() >= 100.0 {
        format!("{v:.0}")
    } else if v.abs() >= 1.0 {
        format!("{v:.2}")
    } else {
        format!("{v:.4}")
    }
}
fn median(mut v: Vec<f64>) -> f64 {
    v.retain(|x| x.is_finite());
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}
fn size_name(n: usize) -> String {
    if n >= 1 << 20 && n.is_multiple_of(1 << 20) {
        format!("{}MiB", n >> 20)
    } else if n == 65_536 {
        "64KiB".into()
    } else if n >= 1000 && n.is_multiple_of(1000) {
        format!("{}KB", n / 1000)
    } else {
        format!("{n}B")
    }
}
fn parse_size(s: &str) -> usize {
    let (n, m) = match s.as_bytes().last() {
        Some(b'K') => (&s[..s.len() - 1], 1000),
        Some(b'k') => (&s[..s.len() - 1], 1024),
        Some(b'M') => (&s[..s.len() - 1], 1 << 20),
        _ => (s, 1),
    };
    n.parse::<usize>().unwrap() * m
}
/// Latency samples per run for a size.
fn lat_reps(len: usize) -> usize {
    match len {
        0..=65_536 => 20,
        65_537..=1_048_576 => 5,
        1_048_577..=16_777_216 => 2,
        _ => 1,
    }
}
/// Messages per throughput batch.
fn batch_count(len: usize) -> u64 {
    if let Some(n) = std::env::var("PQ_IK_BATCH").ok().and_then(|v| v.parse().ok()) {
        return n;
    }
    match len {
        0..=65_536 => ((64usize << 20) / len).clamp(64, 100_000) as u64,
        65_537..=1_048_576 => 128,
        1_048_577..=16_777_216 => 8,
        _ => 3,
    }
}

fn part1(rec: &mut Rec, reps: usize, sizes: &[usize]) {
    for r in 0..reps {
        let order: [&'static str; 2] = if r % 2 == 0 { ["ik", "pq"] } else { ["pq", "ik"] };
        for magic in order {
            // WH3_MAGIC=pq|ik: run only that magic.
            if std::env::var("WH3_MAGIC").is_ok_and(|m| m != magic) {
                continue;
            }
            let mut run = Run::start(magic, None);
            run.warmup();
            let st = run.tx.stats();
            eprintln!("[{:.0}s] rep {r} {magic}: warm, tu {}", el(), st.get("tu").copied().unwrap_or(0));
            for &len in sizes {
                let n = size_name(len);
                let lat: Vec<f64> = (0..lat_reps(len)).filter_map(|_| run.latency(len)).collect();
                rec.put("1-loopback", &n, "latency_ms", magic, median(lat) * 1e3);
                let s0 = run.tx.stats();
                let b = run.batch(len, batch_count(len));
                let s1 = run.tx.stats();
                assert_eq!(b.bad, 0, "corrupt messages");
                risk_rows(rec, "1-loopback", &n, magic, &s0, &s1, b.bytes);
                rec.put("1-loopback", &n, "MB/s", magic, b.bytes as f64 / b.secs / 1e6);
                rec.put("1-loopback", &n, "delivered_frac", magic, b.delivered as f64 / b.expected as f64);
                let per = |c: f64| c / b.bytes as f64;
                rec.put("1-loopback", &n, "tx_ns/B", magic, per(b.tx_cpu.3));
                rec.put("1-loopback", &n, "tx_sys_ns/B", magic, per(b.tx_cpu.1));
                rec.put("1-loopback", &n, "tx_pump_ns/B", magic, per(b.tx_cpu.2));
                rec.put("1-loopback", &n, "rx_ns/B", magic, per(b.rx_cpu.3));
                rec.put("1-loopback", &n, "rx_sys_ns/B", magic, per(b.rx_cpu.1));
                rec.put("1-loopback", &n, "rx_pump_ns/B", magic, per(b.rx_cpu.2));
            }
            let (ts, rs) = (run.tx.stats(), run.rx.stats());
            eprintln!("[{:.0}s] rep {r} {magic}: tx {ts:?}\n  rx {rs:?}", el());
        }
    }
}

/// Bytes sent per byte delivered and the mean risk planning per logical root over a stats delta. Part 2 calls it
/// with the condition as `n`, so its metrics carry the size from the caller's loop in `size`.
fn risk_rows(
    rec: &mut Rec,
    part: &str,
    n: &str,
    magic: &str,
    s0: &BTreeMap<String, u64>,
    s1: &BTreeMap<String, u64>,
    delivered: u64,
) {
    let d = |k: &str| s1.get(k).copied().unwrap_or(0).saturating_sub(s0.get(k).copied().unwrap_or(0)) as f64;
    let size = if part.starts_with('2') { format!("{}_", size_tag(delivered)) } else { String::new() };
    rec.put(part, n, &format!("{size}bytes_ratio"), magic, d("bytes_sent") / delivered.max(1) as f64);
    let roots = d("risk_roots");
    if roots > 0.0 {
        rec.put(part, n, &format!("{size}risk"), magic, d("risk_sum_ppm") / roots / 1e6);
        rec.put(part, n, &format!("{size}rate/anchor"), magic, d("risk_ratio_sum_ppm") / roots / 1e6);
        rec.put(part, n, &format!("{size}p_eff"), magic, d("risk_p_eff_sum_ppm") / roots / 1e6);
        rec.put(part, n, &format!("{size}proactive/root"), magic, d("risk_proactive_sum") / roots);
        rec.put(part, n, &format!("{size}tail/root"), magic, d("risk_tail_sum") / roots);
        rec.put(part, n, &format!("{size}dup_root_frac"), magic, d("risk_dup_roots") / roots);
        rec.put(part, n, &format!("{size}quiet_root_frac"), magic, d("risk_quiet_roots") / roots);
        rec.put(part, n, &format!("{size}slow_root_frac"), magic, d("risk_slow_roots") / roots);
    }
    rec.put(part, n, &format!("{size}dup_bytes_frac"), magic, d("dup_bytes") / delivered.max(1) as f64);
    // PQ send-pass time with p above the 1% floor, by p band, and by qd/qd_ref band.
    let t = d("risk_probe_ns") + d("risk_floor_ns");
    if t > 0.0 {
        rec.put(part, n, &format!("{size}probe_time_frac"), magic, d("risk_probe_ns") / t);
        let bands: Vec<String> = (0..7).map(|i| format!("{:.3}", d(&format!("risk_band{i}_ns")) / t)).collect();
        let qd: Vec<String> = (0..6).map(|i| format!("{:.3}", d(&format!("risk_qd{i}_ns")) / t)).collect();
        let p_mean = d("risk_p_ppm_us") / (t / 1000.) / 1e6;
        rec.put(part, n, &format!("{size}p_time_mean"), magic, p_mean);
        rec.put(part, n, &format!("{size}pqueue_time_frac"), magic, (d("risk_qd2_ns") + d("risk_qd3_ns") + d("risk_qd4_ns")) / t);
        eprintln!(
            "  {part} {n} {magic} {size}p>1%_frac={:.3} p_mean={p_mean:.4} pbands(=1/2/5/10/12.5/<15/=15%)={} qd/qdref(<.25/.5/.75/1/>=1/none)={}",
            d("risk_probe_ns") / t,
            bands.join("/"),
            qd.join("/")
        );
    }
}
fn size_tag(len: u64) -> String {
    size_name(len as usize)
}
fn env_f64(k: &str) -> Option<f64> {
    std::env::var(k).ok().and_then(|v| v.parse().ok())
}
fn bottleneck(rate_bps: f64, cross: bool) -> PathCfg {
    // Queue of 25 ms at the link rate (WH3_QUEUE_MS), 10 ms one-way delay each way (WH3_OWD_MS).
    let delay_ns = (env_f64("WH3_OWD_MS").unwrap_or(10.0) * 1e6) as u64;
    let queue_s = env_f64("WH3_QUEUE_MS").unwrap_or(25.0) / 1e3;
    PathCfg { rate_bps, delay_ns, queue_bytes: (rate_bps / 8.0 * queue_s) as usize, cross }
}

fn part2(rec: &mut Rec, reps: usize, sizes: &[usize]) {
    let mut conds = vec![(100e6, false), (100e6, true), (20e6, false), (20e6, true)];
    // WH3_RATES=20,500 (Mbit/s) with WH3_CROSS=0|1|both (default both): other conditions.
    if let Ok(r) = std::env::var("WH3_RATES") {
        let cross: &[bool] = match std::env::var("WH3_CROSS").as_deref() {
            Ok("0") => &[false],
            Ok("1") => &[true],
            _ => &[false, true],
        };
        conds = r.split(',').flat_map(|m| cross.iter().map(move |&c| (m.parse::<f64>().unwrap() * 1e6, c))).collect();
    }
    // WH3_COMPETE=1: no synthetic cross bursts; instead a second STP pair (same build and magic) shares the
    // bottleneck and starts the same-size bulk transfer a quarter of the way into each >= 16 MiB transfer.
    let compete = std::env::var("WH3_COMPETE").is_ok_and(|v| v == "1");
    if compete {
        conds.retain(|c| !c.1);
    }
    for (rate, cross) in conds {
        let cond = format!("{}Mbit{}", rate / 1e6, if cross { "+cross" } else if compete { "+stp" } else { "" });
        // WH3_COND=<condition>: run only that condition (diagnosis).
        if std::env::var("WH3_COND").is_ok_and(|c| c != cond) {
            continue;
        }
        for r in 0..reps {
            let order: [&'static str; 2] = if r % 2 == 0 { ["ik", "pq"] } else { ["pq", "ik"] };
            for magic in order {
                // WH3_MAGIC=pq|ik: run only that magic.
                if std::env::var("WH3_MAGIC").is_ok_and(|m| m != magic) {
                    continue;
                }
                let mut run = Run::start(magic, Some(bottleneck(rate, cross)));
                run.warmup();
                let mut comp = compete.then(|| {
                    let mut c = Run::start_via(magic, &run);
                    c.warmup();
                    c
                });
                let relay = run.relay.as_ref().unwrap();
                relay.take();
                // Idle small-message latency on the path.
                let idle: Vec<f64> = (0..10).filter_map(|_| run.latency(1000)).collect();
                rec.put("2-bottleneck", &cond, "idle_1KB_ms", magic, median(idle) * 1e3);
                for &len in sizes {
                    let n = size_name(len);
                    let (s0, r0) = (run.tx.stats(), run.rx.stats());
                    let (tc0, rc0) = (run.tx.cpu(), run.rx.cpu());
                    run.relay.as_ref().unwrap().take();
                    // Competing flow: same size, starting a quarter of the way in at the link rate.
                    let comp_thread = comp.take().filter(|_| len >= 16 << 20).map(|mut c| {
                        let delay = Duration::from_secs_f64(len as f64 * 8.0 / rate / 4.0);
                        std::thread::spawn(move || {
                            std::thread::sleep(delay);
                            let t = c.latency(len);
                            (c, delay.as_secs_f64(), t, now_ns())
                        })
                    });
                    let t_start = now_ns();
                    let t = run.latency(len);
                    let t_main_end = now_ns();
                    if let Some(h) = comp_thread {
                        let (c, delay, ct, c_end) = h.join().unwrap();
                        comp = Some(c);
                        if let Some(ct) = ct {
                            rec.put("2-bottleneck", &cond, &format!("{n}_comp_Mbit/s"), magic, len as f64 * 8.0 / ct / 1e6);
                            // Both transfers over the union of their spans: the bottleneck's total use.
                            let span = (t_main_end.max(c_end) - t_start) as f64 / 1e9;
                            rec.put("2-bottleneck", &cond, &format!("{n}_both_Mbit/s"), magic, 2.0 * len as f64 * 8.0 / span / 1e6);
                            let _ = delay;
                        }
                    }
                    let c = run.relay.as_ref().unwrap().take();
                    let (tc1, rc1) = (run.tx.cpu(), run.rx.cpu());
                    let (s1, r1) = (run.tx.stats(), run.rx.stats());
                    let d = |a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>, k: &str| {
                        b.get(k).copied().unwrap_or(0).saturating_sub(a.get(k).copied().unwrap_or(0)) as f64
                    };
                    if let Some(t) = t {
                        rec.put("2-bottleneck", &cond, &format!("{n}_tx_wakes/s"), magic, d(&s0, &s1, "pump_waits") / t);
                        rec.put("2-bottleneck", &cond, &format!("{n}_rx_wakes/s"), magic, d(&r0, &r1, "pump_waits") / t);
                        rec.put("2-bottleneck", &cond, &format!("{n}_tx_ns/B"), magic, tc1.delta(&tc0).3 / len as f64);
                        rec.put("2-bottleneck", &cond, &format!("{n}_rx_ns/B"), magic, rc1.delta(&rc0).3 / len as f64);
                    }
                    rec.put("2-bottleneck", &cond, &format!("{n}_maxq_ms"), magic, c.max_backlog as f64 * 8e3 / rate);
                    // Receiver maxima since connect (cumulative over the sizes run so far).
                    let g = |k: &str| r1.get(k).copied().unwrap_or(0) as f64 / 1e3;
                    rec.put("2-bottleneck", &cond, &format!("{n}_rx_max_gap_us"), magic, g("max_loop_gap_ns"));
                    rec.put("2-bottleneck", &cond, &format!("{n}_rx_dec_slice_us"), magic, g("fec_decode_max_slice_ns"));
                    rec.put("2-bottleneck", &cond, &format!("{n}_s"), magic, t.unwrap_or(f64::NAN));
                    if let Some(t) = t {
                        rec.put("2-bottleneck", &cond, &format!("{n}_Mbit/s"), magic, len as f64 * 8.0 / t / 1e6);
                    }
                    rec.put("2-bottleneck", &cond, &format!("{n}_qdrops"), magic, c.queue_drops as f64);
                    rec.put("2-bottleneck", &cond, &format!("{n}_fwd_dgrams"), magic, c.fwd as f64);
                    let lost = s1.get("lost").copied().unwrap_or(0) - s0.get("lost").copied().unwrap_or(0);
                    rec.put("2-bottleneck", &cond, &format!("{n}_stp_lost"), magic, lost as f64);
                    if t.is_some() {
                        risk_rows(rec, "2-bottleneck", &cond, magic, &s0, &s1, len as u64);
                    }
                    if std::env::var("WH3_COND").is_ok() {
                        let pick = |k: &str| format!("{k}={}", s1.get(k).copied().unwrap_or(0));
                        let keys = ["cc_rate_upps", "risk_anchor_upps", "ratchet_upps", "ratchet_rises", "ratchet_resets",
                            "ratchet_samples", "ratchet_limited", "risk_last_ppm", "risk_last_ratio_ppm", "lost",
                            "startup_active_ns", "app_limited", "svc_paused_ns", "out_paused_ns"];
                        eprintln!("    {cond} {magic} {}: {}", size_name(len), keys.map(pick).join(" "));
                    }
                    eprintln!("[{:.0}s]   {cond} {magic} {n}: {t:?} s, relay {c:?}", el());
                }
                // Small messages (1 KB on queue 1, every 50 ms) while 16 MiB goes on queue 0.
                run.relay.as_ref().unwrap().take();
                let (secs, done, lat) = run.bulk_with_pings(16 << 20, 1, 1000, 50);
                let c = run.relay.as_ref().unwrap().take();
                let lost = lat.iter().filter(|l| l.is_none()).count();
                let mut l: Vec<f64> = lat.iter().flatten().copied().collect();
                l.sort_by(f64::total_cmp);
                let pct = |p: f64| if l.is_empty() { f64::NAN } else { l[((l.len() - 1) as f64 * p) as usize] * 1e3 };
                rec.put("2-bottleneck", &cond, "bulk16MiB_s", magic, if done == 1 { secs } else { f64::NAN });
                rec.put("2-bottleneck", &cond, "ping_p50_ms", magic, pct(0.5));
                rec.put("2-bottleneck", &cond, "ping_p90_ms", magic, pct(0.9));
                rec.put("2-bottleneck", &cond, "ping_max_ms", magic, pct(1.0));
                rec.put("2-bottleneck", &cond, "ping_lost", magic, lost as f64);
                rec.put("2-bottleneck", &cond, "bulk_qdrops", magic, c.queue_drops as f64);
                eprintln!("[{:.0}s]   {cond} {magic} bulk+pings: {secs:.2} s, {} pings, {lost} lost, relay {c:?}", el(), lat.len());
            }
        }
    }
}

fn part3(rec: &mut Rec, reps: usize) {
    for tu in [512usize, 1280] {
        let cond = format!("TU{tu}@20Mbit");
        for r in 0..reps {
            let order: [&'static str; 2] = if r % 2 == 0 { ["ik", "pq"] } else { ["pq", "ik"] };
            for magic in order {
                let mut run = Run::start(magic, Some(bottleneck(20e6, false)));
                run.warmup();
                run.relay.as_ref().unwrap().mtu.store(tu + WIRE_OVERHEAD, Ordering::Relaxed);
                let deadline = now_ns() + 60_000_000_000;
                let mut reached = u64::MAX;
                while now_ns() < deadline {
                    run.latency(16 << 10);
                    reached = run.tx.stats().get("tu").copied().unwrap_or(u64::MAX);
                    if reached <= tu as u64 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                eprintln!("[{:.0}s] rep {r} {magic}: TU clamp {tu} -> {reached}", el());
                rec.put("3-smalltu", &cond, "tu_reached", magic, reached as f64);
                for (len, n) in [(65_536usize, 5), (1 << 20, 3)] {
                    let name = size_name(len);
                    let s0 = run.tx.stats();
                    run.relay.as_ref().unwrap().take();
                    let t: Vec<f64> = (0..n).filter_map(|_| run.latency(len)).collect();
                    let c = run.relay.as_ref().unwrap().take();
                    let s1 = run.tx.stats();
                    let d = |k: &str| (s1.get(k).copied().unwrap_or(0) - s0.get(k).copied().unwrap_or(0)) as f64;
                    let lost = n - t.len();
                    rec.put("3-smalltu", &cond, &format!("{name}_s"), magic, median(t));
                    rec.put("3-smalltu", &cond, &format!("{name}_lostmsgs"), magic, lost as f64);
                    rec.put("3-smalltu", &cond, &format!("{name}_trains"), magic, d("trains") / n as f64);
                    rec.put("3-smalltu", &cond, &format!("{name}_abandoned"), magic, d("abandoned"));
                    rec.put("3-smalltu", &cond, &format!("{name}_qdrops"), magic, c.queue_drops as f64 / n as f64);
                    rec.put("3-smalltu", &cond, &format!("{name}_mtudrops"), magic, c.mtu_drops as f64);
                    eprintln!("[{:.0}s]   {cond} {magic} {name}: relay {c:?}, trains {} abandoned {}", el(), d("trains"), d("abandoned"));
                }
            }
        }
    }
}

/// Part 5: the first message on a fresh connection. For each path (a zero-delay relay on loopback, and a 50 ms RTT
/// lossless relay; both 1500-byte MTU, so the full TU is 1452) and size, fresh children per run; the sender submits
/// the message on Connected. Metrics, from the sender's Connected event: completion of that message (from its
/// submission), and the first sender datagram of at least 448 (handshake size), 1204 (startup trial) and 1452
/// (full TU) bytes. A metric is NaN when no such datagram was forwarded within 2 s after the message completed.
fn part5(rec: &mut Rec, reps: usize, sizes: &[usize]) {
    let magics: Vec<&'static str> = match std::env::var("WH3_MAGIC").as_deref() {
        Ok("pq") => vec!["pq"],
        Ok("ik") => vec!["ik"],
        _ => vec!["ik", "pq"],
    };
    for (cond, delay_ns) in [("loopback", 0u64), ("rtt50ms", 25_000_000)] {
        let path = PathCfg { rate_bps: 0.0, delay_ns, queue_bytes: 0, cross: false };
        for r in 0..reps {
            for &len in sizes {
                let n = size_name(len);
                for k in 0..magics.len() {
                    let magic = magics[(k + r) % magics.len()];
                    let mut run = Run::start_with(magic, Some(path), Some(len));
                    let f = run.tx.wait("first", 10.0).expect("first submitted");
                    let (t_conn, t_sub): (u64, u64) = (f[1].parse().unwrap(), f[2].parse().unwrap());
                    let m = run.rx.wait("m", run.timeout(len as u64));
                    std::thread::sleep(Duration::from_millis(2000));
                    let log = std::mem::take(&mut *run.relay.as_ref().unwrap().sizes.lock().unwrap());
                    let ms = |t: u64| (t as f64 - t_conn as f64) / 1e6;
                    let first_ge = |b: usize| {
                        log.iter().find(|&&(t, l)| t >= t_conn && l >= b).map_or(f64::NAN, |&(t, _)| ms(t))
                    };
                    let done = m.map(|m| {
                        assert_eq!(m[1], "1");
                        m[3].parse::<u64>().unwrap()
                    });
                    rec.put("5-fresh", cond, &format!("{n}_first_msg_ms"), magic,
                        done.map_or(f64::NAN, |d| (d as f64 - t_sub as f64) / 1e6));
                    rec.put("5-fresh", cond, &format!("{n}_ge448_ms"), magic, first_ge(448));
                    rec.put("5-fresh", cond, &format!("{n}_ge1204_ms"), magic, first_ge(1204));
                    rec.put("5-fresh", cond, &format!("{n}_ge1452_ms"), magic, first_ge(1452));
                    // The first 1452 datagram is the trial probe; the second is the first full-TU send after it.
                    let full = log.iter().filter(|&&(t, l)| t >= t_conn && l >= 1452).nth(1).map(|&(t, _)| t);
                    rec.put("5-fresh", cond, &format!("{n}_full_tu_send_ms"), magic, full.map_or(f64::NAN, ms));
                    let end = full.unwrap_or(u64::MAX);
                    let small = log.iter().filter(|&&(t, l)| t >= t_conn && t < end && l < 448).count();
                    rec.put("5-fresh", cond, &format!("{n}_dgrams_lt448_before_full"), magic, small as f64);
                    let first_data = log.iter().find(|&&(t, l)| t >= t_conn && l != 448).map_or(0, |&(_, l)| l);
                    eprintln!("[{:.0}s] rep {r} {cond} {magic} {n}: first non-448 datagram {first_data} B", el());
                }
            }
        }
    }
}

/// Part 4: lossless relay (no rate limit, 1 ms one-way delay, no scheduled loss) with the path MTU clamped so the
/// TU falls to 512 or 175: throughput of back-to-back batches, where pacing (packets) is the limit. PQ symbols at
/// these TUs travel as piece trains.
/// Part 6: startup message loss. From a cold connection, stream `len`-byte messages back to back on queue 0 for
/// `secs` across startup over a `rate` bottleneck with 50 ms RTT and a 1 BDP drop-tail queue, no random loss.
/// Per run: messages submitted, delivered, lost (never delivered), bytes sent per byte delivered, completion
/// latency (submit to delivery) p50/p99. `STP_STARTUP_RETAIN` in the environment reaches both children.
fn part6(rec: &mut Rec, reps: usize, sizes: &[usize], rates: &[f64], secs: f64) -> u64 {
    let magics: Vec<&'static str> = match std::env::var("WH3_MAGIC").as_deref() {
        Ok("pq") => vec!["pq"],
        Ok("ik") => vec!["ik"],
        _ => vec!["ik", "pq"],
    };
    let tag = match std::env::var("STP_STARTUP_RETAIN").as_deref() {
        Ok("0") => "base",
        _ => "retain",
    };
    let (mut fails, mut total_lost, mut cases) = (0u64, 0u64, 0u64);
    for &rate in rates {
        let cond = format!("{}M_{tag}", rate / 1e6);
        let path = PathCfg { rate_bps: rate, delay_ns: 25_000_000, queue_bytes: (rate / 8.0 * 0.050) as usize, cross: false };
        for r in 0..reps {
            for &len in sizes {
                let n = size_name(len);
                for k in 0..magics.len() {
                    let magic = magics[(k + r) % magics.len()];
                    let mut run = Run::start(magic, Some(path));
                    run.rx.cmd("log 1");
                    run.rx.wait("ok", 10.0).expect("log on");
                    let file = std::env::temp_dir().join(format!("stp_part6_{}_{magic}.txt", std::process::id()));
                    // The app offers 1.5x what the link carries in `secs`: always backlogged, without a minute-long drain.
                    let max_bytes = (rate / 8.0 * secs * 1.5) as u64;
                    run.tx.cmd(&format!("stream {len} {secs} 1 {} {max_bytes}", file.display()));
                    let sent: u64 = run.tx.wait("streamed", secs + 60.0).expect("streamed")[1].parse().unwrap();
                    let submits: Vec<(u64, u64)> = std::fs::read_to_string(&file)
                        .unwrap()
                        .lines()
                        .map(|l| {
                            let mut w = l.split(' ');
                            (w.next().unwrap().parse().unwrap(), w.next().unwrap().parse().unwrap())
                        })
                        .collect();
                    let _ = std::fs::remove_file(&file);
                    // Drain: until no delivery for 4 s (bounded).
                    let mut got: Vec<(u64, u64, u64)> = Vec::new();
                    let deadline = now_ns() + 120_000_000_000;
                    let mut quiet = now_ns();
                    while now_ns() < deadline && now_ns() - quiet < 4_000_000_000 {
                        std::thread::sleep(Duration::from_millis(200));
                        let m = run.rx.take_messages();
                        if !m.is_empty() {
                            quiet = now_ns();
                            got.extend(m);
                        }
                        if got.len() as u64 >= sent {
                            break;
                        }
                    }
                    let st = run.tx.stats();
                    let relay = run.relay.as_ref().unwrap().take();
                    let mut first_rx: BTreeMap<u64, u64> = BTreeMap::new();
                    let mut dups = 0u64;
                    for &(id, _, t) in &got {
                        if first_rx.insert(id, t).is_some() {
                            dups += 1;
                        }
                    }
                    let delivered = first_rx.len() as u64;
                    let mut lat: Vec<f64> = submits
                        .iter()
                        .filter_map(|&(id, ts)| first_rx.get(&id).map(|&tr| (tr as f64 - ts as f64) / 1e6))
                        .collect();
                    lat.sort_by(f64::total_cmp);
                    let pct = |p: f64| if lat.is_empty() { f64::NAN } else { lat[((lat.len() - 1) as f64 * p) as usize] };
                    let lost: Vec<u64> = submits.iter().map(|s| s.0).filter(|id| !first_rx.contains_key(id)).collect();
                    let bb = st.get("bytes_sent").copied().unwrap_or(0) as f64 / (delivered as f64 * len as f64);
                    rec.put("6-startup", &cond, &format!("{n}_sent"), magic, sent as f64);
                    rec.put("6-startup", &cond, &format!("{n}_lost"), magic, lost.len() as f64);
                    rec.put("6-startup", &cond, &format!("{n}_dup_deliveries"), magic, dups as f64);
                    rec.put("6-startup", &cond, &format!("{n}_B_per_B"), magic, bb);
                    rec.put("6-startup", &cond, &format!("{n}_lat_p50_ms"), magic, pct(0.5));
                    rec.put("6-startup", &cond, &format!("{n}_lat_p99_ms"), magic, pct(0.99));
                    rec.put("6-startup", &cond, &format!("{n}_relay_drops"), magic, relay.queue_drops as f64);
                    for key in ["retain_peak_bytes", "retain_stalled", "retain_resends"] {
                        if let Some(v) = st.get(key) {
                            rec.put("6-startup", &cond, &format!("{n}_{key}"), magic, *v as f64);
                        }
                    }
                    // Where the losses sit relative to startup exit. The sender's wire time of a message is not
                    // logged, so a lost run of ids is placed by when its delivered neighbours reached the receiver,
                    // against the bottleneck's drop window (the startup-exit burst) on the same clock; t = 0 is the
                    // first submit. `startup_active` is the controller's own time in startup.
                    let t0 = submits.first().map_or(0, |s| s.1);
                    let ms = |t: u64| (t as f64 - t0 as f64) / 1e6;
                    let mut ranges: Vec<(u64, u64)> = Vec::new();
                    for &id in &lost {
                        match ranges.last_mut() {
                            Some(r) if r.1 + 1 == id => r.1 = id,
                            _ => ranges.push((id, id)),
                        }
                    }
                    let near = |id: u64| {
                        let before = first_rx.range(..id).next_back().map(|(_, &t)| ms(t));
                        let after = first_rx.range(id..).next().map(|(_, &t)| ms(t));
                        (before.unwrap_or(f64::NAN), after.unwrap_or(f64::NAN))
                    };
                    let (drop_a, drop_b) = if relay.queue_drops > 0 {
                        (ms(relay.first_drop_ns), ms(relay.last_drop_ns))
                    } else {
                        (f64::NAN, f64::NAN)
                    };
                    // A lost run whose neighbours arrived within 500 ms of the first bottleneck drop is a startup-exit-burst loss
                    // (later drops are steady-state congestion losses).
                    let in_burst = ranges
                        .iter()
                        .filter(|r| {
                            let (x, _) = near(r.0);
                            let (_, y) = near(r.1 + 1);
                            let t = if x.is_finite() { x } else { y };
                            t >= drop_a && t <= drop_a + 500.0
                        })
                        .map(|r| r.1 - r.0 + 1)
                        .sum::<u64>();
                    rec.put("6-startup", &cond, &format!("{n}_lost_in_burst"), magic, in_burst as f64);
                    let startup_ms = st.get("startup_active_ns").copied().unwrap_or(0) as f64 / 1e6;
                    eprintln!(
                        "[{:.0}s] rep {r} {cond} {magic} {n}: {} sent {sent} delivered {delivered} LOST {} (in startup-exit burst {in_burst}) \
                         dups {dups} B/B {bb:.3} p50 {:.1} p99 {:.1} ms | relay drops {} at {drop_a:.0}..{drop_b:.0} ms, \
                         startup_active {startup_ms:.0} ms",
                        el(),
                        if lost.is_empty() && dups == 0 { "PASS" } else { "FAIL" },
                        lost.len(),
                        pct(0.5),
                        pct(0.99),
                        relay.queue_drops
                    );
                    for r in ranges.iter().take(12) {
                        let (x, _) = near(r.0);
                        let (_, y) = near(r.1 + 1);
                        eprintln!("    lost ids {}..{} ({}): neighbours delivered at {x:.0} / {y:.0} ms", r.0, r.1, r.1 - r.0 + 1);
                    }
                    if ranges.len() > 12 {
                        eprintln!("    ... {} more lost runs", ranges.len() - 12);
                    }
                    fails += (!lost.is_empty() || dups > 0) as u64;
                    total_lost += lost.len() as u64;
                    cases += 1;
                }
            }
        }
    }
    let verdict = if fails == 0 { "PASS" } else { "FAIL" };
    println!("\nRESULT part6 {tag}: {verdict}: {total_lost} messages lost, {fails} of {cases} runs lost or duplicated a message");
    fails
}

fn part4(rec: &mut Rec, reps: usize) {
    let path = PathCfg { rate_bps: 0.0, delay_ns: 1_000_000, queue_bytes: 0, cross: false };
    for tu in [512usize, 175] {
        let cond = format!("TU{tu}@lossless");
        for r in 0..reps {
            let order: [&'static str; 2] = if r % 2 == 0 { ["ik", "pq"] } else { ["pq", "ik"] };
            for magic in order {
                let mut run = Run::start(magic, Some(path));
                run.warmup();
                run.relay.as_ref().unwrap().mtu.store(tu + WIRE_OVERHEAD, Ordering::Relaxed);
                let deadline = now_ns() + 60_000_000_000;
                let mut reached = u64::MAX;
                while now_ns() < deadline {
                    run.latency(16 << 10);
                    reached = run.tx.stats().get("tu").copied().unwrap_or(u64::MAX);
                    if reached <= tu as u64 {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                rec.put("4-tu-lossless", &cond, "tu_reached", magic, reached as f64);
                for (len, n) in [(65_536usize, 32u64), (1 << 20, 4)] {
                    let name = size_name(len);
                    let s0 = run.tx.stats();
                    run.relay.as_ref().unwrap().take();
                    let b = run.batch(len, n);
                    let c = run.relay.as_ref().unwrap().take();
                    let s1 = run.tx.stats();
                    let d = |k: &str| (s1.get(k).copied().unwrap_or(0) - s0.get(k).copied().unwrap_or(0)) as f64;
                    let ok = b.delivered == b.expected;
                    let mbs = if ok { b.bytes as f64 / b.secs / 1e6 } else { f64::NAN };
                    rec.put("4-tu-lossless", &cond, &format!("{name}_MB/s"), magic, mbs);
                    rec.put("4-tu-lossless", &cond, &format!("{name}_dgrams/msg"), magic, c.fwd as f64 / n as f64);
                    rec.put("4-tu-lossless", &cond, &format!("{name}_trains/msg"), magic, d("trains") / n as f64);
                    rec.put("4-tu-lossless", &cond, &format!("{name}_bytes_ratio"), magic, d("bytes_sent") / b.bytes.max(1) as f64);
                    eprintln!(
                        "[{:.0}s] rep {r} {cond} {magic} {name}: {:.3} s {mbs:.2} MB/s delivered {}/{} tu {reached} relay {c:?} trains {} abandoned {}",
                        el(), b.secs, b.delivered, b.expected, d("trains"), d("abandoned")
                    );
                }
            }
        }
    }
}

fn sampler(dir: &str, file: String, pid: u32, secs: u64) -> Option<std::process::Child> {
    (dir != "none").then(|| {
        Command::new("sample")
            .args([&pid.to_string(), &secs.to_string(), "1", "-mayDie", "-file", &format!("{dir}/{file}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    })
}
fn stat_delta(a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>) -> String {
    b.iter().map(|(k, v)| format!("{k}={}", v.wrapping_sub(a.get(k).copied().unwrap_or(0)) as i64)).collect::<Vec<_>>().join(" ")
}
/// Part 4: `sample` (1 ms) attached to both children for `secs` on loopback. Default: completed batches of
/// `batch_count(len)` messages one after another, the part-1 throughput state. `deep`: one submission of enough
/// messages to last the whole window (the deep-queue state). `dir` = "none" runs without a sampler.
fn profile(dir: &str, len: usize, secs: u64, deep: bool) {
    if dir != "none" {
        std::fs::create_dir_all(dir).unwrap();
    }
    let name = format!("{}{}", size_name(len), if deep { "_deep" } else { "" });
    for magic in ["ik", "pq"] {
        let mut run = Run::start(magic, None);
        run.warmup();
        let count = batch_count(len);
        let b = run.batch(len, count);
        let (tc0, rc0) = (run.tx.cpu(), run.rx.cpu());
        let (st0, rs0) = (run.tx.stats(), run.rx.stats());
        let (mut wall, mut bytes, mut msgs) = (0f64, 0f64, 0u64);
        let (mut txc, mut rxc) = ((0f64, 0f64, 0f64, 0f64), (0f64, 0f64, 0f64, 0f64));
        let add = |a: &mut (f64, f64, f64, f64), b: (f64, f64, f64, f64)| {
            a.0 += b.0;
            a.1 += b.1;
            a.2 += b.2;
            a.3 += b.3;
        };
        if deep {
            let n = (((secs as f64 + 2.0) / b.secs).ceil().max(1.0) as u64) * count;
            let first = run.next_id;
            run.next_id += n;
            run.tx.cmd(&format!("prep {len} {n} {first}"));
            run.tx.wait("ok", 600.0).expect("prep");
            run.rx.cmd(&format!("expect {n}"));
            run.rx.wait("ok", 10.0).unwrap();
            let (t0, r0) = (run.tx.cpu(), run.rx.cpu());
            run.tx.cmd("go 0");
            std::thread::sleep(Duration::from_millis(500));
            let ss: Vec<_> = [(run.tx.pid(), "tx"), (run.rx.pid(), "rx")]
                .iter()
                .filter_map(|&(pid, side)| sampler(dir, format!("{magic}_{name}_{side}.txt"), pid, secs))
                .collect();
            for mut s in ss {
                let _ = s.wait();
            }
            if dir == "none" {
                std::thread::sleep(Duration::from_secs(secs));
            }
            let d = run.rx.wait("done", run.timeout(len as u64 * n)).unwrap();
            let s = run.tx.wait("sent", 60.0).unwrap();
            let (t1, r1) = (run.tx.cpu(), run.rx.cpu());
            wall = (d[4].parse::<u64>().unwrap() - s[1].parse::<u64>().unwrap()) as f64 / 1e9;
            bytes = d[2].parse().unwrap();
            msgs = n;
            (txc, rxc) = (t1.delta(&t0), r1.delta(&r0));
        } else {
            let mut ss: Vec<_> = [(run.tx.pid(), "tx"), (run.rx.pid(), "rx")]
                .iter()
                .filter_map(|&(pid, side)| sampler(dir, format!("{magic}_{name}_{side}.txt"), pid, secs))
                .collect();
            let end = now_ns() + secs * 1_000_000_000;
            loop {
                let b = run.batch(len, count);
                wall += b.secs;
                bytes += b.bytes as f64;
                msgs += b.delivered;
                add(&mut txc, b.tx_cpu);
                add(&mut rxc, b.rx_cpu);
                let running = ss.iter_mut().any(|s| matches!(s.try_wait(), Ok(None)));
                if !running && now_ns() > end {
                    break;
                }
            }
        }
        let _ = (tc0, rc0);
        let (st1, rs1) = (run.tx.stats(), run.rx.stats());
        println!("P {magic} {name} tx delta: {}", stat_delta(&st0, &st1));
        println!("P {magic} {name} rx delta: {}", stat_delta(&rs0, &rs1));
        let d = |k: &str| st1.get(k).copied().unwrap_or(0) - st0.get(k).copied().unwrap_or(0);
        println!(
            "P {magic} {name}: {:.0} MB/s over {wall:.1} s, {msgs} msgs; tx {:.3} ns/B (sys {:.3}, pump {:.3}), \
             rx {:.3} ns/B (sys {:.3}, pump {:.3}); bytes_sent/delivered {:.3}, packets {}, lost {}, tu {}",
            bytes / wall / 1e6,
            txc.3 / bytes,
            txc.1 / bytes,
            txc.2 / bytes,
            rxc.3 / bytes,
            rxc.1 / bytes,
            rxc.2 / bytes,
            d("bytes_sent") as f64 / bytes,
            d("packets_sent"),
            d("lost"),
            st1.get("tu").copied().unwrap_or(0)
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("child") {
        let magic = args[2].clone();
        let port: u16 = args[3].parse().unwrap();
        match args[1].as_str() {
            "rx" => child_rx(&magic, port, args.get(4).is_some_and(|a| a == "log")),
            "tx" => child_tx(&magic, port, args[4].parse().unwrap(), args.get(5).map(|a| a.parse().unwrap())),
            r => panic!("role {r}"),
        }
        return;
    }
    el();
    let get = |k: &str| args.iter().position(|a| a == k).map(|i| args[i + 1].clone());
    let parts: Vec<u32> = get("--part").unwrap_or("1,2,3".into()).split(',').map(|p| p.parse().unwrap()).collect();
    let reps: usize = get("--reps").map_or(3, |r| r.parse().unwrap());
    let sizes: Vec<usize> =
        get("--sizes").unwrap_or("100,1K,3K,20K,64k,1M,16M,100M".into()).split(',').map(parse_size).collect();
    let sizes2: Vec<usize> = get("--sizes2").unwrap_or("1M,16M,100M".into()).split(',').map(parse_size).collect();
    let out = get("--out").map(|p| std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap());
    let mut rec = Rec { out, rows: BTreeMap::new() };
    if let Some(dir) = get("--profile") {
        let len = parse_size(&get("--profile-size").unwrap_or("16M".into()));
        let secs: u64 = get("--profile-secs").map_or(8, |s| s.parse().unwrap());
        profile(&dir, len, secs, args.iter().any(|a| a == "--deep"));
        return;
    }
    if parts.contains(&1) {
        part1(&mut rec, reps, &sizes);
    }
    if parts.contains(&2) {
        part2(&mut rec, reps, &sizes2);
    }
    if parts.contains(&3) {
        part3(&mut rec, reps);
    }
    if parts.contains(&5) {
        let sizes5: Vec<usize> = get("--sizes5").unwrap_or("20K,64k,1M".into()).split(',').map(parse_size).collect();
        part5(&mut rec, reps, &sizes5);
    }
    let mut part6_fails = 0;
    if parts.contains(&6) {
        let sizes6: Vec<usize> = get("--sizes6").unwrap_or("1000,4K,20K,100K".into()).split(',').map(parse_size).collect();
        let rates: Vec<f64> = get("--rates6").unwrap_or("100,20".into()).split(',').map(|r| r.parse::<f64>().unwrap() * 1e6).collect();
        let secs: f64 = get("--secs6").map_or(3.0, |s| s.parse().unwrap());
        part6_fails = part6(&mut rec, reps, &sizes6, &rates, secs);
    }
    if parts.contains(&4) {
        part4(&mut rec, reps);
    }
    rec.table();
    if part6_fails > 0 {
        std::process::exit(1);
    }
}
static START: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
/// Seconds since the coordinator started.
fn el() -> f64 {
    (now_ns() - *START.get_or_init(now_ns)) as f64 / 1e9
}
