//! wh3-smallk: small-K PQ messages, Wirehair V3 FEC vs plain fragments (STP_PQ_FEC_MIN_K) and zero proactive at low
//! risk (STP_PQ_LOWRISK_ZERO). Built from pq_ik_e2e.rs (same children/relay). Notes: ~/scratch/wh3/notes/SMALLK.md.
//!
//!   cargo run --release --example smallk_e2e -- --cond a1452,a9216,b1452,b9216,c,d1452,d9216,e1452 [--reps N]
//!
//! Loss only from the conditions the protocol's loss model allows: (a) lossless (loopback / zero-delay relay),
//! (b) lossless 50 ms RTT relay, (c) bottleneck with cross-traffic bursts, (d) scheduled sparse pockets of 30-40
//! datagrams with independent drops at 0.3 inside, nothing outside. Never steady loss.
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
                    " max_loop_gap_ns={} gaps_1ms={} gaps_10ms={} loop_iterations={}",
                    p.thread_stats.max_loop_gap_ns,
                    p.thread_stats.loop_gaps_over_1ms,
                    p.thread_stats.loop_gaps_over_10ms,
                    p.thread_stats.loop_iterations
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
fn child_rx(magic: &str, port: u16) {
    let (pump, mut ep) = make_pump(port);
    assert!(ep.try_listen(&keypair(magic, RX_SEED)));
    let (stop, pump_cpu) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
    let worker = start_worker(pump, stop.clone(), pump_cpu.clone());
    let cmds = stdin_lines();
    say("ready".into());
    let (mut expect, mut count, mut bytes, mut bad, mut t_first, mut t_last, mut log) = (0u64, 0u64, 0u64, 0u64, 0, 0, false);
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
/// `cpu`, `stats`, `quit`.
fn child_tx(magic: &str, port: u16, to: u16) {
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
    // `stream GAP_US Q`: the prepped messages one every GAP_US (schedule times), `s ID T_sched` each, then `sdone`.
    let (mut prep_first, mut st_i, mut st_gap, mut st_q, mut st_t0, mut streaming) = (0u64, 0usize, 0u64, 0usize, 0u64, false);
    let mut st_msgs: Vec<Vec<u8>> = Vec::new();
    loop {
        let mut busy = false;
        while let Some(ev) = ep.try_recv() {
            busy = true;
            match ev {
                Event::Connected { .. } => say("connected".into()),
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
        while streaming {
            let due = st_t0 + st_i as u64 * st_gap;
            if now_ns() < due {
                break;
            }
            if !ep.try_send(peer, st_q, Dscp::BestEffort, &mut st_msgs[st_i]) {
                break;
            }
            busy = true;
            say(format!("s {} {due}", prep_first + st_i as u64));
            st_i += 1;
            if st_i == st_msgs.len() {
                streaming = false;
                st_msgs.clear();
                say("sdone".into());
            }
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
                    prep_first = first;
                    say("ok".into());
                }
                Some("go") => {
                    queue = w[1].parse().unwrap();
                    pending.extend(prepped.drain(..));
                    (t_first, sending) = (now_ns(), true);
                }
                Some("stream") => {
                    (st_gap, st_q) = (w[1].parse::<u64>().unwrap() * 1000, w[2].parse().unwrap());
                    st_msgs = std::mem::take(&mut prepped);
                    (st_i, st_t0, streaming) = (0, now_ns() + 1_000_000, true);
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
            std::thread::sleep(Duration::from_micros(if streaming { 10 } else { 30 }));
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
            .envs(CHILD_ENV.lock().unwrap().clone())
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
    fn take_prefixed(&mut self, p: &str) -> Vec<(u64, u64)> {
        while let Ok(l) = self.lines.try_recv() {
            self.backlog.push_back(l);
        }
        let mut out = vec![];
        self.backlog.retain(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            if w.first() == Some(&p) && w.len() == 3 {
                out.push((w[1].parse().unwrap(), w[2].parse().unwrap()));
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
    mtu: usize,
    pockets: bool,
}
/// 4 MiB socket buffers on the relay socket (macOS SOL_SOCKET / SO_SNDBUF / SO_RCVBUF).
fn big_buffers(sock: &UdpSocket) {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn setsockopt(fd: i32, level: i32, name: i32, val: *const core::ffi::c_void, len: u32) -> i32;
    }
    let v: i32 = 4 << 20;
    for name in [0x1001, 0x1002] {
        let r = unsafe { setsockopt(sock.as_raw_fd(), 0xffff, name, &v as *const i32 as *const _, 4) };
        assert_eq!(r, 0, "setsockopt");
    }
}
static CHILD_ENV: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
/// Pocket k starts at 0.7 s + 1.5 s k + a deterministic 0..0.5 s offset; it covers the next 30-40 data datagrams.
fn pocket(k: u64) -> (u64, u64) {
    let h = k.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (700_000_000 + 1_500_000_000 * k + (h >> 40) % 500_000_000, 30 + (h >> 20) % 11)
}
fn drop_in_pocket(i: u64) -> bool {
    let h = (i ^ 0x5DEE_CE66_D1CE_F00D).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    ((h >> 11) as f64 / (1u64 << 53) as f64) < 0.3
}
#[derive(Default, Debug, Clone)]
struct RelayCounts {
    fwd: u64,
    rev: u64,
    queue_drops: u64,
    mtu_drops: u64,
    cross_sent: u64,
    cross_drops: u64,
    pocket_seen: u64,
    pocket_drops: u64,
    max_backlog: usize,
}
struct Relay {
    stop: Arc<AtomicBool>,
    mtu: Arc<AtomicUsize>,
    counts: Arc<Mutex<RelayCounts>>,
    join: Option<std::thread::JoinHandle<()>>,
    port: u16,
}
impl Relay {
    fn start(cfg: PathCfg, sender: SocketAddr, receiver: SocketAddr) -> Self {
        let sock = UdpSocket::bind("[::1]:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        big_buffers(&sock);
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let mtu = Arc::new(AtomicUsize::new(cfg.mtu));
        let counts = Arc::new(Mutex::new(RelayCounts::default()));
        let (st, m, c) = (stop.clone(), mtu.clone(), counts.clone());
        let join = std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || relay_loop(cfg, sock, sender, receiver, st, m, c))
            .unwrap();
        Relay { stop, mtu, counts, join: Some(join), port }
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
    sender: SocketAddr,
    receiver: SocketAddr,
    stop: Arc<AtomicBool>,
    mtu: Arc<AtomicUsize>,
    counts: Arc<Mutex<RelayCounts>>,
) {
    let ns_per_byte = if cfg.rate_bps > 0.0 { 8e9 / cfg.rate_bps } else { 0.0 };
    let mut buf = vec![0u8; 65536];
    let mut inq: VecDeque<(u64, usize)> = VecDeque::new();
    let (mut backlog, mut link_free) = (0usize, 0u64);
    let mut fwd: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let mut rev: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let t0 = now_ns();
    let (mut cross_k, mut cross_next) = (0u64, t0 + burst(0).0);
    let cross_gap = (CROSS_LEN as f64 * ns_per_byte) as u64;
    let mut idle = 0u32;
    let (mut pk, mut pk_left, mut pk_i) = (0u64, 0u64, 0u64);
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
            if src == sender {
                c.fwd += 1;
                if cfg.pockets {
                    if pk_left == 0 && t >= t0 + pocket(pk).0 {
                        pk_left = pocket(pk).1;
                        pk += 1;
                    }
                    if pk_left > 0 {
                        pk_left -= 1;
                        pk_i += 1;
                        c.pocket_seen += 1;
                        if drop_in_pocket(pk_i) {
                            c.pocket_drops += 1;
                            continue;
                        }
                    }
                }
                let fin = if cfg.rate_bps > 0.0 {
                    if backlog + wire > cfg.queue_bytes {
                        c.queue_drops += 1;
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
                fwd.push_back((fin + cfg.delay_ns, buf[..len].to_vec()));
            } else if src == receiver {
                c.rev += 1;
                rev.push_back((t + cfg.delay_ns, buf[..len].to_vec()));
            }
        }
        let t = now_ns();
        while fwd.front().is_some_and(|p| p.0 <= t) {
            let _ = sock.send_to(&fwd.pop_front().unwrap().1, receiver);
        }
        while rev.front().is_some_and(|p| p.0 <= t) {
            let _ = sock.send_to(&rev.pop_front().unwrap().1, sender);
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
        let (tx_port, rx_port) = (free_port(), free_port());
        let a = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), tx_port);
        let b = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rx_port);
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let mut rx = Child::spawn(&s(&["child", "rx", magic, &rx_port.to_string()]), &format!("{magic}-rx"));
        rx.wait("ready", 30.0).expect("rx ready");
        let relay = path.map(|p| Relay::start(p, a, b));
        let to = relay.as_ref().map_or(rx_port, |r| r.port);
        let mut tx =
            Child::spawn(&s(&["child", "tx", magic, &tx_port.to_string(), &to.to_string()]), &format!("{magic}-tx"));
        tx.wait("ready", 30.0).expect("tx ready");
        tx.wait("connected", 40.0).expect("connect");
        Run { tx, rx, relay, magic, next_id: 1, path }
    }
    /// Generous completion bound for `bytes`.
    fn timeout(&self, bytes: u64) -> f64 {
        let rate = self.path.map_or(20e6, |p| if p.rate_bps > 0.0 { p.rate_bps / 8.0 / 4.0 } else { 20e6 });
        30.0 + bytes as f64 / rate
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

// ------------------------------------------------------------------ wh3-smallk coordinator
static START: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
fn el() -> f64 {
    (now_ns() - *START.get_or_init(now_ns)) as f64 / 1e9
}
fn pct(v: &[f64], q: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let mut v = v.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[((v.len() - 1) as f64 * q).round() as usize]
}
struct StreamRes {
    lat_ms: Vec<f64>,
    lost: u64,
    bytes_ratio: f64,
    pkts_per_msg: f64,
    tx_us: f64,
    rx_us: f64,
    tx_lost: u64,
    relay: RelayCounts,
    risk: String,
}
fn risk_summary(d: &dyn Fn(&str) -> u64) -> String {
    let roots = d("risk_roots").max(1) as f64;
    format!(
        "roots={} risk_mean={:.3} ratio_mean={:.3} p_eff_mean={:.4} pro_per_root={:.2} tail_per_root={:.2} dup_roots={} quiet_roots={} slow_roots={} dup_dgrams={} probe_frac={:.3}",
        d("risk_roots"),
        d("risk_sum_ppm") as f64 / 1e6 / roots,
        d("risk_ratio_sum_ppm") as f64 / 1e6 / roots,
        d("risk_p_eff_sum_ppm") as f64 / 1e6 / roots,
        d("risk_proactive_sum") as f64 / roots,
        d("risk_tail_sum") as f64 / roots,
        d("risk_dup_roots"),
        d("risk_quiet_roots"),
        d("risk_slow_roots"),
        d("dup_datagrams"),
        d("risk_probe_ns") as f64 / (d("risk_probe_ns") + d("risk_floor_ns")).max(1) as f64
    )
}
impl Run {
    fn stream(&mut self, len: usize, count: u64, gap_us: u64) -> StreamRes {
        let first = self.next_id;
        self.next_id += count;
        self.tx.cmd(&format!("prep {len} {count} {first}"));
        self.tx.wait("ok", 120.0).expect("prep");
        self.rx.cmd("log 1");
        self.rx.wait("ok", 10.0).unwrap();
        self.rx.cmd(&format!("expect {}", u64::MAX));
        self.rx.wait("ok", 10.0).unwrap();
        self.rx.take_messages();
        self.tx.take_prefixed("s");
        let st0 = self.tx.stats();
        let (tc0, rc0) = (self.tx.cpu(), self.rx.cpu());
        if let Some(r) = &self.relay {
            r.take();
        }
        self.tx.cmd(&format!("stream {gap_us} 0"));
        let mut sent: BTreeMap<u64, u64> = BTreeMap::new();
        let mut got: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        let deadline = now_ns() + ((count * gap_us) as f64 * 1e3 + 30e9) as u64;
        let mut quiet_since = 0u64;
        loop {
            std::thread::sleep(Duration::from_millis(5));
            for (id, t) in self.tx.take_prefixed("s") {
                sent.insert(id, t);
            }
            for (id, l, t) in self.rx.take_messages() {
                got.insert(id, (l, t));
            }
            let n = now_ns();
            if got.len() as u64 == count || n > deadline {
                break;
            }
            // All submitted and nothing new for 5 s: the rest is lost.
            if sent.len() as u64 == count {
                if quiet_since == 0 {
                    quiet_since = n;
                }
                if n - quiet_since > 5_000_000_000 {
                    break;
                }
            }
        }
        let relay = self.relay.as_ref().map(|r| r.take()).unwrap_or_default();
        let (tc1, rc1) = (self.tx.cpu(), self.rx.cpu());
        let st1 = self.tx.stats();
        let _ = self.tx.wait("sdone", 30.0);
        self.rx.cmd("log 0");
        self.rx.wait("ok", 10.0);
        self.rx.cmd("expect 0");
        self.rx.wait("ok", 10.0);
        let d = |k: &str| st1.get(k).copied().unwrap_or(0).saturating_sub(st0.get(k).copied().unwrap_or(0));
        let lat_ms: Vec<f64> =
            got.iter().filter_map(|(id, (_, t))| sent.get(id).map(|s| t.saturating_sub(*s) as f64 / 1e6)).collect();
        let delivered: u64 = got.values().map(|(l, _)| *l).sum();
        let n = got.len().max(1) as f64;
        StreamRes {
            lost: count - got.len() as u64,
            lat_ms,
            bytes_ratio: d("bytes_sent") as f64 / delivered.max(1) as f64,
            pkts_per_msg: d("packets_sent") as f64 / n,
            tx_us: tc1.delta(&tc0).3 / 1e3 / n,
            rx_us: rc1.delta(&rc0).3 / 1e3 / n,
            tx_lost: d("lost"),
            relay,
            risk: risk_summary(&d),
        }
    }
    /// Lets the TU settle (loopback / jumbo relay climbs from 1452).
    fn settle(&mut self, want_jumbo: bool) -> u64 {
        for _ in 0..10 {
            self.latency(5000);
        }
        self.batch(64 << 10, 64);
        let mut tu = self.tx.stats().get("tu").copied().unwrap_or(0);
        if want_jumbo {
            for _ in 0..16 {
                if tu >= 9000 {
                    break;
                }
                self.batch(1 << 20, 16);
                tu = self.tx.stats().get("tu").copied().unwrap_or(0);
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        tu
    }
}
fn path_for(cond: &str) -> (Option<PathCfg>, bool) {
    let jumbo = cond.ends_with("9216");
    let mtu = if jumbo { 9264 } else { 1500 };
    let p = |rate_bps: f64, delay_ns: u64, cross: bool, pockets: bool| PathCfg {
        rate_bps,
        delay_ns,
        queue_bytes: if rate_bps > 0.0 { (rate_bps / 8.0 * 0.025) as usize } else { 0 },
        cross,
        mtu,
        pockets,
    };
    let c = match &cond[..1] {
        "a" if jumbo => None,
        "a" => Some(p(0.0, 0, false, false)),
        "b" => Some(p(0.0, 25_000_000, false, false)),
        "c" => Some(p(50e6, 10_000_000, true, false)),
        "d" => Some(p(0.0, 25_000_000, false, true)),
        // A real 25 Mbit bottleneck, 20 ms RTT, 25 ms queue, no cross traffic or pockets.
        "e" => Some(p(25e6, 10_000_000, false, false)),
        _ => panic!("cond {cond}"),
    };
    (c, jumbo)
}
const VARIANTS: [(&str, &[(&str, &str)]); 4] = [
    ("zeroall", &[("STP_PQ_LOWRISK_ZERO", "16,1.0")]),
    ("fec", &[]),
    ("plain", &[("STP_PQ_FEC_MIN_K", "16")]),
    ("zero", &[("STP_PQ_LOWRISK_ZERO", "16,0.5")]),
];
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("child") {
        let magic = args[2].clone();
        let port: u16 = args[3].parse().unwrap();
        match args[1].as_str() {
            "rx" => child_rx(&magic, port),
            "tx" => child_tx(&magic, port, args[4].parse().unwrap()),
            _ => unreachable!(),
        }
        return;
    }
    let get = |k: &str| args.iter().position(|a| a == k).map(|i| args[i + 1].clone());
    let conds: Vec<String> = get("--cond").unwrap_or("a1452,a9216".into()).split(',').map(String::from).collect();
    let reps: usize = get("--reps").map_or(2, |r| r.parse().unwrap());
    let variants: Vec<String> = get("--variants").unwrap_or("fec,plain,zero".into()).split(',').map(String::from).collect();
    let secs: f64 = get("--secs").map_or(8.0, |r| r.parse().unwrap());
    let cpu_batch = args.iter().any(|a| a == "--cpu");
    let magic: &'static str = "pq";
    el();
    for cond in &conds {
        let (path, jumbo) = path_for(cond);
        let (s, sizes): (usize, Vec<usize>) =
            if jumbo { (9152, vec![20_000, 65_536]) } else { (1408, vec![4_000, 20_000]) };
        // --sizes a,b,c overrides the per-condition stream sizes (bytes).
        let sizes: Vec<usize> = get("--sizes").map_or(sizes, |v| v.split(',').map(|x| x.parse().unwrap()).collect());
        for rep in 0..reps {
            let mut order: Vec<&String> = variants.iter().collect();
            if rep % 2 == 1 {
                order.reverse();
            }
            for v in order {
                let env = VARIANTS.iter().find(|x| x.0 == v).expect("variant").1;
                *CHILD_ENV.lock().unwrap() = env.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect();
                let mut run = Run::start(magic, path);
                let tu = run.settle(jumbo);
                if cpu_batch {
                    for k in [2usize, 4, 8, 15] {
                        let len = k * s - s / 2;
                        let count = (64usize << 20).div_ceil(len).clamp(500, 4000) as u64;
                        run.batch(len, 50);
                        let st0 = run.tx.stats();
                        if let Some(r) = &run.relay {
                            r.take();
                        }
                        let b = run.batch(len, count);
                        let rc = run.relay.as_ref().map(|r| r.take()).unwrap_or_default();
                        let st = run.tx.stats();
                        println!(
                            "CPU cond={cond} v={v} rep={rep} tu={tu} K={k} len={len} n={} ok={} tx_us={:.2} rx_us={:.2} MBps={:.0} tu_now={} \
                             bytes_ratio={:.4} tx_lost={} relay_fwd={} relay_mtu_drops={} {}",
                            count,
                            b.delivered,
                            b.tx_cpu.3 / 1e3 / count as f64,
                            b.rx_cpu.3 / 1e3 / count as f64,
                            b.bytes as f64 / b.secs / 1e6,
                            st.get("tu").copied().unwrap_or(0),
                            (st["bytes_sent"] - st0["bytes_sent"]) as f64 / b.bytes.max(1) as f64,
                            st["lost"] - st0["lost"],
                            rc.fwd,
                            rc.mtu_drops,
                            risk_summary(&|k: &str| st.get(k).copied().unwrap_or(0) - st0.get(k).copied().unwrap_or(0)),
                        );
                    }
                }
                for &len in &sizes {
                    let target_bps = get("--mbps").map_or(match &cond[..1] {
                        "c" => 20e6,
                        "e" => 12e6,
                        _ => 40e6,
                    }, |m| m.parse::<f64>().unwrap() * 1e6);
                    let gap_us = ((len as f64 * 8.0 / target_bps * 1e6) as u64).max(2000);
                    let count = ((secs * 1e6 / gap_us as f64) as u64).clamp(200, 4000);
                    let r = run.stream(len, count, gap_us);
                    let tu_now = run.tx.stats().get("tu").copied().unwrap_or(0);
                    println!(
                        "STREAM cond={cond} v={v} rep={rep} tu={tu_now} len={len} n={count} gap_us={gap_us} lost={} \
                         bytes_ratio={:.4} pkts_per_msg={:.2} lat_med={:.3} lat_p99={:.3} lat_max={:.3} tx_us={:.2} rx_us={:.2} \
                         tx_lost={} pocket_seen={} pocket_drops={} queue_drops={} cross_drops={} t={:.0} {}",
                        r.lost,
                        r.bytes_ratio,
                        r.pkts_per_msg,
                        pct(&r.lat_ms, 0.5),
                        pct(&r.lat_ms, 0.99),
                        pct(&r.lat_ms, 1.0),
                        r.tx_us,
                        r.rx_us,
                        r.tx_lost,
                        r.relay.pocket_seen,
                        r.relay.pocket_drops,
                        r.relay.queue_drops,
                        r.relay.cross_drops,
                        el(),
                        r.risk
                    );
                }
            }
        }
    }
}
