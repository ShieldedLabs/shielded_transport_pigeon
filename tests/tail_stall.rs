//! Tail-stall investigation: the exchange of tests/pq_handshake.rs over a loopback relay
//! with independent loss in both directions, and a per-datagram fate log.
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
fn now_us() -> u64 {
    EPOCH.get_or_init(Instant::now).elapsed().as_micros() as u64
}

/// One datagram the relay saw: time (us), direction (true = a->b), index in that
/// direction, UDP payload length, dropped.
#[derive(Clone, Copy, Debug)]
struct Fate {
    t: u64,
    fwd: bool,
    idx: u64,
    len: usize,
    dropped: bool,
}

struct Relay {
    stop: Arc<AtomicBool>,
    loss_ppm: Arc<AtomicU64>,
    /// Drop the next this many datagrams a->b / b->a.
    burst: Arc<[AtomicU64; 2]>,
    log: Arc<Mutex<Vec<Fate>>>,
    join: Option<std::thread::JoinHandle<()>>,
    port: u16,
}
impl Relay {
    /// Forwards between `a` and `b`. Drops a datagram at random with `loss_ppm`, and
    /// always drops the a->b datagrams whose index is in `drop_fwd` and the b->a ones
    /// in `drop_rev`.
    fn start(
        loss_ppm: u64,
        seed: u64,
        drop_fwd: HashSet<u64>,
        drop_rev: HashSet<u64>,
        a: SocketAddr,
        b: SocketAddr,
    ) -> Self {
        let sock = UdpSocket::bind("[::1]:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let loss_ppm = Arc::new(AtomicU64::new(loss_ppm));
        let log = Arc::new(Mutex::new(Vec::new()));
        let burst = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
        let (st, loss, lg, bu) = (stop.clone(), loss_ppm.clone(), log.clone(), burst.clone());
        let join = std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            let mut rng: u64 = seed | 1;
            let (mut nf, mut nr) = (0u64, 0u64);
            while !st.load(Ordering::Relaxed) {
                let Ok((len, src)) = sock.recv_from(&mut buf) else { continue };
                let (fwd, dst) = if src == a {
                    (true, b)
                } else if src == b {
                    (false, a)
                } else {
                    continue;
                };
                let idx = if fwd {
                    nf += 1;
                    nf - 1
                } else {
                    nr += 1;
                    nr - 1
                };
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let dropped = rng % 1_000_000 < loss.load(Ordering::Relaxed)
                    || if fwd { drop_fwd.contains(&idx) } else { drop_rev.contains(&idx) }
                    || bu[!fwd as usize]
                        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                        .is_ok();
                lg.lock().unwrap().push(Fate { t: now_us(), fwd, idx, len, dropped });
                if !dropped {
                    let _ = sock.send_to(&buf[..len], dst);
                }
            }
        });
        Relay { stop, loss_ppm, burst, log, join: Some(join), port }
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
fn free_port() -> u16 {
    UdpSocket::bind("[::1]:0").unwrap().local_addr().unwrap().port()
}
fn make_pump(port: u16, keys: Vec<IdentityKeyPair>) -> (Pump, LockfreeEndpoint) {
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
    (pump, ep)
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
struct Pair {
    tx: LockfreeEndpoint,
    rx: LockfreeEndpoint,
    _tx_worker: Worker,
    _rx_worker: Worker,
    relay: Relay,
    tx_peer: ConnectionKey,
    rx_peer: ConnectionKey,
}
fn ik_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap()
}
impl Pair {
    /// Connects without loss, then sets the relay's loss to `loss_ppm`.
    fn new(loss_ppm: u64, seed: u64, drop_fwd: &[u64], drop_rev: &[u64]) -> Self {
        let (tx_port, rx_port) = (free_port(), free_port());
        let a = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), tx_port);
        let b = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rx_port);
        let rx_key = ik_key();
        let (rx_pump, mut rx) = make_pump(rx_port, vec![rx_key.clone()]);
        let rx_worker = Worker::start(rx_pump, "rx-pump");
        let at_connect = if std::env::var_os("STP_LOSS_CONNECT").is_some() { loss_ppm } else { 0 };
        let relay = Relay::start(
            at_connect,
            seed,
            drop_fwd.iter().copied().collect(),
            drop_rev.iter().copied().collect(),
            a,
            b,
        );
        let tx_key = ik_key();
        let (tx_pump, mut tx) = make_pump(tx_port, vec![tx_key.clone()]);
        let tx_worker = Worker::start(tx_pump, "tx-pump");
        assert!(tx.try_connect(&tx_key, STPAddress::from(Ipv6Addr::LOCALHOST, relay.port, &rx_key)));
        let tx_peer = wait_connected(&mut tx);
        let rx_peer = wait_connected(&mut rx);
        relay.loss_ppm.store(loss_ppm, Ordering::Relaxed);
        Pair { tx, rx, _tx_worker: tx_worker, _rx_worker: rx_worker, relay, tx_peer, rx_peer }
    }
    /// The exchange of tests/pq_handshake.rs. Returns the index of the first message not
    /// received within `timeout`, with how long it then took to arrive (if within `wait`).
    fn exchange(&mut self, timeout: Duration, wait: Duration) -> Option<(usize, Option<Duration>)> {
        let last = std::env::var("STP_LAST").ok().and_then(|s| s.parse().ok()).unwrap_or(300);
        for (i, (from_tx, len)) in [(true, 100), (false, 5000), (true, 70_000), (false, last)]
            .into_iter()
            .enumerate()
        {
            let data = message(len, 31 + len as u64);
            let mut m = data.clone();
            let start = Instant::now();
            let (src, dst, peer) = if from_tx {
                (&mut self.tx, &mut self.rx, self.tx_peer)
            } else {
                (&mut self.rx, &mut self.tx, self.rx_peer)
            };
            while !src.try_send(peer, 0, Dscp::BestEffort, &mut m) {
                assert!(start.elapsed() < timeout, "send admission timeout");
                std::thread::sleep(Duration::from_micros(100));
            }
            let mut late = false;
            loop {
                if let Some(ev) = dst.try_recv() {
                    match ev {
                        Event::Message { data: got, .. } => {
                            assert_eq!(got, data);
                            if late {
                                return Some((i, Some(start.elapsed())));
                            }
                            break;
                        }
                        Event::Disconnected { reason, .. } => panic!("disconnected: {reason:?}"),
                        _ => {}
                    }
                }
                if !late && start.elapsed() > timeout {
                    late = true;
                }
                if late && start.elapsed() > timeout + wait {
                    return Some((i, None));
                }
                std::thread::sleep(Duration::from_micros(50));
            }
        }
        None
    }
}
fn wait_connected(ep: &mut LockfreeEndpoint) -> ConnectionKey {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(ev) = ep.try_recv() {
            match ev {
                Event::Connected { peer, .. } => return peer,
                Event::ConnectFailed { reason, .. } => panic!("connect failed: {reason:?}"),
                _ => {}
            }
        }
        assert!(Instant::now() < deadline, "connect timeout");
        std::thread::sleep(Duration::from_micros(200));
    }
}
fn stats(ep: &LockfreeEndpoint) -> Option<ConnectionStats> {
    ep.request_protocol_stats();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(p) = ep.try_protocol_stats() {
            if let Some((_, s)) = p.connection_stats.iter().next() {
                return Some(s.clone());
            }
            ep.request_protocol_stats();
        }
        if Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}
fn message(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Random-loss reproduction (permitted for this investigation only): 10% loss both
/// ways, `STP_RUNS` runs (default 15). Prints the outcome of each run and the fate log
/// of stalled ones.
#[test]
#[ignore]
fn random_loss_exchange() {
    let runs: u64 = std::env::var("STP_RUNS").ok().and_then(|s| s.parse().ok()).unwrap_or(15);
    let mut stalls = 0;
    for run in 0..runs {
        let seed = 0x1234_5678 + run * 0x9E37_79B9;
        let loss = std::env::var("STP_LOSS").ok().and_then(|s| s.parse().ok()).unwrap_or(100_000);
        let mut p = Pair::new(loss, seed, &[], &[]);
        let t0 = now_us();
        let out = p.exchange(Duration::from_secs(3), Duration::from_secs(30));
        eprintln!("run {run} seed {seed:#x}: {out:?}");
        if out.is_some() {
            stalls += 1;
            for s in [stats(&p.tx), stats(&p.rx)].into_iter().flatten() {
                eprintln!(
                    "  tu {} sent {} lost {} acks_rx {} dup {} rtt_us {}",
                    s.udp_payload_tu, s.packets_sent, s.packets_lost, s.ack_packets_received,
                    s.dup_datagrams, s.rtt_us
                );
            }
            let log = p.relay.log.lock().unwrap().clone();
            for f in log.iter().filter(|f| f.t + 1000 >= t0) {
                eprintln!(
                    "  {:>9} {} #{:<4} {:>5} {}",
                    f.t - t0.min(f.t),
                    if f.fwd { "a->b" } else { "b->a" },
                    f.idx,
                    f.len,
                    if f.dropped { "DROP" } else { "" }
                );
            }
        }
    }
    eprintln!("stalls {stalls}/{runs}");
}

/// Sends one message of `len` bytes (from tx if `from_tx`) and returns how long it took
/// to arrive, or None after `wait`.
fn one(p: &mut Pair, from_tx: bool, len: usize, wait: Duration) -> Option<Duration> {
    let data = message(len, 77 + len as u64);
    let mut m = data.clone();
    let (src, dst, peer) =
        if from_tx { (&mut p.tx, &mut p.rx, p.tx_peer) } else { (&mut p.rx, &mut p.tx, p.rx_peer) };
    let start = Instant::now();
    while !src.try_send(peer, 0, Dscp::BestEffort, &mut m) {
        std::thread::sleep(Duration::from_micros(100));
    }
    while start.elapsed() < wait {
        match dst.try_recv() {
            Some(Event::Message { data: got, .. }) => {
                assert_eq!(got, data);
                return Some(start.elapsed());
            }
            Some(_) => {}
            None => std::thread::sleep(Duration::from_micros(50)),
        }
    }
    None
}

/// A message sent as a FEC unit (larger than any TU, 9216) is the last of the exchange
/// and nothing follows it: its tail must still be declared lost and repaired when the
/// relay withholds the next `n` datagrams in the data direction or in the ack direction.
/// Messages that fit one datagram are plain whole frames with no retransmission
/// (PROTOCOL.md, "No small plain message is retransmitted"), so they are not tested here.
#[test]
fn fec_unit_tail_survives_withheld_datagrams() {
    let len: usize = std::env::var("STP_LAST").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    for ack_dir in [false, true] {
        for n in [1u64, 2, 4, 8, 16] {
            let mut p = Pair::new(0, 1, &[], &[]);
            assert!(p.exchange(Duration::from_secs(5), Duration::ZERO).is_none());
            std::thread::sleep(Duration::from_millis(300));
            let t0 = now_us();
            // Data flows rx -> tx, that is b->a (index 1); its acks a->b (index 0).
            p.relay.burst[if ack_dir { 0 } else { 1 }].store(n, Ordering::Relaxed);
            let got = one(&mut p, false, len, Duration::from_secs(10));
            eprintln!("len {len} drop {n} {}: {got:?}", if ack_dir { "acks" } else { "data" });
            let late = got.is_none_or(|d| d > Duration::from_secs(2));
            if late {
                let log = p.relay.log.lock().unwrap().clone();
                for f in log.iter().filter(|f| f.t + 1000 >= t0).take(120) {
                    eprintln!(
                        "  {:>9} {} #{:<4} {:>5} {}",
                        f.t.saturating_sub(t0),
                        if f.fwd { "a->b" } else { "b->a" },
                        f.idx,
                        f.len,
                        if f.dropped { "DROP" } else { "" }
                    );
                }
            }
            assert!(!late, "FEC unit of {len} B took {got:?} after {n} withheld datagrams");
        }
    }
}

/// Many sequential FEC-sized messages under random loss (permitted for this
/// investigation only): prints the slowest and any that never arrive.
#[test]
#[ignore]
fn random_loss_fec_sequence() {
    let len: usize = std::env::var("STP_LAST").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let loss: u64 = std::env::var("STP_LOSS").ok().and_then(|s| s.parse().ok()).unwrap_or(100_000);
    let count: usize = std::env::var("STP_RUNS").ok().and_then(|s| s.parse().ok()).unwrap_or(200);
    let mut p = Pair::new(0, 7, &[], &[]);
    assert!(p.exchange(Duration::from_secs(5), Duration::ZERO).is_none());
    p.relay.loss_ppm.store(loss, Ordering::Relaxed);
    let mut times = Vec::new();
    let mut lost = 0;
    for s in [stats(&p.tx), stats(&p.rx)].into_iter().flatten() {
        eprintln!("tu {}", s.udp_payload_tu);
    }
    for i in 0..count {
        let t0 = now_us();
        match one(&mut p, i % 2 == 0, len + i, Duration::from_secs(10)) {
            Some(d) => {
                if d > Duration::from_millis(500) {
                    eprintln!("message {i} ({} bytes, from {}) took {d:?}", len + i, if i % 2 == 0 { "a" } else { "b" });
                    let log = p.relay.log.lock().unwrap().clone();
                    for f in log.iter().filter(|f| f.t + 1000 >= t0).take(40) {
                        eprintln!(
                            "  {:>9} {} #{:<4} {:>5} {}",
                            f.t.saturating_sub(t0),
                            if f.fwd { "a->b" } else { "b->a" },
                            f.idx,
                            f.len,
                            if f.dropped { "DROP" } else { "" }
                        );
                    }
                }
                times.push(d)
            }
            None => {
                lost += 1;
                eprintln!("message {i} ({} bytes, from {}) not received in 10 s", len + i, if i % 2 == 0 { "a" } else { "b" });
                if lost <= 2 {
                    let log = p.relay.log.lock().unwrap().clone();
                    for f in log.iter().filter(|f| f.t + 1000 >= t0).take(60) {
                        eprintln!(
                            "  {:>9} {} #{:<4} {:>5} {}",
                            f.t.saturating_sub(t0),
                            if f.fwd { "a->b" } else { "b->a" },
                            f.idx,
                            f.len,
                            if f.dropped { "DROP" } else { "" }
                        );
                    }
                }
            }
        }
    }
    times.sort();
    eprintln!(
        "len {len} loss {loss}: lost {lost}/{count}, median {:?}, p99 {:?}, max {:?}",
        times[times.len() / 2],
        times[times.len() * 99 / 100],
        times.last().unwrap()
    );
}

/// Observation 2: a stream of small messages; the relay withholds `STP_BURST` (4)
/// consecutive data datagrams once, just after message `STP_AT` (1368) is queued.
#[test]
#[ignore]
fn small_stream_burst() {
    let total: usize = 2724;
    let at: usize = std::env::var("STP_AT").ok().and_then(|s| s.parse().ok()).unwrap_or(1368);
    let burst: u64 = std::env::var("STP_BURST").ok().and_then(|s| s.parse().ok()).unwrap_or(4);
    let len: usize = std::env::var("STP_LAST").ok().and_then(|s| s.parse().ok()).unwrap_or(100);
    let mut p = Pair::new(0, 9, &[], &[]);
    let mut got = vec![false; total];
    let recv = |p: &mut Pair, got: &mut Vec<bool>| {
        while let Some(ev) = p.rx.try_recv() {
            if let Event::Message { data, .. } = ev {
                let i = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
                got[i] = true;
            }
        }
    };
    let t0 = now_us();
    let mut idx_at = 0;
    for i in 0..total {
        let mut m = vec![0u8; len];
        m[..4].copy_from_slice(&(i as u32).to_le_bytes());
        while !p.tx.try_send(p.tx_peer, 0, Dscp::BestEffort, &mut m) {
            recv(&mut p, &mut got);
            std::thread::sleep(Duration::from_micros(20));
        }
        if i == at {
            idx_at = p.relay.log.lock().unwrap().iter().filter(|f| f.fwd).count();
            p.relay.burst[0].store(burst, Ordering::Relaxed);
        }
    }
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        recv(&mut p, &mut got);
        std::thread::sleep(Duration::from_millis(1));
    }
    let missing: Vec<usize> = (0..total).filter(|&i| !got[i]).collect();
    eprintln!("len {len} burst {burst} at {at}: missing {missing:?}");
    let log = p.relay.log.lock().unwrap().clone();
    for f in log.iter().filter(|f| f.t >= t0 && f.fwd && f.idx + 3 >= idx_at as u64 && f.idx <= idx_at as u64 + 12) {
        eprintln!("  {:>9} a->b #{:<5} {:>5} {}", f.t - t0, f.idx, f.len, if f.dropped { "DROP" } else { "" });
    }
    let s = stats(&p.tx).unwrap();
    eprintln!("tx: tu {} sent {} lost {} dup {}", s.udp_payload_tu, s.packets_sent, s.packets_lost, s.dup_datagrams);
}
