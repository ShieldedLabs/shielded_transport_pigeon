//! End to end at the minimum TU (175 bytes of UDP payload): two pumps on ::1 with a
//! userspace relay between them that can clamp the path MTU and drop datagrams, only inside
//! short loss pockets (`Pockets`; PROTOCOL.md: never steady or random loss).
//!
//!   cargo test --release --test min_tu -- --test-threads 1

use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::collections::VecDeque;
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Encrypted ACK datagram (6 + 152 + 16) + 1.
const MIN_TU: u64 = 175;
const STARTUP_TU: u32 = 1204;
const PROMPT_TU: u32 = 1452;

/// A new connection starts at the minimum TU, tries 1204 first and 1452 next, ends at a
/// normal TU on a 1500-byte path and delivers a small and a 1 MiB message.
#[test]
fn starts_at_the_minimum_then_tries_1204_then_1452() {
    let cfg = RelayCfg { rate_bps: 0.0, delay_ns: 20_000_000, queue_bytes: 0 };
    let mut pair = Pair::new(cfg, 1500, 4 << 20);
    pair.wait_connected();
    let tu_at_connect = pair.tx_stats().udp_payload_tu;
    let small = message(1000, 1);
    let large = message(1 << 20, 2);
    pair.send(small.clone());
    assert_eq!(pair.recv_data(Duration::from_secs(20)), small);
    pair.send(large.clone());
    assert_eq!(pair.recv_data(Duration::from_secs(30)), large);
    std::thread::sleep(Duration::from_millis(300));
    let tu_end = pair.tx_stats().udp_payload_tu;
    let out = pair.finish();
    let sizes: Vec<u32> = out.fwd.iter().map(|r| r.1).collect();
    let first_big = sizes.iter().position(|&s| s >= STARTUP_TU);
    let first_prompt = sizes.iter().position(|&s| s > STARTUP_TU);
    eprintln!(
        "tu at connect {tu_at_connect}, at end {tu_end}; first sizes {:?}",
        &sizes[..sizes.len().min(24)]
    );
    assert_eq!(tu_at_connect, MIN_TU, "a new connection starts at the minimum TU");
    let (b, p) = (first_big.expect("no 1204 trial"), first_prompt.expect("no 1452 step"));
    assert_eq!(sizes[b], STARTUP_TU, "the first trial is 1204");
    assert_eq!(sizes[p], PROMPT_TU, "the next step is 1452");
    assert!(b < p);
    assert!(tu_end >= PROMPT_TU as u64 && tu_end <= 1452, "tu {tu_end}");
}

/// Data direction (sender -> receiver): three pockets of 40 datagrams, far apart (the
/// messages below take about 2,900 datagrams at TU 175), each datagram inside one dropped
/// with probability 0.3; no loss outside them.
const DATA_POCKETS: [(u64, u64); 3] = [(300, 40), (1200, 40), (2100, 40)];
const DATA_Q: f64 = 0.3;
/// ACK direction (receiver -> sender): one pocket of 20 ACKs, each dropped with probability 0.5.
const ACK_POCKETS: [(u64, u64); 1] = [(100, 20)];
const ACK_Q: f64 = 0.5;

/// Connects over `cfg`, reaches a normal TU, then shrinks the path so that only minimum-size
/// datagrams pass and waits until the sender is lowered to the minimum TU. Returns the pair
/// with nothing pending and how long the lowering took.
fn lowered_to_the_minimum(cfg: RelayCfg) -> (Pair, Duration) {
    let mut pair = Pair::new(cfg, 1500, 4 << 20);
    pair.wait_connected();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut i = 0;
    while pair.tx_stats().udp_payload_tu < PROMPT_TU as u64 {
        assert!(Instant::now() < deadline, "never reached a normal TU");
        let m = message(16 << 10, i);
        pair.send(m.clone());
        assert_eq!(pair.recv_data(Duration::from_secs(10)), m);
        i += 1;
    }
    // Only datagrams of at most MIN_TU bytes of payload pass from now on.
    let relay = pair.relay.as_ref().unwrap();
    relay.mtu.store(MIN_TU as usize + WIRE_OVERHEAD, Ordering::Relaxed);
    let shrunk = Instant::now();
    pair.send(message(16 << 10, 1000));
    let deadline = Instant::now() + Duration::from_secs(60);
    while pair.tx_stats().udp_payload_tu != MIN_TU {
        assert!(Instant::now() < deadline, "never lowered to the minimum TU");
        std::thread::sleep(Duration::from_millis(20));
    }
    let lowered = shrunk.elapsed();
    eprintln!("lowered to the minimum after {lowered:?}");
    // The message sent across the shrink was encoded at the old TU and may be lost
    // (messages are unreliable); discard whatever arrived.
    std::thread::sleep(Duration::from_millis(500));
    while pair.rx.try_recv().is_some() {}
    (pair, lowered)
}

/// A connection at a normal TU whose path shrinks so that only minimum-size datagrams
/// pass is lowered to the minimum TU, and then delivers multi-symbol messages through
/// loss pockets with FEC repairs: DATA_POCKETS on the data direction and ACK_POCKETS on
/// the ACKs, lossless outside them.
#[test]
fn lowers_to_the_minimum_and_delivers_with_repairs() {
    let cfg = RelayCfg { rate_bps: 0.0, delay_ns: 5_000_000, queue_bytes: 0 };
    let (mut pair, lowered) = lowered_to_the_minimum(cfg);
    *pair.relay.as_ref().unwrap().loss.lock().unwrap() =
        Loss::new(Pockets::new(&DATA_POCKETS, DATA_Q, 1), Pockets::new(&ACK_POCKETS, ACK_Q, 2)).start();
    let s0 = pair.tx_stats();
    for (n, len) in [3300usize, 3300, 64 << 10, 64 << 10, 200 << 10].into_iter().enumerate() {
        let m = message(len, 2000 + n as u64);
        pair.send(m.clone());
        assert_eq!(pair.recv_data(Duration::from_secs(60)), m, "len {len} at the minimum TU");
        eprintln!("delivered {len} at the minimum TU");
    }
    let s1 = pair.tx_stats();
    let loss = std::mem::take(&mut *pair.relay.as_ref().unwrap().loss.lock().unwrap());
    let out = pair.finish();
    loss.check();
    let repairs = (s1.budget_base.repairs_emitted - s0.budget_base.repairs_emitted)
        + (s1.event_repair.repairs_emitted - s0.event_repair.repairs_emitted);
    let lost = out.fwd.iter().filter(|r| r.2 == 3).count();
    eprintln!(
        "lowered after {lowered:?}; tu {}; repairs {repairs}; pocket drops {lost}",
        s1.udp_payload_tu
    );
    assert_eq!(s1.udp_payload_tu, MIN_TU);
    assert!(repairs > 0, "no FEC repairs at the minimum TU");
    assert!(lost > 0);
    assert!(out.fwd.iter().any(|r| r.2 == 0 && r.1 as u64 == MIN_TU));
}

/// Bottleneck: BOTTLENECK_BPS with a drop-tail queue of BOTTLENECK_QUEUE bytes (25 ms), 5 ms
/// delay each way, and no scheduled loss. Loss happens only when the queue is full: when STP
/// probes above capacity, or during the cross-traffic bursts, when another flow probes and
/// fills the queue (CROSS_BURSTS: 60 ms each, at the bottleneck rate, 1250-byte datagrams).
const BOTTLENECK_BPS: f64 = 4e6;
const BOTTLENECK_QUEUE: usize = 12_500;
const CROSS_BURSTS: [(u64, u64); 3] =
    [(1_000_000_000, 60_000_000), (3_000_000_000, 60_000_000), (6_000_000_000, 60_000_000)];

/// The minimum-TU connection of `lowers_to_the_minimum_and_delivers_with_repairs` on a
/// bottleneck instead of scheduled pockets: delivers through queue drops caused by its own
/// probing and by the cross-traffic bursts.
#[test]
fn lowers_to_the_minimum_and_delivers_through_a_bottleneck() {
    let cfg = RelayCfg { rate_bps: BOTTLENECK_BPS, delay_ns: 5_000_000, queue_bytes: BOTTLENECK_QUEUE };
    let (mut pair, _) = lowered_to_the_minimum(cfg);
    *pair.relay.as_ref().unwrap().loss.lock().unwrap() =
        Loss::default().with_cross(&CROSS_BURSTS, BOTTLENECK_BPS).start();
    for (n, len) in [20_000usize, 64 << 10, 200 << 10, 1 << 20, 1 << 20].into_iter().enumerate() {
        let m = message(len, 3000 + n as u64);
        pair.send(m.clone());
        assert_eq!(pair.recv_data(Duration::from_secs(60)), m, "len {len} at the minimum TU");
    }
    let s1 = pair.tx_stats();
    let l = std::mem::take(&mut *pair.relay.as_ref().unwrap().loss.lock().unwrap());
    pair.finish();
    assert_eq!(s1.udp_payload_tu, MIN_TU);
    assert!(l.dropped.iter().all(|d| d.is_empty()), "scheduled loss in a bottleneck test");
    let last = CROSS_BURSTS.last().unwrap();
    assert!(l.cross_next >= l.t0 + last.0 + last.1, "the run ended before the last cross-traffic burst");
    assert!(l.cross_queue_drops > 0, "cross traffic never filled the queue");
    // A queue drop of ours inside a burst, or while the queue it filled drains, is a pocket caused by the other flow.
    let drain = (BOTTLENECK_QUEUE as f64 * 8e9 / BOTTLENECK_BPS) as u64;
    let near = |t: u64| CROSS_BURSTS.iter().any(|&(s, n)| (l.t0 + s..l.t0 + s + n + drain).contains(&t));
    let (cross, own) = l.queue_drops.iter().fold((0, 0), |(c, o), &t| if near(t) { (c + 1, o) } else { (c, o + 1) });
    eprintln!(
        "bottleneck drops in cross-traffic pockets {cross}, from our own probing {own}; cross-traffic {} sent {} dropped",
        l.cross_sent, l.cross_queue_drops
    );
    assert!(cross > 0, "the cross-traffic bursts dropped none of ours");
    assert!(own > 0, "probing never reached the bottleneck");
}

const WIRE_OVERHEAD: usize = 48;

static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
fn now_ns() -> u64 {
    EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

// ------------------------------------------------------------------ relay
struct RelayCfg {
    rate_bps: f64,
    delay_ns: u64,
    queue_bytes: usize,
}
#[derive(Default)]
struct RelayOut {
    /// Forward (sender->receiver) datagrams offered: (time, UDP payload length, fate)
    /// with fate 0 forwarded, 1 queue drop, 2 over MTU, 3 pocket drop.
    fwd: Vec<(u64, u32, u8)>,
    /// Reverse datagrams: (time, UDP payload length).
    rev: Vec<(u64, u32)>,
}
/// Loss pockets for one direction (PROTOCOL.md: never steady or random loss). The path is lossless except inside
/// a few short pockets, as when a flow probes above a bottleneck's capacity: `at` lists each pocket as (first
/// datagram index, length), indices counted in that direction from 0 when the schedule is set. Inside a pocket
/// each datagram is dropped independently with probability `q`, drawn from a seeded xorshift that advances only
/// inside pockets. Outside every pocket nothing is dropped.
#[derive(Clone, Default, Debug)]
struct Pockets {
    at: Vec<(u64, u64)>,
    q: f64,
    rng: u64,
}
impl Pockets {
    fn new(at: &[(u64, u64)], q: f64, seed: u64) -> Self {
        Pockets { at: at.to_vec(), q, rng: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1 }
    }
    /// The pocket holding datagram `i`, if any.
    fn pocket(&self, i: u64) -> Option<usize> {
        self.at.iter().position(|&(s, n)| (s..s + n).contains(&i))
    }
    fn drops(&mut self, i: u64) -> bool {
        if self.pocket(i).is_none() {
            return false;
        }
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        ((self.rng >> 11) as f64 / (1u64 << 53) as f64) < self.q
    }
}
/// Cross-traffic datagram size on the bottleneck.
const CROSS_LEN: usize = 1250;
/// The loss phase: pockets per direction ([sender -> receiver, receiver -> sender]), optional cross traffic through
/// the bottleneck, and what the relay saw since it was set.
#[derive(Default, Debug)]
struct Loss {
    pockets: [Pockets; 2],
    seen: [u64; 2],
    /// (index, UDP payload length) of every pocket drop, per direction.
    dropped: [Vec<(u64, u32)>; 2],
    /// Another flow through the bottleneck: bursts (start, length) in ns after the phase starts, at `cross_bps`.
    cross: Vec<(u64, u64)>,
    cross_bps: f64,
    /// Phase start and the next cross-traffic datagram (relay clock, ns).
    t0: u64,
    cross_next: u64,
    cross_sent: u64,
    cross_queue_drops: u64,
    /// Relay time of every forward STP datagram dropped at the full bottleneck queue.
    queue_drops: Vec<u64>,
}
impl Loss {
    fn new(data: Pockets, ack: Pockets) -> Self {
        Loss { pockets: [data, ack], ..Default::default() }
    }
    fn with_cross(mut self, bursts: &[(u64, u64)], bps: f64) -> Self {
        (self.cross, self.cross_bps) = (bursts.to_vec(), bps);
        self
    }
    /// Starts the phase on the relay clock.
    fn start(mut self) -> Self {
        self.t0 = now_ns();
        self
    }
    /// Counts datagram `dir` and says whether a pocket drops it.
    fn drops(&mut self, dir: usize, len: usize) -> bool {
        let i = self.seen[dir];
        self.seen[dir] += 1;
        let d = self.pockets[dir].drops(i);
        if d {
            self.dropped[dir].push((i, len as u32));
        }
        d
    }
    /// Whether a cross-traffic datagram is due at relay time `t` (and takes it).
    fn cross_due(&mut self, t: u64) -> bool {
        if self.cross_bps <= 0.0 {
            return false;
        }
        let gap = (CROSS_LEN as f64 * 8e9 / self.cross_bps) as u64;
        for &(s, n) in &self.cross {
            if self.cross_next >= self.t0 + s + n {
                continue;
            }
            self.cross_next = self.cross_next.max(self.t0 + s);
            if self.cross_next > t {
                return false;
            }
            self.cross_next += gap;
            return true;
        }
        false
    }
    /// Every pocket drop was inside a pocket, every pocket was passed in full, and each dropped something.
    fn check(&self) {
        for d in 0..2 {
            let p = &self.pockets[d];
            let mut per = vec![0u64; p.at.len()];
            for &(i, _) in &self.dropped[d] {
                per[p.pocket(i).unwrap_or_else(|| panic!("direction {d}: drop at {i} outside every pocket"))] += 1;
            }
            for (k, &(s, n)) in p.at.iter().enumerate() {
                assert!(self.seen[d] >= s + n, "direction {d}: pocket {k} at {s}+{n} not reached ({} seen)", self.seen[d]);
                assert!(per[k] > 0, "direction {d}: pocket {k} dropped nothing");
            }
            eprintln!("direction {d}: {} datagrams, drops per pocket {per:?}", self.seen[d]);
        }
    }
}
struct Relay {
    stop: Arc<AtomicBool>,
    mtu: Arc<AtomicUsize>,
    loss: Arc<Mutex<Loss>>,
    join: Option<std::thread::JoinHandle<RelayOut>>,
    port: u16,
}
impl Relay {
    fn start(cfg: RelayCfg, mtu: usize, sender: SocketAddr, receiver: SocketAddr) -> Self {
        let sock = UdpSocket::bind("[::1]:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let mtu = Arc::new(AtomicUsize::new(mtu));
        let loss = Arc::new(Mutex::new(Loss::default()));
        let (st, m, l) = (stop.clone(), mtu.clone(), loss.clone());
        let join = std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || relay_loop(cfg, sock, sender, receiver, st, m, l))
            .unwrap();
        Relay { stop, mtu, loss, join: Some(join), port }
    }
    fn finish(mut self) -> RelayOut {
        self.stop.store(true, Ordering::Release);
        self.join.take().unwrap().join().unwrap()
    }
}
fn relay_loop(
    cfg: RelayCfg,
    sock: UdpSocket,
    sender: SocketAddr,
    receiver: SocketAddr,
    stop: Arc<AtomicBool>,
    mtu: Arc<AtomicUsize>,
    loss: Arc<Mutex<Loss>>,
) -> RelayOut {
    let ns_per_byte = if cfg.rate_bps > 0.0 { 8e9 / cfg.rate_bps } else { 0.0 };
    let mut buf = vec![0u8; 65536];
    let mut inq: VecDeque<(u64, usize)> = VecDeque::new();
    let mut backlog = 0usize;
    let mut link_free = 0u64;
    let mut fwd: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let mut rev: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let mut out = RelayOut::default();
    let mut idle = 0u32;
    while !stop.load(Ordering::Relaxed) {
        let t = now_ns();
        while inq.front().is_some_and(|p| p.0 <= t) {
            backlog -= inq.pop_front().unwrap().1;
        }
        if cfg.rate_bps > 0.0 {
            // Cross traffic: virtual datagrams of another flow share the bottleneck queue and link.
            let mut l = loss.lock().unwrap();
            while l.cross_due(t) {
                if backlog + CROSS_LEN > cfg.queue_bytes {
                    l.cross_queue_drops += 1;
                } else {
                    link_free = link_free.max(t) + (CROSS_LEN as f64 * ns_per_byte) as u64;
                    backlog += CROSS_LEN;
                    inq.push_back((link_free, CROSS_LEN));
                    l.cross_sent += 1;
                }
            }
        }
        let mut got = false;
        loop {
            match sock.recv_from(&mut buf) {
                Ok((len, src)) => {
                    got = true;
                    let wire = len + WIRE_OVERHEAD;
                    if src == sender {
                        let fate = if wire > mtu.load(Ordering::Relaxed) {
                            2
                        } else {
                            let mut l = loss.lock().unwrap();
                            if l.drops(0, len) {
                                3
                            } else if cfg.rate_bps > 0.0 && backlog + wire > cfg.queue_bytes {
                                l.queue_drops.push(t);
                                1
                            } else {
                                0
                            }
                        };
                        out.fwd.push((t, len as u32, fate));
                        if fate != 0 {
                            continue;
                        }
                        let fin = if cfg.rate_bps > 0.0 {
                            let start = link_free.max(t);
                            let fin = start + (wire as f64 * ns_per_byte) as u64;
                            link_free = fin;
                            backlog += wire;
                            inq.push_back((fin, wire));
                            fin
                        } else {
                            t
                        };
                        fwd.push_back((fin + cfg.delay_ns, buf[..len].to_vec()));
                    } else if src == receiver {
                        if wire > mtu.load(Ordering::Relaxed) || loss.lock().unwrap().drops(1, len) {
                            continue;
                        }
                        out.rev.push((t, len as u32));
                        rev.push_back((t + cfg.delay_ns, buf[..len].to_vec()));
                    }
                }
                Err(_) => break,
            }
        }
        let t = now_ns();
        while fwd.front().is_some_and(|p| p.0 <= t) {
            let (_, d) = fwd.pop_front().unwrap();
            let _ = sock.send_to(&d, receiver);
        }
        while rev.front().is_some_and(|p| p.0 <= t) {
            let (_, d) = rev.pop_front().unwrap();
            let _ = sock.send_to(&d, sender);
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
    out
}
// ------------------------------------------------------------------ pumps
fn free_port() -> u16 {
    UdpSocket::bind("[::1]:0").unwrap().local_addr().unwrap().port()
}
fn make_pump(port: u16, max_message: usize) -> (Pump, LockfreeEndpoint, IdentityKeyPair) {
    let key =
        new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap();
    let (pump, mut ep) = new_pump_with_options(
        port,
        None,
        (1_000_000, 64 << 20, 64 << 20),
        max_message,
        NetworkThreadOptions {
            rings: RingConfig { send: 1024, control: 256, receive: 4096 },
            ..Default::default()
        },
    );
    assert!(ep.try_listen(&key));
    (pump, ep, key)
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
    tx_worker: Option<Worker>,
    rx_worker: Option<Worker>,
    relay: Option<Relay>,
    peer: ConnectionKey,
}
impl Pair {
    fn new(cfg: RelayCfg, mtu: usize, max_message: usize) -> Self {
        let (tx_port, rx_port) = (free_port(), free_port());
        let sender = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), tx_port);
        let receiver = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rx_port);
        let (rx_pump, rx, rx_key) = make_pump(rx_port, max_message);
        let rx_worker = Worker::start(rx_pump, "rx-pump");
        let relay = Relay::start(cfg, mtu, sender, receiver);
        let (tx_pump, mut tx, tx_key) = make_pump(tx_port, max_message);
        let tx_worker = Worker::start(tx_pump, "tx-pump");
        let address = STPAddress::from(Ipv6Addr::LOCALHOST, relay.port, &rx_key);
        let peer = address.connection_key();
        assert!(tx.try_connect(&tx_key, address));
        Pair {
            tx,
            rx,
            tx_worker: Some(tx_worker),
            rx_worker: Some(rx_worker),
            relay: Some(relay),
            peer,
        }
    }
    fn wait_connected(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            while let Some(ev) = self.tx.try_recv() {
                match ev {
                    Event::Connected { .. } => return,
                    Event::ConnectFailed { .. } => panic!("connect failed"),
                    _ => {}
                }
            }
            assert!(Instant::now() < deadline, "connect timeout");
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    fn send(&mut self, data: Vec<u8>) {
        let mut m = data;
        let deadline = Instant::now() + Duration::from_secs(60);
        while !self.tx.try_send(self.peer, 0, Dscp::BestEffort, &mut m) {
            assert!(Instant::now() < deadline, "send admission timeout");
            self.drain_tx();
            std::thread::sleep(Duration::from_micros(100));
        }
    }
    fn drain_tx(&mut self) {
        while let Some(ev) = self.tx.try_recv() {
            if let Event::Disconnected { .. } = ev {
                panic!("sender disconnected");
            }
        }
    }
    fn recv_data(&mut self, timeout: Duration) -> Vec<u8> {
        let deadline = Instant::now() + timeout;
        loop {
            while let Some(ev) = self.rx.try_recv() {
                if let Event::Message { data, .. } = ev {
                    return data;
                }
            }
            self.drain_tx();
            assert!(Instant::now() < deadline, "receive timeout");
            std::thread::sleep(Duration::from_micros(50));
        }
    }
    fn stats_of(ep: &LockfreeEndpoint) -> ConnectionStats {
        ep.request_protocol_stats();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(p) = ep.try_protocol_stats() {
                if let Some((_, s)) = p.connection_stats.iter().next() {
                    return s.clone();
                }
                ep.request_protocol_stats();
            }
            assert!(Instant::now() < deadline, "stats timeout");
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    fn tx_stats(&self) -> ConnectionStats {
        Self::stats_of(&self.tx)
    }
    fn finish(mut self) -> RelayOut {
        drop(self.tx_worker.take());
        drop(self.rx_worker.take());
        self.relay.take().unwrap().finish()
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

/// At TU 175 a receiver ACKs every 50 packets or 10 ms, so below about 5000 packets/s
/// its ACKs are timer-driven, one feedback page per ACK in round-robin. Crossing a
/// 960-packet page while the old page still repeated reported the new page only every
/// other ACK: those packets waited about 20 ms, past the sender's loss timeout (about
/// SRTT + 1 ms with SRTT the 10 ms ACK delay), and were judged lost, then acknowledged.
/// The spurious loss events cut the rate and a 3 MB message at 175 bytes crawled. Drive
/// the receiver with 3 MB of 175-byte packets at 1600 packets/s, ACK whenever due, and
/// check that every packet is in the first ACK due after its arrival.
#[test]
fn min_tu_receipts_wait_at_most_one_ack_delay() {
    use shielded_transport_pigeon::ack::AckReceiver;
    let packets = 3_000_000 / 116 + 1000;
    let gap = 625_000u64;
    let mut r = AckReceiver::default();
    let mut arrived = vec![0u64; packets as usize];
    let mut reported = vec![false; packets as usize];
    let mut now: u64;
    let (mut timer, mut next, mut low, mut acks, mut worst) = (u64::MAX, 0u64, 0u64, 0u64, 0u64);
    while low < packets {
        let arrival = 1_000_000_000 + next * gap;
        if next < packets && arrival <= timer {
            now = arrival;
            arrived[next as usize] = now;
            assert!(r.receive_with_rtt(next, now, false, &mut timer, 100, MIN_TU as usize));
            next += 1;
            continue;
        }
        assert_ne!(timer, u64::MAX);
        now = timer + 1;
        let a = r.ack(now);
        for seq in low..next {
            if !reported[seq as usize] && (seq == a.sample_seq || a.contains(seq)) {
                reported[seq as usize] = true;
                worst = worst.max(now - arrived[seq as usize]);
            }
        }
        while low < next && reported[low as usize] {
            low += 1;
        }
        r.sent(now);
        timer = r.feedback_deadline(now);
        acks += 1;
        assert!(acks < 100_000);
    }
    eprintln!("{packets} packets at 175 B, {acks} ACKs, worst receipt wait {} us", worst / 1000);
    assert!(worst <= 10_000_000 + gap + 2, "worst receipt wait {worst} ns");
}
