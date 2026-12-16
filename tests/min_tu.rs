//! End to end at the minimum TU (175 bytes of UDP payload): two pumps on ::1 with a
//! userspace relay between them that can clamp the path MTU and drop datagrams.
//!
//!   cargo test --release --test min_tu -- --test-threads 1

use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::collections::VecDeque;
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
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

/// A connection at a normal TU whose path shrinks so that only minimum-size datagrams
/// pass is lowered to the minimum TU, and then delivers multi-symbol messages through
/// random loss with FEC repairs.
#[test]
fn lowers_to_the_minimum_and_delivers_with_repairs() {
    let cfg = RelayCfg { rate_bps: 0.0, delay_ns: 5_000_000, queue_bytes: 0 };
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
    pair.relay.as_ref().unwrap().loss_ppm.store(50_000, Ordering::Relaxed);
    let s0 = pair.tx_stats();
    for (n, len) in [3300usize, 3300, 64 << 10, 64 << 10, 200 << 10].into_iter().enumerate() {
        let m = message(len, 2000 + n as u64);
        pair.send(m.clone());
        assert_eq!(pair.recv_data(Duration::from_secs(60)), m, "len {len} at the minimum TU");
        eprintln!("delivered {len} at the minimum TU");
    }
    let s1 = pair.tx_stats();
    let out = pair.finish();
    let repairs = (s1.budget_base.repairs_emitted - s0.budget_base.repairs_emitted)
        + (s1.event_repair.repairs_emitted - s0.event_repair.repairs_emitted);
    let lost = out.fwd.iter().filter(|r| r.2 == 3).count();
    eprintln!(
        "lowered after {lowered:?}; tu {}; repairs {repairs}; randomly dropped {lost}",
        s1.udp_payload_tu
    );
    assert_eq!(s1.udp_payload_tu, MIN_TU);
    assert!(repairs > 0, "no FEC repairs at the minimum TU");
    assert!(lost > 0);
    assert!(out.fwd.iter().any(|r| r.2 == 0 && r.1 as u64 == MIN_TU));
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
    /// with fate 0 forwarded, 1 queue drop, 2 over MTU, 3 random loss.
    fwd: Vec<(u64, u32, u8)>,
    /// Reverse datagrams: (time, UDP payload length).
    rev: Vec<(u64, u32)>,
}
struct Relay {
    stop: Arc<AtomicBool>,
    mtu: Arc<AtomicUsize>,
    loss_ppm: Arc<AtomicU64>,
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
        let loss_ppm = Arc::new(AtomicU64::new(0));
        let (st, m, l) = (stop.clone(), mtu.clone(), loss_ppm.clone());
        let join = std::thread::Builder::new()
            .name("relay".into())
            .spawn(move || relay_loop(cfg, sock, sender, receiver, st, m, l))
            .unwrap();
        Relay { stop, mtu, loss_ppm, join: Some(join), port }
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
    loss_ppm: Arc<AtomicU64>,
) -> RelayOut {
    let ns_per_byte = if cfg.rate_bps > 0.0 { 8e9 / cfg.rate_bps } else { 0.0 };
    let mut buf = vec![0u8; 65536];
    let mut inq: VecDeque<(u64, usize)> = VecDeque::new();
    let mut backlog = 0usize;
    let mut link_free = 0u64;
    let mut fwd: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let mut rev: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
    let mut out = RelayOut::default();
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut idle = 0u32;
    while !stop.load(Ordering::Relaxed) {
        let t = now_ns();
        while inq.front().is_some_and(|p| p.0 <= t) {
            backlog -= inq.pop_front().unwrap().1;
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
                            rng ^= rng << 13;
                            rng ^= rng >> 7;
                            rng ^= rng << 17;
                            if rng % 1_000_000 < loss_ppm.load(Ordering::Relaxed) {
                                3
                            } else if cfg.rate_bps > 0.0 && backlog + wire > cfg.queue_bytes {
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
                        if wire > mtu.load(Ordering::Relaxed) {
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
