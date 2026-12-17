//! PQ (pqIK3, Wirehair V3) end to end at TU 175, 512 and 1280 (copy of min_tu.rs with PQ keys): two pumps on ::1 with a
//! userspace relay between them that can clamp the path MTU and drops datagrams on a deterministic schedule
//! (`Burst`; PROTOCOL.md: never random loss).
//!
//!   cargo test --release --test pq_min_tu -- --test-threads 1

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

/// Data direction (sender -> receiver): from datagram 100 after the loss phase starts, every 400 datagrams an
/// outage of 12 consecutive datagrams, then every 7th of the next 84 dropped; 24 of every 400 (6%). At TU 175 a
/// symbol is a train of 5 pieces and at TU 512 of 2: a 12-datagram outage contains at least one whole train
/// (so a first piece) and cuts the trains on either side (lost tails, continuations whose first piece is gone);
/// 7 is coprime to both piece counts, so the every-7th window hits every piece position in turn.
const DATA_LOSS: Burst = Burst { start: 100, period: 400, outage: 12, window: 84, every: 7 };
/// ACK direction (receiver -> sender): from datagram 50, 4 consecutive datagrams of every 200.
const ACK_LOSS: Burst = Burst { start: 50, period: 200, outage: 4, window: 0, every: 0 };

/// Lowers a connected PQ pair to `tu` bytes of UDP payload, then delivers messages through `data`/`ack` scheduled
/// loss. Below TU 627 every PQ symbol goes out as a piece train.
fn at_tu(tu: u64, data: Burst, ack: Burst, sizes: &[usize]) {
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
    let relay = pair.relay.as_ref().unwrap();
    relay.mtu.store(tu as usize + WIRE_OVERHEAD, Ordering::Relaxed);
    pair.send(message(16 << 10, 1000));
    let deadline = Instant::now() + Duration::from_secs(60);
    while pair.tx_stats().udp_payload_tu > tu {
        assert!(Instant::now() < deadline, "never lowered to TU {tu}");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(500));
    while pair.rx.try_recv().is_some() {}
    let reached = pair.tx_stats().udp_payload_tu;
    eprintln!("tu {tu}: lowered to {reached}");
    *pair.relay.as_ref().unwrap().loss.lock().unwrap() = Loss::new(data, ack);
    let s0 = pair.tx_stats();
    for (n, &len) in sizes.iter().enumerate() {
        let m = message(len, 2000 + n as u64);
        pair.send(m.clone());
        // Generous: at TU 175 each 576-byte symbol costs five datagrams.
        let timeout = Duration::from_secs(60).max(Duration::from_secs_f64(len as f64 / 12_000.0));
        assert_eq!(pair.recv_data(timeout), m, "len {len} at TU {tu}");
    }
    let s1 = pair.tx_stats();
    let loss = std::mem::take(&mut *pair.relay.as_ref().unwrap().loss.lock().unwrap());
    pair.finish();
    eprintln!(
        "tu {tu}: datagrams {:?} (data, ack), scheduled drops {:?}, piece trains {} (abandoned {}; {} since connect), repairs {}",
        loss.seen,
        loss.dropped,
        s1.pq_piece_trains - s0.pq_piece_trains,
        s1.pq_piece_trains_abandoned - s0.pq_piece_trains_abandoned,
        s1.pq_piece_trains,
        (s1.budget_base.repairs_emitted - s0.budget_base.repairs_emitted)
            + (s1.event_repair.repairs_emitted - s0.event_repair.repairs_emitted),
    );
    for d in 0..2 {
        let expect = (0..loss.seen[d]).filter(|&i| loss.burst[d].drops(i)).count() as u64;
        assert_eq!(loss.dropped[d], expect, "direction {d}: {loss:?}");
    }
    assert!(loss.burst[0].period == 0 || loss.dropped[0] > 0, "the data schedule dropped nothing: {loss:?}");
    if tu < 627 && sizes.iter().any(|&l| l > 576) {
        assert!(s1.pq_piece_trains > s0.pq_piece_trains, "no piece trains below TU 627");
    } else if tu >= 627 {
        // (A connection starts at the minimum TU, so trains before the TU rose are expected.)
        assert_eq!(s1.pq_piece_trains, s0.pq_piece_trains, "piece trains at TU {tu}");
    }
}
const SIZES: [usize; 6] = [1000, 3300, 20_000, 64 << 10, 200 << 10, 3 << 20];
#[test]
fn pq_tu_175() {
    at_tu(MIN_TU, DATA_LOSS, ACK_LOSS, &SIZES);
}
#[test]
fn pq_tu_512() {
    at_tu(512, DATA_LOSS, ACK_LOSS, &SIZES);
}
#[test]
fn pq_tu_1280() {
    at_tu(1280, DATA_LOSS, ACK_LOSS, &SIZES);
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
    /// with fate 0 forwarded, 1 queue drop, 2 over MTU, 3 scheduled drop.
    fwd: Vec<(u64, u32, u8)>,
    /// Reverse datagrams: (time, UDP payload length).
    rev: Vec<(u64, u32)>,
}
/// A deterministic drop schedule for one direction, a pure function of the datagram's index in that direction
/// (counted from 0 when the schedule is set). Shaped like large-scale bursty loss: indices before `start` pass;
/// from `start` the pattern repeats every `period` datagrams: an outage of `outage` consecutive datagrams, then
/// a window of `window` datagrams in which every `every`-th is dropped, then clean until the next period.
#[derive(Clone, Copy, Default, Debug)]
struct Burst {
    start: u64,
    period: u64,
    outage: u64,
    window: u64,
    every: u64,
}
impl Burst {
    fn drops(&self, i: u64) -> bool {
        if self.period == 0 || i < self.start {
            return false;
        }
        let j = (i - self.start) % self.period;
        j < self.outage || (self.every != 0 && j < self.outage + self.window && (j - self.outage) % self.every == self.every - 1)
    }
}
/// Drop schedule per direction ([sender -> receiver, receiver -> sender]) and what the relay saw since it was set.
#[derive(Default, Debug)]
struct Loss {
    burst: [Burst; 2],
    seen: [u64; 2],
    dropped: [u64; 2],
}
impl Loss {
    fn new(data: Burst, ack: Burst) -> Self {
        Loss { burst: [data, ack], ..Default::default() }
    }
    /// Counts datagram `dir` and says whether the schedule drops it.
    fn drops(&mut self, dir: usize) -> bool {
        let i = self.seen[dir];
        self.seen[dir] += 1;
        let d = self.burst[dir].drops(i);
        self.dropped[dir] += d as u64;
        d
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
                            if loss.lock().unwrap().drops(0) {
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
                        if wire > mtu.load(Ordering::Relaxed) || loss.lock().unwrap().drops(1) {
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
        new_keypair_from_connect_magic1(CONNECT_MAGIC1_PQ3).unwrap();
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
