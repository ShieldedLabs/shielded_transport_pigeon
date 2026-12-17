//! PQ (pqIK3, Wirehair V3) end to end at TU 175, 512 and 1280 (copy of min_tu.rs with PQ keys): two pumps on ::1 with a
//! userspace relay between them that can clamp the path MTU. Loss comes only in short pockets (PROTOCOL.md: never
//! steady or random loss): explicit `Pockets` on an otherwise lossless path, or a bottleneck (rate limit and
//! drop-tail queue) that drops only when STP, or a cross-traffic burst, probes above its capacity.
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

/// Data direction (sender -> receiver): three pockets of 40 datagrams, far apart, each datagram inside one dropped
/// with probability 0.3; no loss outside them. At TU 175 a symbol is a train of 5 pieces and at TU 512 of 2, so a
/// pocket cuts trains (first, middle and last pieces); `at_tu` checks that pocket drops hit full-TU datagrams.
const DATA_POCKETS: [(u64, u64); 3] = [(300, 40), (1500, 40), (2700, 40)];
const DATA_Q: f64 = 0.3;
/// ACK direction (receiver -> sender): one pocket of 20 ACKs, each dropped with probability 0.5.
const ACK_POCKETS: [(u64, u64); 1] = [(100, 20)];
const ACK_Q: f64 = 0.5;

fn pockets(seed: u64) -> Loss {
    Loss::new(Pockets::new(&DATA_POCKETS, DATA_Q, seed), Pockets::new(&ACK_POCKETS, ACK_Q, seed + 1))
}

/// How far below the target TU the TU may sit when the loss phase starts.
const TU_SLACK: u64 = 8;

/// Lowers a connected PQ pair to `tu` bytes of UDP payload on a path without a bottleneck, then delivers messages
/// while `loss` is set on the relay and `cfg`'s bottleneck (if any) is switched on. Below TU 627 every PQ symbol goes
/// out as a piece train. Returns the relay's record of the loss phase.
fn at_tu(tu: u64, cfg: RelayCfg, loss: Loss, sizes: &[usize]) -> Loss {
    // The bottleneck starts with the loss phase: congestion during the lowering would push the TU below `tu`.
    let bottleneck = (cfg.rate_bps, cfg.queue_bytes);
    let mut pair = Pair::new(RelayCfg { rate_bps: 0.0, queue_bytes: 0, ..cfg }, 1500, 4 << 20);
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
    let lowered = pair.tx_stats().udp_payload_tu;
    // The lowering can undershoot (to 175 from 512); upward TU probing on the lossless path climbs back to the
    // clamp. Keep traffic flowing until the TU is within TU_SLACK bytes of `tu`, so the loss phase runs at `tu`.
    // The message sent across the shrink was encoded at the old TU and may be lost; discard whatever arrived.
    std::thread::sleep(Duration::from_millis(500));
    while pair.rx.try_recv().is_some() {}
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut i = 1001;
    while pair.tx_stats().udp_payload_tu + TU_SLACK < tu {
        assert!(Instant::now() < deadline, "TU {} never climbed back to about {tu}", pair.tx_stats().udp_payload_tu);
        let m = message(16 << 10, i);
        pair.send(m.clone());
        assert_eq!(pair.recv_data(Duration::from_secs(10)), m);
        i += 1;
    }
    let reached = pair.tx_stats().udp_payload_tu;
    eprintln!("tu {tu}: lowered to {lowered}, at the loss start {reached}");
    assert!(reached <= tu && reached + TU_SLACK >= tu, "TU {reached}, not about {tu}, at the loss start");
    *pair.relay.as_ref().unwrap().loss.lock().unwrap() = loss.with_bottleneck(bottleneck.0, bottleneck.1).start();
    let s0 = pair.tx_stats();
    for (n, &len) in sizes.iter().enumerate() {
        let m = message(len, 2000 + n as u64);
        pair.send(m.clone());
        // Generous: at TU 175 each 576-byte symbol costs five datagrams.
        let timeout = Duration::from_secs(60).max(Duration::from_secs_f64(len as f64 / 12_000.0));
        assert_eq!(pair.recv_data(timeout), m, "len {len} at TU {tu}");
    }
    let s1 = pair.tx_stats();
    eprintln!("tu {tu}: TU at the end {}", s1.udp_payload_tu);
    let loss = std::mem::take(&mut *pair.relay.as_ref().unwrap().loss.lock().unwrap());
    pair.finish();
    eprintln!(
        "tu {tu}: datagrams {:?} (data, ack), pocket drops {:?}, bottleneck drops {}, cross-traffic {} sent {} dropped, \
         piece trains {} (abandoned {})",
        loss.seen,
        [loss.dropped[0].len(), loss.dropped[1].len()],
        loss.queue_drops.len(),
        loss.cross_sent,
        loss.cross_queue_drops,
        s1.pq_piece_trains - s0.pq_piece_trains,
        s1.pq_piece_trains_abandoned - s0.pq_piece_trains_abandoned,
    );
    loss.check();
    if tu < 627 && sizes.iter().any(|&l| l > 576) {
        assert!(s1.pq_piece_trains > s0.pq_piece_trains, "no piece trains below TU 627");
    } else if tu >= 627 {
        // (A connection starts at the minimum TU, so trains before the TU rose are expected.)
        assert_eq!(s1.pq_piece_trains, s0.pq_piece_trains, "piece trains at TU {tu}");
    }
    if tu < 627 && !loss.pockets[0].at.is_empty() {
        // Piece datagrams fill the TU, and below TU 627 every data symbol is a train: every pocket must have dropped
        // datagrams of (about) the TU, so trains lost pieces. The TU may move by a few bytes while the run probes it;
        // ACKs (174 bytes) stay below the TU-175 bound.
        let piece = reached.saturating_sub(16).max(MIN_TU);
        for (k, &(s, n)) in loss.pockets[0].at.iter().enumerate() {
            let full = loss.dropped[0].iter().filter(|&&(i, len)| (s..s + n).contains(&i) && len as u64 >= piece).count();
            assert!(full > 0, "pocket {k} hit no full-TU (piece) datagram: {:?}", loss.dropped[0]);
        }
    }
    loss
}
/// pqIK3 handshake datagrams are all 448 bytes in both directions (PROTOCOL.md, "Selectors and reply prefixes").
const PQ_HANDSHAKE_TU: u64 = 448;

/// Waits for the receiver's (responder's) Connected and returns its key for the initiator.
fn rx_connected(pair: &mut Pair) -> ConnectionKey {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        while let Some(ev) = pair.rx.try_recv() {
            if let Event::Connected { peer, .. } = ev {
                return peer;
            }
        }
        assert!(Instant::now() < deadline, "responder connect timeout");
        std::thread::sleep(Duration::from_micros(200));
    }
}
fn rx_send(pair: &mut Pair, to: ConnectionKey, data: Vec<u8>) {
    let mut m = data;
    let deadline = Instant::now() + Duration::from_secs(60);
    while !pair.rx.try_send(to, 0, Dscp::BestEffort, &mut m) {
        assert!(Instant::now() < deadline, "send admission timeout");
        std::thread::sleep(Duration::from_micros(100));
    }
}
fn tx_recv(pair: &mut Pair, timeout: Duration) -> Vec<u8> {
    let deadline = Instant::now() + timeout;
    loop {
        while let Some(ev) = pair.tx.try_recv() {
            match ev {
                Event::Message { data, .. } => return data,
                Event::Disconnected { .. } => panic!("initiator disconnected"),
                _ => {}
            }
        }
        assert!(Instant::now() < deadline, "receive timeout");
        std::thread::sleep(Duration::from_micros(50));
    }
}

/// A pqIK3 connection starts at the 448-byte handshake size (Noise IK starts at 175: min_tu.rs), still tries 1204
/// first and 1452 next, and ends at a normal TU on a 1500-byte path.
#[test]
fn pq_starts_at_the_handshake_tu_then_tries_1204_then_1452() {
    let cfg = RelayCfg { rate_bps: 0.0, delay_ns: 20_000_000, queue_bytes: 0 };
    let mut pair = Pair::new(cfg, 1500, 4 << 20);
    pair.wait_connected();
    let tu_at_connect = pair.tx_stats().udp_payload_tu;
    let large = message(1 << 20, 2);
    pair.send(large.clone());
    assert_eq!(pair.recv_data(Duration::from_secs(30)), large);
    std::thread::sleep(Duration::from_millis(300));
    let tu_end = pair.tx_stats().udp_payload_tu;
    let out = pair.finish();
    let sizes: Vec<u32> = out.fwd.iter().map(|r| r.1).collect();
    let first_big = sizes.iter().position(|&s| s >= STARTUP_TU);
    let first_prompt = sizes.iter().position(|&s| s > STARTUP_TU);
    eprintln!("tu at connect {tu_at_connect}, at end {tu_end}; first sizes {:?}", &sizes[..sizes.len().min(40)]);
    // The 40 ms RTT keeps the 1204 trial unanswered when the stats are read.
    assert_eq!(tu_at_connect, PQ_HANDSHAKE_TU, "a pqIK3 connection starts at the handshake TU");
    let (b, p) = (first_big.expect("no 1204 trial"), first_prompt.expect("no 1452 step"));
    assert_eq!(sizes[b], STARTUP_TU, "the first trial is 1204");
    assert_eq!(sizes[p], PROMPT_TU, "the next step is 1452");
    assert!(b < p);
    assert!(tu_end >= PROMPT_TU as u64 && tu_end <= 1452, "tu {tu_end}");
}

/// Path clamped at 512 from the start: the 448-byte handshake passes, the 1204 trial fails. Both directions send
/// data at 448 at once: the only datagrams between 175 and 448 bytes are small reachability probes (175; ACKs are
/// 174), while 20 KB at TU 175 would take over 150 of them. The TU then climbs towards the clamp.
#[test]
fn pq_clamped_512_sends_at_the_handshake_tu_both_ways() {
    let mut pair = Pair::new(LOSSLESS, 512 + WIRE_OVERHEAD, 4 << 20);
    pair.wait_connected();
    let server = rx_connected(&mut pair);
    let up = message(20_000, 1);
    let down = message(20_000, 2);
    pair.send(up.clone());
    rx_send(&mut pair, server, down.clone());
    assert_eq!(pair.recv_data(Duration::from_secs(20)), up);
    assert_eq!(tx_recv(&mut pair, Duration::from_secs(20)), down);
    let tu = pair.tx_stats().udp_payload_tu;
    let out = pair.finish();
    let small_up = out.fwd.iter().filter(|r| r.2 == 0 && (MIN_TU as u32..PQ_HANDSHAKE_TU as u32).contains(&r.1)).count();
    let small_down = out.rev.iter().filter(|r| (MIN_TU as u32..PQ_HANDSHAKE_TU as u32).contains(&r.1)).count();
    let over = out.fwd.iter().filter(|r| r.2 == 2).map(|r| r.1).collect::<Vec<_>>();
    eprintln!("tu {tu}; datagrams 175..448: up {small_up} down {small_down}; over the clamp {over:?}");
    assert!(small_up <= 6 && small_down <= 6, "data below the handshake TU: up {small_up} down {small_down}");
    assert!((PQ_HANDSHAKE_TU..=512).contains(&tu), "tu {tu}");
}

/// Path clamped at 512, then lowered below the handshake size right after connecting: data at 448 blackholes and
/// recovery drops the TU to 175, where messages are delivered.
#[test]
fn pq_handshake_tu_recovers_to_the_minimum() {
    let mut pair = Pair::new(LOSSLESS, 512 + WIRE_OVERHEAD, 4 << 20);
    pair.wait_connected();
    assert_eq!(pair.tx_stats().udp_payload_tu, PQ_HANDSHAKE_TU);
    pair.relay.as_ref().unwrap().mtu.store(300 + WIRE_OVERHEAD, Ordering::Relaxed);
    let m = message(64 << 10, 3);
    pair.send(m.clone());
    assert_eq!(pair.recv_data(Duration::from_secs(30)), m);
    let tu = pair.tx_stats().udp_payload_tu;
    let out = pair.finish();
    eprintln!("tu {tu}; forward over the clamp {}", out.fwd.iter().filter(|r| r.2 == 2).count());
    assert!(tu <= 300, "tu {tu} above the 300-byte path");
}

/// Path clamped at 300 from the start: the 448-byte handshake cannot pass, so the connection attempt fails.
#[test]
fn pq_clamped_300_handshake_fails() {
    let mut pair = Pair::new(LOSSLESS, 300 + WIRE_OVERHEAD, 4 << 20);
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_secs(60);
    let reason = loop {
        if let Some(ev) = pair.tx.try_recv() {
            match ev {
                Event::ConnectFailed { reason, .. } => break format!("{reason:?}"),
                Event::Connected { .. } => panic!("connected through a 300-byte path"),
                _ => {}
            }
        }
        assert!(Instant::now() < deadline, "no ConnectFailed");
        std::thread::sleep(Duration::from_millis(1));
    };
    let out = pair.finish();
    let sizes: std::collections::BTreeSet<u32> = out.fwd.iter().map(|r| r.1).collect();
    eprintln!("ConnectFailed {reason} after {:?}; forward sizes {sizes:?}, {} reverse", t0.elapsed(), out.rev.len());
    assert!(out.fwd.iter().all(|r| r.1 == PQ_HANDSHAKE_TU as u32 && r.2 == 2));
    assert!(out.rev.is_empty());
}

const SIZES: [usize; 6] = [1000, 3300, 20_000, 64 << 10, 200 << 10, 3 << 20];
const LOSSLESS: RelayCfg = RelayCfg { rate_bps: 0.0, delay_ns: 5_000_000, queue_bytes: 0 };
#[test]
fn pq_tu_175() {
    at_tu(MIN_TU, LOSSLESS, pockets(1), &SIZES);
}
#[test]
fn pq_tu_512() {
    at_tu(512, LOSSLESS, pockets(2), &SIZES);
}
#[test]
fn pq_tu_1280() {
    at_tu(1280, LOSSLESS, pockets(3), &SIZES);
}

/// Bottleneck: BOTTLENECK_BPS with a drop-tail queue of BOTTLENECK_QUEUE bytes (25 ms), 5 ms delay each way, and
/// no scheduled loss. Loss happens only when the queue is full: when STP probes above capacity, or during the
/// cross-traffic bursts, when another flow probes and fills the queue (CROSS_BURSTS: 60 ms each, at the bottleneck
/// rate, 1250-byte datagrams).
const BOTTLENECK_BPS: f64 = 4e6;
const BOTTLENECK_QUEUE: usize = 12_500;
const BOTTLENECK: RelayCfg = RelayCfg { rate_bps: BOTTLENECK_BPS, delay_ns: 5_000_000, queue_bytes: BOTTLENECK_QUEUE };
const CROSS_BURSTS: [(u64, u64); 3] = [(1_000_000_000, 60_000_000), (3_000_000_000, 60_000_000), (6_000_000_000, 60_000_000)];
const BOTTLENECK_SIZES: [usize; 5] = [20_000, 64 << 10, 200 << 10, 1 << 20, 1 << 20];
fn bottleneck(tu: u64) {
    let l = at_tu(tu, BOTTLENECK, Loss::default().with_cross(&CROSS_BURSTS, BOTTLENECK_BPS), &BOTTLENECK_SIZES);
    assert!(l.dropped.iter().all(|d| d.is_empty()), "scheduled loss in a bottleneck test");
    let last = CROSS_BURSTS.last().unwrap();
    assert!(l.cross_next >= l.t0 + last.0 + last.1, "the run ended before the last cross-traffic burst");
    assert!(l.cross_queue_drops > 0, "cross traffic never filled the queue");
    // A queue drop of ours inside a burst, or while the queue it filled drains, is a pocket caused by the other flow.
    let drain = (BOTTLENECK_QUEUE as f64 * 8e9 / BOTTLENECK_BPS) as u64;
    let near = |t: u64| CROSS_BURSTS.iter().any(|&(s, n)| (l.t0 + s..l.t0 + s + n + drain).contains(&t));
    let (cross, own) = l.queue_drops.iter().fold((0, 0), |(c, o), &t| if near(t) { (c + 1, o) } else { (c, o + 1) });
    eprintln!("tu {tu}: bottleneck drops in cross-traffic pockets {cross}, from our own probing {own}");
    assert!(cross > 0, "the cross-traffic bursts dropped none of ours");
    assert!(own > 0, "probing never reached the bottleneck");
}
#[test]
fn pq_tu_175_bottleneck() {
    bottleneck(MIN_TU);
}
#[test]
fn pq_tu_512_bottleneck() {
    bottleneck(512);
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
    /// Bottleneck rate (0: none) and drop-tail queue for this phase.
    rate_bps: f64,
    queue_bytes: usize,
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
    fn with_bottleneck(mut self, rate_bps: f64, queue_bytes: usize) -> Self {
        (self.rate_bps, self.queue_bytes) = (rate_bps, queue_bytes);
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
        // The bottleneck of the current loss phase, if any.
        let (rate_bps, queue_bytes) = {
            let l = loss.lock().unwrap();
            (l.rate_bps, l.queue_bytes)
        };
        let ns_per_byte = if rate_bps > 0.0 { 8e9 / rate_bps } else { 0.0 };
        if rate_bps > 0.0 {
            // Cross traffic: virtual datagrams of another flow share the bottleneck queue and link.
            let mut l = loss.lock().unwrap();
            while l.cross_due(t) {
                if backlog + CROSS_LEN > queue_bytes {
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
                            } else if rate_bps > 0.0 && backlog + wire > queue_bytes {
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
                        let fin = if rate_bps > 0.0 {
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
