//! PQ (pqIK3) FEC end to end over real UDP loopback: Wirehair V3 PQ-profile units
//! (`fec_pq`, PROTOCOL.md "PQ FEC"). Two pumps on worker threads with a relay that drops
//! datagrams on a deterministic schedule (`Burst`; never random loss) and can clamp the datagram size. Harness modelled on tests/pq_handshake.rs.
//!   cargo test --release --test pq_fec
//!   cargo test --release --test pq_fec -- --ignored   (32 MiB unit cap and segmentation)
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::cell::Cell;
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const KEY_FETCH_SELECTOR: u64 = CONNECT_MAGIC1_PQ3 + 60;
thread_local! {
    /// Maximum message size of pumps made on this thread.
    static MAXIMUM: Cell<usize> = const { Cell::new(1 << 20) };
}
fn pq_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_PQ3).unwrap()
}
fn ik_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap()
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
    /// One outage: datagrams `start..start + len`.
    const fn outage(start: u64, len: u64) -> Self {
        Burst { start, period: u64::MAX, outage: len, window: 0, every: 0 }
    }
    fn drops(&self, i: u64) -> bool {
        if self.period == 0 || i < self.start {
            return false;
        }
        let j = (i - self.start) % self.period;
        j < self.outage || (self.every != 0 && j < self.outage + self.window && (j - self.outage) % self.every == self.every - 1)
    }
}
/// Drop schedule per direction ([a -> b, b -> a]) and what the relay saw since it was set.
#[derive(Default, Debug)]
struct Loss {
    burst: [Burst; 2],
    seen: [u64; 2],
    dropped: [u64; 2],
}
impl Loss {
    fn new(a_to_b: Burst, b_to_a: Burst) -> Self {
        Loss { burst: [a_to_b, b_to_a], ..Default::default() }
    }
}
struct Relay {
    stop: Arc<AtomicBool>,
    key_fetches: Arc<AtomicU64>,
    loss: Arc<Mutex<Loss>>,
    /// Datagrams longer than this are dropped (path MTU clamp).
    max_len: Arc<AtomicU64>,
    /// Datagrams forwarded / longest forwarded.
    forwarded: Arc<AtomicU64>,
    join: Option<std::thread::JoinHandle<()>>,
    port: u16,
}
impl Relay {
    /// Forwards between `a` and `b`, dropping what the `loss` schedule names (nothing until one is set).
    fn start(a: SocketAddr, b: SocketAddr) -> Self {
        let sock = UdpSocket::bind("[::1]:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let key_fetches = Arc::new(AtomicU64::new(0));
        let loss = Arc::new(Mutex::new(Loss::default()));
        let (st, kf, sched) = (stop.clone(), key_fetches.clone(), loss.clone());
        let max_len = Arc::new(AtomicU64::new(u64::MAX));
        let forwarded = Arc::new(AtomicU64::new(0));
        let (ml, fw) = (max_len.clone(), forwarded.clone());
        let join = std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            while !st.load(Ordering::Relaxed) {
                let Ok((len, src)) = sock.recv_from(&mut buf) else { continue };
                let (dst, dir) = if src == a {
                    (b, 0)
                } else if src == b {
                    (a, 1)
                } else {
                    continue;
                };
                if len >= 6 {
                    let mut six = [0u8; 8];
                    six[..6].copy_from_slice(&buf[..6]);
                    if u64::from_le_bytes(six) == KEY_FETCH_SELECTOR {
                        kf.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if len as u64 > ml.load(Ordering::Relaxed) {
                    continue;
                }
                {
                    let mut l = sched.lock().unwrap();
                    let i = l.seen[dir];
                    l.seen[dir] += 1;
                    if l.burst[dir].drops(i) {
                        l.dropped[dir] += 1;
                        continue;
                    }
                }
                fw.fetch_add(1, Ordering::Relaxed);
                let _ = sock.send_to(&buf[..len], dst);
            }
        });
        Relay { stop, key_fetches, loss, max_len, forwarded, join: Some(join), port }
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
/// A pump listening with every key in `keys`.
fn make_pump(port: u16, keys: &[IdentityKeyPair]) -> (Pump, LockfreeEndpoint) {
    make_pump_with_protocols(port, keys, NetworkThreadOptions::default().application_protocols)
}
fn make_pump_with_protocols(
    port: u16,
    keys: &[IdentityKeyPair],
    application_protocols: Vec<u64>,
) -> (Pump, LockfreeEndpoint) {
    let (pump, mut ep) = new_pump_with_options(
        port,
        None,
        (1_000_000, 64 << 20, 64 << 20),
        MAXIMUM.with(|m| m.get()),
        NetworkThreadOptions {
            rings: RingConfig { send: 1024, control: 256, receive: 4096 },
            application_protocols,
            ..Default::default()
        },
    );
    for key in keys {
        assert!(ep.try_listen(key));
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
    // Field order: endpoints and workers drop before the relay.
    tx: LockfreeEndpoint,
    rx: LockfreeEndpoint,
    tx_keys: Vec<IdentityKeyPair>,
    /// magic2 of the last Connected seen by `connect` / `rx_connected`.
    tx_magic2: u64,
    rx_magic2: u64,
    _tx_worker: Worker,
    _rx_worker: Worker,
    relay: Relay,
}
impl Pair {
    fn new(tx_keys: Vec<IdentityKeyPair>, rx_keys: Vec<IdentityKeyPair>) -> Self {
        let default = NetworkThreadOptions::default().application_protocols;
        Self::with_protocols(tx_keys, rx_keys, default.clone(), default)
    }
    fn with_protocols(
        tx_keys: Vec<IdentityKeyPair>,
        rx_keys: Vec<IdentityKeyPair>,
        tx_protocols: Vec<u64>,
        rx_protocols: Vec<u64>,
    ) -> Self {
        let (tx_port, rx_port) = (free_port(), free_port());
        let a = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), tx_port);
        let b = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rx_port);
        let (rx_pump, rx) = make_pump_with_protocols(rx_port, &rx_keys, rx_protocols);
        let rx_worker = Worker::start(rx_pump, "rx-pump");
        let relay = Relay::start(a, b);
        let (tx_pump, tx) = make_pump_with_protocols(tx_port, &tx_keys, tx_protocols);
        let tx_worker = Worker::start(tx_pump, "tx-pump");
        Pair {
            tx,
            rx,
            tx_keys,
            tx_magic2: 0,
            rx_magic2: 0,
            _tx_worker: tx_worker,
            _rx_worker: rx_worker,
            relay,
        }
    }
    /// Connect tx to the rx identity `key` through the relay; wait for the outcome.
    fn connect(&mut self, key: &IdentityKeyPair) -> Result<(ConnectionKey, [u8; 64]), ConnectFailure> {
        let address = STPAddress::from(Ipv6Addr::LOCALHOST, self.relay.port, key);
        // Connect from the first tx identity with the target's magic1.
        let from = self.tx_keys.iter().find(|k| k.magic1 == key.magic1).unwrap().clone();
        assert!(self.tx.try_connect(&from, address));
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            while let Some(ev) = self.tx.try_recv() {
                match ev {
                    Event::Connected { peer, handshake_hash, magic2, .. } => {
                        self.tx_magic2 = magic2;
                        return Ok((peer, handshake_hash));
                    }
                    Event::ConnectFailed { reason, .. } => return Err(reason),
                    _ => {}
                }
            }
            assert!(Instant::now() < deadline, "connect timeout");
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    /// The responder reports the peer only after confirmation (first AEAD-valid packet).
    fn rx_connected(&mut self) -> (ConnectionKey, [u8; 64]) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            while let Some(ev) = self.rx.try_recv() {
                match ev {
                    Event::Connected { peer, handshake_hash, magic2, .. } => {
                        self.rx_magic2 = magic2;
                        return (peer, handshake_hash);
                    }
                    Event::Message { .. } => panic!("data before Connected"),
                    _ => {}
                }
            }
            assert!(Instant::now() < deadline, "responder confirm timeout");
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    fn exchange(&mut self, tx_peer: ConnectionKey, rx_peer: ConnectionKey, seed: u64) {
        for (from_tx, len) in [(true, 100), (false, 5000), (true, 70_000), (false, 300)] {
            let data = message(len, seed * 31 + len as u64);
            let mut m = data.clone();
            let deadline = Instant::now() + Duration::from_secs(20);
            let (src, dst, peer) = if from_tx {
                (&mut self.tx, &mut self.rx, tx_peer)
            } else {
                (&mut self.rx, &mut self.tx, rx_peer)
            };
            while !src.try_send(peer, 0, Dscp::BestEffort, &mut m) {
                assert!(Instant::now() < deadline, "send admission timeout");
                std::thread::sleep(Duration::from_micros(100));
            }
            loop {
                if let Some(ev) = dst.try_recv() {
                    match ev {
                        Event::Message { data: got, .. } => {
                            assert_eq!(got, data);
                            break;
                        }
                        Event::Disconnected { reason, .. } => panic!("disconnected: {reason:?}"),
                        _ => {}
                    }
                }
                assert!(Instant::now() < deadline, "receive timeout from_tx={from_tx} len={len}");
                std::thread::sleep(Duration::from_micros(50));
            }
        }
    }
}
impl Pair {
    /// Pair with both ends on `key()` identities, connected; returns (tx_peer, rx_peer).
    fn connected(key: fn() -> IdentityKeyPair) -> (Self, ConnectionKey, ConnectionKey) {
        let rx_key = key();
        let mut p = Pair::new(vec![key()], vec![rx_key.clone()]);
        let (tx_peer, _) = p.connect(&rx_key).expect("connect");
        let (rx_peer, _) = p.rx_connected();
        (p, tx_peer, rx_peer)
    }
    /// Sends `data` one way and waits for it; returns the elapsed time.
    fn deliver(&mut self, from_tx: bool, peer: ConnectionKey, data: &[u8], secs: u64) -> Duration {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(secs);
        let (src, dst) = if from_tx { (&mut self.tx, &mut self.rx) } else { (&mut self.rx, &mut self.tx) };
        let mut m = data.to_vec();
        while !src.try_send(peer, 0, Dscp::BestEffort, &mut m) {
            assert!(Instant::now() < deadline, "send admission timeout");
            std::thread::sleep(Duration::from_micros(100));
        }
        loop {
            while let Some(ev) = dst.try_recv() {
                match ev {
                    Event::Message { data: got, .. } => {
                        assert!(got == data, "corrupt message len={} got={}", data.len(), got.len());
                        return start.elapsed();
                    }
                    Event::Disconnected { reason, .. } => panic!("disconnected: {reason:?}"),
                    _ => {}
                }
            }
            assert!(Instant::now() < deadline, "receive timeout len={}", data.len());
            std::thread::sleep(Duration::from_micros(50));
        }
    }
}

/// Delivers each size tx -> rx, then rx -> tx, with `loss` set on the relay once connected; returns the
/// relay's counts for the schedule.
fn round_trips(key: fn() -> IdentityKeyPair, loss: Loss, sizes: &[usize]) -> Loss {
    let (mut p, tx_peer, rx_peer) = Pair::connected(key);
    *p.relay.loss.lock().unwrap() = loss;
    for (i, &len) in sizes.iter().enumerate() {
        let data = message(len, i as u64 + 7);
        p.deliver(true, tx_peer, &data, 60);
        p.deliver(false, rx_peer, &data, 60);
    }
    std::mem::take(&mut *p.relay.loss.lock().unwrap())
}

/// One datagram, two symbols, a few hundred symbols, about 1 MiB: all delivered on a PQ
/// connection, which builds Wirehair V3 PQ encoders (the plan cache sees them).
#[test]
fn pq_round_trips() {
    let (h0, m0) = shielded_transport_pigeon::fec_pq::plan_cache_stats();
    round_trips(pq_key, Loss::default(), &[1, 100, 1200, 1500, 2900, 5000, 70_000, 1 << 20]);
    let (h1, m1) = shielded_transport_pigeon::fec_pq::plan_cache_stats();
    assert!(h1 + m1 > h0 + m0, "PQ multi-datagram messages use the V3 PQ codec");
}

/// Bursty schedule in both directions (data and ACKs): from datagram 40 of each direction, every 200 datagrams
/// an outage of 6 consecutive datagrams, then every 7th of the next 42 dropped (12 of 200). Each direction sees
/// about 340 datagrams, so two full periods run; source symbols, repairs and ACKs are lost in runs and singly,
/// and every message must still arrive whole.
#[test]
fn pq_recovers_from_loss() {
    const B: Burst = Burst { start: 40, period: 200, outage: 6, window: 42, every: 7 };
    let l = round_trips(pq_key, Loss::new(B, B), &[3000, 70_000, 300_000]);
    for d in 0..2 {
        let expect = (0..l.seen[d]).filter(|&i| B.drops(i)).count() as u64;
        assert_eq!(l.dropped[d], expect, "direction {d}: {l:?}");
    }
    assert!(l.seen[0] >= 40 + 200 + 48 && l.dropped[0] >= 24, "the forward schedule ran two full periods: {l:?}");
}

/// One outage in each direction: forward datagrams 60..120 (60 in a row, inside the 1 MiB message) and reverse
/// datagrams 10..40 (30 ACKs in a row). The message arrives once the path is back.
#[test]
fn pq_recovers_from_outage() {
    let l = round_trips(pq_key, Loss::new(Burst::outage(60, 60), Burst::outage(10, 30)), &[1 << 20]);
    assert_eq!(l.dropped, [60, 30], "both outages ran in full: {l:?}");
}

/// The Noise IK magic keeps Wirehair V1 and its limits (its own suites cover it in depth).
#[test]
fn ik_still_round_trips() {
    round_trips(ik_key, Loss::default(), &[100, 1500, 70_000, 1 << 20]);
}

/// A plan-cache hit: messages of one K (same length) after the first reuse the cached plan.
#[test]
fn pq_plan_cache_hit() {
    let (mut p, tx_peer, _) = Pair::connected(pq_key);
    let data = message(40_000, 3);
    // Warm up: a new connection starts at the minimum TU and steps up; the symbol size (and so K) settles.
    for _ in 0..4 {
        p.deliver(true, tx_peer, &data, 30);
        std::thread::sleep(Duration::from_millis(100));
    }
    let (h0, _) = shielded_transport_pigeon::fec_pq::plan_cache_stats();
    p.deliver(true, tx_peer, &data, 30);
    let (h1, _) = shielded_transport_pigeon::fec_pq::plan_cache_stats();
    assert!(h1 > h0, "second message of the same K hits the plan cache");
}

fn big_pair() -> (Pair, ConnectionKey, ConnectionKey) {
    MAXIMUM.with(|m| m.set(80 << 20));
    Pair::connected(pq_key)
}

/// Exactly one 32 MiB unit, and 32 MiB + 1 (a 32 MiB unit and a one-byte K = 1 unit).
#[test]
#[ignore = "32 MiB messages; run with --release -- --ignored"]
fn pq_unit_cap_and_segmentation() {
    let (mut p, tx_peer, _) = big_pair();
    for len in [32 << 20, (32 << 20) + 1, (64 << 20) + 5000] {
        let data = message(len, len as u64);
        let t = p.deliver(true, tx_peer, &data, 300);
        eprintln!("PQ {len} bytes in {t:?}");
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


/// Loopback latency/throughput, PQ (Wirehair V3) vs IK (Wirehair V1). Sequential: each message is
/// delivered before the next is sent. Prints the median of `reps` deliveries per size.
#[test]
#[ignore = "measurement; run with --release -- --ignored --nocapture pq_vs_ik"]
fn pq_vs_ik_loopback() {
    for (name, key) in [("IK", ik_key as fn() -> IdentityKeyPair), ("PQ", pq_key as fn() -> IdentityKeyPair)] {
        MAXIMUM.with(|m| m.set(40 << 20));
        let (mut p, tx_peer, _) = Pair::connected(key);
        // Let the TU settle.
        for _ in 0..20 {
            p.deliver(true, tx_peer, &message(5000, 1), 30);
            std::thread::sleep(Duration::from_millis(20));
        }
        for (len, reps) in [(1000usize, 50), (3000, 50), (20_000, 30), (65_536, 30), (1 << 20, 10), (16 << 20, 3)] {
            let data = message(len, len as u64);
            let mut t: Vec<Duration> = (0..reps).map(|_| p.deliver(true, tx_peer, &data, 120)).collect();
            t.sort();
            let med = t[t.len() / 2];
            eprintln!(
                "{name} {len:>9} B: median {:>9.3} ms  {:>8.1} MB/s",
                med.as_secs_f64() * 1e3,
                len as f64 / med.as_secs_f64() / 1e6
            );
        }
    }
}
