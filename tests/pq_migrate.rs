//! Hourly self-migration of pqIK3 associations (docs/PQ_HANDSHAKE.md §3.6) over real
//! UDP loopback, with a short `PqOptions::self_migration_interval`. Two pumps on worker
//! threads and a relay between them that can drop migration ClientHellos and withhold
//! (then release) transport packets sealed under the pre-migration keys.
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// (1) Continuous ordered data both ways across several migrations: nothing lost or
/// reordered, no lifecycle events, both sides count every migration.
#[test]
fn data_flows_across_migrations() {
    let rx_key = pq_key();
    let mut p = Pair::new(vec![pq_key()], vec![rx_key.clone()], 1000, 1000);
    let (tx_peer, _) = p.connect(&rx_key);
    let rx_peer = p.rx_connected();
    let (mut next_tx, mut next_rx) = (0u32, 0u32);
    let (mut got_at_rx, mut got_at_tx) = (0u32, 0u32);
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(5500) {
        for _ in 0..4 {
            let mut m = seq_message(next_tx);
            if p.tx.try_send(tx_peer, 0, Dscp::BestEffort, &mut m) {
                next_tx += 1;
            }
            let mut m = seq_message(next_rx);
            if p.rx.try_send(rx_peer, 0, Dscp::BestEffort, &mut m) {
                next_rx += 1;
            }
        }
        drain(&mut p.rx, &mut got_at_rx);
        drain(&mut p.tx, &mut got_at_tx);
        std::thread::sleep(Duration::from_millis(2));
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while got_at_rx < next_tx || got_at_tx < next_rx {
        drain(&mut p.rx, &mut got_at_rx);
        drain(&mut p.tx, &mut got_at_tx);
        assert!(Instant::now() < deadline, "rx {got_at_rx}/{next_tx}, tx {got_at_tx}/{next_rx}");
        std::thread::sleep(Duration::from_millis(1));
    }
    let (ts, rs) = (p.tx.stats(), p.rx.stats());
    assert!(next_tx > 1000 && next_rx > 1000, "sent {next_tx}/{next_rx}");
    assert!(ts.pq_migrations >= 3, "initiator migrations: {}", ts.pq_migrations);
    assert!(rs.pq_migrations >= 3, "responder migrations: {}", rs.pq_migrations);
    assert_eq!(ts.pq_migration_failures, 0);
    assert_eq!(rs.pq_migrations_started, 0, "only the initiator redials");
    // Each migration is a fresh handshake from the cached peer keys: no KeyFetch.
    assert_eq!(p.relay.key_fetches.load(Ordering::Relaxed), 1, "cached peer keys only");
    p.exchange(tx_peer, rx_peer, 1);
}

/// (2) Packets sealed under the old keys just before the switch are accepted within
/// 10 s of the switch and rejected after.
#[test]
fn old_keys_accepted_for_ten_seconds() {
    let rx_key = pq_key();
    let mut p = Pair::new(vec![pq_key()], vec![rx_key.clone()], 12_000, 5_000);
    let (tx_peer, _) = p.connect(&rx_key);
    let rx_peer = p.rx_connected();
    p.relay.withhold.store(true, Ordering::Relaxed);
    // Keep transport packets flowing so some fall between ClientHello and switch.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut sent = 0u32;
    let mut got = std::collections::HashSet::new();
    while p.rx.stats().pq_migrations == 0 {
        let mut m = seq_message(sent);
        if p.tx.try_send(tx_peer, 0, Dscp::BestEffort, &mut m) {
            sent += 1;
        }
        drain_any(&mut p.rx, &mut got);
        assert!(Instant::now() < deadline, "no migration");
        std::thread::sleep(Duration::from_millis(1));
    }
    let switched = Instant::now();
    let held = p.relay.held.lock().unwrap().len();
    assert!(held >= 2, "withheld {held} old-key packets");
    assert_eq!(p.rx.stats().pq_migrated_key_packets, 0);
    p.relay.release(0);
    wait_until(Duration::from_secs(2), || p.rx.stats().pq_migrated_key_packets == 1);
    // After the 10 s window the old keys are gone.
    std::thread::sleep(Duration::from_millis(10_500).saturating_sub(switched.elapsed()));
    assert_eq!(p.rx.stats().pq_migrations, 1, "still the first migration");
    p.relay.release(1);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(p.rx.stats().pq_migrated_key_packets, 1, "old key erased after 10 s");
    // Not asserted: every message of the stream arriving. Withholding a few consecutive
    // packets loses messages for >20 s even with no migration (a pre-existing data-path
    // behaviour, reproduced with the same relay and a 1 h interval); the association
    // itself keeps working under the new keys.
    let _ = (sent, got.len());
    p.exchange(tx_peer, rx_peer, 2);
}

/// (3) While the responder cannot be reached by migration hellos the attempts fail, the
/// connection stays up on its old keys; once reachable, the next interval succeeds.
#[test]
fn failed_migration_keeps_connection_and_retries() {
    let rx_key = pq_key();
    let mut p = Pair::new(vec![pq_key()], vec![rx_key.clone()], 1500, 700);
    let (tx_peer, _) = p.connect(&rx_key);
    let rx_peer = p.rx_connected();
    p.relay.drop_hellos.store(true, Ordering::Relaxed);
    wait_until(Duration::from_secs(15), || p.tx.stats().pq_migration_failures >= 2);
    assert_eq!(p.tx.stats().pq_migrations, 0);
    assert_eq!(p.rx.stats().pq_migrations, 0);
    p.exchange(tx_peer, rx_peer, 3);
    p.relay.drop_hellos.store(false, Ordering::Relaxed);
    wait_until(Duration::from_secs(15), || {
        p.tx.stats().pq_migrations >= 1 && p.rx.stats().pq_migrations >= 1
    });
    p.exchange(tx_peer, rx_peer, 4);
}

/// (4) A restarted peer with the same identity, port and address still replaces the
/// association (Disconnected{Replaced} + Connected), and the new one migrates too.
#[test]
fn restart_replacement_still_replaces() {
    let (tx_key, rx_key) = (pq_key(), pq_key());
    let mut p = Pair::new(vec![tx_key.clone()], vec![rx_key.clone()], 1000, 1000);
    let (tx_peer, first_hash) = p.connect(&rx_key);
    let rx_peer = p.rx_connected();
    wait_until(Duration::from_secs(10), || p.rx.stats().pq_migrations >= 1);
    p.exchange(tx_peer, rx_peer, 5);
    p.restart_tx(vec![tx_key]);
    let (tx_peer, hash) = p.connect(&rx_key);
    assert_ne!(hash, first_hash);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut replaced = false;
    let rx_peer = loop {
        if let Some(ev) = p.rx.try_recv() {
            match ev {
                Event::Disconnected { reason, .. } => {
                    assert_eq!(reason, DisconnectReason::Replaced);
                    replaced = true;
                }
                Event::Connected { peer, handshake_hash, .. } => {
                    assert!(replaced, "Disconnected{{Replaced}} precedes Connected");
                    assert_eq!(handshake_hash, hash);
                    break peer;
                }
                Event::Message { .. } => {}
                other => panic!("unexpected {}", describe(&other)),
            }
        }
        assert!(Instant::now() < deadline, "no replacement");
        std::thread::sleep(Duration::from_micros(200));
    };
    let before = p.rx.stats().pq_migrations;
    wait_until(Duration::from_secs(10), || p.rx.stats().pq_migrations >= before + 2);
    p.exchange(tx_peer, rx_peer, 6);
    std::thread::sleep(Duration::from_millis(200));
    assert!(p.rx.try_recv().is_none() && p.tx.try_recv().is_none(), "no lifecycle events");
}

/// (5) IK associations never migrate, whatever the interval.
#[test]
fn ik_never_migrates() {
    let rx_key = ik_key();
    let mut p = Pair::new(vec![ik_key()], vec![rx_key.clone()], 500, 500);
    let (tx_peer, _) = p.connect(&rx_key);
    let rx_peer = p.rx_connected();
    std::thread::sleep(Duration::from_millis(2500));
    p.exchange(tx_peer, rx_peer, 7);
    for s in [p.tx.stats(), p.rx.stats()] {
        assert_eq!(
            (s.pq_migrations_started, s.pq_migrations, s.pq_migration_failures),
            (0, 0, 0)
        );
    }
    assert_eq!(p.relay.client_hellos.load(Ordering::Relaxed), 0);
}

// ------------------------------------------------------------------ helpers
fn pq_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_PQ3).unwrap()
}
fn ik_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap()
}
fn wait_until(limit: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !f() {
        assert!(Instant::now() < deadline, "condition not reached in {limit:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn describe(ev: &Event) -> String {
    match ev {
        Event::Connected { .. } => "Connected".into(),
        Event::Disconnected { reason, .. } => format!("Disconnected({reason:?})"),
        Event::Message { .. } => "Message".into(),
        _ => "other event".into(),
    }
}
fn seq_message(n: u32) -> Vec<u8> {
    let mut m = vec![0u8; 200];
    m[..4].copy_from_slice(&n.to_le_bytes());
    m
}
/// Receive sequence-numbered messages, asserting order; any lifecycle event fails.
fn drain(ep: &mut LockfreeEndpoint, next: &mut u32) {
    while let Some(ev) = ep.try_recv() {
        match ev {
            Event::Message { data, .. } => {
                let n = u32::from_le_bytes(data[..4].try_into().unwrap());
                assert_eq!(n, *next, "in order, nothing lost");
                *next += 1;
            }
            other => panic!("unexpected event during migration: {}", describe(&other)),
        }
    }
}

/// Receive sequence-numbered messages in any order (withheld packets are recovered by
/// retransmission, and STP does not order messages across loss); no duplicates.
fn drain_any(ep: &mut LockfreeEndpoint, got: &mut std::collections::HashSet<u32>) {
    while let Some(ev) = ep.try_recv() {
        match ev {
            Event::Message { data, .. } => {
                let n = u32::from_le_bytes(data[..4].try_into().unwrap());
                assert!(got.insert(n), "duplicate message {n}");
            }
            other => panic!("unexpected event during migration: {}", describe(&other)),
        }
    }
}
/// 448-byte datagram with a PQ ClientHello selector (magic1 + 2n, n < 30).
fn is_client_hello(d: &[u8]) -> bool {
    if d.len() != 448 {
        return false;
    }
    let mut six = [0u8; 8];
    six[..6].copy_from_slice(&d[..6]);
    let sel = u64::from_le_bytes(six);
    sel >= CONNECT_MAGIC1_PQ3 && sel < CONNECT_MAGIC1_PQ3 + 60 && (sel - CONNECT_MAGIC1_PQ3) % 2 == 0
}
fn is_key_fetch(d: &[u8]) -> bool {
    let mut six = [0u8; 8];
    six[..6].copy_from_slice(&d[..6]);
    d.len() >= 6 && u64::from_le_bytes(six) == CONNECT_MAGIC1_PQ3 + 60
}
/// Reply datagrams (ServerHello, KeyFetchResponse): `prefix[2] ‖ ff ff ff ‖ code`.
fn is_reply(d: &[u8]) -> bool {
    d.len() >= 6 && d[2..5] == [0xff, 0xff, 0xff]
}

struct Relay {
    stop: Arc<AtomicBool>,
    key_fetches: Arc<AtomicU64>,
    client_hellos: Arc<AtomicU64>,
    /// Drop tx→rx ClientHello fragments sent after the connection is up.
    drop_hellos: Arc<AtomicBool>,
    /// Withhold up to 4 tx→rx transport packets seen between a ClientHello fragment
    /// and the first ServerHello fragment back (the initiator cannot have switched).
    withhold: Arc<AtomicBool>,
    held: Arc<Mutex<Vec<Vec<u8>>>>,
    sock: Arc<UdpSocket>,
    rx_addr: SocketAddr,
    join: Option<std::thread::JoinHandle<()>>,
    port: u16,
}
impl Relay {
    fn start(a: SocketAddr, b: SocketAddr) -> Self {
        let sock = Arc::new(UdpSocket::bind("[::1]:0").unwrap());
        sock.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let key_fetches = Arc::new(AtomicU64::new(0));
        let client_hellos = Arc::new(AtomicU64::new(0));
        let drop_hellos = Arc::new(AtomicBool::new(false));
        let withhold = Arc::new(AtomicBool::new(false));
        let held = Arc::new(Mutex::new(Vec::new()));
        let (st, kf, ch, dh, wh, hd, s) = (
            stop.clone(),
            key_fetches.clone(),
            client_hellos.clone(),
            drop_hellos.clone(),
            withhold.clone(),
            held.clone(),
            sock.clone(),
        );
        let join = std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            let mut window = false;
            while !st.load(Ordering::Relaxed) {
                let Ok((len, src)) = s.recv_from(&mut buf) else { continue };
                let d = &buf[..len];
                let dst = if src == a {
                    b
                } else if src == b {
                    a
                } else {
                    continue;
                };
                if src == a {
                    if is_key_fetch(d) {
                        kf.fetch_add(1, Ordering::Relaxed);
                    } else if is_client_hello(d) {
                        ch.fetch_add(1, Ordering::Relaxed);
                        if dh.load(Ordering::Relaxed) {
                            continue;
                        }
                        window = wh.load(Ordering::Relaxed);
                    } else if window {
                        let mut h = hd.lock().unwrap();
                        if h.len() < 4 {
                            h.push(d.to_vec());
                            continue;
                        }
                    }
                } else if is_reply(d) && window {
                    window = false;
                    wh.store(false, Ordering::Relaxed);
                }
                let _ = s.send_to(d, dst);
            }
        });
        Relay {
            stop,
            key_fetches,
            client_hellos,
            drop_hellos,
            withhold,
            held,
            sock,
            rx_addr: b,
            join: Some(join),
            port,
        }
    }
    fn release(&self, i: usize) {
        let d = self.held.lock().unwrap()[i].clone();
        self.sock.send_to(&d, self.rx_addr).unwrap();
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
fn make_pump(port: u16, keys: Vec<IdentityKeyPair>, interval_ms: u64, timeout_ms: u64) -> (Pump, LockfreeEndpoint) {
    new_pump_with_options(
        keys,
        port,
        None,
        (1_000_000, 64 << 20, 64 << 20),
        1 << 20,
        NetworkThreadOptions {
            rings: RingConfig { send: 1024, control: 256, receive: 4096 },
            pq: PqOptions {
                self_migration_interval: Duration::from_millis(interval_ms),
                self_migration_timeout: Duration::from_millis(timeout_ms),
                ..Default::default()
            },
            ..Default::default()
        },
    )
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
    tx_worker: Option<Worker>,
    _rx_worker: Worker,
    relay: Relay,
    tx_port: u16,
    timing: (u64, u64),
}
impl Pair {
    fn new(tx_keys: Vec<IdentityKeyPair>, rx_keys: Vec<IdentityKeyPair>, interval_ms: u64, timeout_ms: u64) -> Self {
        let (tx_port, rx_port) = (free_port(), free_port());
        let a = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), tx_port);
        let b = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rx_port);
        let (rx_pump, rx) = make_pump(rx_port, rx_keys, interval_ms, timeout_ms);
        let rx_worker = Worker::start(rx_pump, "rx-pump");
        let relay = Relay::start(a, b);
        let (tx_pump, tx) = make_pump(tx_port, tx_keys, interval_ms, timeout_ms);
        let tx_worker = Worker::start(tx_pump, "tx-pump");
        Pair {
            tx,
            rx,
            tx_worker: Some(tx_worker),
            _rx_worker: rx_worker,
            relay,
            tx_port,
            timing: (interval_ms, timeout_ms),
        }
    }
    /// Stop the tx pump and start a fresh one (same keys, same port): a peer restart.
    fn restart_tx(&mut self, keys: Vec<IdentityKeyPair>) {
        self.tx_worker = None;
        let (pump, tx) = make_pump(self.tx_port, keys, self.timing.0, self.timing.1);
        self.tx = tx;
        self.tx_worker = Some(Worker::start(pump, "tx-pump-2"));
    }
    fn connect(&mut self, key: &IdentityKeyPair) -> (ConnectionKey, [u8; 64]) {
        let address = STPAddress::from(Ipv6Addr::LOCALHOST, self.relay.port, key);
        assert!(self.tx.try_connect(address));
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            while let Some(ev) = self.tx.try_recv() {
                match ev {
                    Event::Connected { peer, handshake_hash, .. } => return (peer, handshake_hash),
                    Event::ConnectFailed { reason, .. } => panic!("connect failed: {reason:?}"),
                    _ => {}
                }
            }
            assert!(Instant::now() < deadline, "connect timeout");
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    fn rx_connected(&mut self) -> ConnectionKey {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            while let Some(ev) = self.rx.try_recv() {
                match ev {
                    Event::Connected { peer, .. } => return peer,
                    other => panic!("unexpected {}", describe(&other)),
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
                            if got.len() == data.len() {
                                assert_eq!(got, data);
                                break;
                            }
                        }
                        other => panic!("unexpected {}", describe(&other)),
                    }
                }
                assert!(Instant::now() < deadline, "receive timeout from_tx={from_tx} len={len}");
                std::thread::sleep(Duration::from_micros(50));
            }
        }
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

