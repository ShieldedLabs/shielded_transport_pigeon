//! Hourly self-migration of pqIK3 associations (docs/PQ_HANDSHAKE.md §3.6) over real
//! UDP loopback, with a short `PqOptions::self_migration_interval`. A self-migration is
//! a confirmed parallel replacement: both applications see
//! `Disconnected { Replaced }` then `Connected` for the same peer key. Two pumps on
//! worker threads and a relay between them that can drop ClientHellos.
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// (a) Repeated migrations: both sides see Disconnected{Replaced} → Connected pairs for
/// the same peer key with a new handshake hash each time (the same sequence on both
/// sides), the application keeps sending after each Connected and what it sends after
/// Connected arrives; the cached peer keys mean one KeyFetch in total.
#[test]
fn migrations_are_replacements_for_the_same_peer() {
    let rx_key = pq_key();
    let mut p = Pair::new(vec![pq_key()], vec![rx_key.clone()], 1000, 1000);
    let (tx_peer, tx_hash) = p.connect(&rx_key);
    let (rx_peer, rx_hash) = p.rx_connected();
    assert_eq!(tx_hash, rx_hash);
    let mut tx = Side::new(tx_peer, tx_hash);
    let mut rx = Side::new(rx_peer, rx_hash);
    // Messages carry (sender epoch, seq): epoch = number of Connected seen by the sender.
    let (mut tx_seq, mut rx_seq) = (0u32, 0u32);
    let (mut tx_firsts, mut rx_firsts) = (Vec::new(), Vec::new());
    let (mut at_rx, mut at_tx) = (HashSet::new(), HashSet::new());
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(5500) {
        for _ in 0..4 {
            let epoch = tx.hashes.len() as u32 - 1;
            if p.tx.try_send(tx.peer, 0, Dscp::BestEffort, &mut tag(epoch, tx_seq)) {
                if tx_firsts.len() == epoch as usize {
                    tx_firsts.push((epoch, tx_seq));
                }
                tx_seq += 1;
            }
            let epoch = rx.hashes.len() as u32 - 1;
            if p.rx.try_send(rx.peer, 0, Dscp::BestEffort, &mut tag(epoch, rx_seq)) {
                if rx_firsts.len() == epoch as usize {
                    rx_firsts.push((epoch, rx_seq));
                }
                rx_seq += 1;
            }
        }
        rx.poll(&mut p.rx, record(&mut at_rx));
        tx.poll(&mut p.tx, record(&mut at_tx));
        std::thread::sleep(Duration::from_millis(2));
    }
    // Let the last pair and the last messages land (the next migration is ~1 s away).
    let settle = Instant::now();
    while settle.elapsed() < Duration::from_millis(300) || tx.hashes.len() != rx.hashes.len() {
        rx.poll(&mut p.rx, record(&mut at_rx));
        tx.poll(&mut p.tx, record(&mut at_tx));
        assert!(settle.elapsed() < Duration::from_secs(5), "pairs {} vs {}", tx.pairs, rx.pairs);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(tx.pairs >= 3, "initiator saw {} replacement pairs", tx.pairs);
    assert_eq!(tx.hashes, rx.hashes, "same handshake per migration on both sides");
    assert_eq!(tx.hashes.iter().collect::<HashSet<_>>().len(), tx.hashes.len(), "new hash each time");
    assert_eq!((tx.peer, rx.peer), (tx_peer, rx_peer), "same peer key throughout");
    // The first message each side sent after each Connected arrived.
    for f in &tx_firsts {
        assert!(at_rx.contains(f), "tx epoch {} first message {} lost", f.0, f.1);
    }
    for f in &rx_firsts {
        assert!(at_tx.contains(f), "rx epoch {} first message {} lost", f.0, f.1);
    }
    assert_eq!(tx_firsts.len(), tx.hashes.len());
    assert_eq!(rx_firsts.len(), rx.hashes.len());
    // Only what an old association had not delivered at its switch may be lost.
    assert!(at_rx.len() as u32 * 10 >= tx_seq * 9, "rx got {}/{tx_seq}", at_rx.len());
    assert!(at_tx.len() as u32 * 10 >= rx_seq * 9, "tx got {}/{rx_seq}", at_tx.len());
    let (ts, rs) = (p.tx.stats(), p.rx.stats());
    assert_eq!(ts.pq_migrations as usize, tx.pairs);
    assert_eq!(ts.pq_migration_failures, 0);
    assert_eq!(rs.pq_migrations_started, 0, "only the initiator redials");
    // Each migration is a fresh handshake from the cached peer keys: no KeyFetch.
    assert_eq!(p.relay.key_fetches.load(Ordering::Relaxed), 1, "cached peer keys only");
    p.exchange(&mut tx, &mut rx, 1);
}

/// (b) While migration hellos cannot reach the responder the attempts fail silently: no
/// events, data keeps flowing on the old association. Once reachable, the next attempt
/// succeeds and both sides see the replacement pair.
#[test]
fn failed_migration_is_silent_and_retries() {
    let rx_key = pq_key();
    let mut p = Pair::new(vec![pq_key()], vec![rx_key.clone()], 1500, 700);
    let (tx_peer, tx_hash) = p.connect(&rx_key);
    let (rx_peer, rx_hash) = p.rx_connected();
    let mut tx = Side::new(tx_peer, tx_hash);
    let mut rx = Side::new(rx_peer, rx_hash);
    p.relay.drop_hellos.store(true, Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(15);
    while p.tx.stats().pq_migration_failures < 2 {
        p.exchange(&mut tx, &mut rx, 3);
        assert!(Instant::now() < deadline, "no failed attempts");
    }
    assert!(p.relay.client_hellos.load(Ordering::Relaxed) > 0, "attempts were sent");
    assert_eq!((tx.pairs, rx.pairs), (0, 0), "a failed attempt raises no events");
    assert_eq!((p.tx.stats().pq_migrations, tx.hashes.len()), (0, 1));
    p.relay.drop_hellos.store(false, Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_secs(15);
    while tx.pairs == 0 || rx.pairs == 0 {
        tx.poll(&mut p.tx, |_| {});
        rx.poll(&mut p.rx, |_| {});
        assert!(Instant::now() < deadline, "no migration after hellos allowed");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(tx.hashes[1], rx.hashes[1]);
    p.exchange(&mut tx, &mut rx, 4);
}

/// (c) A restarted peer with the same identity, port and address still replaces the
/// association (Disconnected{Replaced} + Connected), and the new one migrates too.
#[test]
fn restart_replacement_still_replaces() {
    let (tx_key, rx_key) = (pq_key(), pq_key());
    let mut p = Pair::new(vec![tx_key.clone()], vec![rx_key.clone()], 1000, 1000);
    let (tx_peer, first_hash) = p.connect(&rx_key);
    let (rx_peer, rx_hash) = p.rx_connected();
    let mut tx = Side::new(tx_peer, first_hash);
    let mut rx = Side::new(rx_peer, rx_hash);
    p.exchange(&mut tx, &mut rx, 5);
    p.restart_tx(vec![tx_key]);
    let (tx_peer, hash) = p.connect(&rx_key);
    assert!(!rx.hashes.contains(&hash));
    let mut tx = Side::new(tx_peer, hash);
    let deadline = Instant::now() + Duration::from_secs(20);
    while rx.hashes.last() != Some(&hash) {
        rx.poll(&mut p.rx, |_| {});
        assert!(Instant::now() < deadline, "no replacement at the responder");
        std::thread::sleep(Duration::from_micros(200));
    }
    assert_eq!(rx.peer, rx_peer, "same peer key after the restart");
    p.exchange(&mut tx, &mut rx, 6);
    // The new association migrates as well, and both sides agree on its successor.
    let deadline = Instant::now() + Duration::from_secs(10);
    while tx.pairs < 1 || rx.hashes.last() != tx.hashes.last() {
        tx.poll(&mut p.tx, |_| {});
        rx.poll(&mut p.rx, |_| {});
        assert!(Instant::now() < deadline, "restarted association did not migrate");
        std::thread::sleep(Duration::from_millis(1));
    }
    p.exchange(&mut tx, &mut rx, 7);
}

/// (c2) Strict responder rule: once the responder stops listening with its identity, a
/// self-migration toward it gets no ServerHello. The attempts fail silently (no events,
/// counted as failures, no KeyFetch, no endless redial), the old association carries on,
/// and listening again lets the next attempt migrate.
#[test]
fn migration_toward_a_stopped_identity_fails_and_the_old_association_carries_on() {
    let rx_key = pq_key();
    let mut p = Pair::new(vec![pq_key()], vec![rx_key.clone()], 1000, 700);
    let (tx_peer, tx_hash) = p.connect(&rx_key);
    let (rx_peer, rx_hash) = p.rx_connected();
    let mut tx = Side::new(tx_peer, tx_hash);
    let mut rx = Side::new(rx_peer, rx_hash);
    p.rx.stop_listen(rx_key.public[..].try_into().unwrap());
    let started = Instant::now();
    while p.tx.stats().pq_migration_failures < 2 {
        p.exchange(&mut tx, &mut rx, 9);
        assert!(started.elapsed() < Duration::from_secs(15), "no failed attempts");
    }
    let hellos = p.relay.client_hellos.load(Ordering::Relaxed);
    assert!(hellos > 0, "attempts were sent");
    assert_eq!((tx.pairs, rx.pairs), (0, 0), "a refused migration raises no events");
    let ts = p.tx.stats();
    assert_eq!((ts.pq_migrations, tx.hashes.len(), rx.hashes.len()), (0, 1, 1));
    // One attempt per interval, not a redial loop: ~1 attempt/s over the elapsed time.
    let attempts = ts.pq_migrations_started;
    let secs = started.elapsed().as_secs() + 2;
    assert!(attempts <= secs, "{attempts} migration attempts in ~{secs} s");
    assert_eq!(p.relay.key_fetches.load(Ordering::Relaxed), 1, "no KeyFetch for migrations");
    p.exchange(&mut tx, &mut rx, 10);

    assert!(p.rx.try_listen(&rx_key));
    let deadline = Instant::now() + Duration::from_secs(15);
    while tx.pairs == 0 || rx.pairs == 0 || tx.hashes.last() != rx.hashes.last() {
        tx.poll(&mut p.tx, |_| {});
        rx.poll(&mut p.rx, |_| {});
        assert!(Instant::now() < deadline, "no migration after listening again");
        std::thread::sleep(Duration::from_millis(1));
    }
    p.exchange(&mut tx, &mut rx, 11);
}

/// (d) IK associations never migrate, whatever the interval.
#[test]
fn ik_never_migrates() {
    let rx_key = ik_key();
    let mut p = Pair::new(vec![ik_key()], vec![rx_key.clone()], 500, 500);
    let (tx_peer, tx_hash) = p.connect(&rx_key);
    let (rx_peer, rx_hash) = p.rx_connected();
    let mut tx = Side::new(tx_peer, tx_hash);
    let mut rx = Side::new(rx_peer, rx_hash);
    std::thread::sleep(Duration::from_millis(2500));
    p.exchange(&mut tx, &mut rx, 8);
    assert_eq!((tx.pairs, rx.pairs), (0, 0));
    for s in [p.tx.stats(), p.rx.stats()] {
        assert_eq!(
            (s.pq_migrations_started, s.pq_migrations, s.pq_migration_failures),
            (0, 0, 0)
        );
    }
    assert_eq!(p.relay.client_hellos.load(Ordering::Relaxed), 0);
}

// ------------------------------------------------------------------ helpers
/// One endpoint's view of its single peer, validating lifecycle events: only
/// `Disconnected { Replaced }` immediately followed by `Connected` for the same peer
/// key with a new handshake hash.
struct Side {
    peer: ConnectionKey,
    /// Handshake hash of every association so far, oldest first.
    hashes: Vec<[u8; 64]>,
    pairs: usize,
    disconnected: bool,
}
impl Side {
    fn new(peer: ConnectionKey, hash: [u8; 64]) -> Self {
        Side { peer, hashes: vec![hash], pairs: 0, disconnected: false }
    }
    /// Drain events; messages go to `on_message`. Returns whether a replacement
    /// completed (a Connected was seen).
    fn poll(&mut self, ep: &mut LockfreeEndpoint, mut on_message: impl FnMut(Vec<u8>)) -> bool {
        let mut replaced = false;
        while let Some(ev) = ep.try_recv() {
            match ev {
                Event::Message { peer, data, .. } => {
                    assert!(!self.disconnected, "message between Disconnected and Connected");
                    assert_eq!(peer, self.peer);
                    on_message(data);
                }
                Event::Disconnected { peer, reason } => {
                    assert_eq!(peer, self.peer, "same peer key");
                    assert_eq!(reason, DisconnectReason::Replaced);
                    assert!(!self.disconnected, "two Disconnected in a row");
                    self.disconnected = true;
                }
                Event::Connected { peer, handshake_hash, .. } => {
                    assert!(self.disconnected, "Disconnected{{Replaced}} precedes Connected");
                    assert_eq!(peer, self.peer, "same peer key");
                    assert!(!self.hashes.contains(&handshake_hash), "new handshake hash");
                    self.disconnected = false;
                    self.hashes.push(handshake_hash);
                    self.pairs += 1;
                    replaced = true;
                }
                other => panic!("unexpected {}", describe(&other)),
            }
        }
        replaced
    }
}
fn record(set: &mut HashSet<(u32, u32)>) -> impl FnMut(Vec<u8>) + '_ {
    move |m| {
        set.insert(tagged(&m));
    }
}
fn tag(epoch: u32, seq: u32) -> Vec<u8> {
    let mut m = vec![0u8; 200];
    m[..4].copy_from_slice(&epoch.to_le_bytes());
    m[4..8].copy_from_slice(&seq.to_le_bytes());
    m
}
fn tagged(m: &[u8]) -> (u32, u32) {
    (u32::from_le_bytes(m[..4].try_into().unwrap()), u32::from_le_bytes(m[4..8].try_into().unwrap()))
}
fn pq_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_PQ3).unwrap()
}
fn ik_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap()
}
fn describe(ev: &Event) -> String {
    match ev {
        Event::Connected { .. } => "Connected".into(),
        Event::Disconnected { reason, .. } => format!("Disconnected({reason:?})"),
        Event::Message { .. } => "Message".into(),
        _ => "other event".into(),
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
    (CONNECT_MAGIC1_PQ3..CONNECT_MAGIC1_PQ3 + 60).contains(&sel) && (sel - CONNECT_MAGIC1_PQ3).is_multiple_of(2)
}
fn is_key_fetch(d: &[u8]) -> bool {
    let mut six = [0u8; 8];
    six[..6].copy_from_slice(&d[..6]);
    d.len() >= 6 && u64::from_le_bytes(six) == CONNECT_MAGIC1_PQ3 + 60
}

struct Relay {
    stop: Arc<AtomicBool>,
    key_fetches: Arc<AtomicU64>,
    client_hellos: Arc<AtomicU64>,
    /// Drop tx→rx ClientHello fragments (migration hellos once the connection is up).
    drop_hellos: Arc<AtomicBool>,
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
        let (st, kf, ch, dh, s) = (
            stop.clone(),
            key_fetches.clone(),
            client_hellos.clone(),
            drop_hellos.clone(),
            sock,
        );
        let join = std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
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
                    }
                }
                let _ = s.send_to(d, dst);
            }
        });
        Relay {
            stop,
            key_fetches,
            client_hellos,
            drop_hellos,
            join: Some(join),
            port,
        }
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
fn make_pump(port: u16, keys: &[IdentityKeyPair], interval_ms: u64, timeout_ms: u64) -> (Pump, LockfreeEndpoint) {
    let (pump, mut ep) = new_pump_with_options(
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
    tx_worker: Option<Worker>,
    _rx_worker: Worker,
    relay: Relay,
    tx_port: u16,
    tx_keys: Vec<IdentityKeyPair>,
    timing: (u64, u64),
}
impl Pair {
    fn new(tx_keys: Vec<IdentityKeyPair>, rx_keys: Vec<IdentityKeyPair>, interval_ms: u64, timeout_ms: u64) -> Self {
        let (tx_port, rx_port) = (free_port(), free_port());
        let a = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), tx_port);
        let b = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rx_port);
        let (rx_pump, rx) = make_pump(rx_port, &rx_keys, interval_ms, timeout_ms);
        let rx_worker = Worker::start(rx_pump, "rx-pump");
        let relay = Relay::start(a, b);
        let (tx_pump, tx) = make_pump(tx_port, &tx_keys, interval_ms, timeout_ms);
        let tx_worker = Worker::start(tx_pump, "tx-pump");
        Pair {
            tx,
            rx,
            tx_worker: Some(tx_worker),
            _rx_worker: rx_worker,
            relay,
            tx_port,
            tx_keys,
            timing: (interval_ms, timeout_ms),
        }
    }
    /// Stop the tx pump and start a fresh one (same keys, same port): a peer restart.
    fn restart_tx(&mut self, keys: Vec<IdentityKeyPair>) {
        self.tx_worker = None;
        let (pump, tx) = make_pump(self.tx_port, &keys, self.timing.0, self.timing.1);
        self.tx_keys = keys;
        self.tx = tx;
        self.tx_worker = Some(Worker::start(pump, "tx-pump-2"));
    }
    fn connect(&mut self, key: &IdentityKeyPair) -> (ConnectionKey, [u8; 64]) {
        let address = STPAddress::from(Ipv6Addr::LOCALHOST, self.relay.port, key);
        // Connect from the first tx identity with the target's magic1.
        let from = self.tx_keys.iter().find(|k| k.magic1 == key.magic1).unwrap().clone();
        assert!(self.tx.try_connect(&from, address));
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
    fn rx_connected(&mut self) -> (ConnectionKey, [u8; 64]) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            while let Some(ev) = self.rx.try_recv() {
                match ev {
                    Event::Connected { peer, handshake_hash, .. } => return (peer, handshake_hash),
                    other => panic!("unexpected {}", describe(&other)),
                }
            }
            assert!(Instant::now() < deadline, "responder confirm timeout");
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    /// Send four messages each way and wait for each. A self-migration pair seen on the
    /// way (validated by `Side`) loses what the old association had not delivered, so
    /// the message is sent again after the new Connected.
    fn exchange(&mut self, tx: &mut Side, rx: &mut Side, seed: u64) {
        for (from_tx, len) in [(true, 100), (false, 5000), (true, 70_000), (false, 300)] {
            let data = message(len, seed * 31 + len as u64);
            let deadline = Instant::now() + Duration::from_secs(20);
            let (src, dst, s_side, d_side) = if from_tx {
                (&mut self.tx, &mut self.rx, &mut *tx, &mut *rx)
            } else {
                (&mut self.rx, &mut self.tx, &mut *rx, &mut *tx)
            };
            let mut send = true;
            loop {
                if send {
                    let mut m = data.clone();
                    if src.try_send(s_side.peer, 0, Dscp::BestEffort, &mut m) {
                        send = false;
                    }
                }
                let mut got = false;
                let replaced_src = s_side.poll(src, |_| {});
                let replaced_dst = d_side.poll(dst, |m| got |= m == data);
                if got {
                    break;
                }
                send |= replaced_src || replaced_dst;
                assert!(Instant::now() < deadline, "receive timeout from_tx={from_tx} len={len}");
                std::thread::sleep(Duration::from_micros(100));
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

