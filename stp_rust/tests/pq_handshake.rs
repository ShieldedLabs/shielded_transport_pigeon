//! pqIK3 handshake integration over real UDP loopback (docs/PQ_HANDSHAKE.md), modelled
//! on tests/min_tu.rs: two pumps on worker threads, a relay between them that drops datagrams
//! only inside explicit loss pockets (`Pockets`; never steady or random loss) and counts KeyFetchRequests.
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Selector of a KeyFetchRequest: magic1 + 2·30.
const KEY_FETCH_SELECTOR: u64 = CONNECT_MAGIC1_PQ3 + 60;

#[test]
fn cold_then_warm_cache_and_data_both_ways() {
    let rx_key = pq_key();
    let mut p = Pair::new(Loss::default(), vec![pq_key()], vec![rx_key.clone()]);
    // (a) cold cache: KeyFetch, then the handshake.
    let (tx_peer, tx_hash) = p.connect(&rx_key).expect("cold connect");
    let (rx_peer, rx_hash) = p.rx_connected();
    assert_eq!(tx_hash, rx_hash, "both sides agree on the handshake hash");
    assert_eq!(&tx_hash[32..], &[0u8; 32], "32-byte BLAKE3 hash, zero-padded");
    assert_ne!(&tx_hash[..32], &[0u8; 32]);
    assert_eq!(p.relay.key_fetches.load(Ordering::Relaxed), 1);
    p.exchange(tx_peer, rx_peer, 1);
    // (b) warm cache: a second connect to the same id sends no KeyFetchRequest. The
    // responder still holds the old association, so this also exercises PQ replacement.
    assert!(p.tx.try_disconnect(tx_peer));
    let (tx_peer, tx_hash2) = p.connect(&rx_key).expect("warm connect");
    let (rx_peer, rx_hash2) = p.rx_connected();
    assert_eq!(tx_hash2, rx_hash2);
    assert_ne!(tx_hash2, tx_hash, "fresh handshake");
    assert_eq!(p.relay.key_fetches.load(Ordering::Relaxed), 1, "cache hit skips KeyFetch");
    p.exchange(tx_peer, rx_peer, 2);
}

/// The handshake survives lost handshake datagrams. Loss comes only in pockets placed over the handshake
/// (PROTOCOL.md: never steady or random loss), each datagram inside one dropped independently with probability
/// 0.3. Lossless, the relay sees: initiator -> responder, KeyFetchRequest (0), ClientHello copy 1 (1..30), then
/// the confirmation; responder -> initiator, KeyFetchResponse copy 1 (0..7), ServerHello copy 1 (8..33), with the
/// slow KeyFetchResponse copies 2 and 3 interleaved. The seeds are chosen so that the first KeyFetchRequest is
/// lost (the doc leaves that retry to the application, §4) and every message loses fragments of its first copy.
const HS_Q: f64 = 0.3;
/// Initiator -> responder: KeyFetchRequests and ClientHello copy 1.
const HS_FWD: [(u64, u64); 1] = [(0, 31)];
/// Responder -> initiator: KeyFetchResponse copy 1, and ServerHello copy 1, which starts after the KeyFetchResponse
/// copy-2 and copy-3 datagrams that went out while the ClientHello was being repaired.
const HS_REV: [(u64, u64); 2] = [(0, 8), (16, 26)];
#[test]
fn connects_through_loss_pockets_over_the_handshake() {
    let rx_key = pq_key();
    let loss = Loss::new(Pockets::new(&HS_FWD, HS_Q, 11), Pockets::new(&HS_REV, HS_Q, 2));
    let mut p = Pair::new(loss, vec![pq_key()], vec![rx_key.clone()]);
    // A lost KeyFetchRequest fails the connect with KeyFetchFailed; retry on that only.
    let mut tx_peer = None;
    for _ in 0..10 {
        match p.connect(&rx_key) {
            Ok((peer, _)) => {
                tx_peer = Some(peer);
                break;
            }
            Err(ConnectFailure::KeyFetchFailed) => continue,
            Err(e) => panic!("connect failed: {e:?}"),
        }
    }
    let tx_peer = tx_peer.expect("connected within 10 KeyFetch attempts");
    let (rx_peer, _) = p.rx_connected();
    // The pockets are over; the keys work both ways on the lossless path.
    p.exchange(tx_peer, rx_peer, 3);
    let l = p.relay.loss.lock().unwrap();
    l.check();
    // Every drop is a 448-byte pre-connection datagram, and each handshake message lost some of its datagrams.
    let code = |six: u64| (six >> 40) & 0xff;
    let fwd: Vec<_> = l.dropped(0).collect();
    let rev: Vec<_> = l.dropped(1).collect();
    eprintln!("dropped a->b {:?}", fwd.iter().map(|r| (r.0, r.2 & 0xff)).collect::<Vec<_>>());
    eprintln!("dropped b->a {:?}", rev.iter().map(|r| (r.0, code(r.2))).collect::<Vec<_>>());
    assert!(fwd.iter().chain(&rev).all(|r| r.1 == 448), "a pocket dropped a post-handshake datagram");
    assert!(fwd.iter().any(|r| r.2 == KEY_FETCH_SELECTOR), "no KeyFetchRequest lost");
    assert_eq!(p.relay.key_fetches.load(Ordering::Relaxed), 2, "one KeyFetchRequest lost, the retry got through");
    assert!(fwd.iter().any(|r| r.2 != KEY_FETCH_SELECTOR), "no ClientHello fragment lost");
    assert!(rev.iter().any(|r| (0x40..0x48).contains(&code(r.2))), "no KeyFetchResponse fragment lost");
    assert!(rev.iter().any(|r| code(r.2) < 26), "no ServerHello fragment lost");
}

#[test]
fn wrong_id_fails_with_key_fetch_failure() {
    let rx_key = pq_key();
    let mut p = Pair::new(Loss::default(), vec![pq_key()], vec![rx_key]);
    let stranger = pq_key();
    let started = Instant::now();
    assert_eq!(p.connect(&stranger).unwrap_err(), ConnectFailure::KeyFetchFailed);
    // One request; the responder does not answer unknown ids. Failure after ~1.3 s.
    assert_eq!(p.relay.key_fetches.load(Ordering::Relaxed), 1);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn ik_and_pq_coexist_in_one_pump() {
    let (rx_pq, rx_ik) = (pq_key(), ik_key());
    let mut p = Pair::new(Loss::default(), vec![pq_key(), ik_key()], vec![rx_pq.clone(), rx_ik.clone()]);
    let (tx_ik_peer, ik_hash) = p.connect(&rx_ik).expect("IK connect");
    let (rx_ik_peer, _) = p.rx_connected();
    assert_ne!(&ik_hash[32..], &[0u8; 32], "IK keeps its 64-byte BLAKE2b hash");
    assert_eq!(p.relay.key_fetches.load(Ordering::Relaxed), 0);
    let (tx_pq_peer, _) = p.connect(&rx_pq).expect("PQ connect");
    let (rx_pq_peer, _) = p.rx_connected();
    assert_ne!(tx_ik_peer, tx_pq_peer);
    p.exchange(tx_ik_peer, rx_ik_peer, 4);
    p.exchange(tx_pq_peer, rx_pq_peer, 5);
}

#[test]
fn simultaneous_initiation_resolves_to_one_association() {
    let (tx_key, rx_key) = (pq_key(), pq_key());
    let mut p = Pair::new(Loss::default(), vec![tx_key.clone()], vec![rx_key.clone()]);
    // Both connect to each other through the relay at once; the smaller id responds.
    assert!(p.tx.try_connect(&tx_key, STPAddress::from(Ipv6Addr::LOCALHOST, p.relay.port, &rx_key)));
    assert!(p.rx.try_connect(&rx_key, STPAddress::from(Ipv6Addr::LOCALHOST, p.relay.port, &tx_key)));
    let wait = |ep: &mut LockfreeEndpoint| {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(ev) = ep.try_recv() {
                match ev {
                    Event::Connected { peer, handshake_hash, .. } => return (peer, handshake_hash),
                    _ => panic!("unexpected event before Connected"),
                }
            }
            assert!(Instant::now() < deadline, "simultaneous connect timeout");
            std::thread::sleep(Duration::from_micros(200));
        }
    };
    let (tx_peer, tx_hash) = wait(&mut p.tx);
    let (rx_peer, rx_hash) = wait(&mut p.rx);
    assert_eq!(tx_hash, rx_hash, "one handshake, not two");
    p.exchange(tx_peer, rx_peer, 6);
    std::thread::sleep(Duration::from_millis(300));
    assert!(p.tx.try_recv().is_none() && p.rx.try_recv().is_none(), "no second association");
}

/// pqIK3 offers all 64 configured IDs (513-byte offer); a responder supporting only the
/// 64th picks it. The same 64-ID list makes a Noise IK connect fail (32-slot offer,
/// never truncated) without disturbing the pump.
#[test]
fn pq_offers_64_ids_and_ik_refuses_more_than_32() {
    let ids: Vec<u64> = (1..=64u64).map(|i| 0x5eed_0000_0000_0000 + i).collect();
    let (rx_pq, rx_ik) = (pq_key(), ik_key());
    let mut p = Pair::with_protocols(
        Loss::default(),
        vec![pq_key(), ik_key()],
        vec![rx_pq.clone(), rx_ik.clone()],
        ids.clone(),
        vec![ids[63]],
    );
    assert_eq!(p.connect(&rx_ik).unwrap_err(), ConnectFailure::InvalidAddress);
    let (tx_peer, tx_hash) = p.connect(&rx_pq).expect("PQ connect with 64 offered IDs");
    let (rx_peer, rx_hash) = p.rx_connected();
    assert_eq!(tx_hash, rx_hash);
    assert_eq!(p.tx_magic2, ids[63]);
    assert_eq!(p.rx_magic2, ids[63]);
    p.exchange(tx_peer, rx_peer, 6);
}

/// 33 configured IDs: the IK connect fails at once (config error path), 32 still connect.
#[test]
fn ik_connect_with_33_ids_fails() {
    let ids: Vec<u64> = (1..=33u64).map(|i| 0x1d00 + i).collect();
    let rx_ik = ik_key();
    let mut p =
        Pair::with_protocols(Loss::default(), vec![ik_key()], vec![rx_ik.clone()], ids.clone(), vec![ids[31]]);
    assert_eq!(p.connect(&rx_ik).unwrap_err(), ConnectFailure::InvalidAddress);
    let rx_ik = ik_key();
    let mut p = Pair::with_protocols(
        Loss::default(),
        vec![ik_key()],
        vec![rx_ik.clone()],
        ids[..32].to_vec(),
        vec![ids[31]],
    );
    p.connect(&rx_ik).expect("IK connect with 32 IDs");
    assert_eq!(p.tx_magic2, ids[31]);
}

// ------------------------------------------------------------------ helpers
fn pq_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_PQ3).unwrap()
}
fn ik_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap()
}

/// Loss pockets for one direction (PROTOCOL.md: never steady or random loss). The path is lossless except inside
/// a few short pockets, as when a flow probes above a bottleneck's capacity: `at` lists each pocket as (first
/// datagram index, length), indices counted in that direction from 0 when the pair starts. Inside a pocket each
/// datagram is dropped independently with probability `q`, drawn from a seeded xorshift that advances only inside
/// pockets. Outside every pocket nothing is dropped.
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
/// Pocket schedule per direction ([a -> b, b -> a]) and what the relay saw.
#[derive(Default, Debug)]
struct Loss {
    pockets: [Pockets; 2],
    seen: [u64; 2],
    /// (index, UDP payload length, first six bytes) of every datagram, per direction, and whether it was dropped.
    trace: [Vec<(u64, u32, u64, bool)>; 2],
}
impl Loss {
    fn new(a_to_b: Pockets, b_to_a: Pockets) -> Self {
        Loss { pockets: [a_to_b, b_to_a], ..Default::default() }
    }
    fn dropped(&self, d: usize) -> impl Iterator<Item = &(u64, u32, u64, bool)> {
        self.trace[d].iter().filter(|r| r.3)
    }
    /// Every drop was inside a pocket, every pocket was passed in full, and each dropped at least one datagram.
    fn check(&self) {
        for d in 0..2 {
            let p = &self.pockets[d];
            let mut per = vec![0u64; p.at.len()];
            for &(i, ..) in self.dropped(d) {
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
    key_fetches: Arc<AtomicU64>,
    loss: Arc<Mutex<Loss>>,
    join: Option<std::thread::JoinHandle<()>>,
    port: u16,
}
impl Relay {
    /// Forwards between `a` and `b`, dropping only what the `loss` pockets name.
    fn start(loss: Loss, a: SocketAddr, b: SocketAddr) -> Self {
        let sock = UdpSocket::bind("[::1]:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let key_fetches = Arc::new(AtomicU64::new(0));
        let loss = Arc::new(Mutex::new(loss));
        let (st, kf, sched) = (stop.clone(), key_fetches.clone(), loss.clone());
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
                let mut six = [0u8; 8];
                six[..len.min(6)].copy_from_slice(&buf[..len.min(6)]);
                let six = u64::from_le_bytes(six);
                if six == KEY_FETCH_SELECTOR {
                    kf.fetch_add(1, Ordering::Relaxed);
                }
                {
                    let mut l = sched.lock().unwrap();
                    let i = l.seen[dir];
                    l.seen[dir] += 1;
                    let drop = l.pockets[dir].drops(i);
                    l.trace[dir].push((i, len as u32, six, drop));
                    if drop {
                        continue;
                    }
                }
                let _ = sock.send_to(&buf[..len], dst);
            }
        });
        Relay { stop, key_fetches, loss, join: Some(join), port }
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
        1 << 20,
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
    fn new(loss: Loss, tx_keys: Vec<IdentityKeyPair>, rx_keys: Vec<IdentityKeyPair>) -> Self {
        let default = NetworkThreadOptions::default().application_protocols;
        Self::with_protocols(loss, tx_keys, rx_keys, default.clone(), default)
    }
    fn with_protocols(
        loss: Loss,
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
        let relay = Relay::start(loss, a, b);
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

