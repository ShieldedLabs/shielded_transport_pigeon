//! PQ startup unit geometry (PROTOCOL.md "PQ FEC", "Units": startup geometry hold). A PQ connection starts at
//! TU 448, where S is 768 and every symbol is a two-piece train. A message of up to 32 MiB is one unit whose S is
//! fixed when the unit is cut; cut before the 1204/1452 startup trials settle, a 2 MB message carries 2605 S = 768
//! symbols for its whole life (each a two-piece train while the TU is 448, one 768-byte symbol per datagram once
//! it is 1452), instead of 1421 S = 1408 symbols. Over a path whose RTT exceeds the time to admit the message, the cut always came first. A loopback relay
//! with a fixed one-way delay (no loss at all) shows it; the 1204 trial needs one RTT to be acknowledged.
//!   cargo test --release --test pq_geometry
//!   STP_GEOM_LEN=10000000 STP_GEOM_DELAY_MS=10 STP_GEOM_DROP=1204 STP_GEOM_RUNS=5 \
//!     cargo test --release --test pq_geometry -- --ignored --nocapture repro   (measurement)
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// Per-direction counters: [a -> b, b -> a].
#[derive(Default)]
struct Counts {
    datagrams: [AtomicU64; 2],
    /// a -> b datagrams of at least 1204 bytes.
    large: AtomicU64,
    max_len: [AtomicU64; 2],
}
struct Relay {
    stop: Arc<AtomicBool>,
    counts: Arc<Counts>,
    /// a -> b datagrams dropped by the targeted drop (at most one) or the size black hole.
    dropped: Arc<AtomicU64>,
    joins: Vec<std::thread::JoinHandle<()>>,
    port: u16,
}
impl Relay {
    /// Forwards between `a` and `b`, each datagram held `delay` (constant, so order is kept). When `drop_len` is
    /// non-zero the first a -> b datagram of exactly that length is dropped (a single targeted drop, never random
    /// loss). When `blackhole` is non-zero every a -> b datagram of at least that length is dropped (a PMTU black
    /// hole). Nothing else is lost.
    fn start(a: SocketAddr, b: SocketAddr, delay: Duration, drop_len: u64, blackhole: u64) -> Self {
        let sock = bind_free();
        sock.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
        let port = sock.local_addr().unwrap().port();
        let out = sock.try_clone().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let counts = Arc::new(Counts::default());
        let dropped = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::channel::<(Instant, SocketAddr, Vec<u8>)>();
        let (st, c, d) = (stop.clone(), counts.clone(), dropped.clone());
        let recv = std::thread::spawn(move || {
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
                c.datagrams[dir].fetch_add(1, Ordering::Relaxed);
                c.max_len[dir].fetch_max(len as u64, Ordering::Relaxed);
                if dir == 0 && len >= 1204 {
                    c.large.fetch_add(1, Ordering::Relaxed);
                }
                if dir == 0 && drop_len != 0 && len as u64 == drop_len && d.load(Ordering::Relaxed) == 0 {
                    d.store(1, Ordering::Relaxed);
                    continue;
                }
                if dir == 0 && blackhole != 0 && len as u64 >= blackhole {
                    d.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let _ = tx.send((Instant::now() + delay, dst, buf[..len].to_vec()));
            }
        });
        let st = stop.clone();
        let send = std::thread::spawn(move || {
            while !st.load(Ordering::Relaxed) {
                let Ok((at, dst, bytes)) = rx.recv_timeout(Duration::from_millis(5)) else { continue };
                let now = Instant::now();
                if at > now {
                    std::thread::sleep(at - now);
                }
                let _ = out.send_to(&bytes, dst);
            }
        });
        Relay { stop, counts, dropped, joins: vec![recv, send], port }
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for j in self.joins.drain(..) {
            let _ = j.join();
        }
    }
}
/// A free UDP port in 50000..=50999 (this suite stays inside that range; STP_GEOM_PORT_BASE moves the
/// 1000-port window), from a per-process, per-call offset.
fn free_port() -> u16 {
    bind_free().local_addr().unwrap().port()
}
fn bind_free() -> UdpSocket {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let base = u64::from(std::process::id()) * 37;
    let window = std::env::var("STP_GEOM_PORT_BASE").ok().and_then(|v| v.parse().ok()).unwrap_or(50_000u16);
    for _ in 0..1000 {
        let port = window + ((base + NEXT.fetch_add(1, Ordering::Relaxed)) % 1000) as u16;
        if let Ok(s) = UdpSocket::bind(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port)) {
            return s;
        }
    }
    panic!("no free UDP port in {window}..{}", window + 1000);
}
fn make_pump(port: u16, key: &IdentityKeyPair, maximum: usize) -> (Pump, LockfreeEndpoint) {
    let (pump, mut ep) = new_pump_with_options(
        port,
        None,
        (1_000_000, 64 << 20, 64 << 20),
        maximum,
        NetworkThreadOptions {
            rings: RingConfig { send: 1024, control: 256, receive: 4096 },
            ..Default::default()
        },
    );
    assert!(ep.try_listen(key));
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
fn key(magic1: u64) -> IdentityKeyPair {
    new_keypair_from_connect_magic1(magic1).unwrap()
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

/// What one transfer did: elapsed time, a -> b datagrams during it, how many of them were >= 1204 bytes, the
/// largest a -> b datagram, and whether the targeted drop happened.
#[derive(Debug)]
struct Run {
    elapsed: Duration,
    datagrams: u64,
    large: u64,
    max_len: u64,
    dropped: u64,
}

/// Connects tx -> rx (magic1 `magic1`) through a relay with one-way `delay` and an optional targeted drop, sends
/// one `len`-byte message as soon as the initiator reports Connected, and waits for it.
fn transfer(magic1: u64, len: usize, delay: Duration, drop_len: u64, blackhole: u64, timeout: Duration) -> Run {
    let (tx_port, rx_port) = (free_port(), free_port());
    let a = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), tx_port);
    let b = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rx_port);
    let maximum = len.max(1 << 20);
    let rx_key = key(magic1);
    let (rx_pump, mut rx) = make_pump(rx_port, &rx_key, maximum);
    let _rx_worker = Worker::start(rx_pump, "rx-pump");
    let relay = Relay::start(a, b, delay, drop_len, blackhole);
    let tx_key = key(magic1);
    let (tx_pump, mut tx) = make_pump(tx_port, &tx_key, maximum);
    let _tx_worker = Worker::start(tx_pump, "tx-pump");
    assert!(tx.try_connect(&tx_key, STPAddress::from(Ipv6Addr::LOCALHOST, relay.port, &rx_key)));
    let peer = wait_connected(&mut tx);
    let data = message(len, len as u64);
    let mut m = data.clone();
    let d0 = relay.counts.datagrams[0].load(Ordering::Relaxed);
    let l0 = relay.counts.large.load(Ordering::Relaxed);
    let start = Instant::now();
    while !tx.try_send(peer, 0, Dscp::BestEffort, &mut m) {
        assert!(start.elapsed() < Duration::from_secs(5), "send admission timeout");
        std::thread::sleep(Duration::from_micros(100));
    }
    loop {
        if let Some(ev) = rx.try_recv() {
            match ev {
                Event::Message { data: got, .. } => {
                    assert!(got == data, "message corrupted");
                    break;
                }
                Event::Disconnected { reason, .. } => panic!("disconnected: {reason:?}"),
                _ => {}
            }
        }
        assert!(start.elapsed() < timeout, "{len}-byte message not delivered in {timeout:?}");
        std::thread::sleep(Duration::from_micros(100));
    }
    Run {
        elapsed: start.elapsed(),
        datagrams: relay.counts.datagrams[0].load(Ordering::Relaxed) - d0,
        large: relay.counts.large.load(Ordering::Relaxed) - l0,
        max_len: relay.counts.max_len[0].load(Ordering::Relaxed),
        dropped: relay.dropped.load(Ordering::Relaxed),
    }
}

const LEN: usize = 2_000_000;

/// 40 ms RTT, no loss: the 2 MB unit is cut after the startup trials settle, at S 1408 (K 1421, ~1700 datagrams
/// with repairs). Cut at the startup TU it is S 768, K 2605: ~2900 datagrams even at TU 1452.
#[test]
fn pq_unit_waits_for_startup_trials_on_a_delayed_path() {
    let r = transfer(CONNECT_MAGIC1_PQ3, LEN, Duration::from_millis(20), 0, 0, Duration::from_secs(60));
    eprintln!("PQ 2 MB over 40 ms RTT: {r:?}");
    assert!(
        r.datagrams < 2200 && r.large * 10 > r.datagrams * 9,
        "the unit was cut at the startup TU: {r:?}"
    );
}

/// A lost first trial must not hold a message forever: the hold ends when the 1204 trial is given up, and the
/// message goes at the TU then in force.
#[test]
fn pq_lost_trial_does_not_stall() {
    let r = transfer(CONNECT_MAGIC1_PQ3, LEN, Duration::ZERO, 1204, 0, Duration::from_secs(60));
    eprintln!("PQ 2 MB, loopback, first 1204 datagram dropped: {r:?}");
    assert_eq!(r.dropped, 1, "the 1204 trial was sent and dropped");
    assert!(r.elapsed < Duration::from_secs(5), "the hold outlived the trial's give-up: {r:?}");
}

/// Noise IK over the same delayed path still delivers (its startup guard is the eight-symbol unit cap).
#[test]
fn ik_delayed_path_unchanged() {
    let r = transfer(
        CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b,
        LEN,
        Duration::from_millis(20),
        0,
        0,
        Duration::from_secs(60),
    );
    eprintln!("IK 2 MB over 40 ms RTT: {r:?}");
}

/// Measurement: STP_GEOM_LEN bytes (default 10 MB), STP_GEOM_DELAY_MS one-way delay (default 0),
/// STP_GEOM_DROP the length of the one a -> b datagram to drop (default none), STP_GEOM_RUNS runs (default 5),
/// STP_GEOM_BLACKHOLE drops every a -> b datagram of at least that length (default none), STP_GEOM_IK=1 for Noise IK.
#[test]
#[ignore = "measurement; run with --release -- --ignored --nocapture repro"]
fn repro() {
    let var = |n: &str, d: u64| std::env::var(n).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    let len = var("STP_GEOM_LEN", 10_000_000) as usize;
    let delay = Duration::from_millis(var("STP_GEOM_DELAY_MS", 0));
    let drop_len = var("STP_GEOM_DROP", 0);
    let blackhole = var("STP_GEOM_BLACKHOLE", 0);
    let magic1 = if var("STP_GEOM_IK", 0) == 1 {
        CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b
    } else {
        CONNECT_MAGIC1_PQ3
    };
    for i in 0..var("STP_GEOM_RUNS", 5) {
        let r = transfer(magic1, len, delay, drop_len, blackhole, Duration::from_secs(300));
        eprintln!(
            "run {i}: len {len} delay {delay:?} drop {drop_len} blackhole {blackhole}: {:.3} s, {} datagrams a->b ({} >= 1204 B), max {} B, dropped {}",
            r.elapsed.as_secs_f64(),
            r.datagrams,
            r.large,
            r.max_len,
            r.dropped
        );
    }
}
