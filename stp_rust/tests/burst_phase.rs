//! Outage probes against periodic burst loss (fix-burst-stall). A loopback relay blacks out both
//! directions for 2.5 s in the middle of a 1 MB transfer, so the sender enters outage (2 s of ACK
//! silence). From then on, sender -> receiver loses a burst of up to 4 consecutive datagrams every
//! 50 ms (time-based: a burst that finds the link idle for 5 ms is spent), with the burst schedule
//! anchored at the first datagram after the blackout. The path delivers about 90% of the datagrams
//! of a sparse sender. With an exact 250 ms * 2^k / 3.9 s probe ladder, every outage probe landed in
//! a burst window, and the outage never ended (the transfer stalled until outage expiry). With
//! jittered probes the outage resumes and the message completes.
//!   cargo test --release --test burst_phase
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PERIOD: Duration = Duration::from_millis(50);
const WINDOW: Duration = Duration::from_millis(5);
const BURST: u32 = 4;
const BLACKOUT: Duration = Duration::from_millis(2500);

struct Relay {
    stop: Arc<AtomicBool>,
    /// The a->b datagram index at which the blackout starts (u64::MAX: never).
    blackout_at: Arc<AtomicU64>,
    /// a->b datagrams dropped after the blackout, and seen after it.
    burst_dropped: Arc<AtomicU64>,
    burst_seen: Arc<AtomicU64>,
    join: Option<std::thread::JoinHandle<()>>,
    port: u16,
}
impl Relay {
    fn start(a: SocketAddr, b: SocketAddr) -> Self {
        let sock = UdpSocket::bind("[::1]:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let blackout_at = Arc::new(AtomicU64::new(u64::MAX));
        let burst_dropped = Arc::new(AtomicU64::new(0));
        let burst_seen = Arc::new(AtomicU64::new(0));
        let (st, bo, bd, bs) = (stop.clone(), blackout_at.clone(), burst_dropped.clone(), burst_seen.clone());
        let join = std::thread::spawn(move || {
            let mut buf = vec![0u8; 65536];
            let mut fwd_seen = 0u64;
            let mut blackout_start: Option<Instant> = None;
            // (start of the current burst window, datagrams it may still drop)
            let mut anchor: Option<Instant> = None;
            let mut window = (Instant::now(), 0u32);
            while !st.load(Ordering::Relaxed) {
                let Ok((len, src)) = sock.recv_from(&mut buf) else { continue };
                let (fwd, dst) = if src == a {
                    (true, b)
                } else if src == b {
                    (false, a)
                } else {
                    continue;
                };
                let now = Instant::now();
                if fwd {
                    if fwd_seen == bo.load(Ordering::Relaxed) {
                        blackout_start = Some(now);
                    }
                    fwd_seen += 1;
                }
                let drop = match blackout_start {
                    Some(s) if now < s + BLACKOUT => true,
                    Some(_) if fwd => {
                        bs.fetch_add(1, Ordering::Relaxed);
                        let base = *anchor.get_or_insert(now);
                        let k = (now - base).as_nanos() / PERIOD.as_nanos();
                        let start = base + PERIOD * k as u32;
                        if start != window.0 {
                            window = (start, BURST);
                        }
                        let hit = now - start < WINDOW && window.1 > 0;
                        if hit {
                            window.1 -= 1;
                            bd.fetch_add(1, Ordering::Relaxed);
                        }
                        hit
                    }
                    _ => false,
                };
                if !drop {
                    let _ = sock.send_to(&buf[..len], dst);
                }
            }
        });
        Relay { stop, blackout_at, burst_dropped, burst_seen, join: Some(join), port }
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
fn ik_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap()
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

#[test]
fn outage_probes_escape_periodic_bursts() {
    let (tx_port, rx_port) = (free_port(), free_port());
    let a = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), tx_port);
    let b = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), rx_port);
    let rx_key = ik_key();
    let (rx_pump, mut rx) = make_pump(rx_port, vec![rx_key.clone()]);
    let _rx_worker = Worker::start(rx_pump, "rx-pump");
    let relay = Relay::start(a, b);
    let tx_key = ik_key();
    let (tx_pump, mut tx) = make_pump(tx_port, vec![tx_key.clone()]);
    let _tx_worker = Worker::start(tx_pump, "tx-pump");
    assert!(tx.try_connect(&tx_key, STPAddress::from(Ipv6Addr::LOCALHOST, relay.port, &rx_key)));
    let peer = wait_connected(&mut tx);
    wait_connected(&mut rx);

    // Black out 2.5 s, 100 datagrams into the transfer (counted from here).
    relay.blackout_at.store(100, Ordering::Relaxed);
    let data: Vec<u8> = (0..1_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    let mut m = data.clone();
    let start = Instant::now();
    while !tx.try_send(peer, 0, Dscp::BestEffort, &mut m) {
        assert!(start.elapsed() < Duration::from_secs(5), "send admission timeout");
        std::thread::sleep(Duration::from_micros(100));
    }
    // Outage expiry is 120 s; a resumed outage finishes well inside 30 s.
    let deadline = start + Duration::from_secs(30);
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
        assert!(
            Instant::now() < deadline,
            "1 MB message stalled: {} of {} sender datagrams after the blackout lost to the periodic bursts",
            relay.burst_dropped.load(Ordering::Relaxed),
            relay.burst_seen.load(Ordering::Relaxed),
        );
        std::thread::sleep(Duration::from_micros(200));
    }
    eprintln!(
        "delivered after {:?}; {} of {} sender datagrams after the blackout lost to the periodic bursts",
        start.elapsed(),
        relay.burst_dropped.load(Ordering::Relaxed),
        relay.burst_seen.load(Ordering::Relaxed),
    );
}
