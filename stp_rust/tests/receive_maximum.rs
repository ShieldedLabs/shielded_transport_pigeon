//! Per-association receive maximum (`Control::SetReceiveMaximum`) and the
//! association-qualified controls, end to end on ::1. Ports 58100-58199.
//!
//!   cargo test --test receive_maximum -- --test-threads 1

use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const CEILING: usize = 1 << 20;
/// Fits one packet: a Whole frame (withheld when over the maximum).
const WHOLE: usize = 900;
/// Fragmented/FEC: disconnects when over the maximum.
const LARGE: usize = 20_000;

fn key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap()
}
fn make_pump(
    port: u16,
    key: &IdentityKeyPair,
    receive_maximum: Option<usize>,
) -> (Pump, LockfreeEndpoint) {
    let (pump, mut ep) = new_pump_with_options(
        port,
        None,
        (1_000_000, 64 << 20, 64 << 20),
        CEILING,
        NetworkThreadOptions {
            rings: RingConfig {
                send: 1024,
                control: 256,
                receive: 4096,
            },
            receive_maximum,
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
    fn start(mut pump: Pump) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let join = std::thread::spawn(move || {
            while !s.load(Ordering::Acquire) {
                pump.run_for(Duration::from_millis(5));
            }
        });
        Worker {
            stop,
            join: Some(join),
        }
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
fn message(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}
/// Next event within `timeout`, or None.
fn next(ep: &mut LockfreeEndpoint, timeout: Duration) -> Option<Event> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(e) = ep.try_recv() {
            return Some(e);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}
fn connected(ep: &mut LockfreeEndpoint) -> (ConnectionKey, [u8; 64]) {
    loop {
        match next(ep, Duration::from_secs(10)).expect("connect timeout") {
            Event::Connected {
                peer,
                handshake_hash,
                ..
            } => return (peer, handshake_hash),
            Event::ConnectFailed { .. } => panic!("connect failed"),
            _ => {}
        }
    }
}
struct Pair {
    tx: LockfreeEndpoint,
    rx: LockfreeEndpoint,
    _rx_worker: Worker,
    tx_worker: Option<Worker>,
    tx_key: IdentityKeyPair,
    tx_port: u16,
    rx_address: STPAddress,
    /// rx's view of tx: key and association hash.
    peer: ConnectionKey,
    hash: [u8; 64],
    /// tx's view of rx.
    tx_peer: ConnectionKey,
}
impl Pair {
    fn new(base: u16, receive_maximum: Option<usize>) -> Self {
        let rx_key = key();
        let (rx_pump, mut rx) = make_pump(base, &rx_key, receive_maximum);
        let rx_worker = Worker::start(rx_pump);
        let tx_key = key();
        let (tx_pump, mut tx) = make_pump(base + 1, &tx_key, None);
        let tx_worker = Worker::start(tx_pump);
        let rx_address = STPAddress::from(Ipv6Addr::LOCALHOST, base, &rx_key);
        assert!(tx.try_connect(&tx_key, rx_address.clone()));
        let (tx_peer, _) = connected(&mut tx);
        let (peer, hash) = connected(&mut rx);
        Pair {
            tx,
            rx,
            _rx_worker: rx_worker,
            tx_worker: Some(tx_worker),
            tx_key,
            tx_port: base + 1,
            rx_address,
            peer,
            hash,
            tx_peer,
        }
    }
    fn send(&mut self, len: usize, seed: u8) -> Vec<u8> {
        let m = message(len, seed);
        let mut copy = m.clone();
        assert!(
            self.tx
                .try_send(self.tx_peer, 0, Dscp::BestEffort, &mut copy)
        );
        m
    }
    fn set(&mut self, hash: [u8; 64], bytes: usize, token: u64) -> ReceiveMaximumResult {
        assert!(
            self.rx
                .try_set_receive_maximum(self.peer, hash, bytes, token)
        );
        loop {
            match next(&mut self.rx, Duration::from_secs(5)).expect("no completion") {
                Event::ReceiveMaximum {
                    peer,
                    handshake_hash,
                    bytes: b,
                    token: t,
                    result,
                } => {
                    assert_eq!(
                        (peer, handshake_hash, b, t),
                        (self.peer, hash, bytes, token)
                    );
                    return result;
                }
                Event::Message { .. } => {}
                _ => panic!("unexpected event before completion"),
            }
        }
    }
    /// The next rx event that is a message or a disconnect, within `timeout`.
    fn outcome(&mut self, timeout: Duration) -> Option<Event> {
        let deadline = Instant::now() + timeout;
        while let Some(e) = next(
            &mut self.rx,
            deadline.saturating_duration_since(Instant::now()),
        ) {
            if matches!(e, Event::Message { .. } | Event::Disconnected { .. }) {
                return Some(e);
            }
        }
        None
    }
    fn expect_message(&mut self, m: &[u8]) {
        match self.outcome(Duration::from_secs(10)) {
            Some(Event::Message { data, .. }) => assert_eq!(data, m),
            Some(Event::Disconnected { reason, .. }) => panic!("disconnected {reason:?}"),
            _ => panic!("message not delivered"),
        }
    }
    fn expect_oversize_disconnect(&mut self) {
        match self.outcome(Duration::from_secs(10)) {
            Some(Event::Disconnected { reason, .. }) => {
                assert_eq!(reason, DisconnectReason::TimedOut)
            }
            Some(Event::Message { data, .. }) => panic!("delivered {} bytes", data.len()),
            _ => panic!("no disconnect"),
        }
    }
    /// Restart the tx pump on the same port and key: rx sees a replacement.
    fn replace_tx(&mut self) {
        drop(self.tx_worker.take());
        let (tx_pump, mut tx) = make_pump(self.tx_port, &self.tx_key, None);
        self.tx_worker = Some(Worker::start(tx_pump));
        assert!(tx.try_connect(&self.tx_key, self.rx_address.clone()));
        let (tx_peer, _) = connected(&mut tx);
        self.tx = tx;
        self.tx_peer = tx_peer;
        // tx's Connected implies rx finished the handshake; give its pump a moment
        // to publish the replacement into the (unconsumed) event ring.
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn default_comes_from_the_construction_option() {
    let mut p = Pair::new(58100, Some(WHOLE + 100));
    let m = p.send(WHOLE, 1);
    p.expect_message(&m);
    p.send(LARGE, 2);
    p.expect_oversize_disconnect();
}

#[test]
fn raise_admits_larger_messages() {
    let mut p = Pair::new(58110, Some(WHOLE + 100));
    assert_eq!(p.set(p.hash, 2 * LARGE, 1), ReceiveMaximumResult::Applied);
    let m = p.send(LARGE, 3);
    p.expect_message(&m);
}

#[test]
fn lower_withholds_wholes_and_disconnects_on_fragments() {
    let mut p = Pair::new(58120, None);
    let m = p.send(LARGE, 4);
    p.expect_message(&m);
    assert_eq!(p.set(p.hash, 500, 2), ReceiveMaximumResult::Applied);
    // A Whole frame over the maximum is withheld (packet not acknowledged): no
    // delivery, no disconnect.
    p.send(WHOLE, 5);
    assert!(
        p.outcome(Duration::from_millis(500)).is_none(),
        "whole over maximum was delivered"
    );
    // Within the maximum still delivers.
    let small = p.send(400, 6);
    p.expect_message(&small);
    // A fragmented message over the maximum disconnects (TimedOut), like the ceiling.
    p.send(LARGE, 7);
    p.expect_oversize_disconnect();
}

#[test]
fn invalid_unknown_and_stale_requests() {
    let mut p = Pair::new(58130, None);
    assert_eq!(p.set(p.hash, 0, 1), ReceiveMaximumResult::Invalid);
    assert_eq!(p.set(p.hash, CEILING + 1, 2), ReceiveMaximumResult::Invalid);
    assert_eq!(
        p.set([7; 64], 100, 3),
        ReceiveMaximumResult::StaleAssociation
    );
    assert_eq!(p.set(p.hash, CEILING, 4), ReceiveMaximumResult::Applied);
    let other = ConnectionKey {
        ip: Ipv6Addr::LOCALHOST,
        port: 1,
        key_15_bits: 0,
    };
    assert!(p.rx.try_set_receive_maximum(other, p.hash, 100, 5));
    match next(&mut p.rx, Duration::from_secs(5)) {
        Some(Event::ReceiveMaximum {
            token: 5, result, ..
        }) => {
            assert_eq!(result, ReceiveMaximumResult::UnknownPeer)
        }
        _ => panic!("no completion"),
    }
}

/// A replacement starts from the configured initial maximum, and controls the
/// application enqueued for the old association (still holding its hash, the
/// replacement's events not yet consumed) do not touch the new one.
#[test]
fn replacement_starts_from_the_default_and_stale_controls_do_not_apply() {
    let mut p = Pair::new(58140, None);
    assert_eq!(p.set(p.hash, 500, 1), ReceiveMaximumResult::Applied);
    let old = p.hash;
    p.replace_tx();
    // Race: rx enqueues with association A's hash after the pump installed B.
    assert!(p.rx.try_set_receive_maximum(p.peer, old, 600, 2));
    assert!(p.rx.try_disconnect_association(p.peer, old));
    let mut seen = Vec::new();
    let mut new_hash = None;
    while let Some(e) = next(&mut p.rx, Duration::from_millis(500)) {
        match e {
            Event::Disconnected { reason, .. } => seen.push(format!("Disconnected {reason:?}")),
            Event::Connected { handshake_hash, .. } => {
                new_hash = Some(handshake_hash);
                seen.push("Connected".into())
            }
            Event::ReceiveMaximum { token, result, .. } => {
                seen.push(format!("ReceiveMaximum {token} {result:?}"))
            }
            _ => {}
        }
    }
    assert_eq!(
        seen,
        [
            "Disconnected Replaced",
            "Connected",
            "ReceiveMaximum 2 StaleAssociation"
        ],
    );
    let new_hash = new_hash.unwrap();
    assert_ne!(new_hash, old);
    p.hash = new_hash;
    // B is alive and at the default (ceiling) maximum, not A's 500 nor the stale 600.
    let m = p.send(LARGE, 8);
    p.expect_message(&m);
    // The new hash works.
    assert_eq!(p.set(new_hash, 500, 3), ReceiveMaximumResult::Applied);
    assert!(p.rx.try_disconnect_association(p.peer, new_hash));
    match next(&mut p.rx, Duration::from_secs(5)) {
        Some(Event::Disconnected { reason, .. }) => assert_eq!(reason, DisconnectReason::Local),
        _ => panic!("current association not disconnected"),
    }
}
