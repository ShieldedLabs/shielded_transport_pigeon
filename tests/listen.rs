//! Dynamic listen identities over real UDP loopback: pumps start with no identities,
//! `try_listen` / `stop_listen` manage the identities incoming handshakes may address, and
//! `try_connect(&from, ..)` names the local identity of each outgoing association.
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::net::{Ipv6Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn ik_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap()
}
fn pq_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1(CONNECT_MAGIC1_PQ3).unwrap()
}
fn public(key: &IdentityKeyPair) -> [u8; 32] {
    key.public[..].try_into().unwrap()
}
fn free_port() -> u16 {
    UdpSocket::bind("[::1]:0").unwrap().local_addr().unwrap().port()
}

/// A pump on a free loopback port, not yet running, with `control` control-ring slots.
struct Node {
    ep: LockfreeEndpoint,
    port: u16,
    pump: Option<Pump>,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}
impl Node {
    fn with_control(control: usize) -> Self {
        let port = free_port();
        let (pump, ep) = new_pump_with_options(
            port,
            None,
            (1_000_000, 64 << 20, 64 << 20),
            1 << 20,
            NetworkThreadOptions {
                rings: RingConfig { send: 1024, control, receive: 4096 },
                ..Default::default()
            },
        );
        Node { ep, port, pump: Some(pump), stop: Arc::new(AtomicBool::new(false)), join: None }
    }
    /// Node with its pump already running on its own thread.
    fn started() -> Self {
        let mut n = Self::with_control(256);
        n.start();
        n
    }
    fn start(&mut self) {
        let mut pump = self.pump.take().unwrap();
        let stop = self.stop.clone();
        self.join = Some(
            std::thread::Builder::new()
                .name(format!("pump-{}", self.port))
                .spawn(move || {
                    while !stop.load(Ordering::Acquire) {
                        pump.run_for(Duration::from_millis(10));
                    }
                })
                .unwrap(),
        );
    }
    fn address(&self, key: &IdentityKeyPair) -> STPAddress {
        STPAddress::from(Ipv6Addr::LOCALHOST, self.port, key)
    }
    /// Wait for Connected (Ok) or ConnectFailed (Err); None when nothing arrived in `wait`.
    fn outcome(&mut self, wait: Duration) -> Option<Result<ConnectionKey, ConnectFailure>> {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            while let Some(ev) = self.ep.try_recv() {
                match ev {
                    Event::Connected { peer, .. } => return Some(Ok(peer)),
                    Event::ConnectFailed { reason, .. } => return Some(Err(reason)),
                    Event::Disconnected { reason, .. } => panic!("disconnected: {reason:?}"),
                    Event::Message { .. } => panic!("message before Connected"),
                    Event::ReceiveMaximum { .. } => panic!("unexpected ReceiveMaximum"),
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        None
    }
    fn connected(&mut self, wait: Duration) -> ConnectionKey {
        match self.outcome(wait) {
            Some(Ok(peer)) => peer,
            other => panic!("expected Connected, got {other:?}"),
        }
    }
    fn send(&mut self, peer: ConnectionKey, data: &[u8]) {
        let mut m = data.to_vec();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.ep.try_send(peer, 0, Dscp::BestEffort, &mut m) {
            assert!(Instant::now() < deadline, "send admission timeout");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    fn expect_message(&mut self, peer: ConnectionKey, data: &[u8]) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(ev) = self.ep.try_recv() {
                match ev {
                    Event::Message { peer: from, data: got } => {
                        assert_eq!((from, &got[..]), (peer, data));
                        return;
                    }
                    Event::Disconnected { reason, .. } => panic!("disconnected: {reason:?}"),
                    _ => {}
                }
            }
            assert!(Instant::now() < deadline, "receive timeout");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

/// Connect `client` (as `from`) to `server`'s `key`, then a message each way.
fn connect_and_exchange(client: &mut Node, from: &IdentityKeyPair, server: &mut Node, key: &IdentityKeyPair) {
    assert!(client.ep.try_connect(from, server.address(key)));
    let c_peer = client.connected(Duration::from_secs(20));
    let s_peer = server.connected(Duration::from_secs(20));
    client.send(c_peer, b"client to server");
    server.expect_message(s_peer, b"client to server");
    server.send(s_peer, b"server to client");
    client.expect_message(c_peer, b"server to client");
}

/// How long a refused handshake is watched: many ClientHello retransmissions.
const REFUSED: Duration = Duration::from_millis(2500);

#[test]
fn connect_before_listen_is_not_accepted_then_listen_accepts() {
    let mut server = Node::started();
    let mut client = Node::started();
    let (server_key, client_key) = (ik_key(), ik_key());
    // No identities yet: the hello is not answered.
    assert!(client.ep.try_connect(&client_key, server.address(&server_key)));
    assert!(client.outcome(REFUSED).is_none(), "connected before any listen");
    assert!(server.outcome(Duration::ZERO).is_none());
    assert!(client.ep.try_disconnect(server.address(&server_key).connection_key()));
    std::thread::sleep(Duration::from_millis(100));
    while client.ep.try_recv().is_some() {}
    // Listen after startup: a fresh connect is accepted.
    assert!(server.ep.try_listen(&server_key));
    connect_and_exchange(&mut client, &client_key, &mut server, &server_key);
}

#[test]
fn stop_listen_refuses_new_handshakes_and_keeps_associations() {
    let mut server = Node::started();
    let (mut old, mut new) = (Node::started(), Node::started());
    let (server_key, old_key, new_key) = (ik_key(), ik_key(), ik_key());
    assert!(server.ep.try_listen(&server_key));
    assert!(old.ep.try_connect(&old_key, server.address(&server_key)));
    let old_peer = old.connected(Duration::from_secs(20));
    let server_peer = server.connected(Duration::from_secs(20));

    server.ep.stop_listen(&public(&server_key));
    assert!(new.ep.try_connect(&new_key, server.address(&server_key)));
    assert!(new.outcome(REFUSED).is_none(), "accepted after stop_listen");
    assert!(server.outcome(Duration::ZERO).is_none());

    // The established association still carries traffic both ways.
    old.send(old_peer, b"still here");
    server.expect_message(server_peer, b"still here");
    server.send(server_peer, b"and back");
    old.expect_message(old_peer, b"and back");
}

#[test]
fn listen_listen_stop_race_ends_not_listening_and_stop_listen_reenables() {
    // Two control slots, pump not running: both Listen records sit in a full ring when
    // stop_listen runs, so it must work without ring space and void both records.
    let mut server = Node::with_control(2);
    let key = ik_key();
    assert!(server.ep.try_listen(&key));
    assert!(server.ep.try_listen(&key));
    assert!(!server.ep.try_listen(&key), "ring of two is full");
    server.ep.stop_listen(&public(&key));
    server.start();
    let mut client = Node::started();
    let client_key = ik_key();
    assert!(client.ep.try_connect(&client_key, server.address(&key)));
    assert!(client.outcome(REFUSED).is_none(), "listening after try_listen, try_listen, stop_listen");
    assert!(client.ep.try_disconnect(server.address(&key).connection_key()));
    std::thread::sleep(Duration::from_millis(100));
    while client.ep.try_recv().is_some() {}

    // stop_listen then try_listen (no pump turn in between of consequence): listening.
    server.ep.stop_listen(&public(&key));
    assert!(server.ep.try_listen(&key));
    connect_and_exchange(&mut client, &client_key, &mut server, &key);
}

#[test]
fn stop_then_listen_before_the_pump_runs_is_listening() {
    let mut server = Node::with_control(4);
    let key = ik_key();
    assert!(server.ep.try_listen(&key));
    server.ep.stop_listen(&public(&key));
    assert!(server.ep.try_listen(&key));
    server.start();
    let mut client = Node::started();
    let client_key = ik_key();
    connect_and_exchange(&mut client, &client_key, &mut server, &key);
}

#[test]
fn connect_from_a_non_listening_identity_works() {
    let mut server = Node::started();
    let mut client = Node::started();
    let (server_key, client_key, client_listen) = (ik_key(), ik_key(), ik_key());
    assert!(server.ep.try_listen(&server_key));
    // The client listens with another identity; it connects from one that never listened.
    assert!(client.ep.try_listen(&client_listen));
    connect_and_exchange(&mut client, &client_key, &mut server, &server_key);
}

#[test]
fn pq_identity_listen_and_connect_from_non_listening_pq_identity() {
    let mut server = Node::started();
    let mut client = Node::started();
    let (server_key, client_key) = (pq_key(), pq_key());
    assert!(server.ep.try_listen(&server_key));
    // Cold cache: KeyFetch is answered for the listening pqIK3 id, then the handshake.
    connect_and_exchange(&mut client, &client_key, &mut server, &server_key);

    // After stop_listen a new pqIK3 initiator gets neither KeyFetch nor handshake answers.
    server.ep.stop_listen(&public(&server_key));
    let mut late = Node::started();
    assert!(late.ep.try_connect(&pq_key(), server.address(&server_key)));
    match late.outcome(Duration::from_secs(40)) {
        None | Some(Err(_)) => {}
        Some(Ok(_)) => panic!("pqIK3 accepted after stop_listen"),
    }
}

#[test]
fn ik_and_pq_listen_together() {
    let mut server = Node::started();
    let mut client = Node::started();
    let (ik, pq) = (ik_key(), pq_key());
    assert!(server.ep.try_listen(&ik));
    assert!(server.ep.try_listen(&pq));
    connect_and_exchange(&mut client, &ik_key(), &mut server, &ik);
    connect_and_exchange(&mut client, &pq_key(), &mut server, &pq);
}

#[test]
fn listen_table_is_bounded_and_rejects_invalid_identities() {
    let mut node = Node::started();
    let keys: Vec<IdentityKeyPair> = (0..LISTEN_SLOTS).map(|_| ik_key()).collect();
    for key in &keys {
        assert!(node.ep.try_listen(key));
    }
    // Listening again with a listening identity reuses its slot.
    assert!(node.ep.try_listen(&keys[3]));
    let extra = ik_key();
    assert!(!node.ep.try_listen(&extra), "table of {LISTEN_SLOTS} is full");
    node.ep.stop_listen(&public(&keys[3]));
    assert!(node.ep.try_listen(&extra), "stop_listen frees the slot");

    let mut bad = ik_key();
    bad.magic1 = 0x1234;
    assert!(!node.ep.try_listen(&bad), "unknown magic1");
    let mut short = ik_key();
    short.public.truncate(16);
    assert!(!node.ep.try_listen(&short), "public key must be 32 bytes");
    let mut pq_without_keys = pq_key();
    pq_without_keys.pq = None;
    assert!(!node.ep.try_listen(&pq_without_keys), "pqIK3 needs its key triplet");
}

#[test]
fn connect_with_mismatched_or_own_identity_fails_invalid_address() {
    let mut server = Node::started();
    let mut client = Node::started();
    let server_key = ik_key();
    assert!(server.ep.try_listen(&server_key));
    // magic1 of `from` differs from the address's.
    assert!(client.ep.try_connect(&pq_key(), server.address(&server_key)));
    assert!(matches!(client.outcome(Duration::from_secs(5)), Some(Err(ConnectFailure::InvalidAddress))));
    // Self-connect guard: from.public == the address key.
    assert!(client.ep.try_connect(&server_key, server.address(&server_key)));
    assert!(matches!(client.outcome(Duration::from_secs(5)), Some(Err(ConnectFailure::InvalidAddress))));
}
