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
        Self::on_port(free_port(), control)
    }
    fn on_port(port: u16, control: usize) -> Self {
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

/// Strict responder rule: after `stop_listen` a restarted peer (same key, same address) gets
/// no answer, so it cannot replace the established association; the server sees no events.
/// Listening again lets the same restart replace it (Disconnected{Replaced} + Connected).
#[test]
fn restart_replacement_toward_a_stopped_identity_is_refused() {
    let mut server = Node::started();
    let mut client = Node::started();
    let client_port = client.port;
    let (server_key, client_key) = (ik_key(), ik_key());
    assert!(server.ep.try_listen(&server_key));
    connect_and_exchange(&mut client, &client_key, &mut server, &server_key);

    server.ep.stop_listen(&public(&server_key));
    drop(client);
    // The restarted client: same port, same identity, a fresh pump.
    let mut client = Node::on_port(client_port, 256);
    client.start();
    let queued = server.ep.stats().hello_queued;
    assert!(client.ep.try_connect(&client_key, server.address(&server_key)));
    assert!(client.outcome(REFUSED).is_none(), "replacement answered by a stopped identity");
    assert!(server.ep.try_recv().is_none(), "server saw an event for a refused replacement");
    assert_eq!(server.ep.stats().hello_queued, queued, "a refused hello costs no handshake");
    assert!(client.ep.try_disconnect(server.address(&server_key).connection_key()));
    std::thread::sleep(Duration::from_millis(100));
    while client.ep.try_recv().is_some() {}

    // Listening again: the same restart now replaces the old association.
    assert!(server.ep.try_listen(&server_key));
    assert!(client.ep.try_connect(&client_key, server.address(&server_key)));
    let c_peer = client.connected(Duration::from_secs(20));
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut replaced = false;
    let s_peer = loop {
        match server.ep.try_recv() {
            Some(Event::Disconnected { reason, .. }) => {
                assert_eq!(reason, DisconnectReason::Replaced);
                replaced = true;
            }
            Some(Event::Connected { peer, .. }) => break peer,
            Some(_) => {}
            None => std::thread::sleep(Duration::from_millis(1)),
        }
        assert!(Instant::now() < deadline, "no replacement after listening again");
    };
    assert!(replaced, "Connected without Disconnected{{Replaced}}");
    client.send(c_peer, b"after restart");
    server.expect_message(s_peer, b"after restart");
    server.send(s_peer, b"welcome back");
    client.expect_message(c_peer, b"welcome back");
}

/// Two IK keys, the first with the larger 32-byte public key when `first_larger`.
fn ordered_ik_keys(first_larger: bool) -> (IdentityKeyPair, IdentityKeyPair) {
    let (x, y) = (ik_key(), ik_key());
    if (x.public > y.public) == first_larger { (x, y) } else { (y, x) }
}
/// No further event on either node for `wait`: no second association, failure or loop.
fn quiet(nodes: [&mut Node; 2], wait: Duration) {
    std::thread::sleep(wait);
    for n in nodes {
        if let Some(ev) = n.ep.try_recv() {
            panic!("unexpected event after settling: {}", match ev {
                Event::Connected { .. } => "Connected",
                Event::ConnectFailed { .. } => "ConnectFailed",
                Event::Disconnected { .. } => "Disconnected",
                Event::Message { .. } => "Message",
                Event::ReceiveMaximum { .. } => "ReceiveMaximum",
            });
        }
    }
}

/// Strict responder rule, simultaneous connect: `a` listens, `b` does not, and `a` has the
/// larger key, so the IK tie-break makes `a` the responder to `b`'s hello; `a`'s own hello
/// toward `b`'s non-listening key is never answered. The pair resolves through `b`'s attempt:
/// one Connected on each side and traffic both ways.
#[test]
fn simultaneous_connect_toward_a_non_listening_smaller_key_resolves() {
    let mut a = Node::started();
    let mut b = Node::started();
    let (a_key, b_key) = ordered_ik_keys(true);
    assert!(a.ep.try_listen(&a_key));
    assert!(a.ep.try_connect(&a_key, b.address(&b_key)));
    assert!(b.ep.try_connect(&b_key, a.address(&a_key)));
    let b_peer = b.connected(Duration::from_secs(20));
    let a_peer = a.connected(Duration::from_secs(20));
    a.send(a_peer, b"a to b");
    b.expect_message(b_peer, b"a to b");
    b.send(b_peer, b"b to a");
    a.expect_message(a_peer, b"b to a");
    quiet([&mut a, &mut b], Duration::from_millis(1500));
}

/// Strict responder rule, the other order (accepted limitation): `a` listens with the
/// SMALLER key, `b` does not listen. The tie-break leaves answering to the larger side `b`,
/// which is not listening, and `a` ignores `b`'s hello as the smaller side: nobody answers.
/// Both attempts end in ConnectFailed{TimedOut} at the connect timeout, nothing else follows.
#[test]
fn simultaneous_connect_toward_a_non_listening_larger_key_times_out_on_both_sides() {
    let mut a = Node::started();
    let mut b = Node::started();
    let (a_key, b_key) = ordered_ik_keys(false);
    assert!(a.ep.try_listen(&a_key));
    assert!(a.ep.try_connect(&a_key, b.address(&b_key)));
    assert!(b.ep.try_connect(&b_key, a.address(&a_key)));
    let started = Instant::now();
    let a_outcome = a.outcome(Duration::from_secs(60));
    let b_outcome = b.outcome(Duration::from_secs(60));
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_secs(25), "failed before the connect timeout: {elapsed:?}");
    assert!(matches!(a_outcome, Some(Err(ConnectFailure::TimedOut))), "a: {a_outcome:?}");
    assert!(matches!(b_outcome, Some(Err(ConnectFailure::TimedOut))), "b: {b_outcome:?}");
    quiet([&mut a, &mut b], Duration::from_millis(1500));
}

/// The developer plaintext mode was removed in 9.0.0. Its selector `0x1f34a6ae39ab` is reserved:
/// an identity using it cannot listen or connect, and a former plaintext ClientHello (selector,
/// public key, application offer: 295 bytes) addressed to a listening pump is dropped silently,
/// with no response and no state, like any unknown selector. Noise IK still connects afterwards.
#[test]
fn former_plaintext_selector_is_reserved_and_its_hello_is_dropped_silently() {
    const FORMER_PLAINTEXT: u64 = 0x1f34_a6ae_39ab;
    let mut server = Node::started();
    let mut client = Node::started();
    let server_key = ik_key();
    assert!(server.ep.try_listen(&server_key));

    let mut plain = ik_key();
    plain.magic1 = FORMER_PLAINTEXT;
    assert!(!server.ep.try_listen(&plain), "reserved selector cannot listen");
    assert_eq!(crypto_string_from_connect_magic1(FORMER_PLAINTEXT), None);
    assert_eq!(total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(FORMER_PLAINTEXT), None);
    let mut plain_address = server.address(&server_key);
    plain_address.magic1 = FORMER_PLAINTEXT;
    assert!(client.ep.try_connect(&plain, plain_address));
    assert!(matches!(client.outcome(Duration::from_secs(5)), Some(Err(ConnectFailure::InvalidAddress))));

    // Raw former-plaintext ClientHello toward the listening pump, retransmitted.
    let sock = UdpSocket::bind("[::1]:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    let mut hello = Vec::with_capacity(295);
    hello.extend_from_slice(&FORMER_PLAINTEXT.to_le_bytes()[..6]);
    hello.extend_from_slice(&plain.public);
    hello.extend_from_slice(&build_magic2_client_block());
    assert_eq!(hello.len(), 295);
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        sock.send_to(&hello, ("::1", server.port)).unwrap();
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            panic!("reply of {n} bytes to a reserved-selector hello");
        }
    }
    assert!(server.outcome(Duration::from_millis(200)).is_none(), "no event for a dropped hello");

    connect_and_exchange(&mut client, &ik_key(), &mut server, &server_key);
}
