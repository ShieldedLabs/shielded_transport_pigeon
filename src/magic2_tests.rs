//! Application negotiation tests use neutral localhost sockets and the public pump API.
use super::*;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const NOISE: u64 = CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b;
const PLAIN: u64 = CONNECT_MAGIC1_PLAIN_TEXT;
const CROSS: u64 = MAGIC2_APP_CROSSLINK;
const CURSUS: u64 = MAGIC2_APP_CURSUS;
fn key(byte: u8, magic1: u64) -> IdentityKeyPair {
    IdentityKeyPair {
        magic1,
        private: vec![byte; 32],
        public: curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped([byte; 32])
            .to_bytes()
            .to_vec(),
    }
}
fn socket() -> UdpSocket {
    let s = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    s.set_nonblocking(true).unwrap();
    s
}
fn free_port() -> u16 {
    socket().local_addr().unwrap().port()
}
fn address(k: &IdentityKeyPair, port: u16) -> STPAddress {
    STPAddress {
        ip: Ipv6Addr::LOCALHOST,
        port,
        magic1: k.magic1,
        key: k.public.clone(),
    }
}
fn options(ids: &[u64]) -> NetworkThreadOptions {
    NetworkThreadOptions {
        application_protocols: ids.to_vec(),
        bind_ip: Some(Ipv6Addr::LOCALHOST.into()),
        ..Default::default()
    }
}
fn pump(k: &IdentityKeyPair, port: u16, ids: &[u64]) -> (Pump, LockfreeEndpoint) {
    new_pump_with_options(
        vec![k.clone()],
        port,
        None,
        (100_000, 4096, 65536),
        4096,
        options(ids),
    )
}
fn drive(p: &mut Pump) {
    p.run_for(Duration::from_millis(2));
}
fn drain(e: &mut LockfreeEndpoint) -> Vec<RingEvent> {
    std::iter::from_fn(|| e.try_recv()).collect()
}
fn receive(raw: &UdpSocket, p: &mut Pump) -> (Vec<u8>, SocketAddr) {
    let until = Instant::now() + Duration::from_secs(3);
    let mut buf = [0; 10000];
    while Instant::now() < until {
        drive(p);
        if let Ok((n, addr)) = raw.recv_from(&mut buf) {
            return (buf[..n].to_vec(), addr);
        }
    }
    panic!("no handshake datagram");
}
fn connect_pair(
    p: &mut Pump,
    pe: &mut LockfreeEndpoint,
    q: &mut Pump,
    qe: &mut LockfreeEndpoint,
    chosen: u64,
) -> [u8; 64] {
    let until = Instant::now() + Duration::from_secs(3);
    let (mut a, mut b) = (None, None);
    while Instant::now() < until && (a.is_none() || b.is_none()) {
        drive(p);
        drive(q);
        for (events, hash) in [(drain(pe), &mut a), (drain(qe), &mut b)] {
            for event in events {
                match event {
                    RingEvent::Connected {
                        magic2,
                        handshake_hash,
                        ..
                    } => {
                        assert_eq!(magic2, chosen);
                        assert!(hash.replace(handshake_hash).is_none());
                    }
                    RingEvent::Disconnected {
                        reason: DisconnectReason::Replaced,
                        ..
                    } => assert!(hash.is_none()),
                    _ => panic!("unexpected lifecycle event"),
                }
            }
        }
    }
    assert!(a.is_some(), "initiator did not connect");
    assert!(b.is_some(), "responder did not confirm");
    assert_eq!(a, b);
    a.unwrap()
}

#[test]
fn magic2_wire_helpers_validate_complete_offer_and_client_order() {
    assert_eq!(CURSUS, 0xeb4cb1b1136a9855);
    assert_eq!(CROSS, 0x89444182b302528e);
    assert_eq!(
        NetworkThreadOptions::default().application_protocols,
        [CROSS]
    );
    assert_eq!(
        build_magic2_client_block(),
        build_magic2_client_block_with_protocols(&[CROSS])
    );
    let offer = build_magic2_client_block_with_protocols(&[17, CURSUS, CROSS]);
    assert_eq!(offer.len(), 257);
    assert_eq!(offer[0], 3);
    assert_eq!(&offer[9..17], &CURSUS.to_le_bytes());
    assert!(offer[25..].iter().all(|b| *b == 0));
    assert_eq!(
        negotiate_magic2_with_protocols(&offer, &[CROSS, CURSUS]),
        Some(CURSUS)
    );
    assert_eq!(negotiate_magic2(&offer), Some(CROSS));
    assert!(validate_magic2(CROSS));
    assert!(!validate_magic2(CURSUS));
    assert!(!validate_magic2_with_protocols(CROSS, &[CURSUS]));
    let max: Vec<u64> = (1..=32).collect();
    assert_eq!(
        negotiate_magic2_with_protocols(&build_magic2_client_block_with_protocols(&max), &[32]),
        Some(32)
    );
    for bad in [vec![], vec![0], vec![CROSS, CROSS], (1..=33).collect()] {
        assert!(!validate_application_protocols(&bad));
        assert!(
            std::panic::catch_unwind(|| build_magic2_client_block_with_protocols(&bad)).is_err()
        );
        assert!(negotiate_magic2_with_protocols(&offer, &bad).is_none());
        assert!(!validate_magic2_with_protocols(CROSS, &bad));
        assert!(std::panic::catch_unwind(|| pump(&key(71, NOISE), 0, &bad)).is_err());
    }
    for bad in malformed_offers() {
        assert_eq!(
            negotiate_magic2_with_protocols(&bad, &[CROSS, CURSUS]),
            None
        );
    }
}
fn malformed_offers() -> Vec<Vec<u8>> {
    let valid = build_magic2_client_block().to_vec();
    let mut bad = Vec::new();
    for count in [0, 33, 255] {
        let mut b = valid.clone();
        b[0] = count;
        bad.push(b);
    }
    let mut zero = valid.clone();
    zero[1..9].fill(0);
    bad.push(zero);
    let mut duplicate = valid.clone();
    duplicate[0] = 2;
    duplicate[9..17].copy_from_slice(&CROSS.to_le_bytes());
    bad.push(duplicate);
    let mut tail = valid.clone();
    tail[256] = 1;
    bad.push(tail);
    bad.push(valid[..256].to_vec());
    let mut long = valid;
    long.push(0);
    bad.push(long);
    bad
}

#[test]
fn magic2_public_pumps_match_cursus_intersection_client_preference_and_default() {
    for magic1 in [NOISE, PLAIN] {
        for (client_ids, server_ids, chosen) in [
            (vec![CURSUS], vec![CURSUS], CURSUS),
            (vec![17, CURSUS, CROSS], vec![CROSS, CURSUS], CURSUS),
            (vec![CROSS, CURSUS], vec![CURSUS, CROSS], CROSS),
            (vec![17, CROSS], vec![CROSS, CURSUS], CROSS),
            (
                NetworkThreadOptions::default().application_protocols,
                vec![CROSS],
                CROSS,
            ),
        ] {
            let (a, b) = (key(72, magic1), key(73, magic1));
            let ap = free_port();
            let mut bp = free_port();
            while bp == ap {
                bp = free_port();
            }
            let (mut p, mut pe) = pump(&a, ap, &client_ids);
            let (mut q, mut qe) = pump(&b, bp, &server_ids);
            assert!(pe.try_connect(address(&b, bp)));
            connect_pair(&mut p, &mut pe, &mut q, &mut qe, chosen);
            let mut payload = b"selected application data".to_vec();
            assert!(pe.try_send(
                address(&b, bp).connection_key(),
                0,
                Dscp::Af21,
                &mut payload
            ));
            let until = Instant::now() + Duration::from_secs(2);
            let mut delivered = false;
            while Instant::now() < until && !delivered {
                drive(&mut p);
                drive(&mut q);
                for event in drain(&mut qe) {
                    match event {
                        RingEvent::Message { data, .. } => {
                            assert_eq!(data, b"selected application data");
                            delivered = true;
                        }
                        _ => panic!("unexpected event after negotiation"),
                    }
                }
            }
            assert!(delivered);
        }
    }
}

// Raw initiator for verifying responder rejection, with actual Noise transcripts.
fn client_hello(
    k: &IdentityKeyPair,
    server: &IdentityKeyPair,
    offer: &[u8],
) -> (Option<snow::HandshakeState>, Vec<u8>) {
    let mut out = vec![0; 1024];
    store_u48(&mut out[..6], k.magic1);
    if k.magic1 == PLAIN {
        out[6..38].copy_from_slice(&k.public);
        out[38..38 + offer.len()].copy_from_slice(offer);
        out.truncate(38 + offer.len());
        (None, out)
    } else {
        let mut h = noise_initiator(
            crypto_string_from_connect_magic1(NOISE).unwrap(),
            &out[..6],
            &k.private,
            &server.public,
        )
        .unwrap();
        let n = h.write_message(offer, &mut out[6..]).unwrap();
        out.truncate(6 + n);
        (Some(h), out)
    }
}
#[test]
fn magic2_public_responder_rejects_crosslink_cursus_no_overlap_and_malformed() {
    for magic1 in [NOISE, PLAIN] {
        let (a, b) = (key(74, magic1), key(75, magic1));
        // Test both directions of the Crosslink/Cursus isolation boundary.
        for (supported, offered) in [(CURSUS, CROSS), (CROSS, CURSUS)] {
            let port = free_port();
            let raw = socket();
            let (mut p, mut pe) = pump(&b, port, &[supported]);
            let mut offers = malformed_offers();
            offers.push(build_magic2_client_block_with_protocols(&[offered]).to_vec());
            for offer in offers {
                let (_, flight) = client_hello(&a, &b, &offer);
                raw.send_to(&flight, (Ipv6Addr::LOCALHOST, port)).unwrap();
                p.run_for(Duration::from_millis(8));
                assert!(pe.try_recv().is_none());
                assert!(
                    raw.recv_from(&mut [0; 10000]).is_err(),
                    "responder answered invalid offer"
                );
            }
        }
    }
}

#[test]
fn magic2_public_client_rejects_unoffered_choice_and_owns_config_snapshot() {
    for magic1 in [NOISE, PLAIN] {
        for chosen in [CROSS, 0, 99] {
            let (a, b) = (key(76, magic1), key(77, magic1));
            let raw = socket();
            let port = free_port();
            let mut source = options(&[CURSUS, 18]);
            let (mut p, mut pe) = new_pump_with_options(
                vec![a.clone()],
                port,
                None,
                (100_000, 4096, 65536),
                4096,
                source.clone(),
            );
            source.application_protocols.clear();
            source.application_protocols.push(CROSS);
            assert!(pe.try_connect(address(&b, raw.local_addr().unwrap().port())));
            let (hello, client_addr) = receive(&raw, &mut p);
            let mut reply = [0; 1024];
            store_u48(
                &mut reply[..6],
                0xffff_ffff_0000 | (load_u16(&b.public[..2]) << 1) as u64,
            );
            let n = if magic1 == PLAIN {
                assert_eq!(
                    &hello[38..],
                    &build_magic2_client_block_with_protocols(&[CURSUS, 18])
                );
                reply[6..38].copy_from_slice(&b.public);
                reply[38..46].copy_from_slice(&chosen.to_le_bytes());
                46
            } else {
                let mut h = noise_responder(
                    crypto_string_from_connect_magic1(NOISE).unwrap(),
                    &hello[..6],
                    &b.private,
                )
                .unwrap();
                let mut offer = [0; MAGIC2_BLOCK_SIZE];
                assert_eq!(
                    h.read_message(&hello[6..], &mut offer).unwrap(),
                    MAGIC2_BLOCK_SIZE
                );
                assert_eq!(
                    offer,
                    build_magic2_client_block_with_protocols(&[CURSUS, 18])
                );
                6 + h
                    .write_message(&chosen.to_le_bytes(), &mut reply[6..])
                    .unwrap()
            };
            raw.send_to(&reply[..n], client_addr).unwrap();
            p.run_for(Duration::from_millis(10));
            if magic1 == NOISE {
                assert!(matches!(pe.try_recv(), Some(RingEvent::ConnectFailed { .. })));
            }
            assert!(pe.try_recv().is_none(), "accepted an unoffered choice");
        }
    }
}

fn check_terminal_rejection(payload: &[u8]) {
    // These are authenticated responses: Noise has irreversibly completed, so
    // retaining/retransmitting the old ClientHello can never recover this attempt.
    let (a, b) = (key(80, NOISE), key(81, NOISE));
    let raw = socket();
    let (mut p, mut pe) = pump(&a, free_port(), &[CURSUS]);
    let server = address(&b, raw.local_addr().unwrap().port());
    assert!(pe.try_connect(server.clone()));
    let (hello, client_addr) = receive(&raw, &mut p);
    let mut responder = noise_responder(
        crypto_string_from_connect_magic1(NOISE).unwrap(),
        &hello[..6],
        &b.private,
    )
    .unwrap();
    responder.read_message(&hello[6..], &mut [0; 1024]).unwrap();
    let mut reply = [0; 1024];
    store_u48(
        &mut reply[..6],
        0xffff_ffff_0000 | (load_u16(&b.public[..2]) << 1) as u64,
    );
    let n = responder.write_message(payload, &mut reply[6..]).unwrap();
    raw.send_to(&reply[..6 + n], client_addr).unwrap();
    p.run_for(Duration::from_millis(10));
    assert!(
        matches!(pe.try_recv(), Some(RingEvent::ConnectFailed { .. })),
        "terminal handshake retained instead of cleared (payload length {})", payload.len()
    );
    assert!(pe.try_recv().is_none());
    assert!(pe.try_connect(server));
    let (fresh, _) = receive(&raw, &mut p);
    assert_ne!(&hello[6..38], &fresh[6..38], "old ephemeral reused after rejection");
}

#[test]
fn handshake_terminal_empty_payload_clears_state() {
    check_terminal_rejection(&[]);
}
#[test]
fn handshake_terminal_short_payload_clears_state() {
    check_terminal_rejection(&[0; 7]);
}
#[test]
fn handshake_terminal_long_payload_clears_state() {
    check_terminal_rejection(&[0; 9]);
}
#[test]
fn handshake_terminal_unoffered_protocol_clears_state() {
    check_terminal_rejection(&CROSS.to_le_bytes());
}

#[test]
fn handshake_unauthenticated_reply_remains_retryable() {
    let (a, b) = (key(82, NOISE), key(83, NOISE));
    let raw = socket();
    let (mut p, mut pe) = pump(&a, free_port(), &[CURSUS]);
    assert!(pe.try_connect(address(&b, raw.local_addr().unwrap().port())));
    let (hello, client_addr) = receive(&raw, &mut p);
    let mut h = noise_responder(
        crypto_string_from_connect_magic1(NOISE).unwrap(), &hello[..6], &b.private,
    ).unwrap();
    h.read_message(&hello[6..], &mut [0; 1024]).unwrap();
    let mut reply = [0; 1024];
    store_u48(&mut reply[..6], 0xffff_ffff_0000 | (load_u16(&b.public[..2]) << 1) as u64);
    let n = 6 + h.write_message(&CURSUS.to_le_bytes(), &mut reply[6..]).unwrap();
    reply[n - 1] ^= 1;
    raw.send_to(&reply[..n], client_addr).unwrap();
    p.run_for(Duration::from_millis(10));
    assert!(pe.try_recv().is_none(), "unauthenticated packet terminated handshake");
    reply[n - 1] ^= 1;
    raw.send_to(&reply[..n], client_addr).unwrap();
    p.run_for(Duration::from_millis(10));
    assert!(matches!(pe.try_recv(), Some(RingEvent::Connected { magic2: CURSUS, .. })));
}

#[test]
fn identity_zeroize_clears_private_capacity_including_clones() {
    let mut original = key(84, NOISE);
    original.private.extend_from_slice(&[85; 32]);
    original.private.truncate(32);
    let mut cloned = original.clone();
    for kp in [&mut original, &mut cloned] {
        let public = kp.public.clone();
        let capacity = kp.private.capacity();
        // Initialize all capacity first, so even a failed wipe can be inspected
        // without reading uninitialized or freed storage. Keep the Vec alive.
        kp.private.resize(capacity, 86);
        kp.private.truncate(32);
        zeroize::Zeroize::zeroize(kp);
        assert!(kp.private.is_empty());
        assert_eq!(kp.private.capacity(), capacity);
        assert_eq!(kp.public, public);
        let allocation = unsafe { std::slice::from_raw_parts(kp.private.as_ptr(), capacity) };
        assert!(allocation.iter().all(|b| *b == 0));
    }
}

#[test]
fn magic2_public_replacement_preserves_selected_binding_and_reconnect_snapshot() {
    let (a, b) = (key(78, NOISE), key(79, NOISE));
    let ap = free_port();
    let mut bp = free_port();
    while bp == ap {
        bp = free_port();
    }
    let (mut p, mut pe) = pump(&a, ap, &[CURSUS]);
    let (mut q, mut qe) = pump(&b, bp, &[CROSS, CURSUS]);
    assert!(pe.try_connect(address(&b, bp)));
    let old = connect_pair(&mut p, &mut pe, &mut q, &mut qe, CURSUS);
    drop(pe);
    drop(p);
    // Same identity and source but a different selected application MUST NOT replace.
    let (mut wrong, mut we) = pump(&a, ap, &[CROSS]);
    assert!(we.try_connect(address(&b, bp)));
    let until = Instant::now() + Duration::from_millis(100);
    while Instant::now() < until {
        drive(&mut wrong);
        drive(&mut q);
        assert!(qe.try_recv().is_none());
        assert!(we.try_recv().is_none());
    }
    drop(we);
    drop(wrong);
    // Same application replaces and reports the configured ID rather than global Crosslink.
    let (mut p, mut pe) = pump(&a, ap, &[CURSUS]);
    assert!(pe.try_connect(address(&b, bp)));
    let fresh = connect_pair(&mut p, &mut pe, &mut q, &mut qe, CURSUS);
    assert_ne!(old, fresh);
    // Force a local source observation change, without any external network traffic.
    struct Probe(u16);
    impl Drop for Probe {
        fn drop(&mut self) {
            SOURCE_PROBES.with(|s| {
                s.borrow_mut().remove(&self.0);
            });
        }
    }
    let _probe = Probe(ap);
    let first = (
        Some(std::net::Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()),
        None,
    );
    SOURCE_PROBES.with(|s| {
        assert!(s.borrow_mut().insert(ap, (first, 0)).is_none());
    });
    // Existing production baseline could differ: install its known value first, then reconnect.
    p.run_for(Duration::ZERO);
    let initial_events = drain(&mut pe);
    if !initial_events.is_empty() {
        assert!(matches!(
            &initial_events[..],
            [RingEvent::Disconnected {
                reason: DisconnectReason::NetworkChanged,
                ..
            }]
        ));
        connect_pair(&mut p, &mut pe, &mut q, &mut qe, CURSUS);
    }
    SOURCE_PROBES.with(|s| {
        s.borrow_mut().get_mut(&ap).unwrap().0.0 =
            Some(std::net::Ipv4Addr::new(192, 0, 2, 2).to_ipv6_mapped());
    });
    p.run_for(Duration::ZERO);
    assert!(matches!(
        &drain(&mut pe)[..],
        [RingEvent::Disconnected {
            reason: DisconnectReason::NetworkChanged,
            ..
        }]
    ));
    connect_pair(&mut p, &mut pe, &mut q, &mut qe, CURSUS);
}
