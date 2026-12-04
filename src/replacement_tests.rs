use super::*;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const MAGIC: u64 = CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b;
const APP: u64 = 0x89444182b302528e;
fn key(byte: u8) -> IdentityKeyPair {
    IdentityKeyPair {
        magic1: MAGIC,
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
fn pump(k: &IdentityKeyPair, port: u16, receive: usize) -> (Pump, LockfreeEndpoint) {
    pump_with_budget(k, port, receive, None)
}
fn pump_with_budget(
    k: &IdentityKeyPair,
    port: u16,
    receive: usize,
    receive_memory: Option<std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>>,
) -> (Pump, LockfreeEndpoint) {
    new_pump_with_options(
        vec![k.clone()],
        port,
        None,
        (100_000, 4096, 65536),
        4096,
        NetworkThreadOptions {
            receive_memory,
            rings: RingConfig {
                send: 16,
                control: 16,
                receive,
            },
            ..Default::default()
        },
    )
}
fn drive(pump: &mut Pump, ms: u64) {
    pump.run_for(Duration::from_millis(ms));
}
fn drain(app: &mut LockfreeEndpoint) -> Vec<RingEvent> {
    let mut events = Vec::new();
    while let Some(e) = app.try_recv() {
        events.push(e);
    }
    events
}
fn hello(
    k: &IdentityKeyPair,
    server: &IdentityKeyPair,
    offer: &[u8],
) -> (snow::HandshakeState, Vec<u8>) {
    let prologue = MAGIC.to_le_bytes();
    let mut h = noise_initiator(
        crypto_string_from_connect_magic1(MAGIC).unwrap(),
        &prologue[..6],
        &k.private,
        &server.public,
    )
    .unwrap();
    let mut flight = vec![0; 1024];
    flight[..6].copy_from_slice(&prologue[..6]);
    let n = h.write_message(offer, &mut flight[6..]).unwrap();
    flight.truncate(6 + n);
    (h, flight)
}
fn response(s: &UdpSocket, pump: &mut Pump) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut buf = [0; 10000];
    while Instant::now() < deadline {
        drive(pump, 2);
        while let Ok((n, _)) = s.recv_from(&mut buf) {
            if n == 62 && load_u48(&buf[..6]) >> 16 == 0xffff_ffff {
                return buf[..n].to_vec();
            }
        }
    }
    panic!("no ServerHello");
}
fn finish(mut h: snow::HandshakeState, flight: &[u8]) -> (ConnectionCipherTriplet, [u8; 64]) {
    let mut out = [0; 512];
    assert_eq!(h.read_message(&flight[6..], &mut out).unwrap(), 8);
    assert_eq!(load_u64(&out[..8]), APP);
    let hash = get_handshake_hash(&h);
    (
        ConnectionCipherTriplet::new_from_old_init_only(h.into_stateless_transport_mode().unwrap()),
        hash,
    )
}
fn packet(
    cipher: &mut ConnectionCipherTriplet,
    k: &IdentityKeyPair,
    nonce: u64,
    message: &[u8],
) -> Vec<u8> {
    let mut plaintext = vec![0xff; 490];
    if !message.is_empty() {
        plaintext[0] = 1;
        store_u16(&mut plaintext[1..3], message.len() as u16);
        plaintext[3..3 + message.len()].copy_from_slice(message);
    }
    let mut output = vec![0; 512];
    let mut c = Some(cipher.clone());
    let n = seal_connected_packet(
        &mut c,
        load_u16(&k.public[..2]) << 1,
        nonce,
        &plaintext,
        &mut output,
        monotonic_clock_ns(),
    )
    .unwrap();
    *cipher = c.unwrap();
    output.truncate(n);
    output
}
struct Server {
    pump: Pump,
    app: LockfreeEndpoint,
    key: IdentityKeyPair,
    addr: SocketAddr,
    raw: UdpSocket,
    client: IdentityKeyPair,
    original: Vec<u8>,
    old: ConnectionCipherTriplet,
    hash: [u8; 64],
}
impl Server {
    fn new(capacity: usize) -> Self {
        Self::with_client(capacity, key(19))
    }
    fn with_client(capacity: usize, client: IdentityKeyPair) -> Self {
        Self::at_port(capacity, client, free_port())
    }
    fn at_port(capacity: usize, client: IdentityKeyPair, port: u16) -> Self {
        Self::with_pump(capacity, client, port, pump(&key(41), port, capacity))
    }
    fn with_pump(
        capacity: usize,
        client: IdentityKeyPair,
        port: u16,
        (mut p, mut app): (Pump, LockfreeEndpoint),
    ) -> Self {
        let server = key(41);
        let addr = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        let raw = socket();
        let (h, original) = hello(&client, &server, &build_magic2_client_block());
        raw.send_to(&original, addr).unwrap();
        let flight = response(&raw, &mut p);
        let (mut old, hash) = finish(h, &flight);
        let confirm = packet(&mut old, &client, 0, b"initial");
        raw.send_to(&confirm, addr).unwrap();
        drive(&mut p, 10);
        let events = drain(&mut app);
        assert!(
            matches!(events.first(), Some(RingEvent::Connected { handshake_hash, .. }) if *handshake_hash == hash)
        );
        if capacity > 1 {
            assert!(
                matches!(events.get(1), Some(RingEvent::Message { data, .. }) if data == b"initial")
            );
        }
        Self {
            pump: p,
            app,
            key: server,
            addr,
            raw,
            client,
            original,
            old,
            hash,
        }
    }
    fn candidate(&mut self) -> (ConnectionCipherTriplet, Vec<u8>, Vec<u8>, [u8; 64]) {
        let (h, hello) = hello(&self.client, &self.key, &build_magic2_client_block());
        self.raw.send_to(&hello, self.addr).unwrap();
        let flight = response(&self.raw, &mut self.pump);
        let (cipher, hash) = finish(h, &flight);
        (cipher, hello, flight, hash)
    }
    fn send(&mut self, bytes: &[u8]) {
        self.raw.send_to(bytes, self.addr).unwrap();
        drive(&mut self.pump, 5);
    }
}

#[test]
fn replacement_initial_confirmation_processes_packet_once() {
    let _ = Server::new(16);
}

#[test]
fn startup_allowance_cannot_send_application_data_before_authenticated_confirmation() {
    let server = key(41);
    let client = key(19);
    let port = free_port();
    let (mut p, mut app) = pump(&server, port, 16);
    let raw = socket();
    let addr = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let (h, first) = hello(&client, &server, &build_magic2_client_block());
    raw.send_to(&first, addr).unwrap();
    let flight = response(&raw, &mut p);
    let (mut cipher, _) = finish(h, &flight);
    let peer = address(&client, raw.local_addr().unwrap().port()).connection_key();
    assert!(app.try_send(peer, 0, Dscp::BestEffort, &mut vec![7; 4096]));
    drive(&mut p, 30); // Beyond bootstrap spacing, but the security gate is closed.
    let mut bytes = [0; 10000];
    while let Ok((n, _)) = raw.recv_from(&mut bytes) {
        assert_eq!(n, 62, "unconfirmed peer must receive only ServerHello");
    }
    assert!(drain(&mut app).is_empty());
    // A real split-key packet (the existing gate) releases the queued data.
    raw.send_to(&packet(&mut cipher, &client, 0, b"confirm"), addr).unwrap();
    drive(&mut p, 5);
    assert!(drain(&mut app).iter().any(|e| matches!(e, RingEvent::Connected { .. })));
    // Initial handshake construction may discard pre-connection queue contents;
    // submit ordinary application work on the now-confirmed send lane.
    assert!(app.try_send(peer, 0, Dscp::BestEffort, &mut vec![7; 4096]));
    drive(&mut p, 5);
    let mut saw_data = false;
    let mut plain = [0; 10000];
    while let Ok((n, _)) = raw.recv_from(&mut bytes) {
        if n < 512 { continue; }
        let wire = load_u32(&bytes[2..6]);
        let seq = (wire & 0x7fff_ffff) as u64;
        let len = cipher.open(seq, wire >> 31, &bytes[..6], &bytes[6..n], &mut plain, monotonic_clock_ns()).unwrap();
        saw_data |= len != 0 && plain[0] != 255;
    }
    assert!(saw_data, "confirmation must make the allowance available immediately");
}

#[test]
fn startup_public_pump_encrypted_data_fills_current_tu_and_full_probes() {
    // What a network observer of the real pump sees: messages of very
    // different lengths, one of them ending in a partial fragment, all leave
    // in datagrams of exactly the current TU.
    const LENGTHS: [usize; 5] = [24, 1, 500, 3000, 20_000];
    {
        let port = free_port();
        let p = new_pump_with_options(
            vec![key(41)],
            port,
            None,
            (100_000, 65536, 1 << 20),
            65536,
            NetworkThreadOptions {
                expected_send_bytes_per_second: Some(1_000_000),
                bind_ip: Some(Ipv6Addr::LOCALHOST.into()),
                ..Default::default()
            },
        );
        // This real encrypted 512-byte confirmation is admitted and decoded by
        // the public pump in Server::with_pump, before testing its send direction.
        let mut s = Server::with_pump(16, key(19), port, p);
        let peer = address(&s.client, s.raw.local_addr().unwrap().port()).connection_key();
        let until = Instant::now() + Duration::from_secs(8); // the probe ladder takes about 2.5 s
        let mut input = [0; 10000];
        let mut plain = [0; 10000];
        let mut output = [0; 10000];
        let mut ack_nonce = crate::sequence::ACK_SPACE;
        let mut saw_large_probe = false;
        let mut queued = 0;
        let mut data_sizes = Vec::new();
        let mut unanswered = false;
        let mut settle = None;
        let mut latest_stats: Option<ConnectionStats> = None;
        while Instant::now() < until && settle.is_none_or(|t| Instant::now() < t) {
            drive(&mut s.pump, 1);
            while let Ok((n, _)) = s.raw.recv_from(&mut input) {
                if n < 512 {
                    continue;
                } // ACKs and saved handshakes
                let wire = load_u32(&input[2..6]);
                let seq = (wire & 0x7fff_ffff) as u64; // bounded fresh connection, no wrap
                let size = s
                    .old
                    .open(
                        seq,
                        wire >> 31,
                        &input[..6],
                        &input[6..n],
                        &mut plain,
                        monotonic_clock_ns(),
                    )
                    .unwrap();
                if plain[..size].iter().all(|&b| b == 0xff) {
                    if n > 512 {
                        assert!([1204, 1452, 1472, 2048, 4096, 8192, 9216].contains(&n));
                        saw_large_probe = true;
                    }
                } else {
                    assert!(queued > 0);
                    assert_eq!(
                        n as u64,
                        latest_stats.unwrap().udp_payload_tu,
                        "application data after message {queued} was not padded to the current TU"
                    );
                    assert_eq!(size, n - 22);
                    let mut p = &plain[..size];
                    while let Some((frame, used)) = read_frame(p) {
                        assert_ne!(frame, WireFrame::Unknown);
                        if queued == 1 {
                            assert_eq!(frame, WireFrame::Whole(&[0x66; 24]));
                        }
                        p = &p[used..];
                    }
                    assert!(p.len() < size && p.iter().all(|&b| b == 0xff));
                    data_sizes.push(n);
                    unanswered = false;
                }
                let ack = crate::ack::BitmapAck {
                    highest: seq,
                    receipt_base: seq,
                    sample_seq: seq,
                    sample_udp_payload_bytes: n as u16,
                    delay_us: 0,
                    ce_count: 0,
                    bitmap: [0; 15],
                }
                .encode();
                let mut cipher = Some(s.old.clone());
                let len = seal_connected_packet(
                    &mut cipher,
                    load_u16(&s.client.public[..2]) << 1,
                    ack_nonce,
                    &ack,
                    &mut output,
                    monotonic_clock_ns(),
                )
                .unwrap();
                s.old = cipher.unwrap();
                ack_nonce += 1;
                s.raw.send_to(&output[..len], s.addr).unwrap();
            }
            s.app.request_protocol_stats();
            drive(&mut s.pump, 1);
            if let Some(snapshot) = s.app.try_protocol_stats() {
                if let Some((_, stats)) = snapshot.connection_stats.first() {
                    if queued > 0 {
                        // The probe ladder is finished, so the TU is stable.
                        assert_eq!(stats.udp_payload_tu, 9216);
                    }
                    latest_stats = Some(*stats);
                    if stats.udp_payload_tu == 9216 && !unanswered && queued < LENGTHS.len() {
                        assert!(s.app.try_send(
                            peer,
                            0,
                            Dscp::BestEffort,
                            &mut vec![0x66; LENGTHS[queued]]
                        ));
                        queued += 1;
                        unanswered = true;
                        if queued == LENGTHS.len() {
                            // Let every fragment, repair and copy of the last one out.
                            settle = Some(Instant::now() + Duration::from_millis(200));
                        }
                    }
                }
            }
        }
        assert!(
            saw_large_probe && queued == LENGTHS.len() && !unanswered,
            "probe={saw_large_probe}, queued={queued}, data={data_sizes:?}"
        );
        // 20 000 bytes need at least three 9216-byte datagrams; the last is partial.
        assert!(data_sizes.len() >= LENGTHS.len() + 2, "{data_sizes:?}");
        assert!(data_sizes.iter().all(|&n| n == 9216), "{data_sizes:?}");
        let stats = latest_stats.unwrap();
        assert_ne!(stats.startup_rtt_ns, 0);
        // Check actual receive-side frame admission again after ACK/PMTU work.
        let echo = packet(&mut s.old, &s.client, 1, &[0x55; 24]);
        assert_eq!(echo.len(), 512);
        s.send(&echo);
        assert!(
            drain(&mut s.app)
                .iter()
                .any(|e| matches!(e, RingEvent::Message { data, .. } if data == &[0x55; 24]))
        );
    }
}

#[test]
fn startup_public_pump_first_ce_probe_preserves_bootstrap_network_rate() {
    let port = free_port();
    let p = new_pump_with_options(
        vec![key(41)],
        port,
        None,
        (100_000, 4096, 65536),
        4096,
        NetworkThreadOptions {
            bind_ip: Some(Ipv6Addr::LOCALHOST.into()),
            ..Default::default()
        },
    );
    let mut s = Server::with_pump(16, key(19), port, p);
    let until = Instant::now() + Duration::from_secs(2);
    let mut input = [0; 10000];
    let mut plain = [0; 10000];
    let mut output = [0; 10000];
    let mut marked_probe = false;
    let mut observed = ConnectionStats::default();
    while Instant::now() < until && observed.startup_rtt_ns == 0 {
        drive(&mut s.pump, 1);
        while let Ok((n, _)) = s.raw.recv_from(&mut input) {
            // The first acknowledged packet is simultaneously the first RTT,
            // a PMTU promotion and a CE event. Do not ACK bootstrap keepalives.
            if marked_probe || n <= 512 {
                continue;
            }
            let wire = load_u32(&input[2..6]);
            let seq = (wire & 0x7fff_ffff) as u64;
            let size = s
                .old
                .open(
                    seq,
                    wire >> 31,
                    &input[..6],
                    &input[6..n],
                    &mut plain,
                    monotonic_clock_ns(),
                )
                .unwrap();
            assert!(plain[..size].iter().all(|&b| b == 0xff));
            let ack = crate::ack::BitmapAck {
                highest: seq,
                receipt_base: seq,
                sample_seq: seq,
                sample_udp_payload_bytes: n as u16,
                delay_us: 0,
                ce_count: 1,
                bitmap: [0; 15],
            }
            .encode();
            let mut cipher = Some(s.old.clone());
            let len = seal_connected_packet(
                &mut cipher,
                load_u16(&s.client.public[..2]) << 1,
                crate::sequence::ACK_SPACE,
                &ack,
                &mut output,
                monotonic_clock_ns(),
            )
            .unwrap();
            s.old = cipher.unwrap();
            s.raw.send_to(&output[..len], s.addr).unwrap();
            marked_probe = true;
        }
        s.app.request_protocol_stats();
        drive(&mut s.pump, 1);
        if let Some(snapshot) = s.app.try_protocol_stats() {
            if let Some((_, stats)) = snapshot.connection_stats.first() {
                observed = *stats;
            }
        }
    }
    assert!(marked_probe && observed.startup_rtt_ns > 0);
    assert!(observed.udp_payload_tu > 512);
    let network_rate = observed.cc_rate_upps * network_charge(observed.udp_payload_tu);
    let bootstrap = crate::ship::CC.initial_rate_upps * network_charge(512);
    assert!(
        network_rate <= bootstrap,
        "congested first probe increased network rate: {network_rate} > {bootstrap}, TU={}",
        observed.udp_payload_tu
    );
}

#[test]
fn startup_public_pump_ordinary_receipts_advance_delivered_work() {
    let port = free_port();
    let p = new_pump_with_options(
        vec![key(41)],
        port,
        Some(1000),
        (100_000, 4096, 65536),
        65536,
        NetworkThreadOptions {
            expected_send_bytes_per_second: Some(1_000_000),
            bind_ip: Some(Ipv6Addr::LOCALHOST.into()),
            ..Default::default()
        },
    );
    let mut s = Server::with_pump(16, key(19), port, p);
    let peer = address(&s.client, s.raw.local_addr().unwrap().port()).connection_key();
    // Keep the application backlogged beyond the first ACK/seed. Retain TU512
    // by withholding full-size probe ACKs, not by mutating controller state.
    assert!(
        s.app
            .try_send(peer, 0, Dscp::BestEffort, &mut vec![0x42; 32768])
    );
    let until = Instant::now() + Duration::from_secs(2);
    let mut input = [0; 10000];
    let mut plain = [0; 10000];
    let mut output = [0; 10000];
    let mut ack_nonce = crate::sequence::ACK_SPACE;
    let mut data_receipts = 0;
    let mut observed = ConnectionStats::default();
    while Instant::now() < until && observed.startup_active_time_ns == 0 {
        drive(&mut s.pump, 1);
        while let Ok((n, _)) = s.raw.recv_from(&mut input) {
            if n != 512 {
                continue;
            }
            let wire = load_u32(&input[2..6]);
            let seq = (wire & 0x7fff_ffff) as u64;
            let size = s
                .old
                .open(
                    seq,
                    wire >> 31,
                    &input[..6],
                    &input[6..n],
                    &mut plain,
                    monotonic_clock_ns(),
                )
                .unwrap();
            if plain[..size].iter().all(|&b| b == 0xff) {
                continue;
            }
            data_receipts += 1;
            let ack = crate::ack::BitmapAck {
                highest: seq,
                receipt_base: seq,
                sample_seq: seq,
                sample_udp_payload_bytes: n as u16,
                delay_us: 0,
                ce_count: 0,
                bitmap: [0; 15],
            }
            .encode();
            let mut cipher = Some(s.old.clone());
            let len = seal_connected_packet(
                &mut cipher,
                load_u16(&s.client.public[..2]) << 1,
                ack_nonce,
                &ack,
                &mut output,
                monotonic_clock_ns(),
            )
            .unwrap();
            s.old = cipher.unwrap();
            ack_nonce += 1;
            s.raw.send_to(&output[..len], s.addr).unwrap();
        }
        s.app.request_protocol_stats();
        drive(&mut s.pump, 1);
        if let Some(snapshot) = s.app.try_protocol_stats() {
            if let Some((_, stats)) = snapshot.connection_stats.first() {
                observed = *stats;
            }
        }
    }
    assert!(data_receipts >= 2, "ordinary receipts={data_receipts}");
    assert!(observed.startup_rtt_ns > 0, "ordinary ACK never seeded R0");
    assert!(
        observed.startup_active_time_ns > 0,
        "ACK loop lost retained DATA work before admission: receipts={data_receipts}, R0={}",
        observed.startup_rtt_ns
    );
    assert_eq!(observed.udp_payload_tu, 512);
}

#[test]
fn replacement_old_live_replays_and_invalid_packets_cannot_promote() {
    let mut s = Server::new(16);
    let (_new, _, _, _) = s.candidate();
    assert!(drain(&mut s.app).is_empty());
    let old = packet(&mut s.old, &s.client, 1, b"still old");
    s.send(&old);
    let events = drain(&mut s.app);
    assert!(matches!(&events[..], [RingEvent::Message { data, .. }] if data == b"still old"));
    s.send(&old); // old AEAD success, replay failure must not try/promote candidate.
    let mut invalid = old.clone();
    invalid[20] ^= 1;
    s.send(&invalid);
    assert!(drain(&mut s.app).is_empty());
    let old2 = packet(&mut s.old, &s.client, 2, b"old survives");
    s.send(&old2);
    assert!(
        matches!(&drain(&mut s.app)[..], [RingEvent::Message { data, .. }] if data == b"old survives")
    );
}

#[test]
fn replacement_confirmation_orders_events_rejects_old_and_delivers_once() {
    let mut s = Server::new(16);
    let (mut new, _, _, hash) = s.candidate();
    assert_ne!(s.hash, hash);
    let confirming = packet(&mut new, &s.client, 0, b"new");
    s.send(&confirming);
    let events = drain(&mut s.app);
    assert!(
        matches!(&events[..], [RingEvent::Disconnected { reason: DisconnectReason::Replaced, .. },
        RingEvent::Connected { handshake_hash, .. }, RingEvent::Message { data, .. }] if *handshake_hash == hash && data == b"new")
    );
    s.send(&confirming);
    let delayed_old = packet(&mut s.old, &s.client, 2, b"must not leak");
    s.send(&delayed_old);
    assert!(drain(&mut s.app).is_empty());
    let next = packet(&mut new, &s.client, 1, b"next");
    s.send(&next);
    assert!(matches!(&drain(&mut s.app)[..], [RingEvent::Message { data, .. }] if data == b"next"));
}

#[test]
fn replacement_duplicate_original_hello_is_ignored() {
    let mut s = Server::new(16);
    let original = s.original.clone();
    s.send(&original);
    drive(&mut s.pump, 35);
    let mut buf = [0; 10000];
    while let Ok((n, _)) = s.raw.recv_from(&mut buf) {
        assert_ne!(n, 62, "original hello must not start another responder");
    }
    assert!(drain(&mut s.app).is_empty());
}

#[test]
fn replacement_duplicate_flight_is_immutable_and_first_wins() {
    let mut s = Server::new(16);
    let (_cipher, hello, flight, _) = s.candidate();
    s.send(&hello);
    assert_eq!(response(&s.raw, &mut s.pump), flight);
    let (_, second) = hello_for(&s.client, &s.key);
    s.send(&second);
    // An unrelated authenticated hello cannot evict the first candidate.
    assert_eq!(response(&s.raw, &mut s.pump), flight);
    assert!(drain(&mut s.app).is_empty());
}
fn hello_for(k: &IdentityKeyPair, server: &IdentityKeyPair) -> (snow::HandshakeState, Vec<u8>) {
    hello(k, server, &build_magic2_client_block())
}

#[test]
fn replacement_capacity_one_and_full_ring_keep_boundary() {
    let mut s = Server::new(1);
    let (mut new, _, _, hash) = s.candidate();
    let fill = packet(&mut s.old, &s.client, 1, b"occupy");
    s.send(&fill);
    let confirm = packet(&mut new, &s.client, 0, b"drop under ordinary ring pressure");
    s.send(&confirm);
    assert!(matches!(s.app.try_recv(), Some(RingEvent::Message { data, .. }) if data == b"occupy"));
    assert!(s.app.try_recv().is_none()); // Full ring did not retire old.
    s.send(&confirm);
    assert!(matches!(
        s.app.try_recv(),
        Some(RingEvent::Disconnected {
            reason: DisconnectReason::Replaced,
            ..
        })
    ));
    drive(&mut s.pump, 5);
    assert!(
        matches!(s.app.try_recv(), Some(RingEvent::Connected { handshake_hash, .. }) if handshake_hash == hash)
    );
    assert!(s.app.try_recv().is_none());
    assert!(s.app.stats().receive_dropped_full >= 1);
    let data = packet(&mut new, &s.client, 1, b"after boundary");
    s.send(&data);
    assert!(
        matches!(s.app.try_recv(), Some(RingEvent::Message { data, .. }) if data == b"after boundary")
    );
}

#[test]
fn replacement_same_port_restart_is_automatically_confirmed_while_idle() {
    let a = key(11);
    let b = key(12);
    let ap = free_port();
    let bp = free_port();
    let (mut server, mut se) = pump(&b, bp, 16);
    let (mut client, mut ce) = pump(&a, ap, 16);
    assert!(ce.try_connect(address(&b, bp)));
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut old_hash = None;
    while Instant::now() < deadline && old_hash.is_none() {
        drive(&mut client, 2);
        drive(&mut server, 2);
        for e in drain(&mut se) {
            if let RingEvent::Connected { handshake_hash, .. } = e {
                old_hash = Some(handshake_hash);
            }
        }
        drain(&mut ce);
    }
    assert!(
        old_hash.is_some(),
        "fresh idle initiator must confirm without app sends"
    );
    drop(ce);
    drop(client);
    let (mut client, mut ce) = pump(&a, ap, 16);
    assert!(ce.try_connect(address(&b, bp)));
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut events = Vec::new();
    while Instant::now() < deadline && events.len() < 2 {
        drive(&mut client, 2);
        drive(&mut server, 2);
        events.extend(drain(&mut se));
        drain(&mut ce);
    }
    assert!(
        matches!(&events[..], [RingEvent::Disconnected { reason: DisconnectReason::Replaced, .. },
        RingEvent::Connected { handshake_hash, .. }] if Some(*handshake_hash) != old_hash)
    );
}

#[test]
fn replacement_wrong_identity_application_plaintext_and_source_cannot_replace() {
    let mut s = Server::new(16);
    // A distinct key at the same source must never replace the live identity.
    let wrong = key(88);
    let (_, flight) = hello_for(&wrong, &s.key);
    s.send(&flight);
    drive(&mut s.pump, 260); // Exercise application rejection, not the cheap work gate.
    let mut bad_offer = build_magic2_client_block();
    bad_offer[1..9].fill(0);
    let (_, flight) = hello(&s.client, &s.key, &bad_offer);
    s.send(&flight);
    let mut plain = vec![0; 6 + 32 + MAGIC2_BLOCK_SIZE];
    store_u48(&mut plain[..6], CONNECT_MAGIC1_PLAIN_TEXT);
    plain[6..38].copy_from_slice(&s.client.public);
    plain[38..].copy_from_slice(&build_magic2_client_block());
    s.send(&plain);
    drive(&mut s.pump, 260); // Wrong local-key authentication must also reach Noise.
    let (_, flight) = hello_for(&s.client, &key(99));
    s.send(&flight);
    // A captured hello at a different port is not an eviction instruction.
    let elsewhere = socket();
    elsewhere.send_to(&s.original, s.addr).unwrap();
    drive(&mut s.pump, 10);
    let data = packet(&mut s.old, &s.client, 1, b"unchanged");
    elsewhere.send_to(&data, s.addr).unwrap();
    drive(&mut s.pump, 5);
    assert!(drain(&mut s.app).is_empty());
    s.send(&data);
    assert!(
        matches!(&drain(&mut s.app)[..], [RingEvent::Message { data, .. }] if data == b"unchanged")
    );
}

#[test]
fn replacement_rate_window_and_expiry_are_fixed() {
    let mut rate = ReplacementRate::default();
    for _ in 0..64 {
        assert!(rate.admit(5_000_000_000));
    }
    assert!(!rate.admit(5_999_999_999));
    assert!(rate.admit(6_000_000_000));
    let budget = crate::receive_memory::ReceiveMemoryBudget::new(64 << 20);
    let mut map = HashMap::new();
    let a = key(1);
    let b = key(2);
    connect_to_endpoint(
        &mut map,
        &b,
        &address(&a, 42),
        (100_000, 4096, 65536),
        1,
        &budget,
        32 << 20,
        4096,
    );
    let c = map.values_mut().next().unwrap();
    c.connection_state = new_connection_state_connected(None, MAGIC, APP, 100);
    // Expiry is anchored to creation, including the exact inclusive deadline.
    c.creation_time_ns = 100;
    assert!(!c.replacement_expired(100 + REPLACEMENT_LIFETIME_NS));
    assert!(c.replacement_expired(101 + REPLACEMENT_LIFETIME_NS));
    drop(map);
    assert_eq!(budget.used(), 0);
}

fn responder(flight: &[u8], server: &IdentityKeyPair) -> snow::HandshakeState {
    let mut h = noise_responder(
        crypto_string_from_connect_magic1(MAGIC).unwrap(),
        &flight[..6],
        &server.private,
    )
    .unwrap();
    h.read_message(&flight[6..], &mut [0; 512]).unwrap();
    h
}
fn live_tracking() -> (
    ConnectionTrackingData,
    std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    IdentityKeyPair,
    IdentityKeyPair,
) {
    let a = key(1);
    let b = key(2);
    let budget = crate::receive_memory::ReceiveMemoryBudget::new(64 << 20);
    let mut map = HashMap::new();
    connect_to_endpoint(
        &mut map,
        &b,
        &address(&a, 42),
        (100_000, 4096, 65536),
        1,
        &budget,
        32 << 20,
        4096,
    );
    let mut c = map.remove(&address(&a, 42).connection_key()).unwrap();
    let (_, first) = hello_for(&a, &b);
    let mut h = responder(&first, &b);
    h.write_message(&APP.to_le_bytes(), &mut [0; 512]).unwrap();
    c.connection_state = new_connection_state_connected(
        Some(ConnectionCipherTriplet::new_from_old_init_only(
            h.into_stateless_transport_mode().unwrap(),
        )),
        MAGIC,
        APP,
        10_000_000_000,
    );
    c.peer_hello_digest = Some(*blake3::hash(&first).as_bytes());
    (c, budget, a, b)
}
fn prepare(
    c: &mut ConnectionTrackingData,
    budget: &std::sync::Arc<crate::receive_memory::ReceiveMemoryBudget>,
    a: &IdentityKeyPair,
    b: &IdentityKeyPair,
    now: u64,
) -> Vec<u8> {
    let (_, flight) = hello_for(a, b);
    c.prepare_replacement(
        responder(&flight, b),
        *blake3::hash(&flight).as_bytes(),
        APP,
        now,
        budget,
        32 << 20,
        4096,
        1,
        (100_000, 4096, 65536),
    );
    flight
}
fn saved(c: &ConnectionTrackingData) -> &[u8] {
    let ConnectionState::SendingServerHello {
        hello_packet_payload,
        ..
    } = &c.replacement.as_ref().unwrap().connection_state
    else {
        panic!();
    };
    hello_packet_payload
}

#[test]
fn replacement_candidate_fixed_timeout_pacing_memory_and_fresh_ephemeral() {
    let (mut c, budget, a, b) = live_tracking();
    let now = 10_000_000_000;
    let flight = prepare(&mut c, &budget, &a, &b, now);
    let original = saved(&c).to_vec();
    let digest = *blake3::hash(&flight).as_bytes();
    let hash = c.handshake_hash;
    let used = budget.used();
    assert_eq!(used, 2 * RECEIVE_CONNECTION_BYTES);
    assert!(!std::sync::Arc::ptr_eq(
        &c.receive_budget,
        &c.replacement.as_ref().unwrap().receive_budget
    ));
    // Duplicate cannot slide absolute expiry, swap response or reserve more memory.
    c.prepare_replacement(
        responder(&flight, &b),
        digest,
        APP,
        now + 1_000_000_000,
        &budget,
        32 << 20,
        4096,
        1,
        (100_000, 4096, 65536),
    );
    assert_eq!(c.replacement.as_ref().unwrap().creation_time_ns, now);
    assert_eq!(saved(&c), original);
    assert_eq!(budget.used(), used);
    let mut sent = Vec::new();
    let mut rate = ReplacementRate::default();
    for t in [
        now,
        now + 1,
        now + 10_000_001,
        now + 10_000_002,
        now + 2_510_000_002,
    ] {
        c.service_replacement(t, &mut rate, |_, _, p| {
            sent.push(p.to_vec());
            SendAttempt {
                attempted_at_ns: t,
                error: Some(55),
            }
        });
    }
    assert_eq!(sent.len(), 3);
    assert!(sent.iter().all(|p| p == &original));
    c.service_replacement(now + REPLACEMENT_LIFETIME_NS + 1, &mut rate, |_, _, _| {
        panic!("expired response")
    });
    assert!(c.replacement.is_none());
    assert!(c.is_connected());
    assert_eq!(c.handshake_hash, hash);
    assert_eq!(budget.used(), RECEIVE_CONNECTION_BYTES);
    // Replayed historical hello gets a genuinely fresh responder ephemeral, not expired keys.
    c.prepare_replacement(
        responder(&flight, &b),
        digest,
        APP,
        now + REPLACEMENT_LIFETIME_NS + 2,
        &budget,
        32 << 20,
        4096,
        1,
        (100_000, 4096, 65536),
    );
    assert_ne!(&saved(&c)[6..38], &original[6..38]);
    drop(c);
    assert_eq!(budget.used(), 0);
}

#[test]
fn replacement_admission_limits_and_failed_reservation_do_not_touch_live_state() {
    let (mut c, budget, a, b) = live_tracking();
    let now = 10_000_000_000;
    let mut work = ReplacementRate::default();
    assert!(!c.admit_replacement_work(c.peer_hello_digest.unwrap(), 0, now, &mut work));
    assert_eq!(work.used, 0);
    assert!(!c.admit_replacement_work([9; 32], MAX_REPLACEMENTS, now, &mut work));
    assert_eq!(work.used, 0);
    assert!(c.admit_replacement_work([9; 32], 0, now, &mut work));
    assert!(!c.admit_replacement_work([8; 32], 0, now + 249_999_999, &mut work));
    assert!(c.admit_replacement_work([8; 32], 0, now + 250_000_000, &mut work));
    let full = budget.reserve(budget.limit() - budget.used()).unwrap();
    prepare(&mut c, &budget, &a, &b, now);
    assert!(c.replacement.is_none());
    assert!(c.is_connected());
    drop(full);
    prepare(&mut c, &budget, &a, &b, now);
    assert!(c.replacement.is_some());
    assert!(!c.admit_replacement_work([7; 32], 0, now + 1_000_000_000, &mut work));
    assert_eq!(c.replacement.as_ref().unwrap().creation_time_ns, now);
    // Aggregate work and responses are independently bounded; denied responses are paced drops.
    let mut responses = ReplacementRate::default();
    for _ in 0..64 {
        assert!(responses.admit(now));
    }
    c.service_replacement(now, &mut responses, |_, _, _| {
        panic!("response budget bypass")
    });
    let ConnectionState::SendingServerHello {
        last_sent_time_ns, ..
    } = &c.replacement.as_ref().unwrap().connection_state
    else {
        panic!();
    };
    assert_ne!(*last_sent_time_ns, 0);
    c.service_replacement(now + 1, &mut responses, |_, _, _| panic!("hot retry"));
    drop(c);
    assert_eq!(budget.used(), 0);
}

#[test]
fn replacement_fresh_budget_rejects_old_worker_and_drops_queued_state() {
    let (mut c, budget, a, b) = live_tracking();
    assert!(
        c.unreliable_send_buffer
            .submit_messages(0, vec![vec![3; 2048]])
            .is_empty()
    );
    let generation = std::sync::Arc::new(());
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    c.unreliable_fec[0].package_id = 17;
    c.unreliable_fec[0].state = FecRecvState::Worker {
        tx,
        job: None,
        message_len: 2048,
        block_bytes: 445,
        generation: generation.clone(),
    };
    let completion = FecCompletion {
        connection_key: c.address().connection_key(),
        package_id: 17,
        message: vec![1; 2048],
        reservation: c.receive_budget.reserve(2048).unwrap(),
        decoder_generation: generation.clone(),
        connection_generation: c.receive_budget.clone(),
    };
    assert!(completion.owns(&c.unreliable_fec[0], &c.receive_budget));
    prepare(&mut c, &budget, &a, &b, 10_000_000_000);
    let fresh = c.replacement.take().unwrap();
    assert!(!fresh.unreliable_send_buffer.has_unsent_data());
    assert!(
        !completion.owns(&c.unreliable_fec[0], &fresh.receive_budget),
        "even identical decoder identity cannot cross connection budget"
    );
    assert!(!completion.owns(&fresh.unreliable_fec[0], &fresh.receive_budget));
    c = *fresh;
    assert!(matches!(c.unreliable_fec[0].state, FecRecvState::Empty));
    drop(c);
    assert!(budget.used() > 0); // old completion still owns only its old lease.
    drop(completion);
    assert_eq!(budget.used(), 0);
}

#[test]
fn replacement_captured_historical_hello_and_transport_cannot_confirm() {
    let mut s = Server::new(16);
    let historical = s.original.clone();
    let captured = packet(&mut s.old, &s.client, 1, b"captured old");
    let (mut current, _, _, _) = s.candidate();
    let confirm = packet(&mut current, &s.client, 0, b"current");
    s.send(&confirm);
    drain(&mut s.app);
    // Current digest is different: the historical hello can occupy a bounded slot,
    // but its former transport keys cannot authenticate the new responder ephemeral.
    s.send(&historical);
    let _fresh_response = response(&s.raw, &mut s.pump);
    s.send(&captured);
    assert!(drain(&mut s.app).is_empty());
    let live = packet(&mut current, &s.client, 1, b"live current");
    s.send(&live);
    assert!(
        matches!(&drain(&mut s.app)[..],[RingEvent::Message{data,..}] if data==b"live current")
    );
}

#[test]
fn replacement_same_prefix_different_full_key_is_rejected() {
    let mut prefixes = HashMap::new();
    let mut pair = None;
    for seed in 0u16..2048 {
        let mut private = [17; 32];
        private[..2].copy_from_slice(&seed.to_le_bytes());
        let public = curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(private)
            .to_bytes()
            .to_vec();
        let kp = IdentityKeyPair {
            magic1: MAGIC,
            private: private.to_vec(),
            public,
        };
        let prefix = load_u16(&kp.public[..2]) << 1;
        if let Some(previous) = prefixes.insert(prefix, kp.clone()) {
            if previous.public != kp.public {
                pair = Some((previous, kp));
                break;
            }
        }
    }
    let (a, b) = pair.expect("deterministic birthday collision");
    let mut s = Server::with_client(16, a);
    let (_, flight) = hello_for(&b, &s.key);
    s.send(&flight);
    drive(&mut s.pump, 30);
    let mut buf = [0; 10000];
    while let Ok((n, _)) = s.raw.recv_from(&mut buf) {
        assert_ne!(n, 62);
    }
    let live = packet(&mut s.old, &s.client, 1, b"full identity retained");
    s.send(&live);
    assert!(
        matches!(&drain(&mut s.app)[..],[RingEvent::Message{data,..}] if data==b"full identity retained")
    );
}

#[test]
fn replacement_simultaneous_open_remains_one_shared_association() {
    let a = key(71);
    let b = key(72);
    let ap = free_port();
    let bp = free_port();
    let (mut p, mut pe) = pump(&a, ap, 16);
    let (mut q, mut qe) = pump(&b, bp, 16);
    assert!(pe.try_connect(address(&b, bp)));
    assert!(qe.try_connect(address(&a, ap)));
    let until = Instant::now() + Duration::from_secs(3);
    let mut ah = None;
    let mut bh = None;
    while Instant::now() < until && (ah.is_none() || bh.is_none()) {
        drive(&mut p, 2);
        drive(&mut q, 2);
        for e in drain(&mut pe) {
            match e {
                RingEvent::Connected { handshake_hash, .. } => {
                    assert!(ah.is_none());
                    ah = Some(handshake_hash);
                }
                _ => panic!("unexpected lifecycle"),
            }
        }
        for e in drain(&mut qe) {
            match e {
                RingEvent::Connected { handshake_hash, .. } => {
                    assert!(bh.is_none());
                    bh = Some(handshake_hash);
                }
                _ => panic!("unexpected lifecycle"),
            }
        }
    }
    assert!(ah.is_some());
    assert_eq!(ah, bh);
}

#[test]
fn replacement_pending_boundary_orders_local_disconnect_and_releases_candidate() {
    let mut s = Server::new(1);
    let (mut new, _, _, _) = s.candidate();
    let peer = address(&s.client, s.raw.local_addr().unwrap().port()).connection_key();
    let confirm = packet(&mut new, &s.client, 0, b"drop");
    s.send(&confirm);
    assert!(s.app.try_disconnect(peer));
    drive(&mut s.pump, 5);
    assert!(matches!(
        s.app.try_recv(),
        Some(RingEvent::Disconnected {
            reason: DisconnectReason::Replaced,
            ..
        })
    ));
    drive(&mut s.pump, 5);
    assert!(matches!(
        s.app.try_recv(),
        Some(RingEvent::Connected { .. })
    ));
    drive(&mut s.pump, 5);
    assert!(matches!(
        s.app.try_recv(),
        Some(RingEvent::Disconnected {
            reason: DisconnectReason::Local,
            ..
        })
    ));
    s.send(&confirm);
    assert!(s.app.try_recv().is_none());
}

fn ack_packet(cipher: &mut ConnectionCipherTriplet, k: &IdentityKeyPair, nonce: u64) -> Vec<u8> {
    let mut output = vec![0; 174];
    let mut c = Some(cipher.clone());
    // Authenticated but semantically invalid ACK: its replay/semantic failure must
    // never cause a fallback from old keys; on fresh keys AEAD still confirms.
    let n = seal_connected_packet(
        &mut c,
        load_u16(&k.public[..2]) << 1,
        nonce,
        &[0; 152],
        &mut output,
        monotonic_clock_ns(),
    )
    .unwrap();
    *cipher = c.unwrap();
    output.truncate(n);
    output
}
#[test]
fn replacement_ack_semantics_do_not_fall_through_but_fresh_aead_confirms() {
    let mut s = Server::new(16);
    let (mut new, _, _, hash) = s.candidate();
    let old_ack = ack_packet(&mut s.old, &s.client, crate::sequence::ACK_SPACE);
    s.send(&old_ack);
    s.send(&old_ack);
    assert!(drain(&mut s.app).is_empty());
    let fresh_ack = ack_packet(&mut new, &s.client, crate::sequence::ACK_SPACE);
    s.send(&fresh_ack);
    assert!(
        matches!(&drain(&mut s.app)[..],[RingEvent::Disconnected{reason:DisconnectReason::Replaced,..},RingEvent::Connected{handshake_hash,..}] if *handshake_hash==hash)
    );
    s.send(&fresh_ack);
    assert!(drain(&mut s.app).is_empty());
    let data = packet(&mut new, &s.client, 0, b"independent data counter");
    s.send(&data);
    assert!(
        matches!(&drain(&mut s.app)[..],[RingEvent::Message{data,..}] if data==b"independent data counter")
    );
}
#[test]
fn replacement_local_disconnect_drops_unconfirmed_candidate_without_resurrection() {
    let mut s = Server::new(16);
    let (mut new, _, _, _) = s.candidate();
    let peer = address(&s.client, s.raw.local_addr().unwrap().port()).connection_key();
    assert!(s.app.try_disconnect(peer));
    drive(&mut s.pump, 5);
    assert!(matches!(
        &drain(&mut s.app)[..],
        [RingEvent::Disconnected {
            reason: DisconnectReason::Local,
            ..
        }]
    ));
    let late = packet(&mut new, &s.client, 0, b"late candidate");
    s.send(&late);
    assert!(drain(&mut s.app).is_empty());
}

#[test]
fn replacement_nonce_reconstruction_is_independent_after_old_low_counter_wrap() {
    let mut s = Server::new(16);
    // Legal compact gaps advance the old anchor across a low31 wrap.
    for nonce in [(1 << 30) - 1, (1 << 31) - 2, 3 * (1 << 30) - 3] {
        let bytes = packet(&mut s.old, &s.client, nonce, b"old high counter");
        s.send(&bytes);
        assert!(
            matches!(&drain(&mut s.app)[..],[RingEvent::Message{data,..}] if data==b"old high counter")
        );
    }
    let (mut new, _, _, hash) = s.candidate();
    // New packet zero is deliberately lost: ordinary later data confirms just as well.
    let bytes = packet(&mut new, &s.client, 1, b"new counter one");
    s.send(&bytes);
    assert!(
        matches!(&drain(&mut s.app)[..],[RingEvent::Disconnected{reason:DisconnectReason::Replaced,..},
        RingEvent::Connected{handshake_hash,..},RingEvent::Message{data,..}] if *handshake_hash==hash && data==b"new counter one")
    );
}

// Deterministic per-test-thread observations at the real pump service boundary.
struct Probe(u16);
impl Probe {
    fn new(port: u16, pair: SourceAddresses) -> Self {
        SOURCE_PROBES.with(|p| {
            assert!(p.borrow_mut().insert(port, (pair, 0)).is_none());
        });
        Self(port)
    }
    fn set(&self, pair: SourceAddresses) {
        SOURCE_PROBES.with(|p| p.borrow_mut().get_mut(&self.0).unwrap().0 = pair);
    }
    fn calls(&self) -> usize {
        SOURCE_PROBES.with(|p| p.borrow()[&self.0].1)
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        SOURCE_PROBES.with(|p| {
            p.borrow_mut().remove(&self.0);
        });
    }
}
fn sources(v4: u8, v6: u16) -> SourceAddresses {
    (
        if v4 == 0 {
            None
        } else {
            Some(std::net::Ipv4Addr::new(192, 0, 2, v4).to_ipv6_mapped())
        },
        if v6 == 0 {
            None
        } else {
            Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, v6))
        },
    )
}
fn shared_connection(
    p: &mut Pump,
    pe: &mut LockfreeEndpoint,
    q: &mut Pump,
    qe: &mut LockfreeEndpoint,
) -> [u8; 64] {
    let until = Instant::now() + Duration::from_secs(3);
    let mut a = None;
    let mut b = None;
    while Instant::now() < until && (a.is_none() || b.is_none()) {
        drive(p, 2);
        drive(q, 2);
        for e in drain(pe) {
            if let RingEvent::Connected { handshake_hash, .. } = e {
                assert!(a.replace(handshake_hash).is_none());
            } else {
                panic!("unexpected event before Connected");
            }
        }
        for e in drain(qe) {
            match e {
                RingEvent::Connected { handshake_hash, .. } => {
                    assert!(b.replace(handshake_hash).is_none());
                }
                RingEvent::Disconnected {
                    reason: DisconnectReason::Replaced,
                    ..
                } => assert!(b.is_none()),
                _ => panic!("unexpected remote event"),
            }
        }
    }
    assert!(a.is_some(), "local reconnection did not complete");
    assert_eq!(
        a, b,
        "idle confirmation must replace the unchanged remote association"
    );
    a.unwrap()
}

#[test]
fn address_change_latches_last_success_independently_without_debounce() {
    let mut refresh = LocalAddressRefresh::default();
    let mut map = HashMap::new();
    let mut rings = RingState::default();
    for (pair, changed, stored) in [
        (sources(0, 0), false, sources(0, 0)),
        (sources(1, 0), false, sources(1, 0)),
        (sources(0, 0), false, sources(1, 0)),
        (sources(0, 1), false, sources(1, 1)),
        (sources(1, 1), false, sources(1, 1)),
        (sources(2, 2), true, sources(2, 2)),
        (sources(2, 2), false, sources(2, 2)),
        (sources(0, 0), false, sources(2, 2)),
        (sources(2, 2), false, sources(2, 2)),
        (sources(3, 0), true, sources(3, 2)),
        (sources(0, 3), true, sources(3, 3)),
    ] {
        assert_eq!(refresh.observe(pair, &mut map, &mut rings), changed);
        assert_eq!(refresh.observed, stored);
    }
}

#[test]
fn address_change_exactly_one_probe_per_public_call_even_expired() {
    let port = free_port();
    let (mut p, _pe) = pump(&key(81), port, 16);
    let probe = Probe::new(port, sources(1, 1));
    p.run_until(Instant::now() - Duration::from_secs(1));
    assert_eq!(probe.calls(), 1);
    p.run_for(Duration::ZERO);
    assert_eq!(probe.calls(), 2);
    drive(&mut p, 15);
    assert_eq!(probe.calls(), 3);
    p.next_wakeup();
    assert_eq!(probe.calls(), 3);
}

#[test]
fn address_change_each_family_reconnects_but_failed_probes_preserve_live_sessions() {
    let a = key(82);
    let b = key(83);
    let ap = free_port();
    let bp = free_port();
    let (mut p, mut pe) = pump(&a, ap, 16);
    let (mut q, mut qe) = pump(&b, bp, 16);
    let probe = Probe::new(ap, sources(1, 1));
    let _server_probe = Probe::new(bp, sources(9, 9));
    assert!(pe.try_connect(address(&b, bp)));
    let mut previous = shared_connection(&mut p, &mut pe, &mut q, &mut qe);
    for (pair, changed) in [
        (sources(0, 1), false),
        (sources(1, 1), false),
        (sources(2, 1), true),
        (sources(2, 2), true),
        (sources(0, 2), false),
        (sources(2, 2), false),
        (sources(2, 0), false),
        (sources(0, 0), false),
        (sources(2, 2), false),
        (sources(3, 3), true),
        (sources(3, 3), false),
    ] {
        probe.set(pair);
        p.run_for(Duration::ZERO);
        if changed {
            assert!(matches!(
                &drain(&mut pe)[..],
                [RingEvent::Disconnected {
                    reason: DisconnectReason::NetworkChanged,
                    ..
                }]
            ));
            assert!(p.next_wakeup().unwrap() <= Instant::now());
            let fresh = shared_connection(&mut p, &mut pe, &mut q, &mut qe);
            assert_ne!(fresh, previous);
            previous = fresh;
        } else {
            assert!(drain(&mut pe).is_empty());
        }
        drive(&mut p, 5);
        drive(&mut q, 5);
        assert!(drain(&mut pe).is_empty());
        assert!(drain(&mut qe).is_empty());
    }
}

#[test]
fn address_change_remembers_live_incoming_identity_and_admitted_disconnect_stays_cancelled() {
    let a = key(84);
    let b = key(85);
    let ap = free_port();
    let bp = free_port();
    let (mut p, mut pe) = pump(&a, ap, 16);
    let (mut q, mut qe) = pump(&b, bp, 16);
    let probe = Probe::new(ap, sources(1, 1));
    let _server_probe = Probe::new(bp, sources(9, 9));
    assert!(qe.try_connect(address(&a, ap)));
    let old = shared_connection(&mut p, &mut pe, &mut q, &mut qe);
    probe.set(sources(2, 1));
    p.run_for(Duration::ZERO);
    assert!(matches!(
        &drain(&mut pe)[..],
        [RingEvent::Disconnected {
            reason: DisconnectReason::NetworkChanged,
            ..
        }]
    ));
    let fresh = shared_connection(&mut p, &mut pe, &mut q, &mut qe);
    assert_ne!(old, fresh);
    assert!(pe.try_disconnect(address(&b, bp).connection_key()));
    drive(&mut p, 5);
    assert!(matches!(
        &drain(&mut pe)[..],
        [RingEvent::Disconnected {
            reason: DisconnectReason::Local,
            ..
        }]
    ));
    probe.set(sources(3, 1));
    drive(&mut p, 10);
    drive(&mut q, 10);
    assert!(drain(&mut pe).is_empty());
    assert!(drain(&mut qe).is_empty());
}

#[test]
fn address_change_full_capacity_one_ring_preserves_boundary_and_queued_cancellation() {
    let server = key(41);
    let client = key(19);
    let port = free_port();
    let (mut p, mut app) = pump(&server, port, 1);
    let probe = Probe::new(port, sources(1, 1));
    let addr = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let raw = socket();
    let (h, original) = hello_for(&client, &server);
    raw.send_to(&original, addr).unwrap();
    let flight = response(&raw, &mut p);
    let (mut old, hash) = finish(h, &flight);
    raw.send_to(&packet(&mut old, &client, 0, b""), addr)
        .unwrap();
    drive(&mut p, 5);
    assert!(matches!(
        &drain(&mut app)[..],
        [RingEvent::Connected { .. }]
    ));
    let mut s = Server {
        pump: p,
        app,
        key: server,
        addr,
        raw,
        client,
        original,
        old,
        hash,
    };
    let fill = packet(&mut s.old, &s.client, 1, b"before boundary");
    s.send(&fill);
    probe.set(sources(2, 1));
    s.pump.run_for(Duration::ZERO);
    for n in 3..20 {
        probe.set(sources(n, 1));
        s.pump.run_for(Duration::ZERO);
    }
    let peer = address(&s.client, s.raw.local_addr().unwrap().port()).connection_key();
    assert!(s.app.try_disconnect(peer));
    assert!(
        matches!(s.app.try_recv(), Some(RingEvent::Message { data, .. }) if data == b"before boundary")
    );
    drive(&mut s.pump, 3);
    assert!(matches!(
        s.app.try_recv(),
        Some(RingEvent::Disconnected {
            reason: DisconnectReason::NetworkChanged,
            ..
        })
    ));
    drive(&mut s.pump, 3); // queued cancellation now admitted
    probe.set(sources(30, 1));
    drive(&mut s.pump, 5);
    assert!(drain(&mut s.app).is_empty());
    let mut buf = [0; 10000];
    let mut hellos = 0;
    while let Ok((n, _)) = s.raw.recv_from(&mut buf) {
        hellos += usize::from(n > 6 && load_u48(&buf[..6]) == MAGIC);
    }
    drive(&mut s.pump, 20);
    while let Ok((n, _)) = s.raw.recv_from(&mut buf) {
        assert!(
            n <= 6 || load_u48(&buf[..6]) != MAGIC,
            "cancelled peer restarted again"
        );
    }
    assert!(hellos <= 1);
}

#[test]
fn address_change_retries_pending_handshake_with_fresh_ephemeral_and_no_false_lifecycle() {
    let a = key(86);
    let b = key(87);
    let ap = free_port();
    let raw = socket();
    let bp = raw.local_addr().unwrap().port();
    let (mut p, mut pe) = pump(&a, ap, 16);
    let probe = Probe::new(ap, sources(1, 1));
    assert!(pe.try_connect(address(&b, bp)));
    let mut previous = Vec::new();
    let mut buf = [0; 10000];
    for n in 1..7 {
        probe.set(sources(n, 1));
        let until = Instant::now() + Duration::from_secs(1);
        let len = loop {
            drive(&mut p, 3);
            match raw.recv_from(&mut buf) {
                Ok((len, _)) => break len,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < until, "retried handshake was not sent");
                }
                Err(error) => panic!("receiving retried handshake: {error}"),
            }
        };
        assert_eq!(load_u48(&buf[..6]), MAGIC);
        assert_ne!(&buf[6..38], previous.as_slice());
        previous = buf[6..38].to_vec();
        assert!(
            drain(&mut pe).is_empty(),
            "retried logical connect must not fail or disconnect"
        );
        while raw.recv_from(&mut buf).is_ok() {}
        assert!(len > 38);
    }
    drop(raw);
    let (mut q, mut qe) = pump(&b, bp, 16);
    let _server_probe = Probe::new(bp, sources(9, 9));
    probe.set(sources(8, 1));
    shared_connection(&mut p, &mut pe, &mut q, &mut qe);
}

#[test]
fn address_change_discards_candidates_queues_and_worker_generations() {
    let (mut c, budget, a, b) = live_tracking();
    c.unreliable_send_buffer
        .submit_messages(0, vec![vec![3; 2048]]);
    prepare(&mut c, &budget, &a, &b, 10_000_000_000);
    let generation = std::sync::Arc::new(());
    let (tx, _rx) = std::sync::mpsc::sync_channel(1);
    c.unreliable_fec[0].package_id = 17;
    c.unreliable_fec[0].state = FecRecvState::Worker {
        tx,
        job: None,
        message_len: 2048,
        block_bytes: 445,
        generation: generation.clone(),
    };
    let completion = FecCompletion {
        connection_key: c.address().connection_key(),
        package_id: 17,
        message: vec![1; 2048],
        reservation: c.receive_budget.reserve(2048).unwrap(),
        decoder_generation: generation,
        connection_generation: c.receive_budget.clone(),
    };
    let peer = c.address().connection_key();
    let mut map = HashMap::from([(peer, c)]);
    let mut rings = RingState::default();
    rings.peers.insert(peer, [7; 64]);
    let mut refresh = LocalAddressRefresh::default();
    let used = budget.used();
    let hash = map[&peer].handshake_hash;
    for pair in [
        sources(0, 0),
        sources(1, 0),
        sources(0, 0),
        sources(0, 1),
        sources(1, 1),
        sources(0, 1),
        sources(1, 0),
    ] {
        assert!(!refresh.observe(pair, &mut map, &mut rings));
        assert_eq!(map.len(), 1);
        assert!(rings.pending.is_empty());
        assert_eq!(rings.peers.get(&peer), Some(&[7; 64]));
        assert!(refresh.waiting.is_empty());
        let retained = &map[&peer];
        assert_eq!(retained.handshake_hash, hash);
        assert!(retained.replacement.is_some());
        assert!(retained.unreliable_send_buffer.has_unsent_data());
        assert!(completion.owns(&retained.unreliable_fec[0], &retained.receive_budget));
        assert_eq!(budget.used(), used);
    }
    assert!(refresh.observe(sources(2, 1), &mut map, &mut rings));
    assert!(map.is_empty());
    assert_eq!(rings.pending.len(), 1);
    let (address, identity, _) = &refresh.waiting[&peer];
    assert_eq!(*identity, b);
    connect_to_endpoint(
        &mut map,
        identity,
        address,
        (100_000, 4096, 65536),
        1,
        &budget,
        32 << 20,
        4096,
    );
    let fresh = &map[&peer];
    assert_eq!(fresh.handshake_hash, [0; 64]);
    assert!(matches!(
        fresh.connection_state,
        ConnectionState::SendingClientHello {
            last_sent_time_ns: 0,
            ..
        }
    ));
    assert!(fresh.replacement.is_none());
    assert!(!fresh.unreliable_send_buffer.has_unsent_data());
    assert!(matches!(fresh.unreliable_fec[0].state, FecRecvState::Empty));
    assert!(!completion.owns(&fresh.unreliable_fec[0], &fresh.receive_budget));
    assert!(budget.used() < 2 * RECEIVE_CONNECTION_BYTES);
    drop(map);
    drop(completion);
    assert_eq!(budget.used(), 0);
}

#[test]
fn address_change_resets_every_known_peer_but_not_unsolicited_half_handshakes() {
    let (c, budget, a, b) = live_tracking();
    let first = c.address().connection_key();
    let mut map = HashMap::from([(first, c)]);
    let mut rings = RingState::default();
    rings.peers.insert(first, [1; 64]);
    for port in [43, 44, 45] {
        connect_to_endpoint(
            &mut map,
            &b,
            &address(&a, port),
            (100_000, 4096, 65536),
            1,
            &budget,
            32 << 20,
            4096,
        );
    }
    let live = address(&a, 43).connection_key();
    map.get_mut(&live).unwrap().connection_state =
        new_connection_state_connected(None, MAGIC, APP, 1);
    rings.peers.insert(live, [2; 64]);
    let requested = address(&a, 44).connection_key();
    rings.connects.insert(requested, address(&a, 44));
    let half = address(&a, 45).connection_key();
    let mut refresh = LocalAddressRefresh::default();
    assert!(!refresh.observe((None, None), &mut map, &mut rings));
    assert!(!refresh.observe(sources(1, 0), &mut map, &mut rings));
    assert!(!refresh.observe(sources(0, 1), &mut map, &mut rings));
    assert_eq!(map.len(), 4);
    assert!(rings.pending.is_empty());
    assert!(refresh.observe(sources(2, 0), &mut map, &mut rings));
    assert!(map.is_empty());
    assert_eq!(refresh.waiting.len(), 3);
    assert!(!refresh.waiting.contains_key(&half));
    assert_eq!(rings.pending.len(), 2);
    assert_eq!(rings.connects.len(), 3);
    assert_eq!(budget.used(), 0);
    // Changing again before any work merely replaces the observation, not the
    // remembered set or its bounded lifecycle notification count.
    assert!(refresh.observe(sources(3, 1), &mut map, &mut rings));
    assert_eq!(refresh.waiting.len(), 3);
    assert_eq!(rings.pending.len(), 2);
    refresh.cancel(&requested);
    assert!(refresh.observe(sources(4, 1), &mut map, &mut rings));
    assert!(!refresh.waiting.contains_key(&requested));
}

#[test]
fn address_change_capacity_one_reconnects_after_full_disconnect_boundary_drains() {
    let a = key(88);
    let b = key(89);
    let ap = free_port();
    let bp = free_port();
    let (mut p, mut pe) = pump(&a, ap, 1);
    let (mut q, mut qe) = pump(&b, bp, 16);
    let probe = Probe::new(ap, sources(1, 1));
    let _server_probe = Probe::new(bp, sources(9, 9));
    assert!(pe.try_connect(address(&b, bp)));
    let old = shared_connection(&mut p, &mut pe, &mut q, &mut qe);
    probe.set(sources(2, 1));
    p.run_for(Duration::ZERO); // occupies sole slot with Disconnected
    for _ in 0..3 {
        drive(&mut p, 2);
        drive(&mut q, 2);
    }
    assert!(matches!(
        pe.try_recv(),
        Some(RingEvent::Disconnected {
            reason: DisconnectReason::NetworkChanged,
            ..
        })
    ));
    let fresh = shared_connection(&mut p, &mut pe, &mut q, &mut qe);
    assert_ne!(old, fresh);
}

#[test]
fn address_change_selected_fallback_is_observed_even_without_a_v6_route() {
    let (c, _budget, _, _) = live_tracking();
    let peer = c.address().connection_key();
    let mut map = HashMap::from([(peer, c)]);
    let mut rings = RingState::default();
    rings.peers.insert(peer, [1; 64]);
    let mut refresh = LocalAddressRefresh::default();
    let routes = sources(1, 0);
    let fallback = sources(0, 1).1;
    let selected = effective_source_addresses(routes, fallback);
    assert_eq!(selected.1, fallback);
    assert!(!refresh.observe(selected, &mut map, &mut rings));
    assert!(!refresh.observe(
        effective_source_addresses(routes, fallback),
        &mut map,
        &mut rings
    ));
    assert!(rings.pending.is_empty());
    let changed = effective_source_addresses(routes, sources(0, 2).1);
    assert!(refresh.observe(changed, &mut map, &mut rings));
    assert_eq!(rings.pending.len(), 1);
    assert!(map.is_empty());
    assert!(!refresh.observe(changed, &mut map, &mut rings));
    assert_eq!(rings.pending.len(), 1);
    // Losing the fallback leaves the last successfully selected source latched.
    assert!(!refresh.observe(
        effective_source_addresses(routes, None),
        &mut map,
        &mut rings
    ));
    assert_eq!(refresh.observed, changed);
    assert!(!refresh.observe(changed, &mut map, &mut rings));
    assert_eq!(rings.pending.len(), 1);
}

#[test]
fn duplicate_connect_established_is_silent_with_full_receive_and_control_rings() {
    let mut s = Server::new(1);
    let remote = address(&s.client, s.raw.local_addr().unwrap().port());
    let peer = remote.connection_key();
    let bytes = packet(&mut s.old, &s.client, 1, b"fills receive ring");
    s.send(&bytes);
    for _ in 0..16 {
        assert!(s.app.try_connect(remote.clone()));
    }
    assert!(!s.app.try_connect(remote.clone())); // arm the full-input wakeup path
    let mut outgoing = b"send behind ignored controls".to_vec();
    assert!(s.app.try_send(peer, 0, Dscp::Af21, &mut outgoing));
    drive(&mut s.pump, 10);
    assert_eq!(
        s.app.stats().sent,
        1,
        "ignored controls must not starve sends"
    );
    assert!(matches!(
        &drain(&mut s.app)[..],
        [RingEvent::Message { data, .. }] if data == b"fills receive ring"
    ));
    for _ in 0..16 {
        assert!(
            s.app.try_connect(remote.clone()),
            "control space was not returned"
        );
    }
    drive(&mut s.pump, 5);
    assert!(drain(&mut s.app).is_empty());
    let bytes = packet(&mut s.old, &s.client, 2, b"same association survives");
    s.send(&bytes);
    assert!(matches!(
        &drain(&mut s.app)[..],
        [RingEvent::Message { data, .. }] if data == b"same association survives"
    ));
    assert!(s.app.try_disconnect(peer));
    drive(&mut s.pump, 5);
    assert!(matches!(
        &drain(&mut s.app)[..],
        [RingEvent::Disconnected { peer: p, reason: DisconnectReason::Local }] if *p == peer
    ));
}

#[test]
fn duplicate_connect_pending_preserves_original_noise_handshake_and_one_success() {
    let client = key(90);
    let server = key(91);
    let port = free_port();
    let raw = socket();
    let remote = address(&server, raw.local_addr().unwrap().port());
    let (mut p, mut app) = pump(&client, port, 16);
    let _probe = Probe::new(port, sources(1, 1));
    assert!(app.try_connect(remote.clone()));
    drive(&mut p, 20);
    let mut buf = [0; 10000];
    let (len, client_addr) = raw.recv_from(&mut buf).unwrap();
    let original = buf[..len].to_vec();
    for _ in 0..3 {
        for _ in 0..16 {
            assert!(app.try_connect(remote.clone()));
        }
        drive(&mut p, 5);
        assert!(drain(&mut app).is_empty());
        while let Ok((n, _)) = raw.recv_from(&mut buf) {
            assert_eq!(
                &buf[..n],
                original,
                "duplicate recreated the Noise ephemeral"
            );
        }
    }
    // Complete the originally captured hello, not a later/recreated handshake.
    let mut h = noise_responder(
        crypto_string_from_connect_magic1(MAGIC).unwrap(),
        &original[..6],
        &server.private,
    )
    .unwrap();
    assert_eq!(
        h.read_message(&original[6..], &mut buf).unwrap(),
        MAGIC2_BLOCK_SIZE
    );
    let mut reply = [0; 1024];
    store_u48(
        &mut reply[..6],
        0xffff_ffff_0000 | (load_u16(&server.public[..2]) << 1) as u64,
    );
    let n = h
        .write_message(&APP.to_le_bytes(), &mut reply[6..])
        .unwrap();
    let hash = get_handshake_hash(&h);
    raw.send_to(&reply[..6 + n], client_addr).unwrap();
    drive(&mut p, 5);
    assert!(matches!(
        &drain(&mut app)[..],
        [RingEvent::Connected { address, handshake_hash, .. }] if *address == remote && *handshake_hash == hash
    ));
    raw.send_to(&reply[..6 + n], client_addr).unwrap();
    assert!(app.try_connect(remote));
    drive(&mut p, 5);
    assert!(drain(&mut app).is_empty());
}

#[test]
fn duplicate_connect_pending_cancels_silently_and_preserves_invalid_outcome() {
    let client = key(92);
    let server = key(93);
    let port = free_port();
    let raw = socket();
    let remote = address(&server, raw.local_addr().unwrap().port());
    let (mut p, mut app) = pump(&client, port, 16);
    let _probe = Probe::new(port, sources(1, 1));
    assert!(app.try_connect(remote.clone()));
    for _ in 0..15 {
        let mut duplicate = remote.clone();
        duplicate.magic1 = 0; // Same peer: ignore before validating a new attempt.
        assert!(app.try_control(Control::Connect(duplicate)));
    }
    drive(&mut p, 50); // all 16 controls, incl. the handshake start, even on a loaded debug run
    assert!(drain(&mut app).is_empty());
    assert!(app.try_disconnect(remote.connection_key()));
    let invalid = address(&client, remote.port);
    assert!(app.try_connect(invalid.clone()));
    drive(&mut p, 5);
    assert!(matches!(
        &drain(&mut app)[..],
        [RingEvent::ConnectFailed { address, reason: ConnectFailure::InvalidAddress }]
            if *address == invalid
    ));
    drive(&mut p, 5);
    assert!(drain(&mut app).is_empty());
}

#[test]
fn duplicate_connect_scheduled_restart_preserves_one_fresh_connection() {
    let a = key(94);
    let b = key(95);
    let ap = free_port();
    let bp = free_port();
    let (mut p, mut pe) = pump(&a, ap, 16);
    let (mut q, mut qe) = pump(&b, bp, 16);
    let probe = Probe::new(ap, sources(1, 1));
    let _server_probe = Probe::new(bp, sources(9, 9));
    let remote = address(&b, bp);
    assert!(pe.try_connect(remote.clone()));
    let old = shared_connection(&mut p, &mut pe, &mut q, &mut qe);
    probe.set(sources(2, 1));
    p.run_for(Duration::ZERO); // Retired association is in refresh.waiting, not the map.
    for _ in 0..16 {
        assert!(pe.try_connect(remote.clone()));
    }
    assert!(matches!(
        &drain(&mut pe)[..],
        [RingEvent::Disconnected {
            reason: DisconnectReason::NetworkChanged,
            ..
        }]
    ));
    let fresh = shared_connection(&mut p, &mut pe, &mut q, &mut qe);
    assert_ne!(old, fresh);
    drive(&mut p, 5);
    drive(&mut q, 5);
    assert!(drain(&mut pe).is_empty());
    assert!(drain(&mut qe).is_empty());
}

#[test]
fn duplicate_connect_scheduled_pending_restart_keeps_original_cancellation() {
    let a = key(96);
    let b = key(97);
    let port = free_port();
    let raw = socket();
    let remote = address(&b, raw.local_addr().unwrap().port());
    let (mut p, mut app) = pump(&a, port, 16);
    let probe = Probe::new(port, sources(1, 1));
    assert!(app.try_connect(remote.clone()));
    drive(&mut p, 20);
    let mut buf = [0; 10000];
    assert!(raw.recv_from(&mut buf).is_ok());
    while raw.recv_from(&mut buf).is_ok() {}
    probe.set(sources(2, 1));
    p.run_for(Duration::ZERO);
    for _ in 0..15 {
        assert!(app.try_connect(remote.clone()));
    }
    assert!(app.try_disconnect(remote.connection_key()));
    drive(&mut p, 10);
    assert!(drain(&mut app).is_empty());
    assert!(
        raw.recv_from(&mut buf).is_err(),
        "cancelled restart constructed/sent a hello"
    );
    drive(&mut p, 5);
    assert!(drain(&mut app).is_empty());
}

#[test]
fn duplicate_connect_pending_does_not_extend_original_thirty_second_timeout() {
    let a = key(98);
    let b = key(99);
    let port = free_port();
    let raw = socket();
    let remote = address(&b, raw.local_addr().unwrap().port());
    let (mut p, mut app) = pump(&a, port, 16);
    let _probe = Probe::new(port, sources(1, 1));
    assert!(app.try_connect(remote.clone()));
    drive(&mut p, 20);
    let mut buf = [0; 10000];
    let (n, _) = raw.recv_from(&mut buf).unwrap();
    let original = buf[..n].to_vec();
    while let Ok((n, _)) = raw.recv_from(&mut buf) {
        assert_eq!(&buf[..n], original);
    }
    // No virtual protocol clock: put duplicates near the real frozen deadline.
    // Resetting either creation time or ownership would defer failure to ~58 s.
    std::thread::sleep(Duration::from_secs(28));
    for _ in 0..16 {
        assert!(app.try_connect(remote.clone()));
    }
    drive(&mut p, 3000);
    assert!(matches!(
        &drain(&mut app)[..],
        [RingEvent::ConnectFailed { address, reason: ConnectFailure::TimedOut }] if *address == remote
    ));
    while let Ok((n, _)) = raw.recv_from(&mut buf) {
        assert_eq!(
            &buf[..n],
            original,
            "duplicate changed the pending handshake"
        );
    }
    drive(&mut p, 5);
    assert!(drain(&mut app).is_empty());
}

#[test]
fn address_change_started_restart_timeout_has_one_terminal_outcome_under_backpressure() {
    let server = key(41);
    let client = key(19);
    let port = free_port();
    let (mut p, mut app) = pump(&server, port, 1);
    let probe = Probe::new(port, sources(1, 1));
    let addr = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let raw = socket();
    let (h, original) = hello_for(&client, &server);
    raw.send_to(&original, addr).unwrap();
    let flight = response(&raw, &mut p);
    let (mut old, hash) = finish(h, &flight);
    raw.send_to(&packet(&mut old, &client, 0, b""), addr)
        .unwrap();
    drive(&mut p, 5);
    assert!(matches!(app.try_recv(), Some(RingEvent::Connected { .. })));
    let mut s = Server {
        pump: p,
        app,
        key: server,
        addr,
        raw,
        client,
        original,
        old,
        hash,
    };
    let remote = address(&s.client, s.raw.local_addr().unwrap().port());
    let fill = packet(&mut s.old, &s.client, 1, b"before reset");
    s.send(&fill); // sole event slot is occupied by old-association data
    probe.set(sources(2, 1));
    s.pump.run_for(Duration::ZERO);
    // The automatic handshake starts behind pending Disconnected.
    restart_client_hello(&mut s);
    let mut buf = [0; 10000];
    assert!(
        matches!(s.app.try_recv(), Some(RingEvent::Message { data, .. }) if data == b"before reset")
    );
    drive(&mut s.pump, 5); // Disconnected now occupies the sole slot

    // An ordinary pending request must keep its existing owner, not acquire a
    // second failure when its handshake is also restarted by a source change.
    let pending_raw = socket();
    let pending = address(&key(101), pending_raw.local_addr().unwrap().port());
    assert!(s.app.try_connect(pending.clone()));
    let until = Instant::now() + Duration::from_secs(1);
    loop {
        drive(&mut s.pump, 5);
        match pending_raw.recv_from(&mut buf) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < until, "pending handshake was not sent");
            }
            Err(error) => panic!("receiving pending handshake: {error}"),
        }
    }
    probe.set(sources(3, 1));
    drive(&mut s.pump, 5); // restart both logical attempts without extending their deadlines
    probe.set(sources(4, 1));
    drive(&mut s.pump, 5); // repeated resets must retain ownership, not add events
    while s.raw.recv_from(&mut buf).is_ok() {}
    while pending_raw.recv_from(&mut buf).is_ok() {}

    // A successful automatic restart must release the same terminal ownership;
    // passing its old handshake deadline must not produce a stale failure.
    let a = key(102);
    let b = key(103);
    let ap = free_port();
    let bp = free_port();
    let (mut p, mut pe) = pump(&a, ap, 16);
    let (mut q, mut qe) = pump(&b, bp, 16);
    let success_probe = Probe::new(ap, sources(1, 1));
    let _remote_probe = Probe::new(bp, sources(9, 9));
    assert!(pe.try_connect(address(&b, bp)));
    let old_hash = shared_connection(&mut p, &mut pe, &mut q, &mut qe);
    success_probe.set(sources(2, 1));
    p.run_for(Duration::ZERO);
    assert!(matches!(
        pe.try_recv(),
        Some(RingEvent::Disconnected {
            reason: DisconnectReason::NetworkChanged,
            ..
        })
    ));
    let fresh_hash = shared_connection(&mut p, &mut pe, &mut q, &mut qe);
    assert_ne!(old_hash, fresh_hash);

    // No virtual protocol clock: let the unchanged frozen 30 s timeout elapse.
    // Keep NetworkChanged in the full ring while both failures become pending.
    std::thread::sleep(Duration::from_secs(31));
    drive(&mut s.pump, 20);
    assert!(s.app.try_disconnect(remote.connection_key()));
    assert!(s.app.try_disconnect(pending.connection_key()));
    drive(&mut s.pump, 5); // Already committed genuine timeouts cannot be withdrawn.
    assert!(matches!(s.app.try_recv(), Some(RingEvent::Disconnected {
        peer, reason: DisconnectReason::NetworkChanged
    }) if peer == remote.connection_key()));
    let mut failures = Vec::new();
    for _ in 0..3 {
        drive(&mut s.pump, 5);
        failures.extend(drain(&mut s.app));
    }
    assert_eq!(
        failures.len(),
        2,
        "one terminal event per started logical attempt"
    );
    for expected in [&remote, &pending] {
        assert_eq!(
            failures
                .iter()
                .filter(|e| matches!(e,
            RingEvent::ConnectFailed { address, reason: ConnectFailure::TimedOut }
            if address == expected))
                .count(),
            1
        );
    }
    // Expiry is terminal: do not automatically restart again or emit a late
    // Disconnected/ConnectFailed on later calls or another source change.
    while s.raw.recv_from(&mut buf).is_ok() {}
    while pending_raw.recv_from(&mut buf).is_ok() {}
    probe.set(sources(5, 1));
    drive(&mut s.pump, 20);
    assert!(drain(&mut s.app).is_empty());
    assert!(s.raw.recv_from(&mut buf).is_err());
    assert!(pending_raw.recv_from(&mut buf).is_err());
    drive(&mut p, 5);
    drive(&mut q, 5);
    assert!(drain(&mut pe).is_empty(), "successful restart failed late");
    assert!(drain(&mut qe).is_empty());
}

struct RefreshClock(u16);
impl RefreshClock {
    fn new(port: u16, now: u64) -> Self {
        REFRESH_CLOCKS.with(|clocks| {
            assert!(clocks.borrow_mut().insert(port, now).is_none());
        });
        Self(port)
    }
    fn set(&self, now: u64) {
        REFRESH_CLOCKS.with(|clocks| *clocks.borrow_mut().get_mut(&self.0).unwrap() = now);
    }
}
impl Drop for RefreshClock {
    fn drop(&mut self) {
        REFRESH_CLOCKS.with(|clocks| clocks.borrow_mut().remove(&self.0));
    }
}

fn cancel_started_automatic_restart(reschedule: bool) {
    let port = free_port();
    let probe = Probe::new(port, sources(1, 1));
    let mut s = Server::at_port(1, key(19), port);
    let started = monotonic_clock_ns();
    let clock = RefreshClock::new(port, started);
    let remote = address(&s.client, s.raw.local_addr().unwrap().port());
    let fill = packet(&mut s.old, &s.client, 1, b"before cancellation");
    s.send(&fill);
    probe.set(sources(2, 1));
    s.pump.run_for(Duration::ZERO);
    // Start while NetworkChanged waits behind the full ring.
    restart_client_hello(&mut s);
    let mut buf = [0; 10000];
    if reschedule {
        clock.set(started + 10_000_000_000);
        probe.set(sources(3, 1));
        s.pump.run_for(Duration::ZERO); // Started attempt is waiting again.
    }
    for _ in 0..15 {
        assert!(s.app.try_connect(remote.clone()));
    }
    assert!(s.app.try_disconnect(remote.connection_key()));
    assert!(!s.app.try_disconnect(remote.connection_key())); // Full control ring.
    drive(&mut s.pump, 5); // Pending boundary still blocks control admission.
    assert!(
        matches!(s.app.try_recv(), Some(RingEvent::Message { data, .. })
        if data == b"before cancellation")
    );
    drive(&mut s.pump, 5);
    assert!(matches!(s.app.try_recv(), Some(RingEvent::Disconnected {
        peer, reason: DisconnectReason::NetworkChanged
    }) if peer == remote.connection_key()));
    drive(&mut s.pump, 5);
    assert!(drain(&mut s.app).is_empty(), "cancellation must be silent");
    while s.raw.recv_from(&mut buf).is_ok() {}
    clock.set(started + 31_000_000_000);
    for n in 4..7 {
        probe.set(sources(n, 1));
        drive(&mut s.pump, 5);
        assert!(drain(&mut s.app).is_empty());
        assert!(
            s.raw.recv_from(&mut buf).is_err(),
            "cancelled peer resurrected"
        );
    }
}

#[test]
fn address_change_started_automatic_restart_cancels_silently() {
    cancel_started_automatic_restart(false);
}

#[test]
fn address_change_rescheduled_started_automatic_restart_cancels_silently() {
    cancel_started_automatic_restart(true);
}

#[test]
fn disconnect_after_success_preserves_connected_then_local_with_capacity_one() {
    let a = key(104);
    let b = key(105);
    let ap = free_port();
    let bp = free_port();
    let (mut p, mut pe) = pump(&a, ap, 1);
    let (mut q, mut qe) = pump(&b, bp, 16);
    let probe = Probe::new(ap, sources(1, 1));
    let _remote_probe = Probe::new(bp, sources(9, 9));
    let remote = address(&b, bp);
    assert!(pe.try_connect(remote.clone()));
    let until = Instant::now() + Duration::from_secs(3);
    let mut confirmed = false;
    while Instant::now() < until {
        drive(&mut p, 2);
        drive(&mut q, 2);
        confirmed |= drain(&mut qe)
            .iter()
            .any(|e| matches!(e, RingEvent::Connected { .. }));
        if confirmed {
            break;
        }
    }
    assert!(
        confirmed,
        "handshake must succeed before processing Disconnect"
    );
    assert!(pe.try_disconnect(remote.connection_key()));
    drive(&mut p, 5); // Connected occupies the sole slot; Local waits behind it.
    assert!(
        matches!(pe.try_recv(), Some(RingEvent::Connected { address, .. }) if address == remote)
    );
    drive(&mut p, 5);
    assert!(matches!(pe.try_recv(), Some(RingEvent::Disconnected {
        peer, reason: DisconnectReason::Local
    }) if peer == remote.connection_key()));
    probe.set(sources(2, 1));
    drive(&mut p, 5);
    assert!(drain(&mut pe).is_empty());
}

#[test]
fn disconnect_does_not_withdraw_committed_invalid_failure_under_backpressure() {
    let mut s = Server::new(1);
    let fill = packet(&mut s.old, &s.client, 1, b"before failure");
    s.send(&fill);
    let invalid = address(&s.key, s.raw.local_addr().unwrap().port());
    assert!(s.app.try_connect(invalid.clone()));
    drive(&mut s.pump, 5); // Failure is committed pump-side behind Message.
    assert!(s.app.try_disconnect(invalid.connection_key()));
    drive(&mut s.pump, 5);
    assert!(matches!(s.app.try_recv(), Some(RingEvent::Message { .. })));
    drive(&mut s.pump, 5);
    assert!(matches!(s.app.try_recv(), Some(RingEvent::ConnectFailed {
        address, reason: ConnectFailure::InvalidAddress
    }) if address == invalid));
    drive(&mut s.pump, 5);
    assert!(drain(&mut s.app).is_empty());
}

fn resource_stalled_restart_expiry(construct_before_expiry: bool) {
    let port = free_port();
    let probe = Probe::new(port, sources(1, 1));
    let budget = crate::receive_memory::ReceiveMemoryBudget::new(128 << 20);
    let pair = pump_with_budget(&key(41), port, 1, Some(budget.clone()));
    let mut s = Server::with_pump(1, key(19), port, pair);
    let started = monotonic_clock_ns();
    let clock = RefreshClock::new(port, started);
    let remote = address(&s.client, s.raw.local_addr().unwrap().port());
    let fill = packet(&mut s.old, &s.client, 1, b"before stalled reset");
    s.send(&fill);
    probe.set(sources(2, 1));
    s.pump.run_for(Duration::ZERO); // Retire first, then pin all process resources.
    assert_eq!(budget.used(), 0);
    let mut blocked = Some(budget.reserve(budget.limit()).unwrap());
    let mut buf = [0; 10000];
    while s.raw.recv_from(&mut buf).is_ok() {}
    drive(&mut s.pump, 3);
    assert!(
        s.raw.recv_from(&mut buf).is_err(),
        "resource-stalled handshake constructed"
    );
    assert!(
        s.pump.next_wakeup().unwrap() > Instant::now(),
        "stalled wait busy-spins"
    );
    clock.set(started + 29_000_000_000);
    probe.set(sources(3, 1));
    s.pump.run_for(Duration::ZERO); // Repeated change must not reset original start.
    drive(&mut s.pump, 3);
    if construct_before_expiry {
        drop(blocked.take());
        // The fake refresh clock stays at +29 s throughout this bounded I/O wait:
        // only one protocol second remains, and construction cannot reset it.
        let until = Instant::now() + Duration::from_secs(1);
        let mut saw_hello = false;
        while !saw_hello && Instant::now() < until {
            drive(&mut s.pump, 3);
            while let Ok((n, _)) = s.raw.recv_from(&mut buf) {
                saw_hello |= n > 6 && load_u48(&buf[..6]) == MAGIC;
            }
        }
        assert!(
            saw_hello,
            "released resources must allow the delayed handshake"
        );
        probe.set(sources(4, 1));
        s.pump.run_for(Duration::ZERO); // Started and rescheduled: still the same deadline.
    }
    clock.set(started + 30_000_000_000);
    s.pump.run_for(Duration::ZERO); // Expired/zero service still admits no work.
    drive(&mut s.pump, 3); // Genuine failure commits behind pending NetworkChanged.
    assert!(s.app.try_disconnect(remote.connection_key()));
    drive(&mut s.pump, 3); // Cancellation must not withdraw the committed timeout.
    assert!(matches!(s.app.try_recv(), Some(RingEvent::Message { .. })));
    drive(&mut s.pump, 3);
    assert!(matches!(
        s.app.try_recv(),
        Some(RingEvent::Disconnected {
            reason: DisconnectReason::NetworkChanged,
            ..
        })
    ));
    drive(&mut s.pump, 3);
    assert!(matches!(s.app.try_recv(), Some(RingEvent::ConnectFailed {
        address, reason: ConnectFailure::TimedOut
    }) if address == remote));
    drop(blocked);
    for n in 4..7 {
        probe.set(sources(n, 1));
        drive(&mut s.pump, 3);
        assert!(drain(&mut s.app).is_empty());
        assert!(
            s.raw.recv_from(&mut buf).is_err(),
            "expired schedule resurrected"
        );
    }
}

#[test]
fn address_change_resource_stalled_schedule_expires_once_without_construction() {
    resource_stalled_restart_expiry(false);
}

#[test]
fn address_change_resource_delayed_construction_keeps_original_total_deadline() {
    resource_stalled_restart_expiry(true);
}

// Restart construction is one cooperative unit and may consume a whole 5 ms
// service budget under load. Wait for the flight, not a single service call.
// This does not advance the injected refresh clock or the 30 s logical deadline.
fn restart_client_hello(s: &mut Server) -> (Vec<u8>, SocketAddr) {
    let until = Instant::now() + Duration::from_secs(1);
    let mut buf = [0; 10000];
    while Instant::now() < until {
        drive(&mut s.pump, 5);
        while let Ok((n, from)) = s.raw.recv_from(&mut buf) {
            if n > 6 && load_u48(&buf[..6]) == MAGIC {
                return (buf[..n].to_vec(), from);
            }
        }
    }
    panic!("automatic restart did not start");
}

// Expiry sees one nanosecond before the deadline at the start of the tick; the
// confirmation is processed later in that same receive round at deadline + `offset_from_deadline`.
fn simultaneous_restart_confirmation_at(offset_from_deadline: i64) -> Vec<RingEvent> {
    let port = free_port();
    let probe = Probe::new(port, sources(1, 1));
    // The pump answers a simultaneous hello only from a lower peer key.
    let client = (1..=255)
        .map(key)
        .find(|k| k.public < key(41).public)
        .unwrap();
    let mut s = Server::at_port(16, client, port);
    let started = monotonic_clock_ns();
    let deadline = started + 30_000_000_000;
    let clock = RefreshClock::new(port, started);
    probe.set(sources(2, 1));
    s.pump.run_for(Duration::ZERO);
    assert!(matches!(
        &drain(&mut s.app)[..],
        [RingEvent::Disconnected {
            reason: DisconnectReason::NetworkChanged,
            ..
        }]
    ));
    restart_client_hello(&mut s);
    // The peer restarts at the same time: its hello makes the pump adopt it.
    let (h, peer_hello) = hello_for(&s.client, &s.key);
    s.raw.send_to(&peer_hello, s.addr).unwrap();
    let flight = response(&s.raw, &mut s.pump);
    let (mut fresh, hash) = finish(h, &flight);
    assert!(drain(&mut s.app).is_empty());
    clock.set(deadline - 1);
    REFRESH_RECEIVE_CLOCKS.with(|clocks| {
        clocks
            .borrow_mut()
            .insert(port, deadline.saturating_add_signed(offset_from_deadline))
    });
    let confirm = packet(&mut fresh, &s.client, 0, b"");
    s.raw.send_to(&confirm, s.addr).unwrap();
    let mut events = Vec::new();
    for _ in 0..3 {
        drive(&mut s.pump, 5);
        events.extend(drain(&mut s.app));
    }
    REFRESH_RECEIVE_CLOCKS.with(|clocks| clocks.borrow_mut().remove(&port));
    if offset_from_deadline < 0 {
        assert!(
            matches!(&events[..], [RingEvent::Connected { handshake_hash, .. }] if *handshake_hash == hash),
            "confirmation before the deadline must connect: {}",
            names(&events)
        );
    }
    events
}

fn names(events: &[RingEvent]) -> String {
    let name = |e: &RingEvent| match e {
        RingEvent::Connected { .. } => "Connected",
        RingEvent::ConnectFailed { .. } => "ConnectFailed",
        RingEvent::Disconnected { .. } => "Disconnected",
        RingEvent::Message { .. } => "Message",
    };
    format!("{:?}", events.iter().map(name).collect::<Vec<_>>())
}

#[test]
fn address_change_simultaneous_restart_confirmation_respects_total_deadline() {
    simultaneous_restart_confirmation_at(-1);
    let mut wrong = Vec::new();
    for offset in [0, 1] {
        let events = simultaneous_restart_confirmation_at(offset);
        if !matches!(
            &events[..],
            [RingEvent::ConnectFailed {
                reason: ConnectFailure::TimedOut,
                ..
            }]
        ) {
            wrong.push(format!("deadline{offset:+}ns: {}", names(&events)));
        }
    }
    assert!(
        wrong.is_empty(),
        "confirmations at or after the deadline must time out, not connect: {wrong:?}"
    );
}

// Normal (not simultaneous) restart completed as client: expiry sees one nanosecond
// before the deadline at the start of the tick; the peer's ServerHello is processed
// later in that same receive round at deadline + `offset_from_deadline`.
fn client_restart_server_hello_at(offset_from_deadline: i64) -> Vec<RingEvent> {
    let port = free_port();
    let probe = Probe::new(port, sources(1, 1));
    let mut s = Server::at_port(16, key(19), port);
    let started = monotonic_clock_ns();
    let deadline = started + 30_000_000_000;
    let clock = RefreshClock::new(port, started);
    probe.set(sources(2, 1));
    s.pump.run_for(Duration::ZERO);
    assert!(matches!(
        &drain(&mut s.app)[..],
        [RingEvent::Disconnected {
            reason: DisconnectReason::NetworkChanged,
            ..
        }]
    ));
    let (client_hello, pump_addr) = restart_client_hello(&mut s);
    // The peer answers the pump's restart hello as server; it sends no hello of its own.
    let mut h = responder(&client_hello, &s.client);
    let mut reply = [0; 1024];
    store_u48(
        &mut reply[..6],
        0xffff_ffff_0000 | (load_u16(&s.client.public[..2]) << 1) as u64,
    );
    let n = h
        .write_message(&APP.to_le_bytes(), &mut reply[6..])
        .unwrap();
    let hash = get_handshake_hash(&h);
    assert!(drain(&mut s.app).is_empty());
    clock.set(deadline - 1);
    REFRESH_RECEIVE_CLOCKS.with(|clocks| {
        clocks
            .borrow_mut()
            .insert(port, deadline.saturating_add_signed(offset_from_deadline))
    });
    s.raw.send_to(&reply[..6 + n], pump_addr).unwrap();
    let mut events = Vec::new();
    for _ in 0..3 {
        drive(&mut s.pump, 5);
        events.extend(drain(&mut s.app));
    }
    REFRESH_RECEIVE_CLOCKS.with(|clocks| clocks.borrow_mut().remove(&port));
    if offset_from_deadline < 0 {
        assert!(
            matches!(&events[..], [RingEvent::Connected { handshake_hash, .. }] if *handshake_hash == hash),
            "ServerHello before the deadline must connect: {}",
            names(&events)
        );
    }
    events
}

#[test]
fn address_change_client_restart_server_hello_respects_total_deadline() {
    client_restart_server_hello_at(-1);
    let mut wrong = Vec::new();
    for offset in [0, 1] {
        let events = client_restart_server_hello_at(offset);
        if !matches!(
            &events[..],
            [RingEvent::ConnectFailed {
                reason: ConnectFailure::TimedOut,
                ..
            }]
        ) {
            wrong.push(format!("deadline{offset:+}ns: {}", names(&events)));
        }
    }
    assert!(
        wrong.is_empty(),
        "ServerHellos at or after the deadline must time out, not connect: {wrong:?}"
    );
}

#[test]
fn address_change_reference_restart_expires_without_native_lifecycle_ownership() {
    let (c, _budget, _, _) = live_tracking();
    let peer = c.address().connection_key();
    let mut map = HashMap::from([(peer, c)]);
    let mut rings = RingState::default(); // Reference mode never owns native peer events.
    let mut refresh = LocalAddressRefresh::default();
    let scheduled = 100_000_000_000;
    assert!(!refresh.observe_at(sources(1, 1), &mut map, &mut rings, scheduled));
    assert!(refresh.observe_at(sources(2, 1), &mut map, &mut rings, scheduled));
    assert_eq!(
        refresh.waiting[&peer].2, scheduled,
        "live peers start at schedule time"
    );
    assert!(refresh.observe_at(
        sources(3, 1),
        &mut map,
        &mut rings,
        scheduled + 29_000_000_000
    ));
    assert_eq!(
        refresh.waiting[&peer].2, scheduled,
        "repeat changes must not extend it"
    );
    refresh.expire(scheduled + 30_000_000_000, &mut map, &mut rings);
    assert!(refresh.waiting.is_empty());
    assert!(refresh.retrying.is_empty());
    assert!(rings.connects.is_empty());
    assert!(rings.pending.is_empty());
}

#[test]
fn address_change_waiting_restart_refuses_competing_inbound_core_when_resources_free() {
    let port = free_port();
    let probe = Probe::new(port, sources(1, 1));
    let budget = crate::receive_memory::ReceiveMemoryBudget::new(128 << 20);
    let pair = pump_with_budget(&key(41), port, 16, Some(budget.clone()));
    let mut s = Server::with_pump(16, key(19), port, pair);
    let started = monotonic_clock_ns();
    let clock = RefreshClock::new(port, started);
    let remote = address(&s.client, s.raw.local_addr().unwrap().port());
    probe.set(sources(2, 1));
    s.pump.run_for(Duration::ZERO);
    assert!(matches!(
        s.app.try_recv(),
        Some(RingEvent::Disconnected {
            reason: DisconnectReason::NetworkChanged,
            ..
        })
    ));
    assert_eq!(budget.used(), 0);
    let blocked = budget.reserve(budget.limit()).unwrap();
    // The scheduled constructor fails first; free resources just before the
    // receive batch so an incoming hello could otherwise create the same key.
    REFRESH_RELEASES.with(|releases| {
        assert!(releases.borrow_mut().insert(port, blocked).is_none());
    });
    let (_h, incoming) = hello_for(&s.client, &s.key);
    s.raw.send_to(&incoming, s.addr).unwrap();
    let mut buf = [0; 10000];
    let mut saw_outgoing = false;
    let until = Instant::now() + Duration::from_secs(1);
    while !saw_outgoing && Instant::now() < until {
        drive(&mut s.pump, 5);
        while let Ok((n, _)) = s.raw.recv_from(&mut buf) {
            assert_ne!(n, 62, "waiting peer admitted a competing incoming core");
            saw_outgoing |= n > 6 && load_u48(&buf[..6]) == MAGIC;
        }
    }
    assert!(REFRESH_RELEASES.with(|releases| !releases.borrow().contains_key(&port)));
    assert!(
        saw_outgoing,
        "scheduled outgoing attempt did not construct after release"
    );
    assert!(drain(&mut s.app).is_empty());
    clock.set(started + 30_000_000_000);
    drive(&mut s.pump, 3);
    assert!(matches!(s.app.try_recv(), Some(RingEvent::ConnectFailed {
        address, reason: ConnectFailure::TimedOut
    }) if address == remote));
    assert!(drain(&mut s.app).is_empty());
}

#[test]
fn local_service_public_startup_no_congestion_progress_resumes() {
    let port = free_port();
    let p = new_pump_with_options(
        vec![key(41)], port, None, (1_000_000, 8 << 20, 8 << 20), 1 << 20,
        NetworkThreadOptions {
            bind_ip: Some(Ipv6Addr::LOCALHOST.into()),
            ..Default::default()
        },
    );
    let mut s = Server::with_pump(16, key(19), port, p);
    let peer = address(&s.client, s.raw.local_addr().unwrap().port()).connection_key();
    let mut input = [0; 10000];
    let mut plain = [0; 10000];
    let mut output = [0; 10000];
    let mut ack_nonce = crate::sequence::ACK_SPACE;
    let mut seeded = false;
    // Controlled authenticated peer: first ACK seeds real RTT. Later ACK delay
    // deliberately exceeds raw latency, suppressing further delay samples while
    // preserving real positive DATA receipts. This isolates the no-congestion
    // functional branch; it is not realistic-network/performance evidence.
    let mut acknowledge = |s: &mut Server| {
        while let Ok((n, _)) = s.raw.recv_from(&mut input) {
            if n < 512 { continue; }
            let wire = load_u32(&input[2..6]);
            let seq = (wire & 0x7fff_ffff) as u64;
            s.old.open(seq, wire >> 31, &input[..6], &input[6..n], &mut plain,
                monotonic_clock_ns()).unwrap();
            let ack = crate::ack::BitmapAck {
                highest: seq, receipt_base: seq, sample_seq: seq,
                sample_udp_payload_bytes: n as u16,
                delay_us: if seeded { u32::MAX } else { 0 },
                ce_count: 0, bitmap: [0; 15],
            }.encode();
            let mut cipher = Some(s.old.clone());
            let len = seal_connected_packet(&mut cipher, load_u16(&s.client.public[..2]) << 1,
                ack_nonce, &ack, &mut output, monotonic_clock_ns()).unwrap();
            s.old = cipher.unwrap();
            ack_nonce += 1;
            s.raw.send_to(&output[..len], s.addr).unwrap();
            seeded = true;
        }
    };
    let mut snapshot = |s: &mut Server| {
        s.app.request_protocol_stats();
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            // Give TX a real quantum, rather than repeatedly spending the
            // entire call on the stats control lane before a probe can emit.
            s.pump.run_for(Duration::from_millis(1));
            acknowledge(s);
            if let Some(st) = s.app.try_protocol_stats() {
                break st.connection_stats.into_iter().find(|(k, _)| *k == peer).unwrap().1;
            }
            assert!(Instant::now() < until, "stats owner stalled");
        }
    };
    let mut latest = snapshot(&mut s);
    let until = Instant::now() + Duration::from_secs(2);
    while latest.startup_rtt_ns == 0 {
        latest = snapshot(&mut s);
        assert!(Instant::now() < until, "first authenticated ACK did not seed startup");
    }
    assert!(s.app.try_send(peer, 0, Dscp::BestEffort, &mut vec![7; 512_000]));
    for _ in 0..10 {
        latest = snapshot(&mut s);
        std::thread::sleep(Duration::from_millis(8));
    }
    let limited = snapshot(&mut s);
    assert!(limited.cc_local_service_paused_ns > 0, "no eligible pacing time forfeited: {limited:?}");
    let until = Instant::now() + Duration::from_secs(2);
    while latest.startup_active_time_ns <= limited.startup_active_time_ns {
        latest = snapshot(&mut s);
        assert!(Instant::now() < until, "serviced ACKs did not resume startup: {latest:?}");
    }
    for st in [limited, latest] {
        assert_eq!(st.event_repair.accepted_ce, 0, "controlled CE-free peer");
        assert_eq!(st.event_repair.accepted_early, 0, "controlled gap-free peer");
        assert_eq!(st.event_repair.accepted_timeout, 0, "controlled peer timeout");
    }
    assert!(latest.packets_sent > limited.packets_sent);
    assert!(latest.cc_local_service_paused_ns >= limited.cc_local_service_paused_ns);
    eprintln!("LOCAL_SERVICE_NO_CUT limited={limited:?} resumed={latest:?}");
}

#[path = "idle_two_peer_tests.rs"]
mod idle_two_peer_tests;

// Expensive real-time diagnostic, explicitly run when changing idle recovery.
// Seed only the established/steady state; all subsequent sends, losses, ACKs,
// outage decisions and TU changes go through Pump and actual loopback UDP.
#[test]
#[ignore = "real-time loopback RTT matrix; run explicitly"]
fn idle_blackhole_full_pump_delayed_ack_matrix() {
    for rtt_ms in [500u64, 2000, 4000] {
      for blackhole in [false, true] {
        let mut s = Server::new(16);
        let port = s.addr.port();
        let peer = address(&s.client, s.raw.local_addr().unwrap().port()).connection_key();
        TU_ACK_RECEIVE_HOOKS.with(|hooks| hooks.borrow_mut().insert(port, Box::new(
            move |connections, _, _| {
                let c = connections.get_mut(&peer).unwrap();
                let ConnectionState::Connected(state) = &mut c.connection_state else { panic!() };
                let now = monotonic_clock_ns();
                state.current_tu = 1452;
                state.recovery = crate::mtu_recovery::Recovery::new_connection(now, 1452);
                state.recovery.startup_cancel();
                state.tu_assessment_settled = true;
                state.tu_probe_sequence_number = u64::MAX;
                state.deferred_tu = None;
                state.RTT_mean = (rtt_ms * 10) as u16;
                for seq in 0..64 {
                    let sent = now - (64 - seq) * 5_000_000_000;
                    let size = state.recovery.probe_size(1452);
                    state.recovery.sent(seq, size, sent, false, true);
                    state.recovery.scheduled_probe_sent(sent, size, true);
                    state.recovery.acknowledged(seq, sent + rtt_ms * 1_000_000, 1452);
                    state.loss_timer.observe(rtt_ms * 1_000_000);
                }
                state.recovery.scheduled_probe_sent(now, 512, true);
                state.last_sent_data_packet = now;
                state.last_ack_received_time = now;
                state.outage.pending_since_ns = None;
                state.send_sequence_number = 1000;
                state.packets_waiting_ack_tail = 1000;
                state.active_send_frontier = 1000;
                state.application_send_frontier = 1000;
                state.packets_waiting_ack_field.fill(0);
                state.packets_in_flight = 0;
            }
        )));
        drive(&mut s.pump, 1);
        // Discard handshake-era output before starting the delayed wire.
        let mut input = [0; 10000];
        while s.raw.recv_from(&mut input).is_ok() {}
        let mut plain = [0; 10000];
        let mut output = [0; 10000];
        let mut ack_nonce = crate::sequence::ACK_SPACE;
        let mut pending = VecDeque::new();
        let start = Instant::now();
        let mut first_failed = None;
        let mut first_outage = None;
        let mut downshift = None;
        let mut probes = 0;
        let mut final_state = (1452, false);
        while start.elapsed() < Duration::from_secs(if blackhole { 40 } else { 16 }) {
            s.pump.run_for(Duration::from_millis(1));
            while let Ok((n, _)) = s.raw.recv_from(&mut input) {
                if n < 512 { continue; }
                let wire = load_u32(&input[2..6]);
                let seq = (wire & 0x7fff_ffff) as u64;
                s.old.open(seq, wire >> 31, &input[..6], &input[6..n], &mut plain,
                    monotonic_clock_ns()).unwrap();
                probes += 1;
                if blackhole && n > 512 {
                    first_failed.get_or_insert(start.elapsed());
                    continue;
                }
                let ack = crate::ack::BitmapAck {
                    highest: seq, receipt_base: seq, sample_seq: seq,
                    sample_udp_payload_bytes: n as u16, delay_us: 0,
                    ce_count: 0, bitmap: [0; 15],
                }.encode();
                let mut cipher = Some(s.old.clone());
                let len = seal_connected_packet(&mut cipher, load_u16(&s.client.public[..2]) << 1,
                    ack_nonce, &ack, &mut output, monotonic_clock_ns()).unwrap();
                s.old = cipher.unwrap();
                ack_nonce += 1;
                pending.push_back((Instant::now() + Duration::from_millis(rtt_ms), output[..len].to_vec()));
            }
            while pending.front().is_some_and(|(due, _)| *due <= Instant::now()) {
                let (_, ack) = pending.pop_front().unwrap();
                s.raw.send_to(&ack, s.addr).unwrap();
            }
            let snapshot = std::rc::Rc::new(std::cell::Cell::new(None));
            let observed = snapshot.clone();
            TU_ACK_RECEIVE_HOOKS.with(|hooks| hooks.borrow_mut().insert(port, Box::new(
                move |connections, _, _| {
                    let ConnectionState::Connected(state) = &connections[&peer].connection_state else { panic!() };
                    observed.set(Some((state.current_tu, state.outage.since_ns.is_some())));
                }
            )));
            drive(&mut s.pump, 1);
            if let Some((tu, outage)) = snapshot.get() {
                final_state = (tu, outage);
                if outage { first_outage.get_or_insert(start.elapsed()); }
                if tu == 512 {
                    downshift.get_or_insert(start.elapsed());
                    if start.elapsed() >= downshift.unwrap() + Duration::from_millis(rtt_ms + 100)
                        && !outage { break; }
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        eprintln!("IDLE_FULL_PUMP RTT={rtt_ms}ms blackhole={blackhole} probes={probes} first_failed={first_failed:?} outage={first_outage:?} downshift={downshift:?} final={final_state:?}");
        if blackhole {
            assert!(first_failed.is_some());
            assert!(first_outage.is_some() || downshift.is_some(), "no native recovery action");
            if rtt_ms <= 2000 {
                assert!(downshift.is_some(), "TU recovery stalled at RTT {rtt_ms} ms");
            }
            // At 4 s this raw-ACK peer is diagnostic, not a recovery pass:
            // it lacks native peer ACK batching/variance and can miss the
            // bounded evidence window. The two-native-peer test covers liveness.
        } else {
            assert_eq!(final_state.0, 1452);
        }
      }
    }
}
