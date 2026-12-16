//! ACK-only datagrams are exempt from the pool window: with two connections of one pump
//! receiving data at once, no ACK is held past its due time (decision of 2026-12-16, which
//! removed the ACK spreading of 60395f2). Before, each ACK of a pooled pump waited for a
//! 100 ms grid slot (ACK delay ~90-100 ms) and the uploads crawled.
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::time::{Duration, Instant};

static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn pump(port: u16) -> LockfreeEndpoint {
    let (mut pump, ep) =
        new_pump_with_options(port, None, (1_000_000, 256 << 20, 256 << 20), 64 << 20, NetworkThreadOptions::default());
    std::thread::spawn(move || {
        while !STOP.load(std::sync::atomic::Ordering::Acquire) {
            pump.run_for(Duration::from_millis(50));
        }
    });
    ep
}

fn free_port() -> u16 {
    std::net::UdpSocket::bind("[::1]:0").unwrap().local_addr().unwrap().port()
}

fn send(ep: &mut LockfreeEndpoint, peer: ConnectionKey, mut m: Vec<u8>) {
    let d = Instant::now() + Duration::from_secs(30);
    while !ep.try_send(peer, 0, Dscp::BestEffort, &mut m) {
        assert!(Instant::now() < d, "send queue stuck");
        std::thread::yield_now();
    }
}

#[test]
fn two_receiving_connections_acks_not_delayed() {
    const N: usize = 4_000_000;
    let sport = free_port();
    let mut srv = pump(sport);
    let identity = new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap();
    assert!(srv.try_listen(&identity));
    let addr = STPAddress::from(std::net::Ipv6Addr::LOCALHOST, sport, &identity);
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut clients: Vec<(LockfreeEndpoint, ConnectionKey)> = (0..2)
        .map(|_| {
            let mut ep = pump(free_port());
            let key = new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap();
            assert!(ep.try_connect(&key, addr.clone()));
            let peer = loop {
                assert!(Instant::now() < deadline, "no connect");
                match ep.try_recv() {
                    Some(Event::Connected { peer, .. }) => break peer,
                    Some(_) => {}
                    None => std::thread::sleep(Duration::from_millis(1)),
                }
            };
            (ep, peer)
        })
        .collect();
    let t0 = Instant::now();
    for (ep, peer) in clients.iter_mut() {
        send(ep, *peer, vec![0x47; N]);
    }
    let mut got = 0;
    while got < 2 {
        assert!(Instant::now() < deadline, "uploads not done: {got}/2 after {:?}", t0.elapsed());
        match srv.try_recv() {
            Some(Event::Message { data, .. }) => {
                assert_eq!(data.len(), N);
                got += 1;
            }
            Some(_) => {}
            None => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    let secs = t0.elapsed().as_secs_f64();
    srv.request_protocol_stats();
    let pull = loop {
        if let Some(p) = srv.try_protocol_stats() {
            break p;
        }
        assert!(Instant::now() < deadline, "no stats");
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(pull.connection_stats.len(), 2);
    for (_, s) in pull.connection_stats.iter() {
        // ACK spreading allowed one ACK-only datagram per connection per 50 ms at most
        // (gap/2 spacing on a 100 ms grid). Without it ACKs follow the receiver's own policy.
        assert!(
            s.ack_packets_sent as f64 > 20.0 * secs + 5.0,
            "{} ACKs in {secs:.2} s: spaced like the removed 100 ms grid",
            s.ack_packets_sent
        );
        // The ACK delay field is the sample's age when its ACK left: the receiver's ACK policy
        // (at most 10 ms) plus pump service latency, never a pool-window grid slot. Unoptimized
        // builds decrypt slowly enough to stretch service latency, hence the looser bound.
        let bound = if cfg!(debug_assertions) { 250_000 } else { 50_000 };
        assert!(s.ack_delay_us_max < bound, "ACK held {} us (uploads took {secs:.2} s)", s.ack_delay_us_max);
    }
    assert!(secs < 20.0, "two 4 MB uploads took {secs:.2} s");
    STOP.store(true, std::sync::atomic::Ordering::Release);
}
