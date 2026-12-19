// Rust side of the Brevis listen interop (stp_brevis/transport_stp/bench/api_rust_interop.lbc).
// Build: cargo build --release in this directory (Cargo path dependency on ../../../../stp_rust).
//   brevis_peer s MYPORT COUNT        echo COUNT messages back, print PASS
//   brevis_peer c MYPORT PEERPORT SIZES   connect to [::1]:PEERPORT, send, check echoes
// Noise IK identities only (STP has no plaintext mode).
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

fn key(base: u8) -> IdentityKeyPair {
    let mut private = [0u8; 32];
    for i in 0..32 { private[i] = (i as u8).wrapping_add(base); }
    let public = curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(private).to_bytes();
    let magic1 = CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b;
    IdentityKeyPair { magic1, private: private.to_vec(), public: public.to_vec(), pq: None }
}
fn pattern(i: usize, n: usize) -> Vec<u8> { (0..n).map(|j| ((j * 31 + i * 7 + (j >> 11)) & 255) as u8).collect() }
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let server = a[1] == "s";
    let me = key(if server { 101 } else { 1 });
    let opts = NetworkThreadOptions::default();
    let (mut pump, mut ep) = new_pump_with_options(a[2].parse().unwrap(), None, (1_000_000, 128 << 20, 128 << 20), 40 << 20, opts);
    if server { assert!(ep.try_listen(&me)); }
    std::thread::spawn(move || loop { pump.run_for(Duration::from_millis(20)); });
    let deadline = Instant::now() + Duration::from_secs(120);
    if server {
        let count: usize = a[3].parse().unwrap();
        let mut n = 0; let mut last: Vec<u8> = Vec::new();
        while n < count {
            assert!(Instant::now() < deadline, "FAIL timeout after {n}");
            while let Some(ev) = ep.try_recv() {
                match ev {
                    Event::Connected { address, .. } => println!("connected from port {}", address.port),
                    Event::Message { peer, mut data } => {
                        // A client resend (or a startup-retained plain resend) of the last message is
                        // echoed again but not counted.
                        if data == last { println!("echo again {} bytes", data.len()); } else { n += 1; last = data.clone(); println!("echo {} bytes", data.len()); } while !ep.try_send(peer, 0, Dscp::BestEffort, &mut data) { std::thread::sleep(Duration::from_millis(1)); } }
                    _ => {}
                }
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        std::thread::sleep(Duration::from_secs(40));
        println!("PASS {count} messages");
        return;
    }
    let address = STPAddress::from(Ipv6Addr::LOCALHOST, a[3].parse().unwrap(), &key(101));
    let peer = address.connection_key();
    assert!(ep.try_connect(&me, address));
    let sizes: Vec<usize> = a[4].split(',').map(|s| s.parse().unwrap()).collect();
    let mut connected = false;
    while !connected {
        assert!(Instant::now() < deadline, "FAIL connect timeout");
        while let Some(ev) = ep.try_recv() { match ev { Event::Connected { .. } => connected = true, Event::ConnectFailed { reason, .. } => panic!("FAIL connect failed {reason:?}"), _ => {} } }
        std::thread::sleep(Duration::from_micros(200));
    }
    println!("connected");
    for (i, &n) in sizes.iter().enumerate() {
        let want = pattern(i, n);
        let mut m = want.clone();
        while !ep.try_send(peer, 0, Dscp::BestEffort, &mut m) { std::thread::sleep(Duration::from_millis(1)); }
        // Application-level resend (as stp_c tests/stp_pq interop RESEND_SECS): a single-datagram
        // message lost after startup is lost for good (PROTOCOL.md rule (b), send once).
        let mut sent_at = Instant::now();
        loop {
            assert!(Instant::now() < deadline, "FAIL echo timeout");
            if sent_at.elapsed() > Duration::from_secs(5) { let mut m = want.clone(); if ep.try_send(peer, 0, Dscp::BestEffort, &mut m) { println!("resend {i}"); sent_at = Instant::now(); } }
            if let Some(ev) = ep.try_recv() { if let Event::Message { data, .. } = ev {
                // A startup-retained single-datagram resend may deliver an earlier echo twice
                // (PROTOCOL.md "Startup retention": kind 1 carries no identity).
                if data != want && (0..i).any(|j| data == pattern(j, sizes[j])) { println!("echo duplicate of an earlier message ({} bytes)", data.len()); continue; }
                assert!(data == want, "FAIL echo mismatch {i}: got {} bytes, want {}", data.len(), want.len()); println!("echo {i} ok {n} bytes"); break; } } else { std::thread::sleep(Duration::from_micros(200)); }
        }
    }
    println!("PASS {} messages", sizes.len());
}
