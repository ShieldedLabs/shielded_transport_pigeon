// Rust side of the Brevis listen interop (stp_brevis/transport_stp/bench/api_rust_interop.lbc).
// Build: cargo build --release in this directory (Cargo path dependency on ../../../../stp_rust).
//   brevis_peer s MYPORT COUNT        echo COUNT messages back, print PASS
//   brevis_peer c MYPORT PEERPORT SIZES   connect to [::1]:PEERPORT, send, check echoes
//   brevis_peer c MYPORT ADDRESS SIZES    connect to ADDRESS ([ip]:port:magic1:key, unpadded
//                                         base64url; a pqIK3 address connects with pqIK3)
// The client prints `echo I ok N bytes MS ms (R resends)` (time from the first send to the echo).
// STP_PQ=1 makes the server listen
// with a pqIK3 identity (fixed seed) and print `keyhex HEX`; PQ peers offer only the Brevis
// Cursus application id. PEER_LINGER=SECONDS: how long the server serves after its last echo
// (default 40). RESEND_SECS=S: resend a message not echoed S s (+1 s per MB) after its last send
// (off by default; each resend is printed).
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
    let target = if !server && a[3].starts_with('[') { Some(STPAddress::parse(&a[3]).expect("address")) } else { None };
    let pq = if server { std::env::var("STP_PQ").is_ok() } else { target.as_ref().is_some_and(|t| t.magic1 == CONNECT_MAGIC1_PQ3) };
    let me = if pq { new_keypair_from_connect_magic1_with_seed(CONNECT_MAGIC1_PQ3, [if server { 101 } else { 1 }; 32]).unwrap() } else { key(if server { 101 } else { 1 }) };
    let mut opts = NetworkThreadOptions::default();
    if pq { opts.application_protocols = vec![0xD664_7F91_5C39_4A7C]; }
    let (mut pump, mut ep) = new_pump_with_options(a[2].parse().unwrap(), None, (1_000_000, 128 << 20, 128 << 20), 40 << 20, opts);
    if server {
        assert!(ep.try_listen(&me));
        if pq { let k = STPAddress::from(Ipv6Addr::LOCALHOST, 0, &me).key; println!("keyhex {}", k.iter().map(|b| format!("{b:02x}")).collect::<String>()); }
    }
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
        std::thread::sleep(Duration::from_secs(std::env::var("PEER_LINGER").ok().and_then(|v| v.parse().ok()).unwrap_or(40)));
        println!("PASS {count} messages");
        return;
    }
    let address = target.unwrap_or_else(|| STPAddress::from(Ipv6Addr::LOCALHOST, a[3].parse().unwrap(), &key(101)));
    let peer = address.connection_key();
    assert!(ep.try_connect(&me, address.clone()));
    let sizes: Vec<usize> = a[4].split(',').map(|s| s.parse().unwrap()).collect();
    let mut connected = false; let mut retries = 0;
    while !connected {
        assert!(Instant::now() < deadline, "FAIL connect timeout");
        while let Some(ev) = ep.try_recv() { match ev { Event::Connected { .. } => connected = true, Event::ConnectFailed { reason, .. } => {
            // A lost KeyFetch (pqIK3) is the application's to retry, as hs_interop does.
            retries += 1; assert!(pq && retries <= 5, "FAIL connect failed {reason:?}");
            println!("connect failed: {reason:?}, retry {retries}"); assert!(ep.try_connect(&me, address.clone())); } _ => {} } }
        std::thread::sleep(Duration::from_micros(200));
    }
    println!("connected");
    let resend_secs: Option<f64> = std::env::var("RESEND_SECS").ok().and_then(|v| v.parse().ok());
    for (i, &n) in sizes.iter().enumerate() {
        let want = pattern(i, n);
        let mut m = want.clone();
        while !ep.try_send(peer, 0, Dscp::BestEffort, &mut m) { std::thread::sleep(Duration::from_millis(1)); }
        // Optional application-level resend (as stp_c tests/stp_pq rust_pq_peer RESEND_SECS): a
        // single-datagram message lost after startup is lost for good (PROTOCOL.md rule (b), send
        // once). Off unless RESEND_SECS is set; the wait is RESEND_SECS plus 1 s per MB. The echo
        // time is always measured from the first send, and every resend is printed and counted.
        let first_at = Instant::now(); let mut sent_at = first_at; let mut resends = 0u64;
        loop {
            assert!(Instant::now() < deadline, "FAIL echo timeout");
            if let Some(r) = resend_secs { if sent_at.elapsed() > Duration::from_secs_f64(r) + Duration::from_micros(n as u64) { let mut m = want.clone(); if ep.try_send(peer, 0, Dscp::BestEffort, &mut m) { resends += 1; println!("resend {i} ({resends}) after {} ms", first_at.elapsed().as_millis()); sent_at = Instant::now(); } } }
            if let Some(ev) = ep.try_recv() { if let Event::Message { data, .. } = ev {
                // A startup-retained single-datagram resend may deliver an earlier echo twice
                // (PROTOCOL.md "Startup retention": kind 1 carries no identity).
                if data != want && (0..i).any(|j| data == pattern(j, sizes[j])) { println!("echo duplicate of an earlier message ({} bytes)", data.len()); continue; }
                assert!(data == want, "FAIL echo mismatch {i}: got {} bytes, want {}", data.len(), want.len()); println!("echo {i} ok {n} bytes {} ms ({resends} resends)", first_at.elapsed().as_millis()); break; } } else { std::thread::sleep(Duration::from_micros(200)); }
        }
    }
    println!("PASS {} messages", sizes.len());
}
