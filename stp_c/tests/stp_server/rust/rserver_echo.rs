//! Rust responder that echoes every message (for C initiator interop).
//!   rserver_echo PORT SECS
//! Prints "RUST_ADDR <addr>" then one line per event; exits after SECS.
//! Build: tests/rust_peers.sh (a scratch copy of ../stp_rust with this file
//! as examples/rserver_echo.rs). Its key listens from the start;
//! it accepts the Cursus and Crosslink protocols, so `interop_peer client
//! stp:127.0.0.1/PORT/KEY 1 1000 100000` gets each size echoed (an STP
//! endpoint over IPv4; a Cursus address cannot name an IPv4 host).
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::time::{Duration, Instant};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let port: u16 = a[0].parse().unwrap();
    let secs: u64 = a[1].parse().unwrap();
    let key = new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap();
    let addr = STPAddress { ip: "::ffff:127.0.0.1".parse().unwrap(), port, magic1: key.magic1, key: key.public.clone() };
    let (mut pump, mut ep) = new_pump_with_options(port, None, (1_000_000, 32 << 20, 32 << 20), 64 << 20,
        NetworkThreadOptions { application_protocols: vec![0x89444182b302528e, 0xD6647F915C394A7C], ..NetworkThreadOptions::default() });
    assert!(ep.try_listen(&key));
    let stop = Arc::new(AtomicBool::new(false));
    let st = stop.clone();
    let j = std::thread::spawn(move || while !st.load(Ordering::Acquire) { pump.run_for(Duration::from_millis(100)); });
    println!("RUST_ADDR {:?}", addr);
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        let mut idle = true;
        while let Some(ev) = ep.try_recv() {
            idle = false;
            match ev {
                Event::Connected { address, .. } => println!("RUST_CONNECTED {:?}", address),
                Event::Message { peer, mut data } => {
                    println!("RUST_MSG len={}", data.len());
                    let d = Instant::now() + Duration::from_secs(10);
                    while !ep.try_send(peer.clone(), 0, Dscp::BestEffort, &mut data) {
                        if Instant::now() > d { println!("RUST_SEND_STUCK"); break; }
                        std::thread::yield_now();
                    }
                }
                Event::Disconnected { .. } => println!("RUST_DISCONNECTED"),
                Event::ConnectFailed { .. } => println!("RUST_CONNECT_FAILED"),
                _ => {}
            }
        }
        if idle { std::thread::sleep(Duration::from_millis(1)); }
    }
    stop.store(true, Ordering::Release);
    let _ = j.join();
}
