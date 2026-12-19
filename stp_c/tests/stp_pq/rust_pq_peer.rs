//! Copy to examples/pq_peer.rs of a shielded_transport_pigeon checkout (tested
//! at 4213239) and `cargo build --release --example pq_peer`; interop.sh runs it.
//! pqIK3 interop peer for the C core (scratch example, not part of the Rust repo).
//!
//!   pq_peer server PORT SEED_HEX                 listen on the pqIK3 identity of SEED, echo
//!   pq_peer client PORT SEED_HEX PEER_SEED_HEX N SIZE
//!                                                connect from SEED to [::1]:PORT, the pqIK3
//!                                                identity of PEER_SEED (id only: KeyFetch),
//!                                                send N messages of SIZE bytes, check echoes
//! SEED_HEX is the 128-byte identity seed. The server runs for PQ_PEER_SECONDS (60).
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn seed(hex: &str) -> [u8; 128] {
    assert_eq!(hex.len(), 256, "seed must be 128 bytes hex");
    let mut s = [0u8; 128];
    for i in 0..128 {
        s[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    s
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn message(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn make(port: u16, listen: Option<&IdentityKeyPair>) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>, LockfreeEndpoint) {
    let (mut pump, mut ep) = new_pump_with_options(
        port,
        None,
        (1_000_000, 256 << 20, 256 << 20),
        std::env::var("PQ_PEER_MAX").ok().and_then(|v| v.parse().ok()).unwrap_or(1 << 20),
        NetworkThreadOptions {
            rings: RingConfig { send: 1024, control: 256, receive: 4096 },
            // The C core's default application id (cx_stp.h CX_STP_MAGIC2_CURSUS).
            application_protocols: vec![0xD664_7F91_5C39_4A7C],
            pq: PqOptions {
                self_migration_interval: Duration::from_millis(
                    std::env::var("PQ_MIGRATE_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(3_600_000),
                ),
                ..Default::default()
            },
            ..Default::default()
        },
    );
    if let Some(k) = listen {
        assert!(ep.try_listen(k));
    }
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    let join = std::thread::spawn(move || {
        while !s.load(Ordering::Acquire) {
            pump.run_for(Duration::from_millis(20));
        }
    });
    (stop, join, ep)
}

/// The identity of SEED: pqIK3, or with STP_IK=1 a Noise IK key whose X25519
/// private key is the seed's first 32 bytes (cpeer.c does the same).
fn identity(seed: &[u8; 128]) -> IdentityKeyPair {
    if std::env::var("STP_IK").is_ok_and(|v| v == "1") {
        let mut private = [0u8; 32];
        private.copy_from_slice(&seed[..32]);
        let public = curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(private).to_bytes();
        IdentityKeyPair {
            magic1: CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b,
            private: private.to_vec(),
            public: public.to_vec(),
            pq: None,
        }
    } else {
        new_pq_keypair_from_identity_seed(seed)
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let port: u16 = a[2].parse().unwrap();
    let me = identity(&seed(&a[3]));
    println!("ID {}", hexs(&me.public));
    if a[1] == "server" {
        let secs: u64 = std::env::var("PQ_PEER_SECONDS").ok().and_then(|v| v.parse().ok()).unwrap_or(60);
        let (stop, join, mut ep) = make(port, Some(&me));
        println!("LISTENING {port}");
        let end = Instant::now() + Duration::from_secs(secs);
        let (mut msgs, mut bytes, mut conns) = (0u64, 0u64, 0u64);
        while Instant::now() < end {
            match ep.try_recv() {
                Some(Event::Connected { peer, handshake_hash, .. }) => {
                    conns += 1;
                    println!("CONNECTED peer {peer:?} hash {}", hexs(&handshake_hash[..32]));
                }
                Some(Event::Message { peer, mut data }) => {
                    msgs += 1;
                    bytes += data.len() as u64;
                    let until = Instant::now() + Duration::from_secs(10);
                    while !ep.try_send(peer, 0, Dscp::BestEffort, &mut data) && Instant::now() < until {
                        std::thread::sleep(Duration::from_micros(100));
                    }
                }
                Some(Event::Disconnected { reason, .. }) => println!("DISCONNECTED {reason:?}"),
                Some(_) => {}
                None => std::thread::sleep(Duration::from_micros(100)),
            }
        }
        println!("SERVER DONE connections {conns} messages {msgs} bytes {bytes}");
        stop.store(true, Ordering::Release);
        let _ = join.join();
        return;
    }
    let peer = identity(&seed(&a[4]));
    let n: usize = a[5].parse().unwrap();
    let size: usize = a[6].parse().unwrap();
    let (stop, join, mut ep) = make(0, None);
    let address = STPAddress::from(Ipv6Addr::LOCALHOST, port, &peer);
    let t0 = Instant::now();
    assert!(ep.try_connect(&me, address.clone()));
    let mut fetch_retries = 0;
    let deadline = t0 + Duration::from_secs(40);
    let mut pk = loop {
        match ep.try_recv() {
            Some(Event::Connected { peer, handshake_hash, .. }) => {
                println!("CONNECTED in {:.3} s hash {}", t0.elapsed().as_secs_f64(), hexs(&handshake_hash[..32]));
                break peer;
            }
            Some(Event::ConnectFailed { reason, .. }) => {
                // The KeyFetchRequest is sent once (PROTOCOL.md KeyFetch); under
                // loss the application retries.
                if format!("{reason:?}") == "KeyFetchFailed" && fetch_retries < 3 {
                    fetch_retries += 1;
                    println!("KEYFETCH RETRY {fetch_retries}");
                    assert!(ep.try_connect(&me, address.clone()));
                    continue;
                }
                println!("CONNECT FAILED {reason:?}");
                std::process::exit(1);
            }
            Some(_) => {}
            None => {
                if Instant::now() > deadline {
                    println!("CONNECT TIMEOUT");
                    std::process::exit(1);
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        }
    };
    // Generated before the clock starts, as cpeer.c does, so a bulk run
    // times the transport and not this byte-at-a-time generator.
    let all: Vec<Vec<u8>> = (0..n)
        .map(|i| message(if size == 0 { 1 + (i * 7919) % 60000 } else { size }, i as u64 + 1))
        .collect();
    let t1 = Instant::now();
    let mut ok = 0;
    let mut migrations = 0;
    let mut resends = 0u64;
    // the app resend timer: no echo this long after a send, send the message
    // again. RESEND_SECS (default 2) as for cpeer: a long transfer at a high
    // RTT outlasts 2 s, so benchmarks raise it.
    let resend_after = Duration::from_secs_f64(
        std::env::var("RESEND_SECS").or_else(|_| std::env::var("PQ_PEER_RESEND_SECS")).ok().and_then(|v| v.parse().ok()).unwrap_or(2.0),
    );
    // BURST=1: send all n messages at once, then count n echoes (no resends)
    if std::env::var("BURST").map(|v| v == "1").unwrap_or(false) {
        let until = Instant::now() + Duration::from_secs(std::env::var("ECHO_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(20));
        let mut want = std::collections::HashMap::new();
        for i in 0..n {
            let len = if size == 0 { 1 + (i * 7919) % 60000 } else { size };
            let data = message(len, i as u64 + 1);
            let mut m = data.clone();
            while !ep.try_send(pk, 0, Dscp::BestEffort, &mut m) {
                assert!(Instant::now() < until, "send admission timeout");
                std::thread::sleep(Duration::from_micros(100));
            }
            *want.entry(data).or_insert(0u32) += 1;
        }
        while ok < n && Instant::now() < until {
            match ep.try_recv() {
                Some(Event::Message { data: got, .. }) => {
                    if let Some(c) = want.get_mut(&got) {
                        if *c > 0 {
                            *c -= 1;
                            ok += 1;
                        }
                    }
                }
                Some(_) => {}
                None => std::thread::sleep(Duration::from_micros(50)),
            }
        }
        println!("CLIENT DONE echoes {ok}/{n} in {:.3} s (0 resends, 0 migrations)", t1.elapsed().as_secs_f64());
        stop.store(true, Ordering::Release);
        let _ = join.join();
        std::process::exit(if ok == n { 0 } else { 1 });
    }
    for (i, data) in all.iter().enumerate() {
        let len = data.len();
        let mut m = data.clone();
        let until = Instant::now() + Duration::from_secs(std::env::var("ECHO_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(20));
        while !ep.try_send(pk, 0, Dscp::BestEffort, &mut m) {
            assert!(Instant::now() < until, "send admission timeout");
            std::thread::sleep(Duration::from_micros(100));
        }
        let mut again = Instant::now() + resend_after;
        loop {
            match ep.try_recv() {
                Some(Event::Message { data: got, .. }) => {
                    // an echo of an earlier copy of a previous message is stale
                    if got == *data {
                        ok += 1;
                        break;
                    }
                }
                Some(Event::Disconnected { reason, .. }) => {
                    println!("DISCONNECTED {reason:?}");
                    if !matches!(reason, DisconnectReason::Replaced) {
                        std::process::exit(1);
                    }
                }
                Some(Event::Connected { peer, .. }) => {
                    // a self-migration's successor: the message in flight is lost
                    migrations += 1;
                    pk = peer;
                    let mut m = data.clone();
                    while !ep.try_send(pk, 0, Dscp::BestEffort, &mut m) {
                        assert!(Instant::now() < until, "send admission timeout");
                        std::thread::sleep(Duration::from_micros(100));
                    }
                }
                Some(_) => {}
                None => {
                    if Instant::now() > until {
                        println!("ECHO TIMEOUT message {i} len {len}");
                        std::process::exit(1);
                    }
                    // no echo for 2 s: it, or the message, was dropped; send again
                    if Instant::now() > again {
                        let mut m = data.clone();
                        if ep.try_send(pk, 0, Dscp::BestEffort, &mut m) {
                            resends += 1;
                            again = Instant::now() + resend_after;
                        }
                    }
                    std::thread::sleep(Duration::from_micros(50));
                }
            }
        }
    }
    println!(
        "CLIENT DONE echoes {ok}/{n} in {:.3} s ({resends} resends, {migrations} migrations)",
        t1.elapsed().as_secs_f64()
    );
    stop.store(true, Ordering::Release);
    let _ = join.join();
    std::process::exit(if ok == n { 0 } else { 1 });
}
