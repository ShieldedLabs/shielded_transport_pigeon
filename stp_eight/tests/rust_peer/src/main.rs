// Rust interop peer for the Eight STP tests: the command line, keys, application id
// and fill pattern of stp_eight/tests/stp_echo_peer.8 (formerly the v7 stp175_peer).
//   rust_peer s MYPORT PEERPORT COUNT [DRAIN_MS]   echo COUNT messages, linger, PASS
//   rust_peer c MYPORT PEERPORT SIZE[,SIZE...] [DELAY_MS]
// Keys: X25519 private byte i = i + base (server 101, client 1). STP_PQ=1: pqIK3,
// identity seed byte i = (i + base) & 255 for i < 128; the address key is the id.
// Message i of n bytes: byte j = (j*31 + i*7 + (j>>11)) & 255. PEER_IP overrides ::1.
use shielded_transport_pigeon::{pump::Event, pump::port::lockfree::*, stp::*};
use std::time::{Duration, Instant};

fn key(base: u8, pq: bool) -> IdentityKeyPair {
    if pq {
        let mut seed = [0u8; 128];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(base);
        }
        return new_pq_keypair_from_identity_seed(&seed);
    }
    let mut sk = [0u8; 32];
    for (i, b) in sk.iter_mut().enumerate() {
        *b = i as u8 + base;
    }
    let public = curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(sk).to_bytes();
    IdentityKeyPair {
        magic1: CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b,
        private: sk.to_vec(),
        public: public.to_vec(),
        pq: None,
    }
}

fn fill(len: usize, seed: usize) -> Vec<u8> {
    (0..len).map(|j| ((j * 31 + seed * 7 + (j >> 11)) & 255) as u8).collect()
}

fn send(ep: &mut LockfreeEndpoint, peer: ConnectionKey, mut bytes: Vec<u8>, deadline: Instant) {
    while !ep.try_send(peer, 0, Dscp::BestEffort, &mut bytes) {
        if Instant::now() > deadline {
            println!("FAIL send backpressure timeout");
            std::process::exit(1);
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}

// NetworkThreadStats::fec_decode_max_slice_ns, in microseconds (u64::MAX if unread).
fn decode_slice_us(ep: &LockfreeEndpoint) -> u64 {
    ep.request_protocol_stats();
    let until = Instant::now() + Duration::from_millis(500);
    while Instant::now() < until {
        if let Some(s) = ep.try_protocol_stats() {
            return s.thread_stats.fec_decode_max_slice_ns / 1000;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    u64::MAX
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 5 {
        eprintln!("usage: rust_peer s MYPORT PEERPORT COUNT [DRAIN_MS] | c MYPORT PEERPORT SIZES [DELAY_MS]");
        std::process::exit(2);
    }
    let client = a[1] == "c";
    let pq = std::env::var("STP_PQ").as_deref() == Ok("1");
    let port: u16 = a[2].parse().unwrap();
    let peer_port: u16 = a[3].parse().unwrap();
    let extra: Option<u64> = a.get(5).map(|s| s.parse().unwrap());
    let (pump, mut ep) = new_pump_with_options(
        port,
        None,
        (1_000_000, 64 << 20, 64 << 20),
        64 << 20,
        NetworkThreadOptions { application_protocols: vec![0xD664_7F91_5C39_4A7C], ..Default::default() },
    );
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    let mut pump = pump;
    let worker = std::thread::spawn(move || {
        while !stop2.load(std::sync::atomic::Ordering::Acquire) {
            pump.run_for(Duration::from_millis(100));
        }
    });
    let start = Instant::now();
    let deadline = start + Duration::from_secs(300);
    if client {
        let mine = key(1, pq);
        let theirs = key(101, pq);
        let sizes: Vec<usize> = a[4].split(',').map(|s| s.parse().unwrap()).collect();
        let peer_ip: std::net::Ipv6Addr = std::env::var("PEER_IP")
            .ok()
            .map(|s| s.parse().unwrap())
            .unwrap_or(std::net::Ipv6Addr::LOCALHOST);
        let address = STPAddress::from(peer_ip, peer_port, &theirs);
        let peer = address.connection_key();
        assert!(ep.try_connect(&mine, address));
        let mut connected = None;
        while connected.is_none() {
            match ep.try_recv() {
                Some(Event::Connected { magic2, .. }) => {
                    connected = Some(Instant::now());
                    println!("magic2 {magic2:#018x}");
                }
                Some(Event::ConnectFailed { reason, .. }) => {
                    println!("FAIL connect failed {reason:?}");
                    std::process::exit(1);
                }
                _ => {}
            }
            if Instant::now() > deadline {
                println!("FAIL connect timeout");
                std::process::exit(1);
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        println!("connected after {} ms", start.elapsed().as_millis());
        let delay = extra.unwrap_or(0);
        while Instant::now() < connected.unwrap() + Duration::from_millis(delay) {
            std::thread::sleep(Duration::from_millis(1));
        }
        // STP_BURST=N: send N copies of the first message (seed 0) at once and time
        // until all N echoes are back; the server is started with COUNT N.
        let burst: usize = std::env::var("STP_BURST").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        if burst > 0 {
            let want = fill(sizes[0], 0);
            let t0 = Instant::now();
            for _ in 0..burst {
                send(&mut ep, peer, want.clone(), deadline);
            }
            let mut got = 0;
            while got < burst {
                if let Some(ev) = ep.try_recv() {
                    match ev {
                        Event::Message { data, .. } => {
                            if data != want {
                                println!("FAIL echo mismatch");
                                std::process::exit(1);
                            }
                            got += 1;
                        }
                        Event::ConnectFailed { .. } | Event::Disconnected { .. } => {
                            println!("FAIL disconnected");
                            std::process::exit(1);
                        }
                        _ => {}
                    }
                    continue;
                }
                if Instant::now() > deadline {
                    println!("FAIL timeout after {got} echoes");
                    std::process::exit(1);
                }
                std::thread::sleep(Duration::from_micros(200));
            }
            println!("ok burst {burst} bytes {} round trip {} ms", sizes[0], t0.elapsed().as_millis());
            println!("PASS {burst} messages in {} ms fec_decode_max_slice_us {}", start.elapsed().as_millis(), decode_slice_us(&ep));
            return;
        }
        for (i, &n) in sizes.iter().enumerate() {
            let want = fill(n, i);
            let t0 = Instant::now();
            send(&mut ep, peer, want.clone(), deadline);
            loop {
                if let Some(ev) = ep.try_recv() {
                    match ev {
                        Event::Message { data, .. } => {
                            if data != want {
                                println!("FAIL echo mismatch message {i}");
                                std::process::exit(1);
                            }
                            break;
                        }
                        Event::ConnectFailed { .. } | Event::Disconnected { .. } => {
                            println!("FAIL disconnected");
                            std::process::exit(1);
                        }
                        _ => {}
                    }
                }
                if Instant::now() > deadline {
                    println!("FAIL timeout after {i} messages");
                    std::process::exit(1);
                }
                std::thread::sleep(Duration::from_micros(200));
            }
            println!("ok message {i} bytes {n} round trip {} ms", t0.elapsed().as_millis());
        }
        std::thread::sleep(Duration::from_millis(500));
        println!("PASS {} messages in {} ms fec_decode_max_slice_us {}", sizes.len(), start.elapsed().as_millis(), decode_slice_us(&ep));
    } else {
        let mine = key(101, pq);
        assert!(ep.try_listen(&mine));
        println!("LISTENING");
        let count: usize = a[4].parse().unwrap();
        let mut done = 0;
        while done < count {
            if let Some(ev) = ep.try_recv() {
                match ev {
                    Event::Connected { magic2, .. } => {
                        println!("connected after {} ms magic2 {magic2:#018x}", start.elapsed().as_millis())
                    }
                    Event::Message { peer, data } => {
                        send(&mut ep, peer, data, deadline);
                        done += 1;
                    }
                    _ => {}
                }
            } else {
                std::thread::sleep(Duration::from_micros(200));
            }
            if Instant::now() > deadline {
                println!("FAIL timeout after {done} messages");
                std::process::exit(1);
            }
        }
        let drain = extra.unwrap_or(3000);
        let until = Instant::now() + Duration::from_millis(drain);
        while Instant::now() < until {
            let _ = ep.try_recv();
            std::thread::sleep(Duration::from_millis(1));
        }
        println!("PASS {count} messages in {} ms fec_decode_max_slice_us {}", start.elapsed().as_millis(), decode_slice_us(&ep));
    }
    stop.store(true, std::sync::atomic::Ordering::Release);
    let _ = worker.join();
    std::process::exit(0);
}
