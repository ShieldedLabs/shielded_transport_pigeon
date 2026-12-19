//! Handshake interop peer: one STP endpoint offering Cursus and Crosslink.
//!
//!   hs_interop serve PORT SECONDS          prints `address [::1]:PORT:MAGIC1:KEY` and `keyhex HEX`,
//!                                          echoes every message
//!   hs_interop connect ADDRESS N SIZE [--clients C] [--no-echo]
//!       C endpoints (default 1) connect to ADDRESS at once; each sends N messages of SIZE bytes and,
//!       unless --no-echo, waits for each echo and checks it. Prints `OK clients=C connect_max_ms=..`.
//! HS_APP=cursus|crosslink|brevis-cursus offers just that application protocol (default: both);
//! HS_APP=ID,ID,... (hex u64, optional 0x) sets the ordered list itself, 1..64 IDs
//! (pqIK3 offers up to 64; a Noise IK connect with more than 32 fails InvalidAddress).
//! HS_MAGIC1=pq makes `serve` listen with a pqIK3 identity (default Noise IK); `connect`
//! uses the target address's magic1. Both print the negotiated magic2 as `magic2 0x..`.
//! HS_MAX=BYTES sets the endpoint's maximum message size (default 4 MiB).
//! ADDRESS is `[ip]:port:magic1:key`, or a Brevis stp_sink line `cursus:IP:PORT:MAGIC1:KEY/`.
use shielded_transport_pigeon::{pump::Event, pump::port::lockfree::*, stp::*};
use std::time::{Duration, Instant};

fn application_protocols() -> Vec<u64> {
    match std::env::var("HS_APP").as_deref() {
        Ok("cursus") => vec![MAGIC2_APP_CURSUS],
        Ok("crosslink") => vec![MAGIC2_APP_CROSSLINK],
        // Brevis transport_stp's Cursus application id (stp_sink requires it).
        Ok("brevis-cursus") => vec![0xD664_7F91_5C39_4A7C],
        Ok(list) if !list.is_empty() => list
            .split(',')
            .map(|id| {
                let id = id.trim();
                u64::from_str_radix(id.strip_prefix("0x").unwrap_or(id), 16).expect("HS_APP hex ID")
            })
            .collect(),
        _ => vec![MAGIC2_APP_CURSUS, MAGIC2_APP_CROSSLINK],
    }
}

fn endpoint(port: u16, magic1: u64) -> (Pump, LockfreeEndpoint, IdentityKeyPair) {
    let key = new_keypair_from_connect_magic1(magic1).unwrap();
    let (pump, mut endpoint) = new_pump_with_options(
        port,
        None,
        (1_000_000, 32 << 20, 32 << 20),
        std::env::var("HS_MAX").ok().map(|v| v.parse().expect("HS_MAX bytes")).unwrap_or(4 << 20),
        NetworkThreadOptions {
            application_protocols: application_protocols(),
            ..Default::default()
        },
    );
    assert!(endpoint.try_listen(&key));
    (pump, endpoint, key)
}

fn run(
    mut pump: Pump,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(std::sync::atomic::Ordering::Acquire) {
            pump.run_for(Duration::from_millis(20));
        }
    })
}

fn parse(text: &str) -> STPAddress {
    if let Some(rest) = text.strip_prefix("cursus:") {
        let rest = rest.trim_end_matches('/');
        let mut parts = rest.rsplitn(4, ':');
        let key = parts.next().unwrap();
        let magic1 = parts.next().unwrap();
        let port = parts.next().unwrap();
        let ip = parts.next().unwrap();
        return STPAddress::parse(&format!("[{ip}]:{port}:{magic1}:{key}")).expect("address");
    }
    STPAddress::parse(text).expect("address")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    match args.first().map(String::as_str) {
        Some("serve") => {
            let port: u16 = args[1].parse().unwrap();
            let seconds: u64 = args[2].parse().unwrap();
            let magic1 = match std::env::var("HS_MAGIC1").as_deref() {
                Ok("pq") => CONNECT_MAGIC1_PQ3,
                _ => CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b,
            };
            let (pump, mut ep, key) = endpoint(port, magic1);
            let address = STPAddress::from(std::net::Ipv6Addr::LOCALHOST, port, &key);
            println!("address {address:?}");
            let hex: String = address.key.iter().map(|b| format!("{b:02x}")).collect();
            println!("keyhex {hex}");
            let worker = run(pump, stop.clone());
            let end = Instant::now() + Duration::from_secs(seconds);
            let (mut connected, mut messages) = (0u64, 0u64);
            while Instant::now() < end {
                match ep.try_recv() {
                    Some(Event::Connected { magic2, .. }) => {
                        connected += 1;
                        println!("magic2 {magic2:#018x}");
                    }
                    Some(Event::Message { peer, mut data }) => {
                        messages += 1;
                        while !ep.try_send(peer, 0, Dscp::BestEffort, &mut data) {
                            std::thread::sleep(Duration::from_micros(200));
                        }
                    }
                    Some(_) => {}
                    None => std::thread::sleep(Duration::from_micros(200)),
                }
            }
            println!("served connected={connected} messages={messages}");
            stop.store(true, std::sync::atomic::Ordering::Release);
            worker.join().unwrap();
        }
        Some("connect") => {
            let target = parse(&args[1]);
            let n: usize = args[2].parse().unwrap();
            let size: usize = args[3].parse().unwrap();
            let clients = args
                .iter()
                .position(|a| a == "--clients")
                .map_or(1, |i| args[i + 1].parse().unwrap());
            let echo = !args.iter().any(|a| a == "--no-echo");
            let peer = target.connection_key();
            let mut eps = Vec::new();
            let mut keys = Vec::new();
            let mut workers = Vec::new();
            for _ in 0..clients {
                let (pump, ep, key) = endpoint(0, target.magic1);
                workers.push(run(pump, stop.clone()));
                eps.push(ep);
                keys.push(key);
            }
            let start = Instant::now();
            for (ep, key) in eps.iter_mut().zip(&keys) {
                assert!(ep.try_connect(key, target.clone()));
            }
            let deadline = start + Duration::from_secs(30);
            let mut connect_ms = vec![None; clients];
            let mut retries = vec![0u32; clients];
            while connect_ms.iter().any(Option::is_none) {
                assert!(Instant::now() < deadline, "connect timed out");
                for (i, ep) in eps.iter_mut().enumerate() {
                    while let Some(event) = ep.try_recv() {
                        match event {
                            Event::Connected { magic2, .. } => {
                                connect_ms[i] = Some(start.elapsed().as_secs_f64() * 1e3);
                                println!("magic2 {magic2:#018x}");
                            }
                            // A lost KeyFetch is the application's to retry (as the Brevis client does).
                            Event::ConnectFailed { reason, .. } => {
                                retries[i] += 1;
                                assert!(retries[i] <= 5, "connect failed: {reason:?}");
                                println!("connect failed: {reason:?}, retry {}", retries[i]);
                                assert!(ep.try_connect(&keys[i], target.clone()));
                            }
                            _ => {}
                        }
                    }
                }
                std::thread::sleep(Duration::from_micros(200));
            }
            for (c, ep) in eps.iter_mut().enumerate() {
                for m in 0..n {
                    let mut data: Vec<u8> = (0..size).map(|i| (i * 7 + m * 13 + c) as u8).collect();
                    let expect = data.clone();
                    while !ep.try_send(peer, 0, Dscp::BestEffort, &mut data) {
                        std::thread::sleep(Duration::from_micros(200));
                    }
                    if !echo {
                        continue;
                    }
                    let until = Instant::now() + Duration::from_secs(10);
                    loop {
                        assert!(Instant::now() < until, "echo timed out");
                        match ep.try_recv() {
                            Some(Event::Message { data, .. }) => {
                                assert_eq!(data, expect, "echo mismatch");
                                break;
                            }
                            Some(_) => {}
                            None => std::thread::sleep(Duration::from_micros(200)),
                        }
                    }
                }
            }
            if !echo {
                std::thread::sleep(Duration::from_secs(1));
            }
            let max = connect_ms.iter().map(|x| x.unwrap()).fold(0.0, f64::max);
            println!(
                "OK clients={clients} messages={} connect_max_ms={max:.1}",
                clients * n
            );
            stop.store(true, std::sync::atomic::Ordering::Release);
            for w in workers {
                w.join().unwrap();
            }
        }
        _ => panic!(
            "usage: hs_interop serve PORT SECONDS | connect ADDRESS N SIZE [--clients C] [--no-echo]"
        ),
    }
}
