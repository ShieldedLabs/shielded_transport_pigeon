//! Rust initiators against the C responder (tests/stp_server/stp_srv_peer.c, which echoes every message).
//!
//!   cserver_client STPADDR PEERS PORT_BASE SIZES [TIMEOUT_S] [HOLD_S]
//!
//! PEERS pumps (own key, own UDP port PORT_BASE+i, own worker thread) connect to STPADDR at once; each sends one
//! message of every size in SIZES (comma separated bytes) and checks that each comes back byte-identical. HOLD_S keeps
//! the connections open (idle) afterwards. Prints "RUST_RESULT peers=P connected=C sent=S echoed=E bad=B
//! connect_s=T transfer_s=U" and exits 0 when every echo arrived.
//! Build: copy into a scratch copy of the Rust repo as examples/cserver_client.rs (with examples/support).
use shielded_transport_pigeon::{pump::port::lockfree::*, stp::*};
use std::collections::HashMap;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

fn fill(peer: usize, idx: usize, len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 131 + peer * 7 + idx * 3 + (i >> 9)) % 251) as u8).collect()
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 4 {
        eprintln!("usage: cserver_client STPADDR PEERS PORT_BASE SIZES [TIMEOUT_S] [HOLD_S]");
        std::process::exit(2);
    }
    let addr = STPAddress::parse(&a[0]).expect("bad STPADDR");
    let peers: usize = a[1].parse().unwrap();
    let port_base: u16 = a[2].parse().unwrap();
    let sizes: Vec<usize> = a[3].split(',').map(|s| s.parse().unwrap()).collect();
    let timeout = Duration::from_secs(a.get(4).map(|s| s.parse().unwrap()).unwrap_or(60));
    let hold = Duration::from_secs(a.get(5).map(|s| s.parse().unwrap()).unwrap_or(0));
    let stop = Arc::new(AtomicBool::new(false));
    let mut eps = Vec::new();
    let mut joins = Vec::new();
    let mut next_port = port_base;
    for _ in 0..peers {
        // The given range is shared with ephemeral sockets of other processes: take free ports only.
        let port = loop {
            assert!(next_port < 51000, "no free port below 51000");
            let p = next_port;
            next_port += 1;
            if std::net::UdpSocket::bind(("::", p)).is_ok() && std::net::UdpSocket::bind(("0.0.0.0", p)).is_ok() {
                break p;
            }
        };
        let key = new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap();
        let (mut pump, ep) = new_pump_with_options(
            port,
            None,
            (1_000_000, 32 << 20, 32 << 20),
            64 << 20,
            NetworkThreadOptions::default(),
        );
        let st = stop.clone();
        joins.push(std::thread::spawn(move || {
            while !st.load(Ordering::Acquire) {
                pump.run_for(Duration::from_millis(100));
            }
        }));
        eps.push((ep, key));
    }
    let t0 = Instant::now();
    for (ep, key) in eps.iter_mut() {
        assert!(ep.try_connect(key, addr.clone()));
    }
    let target = addr.connection_key();
    let mut connected = vec![false; peers];
    let mut want: Vec<HashMap<Vec<u8>, usize>> = vec![HashMap::new(); peers];
    let (mut sent, mut echoed, mut bad, mut nconn) = (0usize, 0usize, 0usize, 0usize);
    let mut connect_s = 0.0;
    let mut t_sent = None;
    let deadline = t0 + timeout;
    while Instant::now() < deadline && !(nconn == peers && echoed == sent && sent > 0) {
        let mut idle = true;
        for (i, (ep, _)) in eps.iter_mut().enumerate() {
            while let Some(ev) = ep.try_recv() {
                idle = false;
                match ev {
                    Event::Connected { peer, magic2, .. } if peer == target => {
                        if !connected[i] {
                            connected[i] = true;
                            nconn += 1;
                            if nconn == peers {
                                connect_s = t0.elapsed().as_secs_f64();
                            }
                        }
                        let _ = magic2;
                        for (k, &len) in sizes.iter().enumerate() {
                            let mut m = fill(i, k, len);
                            *want[i].entry(m.clone()).or_insert(0) += 1;
                            let d = Instant::now() + Duration::from_secs(30);
                            while !ep.try_send(peer, 0, Dscp::BestEffort, &mut m) {
                                assert!(Instant::now() < d, "send queue stuck");
                                std::thread::yield_now();
                            }
                            sent += 1;
                        }
                        if nconn == peers {
                            t_sent = Some(Instant::now());
                        }
                    }
                    Event::Message { data, .. } => match want[i].get_mut(&data) {
                        Some(n) if *n > 0 => {
                            *n -= 1;
                            echoed += 1;
                        }
                        _ => bad += 1,
                    },
                    Event::Disconnected { .. } => eprintln!("peer {i}: disconnected"),
                    _ => {}
                }
            }
        }
        if idle {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let per_peer: Vec<usize> = want.iter().map(|m| m.values().sum()).collect();
    let none = per_peer.iter().filter(|&&n| n == sizes.len()).count();
    let partial = per_peer.iter().filter(|&&n| n > 0 && n < sizes.len()).count();
    if none + partial > 0 {
        let missing: Vec<String> = per_peer
            .iter()
            .enumerate()
            .filter(|(_, n)| **n > 0)
            .take(10)
            .map(|(i, n)| format!("{i}:{n}"))
            .collect();
        println!("RUST_MISSING peers_without_any_echo={none} partial={partial} first={}", missing.join(","));
    }
    let transfer_s = t_sent.map(|t| t.elapsed().as_secs_f64()).unwrap_or(0.0);
    println!(
        "RUST_RESULT peers={peers} connected={nconn} sent={sent} echoed={echoed} bad={bad} connect_s={connect_s:.3} transfer_s={transfer_s:.3}"
    );
    if !hold.is_zero() {
        let end = Instant::now() + hold;
        while Instant::now() < end {
            for (ep, _) in eps.iter_mut() {
                while ep.try_recv().is_some() {}
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    stop.store(true, Ordering::Release);
    for j in joins {
        let _ = j.join();
    }
    std::process::exit(if nconn == peers && echoed == sent && bad == 0 { 0 } else { 1 });
}
