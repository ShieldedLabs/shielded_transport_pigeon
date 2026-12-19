//! Handshake burst: N raw Noise IK clients send their ClientHello to one STP server at the same
//! instant while (optionally) one established STP connection streams bulk data to that server.
//!
//! The clients are emulated on raw UDP sockets: every ClientHello is built (and its Noise state
//! kept) before the burst, so client crypto never competes with the measurement. A client counts
//! as connected when its ServerHello arrives; every ServerHello is verified afterwards by
//! completing the Noise handshake. An unanswered client resends its byte-identical hello every
//! `--resend-ms`, like a real initiator.
//!
//! Usage:
//!   cargo run --release --example handshake_burst -- --n 1000 [--bulk] [--resend-ms 1000]
//!
//! Prints one `BURST` line: time to connect all, max/p50/p99 latency, resends, kernel UDP receive
//! buffer drops (/proc/net/snmp + snmp6 RcvbufErrors delta), and with --bulk the server's bulk
//! receive rate before, during and after the burst.
use shielded_transport_pigeon::{helpers::noise_initiator, pump::Event, stp::*};
#[path = "support/lockfree_common.rs"]
mod common;
use common::*;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn rcvbuf_errors() -> u64 {
    let mut total = 0;
    for (path, v6) in [("/proc/net/snmp", false), ("/proc/net/snmp6", true)] {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        if v6 {
            for line in text.lines() {
                let mut it = line.split_whitespace();
                if it.next() == Some("Udp6RcvbufErrors") {
                    total += it.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
                }
            }
        } else {
            let lines: Vec<&str> = text.lines().filter(|l| l.starts_with("Udp:")).collect();
            if lines.len() >= 2 {
                let names: Vec<&str> = lines[0].split_whitespace().collect();
                let values: Vec<&str> = lines[1].split_whitespace().collect();
                if let Some(i) = names.iter().position(|n| *n == "RcvbufErrors") {
                    total += values[i].parse::<u64>().unwrap_or(0);
                }
            }
        }
    }
    total
}

/// Kernel drops counted on the server's own UDP socket (/proc/net/udp6 and udp, last column).
fn socket_drops(port: u16) -> u64 {
    let mut total = 0;
    for path in ["/proc/net/udp6", "/proc/net/udp"] {
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let local_port = cols
                .get(1)
                .and_then(|a| a.rsplit(':').next())
                .and_then(|p| u16::from_str_radix(p, 16).ok());
            if local_port == Some(port) {
                total += cols.last().and_then(|d| d.parse::<u64>().ok()).unwrap_or(0);
            }
        }
    }
    total
}

fn main() {
    let mut n = 100usize;
    let mut bulk = false;
    let mut resend_ms = 1000u64;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--n" => n = args.next().unwrap().parse().unwrap(),
            "--bulk" => bulk = true,
            "--resend-ms" => resend_ms = args.next().unwrap().parse().unwrap(),
            _ => panic!("usage: handshake_burst --n N [--bulk] [--resend-ms MS]"),
        }
    }
    let (server_pump, mut server, _, address) = setup_with(Default::default(), 4 << 20);
    let server_worker = Worker::start(server_pump);
    let stop = Arc::new(AtomicBool::new(false));
    let bulk_bytes = Arc::new(AtomicU64::new(0));
    // (time since start in ms, cumulative bulk bytes) every 20 ms.
    let samples = Arc::new(Mutex::new(Vec::<(f64, u64)>::new()));
    let t0 = Instant::now();
    let server_app = {
        let stop = stop.clone();
        let bulk_bytes = bulk_bytes.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                let mut any = false;
                while let Some(event) = server.try_recv() {
                    any = true;
                    if let Event::Message { data, .. } = event {
                        bulk_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                    }
                }
                if !any {
                    std::thread::sleep(Duration::from_micros(50));
                }
            }
            server.close();
        })
    };
    let mut client_parts = None;
    if bulk {
        let (client_pump, mut client, client_key, _) = setup_with(Default::default(), 4 << 20);
        let client_worker = Worker::start(client_pump);
        let peer = address.connection_key();
        assert!(client.try_connect(&client_key, address.clone()));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(Event::Connected { .. }) = client.try_recv() {
                break;
            }
            assert!(Instant::now() < deadline, "bulk connect timed out");
            std::thread::sleep(Duration::from_millis(1));
        }
        let stop = stop.clone();
        let sender = std::thread::spawn(move || {
            let mut message = vec![0x5a_u8; 256 << 10];
            while !stop.load(Ordering::Acquire) {
                if client.queued_send_bytes(peer, 0) < 4 << 20
                    && client.try_send(peer, 0, Dscp::BestEffort, &mut message)
                {
                    message = vec![0x5a_u8; 256 << 10];
                } else {
                    std::thread::sleep(Duration::from_micros(200));
                }
                while client.try_recv().is_some() {}
            }
            client.close();
        });
        client_parts = Some((client_worker, sender));
    }
    let sampler = {
        let stop = stop.clone();
        let bulk_bytes = bulk_bytes.clone();
        let samples = samples.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                samples.lock().unwrap().push((
                    t0.elapsed().as_secs_f64() * 1e3,
                    bulk_bytes.load(Ordering::Relaxed),
                ));
                std::thread::sleep(Duration::from_millis(20));
            }
        })
    };
    if bulk {
        std::thread::sleep(Duration::from_millis(1500));
    }
    // Build every ClientHello before the burst.
    let server_addr = SocketAddr::from((address.ip, address.port));
    let magic1 = CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b;
    let block = build_magic2_client_block();
    let mut clients = Vec::with_capacity(n);
    for _ in 0..n {
        let key = new_keypair_from_connect_magic1(magic1).unwrap();
        let socket = UdpSocket::bind("[::1]:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut hello = vec![0u8; 2048];
        hello[..6].copy_from_slice(&magic1.to_le_bytes()[..6]);
        let mut hs = noise_initiator(
            crypto_string_from_connect_magic1(magic1).unwrap(),
            &hello[..6],
            &key.private,
            &address.key,
        )
        .unwrap();
        let len = hs.write_message(&block, &mut hello[6..]).unwrap();
        hello.truncate(6 + len);
        clients.push((
            socket,
            hello,
            hs,
            None::<(Duration, Vec<u8>)>,
            Instant::now(),
        ));
    }
    let drops_before = rcvbuf_errors();
    let socket_drops_before = socket_drops(address.port);
    let burst_start = Instant::now();
    let burst_ms = t0.elapsed().as_secs_f64() * 1e3;
    for c in clients.iter_mut() {
        c.0.send_to(&c.1, server_addr).unwrap();
        c.4 = Instant::now();
    }
    let mut remaining = n;
    let mut resends = 0u64;
    let mut stray = 0u64;
    let mut buf = [0u8; 2048];
    let deadline = burst_start + Duration::from_secs(30);
    while remaining > 0 && Instant::now() < deadline {
        let mut progressed = false;
        for c in clients.iter_mut() {
            if c.3.is_some() {
                continue;
            }
            if let Ok((len, from)) = c.0.recv_from(&mut buf) {
                // Only the server's ServerHello counts: on a shared host a recycled ephemeral port
                // can still receive a dead peer's traffic.
                if from == server_addr && len > 6 && load_u48(&buf[..6]) >> 16 == 0xffff_ffff {
                    c.3 = Some((burst_start.elapsed(), buf[..len].to_vec()));
                    remaining -= 1;
                    progressed = true;
                } else {
                    stray += 1;
                }
            } else if c.4.elapsed() >= Duration::from_millis(resend_ms) {
                let _ = c.0.send_to(&c.1, server_addr);
                c.4 = Instant::now();
                resends += 1;
            }
        }
        if !progressed {
            std::thread::sleep(Duration::from_micros(100));
        }
    }
    let all_ms = burst_start.elapsed().as_secs_f64() * 1e3;
    let done_ms = t0.elapsed().as_secs_f64() * 1e3;
    std::thread::sleep(Duration::from_millis(100));
    let drops = rcvbuf_errors() - drops_before;
    let server_drops = socket_drops(address.port) - socket_drops_before;
    if bulk {
        std::thread::sleep(Duration::from_millis(1500));
    }
    stop.store(true, Ordering::Release);
    sampler.join().unwrap();
    server_app.join().unwrap();
    if let Some((mut w, s)) = client_parts {
        s.join().unwrap();
        w.stop();
    }
    drop(server_worker);
    // Verify every ServerHello by finishing the handshake.
    let mut latencies = Vec::new();
    let mut invalid = 0;
    let mut payload = [0u8; 2048];
    for c in clients.iter_mut() {
        if let Some((t, bytes)) = &c.3 {
            let ok = bytes.len() > 6
                && load_u48(&bytes[..6]) >> 16 == 0xffff_ffff
                && c.2.read_message(&bytes[6..], &mut payload).is_ok();
            if !ok && std::env::var_os("HB_INVALID").is_some() {
                eprintln!(
                    "INVALID len={} head={:02x?} at_ms={:.1}",
                    bytes.len(),
                    &bytes[..bytes.len().min(8)],
                    t.as_secs_f64() * 1e3
                );
            }
            if ok {
                latencies.push(t.as_secs_f64() * 1e3);
            } else {
                invalid += 1;
            }
        }
    }
    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let pct = |p: f64| {
        latencies
            .get(((latencies.len() as f64 * p) as usize).min(latencies.len().saturating_sub(1)))
            .copied()
            .unwrap_or(f64::NAN)
    };
    let mut line = format!(
        "BURST n={n} connected={} invalid={invalid} all_ms={:.1} max_ms={:.1} p50_ms={:.1} p99_ms={:.1} resends={resends} stray={stray} server_socket_drops={server_drops} system_rcvbuf_errors={drops}",
        latencies.len(),
        if remaining == 0 { all_ms } else { f64::NAN },
        latencies.last().copied().unwrap_or(f64::NAN),
        pct(0.5),
        pct(0.99),
    );
    if bulk {
        let s = samples.lock().unwrap();
        let rate = |from: f64, to: f64| {
            let a = s.iter().find(|x| x.0 >= from);
            let b = s.iter().rev().find(|x| x.0 <= to);
            match (a, b) {
                (Some(a), Some(b)) if b.0 > a.0 => (b.1 - a.1) as f64 * 8.0 / ((b.0 - a.0) * 1e3),
                _ => f64::NAN,
            }
        };
        // Worst 20 ms window during the burst.
        let mut worst = f64::INFINITY;
        for w in s.windows(2) {
            if w[0].0 >= burst_ms && w[1].0 <= done_ms.max(burst_ms + 40.0) {
                worst = worst.min((w[1].1 - w[0].1) as f64 * 8.0 / ((w[1].0 - w[0].0) * 1e3));
            }
        }
        line += &format!(
            " bulk_before_mbit={:.0} bulk_during_mbit={:.0} bulk_worst20ms_mbit={:.0} bulk_after_mbit={:.0}",
            rate(burst_ms - 1000.0, burst_ms),
            rate(burst_ms, done_ms.max(burst_ms + 40.0)),
            worst,
            rate(done_ms + 200.0, done_ms + 1400.0),
        );
    }
    let mut rounds = Vec::new();
    for r in 0.. {
        let lo = (r * resend_ms) as f64;
        let hi = lo + resend_ms as f64;
        if lo > latencies.last().copied().unwrap_or(0.0) {
            break;
        }
        rounds.push(
            latencies
                .iter()
                .filter(|&&l| l >= lo && l < hi)
                .count()
                .to_string(),
        );
    }
    line += &format!(" per_round={}", rounds.join("/"));
    println!("{line}");
}

fn load_u48(b: &[u8]) -> u64 {
    let mut x = [0u8; 8];
    x[..6].copy_from_slice(&b[..6]);
    u64::from_le_bytes(x)
}
