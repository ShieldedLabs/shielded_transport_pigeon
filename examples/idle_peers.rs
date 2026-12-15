//! Idle-connection cost of a pump: one server with N connected, idle client peers.
//! Reports the server pump thread's CPU use over a quiet window.
//!
//! cargo run --release --example idle_peers -- [N=100] [SECONDS=10] [SERVER_PORT=43000]
//! Clients bind ephemeral ports (exclusive); the server binds SERVER_PORT.
use shielded_transport_pigeon::{
    pump::{port::lockfree::*, Event},
    stp::*,
};
#[path = "support/lockfree_common.rs"]
mod common;
use common::*;
fn pump_on(port: u16) -> (Pump, LockfreeEndpoint, STPAddress, IdentityKeyPair) {
    let key =
        new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap();
    let address = STPAddress::from(std::net::Ipv6Addr::LOCALHOST, port, &key);
    let (pump, mut endpoint) = new_pump_with_options(
        port,
        None,
        (1_000_000, 32 << 20, 32 << 20),
        2_000_000,
        NetworkThreadOptions::default(),
    );
    assert!(endpoint.try_listen(&key));
    (pump, endpoint, address, key)
}
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant};
mod sys {
    #[repr(C)]
    pub struct Timespec {
        pub tv_sec: i64,
        pub tv_nsec: i64,
    }
    unsafe extern "C" {
        pub fn clock_gettime(clk: i32, ts: *mut Timespec) -> i32;
    }
    pub fn thread_cpu_ns() -> u64 {
        let mut ts = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // CLOCK_THREAD_CPUTIME_ID
        assert_eq!(unsafe { clock_gettime(3, &mut ts) }, 0);
        ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
    }
}
fn main() {
    let mut args = std::env::args().skip(1);
    let peers: usize = args.next().map_or(100, |a| a.parse().unwrap());
    let seconds: u64 = args.next().map_or(10, |a| a.parse().unwrap());
    let server_port: u16 = args.next().map_or(43000, |a| a.parse().unwrap());
    let (server_pump, mut server, address, _) = pump_on(server_port);
    let stop = Arc::new(AtomicBool::new(false));
    let server_cpu = Arc::new(AtomicU64::new(0));
    let server_thread = {
        let stop = stop.clone();
        let cpu = server_cpu.clone();
        let mut pump = server_pump;
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                pump.run_for(Duration::from_millis(50));
                cpu.store(sys::thread_cpu_ns(), Ordering::Release);
            }
        })
    };
    let mut clients = Vec::new();
    let target = address.connection_key();
    for i in 0..peers {
        let (pump, mut client, _, key) = pump_on(0);
        let worker = Worker::start(pump);
        assert!(client.try_connect(&key, address.clone()));
        clients.push((worker, client, false));
        // Paced connects: a handshake storm is not what this measures.
        if i % 10 == 9 {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut accepted = 0;
    loop {
        let mut connected = 0;
        for (_, client, done) in clients.iter_mut() {
            while let Some(event) = client.try_recv() {
                match event {
                    Event::Connected { peer, .. } if peer == target => *done = true,
                    Event::ConnectFailed { .. } | Event::Disconnected { .. } => {
                        panic!("client connection failed")
                    }
                    _ => {}
                }
            }
            connected += *done as usize;
        }
        while let Some(event) = server.try_recv() {
            if let Event::Connected { .. } = event {
                accepted += 1;
            }
        }
        if connected == peers && accepted == peers {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "connect timed out: {connected}/{accepted}/{peers}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // Let handshake traffic, first ACKs and probes settle.
    std::thread::sleep(Duration::from_secs(3));
    let cpu0 = server_cpu.load(Ordering::Acquire);
    let t0 = Instant::now();
    let mut lost = 0;
    while t0.elapsed() < Duration::from_secs(seconds) {
        std::thread::sleep(Duration::from_millis(200));
        for (_, client, _) in clients.iter_mut() {
            while let Some(event) = client.try_recv() {
                if let Event::Disconnected { .. } = event {
                    lost += 1;
                }
            }
        }
        while let Some(event) = server.try_recv() {
            if let Event::Disconnected { .. } = event {
                lost += 1;
            }
        }
    }
    let cpu1 = server_cpu.load(Ordering::Acquire);
    let wall = t0.elapsed().as_secs_f64();
    let cpu = (cpu1 - cpu0) as f64 / 1e9;
    println!(
        "idle_peers peers={peers} window={wall:.1}s server_cpu={:.3}s ({:.2}% of one core) disconnects={lost}",
        cpu,
        100.0 * cpu / wall
    );
    // Clients first: a stopped server would put the remaining clients in outage.
    eprintln!("idle_peers: window done");
    let mut groups: Vec<Vec<_>> = (0..16).map(|_| Vec::new()).collect();
    for (i, client) in clients.into_iter().enumerate() {
        groups[i % 16].push(client);
    }
    std::thread::scope(|scope| {
        for group in groups {
            scope.spawn(move || drop(group));
        }
    });
    stop.store(true, Ordering::Release);
    server_thread.join().unwrap();
    assert_eq!(lost, 0, "idle peers disconnected");
}
