//! Cross-platform integration test for network-change handling (src/netwatch.rs and the per-peer check in
//! stp.rs). It (a) opens the OS watcher and prints every poll hit, (b) runs STP endpoints that exchange a small
//! echoed message every 50 ms and prints every Connected/Disconnected per association, and (c) prints one
//! machine-readable `NETWATCH_SUMMARY` line at the end.
//!
//! Modes:
//!   cargo run --release --example netwatch_probe -- [--seconds N] [--target ADDR]...
//!       Local: one server plus one client per --target (default ::1), all in this process. The server sees each
//!       client's source address in its peer key and prints it ("server: connected peer [X]:port").
//!   cargo run --release --example netwatch_probe -- --serve [--port P] [--seconds N]
//!   cargo run --release --example netwatch_probe -- --peer ADDR [--port P] [--seconds N]
//!       Two machines: the server on one, the client on the other; change addresses on the client machine. This
//!       is the only way to see "our source address changed while the peer stayed" on macOS and Windows, where a
//!       same-host peer is reached from the destination address itself.
//!   cargo run --release --example netwatch_probe -- --bench
//!       Idle cost: nanoseconds per NetWatch::poll() with nothing pending, versus one run of the source-address
//!       probe the pump used to do every iteration (udp_probe_source_addresses).
//!   Other options: --port P (server port, default 47999), --server-bind ADDR (Linux), --watch-only.
//!
//! Each event line starts with seconds since start. The pinned source of a client association is the
//! address the server prints for it. Expected outcomes:
//!   * add or remove an unrelated address: "watch hit", the endpoints' checks run, zero teardowns;
//!   * deprecate the address an association uses: no teardown (the pin stays; messages keep flowing);
//!   * add a second address on the same prefix (a "new temporary address"): no teardown;
//!   * remove the address an association uses: exactly that association reports
//!     "Disconnected NetworkChanged", reconnects from the new source (the server prints the new peer address)
//!     and its messages flow again; other associations are untouched;
//!   * a burst of many changes: one check per endpoint after the burst settles (~1 s quiet, at most 3 s).
//!
//! Driving it (X is the address in use, Y a second address on the same /64; pick from your own prefix):
//!   Linux (as root, or unprivileged in a namespace: `unshare -rn sh -c '...'`):
//!     ip link add d0 type dummy; ip link set d0 up; ip addr add fd00::1/64 dev d0 nodad
//!     ip addr add fd00::99/64 dev d0 nodad; ip addr del fd00::99/64 dev d0      # unrelated
//!     ip addr add Y/64 dev d0 nodad                                             # new address
//!     ip -6 addr change X/64 dev d0 preferred_lft 0                             # deprecate
//!     ip addr del X/64 dev d0                                                   # remove
//!     (scripts/netwatch_netns.sh runs all of this unattended.)
//!   macOS (sudo):
//!     ifconfig lo0 inet6 alias fd00::1/128 ; ifconfig lo0 inet6 -alias fd00::1   # unrelated
//!     ifconfig en0 inet6 alias Y prefixlen 64                                    # new address
//!     ifconfig en0 inet6 X prefixlen 64 deprecated                               # deprecate
//!     ifconfig en0 inet6 -alias X                                                # remove
//!   Windows (PowerShell as Administrator; find the interface with Get-NetIPAddress):
//!     New-NetIPAddress -InterfaceAlias Ethernet -IPAddress fd00::99 -PrefixLength 64     # unrelated
//!     Remove-NetIPAddress -IPAddress fd00::99 -Confirm:$false
//!     New-NetIPAddress -InterfaceAlias Ethernet -IPAddress Y -PrefixLength 64            # new address
//!     Set-NetIPAddress -IPAddress X -PreferredLifetime ([TimeSpan]::Zero)                # deprecate
//!     Remove-NetIPAddress -IPAddress X -Confirm:$false                                   # remove
use shielded_transport_pigeon::netwatch::NetWatch;
use shielded_transport_pigeon::pump::port::lockfree::{DisconnectReason, Event};
use shielded_transport_pigeon::stp::*;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const SERVER_SEED: [u8; 32] = *b"netwatch_probe server key seed!!";
const MESSAGE_INTERVAL: Duration = Duration::from_millis(50);
// Echoes still in flight at the end are not counted as lost.
const IN_FLIGHT_GRACE: Duration = Duration::from_secs(2);

struct Options {
    seconds: u64,
    targets: Vec<Ipv6Addr>,
    port: u16,
    serve: bool,
    peers: Vec<Ipv6Addr>,
    server_bind: Option<std::net::IpAddr>,
    watch_only: bool,
    bench: bool,
}

fn parse_ip(s: &str) -> Ipv6Addr {
    match s.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(v6)) => v6,
        Ok(std::net::IpAddr::V4(v4)) => v4.to_ipv6_mapped(),
        Err(_) => panic!("not an IP address: {s}"),
    }
}

fn parse_options() -> Options {
    let mut o = Options {
        seconds: 30,
        targets: Vec::new(),
        port: 47999,
        serve: false,
        peers: Vec::new(),
        server_bind: None,
        watch_only: false,
        bench: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| panic!("{arg} needs a value"));
        match arg.as_str() {
            "--seconds" => o.seconds = value().parse().expect("--seconds N"),
            "--target" => o.targets.push(parse_ip(&value())),
            "--port" => o.port = value().parse().expect("--port P"),
            "--serve" => o.serve = true,
            "--peer" => o.peers.push(parse_ip(&value())),
            "--server-bind" => o.server_bind = Some(value().parse().expect("--server-bind ADDR")),
            "--watch-only" => o.watch_only = true,
            "--bench" => o.bench = true,
            other => panic!("unknown argument {other}; see the comment at the top of examples/netwatch_probe.rs"),
        }
    }
    if o.targets.is_empty() {
        o.targets.push(Ipv6Addr::LOCALHOST);
    }
    o
}

fn server_key() -> IdentityKeyPair {
    new_keypair_from_connect_magic1_with_seed(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b, SERVER_SEED).unwrap()
}

fn free_port() -> u16 {
    let probe = std::net::UdpSocket::bind("[::]:0").unwrap();
    probe.local_addr().unwrap().port()
}

fn endpoint(key: IdentityKeyPair, port: u16, bind_ip: Option<std::net::IpAddr>) -> (Pump, LockfreeEndpoint) {
    new_pump_with_options(
        vec![key],
        port,
        None,
        (1_000_000, 32 << 20, 32 << 20),
        1 << 20,
        NetworkThreadOptions {
            bind_ip,
            ..Default::default()
        },
    )
}

struct Worker {
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Worker {
    fn start(mut pump: Pump) -> Worker {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let join = std::thread::spawn(move || {
            while !flag.load(Ordering::Acquire) {
                pump.run_for(Duration::from_millis(100));
            }
        });
        Worker { stop, join: Some(join) }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            join.join().unwrap();
        }
    }
}

struct Client {
    name: String,
    address: STPAddress,
    ep: LockfreeEndpoint,
    _worker: Worker,
    connected: bool,
    next_send: Instant,
    seq: u64,
    sent: Vec<Instant>,
    echoed: Vec<bool>,
    network_changed: u64,
    other_disconnects: u64,
    connects: u64,
}

#[derive(Default)]
struct Totals {
    hits: u64,
    server_network_changed: u64,
    server_other_disconnects: u64,
    server_connects: u64,
}

fn bench() {
    let mut watch = NetWatch::open().expect("no network watcher on this platform");
    while watch.poll() {}
    let rounds = 200_000u32;
    let t = Instant::now();
    let mut hits = 0;
    for _ in 0..rounds {
        hits += watch.poll() as u32;
    }
    let poll_ns = t.elapsed().as_nanos() as f64 / rounds as f64;
    let socket = shielded_transport_pigeon::native_sockets::setup_and_bind_udp_socket(free_port())
        .expect("socket for the old probe");
    let probes = 20_000u32;
    let t = Instant::now();
    for _ in 0..probes {
        std::hint::black_box(shielded_transport_pigeon::native_sockets::udp_probe_source_addresses(socket));
    }
    let probe_ns = t.elapsed().as_nanos() as f64 / probes as f64;
    println!("NETWATCH_BENCH poll_ns={poll_ns:.0} old_probe_ns={probe_ns:.0} ratio={:.0} hits_during_bench={hits}", probe_ns / poll_ns);
}

fn main() {
    let o = parse_options();
    if o.bench {
        bench();
        return;
    }
    let start = Instant::now();
    let stamp = || format!("[{:9.3}]", start.elapsed().as_secs_f64());
    let mut watch = NetWatch::open();
    println!(
        "{} watcher {}",
        stamp(),
        if watch.is_some() { "open" } else { "unavailable (endpoints re-check every 5 s)" }
    );
    let mut totals = Totals::default();
    let end = start + Duration::from_secs(o.seconds);

    let mut server = None;
    let local = !o.serve && o.peers.is_empty();
    if !o.watch_only && (o.serve || local) {
        let port = if local { free_port() } else { o.port };
        let (pump, ep) = endpoint(server_key(), port, o.server_bind);
        println!("{} server listening on port {port}", stamp());
        server = Some((ep, Worker::start(pump), port));
    }
    let mut clients = Vec::new();
    if !o.watch_only && !o.serve {
        let (targets, port) = match &server {
            Some((_, _, port)) => (o.targets.clone(), *port),
            None => (o.peers.clone(), o.port),
        };
        for (i, target) in targets.iter().enumerate() {
            let key = new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap();
            let (pump, mut ep) = endpoint(key, free_port(), None);
            let address = STPAddress::from(*target, port, &server_key());
            assert!(ep.try_connect(address.clone()));
            println!("{} client#{i} connecting to [{target}]:{port}", stamp());
            clients.push(Client {
                name: format!("client#{i}"),
                address,
                ep,
                _worker: Worker::start(pump),
                connected: false,
                next_send: Instant::now(),
                seq: 0,
                sent: Vec::new(),
                echoed: Vec::new(),
                network_changed: 0,
                other_disconnects: 0,
                connects: 0,
            });
        }
    }

    while Instant::now() < end {
        if let Some(watch) = &mut watch {
            if watch.poll() {
                totals.hits += 1;
                println!("{} watch hit #{}", stamp(), totals.hits);
            }
        }
        if let Some((ep, _, _)) = &mut server {
            while let Some(event) = ep.try_recv() {
                match event {
                    Event::Connected { peer, .. } => {
                        totals.server_connects += 1;
                        println!("{} server: connected peer [{}]:{}", stamp(), peer.ip, peer.port);
                    }
                    Event::Disconnected { peer, reason } => {
                        if reason == DisconnectReason::NetworkChanged {
                            totals.server_network_changed += 1;
                        } else {
                            totals.server_other_disconnects += 1;
                        }
                        println!("{} server: disconnected peer [{}]:{} {reason:?}", stamp(), peer.ip, peer.port);
                    }
                    Event::Message { peer, mut data } => {
                        // Echo; a full ring just loses this echo, which then counts as lost.
                        let _ = ep.try_send(peer, 0, Dscp::BestEffort, &mut data);
                    }
                    Event::ConnectFailed { .. } => {}
                }
            }
        }
        for c in &mut clients {
            let peer = c.address.connection_key();
            while let Some(event) = c.ep.try_recv() {
                match event {
                    Event::Connected { .. } => {
                        c.connected = true;
                        c.connects += 1;
                        println!("{} {}: connected", stamp(), c.name);
                    }
                    Event::Disconnected { reason, .. } => {
                        c.connected = false;
                        if reason == DisconnectReason::NetworkChanged {
                            c.network_changed += 1;
                        } else {
                            c.other_disconnects += 1;
                        }
                        println!("{} {}: disconnected {reason:?}", stamp(), c.name);
                    }
                    Event::ConnectFailed { reason, .. } => {
                        println!("{} {}: connect failed {reason:?}; retrying", stamp(), c.name);
                        let _ = c.ep.try_connect(c.address.clone());
                    }
                    Event::Message { data, .. } => {
                        if let Ok(bytes) = <[u8; 8]>::try_from(&data[..]) {
                            let seq = u64::from_le_bytes(bytes) as usize;
                            if seq < c.echoed.len() {
                                c.echoed[seq] = true;
                            }
                        }
                    }
                }
            }
            let now = Instant::now();
            if c.connected && now >= c.next_send {
                c.next_send = now + MESSAGE_INTERVAL;
                let mut data = c.seq.to_le_bytes().to_vec();
                if c.ep.try_send(peer, 0, Dscp::BestEffort, &mut data) {
                    c.seq += 1;
                    c.sent.push(now);
                    c.echoed.push(false);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let mut stats = Vec::new();
    if let Some((ep, _, _)) = &server {
        stats.push(ep.stats());
    }
    for c in &clients {
        stats.push(c.ep.stats());
    }
    let sum = |f: fn(&shielded_transport_pigeon::pump::port::lockfree::Stats) -> u64| -> u64 {
        stats.iter().map(f).sum()
    };
    let checks: Vec<String> = stats.iter().map(|s| s.network_checks.to_string()).collect();
    let cutoff = Instant::now() - IN_FLIGHT_GRACE;
    let mut sent = 0;
    let mut lost = 0;
    let mut client_fields = String::new();
    for c in &clients {
        let counted = c.sent.iter().filter(|&&t| t < cutoff).count();
        let missing = c.echoed[..counted].iter().filter(|&&e| !e).count();
        sent += counted;
        lost += missing;
        client_fields += &format!(
            " {}=network_changed:{},other_disconnects:{},connects:{},sent:{},lost:{}",
            c.name, c.network_changed, c.other_disconnects, c.connects, counted, missing
        );
    }
    println!(
        "NETWATCH_SUMMARY hits={} events={} checks={} checks_per_endpoint={} teardowns={} \
         server_network_changed={} server_other_disconnects={} server_connects={} sent={sent} lost={lost}{}",
        totals.hits,
        sum(|s| s.network_events),
        sum(|s| s.network_checks),
        checks.join(","),
        sum(|s| s.network_teardowns),
        totals.server_network_changed,
        totals.server_other_disconnects,
        totals.server_connects,
        client_fields,
    );
}
