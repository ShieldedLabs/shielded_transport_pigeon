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
//!       probe the pump used to do every iteration (udp_probe_source_addresses). Then the per-send cost of a
//!       source-pinned send against a plain one (NETWATCH_SEND_BENCH; on Windows that is WSASendMsg against sendto).
//!   cargo run --release --example netwatch_probe -- --drive IFACE --prefix P (--peer ADDR | --target ADDR)...
//!       Scripted, self-checking rotation scenario; needs root/Administrator because it changes addresses on IFACE
//!       with ip, ifconfig or PowerShell. Before connecting it adds X = P:0:0:5afe:a/64; then it adds
//!       Y = P:0:0:5afe:b/64 (a new address on the same prefix: no teardown, source stays X), deprecates X (no
//!       teardown, source stays X), removes X (client#0 alone must reconnect, from Y, and exchange messages again)
//!       and finally removes Y. Each step prints `check NAME: PASS|FAIL`, then `NETWATCH_DRIVE result=...`.
//!       `send_failure_immediate` passes when the teardown came within 900 ms of the removal, which only the
//!       failed-send (EADDRNOTAVAIL) trigger can do; the event path waits for a second of quiet.
//!       Use --peer with a server on another machine (or namespace) that has an address in P::/64 on the same
//!       link, e.g. `--serve` on a host with P::100: a same-host peer would be reached from its own address.
//!       Example: server `ip addr add fd00:5afe::100/64 dev eth0; netwatch_probe --serve --seconds 90`, client
//!       `netwatch_probe --drive eth0 --prefix fd00:5afe:: --peer fd00:5afe::100 --peer <server IPv4>`.
//!   Other options: --port P (server port, default 47999), --server-bind ADDR (Linux), --watch-only.
//!
//! Each event line starts with seconds since start. The pinned source of a client association is the address the
//! server prints for it; the server also returns it in every echo, and the client prints "server sees us as" when
//! it changes. Expected outcomes:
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
    drive: Option<String>,
    prefix: Option<Ipv6Addr>,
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
        drive: None,
        prefix: None,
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
            "--drive" => o.drive = Some(value()),
            "--prefix" => o.prefix = Some(parse_ip(&value())),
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

fn endpoint(port: u16, bind_ip: Option<std::net::IpAddr>) -> (Pump, LockfreeEndpoint) {
    new_pump_with_options(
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
    key: IdentityKeyPair,
    address: STPAddress,
    ep: LockfreeEndpoint,
    _worker: Worker,
    connected: bool,
    next_send: Instant,
    seq: u64,
    sent: Vec<Instant>,
    echoed: Vec<bool>,
    network_changed: u64,
    /// When the last NetworkChanged teardown was seen.
    changed_at: Option<Instant>,
    other_disconnects: u64,
    connects: u64,
    echoes: u64,
    // The client's source address as the server reports it in each echo.
    seen_as: Option<Ipv6Addr>,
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
    send_bench(socket);
}

/// Per-send cost of a source-pinned send (one pktinfo control message; WSASendMsg on Windows) against the plain
/// send (sendmsg with the traffic-class message on Linux and macOS, sendto on Windows), to a socket nobody reads.
fn send_bench(socket: shielded_transport_pigeon::native_sockets::SockHandle) {
    use shielded_transport_pigeon::native_sockets::{PacketDestination, udp_send_from, udp_send_with_congestion_and_dscp};
    let sink = std::net::UdpSocket::bind("[::1]:0").unwrap();
    let port = sink.local_addr().unwrap().port();
    let payload = [0u8; 1200];
    let source = PacketDestination { address: Ipv6Addr::LOCALHOST, interface: 0 };
    let sends = 100_000u32;
    let mut failed = 0;
    let mut time = |pinned: bool| {
        let t = Instant::now();
        for _ in 0..sends {
            let attempt = if pinned {
                udp_send_from(socket, source, Ipv6Addr::LOCALHOST, port, &payload, Dscp::BestEffort, false)
            } else {
                udp_send_with_congestion_and_dscp(socket, Ipv6Addr::LOCALHOST, port, &payload, Dscp::BestEffort, false)
            };
            failed += attempt.error.is_some() as u32;
        }
        t.elapsed().as_nanos() as f64 / sends as f64
    };
    let plain = time(false);
    let pinned = time(true);
    let plain2 = time(false);
    let pinned2 = time(true);
    println!(
        "NETWATCH_SEND_BENCH plain_send_ns={:.0} pinned_send_ns={:.0} extra_ns={:.0} failed_sends={failed}",
        plain.min(plain2),
        pinned.min(pinned2),
        pinned.min(pinned2) - plain.min(plain2)
    );
}

fn main() {
    let o = parse_options();
    if o.bench {
        bench();
        return;
    }
    let start = Instant::now();
    let stamp = || format!("[{:9.3}]", start.elapsed().as_secs_f64());
    let watch = NetWatch::open();
    println!(
        "{} watcher {}",
        stamp(),
        if watch.is_some() { "open" } else { "unavailable (endpoints re-check every 5 s)" }
    );

    // Restores the source preference when main returns or panics (not on Ctrl-C or a kill).
    let mut _sources = None;
    if let (Some(interface), Some(prefix)) = (&o.drive, o.prefix) {
        // The address under test must exist before the clients pick their source.
        let (x, _) = drive_addresses(prefix);
        address_command(interface, Change::Add, x);
        _sources = Some(SourcesAside::new(interface, prefix, &o.peers));
        std::thread::sleep(Duration::from_secs(3));
    }
    let mut server = None;
    let local = !o.serve && o.peers.is_empty();
    if !o.watch_only && (o.serve || local) {
        let port = if local { free_port() } else { o.port };
        let (pump, mut ep) = endpoint(port, o.server_bind);
        assert!(ep.try_listen(&server_key()));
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
            let (pump, mut ep) = endpoint(free_port(), None);
            let address = STPAddress::from(*target, port, &server_key());
            assert!(ep.try_connect(&key, address.clone()));
            println!("{} client#{i} connecting to [{target}]:{port}", stamp());
            clients.push(Client {
                name: format!("client#{i}"),
                key,
                address,
                ep,
                _worker: Worker::start(pump),
                connected: false,
                next_send: Instant::now(),
                seq: 0,
                sent: Vec::new(),
                echoed: Vec::new(),
                network_changed: 0,
                changed_at: None,
                other_disconnects: 0,
                connects: 0,
                echoes: 0,
                seen_as: None,
            });
        }
    }

    let mut probe = Probe { start, watch, hit_at: None, totals: Totals::default(), server, clients };
    match &o.drive {
        Some(interface) => drive(&mut probe, interface, o.prefix.unwrap_or_else(|| panic!("--drive needs --prefix"))),
        None => probe.run_for(Duration::from_secs(o.seconds)),
    }
    let Probe { totals, server, clients, .. } = probe;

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

struct Probe {
    start: Instant,
    watch: Option<NetWatch>,
    /// When this probe's own watcher last reported a change.
    hit_at: Option<Instant>,
    totals: Totals,
    server: Option<(LockfreeEndpoint, Worker, u16)>,
    clients: Vec<Client>,
}

impl Probe {
    fn stamp(&self) -> String {
        format!("[{:9.3}]", self.start.elapsed().as_secs_f64())
    }

    /// Change one address while the endpoints keep running, and return when the tool finished. PowerShell takes
    /// seconds to start, and the change lands somewhere inside that time, so latencies are measured from here.
    fn change(&mut self, interface: &str, change: Change, address: Ipv6Addr) -> Instant {
        let status = match address_tool(interface, change, address).spawn() {
            Ok(mut child) => loop {
                self.tick();
                match child.try_wait() {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None) => std::thread::sleep(Duration::from_millis(5)),
                    Err(e) => break Err(e),
                }
            },
            Err(e) => Err(e),
        };
        println!("{} step: {change:?} {address} on {interface}: {status:?}", self.stamp());
        Instant::now()
    }

    fn run_for(&mut self, duration: Duration) {
        let end = Instant::now() + duration;
        while Instant::now() < end {
            self.tick();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn tick(&mut self) {
        let stamp = self.stamp();
            if let Some(watch) = &mut self.watch {
                if watch.poll() {
                    self.totals.hits += 1;
                    self.hit_at = Some(Instant::now());
                    println!("{} watch hit #{}", stamp, self.totals.hits);
                }
            }
            if let Some((ep, _, _)) = &mut self.server {
                while let Some(event) = ep.try_recv() {
                    match event {
                        Event::ReceiveMaximum { .. } => {}
                        Event::Connected { peer, .. } => {
                            self.totals.server_connects += 1;
                            println!("{} server: connected peer [{}]:{}", stamp, peer.ip, peer.port);
                        }
                        Event::Disconnected { peer, reason } => {
                            if reason == DisconnectReason::NetworkChanged {
                                self.totals.server_network_changed += 1;
                            } else {
                                self.totals.server_other_disconnects += 1;
                            }
                            println!("{} server: disconnected peer [{}]:{} {reason:?}", stamp, peer.ip, peer.port);
                        }
                        Event::Message { peer, mut data } => {
                            // Echo, followed by the address the message came from: the client's pinned source as this
                            // server sees it. A full ring just loses this echo, which then counts as lost.
                            data.extend_from_slice(&peer.ip.octets());
                            let _ = ep.try_send(peer, 0, Dscp::BestEffort, &mut data);
                        }
                        Event::ConnectFailed { .. } => {}
                    }
                }
            }
            for c in &mut self.clients {
                let peer = c.address.connection_key();
                while let Some(event) = c.ep.try_recv() {
                    match event {
                        Event::ReceiveMaximum { .. } => {}
                        Event::Connected { .. } => {
                            c.connected = true;
                            c.connects += 1;
                            println!("{} {}: connected", stamp, c.name);
                        }
                        Event::Disconnected { reason, .. } => {
                            c.connected = false;
                            if reason == DisconnectReason::NetworkChanged {
                                c.network_changed += 1;
                                c.changed_at = Some(Instant::now());
                            } else {
                                c.other_disconnects += 1;
                            }
                            println!("{} {}: disconnected {reason:?}", stamp, c.name);
                        }
                        Event::ConnectFailed { reason, .. } => {
                            println!("{} {}: connect failed {reason:?}; retrying", stamp, c.name);
                            let _ = c.ep.try_connect(&c.key, c.address.clone());
                        }
                        Event::Message { data, .. } => {
                            if data.len() == 24 {
                                let seq = u64::from_le_bytes(data[..8].try_into().unwrap()) as usize;
                                if seq < c.echoed.len() {
                                    c.echoed[seq] = true;
                                }
                                c.echoes += 1;
                                let seen = Ipv6Addr::from(<[u8; 16]>::try_from(&data[8..]).unwrap());
                                if c.seen_as != Some(seen) {
                                    c.seen_as = Some(seen);
                                    println!("{} {}: server sees us as [{seen}]", stamp, c.name);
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
    }
}

#[derive(Copy, Clone, Debug)]
enum Change {
    Add,
    Deprecate,
    Remove,
}

/// X (the address the association is expected to use) and Y (a second address on the same /64, the "new
/// temporary address") inside `prefix`.
fn drive_addresses(prefix: Ipv6Addr) -> (Ipv6Addr, Ipv6Addr) {
    let mut s = prefix.segments();
    s[4..].copy_from_slice(&[0, 0, 0x5afe, 0xa]);
    let x = Ipv6Addr::from(s);
    s[7] = 0xb;
    (x, Ipv6Addr::from(s))
}

/// Change one address with the platform's own tool (needs root/Administrator), waiting for it.
fn address_command(interface: &str, change: Change, address: Ipv6Addr) {
    let status = address_tool(interface, change, address).status();
    println!("step: {change:?} {address} on {interface}: {status:?}");
}

/// The command that changes one address.
fn address_tool(interface: &str, change: Change, address: Ipv6Addr) -> std::process::Command {
    let a = address.to_string();
    let mut command;
    if cfg!(target_os = "windows") {
        let script = match change {
            Change::Add => format!(
                "New-NetIPAddress -InterfaceAlias '{interface}' -IPAddress {a} -PrefixLength 64 | Out-Null"
            ),
            Change::Deprecate => format!("Set-NetIPAddress -IPAddress {a} -PreferredLifetime ([TimeSpan]::Zero)"),
            Change::Remove => format!("Remove-NetIPAddress -IPAddress {a} -Confirm:$false"),
        };
        command = std::process::Command::new("powershell");
        command.args(["-NoProfile", "-Command", &script]);
    } else if cfg!(target_os = "macos") {
        command = std::process::Command::new("ifconfig");
        command.args([interface, "inet6", &a]);
        match change {
            Change::Add => command.args(["prefixlen", "64", "alias"]),
            Change::Deprecate => command.args(["prefixlen", "64", "deprecated"]),
            Change::Remove => command.args(["-alias"]),
        };
    } else {
        command = std::process::Command::new("ip");
        let with_prefix = format!("{a}/64");
        match change {
            Change::Add => command.args(["-6", "addr", "add", &with_prefix, "dev", interface, "nodad"]),
            Change::Deprecate => command.args([
                "-6", "addr", "change", &with_prefix, "dev", interface, "nodad", "preferred_lft", "0",
            ]),
            Change::Remove => command.args(["-6", "addr", "del", &with_prefix, "dev", interface]),
        };
    }
    command
}

/// The scenario needs the OS to choose the new address X as the source, but not every OS does. Windows keeps the
/// interface's existing address in the prefix, and macOS prefers its temporary (privacy) addresses over a manual one.
/// While the scenario runs the OS is steered to X and Y without touching the machine's own addresses' flags or
/// lifetimes:
/// - Windows: the other addresses in the prefix get SkipAsSource (they still receive; ssh keeps working).
/// - macOS: two source-selection policy entries (the ip6addrctl ioctl) give X/Y's /112 and each peer the same label, so RFC 6724
///   rule 6 (matching label) picks X or Y before rule 7 (prefer temporary) is reached.
/// - Linux: nothing; it already prefers the newest address here.
/// Dropping the value undoes it.
struct SourcesAside {
    interface: String,
    prefix: Ipv6Addr,
    peers: Vec<Ipv6Addr>,
}

impl SourcesAside {
    fn new(interface: &str, prefix: Ipv6Addr, peers: &[Ipv6Addr]) -> SourcesAside {
        let aside = SourcesAside { interface: interface.to_string(), prefix, peers: peers.to_vec() };
        aside.set(true);
        aside
    }

    fn set(&self, on: bool) {
        let (x, _) = drive_addresses(self.prefix);
        if cfg!(target_os = "windows") {
            let mut s = self.prefix.segments();
            s[4..].fill(0);
            let net = Ipv6Addr::from(s).to_string();
            let p = net.trim_end_matches(':');
            let value = if on { "$true" } else { "$false" };
            let script = format!(
                "Get-NetIPAddress -InterfaceAlias '{}' -AddressFamily IPv6 | Where-Object {{ $_.IPAddress -like '{p}:*' -and \
                 $_.IPAddress -notlike '*:5afe:*' }} | Set-NetIPAddress -SkipAsSource {value}",
                self.interface
            );
            let status = std::process::Command::new("powershell").args(["-NoProfile", "-Command", &script]).status();
            println!("step: SkipAsSource {value} for the other addresses in {net}/64 on {}: {status:?}", self.interface);
        } else if cfg!(target_os = "macos") {
            let mut s = x.segments();
            s[7] = 0;
            let mut prefixes = vec![(Ipv6Addr::from(s), 112)];
            prefixes.extend(self.peers.iter().map(|&p| (p, 128)));
            for (p, len) in prefixes {
                // macOS ships no ip6addrctl, so the probe issues its ioctl itself.
                #[cfg(target_os = "macos")]
                let result = darwin_policy::change(p, len, on);
                #[cfg(not(target_os = "macos"))]
                let result: std::io::Result<()> = Ok(());
                println!("step: address-selection policy {} {p}/{len} label 77: {result:?}", if on { "add" } else { "delete" });
            }
        }
    }
}

/// SIOCAADDRCTL_POLICY / SIOCDADDRCTL_POLICY, what ip6addrctl does elsewhere (netinet6/in6_var.h).
#[cfg(target_os = "macos")]
mod darwin_policy {
    use std::net::Ipv6Addr;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockaddrIn6 {
        len: u8,
        family: u8,
        port: u16,
        flowinfo: u32,
        addr: [u8; 16],
        scope_id: u32,
    }

    #[repr(C)]
    struct In6Addrpolicy {
        addr: SockaddrIn6,
        addrmask: SockaddrIn6,
        preced: i32,
        label: i32,
        use_: u64,
    }

    const AF_INET6: i32 = 30;
    const SOCK_DGRAM: i32 = 2;
    // _IOW('u', 108 / 109, struct in6_addrpolicy): 72 bytes.
    const SIOCAADDRCTL_POLICY: u64 = 0x8000_0000 | (72 << 16) | (b'u' as u64) << 8 | 108;
    const SIOCDADDRCTL_POLICY: u64 = 0x8000_0000 | (72 << 16) | (b'u' as u64) << 8 | 109;

    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        fn ioctl(fd: i32, request: u64, ...) -> i32;
        fn close(fd: i32) -> i32;
    }

    fn sockaddr(addr: [u8; 16]) -> SockaddrIn6 {
        SockaddrIn6 { len: 28, family: AF_INET6 as u8, port: 0, flowinfo: 0, addr, scope_id: 0 }
    }

    pub fn change(prefix: Ipv6Addr, len: u32, add: bool) -> std::io::Result<()> {
        const _: () = assert!(std::mem::size_of::<In6Addrpolicy>() == 72);
        let mask = (u128::MAX.checked_shl(128 - len).unwrap_or(0)).to_be_bytes();
        let policy = In6Addrpolicy {
            addr: sockaddr(prefix.octets()),
            addrmask: sockaddr(mask),
            preced: 45,
            label: 77,
            use_: 0,
        };
        unsafe {
            let fd = socket(AF_INET6, SOCK_DGRAM, 0);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let request = if add { SIOCAADDRCTL_POLICY } else { SIOCDADDRCTL_POLICY };
            let r = ioctl(fd, request, &policy as *const In6Addrpolicy);
            let e = std::io::Error::last_os_error();
            close(fd);
            if r < 0 { Err(e) } else { Ok(()) }
        }
    }
}

impl Drop for SourcesAside {
    fn drop(&mut self) {
        self.set(false);
    }
}

/// Snapshot of what the checks compare across one step.
#[derive(Clone)]
struct Seen {
    network_changed: Vec<u64>,
    echoes: u64,
}

impl Probe {
    fn seen(&self) -> Seen {
        Seen {
            network_changed: self.clients.iter().map(|c| c.network_changed).collect(),
            echoes: self.clients[0].echoes,
        }
    }

    /// Run until `done` holds or `timeout` passes; true if it held.
    fn run_until(&mut self, timeout: Duration, done: impl Fn(&Probe) -> bool) -> bool {
        let end = Instant::now() + timeout;
        while Instant::now() < end {
            self.tick();
            if done(self) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }
}

/// The scripted rotation scenario on client#0 (see the top of the file). Prints one line per check and a final
/// `NETWATCH_DRIVE` verdict.
fn drive(probe: &mut Probe, interface: &str, prefix: Ipv6Addr) {
    let (x, y) = drive_addresses(prefix);
    let mut failed: Vec<&str> = Vec::new();
    let mut check = |name: &'static str, ok: bool, detail: String| {
        println!("check {name}: {} {detail}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            failed.push(name);
        }
    };
    let up = probe.run_until(Duration::from_secs(20), |p| {
        p.clients.iter().all(|c| c.connected) && p.clients[0].seen_as.is_some()
    });
    let source = probe.clients[0].seen_as;
    check("source_is_x", up && source == Some(x), format!("expected [{x}], server sees {source:?}"));

    // Steady steps: the association must stay up, keep its source and keep exchanging messages.
    for (name, change, address) in [
        ("new_address_kept", Change::Add, y),
        ("deprecated_kept", Change::Deprecate, x),
    ] {
        let before = probe.seen();
        probe.change(interface, change, address);
        probe.run_for(Duration::from_secs(5));
        let after = probe.seen();
        let source = probe.clients[0].seen_as;
        check(
            name,
            after.network_changed == before.network_changed && source == Some(x) && after.echoes > before.echoes + 20,
            format!(
                "network_changed {:?} -> {:?}, source {source:?}, echoes +{}",
                before.network_changed,
                after.network_changed,
                after.echoes - before.echoes
            ),
        );
    }

    // Removal: exactly client#0 gives way, reconnects from the OS's new choice and its messages flow again.
    let before = probe.seen();
    probe.hit_at = None;
    let removed = probe.change(interface, Change::Remove, x);
    let torn = probe.run_until(Duration::from_secs(10), |p| p.clients[0].network_changed > before.network_changed[0]);
    // Latency runs from the OS reporting the removal (this probe's own watcher), not from the tool: PowerShell
    // takes seconds, and the removal lands somewhere inside them. Without a watcher, from the tool's exit.
    let torn_at = probe.clients[0].changed_at.unwrap_or_else(Instant::now);
    let latency = torn_at.saturating_duration_since(probe.hit_at.unwrap_or(removed));
    check(
        "removed_torn_down",
        torn,
        format!("client#0 disconnected NetworkChanged {} ms after the OS reported the removal", latency.as_millis()),
    );
    // The per-peer check waits for a second of quiet after an event, so a faster teardown can only come from
    // the failed send (EADDRNOTAVAIL) path.
    check(
        "send_failure_immediate",
        torn && latency < Duration::from_millis(900),
        format!("{} ms (under 900 ms means the failed send triggered the check)", latency.as_millis()),
    );
    let echoes = before.echoes;
    let back = probe.run_until(Duration::from_secs(20), |p| {
        let c = &p.clients[0];
        c.connected && c.seen_as.is_some_and(|s| s != x) && c.echoes > echoes + 20
    });
    let after = probe.seen();
    let source = probe.clients[0].seen_as;
    check(
        "reconnected_new_source",
        back && after.network_changed[0] == before.network_changed[0] + 1,
        format!("source {source:?} (Y is [{y}]), network_changed {:?} -> {:?}", before.network_changed, after.network_changed),
    );
    check(
        "others_untouched",
        after.network_changed[1..] == before.network_changed[1..],
        format!("{:?} -> {:?}", &before.network_changed[1..], &after.network_changed[1..]),
    );
    probe.change(interface, Change::Remove, y);
    println!(
        "NETWATCH_DRIVE result={} failed=[{}]",
        if failed.is_empty() { "PASS" } else { "FAIL" },
        failed.join(",")
    );
}
