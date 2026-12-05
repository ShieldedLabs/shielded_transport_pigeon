//! Local rate caps: outgoing level sharing, receive buckets, and live pumps.
use super::rate_cap::fair_level;
use super::*;
use std::time::{Duration, Instant};

const M: u64 = 1_000_000;
const MS: u64 = 1_000_000;

#[test]
fn rate_cap_fair_level_splits_and_redistributes() {
    // Both held by the cap: equal shares.
    assert_eq!(fair_level(1000 * M, &mut [u64::MAX, u64::MAX]), 500 * M);
    // One idle: the other gets everything.
    assert_eq!(fair_level(1000 * M, &mut [u64::MAX, 0]), 1000 * M);
    // A light user keeps what it uses; the rest goes to the held ones.
    assert_eq!(fair_level(1000 * M, &mut [100 * M, u64::MAX]), 900 * M);
    assert_eq!(fair_level(1000 * M, &mut [u64::MAX, 100 * M, u64::MAX]), 450 * M);
    // Usage above an equal share is not protected.
    assert_eq!(fair_level(1000 * M, &mut [800 * M, u64::MAX]), 500 * M);
    // Nobody held: the largest user may grow into the unused remainder.
    assert_eq!(fair_level(1000 * M, &mut [100 * M, 200 * M]), 900 * M);
    assert_eq!(fair_level(1000 * M, &mut []), 1000 * M);
    // Zero keeps the per-connection cap's one micro-packet/s floor.
    assert_eq!(fair_level(0, &mut [u64::MAX, u64::MAX]), 1);
    assert_eq!(fair_level(0, &mut []), 1);
}

#[test]
fn rate_cap_out_total_follows_held_flags_and_recent_use() {
    let mut total = OutTotal::default();
    let (mut a, mut b) = (OutShare::default(), OutShare::default());
    let (mut sent_a, mut sent_b) = (0u64, 0u64);
    assert_eq!(total.level_upps, u64::MAX);
    let mut now = 1_000 * MS;
    // Both backlogged and held: half each within one 10 ms step.
    (a.held, b.held) = (true, true);
    total.update(Some(1000), now, [(&mut a, sent_a), (&mut b, sent_b)].into_iter());
    assert_eq!(total.level_upps, 500 * M);
    // B stops being held and sends 10 packets per 100 ms window (100 pps).
    b.held = false;
    for _ in 0..30 {
        now += 10 * MS;
        sent_a += 9;
        sent_b += 1;
        total.update(Some(1000), now, [(&mut a, sent_a), (&mut b, sent_b)].into_iter());
    }
    assert!((895 * M..=905 * M).contains(&total.level_upps), "{}", total.level_upps);
    // B goes idle: its share returns to A after two usage windows.
    for _ in 0..25 {
        now += 10 * MS;
        sent_a += 9;
        total.update(Some(1000), now, [(&mut a, sent_a), (&mut b, sent_b)].into_iter());
    }
    assert_eq!(total.level_upps, 1000 * M);
    // B resumes with a backlog: held again, equal split at the next step.
    b.held = true;
    now += 10 * MS;
    total.update(Some(1000), now, [(&mut a, sent_a), (&mut b, sent_b)].into_iter());
    assert_eq!(total.level_upps, 500 * M);
    // Removing the cap removes the level.
    total.update(None, now, [(&mut a, sent_a), (&mut b, sent_b)].into_iter());
    assert_eq!(total.level_upps, u64::MAX);
}

#[test]
fn rate_cap_out_per_connection_keeps_max_pps_and_takes_the_lower() {
    let none = RateLimits::default();
    assert_eq!(none.out_per_connection_with(None), None);
    assert_eq!(none.out_per_connection_with(Some(7)), Some(7));
    let limits = RateLimits { out_per_connection: Some(5), ..Default::default() };
    assert_eq!(limits.out_per_connection_with(None), Some(5));
    assert_eq!(limits.out_per_connection_with(Some(7)), Some(5));
    assert_eq!(limits.out_per_connection_with(Some(3)), Some(3));
    assert_eq!(limits.out_per_connection_with(Some(0)), Some(0));
}

fn marked(cap: &mut ReceiveCap, pps: u64, arrivals_pps: u64, from_ms: u64, to_ms: u64) -> u64 {
    let gap = 1_000_000_000 / arrivals_pps;
    let mut over = 0;
    let mut now = from_ms * MS;
    while now < to_ms * MS {
        over += !cap.admit(pps, now) as u64;
        now += gap;
    }
    over
}

#[test]
fn rate_cap_receive_meter_marks_while_over_and_until_repaid() {
    // At the cap nothing is marked, including reads batched within the 10 ms credit.
    let mut cap = ReceiveCap::default();
    assert_eq!(marked(&mut cap, 1000, 1000, 1_000, 3_000), 0);
    let mut cap = ReceiveCap::default();
    let mut over = 0;
    for step in 0..200u64 {
        for _ in 0..9 {
            over += !cap.admit(1000, (1_000 + step * 10) * MS) as u64;
        }
    }
    assert_eq!(over, 0);
    // Twice the cap: after the credit is gone every packet is marked, not half.
    let mut cap = ReceiveCap::default();
    let over = marked(&mut cap, 1000, 2000, 1_000, 3_000);
    assert!((3970..=3990).contains(&over), "{over}");
    // Back at half the cap: marked until the 100 ms (100-packet) debt is repaid.
    let over = marked(&mut cap, 1000, 500, 3_000, 4_000);
    assert!((95..=105).contains(&over), "{over}");
    assert_eq!(marked(&mut cap, 1000, 1000, 4_000, 5_000), 0);
    // A low cap passes the peer's four-packet burst; the two extra packets are
    // debt, repaid at one per second before anything is within the cap again.
    let mut cap = ReceiveCap::default();
    assert_eq!((0..6).filter(|_| !cap.admit(1, 5_000 * MS)).count(), 2);
    assert!(!cap.admit(1, 6_000 * MS));
    assert!(cap.admit(1, 10_000 * MS));
    // Zero: every packet is over the cap, forever.
    let mut cap = ReceiveCap::default();
    assert!(!cap.admit(0, 1));
    assert!(!cap.admit(0, u64::MAX));
    // Absurd caps and out-of-order timestamps neither overflow nor mark.
    let mut cap = ReceiveCap::default();
    assert!(cap.admit(u64::MAX, 10));
    assert!(cap.admit(u64::MAX, 5));
    assert!(cap.admit(u64::MAX, u64::MAX));
}

/// A UDP hop in front of `target_port` that delays each datagram by 10 ms, so the
/// path has a real RTT (20 ms). On bare loopback a paced flow has one packet in
/// flight and the sender regrows from a CE cut before its next packet.
fn delayed_hop(
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    target_port: u16,
) -> (u16, std::thread::JoinHandle<()>) {
    let delay = Duration::from_millis(10);
    let near = std::net::UdpSocket::bind("[::1]:0").unwrap();
    let far = std::net::UdpSocket::bind("[::1]:0").unwrap();
    near.set_nonblocking(true).unwrap();
    far.set_nonblocking(true).unwrap();
    let port = near.local_addr().unwrap().port();
    let target = std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, target_port));
    let thread = std::thread::spawn(move || {
        let mut client = None;
        let mut queue = VecDeque::<(Instant, bool, Vec<u8>)>::new();
        let mut buf = vec![0u8; 65536];
        while !stop.load(std::sync::atomic::Ordering::Acquire) {
            while let Ok((len, from)) = near.recv_from(&mut buf) {
                client = Some(from);
                queue.push_back((Instant::now() + delay, true, buf[..len].to_vec()));
            }
            while let Ok((len, _)) = far.recv_from(&mut buf) {
                queue.push_back((Instant::now() + delay, false, buf[..len].to_vec()));
            }
            while queue.front().is_some_and(|(due, ..)| *due <= Instant::now()) {
                let (_, forward, data) = queue.pop_front().unwrap();
                let _ = match (forward, client) {
                    (true, _) => far.send_to(&data, target),
                    (false, Some(client)) => near.send_to(&data, client),
                    (false, None) => Ok(0),
                };
            }
            std::thread::sleep(Duration::from_micros(500));
        }
    });
    (port, thread)
}

/// One live test at a time: each runs several pump threads, and the timing
/// assertions of other tests running in parallel do not tolerate that load.
static LIVE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Live pumps over loopback, each driven by its own thread like an application would.
struct Net {
    _live: std::sync::MutexGuard<'static, ()>,
    nodes: Vec<LockfreeEndpoint>,
    threads: Vec<std::thread::JoinHandle<()>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// (sending node, peer): kept backlogged while listed.
    feeds: Vec<(usize, ConnectionKey)>,
    connected: Vec<(usize, ConnectionKey)>,
    received_bytes: Vec<u64>,
    disconnects: usize,
}
impl Drop for Net {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}
impl Net {
    fn new() -> Self {
        Self {
            _live: LIVE.lock().unwrap_or_else(|poisoned| poisoned.into_inner()),
            nodes: Vec::new(),
            threads: Vec::new(),
            stop: Default::default(),
            feeds: Vec::new(),
            connected: Vec::new(),
            received_bytes: Vec::new(),
            disconnects: 0,
        }
    }
    fn node(&mut self, max_pps: Option<u64>, rate_limits: RateLimits) -> (usize, STPAddress) {
        // Probe the wildcard address the pump binds, so the port is free for it.
        let socket = std::net::UdpSocket::bind("[::]:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        drop(socket);
        let key = new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b)
            .unwrap();
        let address = STPAddress::from(std::net::Ipv6Addr::LOCALHOST, port, &key);
        let (mut pump, app) = new_pump_with_options(
            vec![key],
            port,
            max_pps,
            (1_000_000, 8 << 20, 8 << 20),
            2_000_000,
            NetworkThreadOptions { rate_limits, ..Default::default() },
        );
        let stop = self.stop.clone();
        self.threads.push(std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                pump.run_for(Duration::from_millis(20));
            }
        }));
        self.nodes.push(app);
        self.received_bytes.push(0);
        (self.nodes.len() - 1, address)
    }
    fn step(&mut self) {
        for (from, peer) in &self.feeds {
            let app = &mut self.nodes[*from];
            if app.queued_send_bytes(*peer, 0) < 64_000 {
                app.try_send(*peer, 0, Dscp::BestEffort, &mut vec![7; 16_000]);
            }
        }
        for (i, app) in self.nodes.iter_mut().enumerate() {
            while let Some(event) = app.try_recv() {
                match event {
                    RingEvent::Connected { peer, .. } => self.connected.push((i, peer)),
                    RingEvent::Message { data, .. } => self.received_bytes[i] += data.len() as u64,
                    RingEvent::Disconnected { .. } => self.disconnects += 1,
                    _ => {}
                }
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    fn run(&mut self, ms: u64) {
        let until = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < until {
            self.step();
        }
    }
    /// Connects `from` to `to` through a delayed hop; returns each side's key for the other.
    fn connect(&mut self, from: usize, to: usize, mut address: STPAddress) -> (ConnectionKey, ConnectionKey) {
        let (port, thread) = delayed_hop(self.stop.clone(), address.port);
        self.threads.push(thread);
        address.port = port;
        let forward = address.connection_key();
        let before = self.connected.len();
        assert!(self.nodes[from].try_connect(address));
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            self.step();
            let new = &self.connected[before..];
            if let (true, Some(back)) = (
                new.contains(&(from, forward)),
                new.iter().find(|(node, _)| *node == to),
            ) {
                return (forward, back.1);
            }
            assert!(Instant::now() < until, "connect timed out");
        }
    }
    fn stats(&mut self, node: usize, peer: ConnectionKey) -> ConnectionStats {
        self.nodes[node].request_protocol_stats();
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            self.step();
            if let Some(pull) = self.nodes[node].try_protocol_stats() {
                return pull.connection_stats.into_iter().find(|(k, _)| *k == peer).unwrap().1;
            }
            assert!(Instant::now() < until, "protocol stats request was not serviced");
        }
    }
    /// Packets per second over `ms`, from each listed (node, peer, sent-or-received) counter.
    fn rates(&mut self, ms: u64, counters: &[(usize, ConnectionKey, bool)]) -> Vec<u64> {
        let count = |net: &mut Self| -> Vec<u64> {
            counters
                .iter()
                .map(|(node, peer, sent)| {
                    let stats = net.stats(*node, *peer);
                    if *sent { stats.packets_sent } else { stats.rx_packets }
                })
                .collect()
        };
        let start = Instant::now();
        let before = count(self);
        self.run(ms);
        let after = count(self);
        let elapsed = start.elapsed().as_micros() as u64;
        before.iter().zip(after).map(|(b, a)| (a - b) * 1_000_000 / elapsed).collect()
    }
}

const SENT: bool = true;
const RECEIVED: bool = false;

fn assert_live(net: &mut Net, checks: &[(usize, ConnectionKey)]) {
    assert_eq!(net.disconnects, 0);
    for (node, peer) in checks {
        let before = net.stats(*node, *peer).ack_packets_received;
        net.run(700);
        assert!(net.stats(*node, *peer).ack_packets_received > before, "no ACKs at node {node}");
    }
    assert_eq!(net.disconnects, 0);
}

#[test]
fn rate_cap_in_per_connection_limits_received_rate() {
    const CAP: u64 = 300;
    let mut net = Net::new();
    let (sender, _) = net.node(None, RateLimits::default());
    let (receiver, address) =
        net.node(None, RateLimits { in_per_connection: Some(CAP), ..Default::default() });
    let (to_receiver, from_sender) = net.connect(sender, receiver, address);
    net.feeds.push((sender, to_receiver));
    net.run(1_500);
    let marks = net.stats(receiver, from_sender).rx_rate_cap_ce_marks;
    let bytes = net.received_bytes[receiver];
    let rate = net.rates(3_000, &[(receiver, from_sender, RECEIVED)])[0];
    // The sender wants more (it keeps running into the cap) and is held near it:
    // a sawtooth around the cap, never data loss.
    assert!(net.stats(receiver, from_sender).rx_rate_cap_ce_marks > marks);
    assert!((CAP * 6 / 10..=CAP * 11 / 10).contains(&rate), "received {rate} pps, cap {CAP}");
    assert!(net.received_bytes[receiver] > bytes);
    assert_eq!(net.stats(receiver, from_sender).rx_app_overload_ce_marks, 0);
    assert_eq!(net.disconnects, 0);
}

#[test]
fn rate_cap_in_total_is_shared_by_two_senders() {
    const CAP: u64 = 600;
    let mut net = Net::new();
    let (first, _) = net.node(None, RateLimits::default());
    let (second, _) = net.node(None, RateLimits::default());
    let (receiver, address) =
        net.node(None, RateLimits { in_total: Some(CAP), ..Default::default() });
    let (first_to, from_first) = net.connect(first, receiver, address.clone());
    let (second_to, from_second) = net.connect(second, receiver, address);
    net.feeds.extend([(first, first_to), (second, second_to)]);
    net.run(2_500);
    let rates = net.rates(
        4_000,
        &[(receiver, from_first, RECEIVED), (receiver, from_second, RECEIVED)],
    );
    let total = rates[0] + rates[1];
    assert!((CAP * 6 / 10..=CAP * 11 / 10).contains(&total), "received {rates:?} pps, cap {CAP}");
    // No per-connection split is configured; shared marking still starves neither.
    assert!(rates.iter().all(|rate| *rate >= CAP * 15 / 100), "received {rates:?} pps, cap {CAP}");
    for from in [from_first, from_second] {
        assert!(net.stats(receiver, from).rx_rate_cap_ce_marks > 0);
    }
    assert_eq!(net.disconnects, 0);
}

#[test]
fn rate_cap_in_zero_marks_all_data_but_delivers_and_stays_connected() {
    let mut net = Net::new();
    let (sender, _) = net.node(None, RateLimits::default());
    let zero = RateLimits { in_per_connection: Some(0), in_total: Some(0), ..Default::default() };
    let (receiver, address) = net.node(None, zero);
    let (to_receiver, from_sender) = net.connect(sender, receiver, address);
    assert!(net.nodes[sender].try_send(to_receiver, 0, Dscp::BestEffort, &mut vec![7; 40_000]));
    let until = Instant::now() + Duration::from_secs(10);
    while net.received_bytes[receiver] < 40_000 {
        assert!(Instant::now() < until, "data over a zero receive cap must still be delivered");
        net.step();
    }
    assert!(net.stats(receiver, from_sender).rx_rate_cap_ce_marks > 0);
    // Keepalives and ACKs keep flowing in both directions.
    assert_live(&mut net, &[(sender, to_receiver), (receiver, from_sender)]);
}

#[test]
fn rate_cap_out_zero_holds_data_not_control_and_runtime_lift_releases_it() {
    let mut net = Net::new();
    let (sender, _) = net.node(None, RateLimits { out_total: Some(0), ..Default::default() });
    let (receiver, address) = net.node(None, RateLimits::default());
    // The handshake is not DATA pacing: it completes under a zero cap.
    let (to_receiver, from_sender) = net.connect(sender, receiver, address);
    assert!(net.nodes[sender].try_send(to_receiver, 0, Dscp::BestEffort, &mut vec![7; 200_000]));
    net.run(1_000);
    assert_eq!(net.received_bytes[receiver], 0);
    assert!(net.stats(sender, to_receiver).cc_out_total_limited);
    assert_live(&mut net, &[(sender, to_receiver), (receiver, from_sender)]);
    assert_eq!(net.received_bytes[receiver], 0);
    assert!(net.nodes[sender].try_set_rate_limits(RateLimits::default()));
    let until = Instant::now() + Duration::from_secs(10);
    while net.received_bytes[receiver] < 200_000 {
        assert!(Instant::now() < until, "lifting the cap must release the held data");
        net.step();
    }
    assert!(!net.stats(sender, to_receiver).cc_out_total_limited);
}

#[test]
fn rate_cap_out_total_is_split_between_busy_connections_and_returned_by_an_idle_one() {
    const CAP: u64 = 240;
    let mut net = Net::new();
    let (source, _) = net.node(None, RateLimits { out_total: Some(CAP), ..Default::default() });
    let (_, first_address) = net.node(None, RateLimits::default());
    let (_, second_address) = net.node(None, RateLimits::default());
    let (first, _) = net.connect(source, 1, first_address);
    let (second, _) = net.connect(source, 2, second_address);
    let both = [(source, first, SENT), (source, second, SENT)];
    // Both backlogged: an equal share each, together within the total.
    net.feeds.extend([(source, first), (source, second)]);
    net.run(1_500);
    let rates = net.rates(2_500, &both);
    assert!(rates[0] + rates[1] <= CAP * 11 / 10, "sent {rates:?} pps, total cap {CAP}");
    assert!(
        rates.iter().all(|rate| (CAP * 3 / 10..=CAP * 6 / 10).contains(rate)),
        "sent {rates:?} pps, total cap {CAP}"
    );
    assert!(net.stats(source, first).cc_out_total_limited);
    assert!(net.stats(source, second).cc_out_total_limited);
    // One goes idle: the other gets the whole total.
    net.feeds.pop();
    net.run(1_500);
    let rates = net.rates(2_500, &both);
    assert!((CAP * 7 / 10..=CAP * 11 / 10).contains(&rates[0]), "sent {rates:?} pps, total cap {CAP}");
    assert!(rates[1] <= CAP / 10, "sent {rates:?} pps, total cap {CAP}");
    assert!(!net.stats(source, second).cc_out_total_limited);
    assert_eq!(net.disconnects, 0);
}

#[test]
fn rate_cap_out_per_connection_max_pps_is_per_connection_not_shared() {
    const CAP: u64 = 150;
    let mut net = Net::new();
    // The existing constructor argument, with no RateLimits at all.
    let (source, _) = net.node(Some(CAP), RateLimits::default());
    let (_, first_address) = net.node(None, RateLimits::default());
    let (_, second_address) = net.node(None, RateLimits::default());
    let (first, _) = net.connect(source, 1, first_address);
    let (second, _) = net.connect(source, 2, second_address);
    net.feeds.extend([(source, first), (source, second)]);
    net.run(1_500);
    let rates = net.rates(2_500, &[(source, first, SENT), (source, second, SENT)]);
    // Each connection has the whole cap to itself.
    assert!(
        rates.iter().all(|rate| (CAP * 6 / 10..=CAP * 11 / 10).contains(rate)),
        "sent {rates:?} pps, per-connection cap {CAP}"
    );
    assert!(!net.stats(source, first).cc_out_total_limited);
    // A runtime change never lifts the constructor's cap.
    assert!(net.nodes[source].try_set_rate_limits(RateLimits::default()));
    net.run(300);
    let rates = net.rates(1_500, &[(source, first, SENT), (source, second, SENT)]);
    assert!(rates.iter().all(|rate| *rate <= CAP * 11 / 10), "sent {rates:?} pps, cap {CAP}");
    assert_eq!(net.disconnects, 0);
}
