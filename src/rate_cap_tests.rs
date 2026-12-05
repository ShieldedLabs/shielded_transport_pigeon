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

/// 10 ms pump steps: `a` and `b` send `per_step` packets each step.
fn steps(
    total: &mut OutTotal,
    now: &mut u64,
    count: u64,
    a: (&mut OutShare, &mut u64, u64),
    b: (&mut OutShare, &mut u64, u64),
) {
    for _ in 0..count {
        *now += 10 * MS;
        *a.1 += a.2;
        *b.1 += b.2;
        total.update(Some(1000), *now, [(&mut *a.0, *a.1, false), (&mut *b.0, *b.1, false)].into_iter());
    }
}

#[test]
fn rate_cap_out_total_follows_waiting_demand_and_recent_use() {
    let mut total = OutTotal::default();
    let (mut a, mut b) = (OutShare::default(), OutShare::default());
    let (mut sent_a, mut sent_b) = (0u64, 0u64);
    assert_eq!(total.level_upps, u64::MAX);
    let mut now = 1_000 * MS;
    // Both backlogged with fast congestion control: half each.
    (a.want_upps, b.want_upps) = (5000 * M, 9000 * M);
    steps(&mut total, &mut now, 12, (&mut a, &mut sent_a, 5), (&mut b, &mut sent_b, 5));
    assert_eq!(total.level_upps, 500 * M);
    // B has no backlog and sends 10 packets per 100 ms window (100 pps).
    b.want_upps = 0;
    steps(&mut total, &mut now, 30, (&mut a, &mut sent_a, 9), (&mut b, &mut sent_b, 1));
    assert!((895 * M..=905 * M).contains(&total.level_upps), "{}", total.level_upps);
    // B goes idle: its share returns to A after two usage windows.
    steps(&mut total, &mut now, 30, (&mut a, &mut sent_a, 10), (&mut b, &mut sent_b, 0));
    assert_eq!(total.level_upps, 1000 * M);
    // B resumes with a backlog and a 500 pps congestion rate while A uses the
    // whole total: B's claim counts at the next step, before it has sent.
    b.want_upps = 500 * M;
    steps(&mut total, &mut now, 1, (&mut a, &mut sent_a, 10), (&mut b, &mut sent_b, 0));
    assert_eq!(total.level_upps, 500 * M);
    // A slower backlogged connection keeps its rate; the other gets the rest.
    b.want_upps = 300 * M;
    steps(&mut total, &mut now, 30, (&mut a, &mut sent_a, 7), (&mut b, &mut sent_b, 3));
    assert_eq!(total.level_upps, 700 * M);
    // Removing the cap removes the level.
    total.update(None, now, [(&mut a, sent_a, false), (&mut b, sent_b, false)].into_iter());
    assert_eq!(total.level_upps, u64::MAX);
}

#[test]
fn rate_cap_out_total_starts_with_an_equal_split_and_no_old_usage() {
    let mut total = OutTotal::default();
    let (mut a, mut b) = (OutShare::default(), OutShare::default());
    let (mut sent_a, mut sent_b) = (0u64, 0u64);
    let mut now = 1_000 * MS;
    // The cap appears while both send without a backlog: no usage is known yet,
    // so each may take half until the first usage window has closed.
    steps(&mut total, &mut now, 10, (&mut a, &mut sent_a, 8), (&mut b, &mut sent_b, 1));
    assert_eq!(total.level_upps, 500 * M);
    steps(&mut total, &mut now, 2, (&mut a, &mut sent_a, 8), (&mut b, &mut sent_b, 1));
    assert!((895 * M..=905 * M).contains(&total.level_upps), "{}", total.level_upps);
    // Cap lifted for a while (A keeps sending), then set again with A idle and
    // B backlogged. A's usage from before and during the gap must not return.
    total.update(None, now, [(&mut a, sent_a, false), (&mut b, sent_b, false)].into_iter());
    sent_a += 50_000;
    now += 5_000 * MS;
    b.want_upps = u64::MAX;
    steps(&mut total, &mut now, 10, (&mut a, &mut sent_a, 0), (&mut b, &mut sent_b, 5));
    assert_eq!(total.level_upps, 500 * M, "first window: equal split");
    steps(&mut total, &mut now, 2, (&mut a, &mut sent_a, 0), (&mut b, &mut sent_b, 10));
    assert_eq!(total.level_upps, 1000 * M, "A sent nothing under the new cap");
}

#[test]
fn rate_cap_out_total_unset_has_no_level_and_holds_nothing() {
    let mut total = OutTotal::default();
    let mut share = OutShare::default();
    share.want_upps = u64::MAX;
    for step in 0..500u64 {
        total.update(None, step * 10 * MS, [(&mut share, step * 1000, false)].into_iter());
        assert_eq!(total.level_upps, u64::MAX);
    }
    // With no level nothing compares above it, so no service can report a hold;
    // an unheld connection's curve clock is left alone.
    let mut state = held_fixture(false);
    state.out_hold_pause(T + 60_000 * MS);
    assert!(!state.out_share.held);
    assert_eq!(state.congestion_event_time_ns, T);
    assert_eq!(state.stats.cc_out_total_paused_ns, 0);
}

const T: u64 = 10_000 * MS;
/// An established connection at 1000 pps whose curve started at `T`.
fn held_fixture(held: bool) -> ConnectionStateConnected {
    let ConnectionState::Connected(mut state) =
        new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T)
    else {
        unreachable!()
    };
    state.RTT_mean = 500;
    state.congestion_event_time_ns = T;
    state.cc_startup_done = true;
    state.startup.pacing.startup_packets = 0;
    state.stats.cc_rate_upps = 1000 * M;
    state.out_hold_set(held, if held { u64::MAX } else { 0 }, T);
    state
}

#[test]
fn rate_cap_out_total_hold_freezes_the_curve_clock() {
    let cc = crate::ship::CC;
    let k = cc.recovery_rtts * 50 * MS;
    let rate = |state: &ConnectionStateConnected, now: u64| {
        state_rate(state, now - state.congestion_event_time_ns, k, &cc).0
    };
    let start = T + 1_000 * MS;
    let mut free = held_fixture(false);
    let mut held = held_fixture(false);
    let before = rate(&held, start);
    held.out_hold_set(true, u64::MAX, start);
    // Sixty seconds held, serviced every 10 ms.
    for step in 1..=6_000u64 {
        free.out_hold_pause(start + step * 10 * MS);
        held.out_hold_pause(start + step * 10 * MS);
    }
    let end = start + 60_000 * MS;
    assert!(rate(&free, end) > before, "an unheld curve grows with time");
    assert_eq!(rate(&held, end), before, "a held curve does not");
    assert_eq!(held.congestion_event_time_ns, T + 60_000 * MS);
    assert_eq!(held.stats.cc_out_total_paused_ns, 60_000 * MS);
    // Released: the clock runs again from where it stopped.
    held.out_hold_set(false, 0, end);
    held.out_hold_pause(end + 1_000 * MS);
    assert_eq!(held.congestion_event_time_ns, T + 60_000 * MS);
    assert!(rate(&held, end + 1_000 * MS) > before);
}

#[test]
fn rate_cap_out_total_hold_freezes_startup_progress() {
    let startup = |held: bool| {
        let mut state = held_fixture(held);
        state.cc_startup_done = false;
        state.startup = crate::startup::Startup::new(T, 131_072_000, None);
        state.startup_sample(50 * MS, T);
        state.congestion_event_rate_upps = 1000 * M;
        state.startup.seed_ubps = 1000 * M * network_charge(state.current_tu);
        // Sixty seconds of ACKs, 10 ms apart, each with ample delivery.
        for step in 1..=6_000u64 {
            state.startup_delivered(T + step * 10 * MS, u64::MAX);
        }
        state.startup.progress_ns
    };
    assert!(startup(false) >= 1_000 * MS, "unheld startup progresses with delivery");
    assert_eq!(startup(true), 0, "held startup does not");
}

#[test]
fn rate_cap_out_total_hold_and_local_service_exclude_an_interval_once() {
    // Held from T; the curve started ten seconds earlier, so no clamp hides a
    // double exclusion.
    let mut state = held_fixture(true);
    state.congestion_event_time_ns = T - 10_000 * MS;
    // The pump is also 100 ms late: local service slides 96 ms of that span.
    local_service_obligation(&mut state, T, 1, true, MS);
    service_connection(&mut state, T + 100 * MS, 2, T + 100 * MS);
    assert_eq!(state.stats.cc_local_service_paused_ns, 96 * MS);
    assert_eq!(state.congestion_event_time_ns, T - 10_000 * MS + 96 * MS);
    state.out_hold_pause(T + 100 * MS);
    assert_eq!(state.congestion_event_time_ns, T - 10_000 * MS + 100 * MS, "100 ms, not 196");
    assert_eq!(state.stats.cc_out_total_paused_ns, 4 * MS);
    // Repeating the observation excludes nothing more.
    state.out_hold_pause(T + 100 * MS);
    assert_eq!(state.congestion_event_time_ns, T - 10_000 * MS + 100 * MS);
    // The same lateness on a connection the cap does not hold is local only.
    let mut state = held_fixture(false);
    state.congestion_event_time_ns = T - 10_000 * MS;
    local_service_obligation(&mut state, T, 1, true, MS);
    service_connection(&mut state, T + 100 * MS, 2, T + 100 * MS);
    state.out_hold_pause(T + 100 * MS);
    assert_eq!(state.congestion_event_time_ns, T - 10_000 * MS + 96 * MS);
}

#[test]
fn rate_cap_out_total_outage_releases_the_hold_and_the_share() {
    // A is held by the cap when its path fails.
    let mut a = held_fixture(true);
    let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
    enter_outage(&mut a, &mut buf, T + 50 * MS, 2, None);
    assert!(a.outage.since_ns.is_some());
    assert!(!a.out_share.held, "an outage is not a hold by the cap");
    assert_eq!(a.out_share.want_upps, 0);
    // The level ignores a connection in an outage even if its share still says
    // held (the service path returns before it could clear it): B gets it all,
    // from the first window on.
    let mut total = OutTotal::default();
    let (mut stale, mut b) = (OutShare::default(), OutShare::default());
    (stale.held, stale.want_upps, b.want_upps) = (true, u64::MAX, u64::MAX);
    let mut now = 1_000 * MS;
    for step in 0..30u64 {
        now += 10 * MS;
        total.update(Some(1000), now, [(&mut stale, 7, true), (&mut b, step * 10, false)].into_iter());
        assert_eq!(total.level_upps, 1000 * M, "step {step}");
        assert!(!stale.held);
    }
    // Back from the outage with a backlog: an equal split again.
    stale.want_upps = u64::MAX;
    now += 10 * MS;
    total.update(Some(1000), now, [(&mut stale, 7, false), (&mut b, 300, false)].into_iter());
    assert_eq!(total.level_upps, 500 * M);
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
    // At the cap nothing is marked, including a peer that stalls and delivers
    // each 100 ms of the cap as one batch within the 100 ms credit.
    let mut cap = ReceiveCap::default();
    assert_eq!(marked(&mut cap, 1000, 1000, 1_000, 3_000), 0);
    let mut cap = ReceiveCap::default();
    let mut over = 0;
    for step in 0..20u64 {
        for _ in 0..100 {
            over += !cap.admit(1000, (1_000 + step * 100) * MS) as u64;
        }
    }
    assert_eq!(over, 0);
    // Twice the cap: after the credit is gone every packet is marked, not half.
    let mut cap = ReceiveCap::default();
    let over = marked(&mut cap, 1000, 2000, 1_000, 3_000);
    assert!((3790..=3810).contains(&over), "{over}");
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

/// A UDP hop in front of `target_port` that delays each datagram by `delay`
/// (10 ms unless a test sets `Net::hop_delay`), so the path has a real RTT
/// (20 ms). On bare loopback a paced flow has one packet in flight and the
/// sender regrows from a CE cut before its next packet.
fn delayed_hop(
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    target_port: u16,
    delay: Duration,
) -> (u16, std::thread::JoinHandle<()>) {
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
    hop_delay: Duration,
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
            hop_delay: Duration::from_millis(10),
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
        let (port, thread) = delayed_hop(self.stop.clone(), address.port, self.hop_delay);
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
    // No outgoing total anywhere: nothing was ever held by one.
    let sent = net.stats(sender, to_receiver);
    assert!(!sent.cc_out_total_limited);
    assert_eq!(sent.cc_out_total_paused_ns, 0);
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
    let held = [net.stats(source, first), net.stats(source, second)];
    let rates = net.rates(2_500, &both);
    assert!(rates[0] + rates[1] <= CAP * 11 / 10, "sent {rates:?} pps, total cap {CAP}");
    assert!(
        rates.iter().all(|rate| (CAP * 3 / 10..=CAP * 6 / 10).contains(rate)),
        "sent {rates:?} pps, total cap {CAP}"
    );
    // Held for those 2.5 s: that time is neither startup progress nor curve time.
    // Each interval is excluded once: what local service already slid (a pump
    // that the machine did not run on time) is not counted by the hold again.
    for (before, peer) in held.iter().zip([first, second]) {
        let after = net.stats(source, peer);
        assert!(before.cc_out_total_limited && after.cc_out_total_limited);
        let startup = after.startup_active_time_ns - before.startup_active_time_ns;
        let paused = after.cc_out_total_paused_ns - before.cc_out_total_paused_ns;
        let local = after.cc_local_service_paused_ns - before.cc_local_service_paused_ns;
        assert!(startup <= MS, "startup progressed {startup} ns while held");
        assert!(
            paused + local >= 2_250 * MS,
            "only {paused} ns held + {local} ns local service of 2.5 s were excluded"
        );
    }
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

/// A short path, about 2 ms RTT: at these rates the receiver's ACKs are
/// timer-driven and come several RTTs apart.
fn short_path() -> Net {
    let mut net = Net::new();
    net.hop_delay = Duration::from_micros(500);
    net
}

#[test]
fn rate_cap_out_per_connection_is_reached_on_a_short_path() {
    const CAP: u64 = 250;
    let mut net = short_path();
    let (source, _) =
        net.node(None, RateLimits { out_per_connection: Some(CAP), ..Default::default() });
    let (_, address) = net.node(None, RateLimits::default());
    let (peer, _) = net.connect(source, 1, address);
    net.feeds.push((source, peer));
    net.run(1_500);
    let rate = net.rates(3_000, &[(source, peer, SENT)])[0];
    // The in-flight allowance covers the peer's ACK delay, not only the RTT:
    // the sender is paced by its cap, not clocked by delayed ACKs.
    assert!((CAP * 8 / 10..=CAP * 11 / 10).contains(&rate), "sent {rate} pps, cap {CAP}");
    assert_eq!(net.disconnects, 0);
}

#[test]
fn rate_cap_in_per_connection_is_reached_on_a_short_path() {
    // The sender has no cap of its own; the receiver's marks keep its rate low.
    const CAP: u64 = 300;
    let mut net = short_path();
    let (sender, _) = net.node(None, RateLimits::default());
    let (receiver, address) =
        net.node(None, RateLimits { in_per_connection: Some(CAP), ..Default::default() });
    let (to_receiver, from_sender) = net.connect(sender, receiver, address);
    net.feeds.push((sender, to_receiver));
    net.run(2_000);
    let rate = net.rates(3_000, &[(receiver, from_sender, RECEIVED)])[0];
    assert!((CAP * 7 / 10..=CAP * 11 / 10).contains(&rate), "received {rate} pps, cap {CAP}");
    assert_eq!(net.disconnects, 0);
}
