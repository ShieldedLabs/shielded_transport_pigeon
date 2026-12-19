//! Bench scenarios S1-S3 for fanout_burst (`run --scenario s1|s2|s3`), branch exp/pool-bench.
//!
//! S1 SOLO START  `--scenario s1 --size B`: ONE fresh connection sends one B-byte message.
//! S2 SIMULTANEOUS `--scenario s2 --n N --size B`: N fresh connections each send one B-byte message.
//! S3 JOIN        `--scenario s3 [--bulk 5] [--join-at-s 10] --size B`: --bulk connections send steady
//!                bulk (16 KiB messages, 32 KiB kept queued); at --join-at-s after the bulk started a NEW
//!                connection is opened and sends one B-byte message.
//!
//! FRESH: one process = one repetition. Every run creates a new hub pump with a new key and a new UDP
//! port (and, locally, new peer pumps), so every handshake, RTT seed, congestion state and pool-control
//! state is new. The pulse run's warmup is not used at all (scen_run replaces the whole run loop;
//! --warmup-s/--duration-s are ignored): before the measured message nothing is sent on a scenario
//! connection except what STP itself sends for the handshake.
//! SAME INSTANT (S1, S2): try_connect to all peers, wait until EVERY Connected event arrived, then queue
//! all N messages with try_send in one loop of the application thread (microseconds apart; hs_spread_ms
//! in SUMMARY = time between the first and the last Connected). S3: the joiner's message is queued as
//! soon as its own Connected event arrives.
//! Time zero of a connection (t_send) = its message's try_send stamp.
//!
//! Measured (SUMMARY line `SCEN-SUMMARY`-free: it is the usual `SUMMARY` line with scenario keys):
//!   compl_*_ms   per-connection completion time from t_send. Local: whole message received by the peer
//!                application (same clock, compl_src=oneway). Remote: the peer's echo received by the hub
//!                (compl_src=echo5, includes the return one-way delay). The peer repeats the echo of a message
//!                larger than 4096 B four times (250, 500, 1000, 2000 ms after the first; byte 24 = repeat
//!                number) so one lost datagram does not lose the report; echo_rep counts completions first
//!                reported by a repeat (= first echo lost). An echo is a single datagram, sent once by STP.
//!   first64k_*_ms   local only: time until 65536 WIRE bytes of the connection (sent after t_send) have
//!                left the shaper and propagated (+delay): delivered to the peer's socket, includes repairs.
//!   first64kack_*_ms  both modes: first 10 ms stats sample at which packets_acked (since t_send) x
//!                udp_payload_tu >= 65536 (sender view, includes the return path, +-stats period).
//!   total_ms     t of the first send until the last completion. ideal_ms = N*size*8/rate + delay
//!                (payload only; local, or remote with --link-mbit). wire_ms = forwarded wire bytes*8/rate.
//!   msg_loss%    messages not completed within --timeout-s (default 60).
//! startup.csv (with --out): per connection, per 10 ms from its t_send, for the first 2 s: packets and
//! wire bytes arriving at the shaper (= sent by the hub, local only), packets/bytes sent per the hub's
//! stats (sampled every --stats-ms, default 10 here), and the last cc rate (pps) in that bin.

use super::*;
use std::sync::atomic::{AtomicU64, AtomicUsize};

#[derive(Clone, Copy, Default)]
struct Samp {
    ts: u64,
    conn: u16,
    sent: u64,
    bytes: u64,
    lost: u64,
    acked: u64,
    rate: u64,
    tu: u64,
    repairs: u64,
    spurious: u64,
}

struct RxOut {
    /// (conn, receive time) of every whole pulse message.
    done: Vec<(u16, u64)>,
    /// bulk bytes per conn per 100 ms bin of now_ns.
    bulk: Vec<Vec<u64>>,
}

/// seq of the S4 measured message (rx_loop records its arrival in `meas`).
const SEQ_MEAS: u32 = 0x4d45_4153;

fn rx_loop(mut eps: Vec<LockfreeEndpoint>, stop: Arc<AtomicBool>, count: Arc<AtomicUsize>, meas: Arc<AtomicU64>) -> RxOut {
    let mut out = RxOut { done: Vec::new(), bulk: vec![Vec::new(); eps.len()] };
    while !stop.load(Ordering::Acquire) {
        let mut any = false;
        for (pi, ep) in eps.iter_mut().enumerate() {
            while let Some(ev) = ep.try_recv() {
                any = true;
                if let Event::Disconnected { reason, .. } = &ev {
                    note_disconnect("peer", &format!("c{pi}"), &format!("{reason:?}"));
                    continue;
                }
                if let Event::Connected { .. } = &ev {
                    let who = format!("c{pi}");
                    let pre = format!("peer:{who}:");
                    if CLOSED.lock().unwrap().iter().any(|c| c.starts_with(&pre)) {
                        note_reconnect("peer", &who);
                    }
                    continue;
                }
                if let Event::Message { data, .. } = ev {
                    if data.len() < 24 {
                        continue;
                    }
                    let t = now_ns();
                    let (magic, seq, peer, _) = hdr(&data);
                    if magic == MAGIC_PULSE && seq == SEQ_MEAS {
                        meas.store(t, Ordering::Release);
                    } else if magic == MAGIC_PULSE {
                        out.done.push((peer, t));
                        count.fetch_add(1, Ordering::AcqRel);
                    } else if magic == MAGIC_BULK && (peer as usize) < out.bulk.len() {
                        let b = (t / 100_000_000) as usize;
                        let v = &mut out.bulk[peer as usize];
                        if v.len() <= b {
                            v.resize(b + 1, 0);
                        }
                        v[b] += data.len() as u64;
                    }
                }
            }
        }
        if !any {
            std::thread::sleep(Duration::from_micros(50));
        }
    }
    out
}

/// make_pump with max_message_size raised to fit --size (only when size > the example's 2_000_000;
/// below that it is exactly make_pump). Remote peers keep 2_000_000: --remote --size > ~2 MB cannot work.
fn scen_pump(port: u16, out_total: Option<u64>, size: usize) -> (Pump, LockfreeEndpoint, IdentityKeyPair) {
    if size + 4096 <= 2_000_000 {
        return make_pump(port, out_total);
    }
    let key = new_keypair_from_connect_magic1(CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b).unwrap();
    let (pump, mut ep) = new_pump_with_options(
        port,
        None,
        (1_000_000, 32 << 20, 32 << 20),
        size + 4096,
        NetworkThreadOptions {
            rings: RingConfig { send: 1024, control: 256, receive: 4096 },
            rate_limits: RateLimits { out_total, ..Default::default() },
            ..Default::default()
        },
    );
    assert!(ep.try_listen(&key));
    (pump, ep, key)
}

fn q(v: &[f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    s[((s.len() - 1) as f64 * p).round() as usize]
}

pub(crate) fn scen_run(cfg: Cfg) {
    let _ = now_ns();
    let sc = cfg.scenario.as_str();
    if sc == "s4" {
        return idle_run(cfg);
    }
    assert!(matches!(sc, "s1" | "s2" | "s3"), "--scenario s1|s2|s3|s4");
    let remote: Option<Vec<STPAddress>> = cfg.remote.as_ref().map(|f| {
        std::fs::read_to_string(f)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| STPAddress::parse(l.trim()).unwrap_or_else(|| panic!("bad address {l}")))
            .collect()
    });
    // Measured connections are 0..m; S3 bulk connections are m..m+nb (m = 1 joiner).
    let (m, nb) = match sc {
        "s1" => (1, 0),
        "s2" => (cfg.n, 0),
        _ => (1, if cfg.bulk == 0 { 5 } else { cfg.bulk }),
    };
    let nconn = m + nb;
    if remote.is_some() && cfg.size + 4096 > 2_000_000 {
        eprintln!("WARNING: --size {} exceeds the remote peers' max_message_size 2000000: it will never be delivered", cfg.size);
    }
    let argv: Vec<String> = std::env::args().collect();
    let link_mbit: f64 = arg(&argv, "--link-mbit", 0.0);
    let stats_ms: u64 = arg(&argv, "--stats-ms", 10);
    // startup.csv span (default the first 2 s).
    let startup_ms: u64 = arg(&argv, "--startup-ms", 2000);
    // Mixed joint start (S2): the last `--big-n` measured messages are `--big-size` bytes.
    let big_n: usize = arg(&argv, "--big-n", 0usize).min(m);
    let big_size: usize = arg(&argv, "--big-size", cfg.size);
    let size_of = |i: usize| if i >= m - big_n { big_size } else { cfg.size };
    let max_size = cfg.size.max(big_size);
    let rate_known = if remote.is_some() { link_mbit } else { cfg.rate_mbit };
    let label = if argv.iter().any(|a| a == "--label") {
        cfg.label.clone()
    } else {
        format!("{sc}_n{m}_s{}_r{}_q{}", cfg.size, cfg.rate_mbit, cfg.queue_bytes)
    };

    let mut workers = Vec::new();
    let stop_rx = Arc::new(AtomicBool::new(false));
    let done_count = Arc::new(AtomicUsize::new(0));
    let mut shaper = None;
    let mut rx_join = None;
    let hub_port = free_port();
    let targets: Vec<STPAddress> = if let Some(r) = &remote {
        assert!(r.len() >= nconn, "need {nconn} peer addresses");
        let mut t: Vec<STPAddress> = r[..m].to_vec();
        t.extend(r[r.len() - nb..].iter().cloned()); // bulk peers: the last addresses
        t
    } else {
        let mut eps = Vec::new();
        let mut addrs = Vec::new();
        let mut keys = Vec::new();
        for i in 0..nconn {
            let port = free_port();
            let (pump, ep, key) = scen_pump(port, None, max_size);
            workers.push(Worker::start(pump, format!("peer{i}")));
            eps.push(ep);
            addrs.push(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port));
            keys.push(key);
        }
        let (sh, sports) = Shaper::start(
            ShaperCfg::from_cfg(&cfg),
            SocketAddr::new(Ipv6Addr::LOCALHOST.into(), hub_port),
            addrs,
        );
        shaper = Some(sh);
        let (st, dc) = (stop_rx.clone(), done_count.clone());
        rx_join = Some(std::thread::Builder::new().name("peers-app".into()).spawn(move || rx_loop(eps, st, dc, Arc::new(AtomicU64::new(0)))).unwrap());
        (0..nconn).map(|i| STPAddress::from(Ipv6Addr::LOCALHOST, sports[i], &keys[i])).collect()
    };
    let (hpump, mut hub, hkey) = scen_pump(hub_port, cfg.out_total_pps, max_size);
    workers.push(Worker::start(hpump, "hub".into()));
    let keys: Vec<ConnectionKey> = targets.iter().map(|a| a.connection_key()).collect();
    let idx_of: HashMap<ConnectionKey, usize> = keys.iter().enumerate().map(|(i, k)| (*k, i)).collect();
    let connect = |hub: &mut LockfreeEndpoint, i: usize| {
        let dl = Instant::now() + Duration::from_secs(5);
        while !hub.try_connect(&hkey, targets[i].clone()) {
            assert!(Instant::now() < dl, "control ring stuck");
            std::thread::sleep(Duration::from_millis(1));
        }
    };

    let mut t_conn = vec![0u64; nconn]; // try_connect time
    let mut t_up = vec![0u64; nconn]; // Connected event time
    let mut t_send = vec![0u64; m]; // message stamp
    let mut compl: Vec<Option<u64>> = vec![None; m];
    // Completions first reported by a repeated echo (the first echo datagram was lost).
    let mut echo_rep = 0usize;
    let mut samples: Vec<Samp> = Vec::new();
    let mut acct_latest: Vec<Option<ConnectionStats>> = Vec::new();
    let (mut acct_t0, mut acct_t) = (0u64, 0u64);
    let mut send_fail = 0u64;
    let send_msg = |hub: &mut LockfreeEndpoint, i: usize, fail: &mut u64| -> u64 {
        let mut mm = msg(MAGIC_PULSE, i as u32, i as u16, 0, size_of(i));
        stamp(&mut mm);
        let t = hdr(&mm).3;
        let dl = Instant::now() + Duration::from_secs(5);
        while !hub.try_send(keys[i], 0, Dscp::BestEffort, &mut mm) {
            *fail += 1;
            assert!(Instant::now() < dl, "try_send refused for 5 s");
            std::hint::spin_loop();
        }
        t
    };

    // Phase 1: connect. S1/S2: all measured conns. S3: the bulk conns only.
    let first: Vec<usize> = if sc == "s3" { (m..nconn).collect() } else { (0..m).collect() };
    for &i in &first {
        t_conn[i] = now_ns();
        connect(&mut hub, i);
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while first.iter().any(|&i| t_up[i] == 0) {
        while let Some(ev) = hub.try_recv() {
            match ev {
                Event::Connected { peer, .. } => {
                    if let Some(&i) = idx_of.get(&peer) {
                        t_up[i] = now_ns();
                    }
                }
                Event::ConnectFailed { address, .. } => eprintln!("connect failed: {address:?}"),
                _ => {}
            }
        }
        assert!(Instant::now() < deadline, "connect timed out");
        std::hint::spin_loop();
    }
    // S1/S2: the same instant, right after the last handshake.
    if sc != "s3" {
        for i in 0..m {
            t_send[i] = send_msg(&mut hub, i, &mut send_fail);
        }
    }
    let t_phase = now_ns();
    let t_join = t_phase + (cfg.join_at_s * 1e9) as u64; // S3 only
    let mut joined = false;
    println!("START label={label} scenario={sc} conns={nconn} measured={m} size={} unix_ms={}", cfg.size,
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis());
    let bulk_msg = 16 * 1024;
    let mut next_stats = 0u64;
    let timeout_ns = (cfg.timeout_s * 1e9) as u64;
    RUN_T0_NS.store(t_phase, Ordering::Relaxed);
    start_watchdog(label.clone(), cfg.timeout_s + cfg.join_at_s + arg(&argv, "--wall-margin-s", 60.0) + 30.0);
    let mut closed = vec![false; nconn];
    let mut end_at: Option<u64> = None;
    loop {
        let t = now_ns();
        // S3: bulk top-up, joiner connect.
        for b in m..nconn {
            if closed[b] {
                continue;
            }
            let open = refill(&mut hub, keys[b], 2 * bulk_msg as u64, || {
                let mut mm = msg(MAGIC_BULK, 0, b as u16, 0, bulk_msg);
                stamp(&mut mm);
                mm
            });
            if !open {
                closed[b] = true;
                eprintln!("hub: bulk peer c{b} is closed (try_send dropped as unknown) at t_s={:.3}; refill stopped", run_t_s());
            }
        }
        if sc == "s3" && !joined && t >= t_join {
            joined = true;
            t_conn[0] = now_ns();
            connect(&mut hub, 0);
        }
        if t >= next_stats {
            hub.request_protocol_stats();
            next_stats = t + stats_ms * 1_000_000;
        }
        if let Some(pull) = hub.try_protocol_stats() {
            let ts = now_ns();
            for (k, s) in pull.connection_stats.iter() {
                if let Some(&i) = idx_of.get(k) {
                    if acct_latest.len() <= i {
                        acct_latest.resize(i + 1, None);
                    }
                    acct_latest[i] = Some(*s);
                    if acct_t0 == 0 {
                        acct_t0 = ts;
                    }
                    acct_t = ts;
                    samples.push(Samp {
                        ts,
                        conn: i as u16,
                        sent: s.packets_sent,
                        bytes: s.bytes_sent,
                        lost: s.packets_lost,
                        acked: s.packets_acked,
                        rate: s.cc_rate_upps / 1_000_000,
                        tu: s.udp_payload_tu,
                        repairs: repairs(s),
                        spurious: s.spurious_losses,
                    });
                }
            }
        }
        while let Some(ev) = hub.try_recv() {
            match ev {
                Event::ReceiveMaximum { .. } => {}
                Event::Connected { peer, .. } => {
                    if let Some(&i) = idx_of.get(&peer) {
                        if closed[i] {
                            closed[i] = false;
                            note_reconnect("hub", &format!("c{i}"));
                        }
                        if i == 0 && sc == "s3" && t_up[0] == 0 {
                            t_up[0] = now_ns();
                            t_send[0] = send_msg(&mut hub, 0, &mut send_fail);
                        }
                    }
                }
                Event::Message { data, .. } => {
                    if data.len() >= 24 {
                        let (magic, seq, _, _) = hdr(&data);
                        if magic == MAGIC_ECHO && (seq as usize) < m && compl[seq as usize].is_none() {
                            compl[seq as usize] = Some(now_ns());
                            if echo_is_repeat(&data) {
                                echo_rep += 1;
                            }
                        }
                    }
                }
                Event::Disconnected { peer, reason } => {
                    let i = idx_of.get(&peer).copied();
                    if let Some(i) = i {
                        closed[i] = true;
                    }
                    note_disconnect("hub", &i.map_or(format!("{peer:?}"), |i| format!("c{i}")), &format!("{reason:?}"));
                }
                Event::ConnectFailed { address, reason } => {
                    let k = address.connection_key();
                    let w = idx_of.get(&k).map_or(format!("{k:?}"), |i| format!("c{i}"));
                    note_disconnect("hub", &w, &format!("ConnectFailed({reason:?})"));
                }
            }
        }
        let all_done = if remote.is_some() {
            compl.iter().all(|c| c.is_some())
        } else {
            done_count.load(Ordering::Acquire) >= m
        };
        let t0 = if sc == "s3" { t_join } else { t_phase };
        if end_at.is_none() && (all_done || t > t0 + timeout_ns) && (sc != "s3" || joined) {
            // S3 keeps the bulk running 5 s after the join (the "after" window), at least until done.
            end_at = Some(if sc == "s3" { (t + 300_000_000).max(t_join + 5_000_000_000) } else { t + 300_000_000 });
        }
        if end_at.is_some_and(|e| t >= e) {
            break;
        }
        spin_until((t + 200_000).min(next_stats));
    }
    stop_rx.store(true, Ordering::Release);
    let rx = rx_join.map(|j| j.join().unwrap());
    let sh = shaper.map(|s| s.finish());
    drop(workers);
    if let Some(rx) = &rx {
        for &(c, t) in &rx.done {
            if (c as usize) < m && compl[c as usize].is_none() {
                compl[c as usize] = Some(t);
            }
        }
    }

    // ---- per-connection metrics
    let ns_per_byte = 8e9 / (cfg.rate_mbit * 1e6);
    let delay_ns = (cfg.delay_ms * 1e6) as u64;
    let ms = |x: u64| x as f64 / 1e6;
    let c_ms: Vec<f64> = (0..m).filter_map(|i| compl[i].map(|c| ms(c.saturating_sub(t_send[i])))).collect();
    // Per message: index, size, completion ms (or "na"), sorted by completion.
    {
        let mut v: Vec<(usize, Option<f64>)> = (0..m).map(|i| (i, compl[i].map(|c| ms(c.saturating_sub(t_send[i]))))).collect();
        v.sort_by(|a, b| a.1.unwrap_or(f64::MAX).partial_cmp(&b.1.unwrap_or(f64::MAX)).unwrap());
        let list: Vec<String> = v.iter().map(|(i, c)| format!("{i}:{}:{}", size_of(*i), c.map_or("na".into(), |c| format!("{c:.0}")))).collect();
        println!("COMPL label={label} list={}", list.join(","));
    }
    let mut f64k = Vec::new();
    let mut f64k_ack = Vec::new();
    let recs: &[PktRec] = sh.as_ref().map(|s| &s.recs[..]).unwrap_or(&[]);
    for i in 0..m {
        if t_send[i] == 0 {
            continue;
        }
        let mut cum = 0u64;
        for r in recs.iter().filter(|r| r.conn as usize == i && r.t >= t_send[i] && r.drop == 0) {
            cum += r.wire as u64;
            if cum >= 65536 {
                let fin = r.t + r.wait_ns + (r.wire as f64 * ns_per_byte) as u64 + delay_ns;
                f64k.push(ms(fin - t_send[i]));
                break;
            }
        }
        let s_i: Vec<&Samp> = samples.iter().filter(|s| s.conn as usize == i).collect();
        let base = s_i.iter().rev().find(|s| s.ts <= t_send[i]).map(|s| s.acked).unwrap_or(0);
        if let Some(s) = s_i.iter().find(|s| s.ts >= t_send[i] && (s.acked - base) * s.tu.max(1) >= 65536) {
            f64k_ack.push(ms(s.ts - t_send[i]));
        }
    }
    let first_send = t_send.iter().copied().filter(|&t| t > 0).min().unwrap_or(0);
    let total_ms = if compl.iter().all(|c| c.is_some()) {
        format!("{:.1}", ms(compl.iter().map(|c| c.unwrap()).max().unwrap() - first_send))
    } else {
        "na".to_string()
    };
    let ideal_ms = if rate_known > 0.0 {
        format!("{:.1}", (m * cfg.size) as f64 * 8.0 / (rate_known * 1e6) * 1e3 + cfg.delay_ms * remote.is_none() as u8 as f64)
    } else {
        "na".to_string()
    };
    // Shaper: measured conns' packets after their send; drops and queue peak for everything after first_send.
    let meas = |r: &&PktRec| (r.conn as usize) < m && r.t >= t_send[r.conn as usize] && t_send[r.conn as usize] > 0;
    let fwd_wire: u64 = recs.iter().filter(meas).filter(|r| r.drop == 0).map(|r| r.wire as u64).sum();
    let drops_meas = recs.iter().filter(meas).filter(|r| r.drop == 1).count();
    let after = |r: &&PktRec| r.t >= first_send;
    let drops_all = recs.iter().filter(after).filter(|r| r.drop == 1).count();
    let qpeak = recs.iter().filter(after).map(|r| r.backlog as u64).max().unwrap_or(0) as f64 * ns_per_byte / 1e6;
    let (late99, latemax) = match &sh {
        Some(s) => {
            let mut l = s.lateness_ns.clone();
            (pct(&mut l.clone(), 0.99), pct(&mut l, 1.0))
        }
        None => (0, 0),
    };
    // STP counters of the measured conns: last sample minus the last sample before the send.
    let delta = |i: usize, f: fn(&Samp) -> u64| -> u64 {
        let s_i: Vec<&Samp> = samples.iter().filter(|s| s.conn as usize == i).collect();
        let b = s_i.iter().rev().find(|s| s.ts <= t_send[i]).map(|s| f(s)).unwrap_or(0);
        s_i.last().map(|s| f(s) - b).unwrap_or(0)
    };
    let lost: u64 = (0..m).map(|i| delta(i, |s| s.lost)).sum();
    let rep: u64 = (0..m).map(|i| delta(i, |s| s.repairs)).sum();
    let spur: u64 = (0..m).map(|i| delta(i, |s| s.spurious)).sum();
    let pk: u64 = (0..m).map(|i| delta(i, |s| s.sent)).sum();
    let hs: Vec<u64> = (0..m).map(|i| t_up[i]).filter(|&t| t > 0).collect();
    let hs_spread = ms(hs.iter().max().unwrap_or(&0) - hs.iter().min().unwrap_or(&0));
    let hs_ms: Vec<f64> = (0..m).filter(|&i| t_up[i] > 0).map(|i| ms(t_up[i] - t_conn[i])).collect();
    let ndone = c_ms.len();

    // ---- S3: the bulk conns before / after the join.
    let mut s3 = String::new();
    if sc == "s3" {
        let w = 5_000_000_000u64;
        let at = |i: usize, t: u64, f: fn(&Samp) -> u64| -> u64 {
            samples.iter().filter(|s| s.conn as usize == i && s.ts <= t).last().map(|s| f(s)).unwrap_or(0)
        };
        let win = |a: u64, b: u64, f: fn(&Samp) -> u64| -> u64 { (m..nconn).map(|i| at(i, b, f).saturating_sub(at(i, a, f))).sum() };
        let (bl_b, bl_a) = (win(t_join - w, t_join, |s| s.lost), win(t_join, t_join + w, |s| s.lost));
        let (bs_b, bs_a) = (win(t_join - w, t_join, |s| s.sent), win(t_join, t_join + w, |s| s.sent));
        let bd = |a: u64, b: u64| recs.iter().filter(|r| r.conn as usize >= m && r.t >= a && r.t < b && r.drop == 1).count();
        let mbit = |a: u64, b: u64| -> String {
            match &rx {
                Some(rx) => {
                    let bytes: u64 = rx.bulk.iter().map(|v| ((a / 100_000_000) as usize..(b / 100_000_000) as usize).map(|k| v.get(k).copied().unwrap_or(0)).sum::<u64>()).sum();
                    format!("{:.2}", bytes as f64 * 8.0 / ((b - a) as f64 / 1e9) / 1e6)
                }
                None => {
                    // remote: acked packets x tu
                    let tu = samples.last().map(|s| s.tu).unwrap_or(1200);
                    format!("{:.2}~", win(a, b, |s| s.acked) as f64 * tu as f64 * 8.0 / ((b - a) as f64 / 1e9) / 1e6)
                }
            }
        };
        s3 = format!(
            " join_hs_ms={:.1} bulk_conns={nb} bulk_mbit_before={} bulk_mbit_after={} bulk_lost_before={bl_b} bulk_lost_after={bl_a} bulk_loss%_before={:.2} bulk_loss%_after={:.2} bulk_drops_before={} bulk_drops_after={}",
            if t_up[0] > 0 { ms(t_up[0] - t_conn[0]) } else { f64::NAN },
            mbit(t_join - w, t_join), mbit(t_join, t_join + w),
            bl_b as f64 * 100.0 / bs_b.max(1) as f64, bl_a as f64 * 100.0 / bs_a.max(1) as f64,
            bd(t_join - w, t_join), bd(t_join, t_join + w)
        );
    }

    // ---- startup.csv
    if let Some(d) = cfg.out.as_ref() {
        std::fs::create_dir_all(d).unwrap();
        let nb10 = (startup_ms / 10).max(1) as usize;
        let mut f = std::io::BufWriter::new(std::fs::File::create(format!("{d}/startup.csv")).unwrap());
        writeln!(f, "t_ms,conn,shaper_pkts,shaper_wireB,shaper_drops,stats_pkts,stats_bytes,rate_pps").unwrap();
        for i in 0..m {
            if t_send[i] == 0 {
                continue;
            }
            let t0 = t_send[i];
            let mut sp = vec![(0u64, 0u64, 0u64); nb10];
            for r in recs.iter().filter(|r| r.conn as usize == i && r.t >= t0) {
                let b = ((r.t - t0) / 10_000_000) as usize;
                if b < nb10 {
                    sp[b].0 += 1;
                    sp[b].1 += r.wire as u64;
                    sp[b].2 += (r.drop == 1) as u64;
                }
            }
            let mut st = vec![(0u64, 0u64, None::<u64>); nb10];
            let s_i: Vec<&Samp> = samples.iter().filter(|s| s.conn as usize == i).collect();
            let mut prev = s_i.iter().rev().find(|s| s.ts <= t0).map(|s| (s.sent, s.bytes)).unwrap_or((0, 0));
            for s in s_i.iter().filter(|s| s.ts > t0) {
                let b = ((s.ts - t0) / 10_000_000) as usize;
                if b >= nb10 {
                    break;
                }
                st[b].0 += s.sent - prev.0;
                st[b].1 += s.bytes - prev.1;
                st[b].2 = Some(s.rate);
                prev = (s.sent, s.bytes);
            }
            for b in 0..nb10 {
                let (p, w, dr) = if remote.is_some() { ("".into(), "".into(), "".into()) } else { (sp[b].0.to_string(), sp[b].1.to_string(), sp[b].2.to_string()) };
                writeln!(f, "{},{i},{p},{w},{dr},{},{},{}", b * 10, st[b].0, st[b].1, st[b].2.map_or(String::new(), |r| r.to_string())).unwrap();
            }
        }
    }
    let fmt = |v: &[f64], p: f64| if v.is_empty() { "na".to_string() } else { format!("{:.1}", q(v, p)) };
    println!(
        "SUMMARY label={label} scenario={sc} mode={} n={m} size={} rate_mbit={} queue_B={} delay_ms={} out_total={:?} done={ndone}/{m} msg_loss%={:.2} compl_src={} echo_rep={echo_rep} compl_p50_ms={} compl_p99_ms={} compl_max_ms={} first64k_p50_ms={} first64k_max_ms={} first64kack_p50_ms={} first64kack_max_ms={} total_ms={total_ms} ideal_ms={ideal_ms} wire_ms={} \
lost_pkts={lost} spurious={spur} repairs={rep} stp_pkts={pk} drops={drops_meas} drops_all={drops_all} qpeak_ms={:.1} hs_p50_ms={} hs_spread_ms={hs_spread:.1} send_fail={send_fail} shaper_late_p99_us={:.0} shaper_late_max_us={:.0}{s3}{}",
        if remote.is_some() { "remote" } else { "local" },
        cfg.size, cfg.rate_mbit, cfg.queue_bytes, cfg.delay_ms, cfg.out_total_pps,
        (m - ndone) as f64 * 100.0 / m as f64,
        if remote.is_some() { "echo5" } else { "oneway" },
        fmt(&c_ms, 0.5), fmt(&c_ms, 0.99), fmt(&c_ms, 1.0), fmt(&f64k, 0.5), fmt(&f64k, 1.0), fmt(&f64k_ack, 0.5), fmt(&f64k_ack, 1.0),
        if remote.is_some() { "na".to_string() } else { format!("{:.1}", fwd_wire as f64 * ns_per_byte / 1e6) },
        qpeak, fmt(&hs_ms, 0.5), late99 as f64 / 1e3, latemax as f64 / 1e3,
        ack_acct(&acct_latest, &[], acct_t.saturating_sub(acct_t0) as f64 / 1e9)
            + &closed_summary()
    );
}

/// Hub ACK accounting for the SUMMARY line: rates per second between two stats snapshots of the hub's connections
/// (`b` earlier, `a` later; a connection missing in `b` counts from zero).
pub fn ack_acct(a: &[Option<ConnectionStats>], b: &[Option<ConnectionStats>], secs: f64) -> String {
    let secs = secs.max(1e-3);
    let (mut ack, mut pkts, mut dup, mut rxp, mut conns) = (0u64, 0u64, 0u64, 0u64, 0u64);
    for (i, l) in a.iter().enumerate() {
        let Some(l) = l else { continue };
        let z = ConnectionStats::default();
        let o = b.get(i).and_then(|x| x.as_ref()).unwrap_or(&z);
        conns += 1;
        ack += l.ack_packets_sent.saturating_sub(o.ack_packets_sent);
        pkts += l.packets_sent.saturating_sub(o.packets_sent);
        dup += l.rx_duplicates.saturating_sub(o.rx_duplicates);
        rxp += l.rx_packets.saturating_sub(o.rx_packets);
    }
    format!(
        " acct_s={secs:.1} acct_conns={conns} hub_ack_pps={:.1} hub_pkts_pps={:.1} hub_rx_pps={:.1} hub_rxdup={dup}",
        ack as f64 / secs, pkts as f64 / secs, rxp as f64 / secs
    )
}

/// S4 ONE TRANSFER AMONG IDLE PEERS `--scenario s4 --n N --size B [--dir out|in] [--worn 1] [--bg-pulse 1]`.
/// The hub connects to peers 1..N (spread over `--conn-spread-ms`, default 2000), waits until all are
/// up, optionally wears the window (`--worn 1`: peers 1..N each get one `--worn-size` (4096) message at the
/// same instant, until all are delivered or `--worn-max-s` (20) passed), then idles `--idle-s` (default 3),
/// connects peer 0 and sends ONE B-byte message on connection 0: `--dir out` hub -> peer 0 (case A), `--dir in` peer 0 -> hub (case B, local only).
/// Connection 0 carries no application data before its message in either history. `--bg-pulse 1`: from the
/// end of the busy period on, peers 1..N each get one 1000-byte message per second (staggered).
/// Peer 0 connects only after the idle period (a NEW connection); its message goes when it is up.
/// SUMMARY keys: compl_ms (local out: received by peer 0's application; in: by the hub's; remote out: echo),
/// f64ack_ms (sender's stats: packets_acked x tu >= 65536), exit_ms/exit_pps (first sender stats sample with
/// startup done, and its cc rate), refusals (hub gate refusals of conn 0), ack_pps (ACK-only datagrams the
/// hub sent conn 0 per second of the transfer), spurious/lost (sender's counters), t_send_rel_ms /
/// t_end_rel_ms (transfer window, ms since the hub pump started: POOLWIN log t_ms is on about that clock).
fn idle_run(cfg: Cfg) {
    let argv: Vec<String> = std::env::args().collect();
    let dir_in = arg(&argv, "--dir", "out".to_string()) == "in";
    let worn = arg(&argv, "--worn", 0u32) == 1;
    let worn_size: usize = arg(&argv, "--worn-size", 4096);
    let worn_max_s: u64 = arg(&argv, "--worn-max-s", 20);
    let bg = arg(&argv, "--bg-pulse", 0u32) == 1;
    let idle_s: f64 = arg(&argv, "--idle-s", 3.0);
    let spread_ms: u64 = arg(&argv, "--conn-spread-ms", 2000);
    let stats_ms: u64 = arg(&argv, "--stats-ms", 10);
    let n = cfg.n.max(1);
    let remote: Option<Vec<STPAddress>> = cfg.remote.as_ref().map(|f| {
        std::fs::read_to_string(f)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| STPAddress::parse(l.trim()).unwrap_or_else(|| panic!("bad address {l}")))
            .collect()
    });
    assert!(!(dir_in && remote.is_some()), "--dir in needs local peers");
    let stop_rx = Arc::new(AtomicBool::new(false));
    let done_count = Arc::new(AtomicUsize::new(0));
    let meas_rx = Arc::new(AtomicU64::new(0));
    let (mut workers, mut shaper, mut rx_join, mut peer0) = (Vec::new(), None, None, None);
    let hub_port = free_port();
    let targets: Vec<STPAddress> = if let Some(r) = &remote {
        assert!(r.len() >= n, "need {n} peer addresses");
        r[..n].to_vec()
    } else {
        let (mut eps, mut addrs, mut keys) = (Vec::new(), Vec::new(), Vec::new());
        for i in 0..n {
            let port = free_port();
            let (pump, ep, key) = scen_pump(port, None, cfg.size);
            workers.push(Worker::start(pump, format!("peer{i}")));
            if i == 0 && dir_in {
                peer0 = Some(ep);
            } else {
                eps.push(ep);
            }
            addrs.push(SocketAddr::new(Ipv6Addr::LOCALHOST.into(), port));
            keys.push(key);
        }
        let (sh, sports) = Shaper::start(ShaperCfg::from_cfg(&cfg), SocketAddr::new(Ipv6Addr::LOCALHOST.into(), hub_port), addrs);
        shaper = Some(sh);
        let (st, dc, mr) = (stop_rx.clone(), done_count.clone(), meas_rx.clone());
        rx_join = Some(std::thread::Builder::new().name("peers-app".into()).spawn(move || rx_loop(eps, st, dc, mr)).unwrap());
        (0..n).map(|i| STPAddress::from(Ipv6Addr::LOCALHOST, sports[i], &keys[i])).collect()
    };
    let (hpump, mut hub, hkey) = scen_pump(hub_port, cfg.out_total_pps, cfg.size);
    let t_hub = now_ns();
    workers.push(Worker::start(hpump, "hub".into()));
    let keys: Vec<ConnectionKey> = targets.iter().map(|a| a.connection_key()).collect();
    let k0 = keys[0];

    // Everything the main loop does while waiting: hub events, peer 0 events, background pulses, stats.
    struct St {
        up: usize,
        hubkey0: Option<ConnectionKey>,
        compl: u64,
        echoes: usize,
        bg_next: Vec<u64>,
        next_stats: u64,
        hub_s: Vec<(u64, ConnectionStats)>,
        p0_s: Vec<(u64, ConnectionStats)>,
    }
    let mut s = St { up: 0, hubkey0: None, compl: 0, echoes: 0, bg_next: Vec::new(), next_stats: 0, hub_s: Vec::new(), p0_s: Vec::new() };
    let poll = |s: &mut St, hub: &mut LockfreeEndpoint, peer0: &mut Option<LockfreeEndpoint>, measuring: bool| {
        let t = now_ns();
        for (j, nx) in s.bg_next.iter_mut().enumerate() {
            if t >= *nx {
                let mut mm = msg(MAGIC_PULSE, 1, (j + 1) as u16, 0, 1000);
                stamp(&mut mm);
                let _ = hub.try_send(keys[j + 1], 0, Dscp::BestEffort, &mut mm);
                *nx += 1_000_000_000;
            }
        }
        if measuring && t >= s.next_stats {
            hub.request_protocol_stats();
            if let Some(p) = peer0.as_mut() {
                p.request_protocol_stats();
            }
            s.next_stats = t + stats_ms * 1_000_000;
        }
        if let Some(pull) = hub.try_protocol_stats() {
            if let Some((_, st)) = pull.connection_stats.iter().find(|(k, _)| *k == k0) {
                s.hub_s.push((now_ns(), *st));
            }
        }
        while let Some(ev) = hub.try_recv() {
            match ev {
                Event::Connected { .. } => s.up += 1,
                Event::Message { data, .. } if data.len() >= 24 => {
                    let (magic, seq, _, _) = hdr(&data);
                    if seq == SEQ_MEAS && (magic == MAGIC_ECHO || magic == MAGIC_PULSE) && s.compl == 0 {
                        s.compl = now_ns();
                    } else if magic == MAGIC_ECHO && !echo_is_repeat(&data) {
                        s.echoes += 1;
                    }
                }
                Event::Disconnected { peer, reason } => note_disconnect("hub", &format!("{peer:?}"), &format!("{reason:?}")),
                _ => {}
            }
        }
        if let Some(p) = peer0.as_mut() {
            if let Some(pull) = p.try_protocol_stats() {
                if let Some((_, st)) = pull.connection_stats.iter().next() {
                    s.p0_s.push((now_ns(), *st));
                }
            }
            while let Some(ev) = p.try_recv() {
                if let Event::Connected { peer, .. } = ev {
                    s.hubkey0 = Some(peer);
                }
            }
        }
    };

    // Connect peers 1..n, spread over spread_ms (peer 0 connects after the idle period, see below).
    for i in 1..n {
        let at = now_ns() + spread_ms * 1_000_000 / n as u64;
        let dl = Instant::now() + Duration::from_secs(5);
        while !hub.try_connect(&hkey, targets[i].clone()) {
            assert!(Instant::now() < dl, "control ring stuck");
            std::thread::sleep(Duration::from_millis(1));
        }
        while now_ns() < at {
            poll(&mut s, &mut hub, &mut peer0, false);
            std::thread::sleep(Duration::from_micros(200));
        }
    }
    let dl = Instant::now() + Duration::from_secs(30);
    while s.up < n - 1 {
        poll(&mut s, &mut hub, &mut peer0, false);
        assert!(Instant::now() < dl, "connect timed out");
        std::thread::sleep(Duration::from_micros(200));
    }
    let t_up = now_ns();
    // Busy period: peers 1..n, one worn_size message each at the same instant.
    let mut worn_ms = 0.0;
    let mut worn_done = 0usize;
    if worn && n > 1 {
        let t0 = now_ns();
        for j in 1..n {
            let mut mm = msg(MAGIC_PULSE, 2, j as u16, 0, worn_size);
            stamp(&mut mm);
            let dl = Instant::now() + Duration::from_secs(5);
            while !hub.try_send(keys[j], 0, Dscp::BestEffort, &mut mm) {
                assert!(Instant::now() < dl, "try_send refused for 5 s");
                std::hint::spin_loop();
            }
        }
        let dl = Instant::now() + Duration::from_secs(worn_max_s);
        loop {
            poll(&mut s, &mut hub, &mut peer0, false);
            let done = if remote.is_some() { s.echoes >= n - 1 } else { done_count.load(Ordering::Acquire) >= n - 1 };
            if std::env::var_os("S4_DEBUG").is_some() && now_ns() % 1_000_000_000 < 300_000 {
                eprintln!("WORN t={:.1} done={} echoes={}", (now_ns() - t0) as f64 / 1e9, done_count.load(Ordering::Acquire), s.echoes);
            }
            if done || Instant::now() > dl {
                break;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        worn_ms = (now_ns() - t0) as f64 / 1e6;
        worn_done = if remote.is_some() { s.echoes } else { done_count.load(Ordering::Acquire) };
    }
    if bg {
        let t = now_ns();
        s.bg_next = (1..n).map(|j| t + j as u64 * 1_000_000_000 / n as u64).collect();
    }
    let idle_end = now_ns() + (idle_s * 1e9) as u64;
    while now_ns() < idle_end {
        poll(&mut s, &mut hub, &mut peer0, true);
        std::thread::sleep(Duration::from_micros(200));
    }
    // Peer 0: a new connection, connected now; its message goes as soon as the handshake is done.
    let t_conn0 = now_ns();
    let dl = Instant::now() + Duration::from_secs(5);
    while !hub.try_connect(&hkey, targets[0].clone()) {
        assert!(Instant::now() < dl, "control ring stuck");
        std::thread::sleep(Duration::from_millis(1));
    }
    let dl = Instant::now() + Duration::from_secs(30);
    while s.up < n || (dir_in && s.hubkey0.is_none()) {
        poll(&mut s, &mut hub, &mut peer0, true);
        assert!(Instant::now() < dl, "connect of peer 0 timed out");
        std::thread::sleep(Duration::from_micros(50));
    }
    let conn0_ms = (now_ns() - t_conn0) as f64 / 1e6;
    // The measured transfer.
    let mut mm = msg(MAGIC_PULSE, SEQ_MEAS, 0, 0, cfg.size);
    stamp(&mut mm);
    let t_send = hdr(&mm).3;
    let dl = Instant::now() + Duration::from_secs(5);
    loop {
        let ok = match peer0.as_mut() {
            Some(p) => p.try_send(s.hubkey0.unwrap(), 0, Dscp::BestEffort, &mut mm),
            None => hub.try_send(k0, 0, Dscp::BestEffort, &mut mm),
        };
        if ok {
            break;
        }
        assert!(Instant::now() < dl, "try_send refused for 5 s");
    }
    println!("START label={} scenario=s4 n={n} size={} dir={} worn={worn} bg={bg} worn_ms={worn_ms:.0}", cfg.label, cfg.size, if dir_in { "in" } else { "out" });
    let timeout_ns = (cfg.timeout_s * 1e9) as u64;
    let mut end_at = None;
    loop {
        poll(&mut s, &mut hub, &mut peer0, true);
        let t = now_ns();
        if s.compl == 0 && remote.is_none() && !dir_in {
            s.compl = meas_rx.load(Ordering::Acquire);
        }
        if end_at.is_none() && (s.compl != 0 || t > t_send + timeout_ns) {
            end_at = Some(t + 300_000_000);
        }
        if end_at.is_some_and(|e| t >= e) {
            break;
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    stop_rx.store(true, Ordering::Release);
    if let Some(j) = rx_join {
        let _ = j.join();
    }
    let sh = shaper.map(|s| s.finish());
    drop(workers);

    let ms = |x: u64| x as f64 / 1e6;
    let fmtn = |v: Option<f64>| v.map_or("na".to_string(), |x| format!("{x:.1}"));
    let compl = (s.compl != 0).then(|| s.compl);
    let t_end = compl.unwrap_or(t_send + timeout_ns);
    // Sender's view: hub conn 0 (out) or peer 0's connection (in).
    let snd = if dir_in { &s.p0_s } else { &s.hub_s };
    let before = |v: &Vec<(u64, ConnectionStats)>| v.iter().rev().find(|x| x.0 <= t_send).map(|x| x.1).unwrap_or_default();
    let at_end = |v: &Vec<(u64, ConnectionStats)>| v.iter().rev().find(|x| x.0 <= t_end + 20_000_000).or(v.last()).map(|x| x.1).unwrap_or_default();
    let (sb, se) = (before(snd), at_end(snd));
    let f64ack = snd.iter().find(|x| x.0 >= t_send && (x.1.packets_acked - sb.packets_acked) * x.1.udp_payload_tu.max(1) >= 65536).map(|x| ms(x.0 - t_send));
    let (hb, he) = (before(&s.hub_s), at_end(&s.hub_s));
    let secs = ms(t_end - t_send) / 1e3;
    let late99 = sh.as_ref().map(|s| pct(&mut s.lateness_ns.clone(), 0.99)).unwrap_or(0);
    println!(
        "SUMMARY label={} scenario=s4 n={n} size={} dir={} worn={worn} bg={bg} delay_ms={} compl_ms={} f64ack_ms={} \
ack_pps={:.1} hub_pkts_pps={:.1} spurious={} lost={} worn_ms={worn_ms:.0} worn_done={worn_done} conn0_ms={conn0_ms:.0} up_ms={:.0} t_send_rel_ms={:.0} t_end_rel_ms={:.0} shaper_late_p99_us={:.0}",
        cfg.label, cfg.size, if dir_in { "in" } else { "out" }, cfg.delay_ms,
        fmtn(compl.map(|c| ms(c - t_send))), fmtn(f64ack),
        (he.ack_packets_sent - hb.ack_packets_sent) as f64 / secs, (he.packets_sent - hb.packets_sent) as f64 / secs,
        se.spurious_losses - sb.spurious_losses, se.packets_lost - sb.packets_lost,
        ms(t_up - t_hub), ms(t_send - t_hub), ms(t_end - t_hub), late99 as f64 / 1e3,
    );
}
