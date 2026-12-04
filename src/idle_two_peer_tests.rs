use super::*;

// Real native peers, real delayed loopback wire, no fabricated ACKs. Only the
// established TU/RTT state is seeded; the 60 s healthy warmup is fully native.
#[test]
#[ignore = "real-time two-peer delayed wire; run explicitly"]
fn idle_two_real_peers_four_second_blackhole() {
    let rtt_ms = std::env::var("STP_IDLE_TWO_PEER_RTT_MS").ok()
        .map_or(4000, |s| s.parse::<u64>().unwrap());
    let rtt_ns = rtt_ms * 1_000_000;
    let symmetric = std::env::var_os("STP_IDLE_TWO_PEER_SYMMETRIC").is_some();
    let healthy_only = std::env::var_os("STP_IDLE_TWO_PEER_HEALTHY_ONLY").is_some();
    let (a, b) = (key(81), key(82));
    let (ap, bp) = (free_port(), free_port());
    let (mut p, mut pe) = pump(&a, ap, 128);
    let (mut q, mut qe) = pump(&b, bp, 128);
    let left = socket();
    let right = socket();
    assert!(pe.try_connect(address(&b, left.local_addr().unwrap().port())));
    let mut pending = VecDeque::new();
    let mut scratch = [0; 65536];
    let mut probes = [0usize; 2];
    let mut dropped = [0usize; 2];
    let mut first_drop = None;
    let start = Instant::now();
    let mut wire = |delay: Duration, blackhole: bool, phase: Instant| {
        for (side, source) in [(0, &left), (1, &right)] {
            while let Ok((n, _)) = source.recv_from(&mut scratch) {
                // Connected non-ACK packets have at least the 512 B TU floor.
                if n >= 512 { probes[side] += 1; }
                if blackhole && (side == 0 || symmetric) && n > 512 {
                    dropped[side] += 1;
                    first_drop.get_or_insert(phase.elapsed());
                    continue;
                }
                pending.push_back((Instant::now() + delay, side, scratch[..n].to_vec()));
            }
        }
        while pending.front().is_some_and(|(due, _, _)| *due <= Instant::now()) {
            let (_, side, packet) = pending.pop_front().unwrap();
            if side == 0 {
                right.send_to(&packet, (Ipv6Addr::LOCALHOST, bp)).unwrap();
            } else {
                left.send_to(&packet, (Ipv6Addr::LOCALHOST, ap)).unwrap();
            }
        }
    };
    let mut connected = [false; 2];
    while start.elapsed() < Duration::from_secs(3) && !connected.iter().all(|v| *v) {
        wire(Duration::ZERO, false, start);
        drive(&mut p, 1);
        drive(&mut q, 1);
        for (side, app) in [(0, &mut pe), (1, &mut qe)] {
            for event in drain(app) {
                match event {
                    RingEvent::Connected { .. } => connected[side] = true,
                    _ => panic!("unexpected handshake event"),
                }
            }
        }
    }
    assert!(connected.iter().all(|v| *v), "proxy handshake did not finish");
    for port in [ap, bp] {
        TU_ACK_RECEIVE_HOOKS.with(|hooks| hooks.borrow_mut().insert(port, Box::new(
            move |connections, _, _| {
                assert_eq!(connections.len(), 1);
                let c = connections.values_mut().next().unwrap();
                let ConnectionState::Connected(state) = &mut c.connection_state else { panic!() };
                let now = monotonic_clock_ns();
                // Retire handshake/startup flight while its original upward-probe
                // classification still exists (upward probes do not count in CC flight).
                drain_outage_until(state, &mut c.unreliable_send_buffer,
                    state.send_sequence_number, now, c.two_byte_send_prefix, None);
                state.current_tu = 1452;
                state.recovery = crate::mtu_recovery::Recovery::new_connection(now, 1452);
                state.recovery.startup_cancel();
                state.tu_assessment_settled = true;
                state.tu_probe_sequence_number = u64::MAX;
                state.deferred_tu = None;
                state.RTT_mean = (rtt_ms * 10) as u16;
                state.loss_timer.observe(rtt_ns);
                // No fabricated Recovery records: native delayed receipts train
                // it throughout the healthy warmup. Keep native sequence space.
                state.last_sent_data_packet = now;
                state.last_ack_received_time = now;
                state.outage.pending_since_ns = None;
                state.application_send_frontier = state.send_sequence_number;
                state.active_send_frontier = state.send_sequence_number;
            }
        )));
    }
    drive(&mut p, 1);
    drive(&mut q, 1);
    let healthy_start = Instant::now();
    let mut first_outage = [None; 2];
    let mut first_shift = [None; 2];
    let mut health_outages = [0usize; 2];
    let mut last_outage = [false; 2];
    let mut final_state = [(1452, false, 40000u16); 2];
    let mut loss_start = None;
    while healthy_start.elapsed() < Duration::from_secs(if healthy_only { 60 } else { 100 }) {
        let blackhole = !healthy_only && healthy_start.elapsed() >= Duration::from_secs(60);
        let phase = if blackhole { *loss_start.get_or_insert_with(Instant::now) } else { healthy_start };
        wire(Duration::from_millis(rtt_ms / 2), blackhole, phase);
        drive(&mut p, 1);
        drive(&mut q, 1);
        for (side, port) in [(0, ap), (1, bp)] {
            let observed = std::rc::Rc::new(std::cell::Cell::new(None));
            let capture = observed.clone();
            TU_ACK_RECEIVE_HOOKS.with(|hooks| hooks.borrow_mut().insert(port, Box::new(
                move |connections, _, _| {
                    assert_eq!(connections.len(), 1);
                    let c = connections.values().next().unwrap();
                    let ConnectionState::Connected(state) = &c.connection_state else { panic!() };
                    capture.set(Some((state.current_tu, state.outage.since_ns.is_some(), state.RTT_mean)));
                }
            )));
            drive(if side == 0 { &mut p } else { &mut q }, 1);
            if let Some(state) = observed.get() {
                final_state[side] = state;
                if state.1 && !last_outage[side] {
                    if blackhole { first_outage[side].get_or_insert(phase.elapsed()); }
                    else { health_outages[side] += 1; }
                }
                last_outage[side] = state.1;
                if blackhole && state.0 == 512 { first_shift[side].get_or_insert(phase.elapsed()); }
            }
        }
        for app in [&mut pe, &mut qe] {
            assert!(drain(app).is_empty(), "idle wire must not deliver application events");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(wire);
    eprintln!("IDLE_TWO_PEERS rtt_ms={rtt_ms} symmetric={symmetric} first_drop={first_drop:?} outage={first_outage:?} shift={first_shift:?} final={final_state:?} probes={probes:?} dropped={dropped:?} healthy_outages={health_outages:?}");
    if healthy_only {
        assert!(final_state.iter().all(|state| state.0 == 1452));
    } else {
        assert!(first_drop.is_some());
        assert!(first_shift[0].is_some(), "sender must downshift, with or without outage");
        assert_eq!(final_state[0].0, 512);
    }
}
