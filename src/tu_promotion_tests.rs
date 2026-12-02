// Mid-unit TU invariants and the one-shot startup geometry guard.
// Included in send_error_tests to share its actual framing/sealing helpers.

#[derive(Clone, Debug)]
struct Symbol {
    package: u64,
    len: usize,
    width: usize,
    id: u32,
    data: Vec<u8>,
    segment: Option<FecSegment>,
}
fn symbols(payload: &[u8]) -> Vec<Symbol> {
    let mut p = payload;
    let mut out = Vec::new();
    while let Some((frame, used)) = read_frame(p) {
        if let WireFrame::Fec {
            id: package_id,
            message_len,
            block_bytes,
            block_id,
            data,
            segment,
            ..
        } = frame
        {
            out.push(Symbol {
                package: package_id,
                len: message_len,
                width: block_bytes,
                id: block_id,
                data: data.to_vec(),
                segment,
            });
        }
        p = &p[used..];
    }
    assert!(p.iter().all(|&b| b == 0xff));
    out
}
fn setup(
    magic1: u64,
    tu: u64,
    len: usize,
) -> (
    ConnectionStateConnected,
    Option<ConnectionCipherTriplet>,
    SendQueues,
    Vec<u8>,
) {
    let (mut state, peer) = profile(magic1);
    state.current_tu = tu;
    let mut buf = SendQueues::new(1, (1_000_000, 8 << 20, 8 << 20));
    buf.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 1));
    buf.set_time(10_000_000_000, 20_000_000);
    let source: Vec<u8> = (0..len).map(|i| (i ^ (i / 241)) as u8).collect();
    assert!(buf.submit_messages(0, vec![source.clone()]).is_empty());
    (state, peer, buf, source)
}
fn assert_decode_received(syms: &[Symbol], source: &[u8], omit: Option<u32>) {
    let first = &syms[0];
    let process = crate::receive_memory::ReceiveMemoryBudget::new(64 << 20);
    let budget =
        crate::receive_memory::ReceiveMemoryBudget::connection_with_limit(&process, 32 << 20);
    let workers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (tx, rx) = std::sync::mpsc::channel();
    let mut slot = FecRecvSlot {
        package_id: first.package,
        ..Default::default()
    };
    let mut decoded = None;
    for s in syms.iter().filter(|s| Some(s.id) != omit) {
        assert_eq!(
            (s.package, s.len, s.width),
            (first.package, first.len, first.width)
        );
        if let Some((message, _lease)) = fec_receive_block_waking(
            &mut slot,
            ConnectionKey::default(),
            s.package,
            s.len,
            s.width,
            s.id,
            &s.data,
            &tx,
            &workers,
            &budget,
            None,
        ) {
            decoded = Some(message);
        }
    }
    assert_eq!(decoded.as_deref(), Some(source));
    assert!(rx.try_recv().is_err(), "small units must decode inline");
    assert_eq!(workers.load(std::sync::atomic::Ordering::Acquire), 0);
}

#[test]
fn audit_promotion_mid_unit_keeps_width_and_decoder_recovers_loss() {
    for magic1 in [CONNECT_MAGIC1_PLAIN_TEXT, NOISE] {
        let (mut state, mut peer, mut buf, source) = setup(magic1, 512, 6000);
        let (p, wire) =
            data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_000, false).unwrap();
        assert_eq!(wire.len(), 512);
        let mut all = symbols(&p);
        let old = all[0].clone();
        state.promote_tu(1204, 10_000_000_001);
        let mut packets = 0;
        while let Some((p, wire)) = data_datagram(
            &mut state,
            &mut buf,
            &mut peer,
            10_000_000_002 + packets,
            false,
        ) {
            assert_eq!(wire.len(), 1204);
            let s = symbols(&p);
            assert_eq!(
                s.len(),
                1,
                "one FEC frame per queue per packet even after promotion"
            );
            assert_eq!((s[0].package, s[0].width), (old.package, old.width));
            all.extend(s);
            packets += 1;
            assert!(packets < 1000);
        }
        assert!(all.iter().any(|s| s.id as usize >= s.len.div_ceil(s.width)));
        assert_decode_received(&all, &source, Some(0));
        println!(
            "promotion profile={magic1:#x}: width={} frames={} post-promotion packets={} decode with source 0 lost PASS",
            old.width,
            all.len(),
            packets
        );
    }
}

#[test]
fn audit_drop_after_promotion_restarts_active_unit_and_decodes() {
    for magic1 in [CONNECT_MAGIC1_PLAIN_TEXT, NOISE] {
        let (mut state, mut peer, mut buf, source) = setup(magic1, 512, 6000);
        // A genuine promotion followed by a NEW unit at its larger width.
        state.promote_tu(1452, 10_000_000_000);
        let (p, _) = data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_001, false).unwrap();
        let old = symbols(&p)[0].clone();
        assert!(old.width > 1000);
        state.downshift_for_recovery(false, 10_000_000_002);
        let mut all = Vec::new();
        let mut packets = 0;
        while let Some((p, wire)) = data_datagram(
            &mut state,
            &mut buf,
            &mut peer,
            10_000_000_003 + packets,
            false,
        ) {
            assert_eq!(wire.len(), 512);
            for s in symbols(&p) {
                assert_ne!(s.package, old.package);
                assert!(s.width < old.width);
                all.push(s);
            }
            packets += 1;
            assert!(packets < 1000, "drop must not stall");
        }
        assert_decode_received(&all, &source, Some(0));
        println!(
            "drop profile={magic1:#x}: old package={} width={}, restart package={} width={}, packets={} repair decode PASS",
            old.package, old.width, all[0].package, all[0].width, packets
        );
    }
}

#[test]
fn audit_drop_sealed_large_width_rescue_is_abandoned_without_stall() {
    let (mut state, mut peer, mut buf, _) = setup(NOISE, 512, 6000);
    state.promote_tu(1452, 10_000_000_000);
    let mut seqs = Vec::new();
    while data_datagram(
        &mut state,
        &mut buf,
        &mut peer,
        10_000_000_001 + seqs.len() as u64,
        false,
    )
    .is_some()
    {
        seqs.push(state.send_sequence_number - 1);
        assert!(seqs.len() < 1000);
    }
    assert!(buf.queues[0].p4_sealed);
    assert_eq!(buf.queues[0].fec_retained.len(), 1);
    buf.fec_on_packet_finalized(seqs[0], true);
    assert!(buf.has_unsent_data());
    state.downshift_for_recovery(false, 10_000_000_100);
    assert!(data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_101, false).is_none());
    assert!(!buf.has_unsent_data());
    assert!(buf.queues[0].fec_retained.is_empty());
    assert!(buf.submit_messages(0, vec![vec![42; 6000]]).is_empty());
    let (_, wire) = data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_102, false).unwrap();
    assert_eq!(wire.len(), 512);
    println!(
        "sealed large-width loss top-up: abandoned on shrink, next root sends at 512, no queue stall PASS"
    );
}

#[test]
fn audit_old_small_unit_survives_promotion_then_drop_and_topup() {
    let (mut state, mut peer, mut buf, _) = setup(NOISE, 512, 6000);
    let (p, _) = data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_000, false).unwrap();
    let old = symbols(&p)[0].clone();
    state.promote_tu(1452, 10_000_000_001);
    let (p, wire) = data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_002, false).unwrap();
    assert_eq!(wire.len(), 1452);
    assert_eq!(symbols(&p)[0].width, old.width);
    buf.fec_on_packet_finalized(0, true);
    assert_eq!(buf.queues[0].fec_send_slot.as_ref().unwrap().lost, 1);
    state.downshift_for_recovery(false, 10_000_000_003);
    let mut n = 0;
    while let Some((p, wire)) =
        data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_004 + n, false)
    {
        assert_eq!(wire.len(), 512);
        for s in symbols(&p) {
            assert_eq!((s.package, s.width), (old.package, old.width));
        }
        n += 1;
        assert!(n < 1000);
    }
    assert!(n > 0);
    println!(
        "512-coded unit promoted to1452 then dropped to512 retains identity+width; loss recorded once; drained {n} packets PASS"
    );
}

#[test]
fn audit_900byte_root_does_not_reclassify_to_whole_after_growth() {
    let (mut state, mut peer, mut buf, source) = setup(NOISE, 512, 900);
    let (p, _) = data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_000, false).unwrap();
    let mut all = symbols(&p);
    assert_eq!(all.len(), 1);
    let old = all[0].clone();
    state.promote_tu(1204, 10_000_000_001);
    let mut n = 0;
    while let Some((p, wire)) =
        data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_002 + n, false)
    {
        assert_eq!(wire.len(), 1204);
        assert!(matches!(read_frame(&p).unwrap().0, WireFrame::Fec { .. }));
        let syms = symbols(&p);
        assert_eq!(syms.len(), 1);
        assert_eq!((syms[0].package, syms[0].width), (old.package, old.width));
        all.extend(syms);
        n += 1;
        assert!(n < 1000);
    }
    assert_decode_received(&all, &source, None);
    assert_decode_received(&all, &source, Some(0));
    println!(
        "900byte root: remains FEC same identity+width after promotion, original and repair-only recovery PASS"
    );
}

#[test]
fn audit_segment_restart_preserves_extent_and_frozen_budget() {
    let (mut state, mut peer, mut buf, _) = setup(NOISE, 1452, 400_011);
    buf.set_tu_unresolved(true); // Mirror the pump's unresolved initial-assessment sizing.
    let (p, _) = data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_000, false).unwrap();
    let old = symbols(&p)[0].clone();
    let segment = old.segment.unwrap();
    let budget = buf.queues[0]
        .fec_send_slot
        .as_ref()
        .unwrap()
        .repair_accounting
        .budget
        .clone()
        .unwrap();
    let old_reserved = budget.lock().unwrap().reserved;
    state.downshift_for_recovery(false, 10_000_000_001);
    let (p, wire) = data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_002, false).unwrap();
    let new = symbols(&p)[0].clone();
    assert_eq!(wire.len(), 512);
    assert_ne!(old.package, new.package);
    assert_eq!(new.len, old.len);
    assert_eq!(new.segment.unwrap(), segment);
    let new_budget = buf.queues[0]
        .fec_send_slot
        .as_ref()
        .unwrap()
        .repair_accounting
        .budget
        .clone()
        .unwrap();
    assert!(std::sync::Arc::ptr_eq(&budget, &new_budget));
    assert!(new_budget.lock().unwrap().reserved >= old_reserved);
    println!(
        "segmented shrink: ID {}→{}, width {}→{}, immutable extent {:?}, shared budget retained reserved {}→{} PASS",
        old.package,
        new.package,
        old.width,
        new.width,
        segment,
        old_reserved,
        new_budget.lock().unwrap().reserved
    );
}

#[test]
fn audit_two_active_fec_queues_do_not_pack_a_second_symbol_after_growth() {
    let (mut state, mut peer) = profile(NOISE);
    let mut buf = SendQueues::new(2, (1_000_000, 8 << 20, 8 << 20));
    buf.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 1));
    buf.set_time(10_000_000_000, 20_000_000);
    assert!(buf.submit_messages(0, vec![vec![7; 6000]]).is_empty());
    assert!(buf.submit_messages(1, vec![vec![8; 6000]]).is_empty());
    data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_000, false).unwrap();
    data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_001, false).unwrap();
    state.promote_tu(1204, 10_000_000_002);
    let seq = state.send_sequence_number;
    let (p, wire) = data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_003, false).unwrap();
    let s = symbols(&p);
    assert_eq!(wire.len(), 1204);
    assert_eq!(s.len(), 1);
    let owner = buf.last_queue;
    buf.fec_on_packet_finalized(seq, true);
    for (i, q) in buf.queues.iter().enumerate() {
        let f = q.fec_send_slot.as_ref().unwrap();
        let expected = u32::from(i == owner);
        assert_eq!(f.lost, expected);
        assert_eq!(f.group_lost.iter().sum::<u32>(), expected);
    }
    println!(
        "two active queues: still only1 old-width FEC symbol in1204, loss charged only to actual owner PASS"
    );
}

#[test]
fn audit_promotion_does_not_forget_sealed_unit_and_late_loss_repairs_at_new_tu() {
    let (mut state, mut peer, mut buf, _) = setup(NOISE, 512, 6000);
    let mut first = None;
    while let Some((p, _)) = data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_000, false) {
        if first.is_none() {
            first = Some(symbols(&p)[0].clone());
        }
    }
    let first = first.unwrap();
    let old_expiry = buf.queues[0].fec_retained[&first.package]
        .slot
        .p4_expires_ns;
    state.promote_tu(1204, 10_000_000_100);
    assert!(buf.queues[0].p4_sealed);
    assert_eq!(
        buf.queues[0].fec_retained[&first.package]
            .slot
            .p4_expires_ns,
        old_expiry
    );
    buf.fec_on_packet_finalized(0, true);
    let (p, wire) = data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_101, false).unwrap();
    assert_eq!(wire.len(), 1204);
    let repairs = symbols(&p);
    assert_eq!(repairs.len(), 1);
    assert_eq!(
        (repairs[0].package, repairs[0].width),
        (first.package, first.width)
    );
    assert!(repairs[0].id as usize >= first.len.div_ceil(first.width));
    assert!(data_datagram(&mut state, &mut buf, &mut peer, 10_000_000_102, false).is_none());
    let renewed = buf.queues[0].fec_retained[&first.package]
        .slot
        .p4_expires_ns;
    assert!(renewed > old_expiry);
    println!(
        "sealed512 unit: promotion keeps expiry, late loss emits1 oldwidth repair in1204, successful commit renews expiry PASS"
    );
}

#[test]
fn audit_promotion_checks_new_byte_credit() {
    let mut state = connected();
    state.startup.pacing.startup_packets = 0; // Test earned byte credit after the grant.
    state.startup.pacing.credit = network_charge(512) * 1_000_000;
    state.startup.pacing.debt = 123_000_000;
    assert!(state.startup.pacing.ready(512));
    state.promote_tu(1204, 20_000_000);
    assert_eq!(state.startup.pacing.credit, network_charge(512) * 1_000_000);
    assert_eq!(state.startup.pacing.debt, 123_000_000);
    assert!(!state.startup.pacing.ready(1204));
    println!(
        "bytecredit/debt preserved; old512 allowance cannot send1204 PASS"
    );
}

const GUARD_NOW: u64 = 10_000_000_000;

// Native ACK/loss dispatch retires the pending bit before finishing a probe.
fn guard_finish(state: &mut ConnectionStateConnected, success: bool, sent: u64, now: u64) {
    let seq = state.tu_probe_sequence_number;
    if success {
        assert_eq!(
            state.take_positive_receipt(seq),
            Some(PositiveReceipt::PendingProbe)
        );
        state.on_positive_receipt(seq, now);
    } else {
        let bit = seq % PACKETS_WAITING_ACK_CAPACITY;
        state.packets_waiting_ack_field[(bit / 64) as usize] &= !(1 << (bit % 64));
    }
    state.finish_upward_probe(success, sent, now);
}

fn guard_packet(
    state: &mut ConnectionStateConnected,
    buf: &mut SendQueues,
    peer: &mut Option<ConnectionCipherTriplet>,
    now: u64,
) -> Option<(Vec<u8>, Vec<u8>)> {
    prepare_connected_send_tick(state, buf, now);
    data_datagram(state, buf, peer, now, false)
}

fn guard_trial(
    state: &mut ConnectionStateConnected,
    buf: &mut SendQueues,
    peer: &mut Option<ConnectionCipherTriplet>,
    size: u64,
    now: u64,
) {
    assert!(state.prepare_upward_probe(now));
    assert_eq!(state.tu_probe_size, size);
    let overhead =
        total_packet_payload_overhead_from_connect_magic1_inside_udp_payload(state.magic1).unwrap();
    let payload = vec![0xff; size as usize - overhead];
    let seq = state.send_sequence_number;
    let wire = send(state, buf, ConnectedSendKind::MtuProbe, now, None, &payload);
    assert_eq!(wire.len(), size as usize);
    opens_to(peer, seq, &wire, &payload);
}

#[test]
fn geometry_guard_live_admission_through_1452_keeps_existing_extents() {
    for magic in [NOISE, CONNECT_MAGIC1_PLAIN_TEXT] {
        let (mut state, mut peer, mut buf, source) = setup(magic, 512, 60_000);
        state.RTT_mean = 200;
        state.stats.cc_rate_upps = 10_000_000_000;
        let (p, wire) = guard_packet(&mut state, &mut buf, &mut peer, GUARD_NOW).unwrap();
        assert_eq!(wire.len(), 512, "data starts before either trial");
        let first = symbols(&p)[0].clone();
        assert_eq!(first.segment.unwrap().offset, 0);
        assert!(first.len <= 8 * first.width);
        let first_k = buf.queues[0].fec_send_slot.as_ref().unwrap().k;
        let root = buf.queues[0].budget_root.clone().unwrap();
        let mut first_symbols = vec![first.clone()];
        guard_trial(&mut state, &mut buf, &mut peer, 1204, GUARD_NOW + 1);
        guard_finish(&mut state, true, GUARD_NOW + 1, GUARD_NOW + 20_000_001);
        assert_eq!(state.current_tu, 1204, "no active-unit drain barrier");
        assert!(state.recovery.geometry_guard_active());
        let second = (0..100)
            .find_map(|i| {
                let (p, wire) =
                    guard_packet(&mut state, &mut buf, &mut peer, GUARD_NOW + 20_000_002 + i)
                        .unwrap();
                assert_eq!(wire.len(), 1204);
                let s = symbols(&p).remove(0);
                if s.package != first.package {
                    return Some(s);
                }
                assert_eq!(
                    (s.len, s.width, s.segment),
                    (first.len, first.width, first.segment)
                );
                assert_eq!(s.len.div_ceil(s.width), first_k as usize);
                first_symbols.push(s);
                None
            })
            .expect("next extent starts without waiting for receipts");
        assert_decode_received(&first_symbols, &source[..first.len], Some(0));
        assert!(state.tu_assessment_settled);
        assert!(buf.queues[0].startup_geometry_guard);
        assert!(second.width > first.width);
        assert!(second.len <= 8 * second.width);
        assert_eq!(second.segment.unwrap().offset as usize, first.len);
        assert!(std::sync::Arc::ptr_eq(
            &root,
            buf.queues[0].budget_root.as_ref().unwrap()
        ));
        guard_trial(
            &mut state,
            &mut buf,
            &mut peer,
            1452,
            GUARD_NOW + 21_000_000,
        );
        assert!(state.recovery.geometry_guard_active());
        guard_finish(
            &mut state,
            true,
            GUARD_NOW + 21_000_000,
            GUARD_NOW + 41_000_000,
        );
        assert_eq!(state.current_tu, 1452);
        assert!(!state.recovery.geometry_guard_active());
        let third = (0..100)
            .find_map(|i| {
                let (p, wire) =
                    guard_packet(&mut state, &mut buf, &mut peer, GUARD_NOW + 41_000_001 + i)
                        .unwrap();
                assert_eq!(wire.len(), 1452);
                let s = symbols(&p).remove(0);
                if s.package != second.package {
                    return Some(s);
                }
                assert_eq!(
                    (s.len, s.width, s.segment),
                    (second.len, second.width, second.segment)
                );
                None
            })
            .expect("guard releases the next extent, not the current one");
        assert!(third.width > second.width);
        assert!(third.len > 8 * third.width);
        assert_eq!(
            third.segment.unwrap().offset as usize,
            first.len + second.len
        );
        assert!(std::sync::Arc::ptr_eq(
            &root,
            buf.queues[0].budget_root.as_ref().unwrap()
        ));
    }
}

#[test]
fn geometry_guard_second_outcomes_release_admission_without_data_or_new_timer() {
    for outcome in 0..4 {
        let (mut state, mut peer) = profile(NOISE);
        let mut buf = SendQueues::new(1, (1_000_000, 8 << 20, 8 << 20));
        buf.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 1));
        guard_trial(&mut state, &mut buf, &mut peer, 1204, GUARD_NOW);
        guard_finish(&mut state, true, GUARD_NOW, GUARD_NOW + 20_000_000);
        guard_trial(
            &mut state,
            &mut buf,
            &mut peer,
            1452,
            GUARD_NOW + 20_000_001,
        );
        let now = GUARD_NOW + 3_000_000_000;
        match outcome {
            0 => guard_finish(&mut state, false, GUARD_NOW + 20_000_001, now),
            1 => guard_finish(&mut state, true, GUARD_NOW + 20_000_001, now), // expired success
            2 => {
                state.tu_probe_obsolete = true;
                guard_finish(&mut state, true, now - 1, now);
            }
            _ => enter_outage(&mut state, &mut buf, now, 2, None),
        }
        assert_eq!(state.current_tu, 1204);
        assert!(!state.recovery.geometry_guard_active());
        prepare_connected_send_tick(&mut state, &mut buf, now);
        assert!(!buf.queues[0].startup_geometry_guard);
        assert!(state.tu_assessment_settled);
        assert_eq!(
            buf.queues[0].adaptive_unit_cap(capacity(&state), 60_000),
            FEC_SEGMENT_BYTES
        );
    }
}

#[test]
fn geometry_guard_first_failed_expired_cancelled_or_ineffective_ends_at_512() {
    for outcome in 0..4 {
        let (mut state, mut peer, mut buf, _) = setup(NOISE, 512, 60_000);
        guard_trial(&mut state, &mut buf, &mut peer, 1204, GUARD_NOW);
        let now = GUARD_NOW + 3_000_000_000;
        match outcome {
            0 => guard_finish(&mut state, false, GUARD_NOW, now),
            1 => guard_finish(&mut state, true, GUARD_NOW, now),
            2 => {
                state.tu_probe_obsolete = true;
                guard_finish(&mut state, true, now - 1, now);
            }
            _ => enter_outage(&mut state, &mut buf, now, 2, None),
        }
        prepare_connected_send_tick(&mut state, &mut buf, now);
        assert_eq!(state.current_tu, 512);
        assert!(state.tu_assessment_settled);
        assert!(!buf.queues[0].startup_geometry_guard);
        assert_eq!(
            buf.queues[0].adaptive_unit_cap(capacity(&state), 60_000),
            FEC_SEGMENT_BYTES
        );
    }
}

#[test]
fn geometry_guard_caps_only_new_units_and_only_while_active() {
    let (_, _, mut buf, source) = setup(NOISE, 512, 60_000);
    let q = &mut buf.queues[0];
    q.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 1));
    q.ensure_budget_root(&source);
    for payload in [490, 1182, 1430] {
        let w = payload - STP_SEGMENT_FEC_HEADER_SIZE;
        for unresolved in [false, true] {
            q.tu_unresolved = unresolved;
            for rate in [0, 100_000_000_000] {
                q.exposure = ExposureSnapshot {
                    rate_upps: rate,
                    rtt_ns: Some(20_000_000),
                    queues: 1,
                    unresolved: 0,
                };
                q.startup_geometry_guard = false;
                let c0 = q.adaptive_unit_cap(payload, source.len());
                let floor0 = q.adaptive_unit_cap_floor(payload);
                q.startup_geometry_guard = true;
                assert_eq!(q.adaptive_unit_cap(payload, source.len()), c0.min(8 * w));
                assert_eq!(q.adaptive_unit_cap_floor(payload), floor0.min(8 * w));
                q.startup_geometry_guard = false;
                assert_eq!(q.adaptive_unit_cap(payload, source.len()), c0);
            }
        }
    }
}

#[test]
fn geometry_guard_two_queues_cross_different_boundaries_without_barrier() {
    let (mut state, mut peer) = profile(NOISE);
    let mut buf = SendQueues::new(2, (1_000_000, 8 << 20, 8 << 20));
    buf.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, 1));
    state.RTT_mean = 200;
    state.stats.cc_rate_upps = 10_000_000_000;
    assert!(buf.submit_messages(0, vec![vec![7; 60_000]]).is_empty());
    assert!(
        buf.submit_messages(1, vec![vec![8; 900], vec![9; 60_000]])
            .is_empty()
    );
    let mut first = [None, None];
    for i in 0..2 {
        let (p, _) = guard_packet(&mut state, &mut buf, &mut peer, GUARD_NOW + i).unwrap();
        first[buf.last_queue] = Some(symbols(&p).remove(0));
    }
    let first = first.map(Option::unwrap);
    assert_ne!(first[0].len, first[1].len);
    guard_trial(&mut state, &mut buf, &mut peer, 1204, GUARD_NOW + 2);
    guard_finish(&mut state, true, GUARD_NOW + 2, GUARD_NOW + 20_000_002);
    assert_eq!(state.current_tu, 1204);
    let mut new_seen = [false; 2];
    let mut staggered = false;
    for i in 0..200 {
        let (p, wire) =
            guard_packet(&mut state, &mut buf, &mut peer, GUARD_NOW + 20_000_003 + i).unwrap();
        assert_eq!(wire.len(), 1204);
        let syms = symbols(&p);
        assert_eq!(syms.len(), 1, "no second old-width equation as tail filler");
        let owner = buf.last_queue;
        let s = &syms[0];
        if s.package == first[owner].package {
            assert_eq!(
                (s.len, s.width, s.segment),
                (first[owner].len, first[owner].width, first[owner].segment)
            );
        } else {
            new_seen[owner] = true;
            assert_eq!(s.width, 1145);
            assert!(s.len <= 8 * s.width);
        }
        staggered |= new_seen[0] != new_seen[1];
        if new_seen.iter().all(|seen| *seen) {
            break;
        }
    }
    assert!(staggered);
    assert_eq!(new_seen, [true, true]);
}

#[test]
fn geometry_guard_drop_during_second_trial_never_rearms_or_accepts_old_proof() {
    let (mut state, mut peer, mut buf, _) = setup(NOISE, 512, 60_000);
    guard_trial(&mut state, &mut buf, &mut peer, 1204, GUARD_NOW);
    guard_finish(&mut state, true, GUARD_NOW, GUARD_NOW + 20_000_000);
    guard_trial(
        &mut state,
        &mut buf,
        &mut peer,
        1452,
        GUARD_NOW + 20_000_001,
    );
    state.recovery.downshifted(GUARD_NOW + 30_000_000);
    state.downshift_for_recovery(false, GUARD_NOW + 30_000_000);
    assert!(!state.recovery.geometry_guard_active());
    guard_finish(
        &mut state,
        true,
        GUARD_NOW + 20_000_001,
        GUARD_NOW + 40_000_000,
    );
    assert_eq!(state.current_tu, 512);
    guard_trial(
        &mut state,
        &mut buf,
        &mut peer,
        1452,
        GUARD_NOW + 40_000_000_000,
    );
    guard_finish(
        &mut state,
        true,
        GUARD_NOW + 40_000_000_000,
        GUARD_NOW + 40_020_000_000,
    );
    assert_eq!(state.current_tu, 1452);
    prepare_connected_send_tick(&mut state, &mut buf, GUARD_NOW + 40_020_000_001);
    assert!(!buf.queues[0].startup_geometry_guard);
    let (p, _) = data_datagram(
        &mut state,
        &mut buf,
        &mut peer,
        GUARD_NOW + 40_020_000_002,
        false,
    )
    .unwrap();
    let s = symbols(&p).remove(0);
    assert!(s.segment.is_none());
    assert!(s.len > 8 * s.width);
}

#[test]
fn geometry_guard_internal_ceiling_drives_real_probe_and_admission_path() {
    for ceiling in [512, 900, 1204, 1300] {
        let (mut state, mut peer, mut buf, _) = setup(NOISE, 512, 60_000);
        state.recovery = crate::mtu_recovery::Recovery::new_connection(1, ceiling);
        prepare_connected_send_tick(&mut state, &mut buf, GUARD_NOW);
        assert_eq!(state.current_tu, 512);
        assert_eq!(buf.queues[0].startup_geometry_guard, ceiling > 512);
        if ceiling > 512 {
            guard_trial(
                &mut state,
                &mut buf,
                &mut peer,
                ceiling.min(1204),
                GUARD_NOW,
            );
            guard_finish(&mut state, true, GUARD_NOW, GUARD_NOW + 20_000_000);
            if ceiling > 1204 {
                assert!(state.recovery.geometry_guard_active());
                guard_trial(
                    &mut state,
                    &mut buf,
                    &mut peer,
                    ceiling,
                    GUARD_NOW + 20_000_001,
                );
                guard_finish(
                    &mut state,
                    true,
                    GUARD_NOW + 20_000_001,
                    GUARD_NOW + 40_000_001,
                );
            }
        }
        let (p, wire) =
            guard_packet(&mut state, &mut buf, &mut peer, GUARD_NOW + 50_000_000).unwrap();
        assert_eq!(wire.len() as u64, ceiling);
        assert!(!buf.queues[0].startup_geometry_guard);
        assert!(state.tu_assessment_settled);
        assert!(!state.prepare_upward_probe(GUARD_NOW + 60_000_000));
        let s = symbols(&p).remove(0);
        assert!(s.len > 8 * s.width);
    }
}

#[test]
fn recovery_queued_successful_probe_cannot_promote_during_outage() {
    for magic in [NOISE, CONNECT_MAGIC1_PLAIN_TEXT] {
        let (mut state, mut peer, mut buf, _) = setup(magic, 512, 60_000);
        guard_trial(&mut state, &mut buf, &mut peer, 1204, GUARD_NOW);
        let seq = state.tu_probe_sequence_number;
        assert_eq!(state.take_positive_receipt(seq), Some(PositiveReceipt::PendingProbe));
        state.on_positive_receipt(seq, GUARD_NOW + 10_000_000);
        // Positive receipt work can be queued before outage entry and committed
        // later. Its age alone still qualifies, but outage forbids promotion.
        enter_outage(&mut state, &mut buf, GUARD_NOW + 20_000_000, 2, None);
        let commit = GUARD_NOW + 30_000_000;
        assert!(state.recovery.can_promote(1204, GUARD_NOW, commit));
        state.finish_upward_probe(true, GUARD_NOW, commit);
        assert_eq!(state.current_tu, 512);
        assert_eq!(state.deferred_tu, None);
        assert!(state.outage.since_ns.is_some());
    }
}

#[test]
fn recovery_deferred_shrink_obsoletes_live_midpoint_probe() {
    for magic in [CONNECT_MAGIC1_PLAIN_TEXT, NOISE] {
        let (mut state, mut peer, mut buf, _) = setup(magic, 1204, 24);
        state.recovery.startup_cancel();
        state.recovery.upward_failed(1204, 1452, GUARD_NOW - 1);
        guard_trial(&mut state, &mut buf, &mut peer, 1328, GUARD_NOW);
        let (_, wire) = data_datagram(
            &mut state, &mut buf, &mut peer, GUARD_NOW + 1, true,
        ).unwrap();
        assert_eq!(wire.len(), 1204);
        assert!(buf.target_copy_pending());
        let shrink = GUARD_NOW + 2;
        state.recovery.downshifted(shrink);
        state.downshift_for_recovery(buf.target_copy_pending(), shrink);
        assert_eq!((state.current_tu, state.deferred_tu), (1204, Some(512)));
        // A live failed upper bound otherwise permits the midpoint despite hold.
        assert!(state.recovery.can_promote(1328, GUARD_NOW, shrink + 1));
        guard_finish(&mut state, true, GUARD_NOW, shrink + 1);
        assert_eq!(state.current_tu, 1204, "obsolete ACK must not beat pending shrink");
        assert_eq!(state.deferred_tu, Some(512));
        let (copy, wire) = data_datagram(
            &mut state, &mut buf, &mut peer, shrink + 2, true,
        ).unwrap();
        assert!(target_is_copy(&copy));
        assert_eq!(wire.len(), 1204);
        assert_eq!((state.current_tu, state.deferred_tu), (512, None));
    }
}

#[test]
fn geometry_guard_queued_probe_ack_uses_commit_clock_not_receipt_clock() {
    for second in [false, true] {
        let (mut state, mut peer, mut buf, _) = setup(NOISE, 512, 60_000);
        if second {
            guard_trial(
                &mut state,
                &mut buf,
                &mut peer,
                1204,
                GUARD_NOW - 20_000_000,
            );
            guard_finish(&mut state, true, GUARD_NOW - 20_000_000, GUARD_NOW - 1);
        }
        let size = if second { 1452 } else { 1204 };
        guard_trial(&mut state, &mut buf, &mut peer, size, GUARD_NOW);
        let seq = state.tu_probe_sequence_number;
        let arrival = GUARD_NOW + 50_000_000;
        let commit = GUARD_NOW + 3_000_000_000;
        assert!(state.recovery.can_promote(size, GUARD_NOW, arrival));
        assert_eq!(
            state.take_positive_receipt(seq),
            Some(PositiveReceipt::PendingProbe)
        );
        // pending_receive may retain this receipt across service calls. The ACK
        // still trains transport RTT at arrival, not at the later owner clock.
        state.on_positive_receipt(seq, arrival);
        state.finish_upward_probe(true, GUARD_NOW, commit);
        assert_eq!(state.current_tu, if second { 1204 } else { 512 });
        assert_eq!(state.last_ack_received_time, arrival);
        assert!(!state.recovery.geometry_guard_active());
    }
}

#[test]
fn geometry_guard_small_segmented_tail_never_becomes_whole_after_promotion() {
    let (mut state, mut peer, mut buf, source) = setup(NOISE, 512, 1000);
    let (p, _) = guard_packet(&mut state, &mut buf, &mut peer, GUARD_NOW).unwrap();
    let mut first = symbols(&p);
    assert_eq!(first[0].len, 500);
    let root = first[0].segment.unwrap().root;
    for i in 0..100 {
        if buf.queues[0].fec_send_slot.is_none() {
            break;
        }
        let (p, _) = guard_packet(&mut state, &mut buf, &mut peer, GUARD_NOW + 1 + i).unwrap();
        first.extend(symbols(&p));
    }
    assert!(buf.queues[0].fec_send_slot.is_none());
    assert!(buf.queues[0].segmented_send.is_some());
    guard_trial(&mut state, &mut buf, &mut peer, 1204, GUARD_NOW + 1000);
    guard_finish(&mut state, true, GUARD_NOW + 1000, GUARD_NOW + 20_001_000);
    let mut second = Vec::new();
    for i in 0..100 {
        let Some((p, wire)) =
            guard_packet(&mut state, &mut buf, &mut peer, GUARD_NOW + 20_001_001 + i)
        else {
            break;
        };
        assert_eq!(wire.len(), 1204);
        assert!(matches!(
            read_frame(&p).unwrap().0,
            WireFrame::Fec {
                segment: Some(_),
                ..
            }
        ));
        let syms = symbols(&p);
        assert_eq!(syms.len(), 1);
        assert_eq!(syms[0].len, 500);
        assert_eq!(syms[0].width, 499);
        assert_eq!(
            syms[0].segment,
            Some(FecSegment {
                root,
                total: 1000,
                offset: 500
            })
        );
        second.extend(syms);
    }
    assert!(!buf.has_unsent_data());
    assert_decode_received(&first, &source[..500], Some(0));
    assert_decode_received(&second, &source[500..], Some(0));
}

#[test]
fn geometry_guard_pending_receive_ack_revalidates_at_real_owner_clock() {
    use std::{cell::RefCell, net::UdpSocket, rc::Rc, time::Duration};

    for second in [false, true] {
        for stale in [false, true] {
            let raw = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
            let port_guard = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
            let port = port_guard.local_addr().unwrap().port();
            drop(port_guard);
            let identity = IdentityKeyPair {
                magic1: CONNECT_MAGIC1_PLAIN_TEXT,
                private: vec![7; 32],
                public: vec![7; 32],
            };
            let address = STPAddress {
                ip: Ipv6Addr::LOCALHOST,
                port: raw.local_addr().unwrap().port(),
                magic1: CONNECT_MAGIC1_PLAIN_TEXT,
                key: vec![9; 32],
            };
            let key = ConnectionKey::from(&address);
            let (mut pump, _app) = new_pump_with_options(
                vec![identity.clone()], port, None, (100_000, 4096, 65536), 65536,
                NetworkThreadOptions {
                    bind_ip: Some(Ipv6Addr::LOCALHOST.into()),
                    ..Default::default()
                },
            );
            let arrival_out = Rc::new(RefCell::new(0));
            let arrival_cell = arrival_out.clone();
            TU_ACK_RECEIVE_HOOKS.with(|hooks| hooks.borrow_mut().insert(port, Box::new(
                move |connections, pending, bytes| {
                    let budget = crate::receive_memory::ReceiveMemoryBudget::new(64 << 20);
                    connect_to_endpoint_with_protocols(
                        connections, &identity, &address, (100_000, 4096, 65536), 1,
                        &budget, receive_connection_memory_limit(65536, 1).unwrap(),
                        65536, DEFAULT_APPLICATION_PROTOCOLS,
                    );
                    let connection = connections.get_mut(&key).unwrap();
                    let (mut state, mut peer) = profile(CONNECT_MAGIC1_PLAIN_TEXT);
                    let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
                    let owner = monotonic_clock_ns();
                    let sent = owner - if stale { 3_000_000_000 } else { 60_000_000 };
                    if second {
                        guard_trial(&mut state, &mut buf, &mut peer, 1204, sent - 20_000_000);
                        guard_finish(&mut state, true, sent - 20_000_000, sent - 1);
                    }
                    let size = if second { 1452 } else { 1204 };
                    guard_trial(&mut state, &mut buf, &mut peer, size, sent);
                    let sequence = state.tu_probe_sequence_number;
                    let arrival = sent + 50_000_000;
                    assert!(state.recovery.can_promote(size, sent, arrival));
                    assert_eq!(state.recovery.can_promote(size, sent, owner), !stale);
                    *arrival_cell.borrow_mut() = arrival;
                    let mut ack = crate::ack::BitmapAck {
                        highest: sequence, receipt_base: sequence, sample_seq: sequence,
                        sample_udp_payload_bytes: size as u16, delay_us: 0,
                        ce_count: 0, bitmap: [0; 15],
                    };
                    ack.bitmap[0] = 1;
                    let len = seal_connected_packet(
                        &mut None, key.key_15_bits, crate::sequence::ACK_SPACE,
                        &ack.encode(), bytes, arrival,
                    ).unwrap();
                    // Inject only at the retained-datagram boundary: decode, sequence
                    // admission, ACK dispatch, RTT and promotion all run in Pump.
                    *pending = Some((len, address.ip, address.port, false, false,
                        Dscp::BestEffort, arrival));
                    connection.connection_state = ConnectionState::Connected(state);
                    connection.unreliable_send_buffer = buf;
                },
            )));
            pump.run_for(Duration::from_millis(2));
            let observed = Rc::new(RefCell::new(None));
            let result = observed.clone();
            TU_ACK_RECEIVE_HOOKS.with(|hooks| hooks.borrow_mut().insert(port, Box::new(
                move |connections, pending, _| {
                    assert!(pending.is_none(), "the retained ACK must be processed");
                    let ConnectionState::Connected(state) = &connections[&key].connection_state
                    else { panic!("lost connected fixture"); };
                    *result.borrow_mut() = Some((state.current_tu, state.last_ack_received_time,
                        state.RTT_sample_sums[0], state.stats.ack_packets_received));
                },
            )));
            pump.run_for(Duration::ZERO);
            let (tu, arrival, rtt, count) = observed.borrow_mut().take().unwrap();
            assert_eq!(count, 1, "real encoded ACK handler must run exactly once");
            assert_eq!(tu, if stale { if second { 1204 } else { 512 } }
                else if second { 1452 } else { 1204 }, "second={second}, stale={stale}");
            assert_eq!(arrival, *arrival_out.borrow());
            assert_eq!(rtt, 500, "RTT must use the 50ms receipt, not the owner clock");
        }
    }
}
