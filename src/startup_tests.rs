//! Deterministic controller-transition tests. No sockets or wall clock.
use super::*;
const T0: u64 = 1_000_000_123;
fn fresh(max_pps: Option<u64>, hint: u64) -> ConnectionStateConnected {
    let ConnectionState::Connected(mut s) =
        new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T0)
    else {
        unreachable!()
    };
    s.startup = crate::startup::Startup::new(T0, hint, max_pps);
    s.congestion_event_time_ns = T0;
    s
}
fn rate(s: &ConnectionStateConnected, now: u64) -> u64 {
    state_rate(
        s,
        now.saturating_sub(s.congestion_event_time_ns),
        crate::ship::CC.recovery_rtts * s.RTT_mean as u64 * 100_000,
        &crate::ship::CC,
    )
    .0
}
fn sample(s: &mut ConnectionStateConnected, rtt: u64, now: u64) {
    s.startup_sample(rtt, now);
    s.RTT_sample_sums[0] = (rtt / 100_000) as u32;
    s.RTT_sample_counts[0] = 1;
    s.RTT_sample_cursor += 1;
    update_connection_rtt(s, now, &crate::ship::CC);
}
fn commit(
    s: &mut ConnectionStateConnected,
    buf: &mut SendQueues,
    kind: ConnectedSendKind,
    now: u64,
    bytes: usize,
) {
    commit_connected_send(s, buf, kind, now, bytes, &[], 2, None);
}
#[test]
fn delay_only_jitter_and_rtt_steps_do_not_cut_rate() {
    // Exercise the selected-ACK RTT consumer used by the pump, with no loss/CE.
    // Cover startup and the normal curve, persistent steps, jitter and repeated
    // high plateaus separated by low samples. Each plateau spans many old delay
    // windows; a single high sample would not catch the removed detector.
    for startup in [true, false] {
        let mut s = fresh(None, 0);
        let mut now = T0 + 1_000_000_000;
        let mut previous_rate = 0;
        let mut anchor = 0;
        let mut maximum_rtt = 0;
        for i in 0..800u64 {
            let rtt = match i {
                0..=39 => 50_000_000,
                40..=199 => 80_000_000 + (i % 7) * 1_000_000,
                200..=399 => 200_000_000 + (i % 11) * 5_000_000,
                _ if (i / 40) % 2 == 0 => 50_000_000,
                _ => 80_000_000,
            };
            now += 10_000_000;
            let before = rate(&s, now);
            observe_rtt_sample(&mut s, rtt, now);
            let slot = (s.RTT_sample_cursor % 16) as usize;
            s.RTT_sample_sums[slot] = (rtt / 100_000) as u32;
            s.RTT_sample_counts[slot] = 1;
            s.RTT_sample_cursor += 1;
            update_connection_rtt(&mut s, now, &crate::ship::CC);
            if i == 0 {
                s.cc_startup_done = !startup;
                anchor = s.congestion_event_rate_upps;
            }
            let after = rate(&s, now);
            if i > 0 {
                assert!(after >= before, "RTT update cut rate: startup={startup} i={i}");
                assert!(after >= previous_rate, "rate fell under delay-only feedback");
            }
            assert_eq!(s.cc_startup_done, !startup, "delay exited startup");
            assert_eq!(s.congestion_event_rate_upps, anchor, "delay changed the rate anchor");
            assert!(s.accepted_cc_events.is_empty(), "delay created congestion evidence");
            assert!(!s.ecn_congestion_received);
            assert_eq!(s.loss_count_in_window, 0);
            assert_eq!(s.stats.packets_lost, 0);
            maximum_rtt = maximum_rtt.max(s.RTT_mean);
            previous_rate = after;
        }
        assert!(maximum_rtt >= 2000, "RTT increases were not admitted");
        assert_eq!(s.startup.rtt_ns, 50_000_000, "startup seed must stay fixed");
        assert_eq!(s.target_min_rtt_ns, 50_000_000, "FEC risk still needs min RTT");
    }
}
#[test]
fn startup_four_packet_grant_keeps_flight_and_loss_accounting() {
    for allowance in [false, true] {
        let mut s = fresh(Some(1), 0);
        let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
        if !allowance {
            s.startup.pacing.startup_packets = 0;
        }
        // Even a four-packet burst cannot bypass the unchanged flight bound.
        assert!(!s.data_pacing_ready(0));
        for seq in 0..4 {
            s.startup.pacing.credit = if allowance { 0 } else { 560_000_000 };
            assert!(s.data_pacing_ready(seq + 1));
            commit(&mut s, &mut buf, ConnectedSendKind::Data, T0, 512);
            assert_eq!(s.packets_in_flight, seq + 1);
            assert!(!s.data_pacing_ready(seq + 1));
            assert_eq!(s.startup.pacing.startup_packets, if allowance { 3 - seq } else { 0 });
        }
        assert_eq!(s.send_sequence_number, 4);
        for seq in 0..4 { assert_eq!(s.recovery.sent_bytes(seq), Some(512)); }
        assert_eq!(s.startup.pacing.debt, 0);
        assert!(!s.startup.pacing.ready(512));
        enter_outage(&mut s, &mut buf, T0 + 1_000_000_000, 2, None);
        assert_eq!(s.stats.packets_lost, 4);
        assert_eq!(s.packets_in_flight, 0);
        assert_eq!(s.startup.pacing.startup_packets, 0);
        resume_outage(&mut s, &mut buf, &mut [], T0 + 2_000_000_000, Some(1));
        assert_eq!(s.startup.pacing.startup_packets, 0);
    }
}

#[test]
fn startup_is_unconditional_and_default_hint_is_125_mib() {
    // The hint is the only startup option; unset means 125 MiB/s.
    let options = NetworkThreadOptions::default();
    assert_eq!(options.expected_send_bytes_per_second, None);
    assert_eq!(DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND, 125 * 1024 * 1024);
    assert_eq!(DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND, 131_072_000);
    // Every constructor starts in the one startup, with that default hint.
    let ConnectionState::Connected(mut s) =
        new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T0)
    else {
        unreachable!()
    };
    assert!(s.startup_active());
    assert_eq!(s.startup.hint, DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND);
    assert_eq!(s.startup.max_pps, None);
    assert_eq!(s.startup.rtt_ns, 0);
    assert_eq!(s.delivery_allowance(), 4);
    // Before the first usable RTT the bootstrap rate holds, however long.
    s.congestion_event_time_ns = T0;
    assert_eq!(s.congestion_event_rate_upps, RATE_FLOOR_UPPS);
    assert_eq!(rate(&s, T0 + 90_000_000_000), RATE_FLOOR_UPPS);
    // The first usable RTT installs the 46,720-byte seed, not a packet-rate curve.
    let rtt = 100_000_000;
    sample(&mut s, rtt, T0 + rtt);
    assert_eq!(s.startup.rtt_ns, rtt);
    assert_eq!(rate(&s, T0 + rtt), crate::startup::seed(rtt) / 560);
    assert_eq!(rate(&s, T0 + rtt + 90_000_000_000), crate::startup::seed(rtt) / 560);
}
#[test]
fn startup_floor_preserves_measured_rtt_and_delivery_credit_cap() {
    let mut s = fresh(None, 0);
    let rtt = 100_000;
    let now = T0 + rtt;
    observe_rtt_sample(&mut s, rtt, now);
    sample(&mut s, rtt, now);
    assert_eq!(s.startup.rtt_ns, rtt);
    assert_eq!(s.RTT_mean, 1);
    assert_eq!(s.target_min_rtt_ns, rtt);
    assert_eq!(s.startup.seed_ubps / 560, 8_342_857_142);
    s.startup_delivered(now + 100_000_000, u64::MAX);
    assert_eq!(s.startup.progress_ns, rtt, "delivery credit uses measured R0");
    let expected = crate::startup::byte_rate(s.startup.seed_ubps, 10_000_000, rtt, 0) / 560;
    assert_eq!(s.startup_rate(None), expected);
}
#[test]
fn startup_first_rtt_seed_burns_same_clock_credit_not_debt() {
    for rtt in [10_000_000, 50_000_000, 100_000_000, 600_000_000] {
        let mut s = fresh(None, 1_000_000);
        let now = T0 + rtt;
        assert_eq!(rate(&s, now + 90_000_000_000), 100_000_000);
        let p = &mut s.startup.pacing;
        assert_eq!(
            p.grant(100_000_000, 512, now, false),
            4 + (rtt / 10_000_000).min(4)
        );
        p.debt = 123_000_000;
        sample(&mut s, rtt, now);
        let seed = crate::startup::seed(rtt) / 560;
        if rtt == 100_000_000 {
            // First feedback installs 46720 B/R0 = 467200 B/s / 560 B charge.
            assert_eq!(seed, 834_285_714);
        }
        assert_eq!(rate(&s, now), seed);
        assert_eq!(s.delivery_growth.bound(u64::MAX), seed);
        assert_eq!(rate(&s, now + 90_000_000_000), seed);
        let startup = &mut s.startup;
        assert_eq!(startup.rtt_ns, rtt);
        assert_eq!(startup.progress_ns, 0);
        for _ in 0..8 {
            assert_eq!(startup.pacing.grant(seed, 512, now, false), 0);
            assert_eq!(startup.pacing.debt, 123_000_000);
        }
        s.startup_sample(1_000_000, now + 1);
        assert_eq!(s.startup.rtt_ns, rtt);
    }
}
#[test]
fn startup_delivered_work_idle_and_delivery_ceiling() {
    let mut s = fresh(None, 0);
    let rtt = 100_000_000;
    let mut now = T0 + rtt;
    sample(&mut s, rtt, now);
    let initial = rate(&s, now);
    s.startup_delivered(now + rtt, 0); // generic maintenance/duplicate ACK: no work
    assert_eq!(s.startup.progress_ns, 0);
    now += 2 * rtt;
    s.startup_delivered(now, 560); // actual bytes, not the full current-TU charge
    let one = s.startup.progress_ns;
    assert_eq!(one, rate_mul_div(560, 1_000_000_000_000_000, initial * 560));
    assert!(one < rtt);
    let progress = one;
    s.startup_delivered(now, u64::MAX); // compressed batch at same instant
    assert_eq!(s.startup.progress_ns, progress);
    s.startup_delivered(now + 10 * rtt, u64::MAX);
    assert_eq!(s.startup.progress_ns, progress + rtt);
    assert!(rate(&s, now + 10 * rtt) > initial);
    assert_eq!(s.delivery_growth.bound(rate(&s, now + 10 * rtt)), initial); // second controller cannot bypass evidence
    update_app_limit(&mut s, now + 11 * rtt, false);
    s.startup_delivered(now + 100 * rtt, u64::MAX);
    assert_eq!(s.startup.progress_ns, progress + rtt);
    update_app_limit(&mut s, now + 200 * rtt, true);
    s.startup_delivered(now + 200 * rtt + 1, u64::MAX);
    assert_eq!(s.startup.progress_ns, progress + rtt + 1);
    assert!(
        s.delivery_growth
            .shadow_receipt_latency(now + 200 * rtt, now)
            .is_none()
    );
    // Later RTT changes affect flight/loss but not the curve's initial RTT.
    let before = rate(&s, now + 200 * rtt);
    s.RTT_sample_sums[0] = 6000;
    s.RTT_sample_cursor += 1;
    update_connection_rtt(&mut s, now + 200 * rtt, &crate::ship::CC);
    assert_eq!(rate(&s, now + 200 * rtt), before);
    assert_eq!(s.startup.rtt_ns, rtt);
}
#[test]
fn startup_exact_receipt_history_and_unique_admission() {
    let mut s = fresh(None, 0);
    let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
    let sent = 300 * 0x400000 + 2_000_000;
    commit(&mut s, &mut buf, ConnectedSendKind::Data, sent, 512);
    assert_ne!(s.send_time(0), sent);
    assert_eq!(s.recovery.startup_receipt(0), Some((sent, 512)));
    assert_eq!(
        s.take_positive_receipt(0),
        Some(PositiveReceipt::PendingData)
    );
    assert_eq!(s.take_positive_receipt(0), None);
    let now = sent + 2_000_000;
    let retained = s.recovery.startup_receipt(0).unwrap();
    s.on_positive_receipt(0, now);
    assert_eq!(s.recovery.startup_receipt(0), None); // ordinary history is retired
    assert_eq!(retained, (sent, 512)); // the admitted snapshot must survive it
    sample(&mut s, now - retained.0, now);
    assert_eq!(s.startup.rtt_ns, 2_000_000);
    for (i, kind) in [
        ConnectedSendKind::Keepalive,
        ConnectedSendKind::MtuProbe,
        ConnectedSendKind::Reachability,
        ConnectedSendKind::Outage,
    ]
    .into_iter()
    .enumerate()
    {
        commit(&mut s, &mut buf, kind, now + i as u64, 1452);
        assert_eq!(s.recovery.startup_receipt(i as u64 + 1).unwrap().1, 0);
    }
    assert_eq!(s.recovery.startup_receipt(10000), None);
}
#[test]
fn startup_congestion_handoff_uses_one_active_rtt_and_no_rate_floor() {
    for ce in [false, true] {
        let mut s = fresh(None, 0);
        // 2.4 s keeps the 46720-byte seed (19466 B/s) below the 100 pps bootstrap rate.
        let rtt = 2_400_000_000;
        sample(&mut s, rtt, T0 + rtt);
        s.startup.progress_ns = 3 * rtt / 2;
        s.stats.cc_rate_upps = rate(&s, T0 + rtt);
        let expected = s.startup_backoff_rate().min(s.delivery_growth.ceiling());
        let sent = T0 + 2 * rtt;
        if ce {
            s.ecn_congestion_received = true;
            s.ecn_oldest_send_time = sent;
            assert!(apply_ecn_congestion(
                &mut s,
                sent + rtt,
                &crate::ship::CC,
                None
            ));
        } else {
            assert!(apply_loss_congestion(
                &mut s,
                sent,
                sent + rtt,
                &crate::ship::CC,
                None
            ));
        }
        assert!(s.cc_startup_done);
        assert_eq!(s.congestion_event_rate_upps, expected);
        assert_eq!(
            rate(&s, sent + rtt),
            (expected as f64 * crate::ship::CC.beta) as u64
        );
        assert!(rate(&s, sent + rtt) < RATE_FLOOR_UPPS);
        s.startup_sample(100_000, sent + 2 * rtt);
        assert_eq!(s.startup.rtt_ns, rtt);
    }
}
#[test]
fn startup_first_congested_seed_never_jumps_or_cuts_twice() {
    for rtt in [2_000_000, 600_000_000] {
        for cap in [None, Some(0), Some(10), Some(u64::MAX)] {
            for old_tu in [512, 9216] {
                for new_tu in [512, 1204, 9216] {
                    let mut s = fresh(cap, 0);
                    s.apply_effective_tu(old_tu, T0 + 1);
                    let bootstrap =
                        congestion_discovery_rate(&s, s.congestion_event_rate_upps, cap)
                            .saturating_mul(network_charge(old_tu));
                    // A single ACK may promote or downshift TU before the first
                    // RTT sample and its CE guard are processed.
                    s.apply_effective_tu(new_tu, T0 + 2);
                    sample(&mut s, rtt, T0 + rtt);
                    s.ecn_congestion_received = true;
                    s.ecn_oldest_send_time = T0;
                    s.startup_first_congestion(T0 + rtt, bootstrap, &crate::ship::CC);
                    let bound = (bootstrap / network_charge(new_tu)).max(1);
                    assert!(s.cc_startup_done);
                    assert!(!s.ecn_congestion_received);
                    assert_eq!(s.accepted_cc_events.len(), 1);
                    assert!(s.congestion_event_rate_upps <= bound);
                    assert!(rate(&s, T0 + rtt) <= bound);
                    assert!(
                        s.congestion_event_rate_upps * network_charge(new_tu)
                            <= bootstrap + network_charge(new_tu)
                    ); // one-micropps quantization
                    assert_eq!(
                        s.delivery_growth.bound(u64::MAX),
                        s.congestion_event_rate_upps
                    );
                    assert!(!apply_ecn_congestion(
                        &mut s,
                        T0 + rtt + 1,
                        &crate::ship::CC,
                        cap
                    ));
                    s.startup_first_congestion(T0 + rtt + 1, bootstrap, &crate::ship::CC);
                    assert_eq!(s.accepted_cc_events.len(), 1);
                }
            }
        }
    }
}
#[test]
fn startup_tu_changes_preserve_bytes_and_forget_old_packet_windows() {
    let mut s = fresh(None, 1_000_000);
    sample(&mut s, 100_000_000, T0 + 100_000_000);
    s.startup.progress_ns = 500_000_000;
    s.startup.pacing.credit = 2_240_000_000;
    s.startup.pacing.debt = 9_000_000_000;
    let before = rate(&s, T0) * 560;
    s.stats.cc_rate_upps = rate(&s, T0);
    s.delivery_growth.fresh.packets = 8;
    s.delivery_growth.shadow.previous_packets = 11;
    s.apply_effective_tu(1452, T0 + 1_000_000_000);
    assert!(before.abs_diff(rate(&s, T0) * 1500) <= 1500);
    assert_eq!(s.startup.progress_ns, 500_000_000);
    assert_eq!(s.startup.pacing.credit, 2_240_000_000);
    assert_eq!(s.startup.pacing.debt, 9_000_000_000);
    assert_eq!(s.delivery_growth.fresh.packets, 0);
    assert_eq!(s.delivery_growth.shadow.previous_packets, 0);
    assert!(
        s.delivery_growth
            .receipt_latency(T0 + 2_000_000_000, T0)
            .is_none()
    );
    s.apply_effective_tu(512, T0 + 2_000_000_000);
    assert!(before.abs_diff(rate(&s, T0) * 560) <= 560);
}
#[test]
fn startup_tu_promotion_preserves_positive_micropps_floor() {
    let mut s = fresh(Some(0), 0);
    sample(&mut s, 100_000_000, T0 + 100_000_000);
    assert_eq!(rate(&s, T0), 1);
    s.apply_effective_tu(9216, T0 + 200_000_000);
    assert_eq!(rate(&s, T0), 1);
    assert_eq!(s.delivery_growth.bound(1), 1);
}
#[test]
fn startup_capped_tu_promotion_discards_hidden_progress() {
    for hint in [0, 10_000, 600_000] {
        for (rtt, cap) in [(2_000_000, 10), (100_000_000, 1000)] {
            let mut s = fresh(Some(cap), hint);
            sample(&mut s, rtt, T0 + rtt);
            s.startup.progress_ns = 32 * rtt;
            s.delivery_growth.fresh.ceiling_upps = 2 * cap * 1_000_000;
            s.delivery_growth.shadow.ceiling_upps = 2 * cap * 1_000_000;
            let before = rate(&s, T0) * 560;
            s.apply_effective_tu(1452, T0 + 2 * rtt);
            let after = rate(&s, T0) * 1500;
            assert!(after <= before + 1500);
            let progress = s.startup.progress_ns;
            assert!(progress < 32 * rtt);
            let next = s.startup_rate(Some(progress + rtt)) * 1500;
            assert!(next > after && next <= after.saturating_mul(4) + 3000);
        }
    }
}
#[test]
fn startup_send_charges_failures_duplicates_and_live_maintenance() {
    let mut s = fresh(None, 0);
    let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
    s.current_tu = 1452;
    s.startup.pacing.startup_packets = 0; // Exercise the post-allowance pacer.
    s.startup.pacing.credit = 6_000_000_000;
    assert!(buf.submit_messages(0, vec![vec![7; 24]]).is_empty());
    let mut payload = [0; 1446];
    for seq in 0..2 {
        buf.fec_prepare_packet(seq);
        let used = buf.fill_packet_with_dup(&mut payload, true);
        assert_eq!(used, payload.len()); // 24 application bytes still fill the TU
        finish_connected_send(
            &mut s,
            &mut buf,
            ConnectedSendKind::Data,
            SendAttempt {
                attempted_at_ns: T0 + seq,
                error: Some(55),
            },
            T0 + seq,
            &[0; 1452],
            &payload[..used],
            2,
            None,
        );
    }
    assert_eq!(s.startup.pacing.credit, 3_000_000_000);
    assert_eq!(s.stats.local_send_drop_bytes, 2 * 1452);
    assert_eq!(s.stats.dup_bytes, 1452);
    let before = s.startup.pacing.credit;
    for kind in [
        ConnectedSendKind::Ack,
        ConnectedSendKind::MtuProbe,
        ConnectedSendKind::Reachability,
        ConnectedSendKind::Outage,
        ConnectedSendKind::Keepalive,
    ] {
        commit(&mut s, &mut buf, kind, T0 + 10, 512);
    }
    assert_eq!(s.startup.pacing.credit, before);
    assert_eq!(s.startup.pacing.debt, 5 * 560_000_000);
    s.startup.pacing.debt = 4 * 9264 * 1_000_000;
    commit(&mut s, &mut buf, ConnectedSendKind::Ack, T0 + 11, 174);
    assert_eq!(s.stats.network_maintenance_exempt_bytes, 222);
}
#[test]
fn startup_outage_reset_keeps_debt_and_retires_seed_permanently() {
    let mut s = fresh(None, 0);
    let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
    // 2.4 s keeps the 46720-byte seed (19466 B/s) below the 100 pps bootstrap rate.
    sample(&mut s, 2_400_000_000, T0 + 2_400_000_000);
    s.stats.cc_rate_upps = rate(&s, T0 + 2_400_000_000);
    s.startup.pacing.credit = 2_240_000_000;
    commit(
        &mut s,
        &mut buf,
        ConnectedSendKind::Data,
        T0 + 2_500_000_000,
        512,
    );
    enter_outage(&mut s, &mut buf, T0 + 4_800_000_000, 2, None);
    commit(
        &mut s,
        &mut buf,
        ConnectedSendKind::Outage,
        T0 + 5_800_000_000,
        512,
    );
    let debt = s.startup.pacing.debt;
    resume_outage(&mut s, &mut buf, &mut [], T0 + 9_800_000_000, None);
    assert!(s.cc_startup_done && s.outage.since_ns.is_none());
    assert!(s.congestion_event_rate_upps < RATE_FLOOR_UPPS);
    assert_eq!(s.startup.rtt_ns, 2_400_000_000);
    assert_eq!(s.startup.pacing.credit, 0);
    assert_eq!(s.startup.pacing.debt, debt);
    assert_eq!(
        s.startup
            .pacing
            .grant(100_000_000, 512, T0 + 9_800_000_000, false),
        0
    );
    s.startup_sample(100_000, T0 + 10_800_000_000);
    assert_eq!(s.startup.rtt_ns, 2_400_000_000);
}
#[test]
fn loss_and_ce_after_outage_resume_use_normal_cut_without_delivery_clamp() {
    let rtt = 100_000_000;
    for established in [false, true] {
        for pause in [100_000_000, 2_000_000_000] {
            for ce in [false, true] {
                let mut s = fresh(None, 0);
                let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
                sample(&mut s, rtt, T0 + rtt);
                s.cc_startup_done = established;
                s.congestion_event_rate_upps = 1_250_000_000;
                s.stats.cc_rate_upps = 1_000_000_000;
                enter_outage(&mut s, &mut buf, T0 + 2 * rtt, 2, None);
                let resumed = T0 + 2 * rtt + pause;
                resume_outage(&mut s, &mut buf, &mut [], resumed, None);
                assert!(s.cc_startup_done && s.outage.since_ns.is_none());
                s.stats.cc_rate_upps = rate(&s, resumed);
                s.delivery_growth.fresh.ceiling_upps = 1_000_000;
                s.delivery_growth.shadow.ceiling_upps = 2_000_000;
                let sent = resumed + rtt;
                let now = sent + rtt;
                let (discovered, mode) = state_rate(&s, rtt, crate::ship::CC.recovery_rtts * rtt, &crate::ship::CC);
                assert_eq!(mode, 'R');
                let normal = congestion_discovery_rate(&s, discovered, None);
                assert!(normal > 20_000_000);
                if ce {
                    s.ecn_congestion_received = true;
                    s.ecn_oldest_send_time = sent;
                    assert!(apply_ecn_congestion(&mut s, now, &crate::ship::CC, None));
                } else {
                    assert!(apply_loss_congestion(&mut s, sent, now, &crate::ship::CC, None));
                }
                assert_eq!(s.congestion_event_rate_upps, normal);
                assert_eq!(rate(&s, now), normal * 4 / 5);
            }
        }
    }
}

#[test]
fn startup_hint_resolves_at_construction() {
    let hint = |opt| {
        let ConnectionState::Connected(s) =
            new_connected_with_startup(opt, Some(7), None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T0)
        else {
            unreachable!()
        };
        assert!(s.startup_active());
        (s.startup.hint, s.startup.max_pps)
    };
    // Unset resolves to the 125 MiB/s default; any override is kept verbatim,
    // and zero stays explicitly unknown instead of falling back to the default.
    assert_eq!(hint(None), (131_072_000, Some(7)));
    assert_eq!(hint(None).0, DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND);
    assert_eq!(hint(Some(0)), (0, Some(7)));
    assert_eq!(hint(Some(1_000_000)), (1_000_000, Some(7)));
    assert_eq!(hint(Some(u64::MAX)), (u64::MAX, Some(7)));
}
#[test]
fn startup_hint_override_changes_only_the_shoulder() {
    // Same seed for every hint. An override only moves where the fixed
    // shoulder delay is taken (a hint, not a cap); zero removes the shoulder.
    let rtt = 100_000_000;
    let seed = crate::startup::seed(rtt);
    let default = DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND;
    for hint in [0, 1_000_000, default, u64::MAX] {
        assert_eq!(crate::startup::byte_rate(seed, rtt, 0, hint), seed);
    }
    let at = |progress, hint| crate::startup::byte_rate(seed, rtt, progress, hint);
    // Three RTTs in: a 1 MB/s hint has bent already, the default has not.
    let mid = 3 * rtt;
    assert!(at(mid, 1_000_000) < at(mid, default));
    assert_eq!(at(mid, default), at(mid, 0));
    // Ten RTTs in: both shoulders are complete and cost the same delay.
    let late = 10 * rtt;
    assert_eq!(at(late, 1_000_000), at(late, default));
    assert!(at(late, default) < at(late, 0));
    let mut low = fresh(None, 1_000_000);
    let mut high = fresh(None, default);
    for s in [&mut low, &mut high] {
        sample(s, rtt, T0 + rtt);
        s.startup.progress_ns = mid;
    }
    assert!(low.startup_rate(None) < high.startup_rate(None));
}
#[test]
fn delivery_evidence_allowance_is_four_only_during_active_startup() {
    let mut done = fresh(None, 0);
    done.cc_startup_done = true;
    let mut seeded = fresh(None, 0);
    assert_eq!(done.delivery_allowance(), 2);
    assert_eq!(seeded.delivery_allowance(), 4);
    for (s, k) in [(&mut done, 2), (&mut seeded, 4)] {
        let mut g = DeliveryGrowth::new(T0, 1);
        g.acknowledged_samples(T0 + 1, (1, 0), (1, 0), 1_000_000_000, 7, s.delivery_allowance());
        assert_eq!(g.fresh.ceiling_upps, 7 * k);
        assert_eq!(g.shadow.ceiling_upps, 7 * k);
        // measured window: ceiling is max(rate, floor) * allowance
        let rtt = 100_000_000;
        let mut g = DeliveryGrowth::new(T0, 1);
        let now = T0 + 10 * rtt;
        g.acknowledged_samples(now, (1000, 0), (1000, 0), rtt, 1, s.delivery_allowance());
        let rate = rate_mul_div(1000, 1_000_000_000_000_000, 10 * rtt);
        assert_eq!(g.fresh.ceiling_upps, rate.saturating_mul(k));
    }
    seeded.cc_startup_done = true; // post-startup: ordinary 2, stored ceilings untouched
    let before = seeded.delivery_growth.ceiling();
    assert_eq!(seeded.delivery_allowance(), 2);
    assert_eq!(seeded.delivery_growth.ceiling(), before);
}
#[test]
fn delivery_allowance_saturates_and_caps_for_both_windows() {
    for k in [2, 4] {
        let mut g = DeliveryGrowth::new(T0, 1);
        g.acknowledged_samples(T0 + 1, (1, 0), (1, 0), 1_000_000_000, u64::MAX / 3, k);
        assert_eq!(g.fresh.ceiling_upps, (u64::MAX / 3).saturating_mul(k));
        assert_eq!(g.shadow.ceiling_upps, (u64::MAX / 3).saturating_mul(k));
        let rtt = 100_000_000;
        let mut g = DeliveryGrowth::new(T0, 1);
        g.acknowledged_samples(T0 + 10 * rtt, (u64::MAX, 0), (u64::MAX, 0), rtt, u64::MAX, k);
        assert_eq!(g.fresh.ceiling_upps, MAX_CC_RATE_UPPS);
        assert_eq!(g.shadow.ceiling_upps, MAX_CC_RATE_UPPS);
    }
}
/// Two closed measured windows at allowance 4: nontrivial fresh and shadow
/// ceilings, history (`previous_*`) and a retained `last_rate_upps`.
fn retained_growth(rtt: u64) -> DeliveryGrowth {
    let mut g = DeliveryGrowth::new(T0, 1);
    g.acknowledged_samples(T0 + 10 * rtt, (1000, 0), (800, 0), rtt, 1, 4);
    g.acknowledged_samples(T0 + 20 * rtt, (500, 0), (900, 0), rtt, 1, 4);
    let fresh = rate_mul_div(1500, 1_000_000_000_000_000, 20 * rtt);
    let shadow = rate_mul_div(1700, 1_000_000_000_000_000, 20 * rtt);
    assert_eq!(g.fresh.ceiling_upps, fresh * 4);
    assert_eq!(g.shadow.ceiling_upps, shadow * 4);
    assert_eq!(g.fresh.previous_packets, 500);
    assert_eq!(g.shadow.previous_packets, 900);
    g.limit(fresh * 3);
    g
}
#[test]
fn loss_and_ce_retract_tiny_rtt_synthetic_seed_to_overlapping_delivery_ceiling() {
    for legacy_seed in [false, true] {
        for ce in [false, true] {
            let mut s = fresh(None, 0);
            sample(&mut s, 100_000, T0 + 100_000);
            if legacy_seed {
                // The 10 ms floor prevents the original >200k pps seed. Retain
                // that historical 100 us seed explicitly to isolate the clamp.
                let seed = rate_mul_div(46_720, 1_000_000_000_000_000, 100_000) / 560;
                s.startup.seed_ubps = seed * 560;
                s.congestion_event_rate_upps = seed;
                s.delivery_growth = DeliveryGrowth::new(T0 + 100_000, seed);
                assert!(seed > 200_000 * 1_000_000);
            }
            s.stats.cc_rate_upps = s.startup_rate(None);
            s.delivery_growth.fresh.ceiling_upps = 180_000_000;
            s.delivery_growth.shadow.ceiling_upps = 200_000_000;
            assert!(s.delivery_growth.last_rate_upps > 200_000_000);
            for i in 1..=2 {
                let sent = T0 + i * 100_000_000;
                let now = sent + 20_000_000;
                if i == 2 {
                    // Once startup exits, lower ceilings must not affect a cut.
                    s.delivery_growth.fresh.ceiling_upps = 1_000_000;
                    s.delivery_growth.shadow.ceiling_upps = 2_000_000;
                }
                if ce {
                    s.ecn_congestion_received = true;
                    s.ecn_oldest_send_time = sent;
                    assert!(apply_ecn_congestion(&mut s, now, &crate::ship::CC, None));
                } else {
                    assert!(apply_loss_congestion(&mut s, sent, now, &crate::ship::CC, None));
                }
                assert!(s.cc_startup_done);
                assert_eq!(s.congestion_event_rate_upps, if i == 1 { 200_000_000 } else { 160_000_000 });
                assert_eq!(rate(&s, now), if i == 1 { 160_000_000 } else { 128_000_000 });
                s.stats.cc_rate_upps = rate(&s, now);
            }
        }
    }
}

#[test]
fn established_idle_sender_gets_normal_loss_and_ce_cut_after_sparse_delivery() {
    // Build the low ceiling from ACK work, not an installed test value:
    // establish 1000 pps, idle, send one sparse packet, then resume after idle.
    let rtt = 100_000_000;
    for ce in [false, true] {
        let mut s = fresh(None, 0);
        sample(&mut s, rtt, T0 + rtt);
        s.cc_startup_done = true;
        let start = T0 + rtt;
        s.delivery_growth = DeliveryGrowth::new(start, 1);
        for i in 1..=2 {
            s.delivery_growth.acknowledged_samples(
                start + i * 1_000_000_000, (1000, rtt), (1000, rtt), rtt, 1, 2,
            );
        }
        let idle = start + 2_000_000_000;
        s.congestion_event_rate_upps = 1_250_000_000;
        s.congestion_event_time_ns = idle;
        s.stats.cc_rate_upps = 1_000_000_000;
        assert_eq!(s.delivery_growth.limit(s.stats.cc_rate_upps), 1_000_000_000);
        update_app_limit(&mut s, idle, false);
        let sent = idle + 2_000_000_000;
        update_app_limit(&mut s, sent, true);
        update_app_limit(&mut s, sent, false);
        let ack = sent + rtt + crate::ship::ACK.max_delay_us as u64 * 1000;
        let latency = s.delivery_growth.receipt_latency(ack, sent).unwrap();
        let shadow = s.delivery_growth.shadow_receipt_latency(ack, sent).unwrap();
        s.delivery_growth.acknowledged_samples(ack, (1, latency), (1, shadow), rtt, 1, 2);
        let resumed = ack + 2_000_000_000;
        update_app_limit(&mut s, resumed, true);
        let before = s.delivery_growth.bound(rate(&s, resumed));
        assert_eq!(before, 1_000_000_000);
        assert_eq!(s.delivery_growth.ceiling(), 18_181_818);
        let lost_sent = resumed + rtt;
        let now = lost_sent + rtt;
        if ce {
            s.ecn_congestion_received = true;
            s.ecn_oldest_send_time = lost_sent;
            assert!(apply_ecn_congestion(&mut s, now, &crate::ship::CC, None));
        } else {
            assert!(apply_loss_congestion(&mut s, lost_sent, now, &crate::ship::CC, None));
        }
        let after = rate(&s, now);
        println!("idle ce={ce}: before={before} ceiling={} after={after} micropps", s.delivery_growth.ceiling());
        assert_eq!(after, before * 4 / 5, "ordinary loss/CE must keep the normal 0.8x cut");
    }
}

#[test]
fn delivery_cut_is_unchanged_under_steady_random_loss() {
    let rtt = 100_000_000;
    let mut s = fresh(None, 0);
    sample(&mut s, rtt, T0 + rtt);
    s.cc_startup_done = true;
    s.congestion_event_rate_upps = 1_250_000_000;
    s.stats.cc_rate_upps = 1_000_000_000;
    let mut random = 17u64;
    let mut cuts = 0;
    for tick in 1..=100 {
        let mut delivered = 0;
        for _ in 0..100 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            delivered += u64::from(random % 100 >= 2);
        }
        let now = T0 + rtt + tick * rtt;
        s.delivery_growth.acknowledged_samples(
            now, (delivered, rtt), (delivered, rtt), rtt, 1, 2,
        );
        if tick > 2 && delivered < 100 {
            let sent = now - rtt / 2;
            let (mut discovered, mode) = state_rate(
                &s, sent - s.congestion_event_time_ns, crate::ship::CC.recovery_rtts * rtt, &crate::ship::CC,
            );
            if mode != 'R' {
                discovered = (discovered + (s.congestion_event_rate_upps as f64 * crate::ship::CC.rate_rp) as u64) / 2;
            }
            let normal = congestion_discovery_rate(&s, discovered, None);
            if apply_loss_congestion(&mut s, sent, now, &crate::ship::CC, None) {
                cuts += 1;
                assert_eq!(s.congestion_event_rate_upps, normal, "clamp changed steady-state cut");
            }
        }
    }
    assert!(cuts > 20);
}

#[test]
fn accepted_congestion_exit_retains_k4_evidence_then_fresh_k2_replaces_it() {
    let rtt = 100_000_000;
    // No RTT seed yet: startup_first_congestion declines and the ordinary
    // accepted ECN cut (which does not reset delivery evidence) ends startup.
    let mut s = fresh(None, 0);
    s.delivery_growth = retained_growth(rtt);
    let (fc, sc) = (s.delivery_growth.fresh.ceiling_upps, s.delivery_growth.shadow.ceiling_upps);
    let last = s.delivery_growth.last_rate_upps;
    let (fp, sp) = (s.delivery_growth.fresh.previous_packets, s.delivery_growth.shadow.previous_packets);
    assert!(fc > 0 && sc > fc && last > 0);
    assert_eq!(s.delivery_allowance(), 4);
    s.ecn_congestion_received = true;
    s.ecn_oldest_send_time = T0 + 100_000_000_000; // past the guard for any RTT_mean
    assert!(apply_ecn_congestion(&mut s, T0 + 100_000_000_001, &crate::ship::CC, None));
    assert!(s.cc_startup_done);
    assert_eq!(s.delivery_allowance(), 2);
    // The cut itself must not rewrite stored windows, history or last rate.
    assert_eq!(s.delivery_growth.fresh.ceiling_upps, fc);
    assert_eq!(s.delivery_growth.shadow.ceiling_upps, sc);
    assert_eq!(s.delivery_growth.fresh.previous_packets, fp);
    assert_eq!(s.delivery_growth.shadow.previous_packets, sp);
    assert_eq!(s.delivery_growth.last_rate_upps, last);
    assert_eq!(s.delivery_growth.ceiling(), sc);
    assert_eq!(s.delivery_growth.bound(u64::MAX), sc.max(last));
    // Fresh evidence after exit closes both windows with k = 2 and replaces
    // (not max-merges) the old k = 4 ceilings.
    let now = T0 + 41 * rtt;
    let k = s.delivery_allowance();
    s.delivery_growth.acknowledged_samples(now, (300, 0), (400, 0), rtt, 1, k);
    let g = &s.delivery_growth;
    let elapsed = |start: u64, prev: u64| (now - start).saturating_add(prev);
    let want = |pk: u64, prev: u64, cov: u64| {
        rate_mul_div(pk + prev, 1_000_000_000_000_000, cov).max(1) * 2
    };
    assert_eq!(g.fresh.ceiling_upps, want(300, fp, elapsed(T0 + 20 * rtt, 10 * rtt)));
    assert_eq!(g.shadow.ceiling_upps, want(400, sp, elapsed(T0 + 20 * rtt, 10 * rtt)));
    assert!(g.fresh.ceiling_upps < fc && g.shadow.ceiling_upps < sc);
    assert_eq!(g.last_rate_upps, last); // only limit() moves it
}
#[test]
fn k2_after_exit_empty_partial_and_full_windows() {
    let rtt = 100_000_000;
    let mut s = fresh(None, 0);
    s.delivery_growth = retained_growth(rtt);
    let (fc, sc) = (s.delivery_growth.fresh.ceiling_upps, s.delivery_growth.shadow.ceiling_upps);
    s.cc_startup_done = true;
    let t = T0 + 20 * rtt; // both windows restart here
    // Empty evidence: nothing changes, not even the window start.
    s.delivery_growth.acknowledged_samples(t + 50 * rtt, (0, 0), (0, 0), rtt, 1, 2);
    assert_eq!(s.delivery_growth.fresh.ceiling_upps, fc);
    assert_eq!(s.delivery_growth.shadow.start_ns, t);
    // Partial window (span < feedback): evidence is added but a ceiling can
    // only rise (max-merge), never be lowered by the k = 2 multiplier.
    let part = t + 1_000_000;
    s.delivery_growth.acknowledged_samples(part, (1, 0), (1, 0), rtt, 1, 2);
    assert_eq!(s.delivery_growth.fresh.ceiling_upps, fc);
    assert_eq!(s.delivery_growth.shadow.ceiling_upps, sc);
    assert_eq!(s.delivery_growth.fresh.start_ns, t);
    // Full window: replaced by measured * 2 for fresh and shadow separately.
    let now = t + 10 * rtt;
    s.delivery_growth.acknowledged_samples(now, (700, 0), (50, 0), rtt, 1, 2);
    let g = &s.delivery_growth;
    let cov = 20 * rtt;
    assert_eq!(g.fresh.ceiling_upps, rate_mul_div(500 + 700 + 1, 1_000_000_000_000_000, cov) * 2);
    assert_eq!(g.shadow.ceiling_upps, rate_mul_div(900 + 50 + 1, 1_000_000_000_000_000, cov) * 2);
    assert_ne!(g.fresh.ceiling_upps, g.shadow.ceiling_upps);
}
#[test]
fn delivery_evidence_boundaries_zero_feedback_floor_overflow_and_measured_cap() {
    let rtt = 100_000_000;
    let feedback = rtt + crate::ship::ACK.max_delay_us as u64 * 1000;
    for k in [2, 4] {
        // Zero packets: no mutation, no window close.
        let mut e = DeliveryEvidence::new(T0, 7);
        assert!(!e.acknowledged(T0 + 100 * feedback, 0, 0, rtt, 1, k));
        assert_eq!((e.ceiling_upps, e.packets, e.start_ns), (7, 0, T0));
        // One ns short of feedback: open, floor*k merged, no measured ceiling.
        let mut e = DeliveryEvidence::new(T0, 0);
        assert!(!e.acknowledged(T0 + feedback - 1, 1000, 0, rtt, 5, k));
        assert_eq!((e.ceiling_upps, e.start_ns, e.packets), (5 * k, T0, 1000));
        // Exactly feedback: closes, measured over `feedback`.
        let mut e = DeliveryEvidence::new(T0, 0);
        assert!(e.acknowledged(T0 + feedback, 1000, 0, rtt, 5, k));
        let rate = rate_mul_div(1000, 1_000_000_000_000_000, feedback);
        assert_eq!(e.ceiling_upps, rate * k);
        assert_eq!((e.start_ns, e.packets, e.previous_packets), (T0 + feedback, 0, 1000));
        // A large ack latency lengthens the feedback requirement.
        let mut e = DeliveryEvidence::new(T0, 0);
        let lat = 3 * feedback;
        assert!(!e.acknowledged(T0 + 2 * feedback, 10, lat, rtt, 1, k));
        assert!(e.acknowledged(T0 + lat, 10, lat, rtt, 1, k));
        // Measured rate below the floor: floor * k wins.
        let mut e = DeliveryEvidence::new(T0, 0);
        assert!(e.acknowledged(T0 + feedback, 1, 0, rtt, 1_000_000_000, k));
        assert_eq!(e.ceiling_upps, 1_000_000_000 * k);
        // Floor overflow saturates (open window) and a closed window is capped.
        let mut e = DeliveryEvidence::new(T0, 0);
        assert!(!e.acknowledged(T0 + 1, 1, 0, rtt, u64::MAX, k));
        assert_eq!(e.ceiling_upps, u64::MAX);
        let mut e = DeliveryEvidence::new(T0, 0);
        assert!(e.acknowledged(T0 + feedback, 1, 0, rtt, u64::MAX, k));
        assert_eq!(e.ceiling_upps, MAX_CC_RATE_UPPS);
        // Measured rate times k saturates at the cap, not at u64::MAX.
        let mut e = DeliveryEvidence::new(T0, 0);
        assert!(e.acknowledged(T0 + feedback, u64::MAX, 0, rtt, 1, k));
        assert_eq!(e.ceiling_upps, MAX_CC_RATE_UPPS);
        // Just under the cap before multiplying still clamps after it.
        let mut e = DeliveryEvidence::new(T0, 0);
        assert!(e.acknowledged(T0 + feedback, 1, 0, rtt, MAX_CC_RATE_UPPS / k + 1, k));
        assert_eq!(e.ceiling_upps, MAX_CC_RATE_UPPS);
    }
}
