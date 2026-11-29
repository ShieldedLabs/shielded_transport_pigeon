//! Deterministic real-pacer/controller tests. Public Pump coverage lives in send_lane_tests.
use super::*;
const T: u64 = 10_000_000_000;
fn state() -> ConnectionStateConnected {
    let ConnectionState::Connected(mut s) = new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T) else { unreachable!() };
    s.RTT_mean = 500;
    s.congestion_event_time_ns = T;
    s.cc_startup_done = true;
    s.stats.cc_rate_upps = 1_000_000_000; // 1000 packets/s, one millisecond per slot
    s.last_sent_could_have_sent_data_packet = T;
    s.last_pacing_ack_received_time = T;
    s
}
#[test]
fn local_service_healthy_frame_batching_and_busy_quantums_are_not_starvation() {
    let mut s = state();
    local_service_obligation(&mut s, T, 1, true, 1_000_000, 0);
    // 16ms frame cadence catches up fully inside the existing 64-slot grant.
    service_connection(&mut s, T + 16_000_000, 2, T + 16_000_000);
    assert_eq!(s.stats.cc_local_service_episodes, 0);
    assert_eq!(s.congestion_event_time_ns, T);
    // Deadline exit alone is not evidence: a residual grant serviced immediately
    // retains normal execution-time growth, with no permanent freeze/entry count.
    local_service_obligation(&mut s, T + 16_000_000, 2, true, 0, 8_000_000);
    service_connection(&mut s, T + 16_100_000, 3, T + 16_100_000);
    assert_eq!(s.stats.cc_local_service_episodes, 0);
    assert_eq!(s.congestion_event_time_ns, T);
    for eligible in [false, false, false, false] { // absent obligations are inert; gate coverage uses real Pump tests
        local_service_obligation(&mut s, T + 20_000_000, 3, eligible, 0, 0);
        service_connection(&mut s, T + 1_000_000_000, 4, T + 1_000_000_000);
    }
    assert_eq!(s.stats.cc_local_service_episodes, 0);
}
#[test]
fn local_service_clipping_partial_pause_and_repeated_observations_are_idempotent() {
    let mut s = state();
    local_service_obligation(&mut s, T, 1, true, 1_000_000, 0);
    service_connection(&mut s, T + 100_000_000, 2, T + 100_000_000);
    // 100ms budget minus 64 slots minus the existing 2ms carry, not the whole gap.
    assert_eq!(s.stats.cc_local_service_paused_ns, 34_000_001);
    assert_eq!(s.stats.cc_local_service_episodes, 1);
    assert_eq!(s.stats.cc_local_service_reasons, LOCAL_SERVICE_LATE_CALL);
    assert_eq!(s.congestion_event_time_ns, T + 34_000_001);
    service_connection(&mut s, T + 100_000_000, 2, T + 100_000_000);
    assert_eq!(s.stats.cc_local_service_paused_ns, 34_000_001);
    service_connection(&mut s, T + 101_000_000, 2, T + 100_000_000);
    assert_eq!(s.stats.cc_local_service_paused_ns, 35_000_001);
    assert_eq!(s.stats.cc_local_service_episodes, 1);
    // More service: a fresh fully converted plan does not retain a freeze flag.
    s.last_sent_could_have_sent_data_packet = T + 101_000_000;
    local_service_obligation(&mut s, T + 101_000_000, 2, true, 1_000_000, 0);
    service_connection(&mut s, T + 102_000_000, 3, T + 102_000_000);
    assert!(!s.stats.cc_local_service_limited);
    assert_eq!(s.stats.cc_local_service_episodes, 1);
}
#[test]
fn local_service_budget_boundary_and_app_overlap_are_one_curve_pause() {
    let mut s = state();
    local_service_obligation(&mut s, T, 1, true, 0, 8_000_000);
    update_app_limit(&mut s, T + 2_000_000, false);
    service_connection(&mut s, T + 5_000_000, 2, T + 5_000_000);
    assert_eq!(s.stats.cc_local_service_paused_ns, 4_850_000);
    assert_eq!(s.stats.cc_local_service_deadline_entries, 1);
    assert_eq!(s.app_limit_time_offset, 150_000);
    update_app_limit(&mut s, T + 6_000_000, true);
    assert_eq!(s.congestion_event_time_ns, T + 5_850_000);
}
#[test]
fn local_service_startup_keeps_serviced_ack_time_not_zero_or_wall_time() {
    let mut s = state();
    s.cc_startup_done = false;
    s.startup = Some(crate::startup::Startup::new(T, 131_072_000, None));
    s.startup_sample(50_000_000, T);
    // Controlled 1000pps pacing, with the real four-slot byte-credit cap.
    s.congestion_event_rate_upps = 1_000_000_000;
    s.startup.as_mut().unwrap().seed_ubps = 1_000_000_000 * network_charge(s.current_tu);
    s.stats.cc_rate_upps = 1_000_000_000;
    for i in 0..4 {
        let begin = T + i * 10_000_000;
        s.startup.as_mut().unwrap().pacing.reset(begin);
        local_service_obligation(&mut s, begin, i + 1, true, 1_000_000, 0);
        let now = begin + 10_000_000;
        service_connection(&mut s, now, i + 2, now);
        let before = s.startup.as_ref().unwrap().progress_ns;
        s.startup_delivered(now, u64::MAX);
        let earned = s.startup.as_ref().unwrap().progress_ns - before;
        assert_eq!(earned, 4_000_000, "only the real four converted slots earn startup time");
    }
    assert!(s.startup.as_ref().unwrap().progress_ns > 0);
}
#[test]
fn local_service_queued_ack_cannot_reclaim_excluded_startup_time() {
    let mut s = state();
    s.cc_startup_done = false;
    s.startup = Some(crate::startup::Startup::new(T, 131_072_000, None));
    s.startup_sample(50_000_000, T);
    s.congestion_event_rate_upps = 1_000_000_000;
    s.startup.as_mut().unwrap().seed_ubps = 1_000_000_000 * network_charge(s.current_tu);
    s.stats.cc_rate_upps = 1_000_000_000;
    local_service_obligation(&mut s, T, 1, true, 1_000_000, 0);
    service_connection(&mut s, T + 100_000_000, 2, T + 100_000_000);
    assert_eq!(s.startup.as_ref().unwrap().ack_ns, T + 96_000_000);
    // Queued feedback keeps its arrival time, earlier than the owner's pause.
    s.startup_delivered(T + 50_000_000, u64::MAX);
    assert_eq!(s.startup.as_ref().unwrap().ack_ns, T + 96_000_000);
    assert_eq!(s.startup.as_ref().unwrap().progress_ns, 0);
    s.startup_delivered(T + 100_000_000, u64::MAX);
    assert_eq!(s.startup.as_ref().unwrap().progress_ns, 4_000_000);
}
#[test]
fn local_service_real_congestion_guard_and_rtt_reanchor() {
    for ce in [true, false] {
        let mut s = state();
        let sent = T + 30_000_000;
        local_service_obligation(&mut s, T, 1, true, 0, 100_000_000);
        service_connection(&mut s, T + 1_000_000_000, 2, T + 1_000_000_000);
        assert_eq!(s.guard_time_ns(), T);
        let accepted = if ce {
            s.ecn_congestion_received = true;
            s.ecn_oldest_send_time = sent;
            apply_ecn_congestion(&mut s, T + 1_000_000_000, &crate::ship::CC, None)
        } else { apply_loss_congestion(&mut s, sent, T + 1_000_000_000, &crate::ship::CC, None) };
        assert!(accepted, "genuine pre-pause feedback was suppressed");
        assert_eq!(s.app_limit_time_offset, 0);
        s.ecn_congestion_received = true;
        s.ecn_oldest_send_time = sent;
        assert!(!apply_ecn_congestion(&mut s, T + 1_001_000_000, &crate::ship::CC, None));
        assert!(!apply_loss_congestion(&mut s, sent, T + 1_001_000_000, &crate::ship::CC, None));
        service_connection(&mut s, T + 2_000_000_000, 3, T + 2_000_000_000);
        assert_eq!(s.congestion_event_time_ns, T + 1_000_000_000); // old plan retired at cut
    }
    let mut s = state();
    local_service_obligation(&mut s, T, 1, true, 1_000_000, 0);
    service_connection(&mut s, T + 100_000_000, 2, T + 100_000_000);
    let shift = s.congestion_event_time_ns - s.guard_time_ns();
    s.RTT_sample_sums[0] = 1000; s.RTT_sample_counts[0] = 1; s.RTT_sample_cursor = 1;
    update_connection_rtt(&mut s, T + 100_000_000, &crate::ship::CC);
    assert_eq!(s.guard_time_ns(), s.congestion_event_time_ns.saturating_sub(shift));
}
#[test]
fn local_service_snapshot_does_not_double_account_outstanding_plan() {
    let mut s = state();
    local_service_obligation(&mut s, T, 1, true, 0, 8_000_000);
    let before = s.stats;
    assert!(!before.cc_local_service_limited);
    service_connection(&mut s, T + 5_000_000, 2, T + 5_000_000);
    let assessed = s.stats;
    assert!(assessed.cc_local_service_limited);
    assert_eq!(assessed.cc_local_service_observed_ns, T + 5_000_000);
    assert_eq!(assessed.cc_local_service_paused_ns, 4_850_000);
    local_service_obligation(&mut s, T + 5_000_000, 2, false, 0, 0);
    let snapshot = s.stats; // reads/new plans cannot manufacture or erase an assessment
    assert!(snapshot.cc_local_service_limited);
    assert_eq!(snapshot.cc_local_service_observed_ns, assessed.cc_local_service_observed_ns);
    assert_eq!(snapshot.cc_local_service_paused_ns, assessed.cc_local_service_paused_ns);
    service_connection(&mut s, T + 6_000_000, 3, T + 6_000_000);
    assert!(!s.stats.cc_local_service_limited);
    assert_eq!(s.stats.cc_local_service_observed_ns, T + 6_000_000);
    assert_eq!(s.stats.cc_local_service_episodes, 1);
}

#[test]
fn local_service_real_deferred_encoder_is_work_not_empty() {
    let mut buf = SendQueues::new(1, (1_000_000, 8 << 20, 8 << 20));
    buf.fec_adaptive = Some(crate::fec_adapt::FecAdaptiveState::new(crate::ship::FEC, T));
    assert!(buf.submit_messages(0, vec![vec![7; 400_000]]).is_empty());
    let mut packet = [0; 1200];
    buf.fec_prepare_packet(0);
    let emitted = buf.fill_packet(&mut packet, 506);
    assert!(emitted > 0);
    assert!(buf.has_unsent_data());
    assert!(matches!(buf.queues[0].fec_send_slot.as_ref().unwrap().encoder, FecEncoderState::Deferred));
    // Exercise the exact actual pump obligation gate after a real fill, not
    // merely has_unsent_data. Empty/failed fill remains a distinct negative.
    assert!(!local_service_has_work(buf.has_unsent_data(), true, 0));
    assert!(!local_service_has_work(false, true, emitted));
    let eligible = local_service_has_work(buf.has_unsent_data(), true, emitted);
    assert!(eligible);
    let mut s = state();
    local_service_obligation(&mut s, T, 1, eligible, 0, 8_000_000);
    service_connection(&mut s, T + 5_000_000, 2, T + 5_000_000);
    assert_eq!(s.stats.cc_local_service_episodes, 1);
    let mut encoded = false;
    for seq in 1..1024 {
        buf.fec_prepare_packet(seq); buf.fill_packet(&mut packet, 506);
        encoded |= buf.queues[0].fec_send_slot.as_ref().is_some_and(|f| matches!(f.encoder, FecEncoderState::Ready(_)));
        if encoded { break; }
    }
    assert!(encoded, "real parity encoder was never constructed");
}
#[test]
fn local_service_legacy_ack_floor_forfeiture_is_positive_evidence() {
    let mut s = state();
    s.stats.cc_rate_upps = 100_000_000;
    local_service_obligation(&mut s, T, 1, true, 10_000_000, 0);
    s.last_pacing_ack_received_time = T + 200_000_000;
    service_connection(&mut s, T + 200_000_000, 2, T + 200_000_000);
    assert_eq!(s.stats.cc_local_service_paused_ns, 150_000_000,
        "50ms ACK floor discards 150ms even though the 64-slot cap does not clip");
}
#[test]
fn local_service_zero_local_app_and_rtt_trace_keeps_baseline_epoch() {
    let mut s = state();
    update_app_limit(&mut s, T + 1_000_000, false);
    let before = s.congestion_event_time_ns;
    service_connection(&mut s, T + 100_000_000, 2, T + 100_000_000);
    assert_eq!(s.congestion_event_time_ns, before, "a zero-local RX observation must not slide app-only epoch");
    update_app_limit(&mut s, T + 100_000_000, false);
    assert_eq!(s.congestion_event_time_ns, before, "repeated app-empty observations preserve the baseline epoch");
    let now = T + 100_000_000;
    let old_k = crate::ship::CC.recovery_rtts * s.RTT_mean as u64 * 100_000;
    let new_k = crate::ship::CC.recovery_rtts * 1000 * 100_000;
    let current_t = now.saturating_sub(s.congestion_event_time_ns);
    let expected = rtt_reanchor_age_hold(current_t, s.congestion_event_rate_upps, old_k, new_k,
        &connection_curve_policy(&s, &crate::ship::CC), s.cc_startup_done, s.fresh_hold).unwrap();
    s.RTT_sample_sums[0] = 1000; s.RTT_sample_counts[0] = 1; s.RTT_sample_cursor = 1;
    update_connection_rtt(&mut s, now, &crate::ship::CC);
    assert_eq!(s.congestion_event_time_ns, now.saturating_sub(expected));
    assert_eq!(s.stats.cc_local_service_paused_ns, 0);
}

#[test]
fn local_service_guard_shift_counts_only_applied_app_age_at_zero_clamp() {
    let mut s = state();
    local_service_obligation(&mut s, T, 1, true, 1_000_000, 0);
    s.is_app_limited = true;
    s.delivery_growth.app_limited_since_ns = T + 100_000_000;
    s.app_limit_time_offset = 0; // possible fresh RTT reanchor
    service_connection(&mut s, T + 200_000_000, 2, T + 200_000_000);
    assert!(s.stats.cc_local_service_paused_ns > 0);
    assert_eq!(s.app_limit_time_offset, 0);
    assert_eq!(s.guard_time_ns(), s.congestion_event_time_ns,
        "zero active app age cannot create a phantom local-only guard slide");
}

#[test]
fn local_service_network_outage_is_not_local_service() {
    let mut s = state();
    let mut buf = SendQueues::new(1, (1_000_000, 8 << 20, 8 << 20));
    local_service_obligation(&mut s, T, 1, true, 1_000_000, 0);
    enter_outage(&mut s, &mut buf, T + 1_000_000, 0, None);
    // The pacer is not run during an outage; a long gap must not become LATE.
    service_connection(&mut s, T + 60_000_000_000, 2, T + 60_000_000_000);
    assert_eq!(s.stats.cc_local_service_paused_ns, 0);
    assert_eq!(s.stats.cc_local_service_episodes, 0);
    assert_eq!(s.stats.cc_local_service_late_entries, 0);
    assert!(!s.stats.cc_local_service_limited);
}
#[test]
fn local_service_startup_deadline_residual_is_retained_credit_not_forfeit() {
    let mut s = state();
    s.cc_startup_done = false;
    s.startup = Some(crate::startup::Startup::new(T, 131_072_000, None));
    s.startup_sample(50_000_000, T);
    s.congestion_event_rate_upps = 1_000_000_000;
    s.startup.as_mut().unwrap().seed_ubps = 1_000_000_000 * network_charge(s.current_tu);
    s.stats.cc_rate_upps = 1_000_000_000;
    let charge = network_charge(s.current_tu) * 1_000_000;
    let p = &mut s.startup.as_mut().unwrap().pacing;
    p.reset(T);
    p.credit = 2 * charge; // interrupted grant: the byte pacer keeps this credit
    let ack_before = s.startup.as_ref().unwrap().ack_ns;
    local_service_obligation(&mut s, T, 1, true, 0, 2_000_000);
    service_connection(&mut s, T + 1_000_000, 2, T + 1_000_000);
    assert_eq!(s.stats.cc_local_service_paused_ns, 0);
    assert_eq!(s.stats.cc_local_service_deadline_entries, 0);
    assert_eq!(s.startup.as_ref().unwrap().ack_ns, ack_before);
    assert_eq!(s.congestion_event_time_ns, T);
}
