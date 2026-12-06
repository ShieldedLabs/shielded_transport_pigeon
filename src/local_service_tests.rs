//! Deterministic real-pacer/controller tests. Public Pump coverage lives in send_lane_tests.
use super::*;
const T: u64 = 10_000_000_000;
fn state() -> ConnectionStateConnected {
    let ConnectionState::Connected(mut s) = new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T) else { unreachable!() };
    s.RTT_mean = 500;
    s.congestion_event_time_ns = T;
    s.cc_startup_done = true;
    s.startup.pacing.startup_packets = 0; // Established post-allowance fixture.
    s.stats.cc_rate_upps = 1_000_000_000; // 1000 packets/s, one millisecond per slot
    s
}
#[test]
fn local_service_healthy_frame_batching_and_busy_quantums_are_not_starvation() {
    let mut s = state();
    s.stats.cc_rate_upps = 250_000_000; // 250 packets/s, four milliseconds per slot
    local_service_obligation(&mut s, T, 1, true, 4_000_000);
    // 16ms frame cadence catches up fully inside the existing four-slot credit cap.
    service_connection(&mut s, T + 16_000_000, 2, T + 16_000_000);
    assert_eq!(s.stats.cc_local_service_episodes, 0);
    assert_eq!(s.congestion_event_time_ns, T);
    // Deadline exit alone is not evidence: the interrupted grant stays as byte
    // credit and, serviced immediately, retains normal execution-time growth
    // with no permanent freeze/entry count.
    assert_eq!(s.startup.pacing.grant(250_000_000, s.current_tu, T + 16_000_000, false), 4);
    local_service_obligation(&mut s, T + 16_000_000, 2, true, 0);
    service_connection(&mut s, T + 16_100_000, 3, T + 16_100_000);
    assert_eq!(s.stats.cc_local_service_episodes, 0);
    assert_eq!(s.congestion_event_time_ns, T);
    for eligible in [false, false, false, false] { // absent obligations are inert; gate coverage uses real Pump tests
        local_service_obligation(&mut s, T + 20_000_000, 3, eligible, 0);
        service_connection(&mut s, T + 1_000_000_000, 4, T + 1_000_000_000);
    }
    assert_eq!(s.stats.cc_local_service_episodes, 0);
}
#[test]
fn local_service_clipping_partial_pause_and_repeated_observations_are_idempotent() {
    let mut s = state();
    local_service_obligation(&mut s, T, 1, true, 1_000_000);
    service_connection(&mut s, T + 100_000_000, 2, T + 100_000_000);
    // 100ms budget minus the existing four-slot credit cap, not the whole gap.
    assert_eq!(s.stats.cc_local_service_paused_ns, 96_000_000);
    assert_eq!(s.stats.cc_local_service_episodes, 1);
    assert_eq!(s.stats.cc_local_service_reasons, LOCAL_SERVICE_LATE_CALL);
    assert_eq!(s.congestion_event_time_ns, T + 96_000_000);
    service_connection(&mut s, T + 100_000_000, 2, T + 100_000_000);
    assert_eq!(s.stats.cc_local_service_paused_ns, 96_000_000);
    service_connection(&mut s, T + 101_000_000, 2, T + 100_000_000);
    assert_eq!(s.stats.cc_local_service_paused_ns, 97_000_000);
    assert_eq!(s.stats.cc_local_service_episodes, 1);
    // More service: a fresh fully converted plan does not retain a freeze flag.
    s.startup.pacing.reset(T + 101_000_000);
    local_service_obligation(&mut s, T + 101_000_000, 2, true, 1_000_000);
    service_connection(&mut s, T + 102_000_000, 3, T + 102_000_000);
    assert!(!s.stats.cc_local_service_limited);
    assert_eq!(s.stats.cc_local_service_episodes, 1);
}
#[test]
fn local_service_late_call_and_app_overlap_are_one_curve_pause() {
    let mut s = state();
    s.stats.cc_rate_upps = 1_000_000_000_000; // four slots are 4us: the late grace bounds the pause
    local_service_obligation(&mut s, T, 1, true, 0);
    update_app_limit(&mut s, T + 2_000_000, false);
    service_connection(&mut s, T + 5_000_000, 2, T + 5_000_000);
    assert_eq!(s.stats.cc_local_service_paused_ns, 5_000_000 - SERVICE_LATE_GRACE_NS);
    assert_eq!(s.stats.cc_local_service_late_entries, 1);
    assert_eq!(s.stats.cc_local_service_reasons, LOCAL_SERVICE_LATE_CALL);
    assert_eq!(s.app_limit_time_offset, SERVICE_LATE_GRACE_NS);
    update_app_limit(&mut s, T + 6_000_000, true);
    assert_eq!(s.congestion_event_time_ns, T + 5_000_000 + 1_000_000 - SERVICE_LATE_GRACE_NS);
}
#[test]
fn local_service_startup_keeps_serviced_ack_time_not_zero_or_wall_time() {
    let mut s = state();
    s.cc_startup_done = false;
    s.startup = crate::startup::Startup::new(T, 131_072_000, None);
    s.startup_sample(50_000_000, T);
    // Controlled 1000pps pacing, with the real four-slot byte-credit cap.
    s.congestion_event_rate_upps = 1_000_000_000;
    s.startup.seed_ubps = 1_000_000_000 * network_charge(s.current_tu);
    s.stats.cc_rate_upps = 1_000_000_000;
    for i in 0..4 {
        let begin = T + i * 10_000_000;
        s.startup.pacing.reset(begin);
        local_service_obligation(&mut s, begin, i + 1, true, 1_000_000);
        let now = begin + 10_000_000;
        service_connection(&mut s, now, i + 2, now);
        let before = s.startup.progress_ns;
        s.startup_delivered(now, u64::MAX);
        let earned = s.startup.progress_ns - before;
        assert_eq!(earned, 4_000_000, "only the real four converted slots earn startup time");
    }
    assert!(s.startup.progress_ns > 0);
}
#[test]
fn local_service_queued_ack_cannot_reclaim_excluded_startup_time() {
    let mut s = state();
    s.cc_startup_done = false;
    s.startup = crate::startup::Startup::new(T, 131_072_000, None);
    s.startup_sample(50_000_000, T);
    s.congestion_event_rate_upps = 1_000_000_000;
    s.startup.seed_ubps = 1_000_000_000 * network_charge(s.current_tu);
    s.stats.cc_rate_upps = 1_000_000_000;
    local_service_obligation(&mut s, T, 1, true, 1_000_000);
    service_connection(&mut s, T + 100_000_000, 2, T + 100_000_000);
    assert_eq!(s.startup.ack_ns, T + 96_000_000);
    // Queued feedback keeps its arrival time, earlier than the owner's pause.
    s.startup_delivered(T + 50_000_000, u64::MAX);
    assert_eq!(s.startup.ack_ns, T + 96_000_000);
    assert_eq!(s.startup.progress_ns, 0);
    s.startup_delivered(T + 100_000_000, u64::MAX);
    assert_eq!(s.startup.progress_ns, 4_000_000);
}
#[test]
fn local_service_real_congestion_guard_and_rtt_reanchor() {
    for ce in [true, false] {
        let mut s = state();
        let sent = T + 30_000_000;
        local_service_obligation(&mut s, T, 1, true, 0);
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
    local_service_obligation(&mut s, T, 1, true, 1_000_000);
    service_connection(&mut s, T + 100_000_000, 2, T + 100_000_000);
    let guard = s.guard_time_ns();
    s.RTT_sample_sums[0] = 1000; s.RTT_sample_counts[0] = 1; s.RTT_sample_cursor = 1;
    update_connection_rtt(&mut s, T + 100_000_000, &crate::ship::CC);
    assert_eq!(s.guard_time_ns(), guard);
}
#[test]
fn local_service_snapshot_does_not_double_account_outstanding_plan() {
    let mut s = state();
    s.stats.cc_rate_upps = 1_000_000_000_000; // four slots are 4us: the late grace bounds the pause
    local_service_obligation(&mut s, T, 1, true, 0);
    let before = s.stats;
    assert!(!before.cc_local_service_limited);
    service_connection(&mut s, T + 5_000_000, 2, T + 5_000_000);
    let assessed = s.stats;
    assert!(assessed.cc_local_service_limited);
    assert_eq!(assessed.cc_local_service_observed_ns, T + 5_000_000);
    assert_eq!(assessed.cc_local_service_paused_ns, 5_000_000 - SERVICE_LATE_GRACE_NS);
    local_service_obligation(&mut s, T + 5_000_000, 2, false, 0);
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
    let emitted = buf.fill_packet(&mut packet);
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
    local_service_obligation(&mut s, T, 1, eligible, 0);
    service_connection(&mut s, T + 5_000_000, 2, T + 5_000_000);
    assert_eq!(s.stats.cc_local_service_episodes, 1);
    let mut encoded = false;
    for seq in 1..1024 {
        buf.fec_prepare_packet(seq); buf.fill_packet(&mut packet);
        encoded |= buf.queues[0].fec_send_slot.as_ref().is_some_and(|f| matches!(f.encoder, FecEncoderState::Ready(_)));
        if encoded { break; }
    }
    assert!(encoded, "real parity encoder was never constructed");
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
    let expected = rtt_reanchor_age(current_t, s.congestion_event_rate_upps, old_k, new_k,
        &crate::ship::CC, s.regrowth.class).unwrap();
    s.RTT_sample_sums[0] = 1000; s.RTT_sample_counts[0] = 1; s.RTT_sample_cursor = 1;
    update_connection_rtt(&mut s, now, &crate::ship::CC);
    assert_eq!(s.congestion_event_time_ns, now.saturating_sub(expected));
    assert_eq!(s.stats.cc_local_service_paused_ns, 0);
}

#[test]
fn local_service_guard_shift_counts_only_applied_app_age_at_zero_clamp() {
    let mut s = state();
    local_service_obligation(&mut s, T, 1, true, 1_000_000);
    s.is_app_limited = true;
    s.delivery_growth.app_limited_since_ns = T + 100_000_000;
    s.app_limit_time_offset = 0; // possible fresh RTT reanchor
    service_connection(&mut s, T + 200_000_000, 2, T + 200_000_000);
    assert!(s.stats.cc_local_service_paused_ns > 0);
    assert_eq!(s.app_limit_time_offset, 0);
    assert_eq!(s.guard_time_ns(), T,
        "zero active app age cannot move the physical loss-evidence guard");
}

#[test]
fn local_service_network_outage_is_not_local_service() {
    let mut s = state();
    let mut buf = SendQueues::new(1, (1_000_000, 8 << 20, 8 << 20));
    local_service_obligation(&mut s, T, 1, true, 1_000_000);
    enter_outage(&mut s, &mut buf, T + 1_000_000, 0, None);
    // The pacer is not run during an outage; a long gap must not become LATE.
    service_connection(&mut s, T + 60_000_000_000, 2, T + 60_000_000_000);
    assert_eq!(s.stats.cc_local_service_paused_ns, 0);
    assert_eq!(s.stats.cc_local_service_episodes, 0);
    assert_eq!(s.stats.cc_local_service_late_entries, 0);
    assert!(!s.stats.cc_local_service_limited);
}
#[test]
fn loss_guard_resets_only_at_real_startup_and_outage_epochs() {
    let mut s = state();
    assert_eq!(s.guard_time_ns(), T);
    s.cc_startup_done = false;
    s.startup_sample(50_000_000, T + 50_000_000);
    assert_eq!(s.guard_time_ns(), T + 50_000_000);
    let bootstrap = 100_000_000 * network_charge(s.current_tu);
    s.startup_first_congestion(T + 100_000_000, bootstrap, &crate::ship::CC);
    assert!(s.cc_startup_done);
    assert_eq!(s.guard_time_ns(), T + 100_000_000);
    let mut buf = SendQueues::new(1, (100_000, 4096, 65536));
    enter_outage(&mut s, &mut buf, T + 200_000_000, 2, None);
    assert_eq!(s.guard_time_ns(), T + 100_000_000);
    resume_outage(&mut s, &mut buf, &mut [], T + 300_000_000, None);
    assert_eq!(s.guard_time_ns(), T + 300_000_000);
}

#[test]
fn loss_guard_accepts_loss_and_ce_after_app_idle_curve_reanchor() {
    for ce in [false, true] {
        let mut s = state();
        s.RTT_mean = 1000;
        let sent = T + 200_000_000;
        update_app_limit(&mut s, T + 300_000_000, false);
        let now = T + 2_000_000_000;
        s.anchor_paused(now);
        assert!(s.congestion_event_time_ns > sent);
        let accepted = if ce {
            s.ecn_congestion_received = true;
            s.ecn_oldest_send_time = sent;
            apply_ecn_congestion(&mut s, now, &crate::ship::CC, None)
        } else {
            apply_loss_congestion(&mut s, sent, now, &crate::ship::CC, None)
        };
        assert!(accepted, "application-idle curve time suppressed real post-event evidence");
        assert_eq!(s.guard_time_ns(), now);
        s.ecn_congestion_received = true;
        s.ecn_oldest_send_time = sent;
        assert!(!apply_ecn_congestion(&mut s, now + 1, &crate::ship::CC, None));
        assert!(!apply_loss_congestion(&mut s, sent, now + 1, &crate::ship::CC, None));
    }
}

#[test]
fn loss_guard_accepts_loss_and_ce_after_rtt_curve_reanchor() {
    for ce in [false, true] {
        let mut s = state();
        s.RTT_mean = 1000;
        s.congestion_event_rate_upps = 1_000_000_000;
        let sent = T + 200_000_000;
        let now = T + 2_000_000_000;
        s.RTT_sample_sums[0] = 10;
        s.RTT_sample_counts[0] = 1;
        s.RTT_sample_cursor = 1;
        update_connection_rtt(&mut s, now, &crate::ship::CC);
        assert!(s.congestion_event_time_ns > sent, "curve={} sent={sent}", s.congestion_event_time_ns);
        let accepted = if ce {
            s.ecn_congestion_received = true;
            s.ecn_oldest_send_time = sent;
            apply_ecn_congestion(&mut s, now, &crate::ship::CC, None)
        } else {
            apply_loss_congestion(&mut s, sent, now, &crate::ship::CC, None)
        };
        assert!(accepted, "RTT curve time suppressed real post-event evidence");
        assert_eq!(s.guard_time_ns(), now);
        // The real feedback timestamp still rejects old evidence and admits
        // the next physically fresh epoch, independently of curve movement.
        s.ecn_congestion_received = true;
        s.ecn_oldest_send_time = sent;
        assert!(!apply_ecn_congestion(&mut s, now + 1, &crate::ship::CC, None));
        assert!(!apply_loss_congestion(&mut s, sent, now + 1, &crate::ship::CC, None));
        s.ecn_congestion_received = true;
        s.ecn_oldest_send_time = now + 200_000_000;
        assert!(apply_ecn_congestion(&mut s, now + 300_000_000, &crate::ship::CC, None));
        assert_eq!(s.guard_time_ns(), now + 300_000_000);
    }
}

#[test]
fn local_service_startup_deadline_residual_is_retained_credit_not_forfeit() {
    let mut s = state();
    s.cc_startup_done = false;
    s.startup = crate::startup::Startup::new(T, 131_072_000, None);
    s.startup_sample(50_000_000, T);
    s.congestion_event_rate_upps = 1_000_000_000;
    s.startup.seed_ubps = 1_000_000_000 * network_charge(s.current_tu);
    s.stats.cc_rate_upps = 1_000_000_000;
    let charge = network_charge(s.current_tu) * 1_000_000;
    let p = &mut s.startup.pacing;
    p.reset(T);
    p.credit = 2 * charge; // interrupted grant: the byte pacer keeps this credit
    let ack_before = s.startup.ack_ns;
    local_service_obligation(&mut s, T, 1, true, 0);
    service_connection(&mut s, T + 1_000_000, 2, T + 1_000_000);
    assert_eq!(s.stats.cc_local_service_paused_ns, 0);
    assert_eq!(s.stats.cc_local_service_episodes, 0);
    assert_eq!(s.startup.ack_ns, ack_before);
    assert_eq!(s.congestion_event_time_ns, T);
}
