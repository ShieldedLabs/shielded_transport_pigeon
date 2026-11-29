//! Numerical old-API oracle: trace body also compiled unchanged against base9513c07.
use super::*;
type Point = (u64, u64, u64, u64, u16, bool);
fn trace(observe: fn(&mut ConnectionStateConnected, u64)) -> Vec<Point> {
    const T: u64 = 10_000_000_000;
    fn record(s: &ConnectionStateConnected, now: u64, out: &mut Vec<Point>) {
        let cc = connection_curve_policy(s, &crate::ship::CC);
        let age = if s.is_app_limited { s.app_limit_time_offset }
            else { now.saturating_sub(s.congestion_event_time_ns) };
        let rate = state_rate(s, age, cc.recovery_rtts * s.RTT_mean as u64 * 100_000,
            &cc, s.cc_startup_done).0;
        out.push((s.congestion_event_time_ns, s.app_limit_time_offset,
            s.congestion_event_rate_upps, rate, s.RTT_mean, s.is_app_limited));
    }
    let ConnectionState::Connected(mut s) =
        new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T)
        else { unreachable!() };
    s.RTT_mean = 500;
    s.congestion_event_time_ns = T;
    s.congestion_event_rate_upps = 1_000_000_000;
    s.stats.cc_rate_upps = 1_000_000_000;
    s.cc_startup_done = true;
    let mut out = Vec::new();
    record(&s, T, &mut out);
    update_app_limit(&mut s, T + 1_000_000, false);
    record(&s, T + 1_000_000, &mut out);
    for now in [T + 30_000_000, T + 60_000_000] {
        observe(&mut s, now); // absent local obligation: simulated RX assessment
        update_app_limit(&mut s, now, false);
        record(&s, now, &mut out);
    }
    s.RTT_sample_sums[0] = 1000;
    s.RTT_sample_counts[0] = 1;
    s.RTT_sample_cursor = 1;
    update_connection_rtt(&mut s, T + 100_000_000, &crate::ship::CC);
    record(&s, T + 100_000_000, &mut out);
    update_app_limit(&mut s, T + 120_000_000, true);
    observe(&mut s, T + 130_000_000);
    record(&s, T + 130_000_000, &mut out);
    s.ecn_congestion_received = true;
    s.ecn_oldest_send_time = T + 350_000_000;
    assert!(apply_ecn_congestion(&mut s, T + 500_000_000, &crate::ship::CC, None));
    record(&s, T + 500_000_000, &mut out);
    s.ecn_congestion_received = true;
    s.ecn_oldest_send_time = T + 350_000_000;
    assert!(!apply_ecn_congestion(&mut s, T + 510_000_000, &crate::ship::CC, None));
    assert!(!apply_loss_congestion(&mut s, T + 450_000_000, T + 700_000_000,
        &crate::ship::CC, None));
    record(&s, T + 700_000_000, &mut out);
    assert!(apply_loss_congestion(&mut s, T + 800_000_000, T + 1_000_000_000,
        &crate::ship::CC, None));
    record(&s, T + 1_000_000_000, &mut out);
    observe(&mut s, T + 1_100_000_000);
    record(&s, T + 1_100_000_000, &mut out);
    out
}
// Same old-API body in baseline and candidate. The baseline callbacks are inert;
// candidate callbacks model the actual eligible-obligation/assessment hooks.
fn starved_age(begin: fn(&mut ConnectionStateConnected, u64),
    observe: fn(&mut ConnectionStateConnected, u64)) -> u64 {
    const T: u64 = 10_000_000_000;
    let ConnectionState::Connected(mut s) =
        new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T)
        else { unreachable!() };
    s.RTT_mean = 500;
    s.congestion_event_time_ns = T;
    s.congestion_event_rate_upps = 1_000_000_000;
    s.stats.cc_rate_upps = 1_000_000_000;
    s.cc_startup_done = true;
    s.last_sent_could_have_sent_data_packet = T;
    s.last_pacing_ack_received_time = T;
    begin(&mut s, T);
    observe(&mut s, T + 100_000_000);
    (T + 100_000_000).saturating_sub(s.congestion_event_time_ns)
}

#[test]
fn local_service_zero_local_matches_original_numerical_trace() {
    let actual = trace(|s, now| service_connection(s, now, 2, now));
    eprintln!("ZERO_LOCAL_OLD_API_TRACE={actual:?}");
    // Original 9513c070 trace: evidence/baseline-oracle-red-v17.log.
    let original: [Point; 10] = [
        (10000000000, 0, 1000000000, 800000000, 500, false),
        (10000000000, 1000000, 1000000000, 802240036, 500, true),
        (10000000000, 1000000, 1000000000, 802240036, 500, true),
        (10000000000, 1000000, 1000000000, 802240036, 500, true),
        (9994215858, 105784142, 1000000000, 1024363628, 1000, true),
        (10014215858, 105784142, 1000000000, 1045583736, 1000, false),
        (10500000000, 0, 1000000000, 800000000, 1000, false),
        (10500000000, 0, 1000000000, 1224363627, 1000, false),
        (11000000000, 0, 1000000000, 800000000, 1000, false),
        (11000000000, 0, 1000000000, 1012090451, 1000, false),
    ];
    assert_eq!(actual, original);
    assert_eq!(trace(|_, _| {}), original);
}

#[test]
fn local_service_original_behavioral_red_is_green_with_observed_forfeiture() {
    let age = starved_age(
        |s, now| local_service_obligation(s, now, 1, true, 1_000_000, 0),
        |s, now| service_connection(s, now, 2, now));
    assert_eq!(age, 65_999_999,
        "34,000,001ns cannot be recovered by the unchanged 64-slot plus 2ms pacer");
}
