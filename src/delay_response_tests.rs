//! Deterministic tests of the delay response. No sockets or wall clock.
use super::*;

const S: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
const T0: u64 = 100 * S;
/// 1000 packets per second.
const RATE: u64 = 1_000_000_000;

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-3
}
/// A connection past startup with a smoothed RTT of `rtt_ms` and an ack pace of 10 ms.
fn connection(rtt_ms: u64) -> ConnectionStateConnected {
    let ConnectionState::Connected(mut s) =
        new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T0)
    else {
        unreachable!()
    };
    s.cc_startup_done = true;
    s.RTT_mean = (rtt_ms * 10) as u16;
    s.ack_pace_estimate = 100;
    s.last_ack_received_time = T0;
    // A bulk sender: data always waiting, so probes are not held back by the busy gate.
    s.delay.busy = true;
    s.delay.busy_frac = 1.0;
    s
}
/// A sampled probe ending at `now` with the post-drain minimum `post`, the smoothed RTT before it 400 ms.
fn probe(d: &mut DelayResponse, now: u64, post: u64) -> (Regime, u64, bool, u64) {
    d.probe = Probe::Sampling;
    d.probe_pre_rtt_ns = 400 * MS;
    d.probe_post_ns = post;
    d.probe_samples = PROBE_SAMPLES;
    d.finish_probe(now, true);
    (d.regime, d.min_rtt_ns, d.verdict_pending, d.next_probe_ns)
}
/// Two OCCUPIED probes 2 s apart, the second at `now`.
fn enter_compete(d: &mut DelayResponse, now: u64) {
    let occupied = 2 * (bound_ns(d.min_rtt_ns) + d.ack_pace_ns.min(bound_ns(d.min_rtt_ns))) + MS;
    probe(d, now - 2 * S, occupied);
    probe(d, now, occupied);
    assert_eq!(d.regime, Regime::Compete);
}

#[test]
fn bound_is_150_percent_of_the_minimum_plus_25_ms() {
    assert_eq!(bound_ns(0), 25 * MS);
    assert_eq!(bound_ns(20 * MS), 55 * MS);
    assert_eq!(bound_ns(100 * MS), 175 * MS);
    assert_eq!(bound_ns(u64::MAX), u64::MAX / 100 + 25 * MS);
}

#[test]
fn flight_is_what_the_rate_sends_in_the_bound_plus_ack_pace() {
    let mut s = connection(400);
    // No sample yet: the smoothed RTT plus ack pace, scaled by the startup packet charge as before.
    let charge = network_charge(s.current_tu);
    let unbounded = rate_mul_div(410, charge, charge.max(s.startup.flight_charge)).max(1);
    assert_eq!(s.allowed_flight(T0, RATE), unbounded);
    // M = 100 ms: B = 175 ms. A 400 ms smoothed RTT holds a queue the bound does not pay for.
    s.delay.sample(100 * MS, T0, false);
    assert_eq!(s.allowed_flight(T0, RATE), 175 + 10);
    assert_eq!(s.allowed_flight(T0, 2 * RATE), 2 * (175 + 10));
    // The bound follows M, not the smoothed RTT ...
    s.RTT_mean = 9000;
    assert_eq!(s.allowed_flight(T0, RATE), 175 + 10);
    s.delay.sample(50 * MS, T0, false);
    assert_eq!(s.allowed_flight(T0, RATE), 100 + 10);
    // ... and never allows more than the smoothed RTT does.
    s.RTT_mean = 600;
    assert_eq!(s.allowed_flight(T0, RATE), 60 + 10);
    // At least one packet.
    assert_eq!(s.allowed_flight(T0, 1), 1);
}

#[test]
fn minimum_is_the_lowest_sample_and_stays_fresh_near_it() {
    let mut d = DelayResponse { busy: true, busy_frac: 1.0, ..Default::default() };
    d.sample(0, T0, false);
    assert_eq!((d.min_rtt_ns, d.interval_ns), (0, 0));
    d.sample(30 * MS, T0, false);
    assert_eq!(
        (d.min_rtt_ns, d.fresh_ns, d.interval_ns),
        (30 * MS, T0, PROBE_INTERVAL_MIN_NS)
    );
    d.sample(28 * MS, T0 + S, false);
    assert_eq!((d.min_rtt_ns, d.fresh_ns), (28 * MS, T0 + S));
    // Within 1 ms of M: M stands and stays fresh. Above: neither.
    d.sample(29 * MS, T0 + 2 * S, false);
    assert_eq!((d.min_rtt_ns, d.fresh_ns), (28 * MS, T0 + 2 * S));
    d.sample(29 * MS + 1, T0 + 3 * S, false);
    d.sample(500 * MS, T0 + 4 * S, false);
    assert_eq!((d.min_rtt_ns, d.fresh_ns), (28 * MS, T0 + 2 * S));
    // No probe while M is fresh; one is due once no sample stood near it for the interval.
    assert!(!d.probe_due(T0 + 10 * S - 1, 60 * MS, 10 * MS, true));
    assert!(d.probe_due(T0 + 10 * S, 60 * MS, 10 * MS, true));
}

#[test]
fn startup_replaces_a_minimum_from_before_a_long_quiet_time() {
    // The handshake measured 20 ms. Keepalive samples above M neither replace it nor keep it fresh.
    let mut d = DelayResponse { busy: true, busy_frac: 1.0, ..Default::default() };
    d.sample(20 * MS, T0, true);
    d.sample(90 * MS, T0 + 4 * S, true);
    d.sample(90 * MS, T0 + 8 * S - 1, true);
    assert_eq!((d.min_rtt_ns, d.fresh_ns), (20 * MS, T0));
    // 8 s without a sample near M: the next one above it replaces it and is fresh.
    d.sample(90 * MS, T0 + 8 * S, true);
    assert_eq!((d.min_rtt_ns, d.fresh_ns), (90 * MS, T0 + 8 * S));
    // From there M is the lowest sample again.
    d.sample(120 * MS, T0 + 8 * S + 1, true);
    assert_eq!((d.min_rtt_ns, d.fresh_ns), (90 * MS, T0 + 8 * S));
    d.sample(80 * MS, T0 + 9 * S, true);
    assert_eq!((d.min_rtt_ns, d.fresh_ns), (80 * MS, T0 + 9 * S));
    // After startup a stale M waits for the drain probe.
    let mut d = DelayResponse { busy: true, busy_frac: 1.0, ..Default::default() };
    d.sample(20 * MS, T0, false);
    d.sample(90 * MS, T0 + 8 * S, false);
    assert_eq!((d.min_rtt_ns, d.fresh_ns), (20 * MS, T0));
    // A running probe's sample is the probe's, in startup too.
    let mut d = DelayResponse { busy: true, busy_frac: 1.0, ..Default::default() };
    d.sample(20 * MS, T0, true);
    d.probe = Probe::Sampling;
    d.probe_drained_ns = T0 + 8 * S;
    d.sample(90 * MS, T0 + 9 * S, true);
    assert_eq!((d.min_rtt_ns, d.probe_post_ns, d.probe_samples), (20 * MS, 90 * MS, 1));
}

#[test]
fn startup_does_not_end_on_a_minimum_from_before_a_long_quiet_time() {
    // The handshake measured 20 ms; data starts 10 s later into a queue another flow holds at 200 ms.
    let mut s = connection(200);
    s.cc_startup_done = false;
    s.delivery_growth = DeliveryGrowth::new(T0, 4 * RATE);
    observe_rtt_sample(&mut s, 20 * MS, T0);
    let now = T0 + 10 * S;
    observe_rtt_sample(&mut s, 200 * MS, now);
    // M follows that sample: B = 325 ms holds the 200 ms smoothed RTT and startup goes on.
    assert_eq!(s.delay.min_rtt_ns, 200 * MS);
    s.allowed_flight(now, RATE);
    s.allowed_flight(now + S, RATE);
    assert!(s.startup_active());
    // Against the handshake's M, B = 55 ms, the same RTT ends startup.
    s.delay.min_rtt_ns = 20 * MS;
    s.allowed_flight(now + S, RATE);
    s.allowed_flight(now + 2 * S, RATE);
    assert!(!s.startup_active());
}

#[test]
fn drain_probe_refreshes_a_stale_minimum() {
    // The path delay rose from 28 to 60 ms: no sample comes near M any more.
    let mut s = connection(60);
    s.delay.sample(28 * MS, T0, false);
    s.packets_in_flight = 50;
    assert_eq!(s.allowed_flight(T0 + 8 * S - 1, RATE), 60 + 10);
    assert_eq!(s.delay.probe, Probe::Idle);
    // The probe holds the flight to 4 packets until it has drained to that ...
    let mut now = T0 + 8 * S;
    assert_eq!(s.allowed_flight(now, RATE), s.delay.probe_cap);
    assert_eq!(
        (s.delay.probe, s.delay.probe_pre_rtt_ns),
        (Probe::Draining, 60 * MS)
    );
    now += 30 * MS;
    assert_eq!(s.allowed_flight(now, RATE), s.delay.probe_cap);
    assert_eq!(s.delay.probe, Probe::Draining);
    s.packets_in_flight = 4;
    now += 30 * MS;
    let drained = now;
    assert_eq!(s.allowed_flight(now, RATE), s.delay.probe_cap);
    assert_eq!(
        (s.delay.probe, s.delay.probe_drained_ns),
        (Probe::Sampling, drained)
    );
    // ... and then takes the samples of packets sent since. One sent before the drain does not count.
    s.delay.sample(60 * MS, drained + 59 * MS, false);
    assert_eq!(s.delay.probe_samples, 0);
    s.delay.sample(63 * MS, drained + 63 * MS, false);
    s.delay.sample(61 * MS, drained + 70 * MS, false);
    assert_eq!(
        (s.delay.probe, s.delay.min_rtt_ns),
        (Probe::Sampling, 28 * MS)
    );
    s.delay.sample(62 * MS, drained + 80 * MS, false);
    // The third ends the probe. 61 ms is within B = 67 ms: EMPTY, M rises to it.
    assert_eq!(
        (s.delay.probe, s.delay.min_rtt_ns, s.delay.drain_probes),
        (Probe::Idle, 61 * MS, 1)
    );
    assert_eq!(
        (s.delay.fresh_ns, s.delay.probe_end_ns),
        (drained + 80 * MS, drained + 80 * MS)
    );
    // The drain found no queue of our own (61 ms is not below 60% of 60 ms): the next probe waits longer.
    assert_eq!(s.delay.interval_ns, 2 * PROBE_INTERVAL_MIN_NS);
    assert_eq!(s.allowed_flight(drained + 81 * MS, RATE), 60 + 10);
}

#[test]
fn drain_probe_phases_end_at_their_deadlines() {
    let mut s = connection(60);
    s.delay.sample(28 * MS, T0, false);
    s.packets_in_flight = 50;
    let start = T0 + 8 * S;
    s.allowed_flight(start, RATE);
    // The flight never drains: sampling starts 2 RTT + 300 ms after the probe began.
    s.allowed_flight(start + 420 * MS - 1, RATE);
    assert_eq!(s.delay.probe, Probe::Draining);
    s.allowed_flight(start + 420 * MS, RATE);
    assert_eq!(s.delay.probe, Probe::Sampling);
    // Sampling waits 1.5 RTT + 100 ms. One sample is enough for a verdict then.
    let drained = start + 420 * MS;
    s.delay.sample(50 * MS, drained + 100 * MS, false);
    s.allowed_flight(drained + 190 * MS - 1, RATE);
    assert_eq!(s.delay.probe, Probe::Sampling);
    assert_eq!(s.allowed_flight(drained + 190 * MS, RATE), 60 + 10);
    assert_eq!((s.delay.probe, s.delay.min_rtt_ns), (Probe::Idle, 50 * MS));
    // No sample at all: no verdict, M stands, and the interval doubles up to 24 s.
    let start = drained + 190 * MS + 16 * S;
    s.packets_in_flight = 0;
    s.allowed_flight(start, RATE);
    s.allowed_flight(start, RATE);
    assert_eq!(s.delay.probe, Probe::Sampling);
    s.allowed_flight(start + 190 * MS, RATE);
    assert_eq!((s.delay.probe, s.delay.min_rtt_ns), (Probe::Idle, 50 * MS));
    assert_eq!(
        (s.delay.interval_ns, s.delay.drain_probes),
        (PROBE_INTERVAL_MAX_NS, 2)
    );
    // An outage starts no probe and ends a running one without a verdict.
    s.outage.since_ns = Some(start);
    s.allowed_flight(start + 60 * S, RATE);
    assert_eq!(s.delay.probe, Probe::Idle);
    s.outage.since_ns = None;
    s.allowed_flight(start + 60 * S, RATE);
    s.allowed_flight(start + 60 * S, RATE);
    assert_eq!(s.delay.probe, Probe::Sampling);
    s.delay.sample(40 * MS, start + 60 * S + 50 * MS, false);
    s.outage.since_ns = Some(start + 60 * S);
    s.allowed_flight(start + 60 * S + 60 * MS, RATE);
    assert_eq!((s.delay.probe, s.delay.min_rtt_ns), (Probe::Idle, 50 * MS));
}

#[test]
fn flat_drain_moves_the_minimum_to_the_path_delay() {
    // M = 100 ms: B = 175 ms, OCCUPIED above 2 x (175 + 10) = 370 ms.
    let solo = || DelayResponse {
        busy: true,
        busy_frac: 1.0,
        min_rtt_ns: 100 * MS,
        interval_ns: PROBE_INTERVAL_MIN_NS,
        ack_pace_ns: 10 * MS,
        ..Default::default()
    };
    let flat = |pre: u64, post: u64| {
        let mut d = solo();
        d.probe = Probe::Sampling;
        d.probe_pre_rtt_ns = pre;
        d.probe_post_ns = post;
        d.probe_samples = PROBE_SAMPLES;
        d.finish_probe(T0, true);
        (d.min_rtt_ns, d.fresh_ns, d.interval_ns, d.verdict_pending)
    };
    // Undecided, and the drain lowered the RTT by 15% or less: the path itself is this slow, M takes it.
    assert_eq!(
        flat(300 * MS, 300 * MS),
        (300 * MS, T0, PROBE_INTERVAL_MIN_NS, false)
    );
    assert_eq!(
        flat(300 * MS, 255 * MS),
        (255 * MS, T0, PROBE_INTERVAL_MIN_NS, false)
    );
    // The drain lowered it by more: a queue went away with our flight. M stands, the interval doubles.
    assert_eq!(
        flat(300 * MS, 255 * MS - 1),
        (100 * MS, 0, 2 * PROBE_INTERVAL_MIN_NS, false)
    );
    // Below 60% of the RTT before, the probe found a queue of our own: the interval stays short.
    assert_eq!(
        flat(400 * MS, 240 * MS - 1),
        (100 * MS, 0, PROBE_INTERVAL_MIN_NS, false)
    );
    // OCCUPIED is not flat, however little the drain changed: M stands and the verdict counts.
    assert_eq!(
        flat(371 * MS, 370 * MS),
        (370 * MS, T0, PROBE_INTERVAL_MIN_NS, false)
    );
    assert_eq!(
        flat(371 * MS, 370 * MS + 1),
        (100 * MS, 0, 2 * PROBE_INTERVAL_MIN_NS, true)
    );
    // COMPETE never raises M.
    let mut d = solo();
    d.regime = Regime::Compete;
    assert_eq!(probe(&mut d, T0, 399 * MS).1, 100 * MS);
}

#[test]
fn cubic_window_matches_hand_computed_values() {
    // Wmax 100 packets: K = cbrt(100 x 0.3 / 0.4) = cbrt(75).
    let k = cubic_k(100.0);
    assert!(close(k, 4.217163), "K {k}");
    // At the event the curve (100 - 0.4 x 75) and the Reno line both stand at 0.7 Wmax.
    assert!(close(cubic_window(0.0, k, 100.0, 0.1), 70.0));
    // At t = K the curve is back at Wmax; with a 100 ms RTT the Reno line (92.351) is below it,
    assert!(close(cubic_window(k, k, 100.0, 0.1), 100.0));
    // and with a 50 ms RTT above it: 70 + 0.53 x 4.217163 / 0.05.
    assert!(close(cubic_window(k, k, 100.0, 0.05), 114.70193));
    // 5 s past K: 0.4 x 125 + 100 (Reno line 118.851).
    assert!(close(cubic_window(k + 5.0, k, 100.0, 0.1), 150.0));
    // COMPETE entry, K = 0: W starts at Wmax and grows as 0.4 t^3 (Reno line 35 + 10.6).
    assert!(close(cubic_window(0.0, 0.0, 50.0, 0.1), 50.0));
    assert!(close(cubic_window(2.0, 0.0, 50.0, 0.1), 53.2));
    // Small window, 20 ms RTT: the Reno line 7 + 0.53 x 1 / 0.02 leads the curve (9.649).
    assert!(close(cubic_k(10.0), 1.957434));
    assert!(close(cubic_window(1.0, cubic_k(10.0), 10.0, 0.02), 33.5));
}

#[test]
fn probe_verdicts_switch_regimes_after_two_in_a_row() {
    use Regime::{Compete, Solo};
    let mut d = DelayResponse {
        busy: true,
        busy_frac: 1.0,
        min_rtt_ns: 20 * MS,
        interval_ns: PROBE_INTERVAL_MIN_NS,
        ack_pace_ns: 10 * MS,
        ..Default::default()
    };
    let bound = bound_ns(20 * MS);
    let occupied = 2 * (bound + 10 * MS) + MS;
    // SOLO, neither EMPTY nor OCCUPIED (also exactly at the OCCUPIED threshold): M is not raised, nothing scheduled.
    assert_eq!(probe(&mut d, 10 * S, bound + MS), (Solo, 20 * MS, false, 0));
    assert_eq!(
        probe(&mut d, 11 * S, occupied - MS),
        (Solo, 20 * MS, false, 0)
    );
    // First OCCUPIED: M still not raised, confirmation probe 1 s later.
    assert_eq!(
        probe(&mut d, 20 * S, occupied),
        (Solo, 20 * MS, true, 21 * S)
    );
    // A probe without a post-drain sample is no verdict and breaks the streak.
    d.probe = Probe::Sampling;
    d.probe_samples = 0;
    d.finish_probe(21 * S + 300 * MS, false);
    assert_eq!(
        (d.regime, d.verdict_pending, d.next_probe_ns, d.probe),
        (Solo, false, 0, Probe::Idle)
    );
    // Two OCCUPIED in a row, 1.3 s apart: COMPETE, Cubic state left for the next send pass, first probe in 8 s.
    assert_eq!(
        probe(&mut d, 30 * S, occupied),
        (Solo, 20 * MS, true, 31 * S)
    );
    d.cubic_epoch_ns = 7;
    assert_eq!(
        probe(&mut d, 31 * S + 300 * MS, occupied),
        (Compete, 20 * MS, false, 39 * S + 300 * MS)
    );
    assert_eq!(
        (d.cubic_epoch_ns, d.resync, d.regime_switches),
        (0, false, 1)
    );
    // COMPETE: a probe that is not EMPTY doubles the timer, 16 s then 24 s then 24 s.
    assert_eq!(
        probe(&mut d, 40 * S, occupied),
        (Compete, 20 * MS, false, 56 * S)
    );
    assert_eq!(
        probe(&mut d, 56 * S, bound + MS),
        (Compete, 20 * MS, false, 80 * S)
    );
    assert_eq!(
        probe(&mut d, 80 * S, bound + MS),
        (Compete, 20 * MS, false, 104 * S)
    );
    // EMPTY below M: M falls, confirmation in 1 s. EMPTY above M: M does not rise; the second one returns to SOLO.
    assert_eq!(
        probe(&mut d, 104 * S, 18 * MS),
        (Compete, 18 * MS, true, 105 * S)
    );
    assert_eq!(
        probe(&mut d, 105 * S + 200 * MS, 19 * MS),
        (Solo, 18 * MS, false, 0)
    );
    assert_eq!(
        (d.resync, d.regime_switches, d.interval_ns),
        (true, 2, PROBE_INTERVAL_MIN_NS)
    );
    // SOLO again: an EMPTY probe is the one way M rises.
    assert_eq!(probe(&mut d, 120 * S, 19 * MS), (Solo, 19 * MS, false, 0));
}

#[test]
fn second_verdict_within_a_second_does_not_switch() {
    let mut d = DelayResponse {
        busy: true,
        busy_frac: 1.0,
        min_rtt_ns: 20 * MS,
        interval_ns: PROBE_INTERVAL_MIN_NS,
        ..Default::default()
    };
    let occupied = 2 * bound_ns(20 * MS) + MS;
    assert_eq!(
        probe(&mut d, 20 * S, occupied),
        (Regime::Solo, 20 * MS, true, 21 * S)
    );
    // Too early: still pending, the confirmation stays scheduled from the first verdict.
    assert_eq!(
        probe(&mut d, 21 * S - 1, occupied),
        (Regime::Solo, 20 * MS, true, 21 * S)
    );
    assert_eq!(probe(&mut d, 21 * S, occupied).0, Regime::Compete);
    // The scheduled probe is due at its time whatever the samples say.
    let mut d = DelayResponse {
        busy: true,
        busy_frac: 1.0,
        min_rtt_ns: 20 * MS,
        interval_ns: PROBE_INTERVAL_MIN_NS,
        fresh_ns: 21 * S,
        next_probe_ns: 21 * S,
        ..Default::default()
    };
    assert!(!d.probe_due(21 * S - 1, 30 * MS, 0, true));
    assert!(d.probe_due(21 * S, 30 * MS, 0, true));
}

#[test]
fn early_probe_needs_a_sustained_high_rtt_while_flight_gated() {
    let mut d = DelayResponse {
        busy: true,
        busy_frac: 1.0,
        min_rtt_ns: 20 * MS,
        interval_ns: PROBE_INTERVAL_MIN_NS,
        fresh_ns: 100 * S,
        ..Default::default()
    };
    let high = 3 * (bound_ns(20 * MS) + 10 * MS) + MS;
    // RTT above the threshold for max(2 s, 4 RTT).
    let hold = (4 * high).max(2 * S);
    assert!(!d.probe_due(100 * S, high, 10 * MS, true));
    d.flight_gated_ns += hold;
    assert!(!d.probe_due(100 * S + hold - MS, high, 10 * MS, true));
    assert!(d.probe_due(100 * S + hold, high, 10 * MS, true));
    // Not flight-gated for half of the window: no probe, the window starts over. Exactly half is enough.
    let t = 100 * S + hold;
    d.flight_gated_ns += hold / 2 - 1;
    assert!(!d.probe_due(t + hold, high, 10 * MS, true));
    d.flight_gated_ns += hold / 2;
    assert!(d.probe_due(t + 2 * hold, high, 10 * MS, true));
    // A break (RTT back under the threshold, or an outage/stall) restarts the clock.
    let t = t + 2 * hold;
    d.flight_gated_ns += 10 * hold;
    assert!(!d.probe_due(t + MS, high - 2 * MS, 10 * MS, true));
    assert!(!d.probe_due(t + 2 * MS, high, 10 * MS, false));
    assert_eq!(d.high_since_ns, 0);
    // COMPETE probes on its timer alone.
    d.regime = Regime::Compete;
    d.next_probe_ns = 500 * S;
    assert!(!d.probe_due(499 * S, high, 10 * MS, true));
    assert!(d.probe_due(500 * S, high, 10 * MS, true));
}

/// A send pass 100 ms after the last with acks flowing; `gated`: it ends with data waiting on the flight limit.
fn pass(s: &mut ConnectionStateConnected, now: &mut u64, gated: bool) -> Probe {
    *now += 100 * MS;
    s.last_ack_received_time = *now;
    s.allowed_flight(*now, RATE);
    s.delay.pass_end(gated, gated);
    s.delay.probe
}

#[test]
fn send_passes_account_flight_gated_time_and_ack_stalls() {
    // RTT 400 ms against B = 55 ms and ack pace 10 ms: far above 3 x (55 + 10).
    let mut now = T0;
    let mut s = connection(400);
    s.delay.sample(20 * MS, now, false);
    // 2 s (more than 4 RTT) of passes that end with data waiting on the flight limit: an early probe.
    for _ in 0..20 {
        assert_eq!(pass(&mut s, &mut now, true), Probe::Idle);
    }
    assert_eq!(s.delay.flight_gated_ns, 1900 * MS);
    assert_eq!(pass(&mut s, &mut now, true), Probe::Draining);
    // Paced or idle passes do not count: no early probe however long the RTT stays high.
    let mut s = connection(400);
    s.delay.sample(20 * MS, now, false);
    for _ in 0..60 {
        assert_eq!(pass(&mut s, &mut now, false), Probe::Idle);
    }
    assert_eq!(s.delay.flight_gated_ns, 0);
    // Acks older than max(250 ms, 4 ack paces) are a stall, not a queue.
    let mut s = connection(400);
    s.delay.sample(20 * MS, now, false);
    for i in 0..60 {
        now += 100 * MS;
        s.last_ack_received_time = now - 251 * MS;
        s.allowed_flight(now, RATE);
        s.delay.pass_end(true, true);
        assert_eq!(
            (s.delay.probe, s.delay.high_since_ns),
            (Probe::Idle, 0),
            "pass {i}"
        );
    }
}

#[test]
fn startup_ends_when_the_bound_stays_binding() {
    let startup = |min_rtt: u64| {
        let mut s = connection(200);
        s.cc_startup_done = false;
        s.delay.sample(min_rtt, T0, true);
        // 4000 packets per second delivered under the startup allowance of 4.
        s.delivery_growth = DeliveryGrowth::new(T0, 4 * RATE);
        s
    };
    // M = 20 ms: B = 55 ms. The smoothed RTT must stay above it for max(B, 100 ms).
    let mut s = startup(20 * MS);
    let ceiling = s.startup_rate(None);
    s.allowed_flight(T0, RATE);
    s.allowed_flight(T0 + 100 * MS - 1, RATE);
    assert!(s.startup_active());
    s.loss_count_in_window = 3;
    s.app_limit_time_offset = 5;
    s.allowed_flight(T0 + 100 * MS, RATE);
    assert!(!s.startup_active());
    // The rate curve starts at 125% of the delivery rate, within the startup rate reached.
    let anchor = (RATE * 125 / 100).min(ceiling);
    assert_eq!(s.congestion_event_rate_upps, anchor);
    assert_eq!(s.congestion_event_time_ns, T0 + 100 * MS);
    assert_eq!((s.loss_count_in_window, s.app_limit_time_offset), (0, 0));
    assert_eq!(s.delivery_growth.ceiling(), anchor);
    // A dip to the bound restarts the clock.
    let mut s = startup(20 * MS);
    s.allowed_flight(T0, RATE);
    s.RTT_mean = 550;
    s.allowed_flight(T0 + 50 * MS, RATE);
    s.RTT_mean = 551;
    s.allowed_flight(T0 + 60 * MS, RATE);
    s.allowed_flight(T0 + 160 * MS - 1, RATE);
    assert!(s.startup_active());
    s.allowed_flight(T0 + 160 * MS, RATE);
    assert!(!s.startup_active());
    // M = 100 ms: B = 175 ms, and that long.
    let mut s = startup(100 * MS);
    s.allowed_flight(T0, RATE);
    s.allowed_flight(T0 + 175 * MS - 1, RATE);
    assert!(s.startup_active());
    s.allowed_flight(T0 + 175 * MS, RATE);
    assert!(!s.startup_active());
    // Not in an outage, and not before the first sample.
    let mut s = startup(20 * MS);
    s.outage.since_ns = Some(T0);
    s.allowed_flight(T0, RATE);
    s.allowed_flight(T0 + S, RATE);
    assert!(s.startup_active());
    let mut s = connection(200);
    s.cc_startup_done = false;
    s.allowed_flight(T0, RATE);
    s.allowed_flight(T0 + S, RATE);
    assert!(s.startup_active());
}

#[test]
fn presumed_risk_is_off_while_the_bound_holds_without_loss() {
    // RTT 100 ms against B = 55 ms: the bound is what holds the sender.
    let mut s = connection(100);
    s.delay.sample(20 * MS, T0, false);
    assert!(!s.delay_quiets_risk(T0));
    s.allowed_flight(T0, RATE);
    assert!(s.delay_quiets_risk(T0));
    // A loss event turns the risk back on for 32 RTT.
    s.delay.loss_event(T0);
    s.allowed_flight(T0 + 3200 * MS - 1, RATE);
    assert!(!s.delay_quiets_risk(T0 + 3200 * MS - 1));
    s.allowed_flight(T0 + 3200 * MS, RATE);
    assert!(s.delay_quiets_risk(T0 + 3200 * MS));
    // The bound stops holding (RTT back within B): the rule lapses 1 s + 2 RTT after it last did.
    let t = T0 + 3200 * MS;
    s.RTT_mean = 500;
    s.allowed_flight(t + MS, RATE);
    assert!(s.delay_quiets_risk(t + 1100 * MS));
    assert!(!s.delay_quiets_risk(t + 1100 * MS + 1));
    // Not in startup, with an unknown RTT, or in COMPETE, where the bound does not hold the sender.
    let mut s = connection(100);
    s.delay.sample(20 * MS, T0, false);
    s.allowed_flight(T0, RATE);
    s.cc_startup_done = false;
    assert!(!s.delay_quiets_risk(T0));
    s.cc_startup_done = true;
    s.RTT_mean = u16::MAX;
    assert!(!s.delay_quiets_risk(T0));
    let mut s = connection(100);
    s.delay.sample(20 * MS, T0, false);
    enter_compete(&mut s.delay, T0);
    s.allowed_flight(T0, RATE);
    assert!(!s.delay_quiets_risk(T0));
}

#[test]
fn compete_follows_the_cubic_window_over_the_smoothed_rtt() {
    let pps = |upps: Option<u64>| upps.unwrap() as f64 / 1e6;
    let mut s = connection(100);
    s.delay.sample(20 * MS, T0, false);
    s.delivery_growth = DeliveryGrowth::new(T0, 4 * RATE);
    // SOLO: the rate curve stands, and its events are not Cubic's.
    assert_eq!(s.compete_rate(T0, RATE, None), None);
    s.stats.cc_rate_upps = RATE;
    assert_eq!(s.compete_event(T0), None);
    enter_compete(&mut s.delay, T0);
    // No delay bound: the flight covers the smoothed RTT plus ack pace, scaled by the startup packet charge.
    let charge = network_charge(s.current_tu);
    let flight = rate_mul_div(100 + 10, charge, charge.max(s.startup.flight_charge)).max(1);
    assert_eq!(s.allowed_flight(T0, RATE), flight);
    // Entry: the window is what the rate in force stands for, 1000 pps x 100 ms = 100 packets, and K = 0.
    assert!(close(pps(s.compete_rate(T0, RATE, None)), 1000.0));
    assert!(close(s.delay.cubic_wmax, 100.0));
    // 2 s on: 100 + 0.4 x 8 packets per 100 ms, whatever the rate curve proposes.
    assert!(close(
        pps(s.compete_rate(T0 + 2 * S, 7 * RATE, None)),
        1032.0
    ));
    // A congestion event at that rate: Wmax 103.2, and the window restarts at 0.7 of it.
    s.stats.cc_rate_upps = 1_032_000_000;
    assert_eq!(s.compete_event(T0 + 2 * S), Some(1_032_000_000));
    assert!(close(s.delay.cubic_wmax, 103.2));
    assert!(close(pps(s.compete_rate(T0 + 2 * S, RATE, None)), 722.4));
    // Back at Wmax K = cbrt(103.2 x 0.3 / 0.4) = 4.2616 s later.
    let k = (cubic_k(103.2) * 1e9) as u64;
    assert!(close(
        pps(s.compete_rate(T0 + 2 * S + k, RATE, None)),
        1032.0
    ));
    // Application-limited time does not grow the window.
    s.is_app_limited = true;
    assert!(close(pps(s.compete_rate(T0 + 60 * S, RATE, None)), 1032.0));
    s.is_app_limited = false;
    // Nor does time held by the pump-wide outgoing cap: the cap is not evidence of capacity.
    s.out_share.held = true;
    assert!(close(pps(s.compete_rate(T0 + 90 * S, RATE, None)), 1032.0));
    s.out_share.held = false;
    // A TU change converts the window with the rate.
    s.delay.rescale(1, 2);
    assert!(close(s.delay.cubic_wmax, 51.6));
    // Never below the rate floor; nothing without an RTT.
    s.stats.cc_rate_upps = 1;
    assert_eq!(s.compete_event(T0 + 60 * S), Some(1));
    assert_eq!(
        s.compete_rate(T0 + 60 * S, RATE, None),
        Some(RATE_FLOOR_UPPS)
    );
    s.RTT_mean = u16::MAX;
    assert_eq!(s.compete_rate(T0 + 60 * S, RATE, None), None);
    // With no rate in force (an outage just ended) the rate curve's response applies and the window restarts.
    s.RTT_mean = 1000;
    s.stats.cc_rate_upps = 0;
    assert_eq!(s.compete_event(T0 + 61 * S), None);
    assert_eq!(s.delay.cubic_epoch_ns, 0);
    assert!(close(
        pps(s.compete_rate(T0 + 61 * S, 500_000_000, None)),
        500.0
    ));
}

#[test]
fn regime_changes_reach_the_rate_controller_at_the_next_send_pass() {
    let cc = crate::ship::CC;
    // COMPETE decided during startup: startup ends at the delivery rate before the rate is computed.
    let mut s = connection(100);
    s.cc_startup_done = false;
    s.delay.sample(20 * MS, T0, false);
    s.delivery_growth = DeliveryGrowth::new(T0, 4 * RATE);
    let ceiling = s.startup_rate(None);
    s.delay_pre_rate(T0, &cc, None);
    assert!(s.startup_active());
    enter_compete(&mut s.delay, T0);
    s.delay_pre_rate(T0 + S, &cc, None);
    assert!(!s.startup_active());
    assert_eq!(
        s.congestion_event_rate_upps,
        (RATE * 125 / 100).min(ceiling)
    );
    // Back to SOLO: the rate curve resumes where a cut to the rate in force would have left it, once.
    probe(&mut s.delay, T0 + 10 * S, 20 * MS);
    probe(&mut s.delay, T0 + 12 * S, 20 * MS);
    assert_eq!(s.delay.regime, Regime::Solo);
    s.stats.cc_rate_upps = 700_000_000;
    s.app_limit_time_offset = 9;
    s.delay_pre_rate(T0 + 13 * S, &cc, None);
    assert_eq!(
        s.congestion_event_rate_upps,
        (700_000_000_f64 / cc.beta) as u64
    );
    assert_eq!(
        (s.congestion_event_time_ns, s.app_limit_time_offset),
        (T0 + 13 * S, 0)
    );
    s.stats.cc_rate_upps = 900_000_000;
    s.delay_pre_rate(T0 + 14 * S, &cc, None);
    assert_eq!(s.congestion_event_time_ns, T0 + 13 * S);
    assert_eq!(s.compete_rate(T0 + 14 * S, RATE, None), None);
    // The local limit applies to the resumed curve.
    enter_compete(&mut s.delay, T0 + 20 * S);
    probe(&mut s.delay, T0 + 30 * S, 20 * MS);
    probe(&mut s.delay, T0 + 32 * S, 20 * MS);
    s.delay_pre_rate(T0 + 33 * S, &cc, Some(500));
    assert_eq!(s.congestion_event_rate_upps, 500_000_000);
}

#[test]
fn outage_resume_keeps_the_regime_and_drops_pending_verdicts() {
    let mut d = DelayResponse {
        busy: true,
        busy_frac: 1.0,
        min_rtt_ns: 20 * MS,
        interval_ns: PROBE_INTERVAL_MIN_NS,
        ..Default::default()
    };
    let occupied = 2 * bound_ns(20 * MS) + MS;
    // SOLO with a first OCCUPIED verdict: the confirmation is off.
    probe(&mut d, 20 * S, occupied);
    d.high_since_ns = 5;
    d.resume_outage(30 * S);
    assert_eq!(
        (
            d.regime,
            d.verdict_pending,
            d.next_probe_ns,
            d.high_since_ns
        ),
        (Regime::Solo, false, 0, 0)
    );
    assert_eq!(
        probe(&mut d, 40 * S, occupied),
        (Regime::Solo, 20 * MS, true, 41 * S)
    );
    // COMPETE: the Cubic window restarts from the resume rate and the next probe is at least 1 s away.
    assert_eq!(probe(&mut d, 42 * S, occupied).0, Regime::Compete);
    d.cubic_epoch_ns = 7;
    d.resume_outage(49 * S + 500 * MS);
    assert_eq!(
        (d.regime, d.cubic_epoch_ns, d.next_probe_ns),
        (Regime::Compete, 0, 50 * S + 500 * MS)
    );
    d.resume_outage(45 * S);
    assert_eq!(d.next_probe_ns, 50 * S + 500 * MS);
}
