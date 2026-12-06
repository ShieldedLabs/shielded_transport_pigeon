//! Deterministic tests of regrowth after a congestion event. No sockets or wall clock.
use super::super::*;
use super::*;

const S: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
const T0: u64 = 100 * S;
const RTT: u64 = 100 * MS;
const CC: &CongestionPolicy = &crate::ship::CC;
use EventClass::{Loss, Marked};

fn close(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-3
}
/// A connection past startup with a congestion event at T0 that set the anchor to `anchor_pps`.
fn connection(rtt_ms: u64, anchor_pps: u64) -> ConnectionStateConnected {
    let ConnectionState::Connected(mut s) =
        new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T0)
    else {
        unreachable!()
    };
    s.cc_startup_done = true;
    s.RTT_mean = (rtt_ms * 10) as u16;
    s.congestion_event_time_ns = T0;
    s.congestion_event_rate_upps = anchor_pps * 1_000_000;
    s.stats.cc_rate_upps = anchor_pps * 1_000_000;
    s
}
/// The rate curve in packets per second, `t` after an event of `class`.
fn rate(s: &mut ConnectionStateConnected, class: EventClass, t: u64) -> f64 {
    s.regrowth.class = class;
    let k = CC.recovery_rtts * s.RTT_mean as u64 * 100_000;
    state_rate(s, t, k, CC).0 as f64 / 1e6
}
#[test]
fn least_slope_is_a_share_of_the_anchor_set_by_the_class() {
    let pps = |class: EventClass, anchor_pps: f64| class.regrowth_uppsps(anchor_pps * 1e6) / 1e6;
    assert_eq!(pps(Loss, 1000.0), 70.0);
    assert_eq!(pps(Marked, 1000.0), 270.0);
    // No fixed slope: a slow link regrows slowly.
    assert_eq!(pps(Loss, 100.0), 7.0);
    assert_eq!(pps(Loss, 0.0), 0.0);
    // The share stops at 2000.
    assert_eq!(pps(Loss, 100_000.0), 2000.0);
    assert_eq!(pps(Marked, 100_000.0), 2200.0);
    // Marks keep 200 at any anchor.
    assert_eq!(pps(Marked, 0.0), 200.0);
    // Before the first event the curve regrows as after a loss event: no class regrows faster.
    assert_eq!(Regrowth::default().class, Loss);
}

#[test]
fn rate_curve_regrows_at_the_slope_of_the_class() {
    let mut s = connection(100, 1000);
    // Every class restarts at beta x anchor.
    for class in [Loss, Marked] {
        assert_eq!(rate(&mut s, class, 0), 800.0);
    }
    // 90 ms on, relative growth alone allows 800 x e^(0.015 x 0.9); the least slope adds its 90 ms.
    let base = 800.0 * (0.015f64 * 0.9).exp();
    assert!(close(rate(&mut s, Loss, 90 * MS), base + 70.0 * 0.09));
    assert!(close(rate(&mut s, Marked, 90 * MS), base + 270.0 * 0.09));
    // An overflow is not made good a second later.
    assert!(rate(&mut s, Loss, S) < 1000.0);
}

#[test]
fn slow_link_does_not_overshoot_after_an_overflow() {
    // A 100 packet per second link. One second after a loss event the curve is 100 ms into its plateau,
    // 92 -> 102 over 4.5 s, plus 7: still under the rate that overflowed the queue. The fixed 2000 per second
    // per second had it far above the link by then.
    let mut s = connection(100, 100);
    assert!(close(rate(&mut s, Loss, S), 92.0 + 10.0 * 0.1 / 4.5 + 7.0));
}

#[test]
fn marks_leave_a_slope_that_recovers_a_starved_sender() {
    // Marks cut the anchor to 50 packets per second. 7% of it per second is 3.5: a second later the curve
    // stands where it would after a loss event, under the anchor ...
    let mut s = connection(100, 50);
    let plateau = 46.0 + 5.0 * 0.1 / 4.5;
    assert!(close(rate(&mut s, Loss, S), plateau + 3.5));
    // ... but after marks 200 more per second carry it well past.
    assert!(close(rate(&mut s, Marked, S), plateau + 3.5 + 200.0));
}

#[test]
fn ce_congestion_event_regrows_slowly() {
    let mut s = connection(100, 1000);
    s.ecn_congestion_received = true;
    s.ecn_oldest_send_time = T0 + 350 * MS;
    let now = T0 + 500 * MS;
    assert!(apply_ecn_congestion(&mut s, now, CC, None));
    assert_eq!(s.regrowth.class, Marked);
    // 7% of the anchor per second plus 200.
    let anchor = s.congestion_event_rate_upps as f64 / 1e6;
    let k = CC.recovery_rtts * RTT;
    let after = state_rate(&s, 90 * MS, k, CC).0 as f64 / 1e6;
    let base = 0.8 * anchor * (0.015f64 * 0.9).exp();
    assert!(close(after, base + (0.07 * anchor + 200.0) * 0.09));
    // Marks after a loss event: the event is the marks'. A loss event after marks: the event is the loss's.
    let mut s = connection(100, 1000);
    assert!(apply_loss_congestion(&mut s, T0 + 400 * MS, now, CC, None));
    assert_eq!(s.regrowth.class, Loss);
    s.ecn_congestion_received = true;
    s.ecn_oldest_send_time = now + 100 * MS;
    assert!(apply_ecn_congestion(&mut s, now + 150 * MS, CC, None));
    assert_eq!(s.regrowth.class, Marked);
    assert!(apply_loss_congestion(&mut s, now + 400 * MS, now + 500 * MS, CC, None));
    assert_eq!(s.regrowth.class, Loss);
}

#[test]
fn every_loss_congestion_event_regrows_slowly() {
    // One packet lost of the 200 sent around the event, or ten: the event is an overflow either way. No count
    // of losses makes the curve regrow faster than 7% of the anchor per second.
    for lost in [1, 10] {
        let mut s = connection(100, 1000);
        s.stats.packets_sent = 600;
        s.stats.packets_lost = lost;
        let now = T0 + 500 * MS;
        assert!(apply_loss_congestion(&mut s, T0 + 400 * MS, now, CC, None));
        assert_eq!(s.regrowth.class, Loss);
        let anchor = s.congestion_event_rate_upps as f64 / 1e6;
        let k = CC.recovery_rtts * RTT;
        let base = 0.8 * anchor * (0.015f64 * 0.9).exp();
        // One RTT later, with 100 more packets sent and none lost, the slope is still that of a loss event.
        s.stats.packets_sent += 100;
        let after = state_rate(&s, 90 * MS, k, CC).0 as f64 / 1e6;
        assert!(close(after, base + 0.07 * anchor * 0.09), "{lost} lost");
        // A second later the curve is still under the rate that overflowed.
        assert!((state_rate(&s, S, k, CC).0 as f64) < anchor * 1e6, "{lost} lost");
        // A rejected event (sent within the guard of the last one) changes nothing.
        s.regrowth.class = Marked;
        assert!(!apply_loss_congestion(&mut s, now + 10 * MS, now + 100 * MS, CC, None));
        assert_eq!(s.regrowth.class, Marked);
    }
}

#[test]
fn curve_before_the_first_event_regrows_as_after_a_loss_event() {
    // A startup that ended on delay leaves the curve without an event class: it has the slope of a loss event.
    let s = connection(100, 1000);
    let k = CC.recovery_rtts * RTT;
    let base = 800.0 * (0.015f64 * 0.9).exp();
    assert!(close(state_rate(&s, 90 * MS, k, CC).0 as f64 / 1e6, base + 70.0 * 0.09));
}

#[test]
fn rtt_change_keeps_the_rate_on_the_curve_of_the_class() {
    for class in [Loss, Marked] {
        let mut s = connection(50, 1000);
        let now = T0 + 300 * MS;
        let before = rate(&mut s, class, 300 * MS);
        s.RTT_sample_sums[0] = 1000;
        s.RTT_sample_counts[0] = 1;
        s.RTT_sample_cursor = 1;
        update_connection_rtt(&mut s, now, CC);
        assert_eq!(s.RTT_mean, 1000);
        // The curve of the new RTT is entered at the first age that reaches the rate of the old one.
        let age = now - s.congestion_event_time_ns;
        assert!(rate(&mut s, class, age) >= before, "{class:?}");
        assert!(rate(&mut s, class, age - 1) < before, "{class:?}");
    }
}
