//! Deterministic tests of event classification and regrowth. No sockets or wall clock.
use super::super::*;
use super::*;

const S: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
const T0: u64 = 100 * S;
const RTT: u64 = 100 * MS;
const CC: &CongestionPolicy = &crate::ship::CC;
use EventClass::{Dense, Isolated, Marked};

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
/// A sender at 1000 packets per second over a 100 ms RTT, with a send pass every 10 ms. Counter snapshots
/// fall 10, 40, 70, ... ms after T0.
#[derive(Default)]
struct Flow {
    r: Regrowth,
    ms: u64,
    sent: u64,
    lost: u64,
}
impl Flow {
    fn run(&mut self, ms: u64) {
        for _ in 0..ms / 10 {
            self.ms += 10;
            self.sent += 10;
            self.r.pass(T0 + self.ms * MS, RTT, self.sent, self.lost);
        }
    }
    fn event(&mut self) {
        self.r.loss_event(T0 + self.ms * MS, RTT, self.sent, self.lost);
    }
    /// 500 ms of sending, `before` losses detected, a loss event, and `after` more losses detected in the
    /// RTT after it. The event's window starts at the snapshot at 400 ms and holds 200 packets.
    fn event_with(before: u64, after: u64) -> Flow {
        let mut f = Flow::default();
        f.run(500);
        f.lost += before;
        f.event();
        assert_eq!(f.r.class, Dense, "dense until decided");
        f.lost += after;
        f.run(90);
        assert_eq!(f.r.class, Dense, "no verdict before one RTT");
        f.run(10);
        f
    }
}

#[test]
fn least_slope_is_a_share_of_the_anchor_set_by_the_class() {
    let pps = |class: EventClass, anchor_pps: f64| class.regrowth_uppsps(anchor_pps * 1e6) / 1e6;
    assert_eq!(pps(Isolated, 1000.0), 1500.0);
    assert_eq!(pps(Dense, 1000.0), 70.0);
    assert_eq!(pps(Marked, 1000.0), 270.0);
    // No fixed slope: a slow link regrows slowly.
    assert_eq!(pps(Isolated, 100.0), 150.0);
    assert_eq!(pps(Dense, 100.0), 7.0);
    assert_eq!(pps(Dense, 0.0), 0.0);
    // The congestive share stops at 2000; the isolated one does not.
    assert_eq!(pps(Dense, 100_000.0), 2000.0);
    assert_eq!(pps(Marked, 100_000.0), 2200.0);
    assert_eq!(pps(Isolated, 100_000.0), 150_000.0);
    // Marks keep 200 at any anchor.
    assert_eq!(pps(Marked, 0.0), 200.0);
    // Before the first event the curve regrows as after an isolated loss.
    assert_eq!(Regrowth::default().class, Isolated);
}

#[test]
fn rate_curve_regrows_at_the_slope_of_the_class() {
    let mut s = connection(100, 1000);
    // Every class restarts at beta x anchor.
    for class in [Isolated, Dense, Marked] {
        assert_eq!(rate(&mut s, class, 0), 800.0);
    }
    // 90 ms on, relative growth alone allows 800 x e^(0.015 x 0.9); the least slope adds its 90 ms.
    let base = 800.0 * (0.015f64 * 0.9).exp();
    assert!(close(rate(&mut s, Isolated, 90 * MS), base + 1500.0 * 0.09));
    assert!(close(rate(&mut s, Dense, 90 * MS), base + 70.0 * 0.09));
    assert!(close(rate(&mut s, Marked, 90 * MS), base + 270.0 * 0.09));
    // An isolated loss is made good within 0.2 / 1.5 s; an overflow is not a second later.
    assert!(rate(&mut s, Isolated, 134 * MS) >= 1000.0);
    assert!(rate(&mut s, Dense, S) < 1000.0);
}

#[test]
fn slow_link_does_not_overshoot_after_an_overflow() {
    // A 100 packet per second link. One second after a dense loss event the curve is 100 ms into its
    // plateau, 92 -> 102 over 4.5 s, plus 7: still under the rate that overflowed the queue. The fixed 2000
    // per second per second had it far above the link by then.
    let mut s = connection(100, 100);
    assert!(close(rate(&mut s, Dense, S), 92.0 + 10.0 * 0.1 / 4.5 + 7.0));
}

#[test]
fn marks_leave_a_slope_that_recovers_a_starved_sender() {
    // Marks cut the anchor to 50 packets per second. 7% of it per second is 3.5: a second later the curve
    // stands where it would after a dense loss, under the anchor ...
    let mut s = connection(100, 50);
    let plateau = 46.0 + 5.0 * 0.1 / 4.5;
    assert!(close(rate(&mut s, Dense, S), plateau + 3.5));
    // ... but after marks 200 more per second carry it well past.
    assert!(close(rate(&mut s, Marked, S), plateau + 3.5 + 200.0));
}

#[test]
fn few_losses_among_the_packets_around_the_event_are_isolated() {
    assert_eq!(Flow::event_with(1, 0).r.class, Isolated);
    // 9 of 200 is under 5%.
    assert_eq!(Flow::event_with(3, 6).r.class, Isolated);
    // The curve then regrows at 150% of the anchor per second.
    let f = Flow::event_with(1, 0);
    assert_eq!(f.r.class.regrowth_uppsps(1e9), 1.5e9);
}

#[test]
fn dense_losses_around_the_event_are_an_overflow() {
    // 10 of 200 is 5%, whether detected before the event or in the RTT after it.
    assert_eq!(Flow::event_with(10, 0).r.class, Dense);
    assert_eq!(Flow::event_with(1, 9).r.class, Dense);
    assert_eq!(Flow::event_with(3, 40).r.class, Dense);
    let f = Flow::event_with(10, 0);
    assert_eq!(f.r.class.regrowth_uppsps(1e9), 0.07e9);
    // The verdict stands until the next event.
    let mut f = Flow::event_with(10, 0);
    f.run(1000);
    assert_eq!(f.r.class, Dense);
}

#[test]
fn window_starts_one_rtt_before_the_event() {
    // 50 losses detected 200 ms before the event are older than its window: 1 of 200 counts.
    let mut f = Flow::default();
    f.run(300);
    f.lost += 50;
    f.run(200);
    f.lost += 1;
    f.event();
    f.run(100);
    assert_eq!(f.r.class, Isolated);
    // 50 ms into the connection no snapshot is one RTT old: the window starts at the event, with the 100
    // packets and the losses of the RTT after it.
    for (lost, class) in [(4, Isolated), (5, Dense)] {
        let mut f = Flow::default();
        f.run(50);
        f.lost += 30;
        f.event();
        f.lost += lost;
        f.run(100);
        assert_eq!(f.r.class, class);
    }
}

#[test]
fn too_few_packets_cannot_show_an_overflow() {
    // 15 packets in the window, all lost: not dense. 16 are enough.
    for (sent, class) in [(15, Isolated), (16, Dense)] {
        let mut r = Regrowth::default();
        r.loss_event(T0, RTT, 100, 5);
        r.pass(T0 + RTT - 1, RTT, 100 + sent, 20);
        assert_eq!(r.class, Dense);
        r.pass(T0 + RTT, RTT, 100 + sent, 20);
        assert_eq!(r.class, class);
    }
}

#[test]
fn later_loss_event_replaces_a_pending_one() {
    // An isolated event at 500 ms, then one at 560 ms: the verdict comes at 660 ms, for the second event's
    // window from the snapshot at 460 ms. 10 of its 200 packets are lost.
    let mut f = Flow::default();
    f.run(500);
    f.lost += 1;
    f.event();
    f.run(60);
    f.lost += 9;
    f.event();
    f.run(90);
    assert_eq!(f.r.class, Dense);
    f.run(10);
    assert_eq!(f.r.class, Dense);
    // The same with 9 lost: the first event alone would have been decided at 600 ms.
    let mut f = Flow::default();
    f.run(500);
    f.lost += 1;
    f.event();
    f.run(60);
    f.lost += 8;
    f.event();
    f.run(40);
    assert_eq!(f.r.class, Dense, "the first event's verdict is dropped");
    f.run(60);
    assert_eq!(f.r.class, Isolated);
}

#[test]
fn ce_event_is_congestive_whatever_the_losses() {
    // A loss event awaiting its verdict, then marks: no loss count makes the marks an isolated event.
    let mut f = Flow::default();
    f.run(500);
    f.lost += 1;
    f.event();
    f.run(50);
    f.r.ce_event();
    assert_eq!(f.r.class, Marked);
    f.run(1000);
    assert_eq!(f.r.class, Marked);
    // A loss event after the marks is classified on its own.
    f.lost += 1;
    f.event();
    f.run(100);
    assert_eq!(f.r.class, Isolated);
}

#[test]
fn ce_congestion_event_regrows_slowly() {
    let mut s = connection(100, 1000);
    assert_eq!(s.regrowth.class, Isolated);
    s.ecn_congestion_received = true;
    s.ecn_oldest_send_time = T0 + 350 * MS;
    let now = T0 + 500 * MS;
    assert!(apply_ecn_congestion(&mut s, now, CC, None));
    assert_eq!(s.regrowth.class, Marked);
    // 7% of the anchor per second plus 200, not the 150% the curve had before the event.
    let anchor = s.congestion_event_rate_upps as f64 / 1e6;
    let k = CC.recovery_rtts * RTT;
    let after = state_rate(&s, 90 * MS, k, CC).0 as f64 / 1e6;
    let base = 0.8 * anchor * (0.015f64 * 0.9).exp();
    assert!(close(after, base + (0.07 * anchor + 200.0) * 0.09));
    // Marks during a loss event's RTT: the event is the marks'.
    let mut s = connection(100, 1000);
    s.stats.packets_sent = 1000;
    assert!(apply_loss_congestion(&mut s, T0 + 400 * MS, now, CC, None));
    s.ecn_congestion_received = true;
    s.ecn_oldest_send_time = now + 100 * MS;
    assert!(apply_ecn_congestion(&mut s, now + 150 * MS, CC, None));
    s.stats.packets_sent += 200;
    s.regrowth_pass(now + 300 * MS);
    assert_eq!(s.regrowth.class, Marked);
}

#[test]
fn loss_congestion_event_is_classified_from_the_connection_counters() {
    let event = |lost: u64| {
        let mut s = connection(100, 1000);
        for i in 1..=50 {
            s.stats.packets_sent += 10;
            s.regrowth_pass(T0 + i * 10 * MS);
        }
        s.stats.packets_lost += lost;
        let now = T0 + 500 * MS;
        assert!(apply_loss_congestion(&mut s, T0 + 400 * MS, now, CC, None));
        assert_eq!(s.regrowth.class, Dense);
        for i in 51..=60 {
            s.stats.packets_sent += 10;
            s.regrowth_pass(T0 + i * 10 * MS);
        }
        s
    };
    // 1 and 10 of the 200 packets sent from 400 to 600 ms.
    let mut isolated = event(1);
    assert_eq!(isolated.regrowth.class, Isolated);
    let mut dense = event(10);
    assert_eq!(dense.regrowth.class, Dense);
    // Both were cut alike; what differs is how the curve regrows from the cut.
    assert_eq!(isolated.congestion_event_rate_upps, dense.congestion_event_rate_upps);
    let anchor = dense.congestion_event_rate_upps as f64 / 1e6;
    let k = CC.recovery_rtts * RTT;
    let base = 0.8 * anchor * (0.015f64 * 0.9).exp();
    let after = |s: &ConnectionStateConnected| state_rate(s, 90 * MS, k, CC).0 as f64 / 1e6;
    assert!(close(after(&isolated), base + 1.5 * anchor * 0.09));
    assert!(close(after(&dense), base + 0.07 * anchor * 0.09));
    // A rejected event (sent within the guard of the last one) starts no classification.
    let now = T0 + 600 * MS;
    assert!(!apply_loss_congestion(&mut isolated, T0 + 510 * MS, now, CC, None));
    assert_eq!(isolated.regrowth.class, Isolated);
    assert!(!apply_loss_congestion(&mut dense, T0 + 510 * MS, now, CC, None));
}

#[test]
fn rtt_change_keeps_the_rate_on_the_curve_of_the_class() {
    for class in [Isolated, Dense, Marked] {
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
