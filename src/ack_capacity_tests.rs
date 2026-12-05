//! Deterministic tests of the acknowledged-rate capacity and the anchor cap. No sockets or wall clock.
use super::super::*;
use super::*;

const S: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
const T0: u64 = 100 * S;
/// Micro-packets per second in one packet per second.
const PPS: u64 = 1_000_000;
const CC: &CongestionPolicy = &crate::ship::CC;

/// ACKs every 10 ms for `ms`, from `*now` on, acknowledging `pps` packets per second.
fn acks(c: &mut AckCapacity, now: &mut u64, ms: u64, pps: u64) {
    for _ in 0..ms / 10 {
        *now += 10 * MS;
        c.acknowledged(*now, pps / 100);
    }
}
/// A connection past startup at 1000 packets per second with a congestion event at T0.
fn connection() -> ConnectionStateConnected {
    let ConnectionState::Connected(mut s) =
        new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T0)
    else {
        unreachable!()
    };
    s.cc_startup_done = true;
    s.RTT_mean = 1000;
    s.congestion_event_time_ns = T0;
    s.congestion_event_rate_upps = 1000 * PPS;
    s.stats.cc_rate_upps = 1000 * PPS;
    s
}

#[test]
fn capacity_is_the_acknowledged_rate_of_a_bucket() {
    let mut c = AckCapacity::default();
    let mut now = T0;
    assert_eq!(c.capacity_upps(), None);
    // The first ACK opens the bucket. Nothing is measured until an ACK one second later closes it.
    acks(&mut c, &mut now, 1000, 600);
    assert_eq!(c.capacity_upps(), None);
    acks(&mut c, &mut now, 10, 600);
    // 101 ACKs of 6 packets over the second from the first to the last.
    assert_eq!(c.capacity_upps(), Some(606 * PPS));
    // From then on each bucket holds the 100 ACKs after the one that opened it.
    acks(&mut c, &mut now, 1000, 400);
    assert_eq!(c.capacity_upps(), Some(606 * PPS));
    acks(&mut c, &mut now, 1000, 900);
    assert_eq!(c.capacity_upps(), Some(900 * PPS));
}

#[test]
fn capacity_is_the_highest_of_the_last_eight_buckets() {
    let mut c = AckCapacity::default();
    let mut now = T0;
    c.acknowledged(now, 0);
    acks(&mut c, &mut now, 1000, 900);
    // Seven slower seconds keep the 900; the eighth pushes it out.
    acks(&mut c, &mut now, 7000, 300);
    assert_eq!(c.capacity_upps(), Some(900 * PPS));
    acks(&mut c, &mut now, 1000, 300);
    assert_eq!(c.capacity_upps(), Some(300 * PPS));
}

#[test]
fn quiet_time_counts_against_the_bucket_it_falls_in() {
    let mut c = AckCapacity::default();
    let mut now = T0;
    c.acknowledged(now, 0);
    // Half a second at 800 packets per second, then nothing for 1.5 s: 400 packets in 2 s.
    acks(&mut c, &mut now, 500, 800);
    now += 1500 * MS;
    c.acknowledged(now, 0);
    assert_eq!(c.capacity_upps(), Some(200 * PPS));
}

#[test]
fn packet_size_change_rescales_the_capacity() {
    let mut c = AckCapacity::default();
    let mut now = T0;
    c.acknowledged(now, 0);
    acks(&mut c, &mut now, 1000, 600);
    acks(&mut c, &mut now, 500, 600);
    // Packets twice the size: half as many per second, in the closed bucket and in the open one.
    c.rescale(1, 2);
    assert_eq!(c.capacity_upps(), Some(300 * PPS));
    acks(&mut c, &mut now, 500, 300);
    acks(&mut c, &mut now, 1000, 100);
    assert_eq!(c.capacity_upps(), Some(300 * PPS));
    // The connection rescales it with its other rates.
    let mut s = connection();
    let mut now = T0;
    s.ack_capacity.acknowledged(now, 0);
    acks(&mut s.ack_capacity, &mut now, 1000, 600);
    let old = network_charge(s.current_tu);
    let tu = s.current_tu / 2;
    s.startup_tu(tu, now);
    let expected = rate_mul_div(600 * PPS, old, network_charge(tu));
    assert_ne!(expected, 600 * PPS);
    assert_eq!(s.ack_capacity.capacity_upps(), Some(expected));
}

#[test]
fn loss_event_anchors_at_most_at_the_capacity() {
    // Without a bound by the rate last commanded, the anchor is the rate of the curve when the lost packet
    // was sent, 400 ms into its regrowth from 800 packets per second.
    let event = |acked_pps: Option<u64>| {
        let mut s = connection();
        s.stats.cc_rate_upps = 0;
        if let Some(pps) = acked_pps {
            let mut now = T0 - 2 * S;
            s.ack_capacity.acknowledged(now, 0);
            acks(&mut s.ack_capacity, &mut now, 1000, pps);
        }
        assert!(apply_loss_congestion(&mut s, T0 + 400 * MS, T0 + 500 * MS, CC, None));
        s.congestion_event_rate_upps
    };
    // Nothing measured: no cap.
    let uncapped = event(None);
    assert!(uncapped > 1000 * PPS);
    // The path acknowledged 600 packets per second: that is the anchor.
    assert_eq!(event(Some(600)), 600 * PPS);
    // A capacity above the rate does not raise the anchor.
    assert_eq!(event(Some(5000)), uncapped);
}

#[test]
fn ce_event_is_not_capped() {
    // Only the anchor of a loss event is capped.
    let mut s = connection();
    let mut now = T0 - 2 * S;
    s.ack_capacity.acknowledged(now, 0);
    acks(&mut s.ack_capacity, &mut now, 1000, 600);
    s.ecn_congestion_received = true;
    s.ecn_oldest_send_time = T0 + 350 * MS;
    assert!(apply_ecn_congestion(&mut s, T0 + 500 * MS, CC, None));
    assert!(s.congestion_event_rate_upps > 900 * PPS);
}
