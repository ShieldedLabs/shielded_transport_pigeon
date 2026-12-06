//! Deterministic tests of the undo of a spurious loss event. No sockets or wall clock.
use super::super::*;

const S: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
const T0: u64 = 100 * S;
const RTT: u64 = 100 * MS;
const CC: &CongestionPolicy = &crate::ship::CC;
use EventClass::{Loss, Marked};

/// A connection past startup over a 100 ms RTT, its last congestion event at T0 with the anchor at 1000
/// packets per second, that then sent packets 0..30 5 ms apart from T0 + 2 s.
fn connection() -> ConnectionStateConnected {
    let ConnectionState::Connected(mut s) =
        new_connection_state_connected(None, CONNECT_MAGIC1_PLAIN_TEXT, 1, T0)
    else {
        unreachable!()
    };
    s.cc_startup_done = true;
    s.RTT_mean = (RTT / (100 * 1000)) as u16;
    s.congestion_event_time_ns = T0;
    s.congestion_event_rate_upps = 1000 * 1_000_000;
    s.stats.cc_rate_upps = 1000 * 1_000_000;
    for i in 0..30 {
        s.account_send(T0 + 2 * S + i * 5 * MS);
    }
    s
}
fn bit(field: &mut [u64; PACKETS_WAITING_ACK_WORDS], seq: u64) -> (&mut u64, u64) {
    let bit = seq % PACKETS_WAITING_ACK_CAPACITY;
    (&mut field[(bit / 64) as usize], 1 << (bit % 64))
}
/// What the loss timeout does with the oldest packet not acknowledged (stp.rs, the timeout sweep): a loss
/// signal, a loss event at the threshold, and the packet declared lost. Whether it made an event.
fn time_out(s: &mut ConnectionStateConnected, now: u64) -> bool {
    loop {
        let (word, mask) = bit(&mut s.packets_waiting_ack_field, s.packets_waiting_ack_tail);
        if *word & mask != 0 {
            break;
        }
        s.packets_waiting_ack_tail += 1;
    }
    let seq = s.packets_waiting_ack_tail;
    let sent = s.send_time(seq);
    let event = count_congestion_signal(s, seq, sent, now, CC) && apply_loss_congestion(s, sent, now, CC, None);
    let (word, mask) = bit(&mut s.packets_waiting_ack_field, seq);
    *word &= !mask;
    let (word, mask) = bit(&mut s.declared_lost_field, seq);
    *word |= mask;
    s.packets_waiting_ack_tail += 1;
    s.stats.packets_lost += 1;
    event
}
/// What an ACK of `seqs` does (stp.rs, the ACK loop): the receipts, then the undo check. Whether it undid the
/// last loss event.
fn ack(s: &mut ConnectionStateConnected, seqs: impl IntoIterator<Item = u64>, now: u64) -> bool {
    for seq in seqs {
        match s.take_positive_receipt(seq) {
            Some(PositiveReceipt::PendingData) => s.ack_hole.acknowledged(seq),
            Some(PositiveReceipt::LateData) => s.stats.spurious_losses += 1,
            other => panic!("packet {seq}: {other:?}"),
        }
    }
    s.loss_undo_check(now, CC)
}
/// The rate curve now, in micro-packets per second.
fn rate(s: &ConnectionStateConnected, now: u64) -> u64 {
    state_rate(s, now - s.congestion_event_time_ns, CC.recovery_rtts * RTT, CC).0
}
/// A delay spike: packets 0..10 are acknowledged in time, 10..19 time out at `now`. The second makes the event.
fn spike(s: &mut ConnectionStateConnected, now: u64) {
    assert!(!ack(s, 0..10, T0 + 2150 * MS));
    let events: Vec<bool> = (10..19).map(|_| time_out(s, now)).collect();
    assert_eq!(events, [false, true, false, false, false, false, false, false, false]);
    assert_eq!(s.stats.packets_lost, 9);
}

#[test]
fn loss_event_is_undone_when_every_packet_declared_lost_is_acknowledged() {
    let mut s = connection();
    // The last event was a CE event; the curve stands above its anchor.
    s.regrowth.class = Marked;
    let now = T0 + 2310 * MS;
    let before = rate(&s, now);
    assert!(before > 1000 * 1_000_000);
    spike(&mut s, now);
    // The event cut the rate and restarted the curve and the guard.
    assert_eq!(s.congestion_event_time_ns, now);
    assert_eq!(s.guard_time_ns(), now);
    assert_eq!(s.regrowth.class, Loss);
    let anchor = s.congestion_event_rate_upps;
    assert!((rate(&s, now) as f64) < 0.81 * before as f64);
    // 50 ms later the acknowledgements of the nine arrive. Eight of them leave one packet lost.
    let now = now + 50 * MS;
    assert!(!ack(&mut s, 10..18, now));
    assert_eq!(s.congestion_event_rate_upps, anchor);
    assert_eq!(s.stats.cc_loss_events_undone, 0);
    // The ninth: nothing was lost. The curve is back at the rate it had at the event, on the anchor, the
    // class and the guard from before it.
    assert!(ack(&mut s, [18], now));
    assert_eq!(s.stats.spurious_losses, 9);
    assert_eq!(s.stats.cc_loss_events_undone, 1);
    assert_eq!(s.congestion_event_rate_upps, 1000 * 1_000_000);
    assert_eq!(rate(&s, now), before);
    assert_eq!(s.regrowth.class, Marked);
    assert_eq!(s.guard_time_ns(), T0);
    // Undone once: later acknowledgements change nothing.
    assert!(!ack(&mut s, 19..30, now + 10 * MS));
    assert_eq!(rate(&s, now), before);
}

#[test]
fn loss_event_with_a_packet_lost_is_not_undone() {
    let mut s = connection();
    let now = T0 + 2310 * MS;
    spike(&mut s, now);
    let anchor = s.congestion_event_rate_upps;
    // Packet 14 stays lost.
    assert!(!ack(&mut s, (10..30).filter(|&seq| seq != 14), now + 50 * MS));
    assert_eq!(s.congestion_event_time_ns, now);
    assert_eq!(s.congestion_event_rate_upps, anchor);
    // An acknowledgement more than four RTTs after the event no longer undoes it.
    assert!(!ack(&mut s, [14], now + 4 * RTT + MS));
    assert_eq!(s.congestion_event_time_ns, now);
    assert_eq!(s.congestion_event_rate_upps, anchor);
    assert_eq!(s.stats.cc_loss_events_undone, 0);
}

#[test]
fn loss_event_is_undone_within_four_rtts() {
    let mut s = connection();
    let now = T0 + 2310 * MS;
    let before = rate(&s, now);
    spike(&mut s, now);
    assert!(ack(&mut s, 10..19, now + 4 * RTT));
    assert_eq!(rate(&s, now + 4 * RTT), before);
}

#[test]
fn early_loss_event_is_undone_when_its_holes_are_acknowledged() {
    let mut s = connection();
    let before = rate(&s, T0 + 2140 * MS);
    // Packets 5 and 6 are overtaken: 7..=10 are acknowledged first.
    assert!(!ack(&mut s, (0..5).chain(7..11), T0 + 2130 * MS));
    assert_eq!(observe_ack_hole(&mut s, T0 + 2130 * MS, CC, None), None);
    // After the grace both are ACK holes: the second makes an early loss event.
    let now = T0 + 2140 * MS;
    let cut = observe_ack_hole(&mut s, now, CC, None);
    assert_eq!(cut.map(|(seq, _)| seq), Some(6));
    assert_eq!(s.congestion_event_time_ns, now);
    assert!((rate(&s, now) as f64) < 0.81 * before as f64);
    // One of them arrives: the other is still missing.
    assert!(!ack(&mut s, [5], now + 5 * MS));
    assert_eq!(s.congestion_event_time_ns, now);
    // Both arrived before the loss timeout: reordering, not loss.
    assert!(ack(&mut s, [6], now + 10 * MS));
    assert_eq!(s.congestion_event_rate_upps, 1000 * 1_000_000);
    assert_eq!(rate(&s, now + 10 * MS), before);
    assert_eq!(s.stats.cc_loss_events_undone, 1);
}

#[test]
fn only_the_last_event_is_undone_and_only_until_the_next() {
    let mut s = connection();
    let now = T0 + 2310 * MS;
    spike(&mut s, now);
    // A CE event follows the loss event. The rate state is its own now: the acknowledgements arrive too late.
    s.ecn_congestion_received = true;
    s.ecn_oldest_send_time = now + 60 * MS;
    assert!(apply_ecn_congestion(&mut s, now + 100 * MS, CC, None));
    let anchor = s.congestion_event_rate_upps;
    assert!(!ack(&mut s, 10..19, now + 120 * MS));
    assert_eq!(s.congestion_event_time_ns, now + 100 * MS);
    assert_eq!(s.congestion_event_rate_upps, anchor);
    assert_eq!(s.regrowth.class, Marked);
    assert_eq!(s.stats.cc_loss_events_undone, 0);
}

#[test]
fn losses_after_an_undo_make_an_event_again() {
    let mut s = connection();
    let now = T0 + 2310 * MS;
    let before = rate(&s, now);
    spike(&mut s, now);
    assert!(ack(&mut s, 10..19, now + 50 * MS));
    // Packets 19 and 20 were sent before the undone event. Within its guard their loss would not have counted;
    // the guard is the old one again, so it does.
    let now = now + 100 * MS;
    assert_eq!([time_out(&mut s, now), time_out(&mut s, now)], [false, true]);
    assert_eq!(s.congestion_event_time_ns, now);
    assert!((rate(&s, now) as f64) < 0.81 * before as f64);
    // That event is undone only by its own packets.
    assert!(!ack(&mut s, [19], now + 10 * MS));
    assert!(ack(&mut s, [20], now + 10 * MS));
    assert_eq!(s.stats.cc_loss_events_undone, 2);
}

#[test]
fn loss_event_that_ends_startup_is_not_undone() {
    let mut s = connection();
    s.cc_startup_done = false;
    let now = T0 + 2310 * MS;
    spike(&mut s, now);
    assert!(s.cc_startup_done);
    let anchor = s.congestion_event_rate_upps;
    assert!(!ack(&mut s, 10..19, now + 50 * MS));
    assert_eq!(s.congestion_event_rate_upps, anchor);
    assert_eq!(s.congestion_event_time_ns, now);
}
