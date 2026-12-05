//! Regrowth of the rate curve after a congestion event (PROTOCOL.md, "Congestion control").
//!
//! After an event the rate curve restarts at beta times the anchor rate and regrows at least linearly. How fast
//! depends on what the event was. Losses that are a small share of what was sent around them are not this
//! sender's doing (a lossy link, a short burst): the cut was already more than they asked for, so the rate comes
//! back fast. Dense losses mean a queue overflowed, and CE marks mean a queue or a receiver asks for less:
//! regrowing fast into either repeats the event, so the rate comes back slowly. Both slopes are a share of the
//! anchor rate. A fixed slope cannot suit paths three orders of magnitude apart: the 2000 packets per second
//! per second used before overshot a 100 packet per second link twenty times over each second.
use super::*;

/// A loss event is dense when at least this many per mille of the packets sent around it were lost ...
const DENSE_LOSS_PERMILLE: u64 = 50;
/// ... out of at least this many sent: fewer cannot tell a 5% loss rate from one lost packet.
const DENSE_MIN_SENT: u64 = 16;
/// Snapshots of the packet counters are taken this many times per RTT ...
const SNAPSHOTS_PER_RTT: u64 = 4;
/// ... at least this far apart ...
const SNAPSHOT_MIN_NS: u64 = 5_000_000;
/// ... and this many are kept, two RTTs' worth: a loss event counts from the newest one at least one RTT old.
const SNAPSHOTS: usize = 8;
/// Slope after an isolated loss event, per mille of the anchor rate per second: back at the anchor rate within
/// beta's cut divided by this, about 130 ms.
const ISOLATED_REGROWTH_PERMILLE: f64 = 1500.0;
/// Slope after a dense loss event or a CE event, per mille of the anchor rate per second ...
const CONGESTIVE_REGROWTH_PERMILLE: f64 = 70.0;
/// ... but no more than 2000 packets per second per second, the slope every event had before: above 28 600
/// packets per second the share would regrow faster than that did.
const CONGESTIVE_REGROWTH_MAX_UPPSPS: f64 = 2_000_000_000.0;
/// Added to the slope after a CE event: 200 packets per second per second.
///
/// CE marks can hold a sender far below the path rate: a receiver marks for application backpressure at
/// whatever rate its application takes. Each cut takes a fifth of the anchor, and the cuts can come 1.5 RTT
/// apart; a slope of 7% of the anchor per second gives back 1.5% of it in that time at 140 ms RTT. The share
/// alone therefore never recovers what a run of marks took, and shrinks with every cut. Measured with a flat
/// slope against a receiver marking above 500 packets per second over 141 ms RTT: a slope of 0 held 11% of
/// that rate (stuck at 50 packets per second), 200 held 74%, and 2000 held 150%.
///
/// An ECN-marking AQM on a slow link gets this slope too, where it is large against the link rate. That is
/// accepted: what overshoots there is marked, not dropped, so it costs a cut and no data. Loss events get no
/// such term because there the overshoot is dropped: the same 200 added after every event doubled the loss of
/// a bulk flow on a shallow-queue link.
const CE_REGROWTH_FLOOR_UPPSPS: f64 = 200_000_000.0;

/// What the last congestion event was. It sets the least slope of the rate curve after it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum EventClass {
    /// A loss event with few losses among the packets sent around it. Also before the first event, when
    /// nothing has shown an overflow yet: the curve a startup that ended on delay leaves behind.
    #[default]
    Isolated,
    /// A loss event with dense losses, or one not yet decided: a queue overflowed.
    Dense,
    /// CE marks.
    Marked,
}

impl EventClass {
    /// Least slope of the rate curve after an event of this class at the anchor rate `anchor_upps`, in
    /// micro-packets per second per second.
    pub(crate) fn regrowth_uppsps(self, anchor_upps: f64) -> f64 {
        let congestive = (anchor_upps * CONGESTIVE_REGROWTH_PERMILLE / 1000.0)
            .min(CONGESTIVE_REGROWTH_MAX_UPPSPS);
        match self {
            EventClass::Isolated => anchor_upps * ISOLATED_REGROWTH_PERMILLE / 1000.0,
            EventClass::Dense => congestive,
            EventClass::Marked => congestive + CE_REGROWTH_FLOOR_UPPSPS,
        }
    }
}

/// The connection's packet counters at one time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Snapshot {
    /// 0: not taken.
    time_ns: u64,
    sent: u64,
    lost: u64,
}

/// Per-connection classifier of congestion events.
#[derive(Debug, Default)]
pub(crate) struct Regrowth {
    pub(super) class: EventClass,
    snapshots: [Snapshot; SNAPSHOTS],
    /// Count of snapshots taken; the next one goes to this index modulo `SNAPSHOTS`.
    taken: usize,
    snapshot_ns: u64,
    /// The loss event awaiting its verdict: its time, and the counters where its window starts.
    pending: Option<Snapshot>,
}

impl Regrowth {
    /// Once per send pass, with the connection's counts of packets sent and lost: takes a snapshot when one
    /// is due, and decides a loss event one RTT after it. Loss of a packet is detected about one RTT after
    /// it was sent, so the window from one RTT before the event to one RTT after it holds the fate of the
    /// packets sent around the lost one.
    pub(super) fn pass(&mut self, now: u64, rtt_ns: u64, sent: u64, lost: u64) {
        if now.saturating_sub(self.snapshot_ns) >= (rtt_ns / SNAPSHOTS_PER_RTT).max(SNAPSHOT_MIN_NS) {
            self.snapshot_ns = now;
            self.snapshots[self.taken % SNAPSHOTS] = Snapshot { time_ns: now, sent, lost };
            self.taken = self.taken.wrapping_add(1);
        }
        let Some(event) = self.pending else {
            return;
        };
        if now < event.time_ns.saturating_add(rtt_ns) {
            return;
        }
        self.pending = None;
        let sent = sent.saturating_sub(event.sent);
        let lost = lost.saturating_sub(event.lost);
        self.class = if sent >= DENSE_MIN_SENT && lost * 1000 >= DENSE_LOSS_PERMILLE * sent {
            EventClass::Dense
        } else {
            EventClass::Isolated
        };
    }
    /// A loss event. It counts as dense until decided: regrowing fast into an overflowing queue for an RTT
    /// costs more than regrowing slowly after an isolated loss for one. A later event replaces a pending one.
    pub(super) fn loss_event(&mut self, now: u64, rtt_ns: u64, sent: u64, lost: u64) {
        // Without a snapshot old enough the window starts at the event.
        let mut start = Snapshot { time_ns: 0, sent, lost };
        for snapshot in &self.snapshots {
            if snapshot.time_ns != 0
                && snapshot.time_ns.saturating_add(rtt_ns) <= now
                && snapshot.time_ns >= start.time_ns
            {
                start = *snapshot;
            }
        }
        self.pending = Some(Snapshot { time_ns: now, ..start });
        self.class = EventClass::Dense;
    }
    /// A CE event. Marks are congestion whatever the losses around them: the verdict of a loss event still
    /// pending must not turn this event into an isolated one.
    pub(super) fn ce_event(&mut self) {
        self.pending = None;
        self.class = EventClass::Marked;
    }
}

impl ConnectionStateConnected {
    /// Once per send pass.
    pub(super) fn regrowth_pass(&mut self, now: u64) {
        self.regrowth.pass(
            now,
            self.RTT_mean as u64 * 100_000,
            self.stats.packets_sent,
            self.stats.packets_lost,
        );
    }
    /// An accepted loss event.
    pub(super) fn regrowth_loss_event(&mut self, now: u64) {
        self.regrowth.loss_event(
            now,
            self.RTT_mean as u64 * 100_000,
            self.stats.packets_sent,
            self.stats.packets_lost,
        );
    }
}

#[cfg(test)]
#[path = "regrowth_tests.rs"]
mod tests;
