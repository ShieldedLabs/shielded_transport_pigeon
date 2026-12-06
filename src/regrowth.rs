//! Regrowth of the rate curve after a congestion event (PROTOCOL.md, "Congestion control").
//!
//! After an event the rate curve restarts at beta times the anchor rate and regrows at least linearly. A loss
//! event means a queue overflowed, and CE marks mean a queue or a receiver asks for less: regrowing fast into
//! either repeats the event, so the rate comes back slowly, at a share of the anchor rate. A fixed slope cannot
//! suit paths three orders of magnitude apart: the 2000 packets per second per second used before overshot a
//! 100 packet per second link twenty times over each second.
//!
//! Every loss event regrows alike. Loss that is not congestion is rare on a healthy link, and a slow approach
//! to a full queue loses as few packets as a lossy link does: a class of loss events that regrew fast took the
//! overflows of a shallow queue for stray losses and repeated them several times a second.

/// Slope after a congestion event, per mille of the anchor rate per second ...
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
    /// A loss event: a queue overflowed. Also before the first event: the curve a startup that ended on delay
    /// leaves behind.
    #[default]
    Loss,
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
            EventClass::Loss => congestive,
            EventClass::Marked => congestive + CE_REGROWTH_FLOOR_UPPSPS,
        }
    }
}

/// The class of the connection's last congestion event.
#[derive(Debug, Default)]
pub(crate) struct Regrowth {
    pub(super) class: EventClass,
}

impl Regrowth {
    /// An accepted loss event.
    pub(super) fn loss_event(&mut self) {
        self.class = EventClass::Loss;
    }
    /// A CE event.
    pub(super) fn ce_event(&mut self) {
        self.class = EventClass::Marked;
    }
}

#[cfg(test)]
#[path = "regrowth_tests.rs"]
mod tests;
