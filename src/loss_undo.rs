//! Undo of a loss event that proves spurious (PROTOCOL.md, "Congestion control").
//!
//! A delay spike or reordering holds packets back for longer than the loss detectors wait. They are judged
//! lost, a loss event cuts the rate, and then their acknowledgements arrive: nothing was lost and no queue
//! overflowed. Measured on a residential uplink whose delay swings between 45 and 275 ms: 32 packets declared
//! lost in 60 s, all 32 acknowledged later, and every event a cut the path had not asked for.
//!
//! The event is undone when every packet the detectors have judged lost, from the first loss signal counted
//! towards the event on, is acknowledged after all. The rate state from before the event is put back, and the
//! curve resumes at the age it had at the event: the time spent cut does not grow it. The guard is put back
//! too, so losses of the same burst that turn out real after the undo count towards an event again.
//!
//! Only the last loss event can be undone, only until another event or reset replaces the rate state, and only
//! for LOSS_UNDO_RTTS RTTs: later the path is no longer the one the old rate was found on.
use super::*;

/// How long after a loss event it can be undone, in RTTs at the event.
const LOSS_UNDO_RTTS: u64 = 4;

#[derive(Debug, Default)]
pub(super) struct LossUndo {
    /// The first and the latest loss signal counted in the current loss window.
    first_signal_seq: u64,
    last_signal_seq: u64,
    /// The last loss event, while it can be undone.
    pub(super) event: Option<UndoableEvent>,
}

/// A loss event and the rate state from before it.
#[derive(Debug)]
pub(super) struct UndoableEvent {
    /// Every judged packet from the event's first loss signal up to here is acknowledged.
    next_seq: u64,
    /// The signal that made the event.
    trigger_seq: u64,
    event_ns: u64,
    deadline_ns: u64,
    tu: u64,
    anchor_upps: u64,
    /// Age of the curve at the event, and the recovery time it had that age on.
    age_ns: u64,
    k_ns: u64,
    class: EventClass,
    guard_ns: u64,
    delay: DelayLossState,
}

impl ConnectionStateConnected {
    /// A loss signal was counted towards an event; `loss_count_in_window` includes it.
    pub(super) fn loss_undo_signal(&mut self, seq: u64) {
        if self.loss_count_in_window <= 1 {
            self.loss_undo.first_signal_seq = seq;
        }
        self.loss_undo.last_signal_seq = seq;
    }
    /// Before a loss event changes the rate state: what undoing it puts back. None for the event that ends
    /// startup, which has no curve to go back to.
    pub(super) fn loss_undo_event(&self, now: u64, cc: &CongestionPolicy) -> Option<UndoableEvent> {
        if self.startup_active() || self.RTT_mean == u16::MAX {
            return None;
        }
        let rtt_ns = self.RTT_mean as u64 * 100_000;
        Some(UndoableEvent {
            next_seq: self.loss_undo.first_signal_seq,
            trigger_seq: self.loss_undo.last_signal_seq,
            event_ns: now,
            deadline_ns: now.saturating_add(LOSS_UNDO_RTTS * rtt_ns),
            tu: self.current_tu,
            anchor_upps: self.congestion_event_rate_upps,
            age_ns: now.saturating_sub(self.congestion_event_time_ns),
            k_ns: cc.recovery_rtts * rtt_ns,
            class: self.regrowth.class,
            guard_ns: self.guard_time_ns(),
            delay: self.delay.loss_state(),
        })
    }
    /// After the acknowledgements of an ACK are taken: undoes the last loss event if they show it spurious.
    pub(super) fn loss_undo_check(&mut self, now: u64, cc: &CongestionPolicy) -> bool {
        let tail = self.packets_waiting_ack_tail;
        // Below this the loss detectors have judged every packet: the timeout below the tail, ACK holes
        // below their cursor.
        let judged = tail.max(self.ack_hole.cursor).min(self.send_sequence_number);
        let Some(e) = &mut self.loss_undo.event else {
            return false;
        };
        if now > e.deadline_ns
            || self.outage.since_ns.is_some()
            || self.current_tu != e.tu
            || self.RTT_mean == u16::MAX
            || judged.saturating_sub(e.next_seq) > PACKETS_WAITING_ACK_CAPACITY
        {
            self.loss_undo.event = None;
            return false;
        }
        while e.next_seq < judged {
            let bit = e.next_seq % PACKETS_WAITING_ACK_CAPACITY;
            // Below the tail a packet not acknowledged is declared lost; from the tail on it is still waiting.
            let field = if e.next_seq < tail {
                &self.declared_lost_field
            } else {
                &self.packets_waiting_ack_field
            };
            if field[(bit / 64) as usize] >> (bit % 64) & 1 != 0 {
                return false;
            }
            e.next_seq += 1;
        }
        if e.next_seq <= e.trigger_seq {
            return false;
        }
        let e = self.loss_undo.event.take().unwrap();
        if !self.delay.undo_loss_event(e.delay, e.event_ns, now) {
            return false;
        }
        // The curve of the RTT of now is entered where it reaches the rate the old curve had at the event.
        let k_ns = cc.recovery_rtts * self.RTT_mean as u64 * 100_000;
        let age_ns = if k_ns == e.k_ns || k_ns == 0 || e.k_ns == 0 {
            e.age_ns
        } else {
            rtt_reanchor_age(e.age_ns, e.anchor_upps, e.k_ns, k_ns, cc, e.class).unwrap_or(e.age_ns)
        };
        self.congestion_event_rate_upps = e.anchor_upps;
        self.congestion_event_time_ns = now.saturating_sub(age_ns);
        if self.is_app_limited {
            self.app_limit_time_offset = age_ns;
        }
        self.regrowth.class = e.class;
        self.loss_guard_ns = e.guard_ns;
        // The local plan was made on the cut curve.
        self.retire_local_plan();
        self.loss_count_in_window = 0;
        self.stats.cc_loss_events_undone += 1;
        println!(
            "congestion event UNDONE {} ...  every packet judged lost was acknowledged  anchor restored: {} pps",
            e.trigger_seq,
            self.congestion_event_rate_upps as f64 / 1000000.0
        );
        true
    }
}

#[cfg(test)]
#[path = "loss_undo_tests.rs"]
mod tests;
