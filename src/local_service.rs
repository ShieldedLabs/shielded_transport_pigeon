//! Scheduling evidence from forfeited eligible pacing time. Never changes pacing.
use super::*;
/// A pass is late only beyond the active-retry sleep it was scheduled with.
pub(super) const SERVICE_LATE_GRACE_NS: u64 = ACTIVE_RETRY_NS;
pub const LOCAL_SERVICE_LATE_CALL: u64 = 4;
pub const LOCAL_SERVICE_WORK: u64 = 1;
#[derive(Debug, Default)]
pub(super) struct LocalService {
    due_ns: Option<u64>,
    observed_ns: u64,
    call: u64,
    accounted_ns: u64,
    // Cumulative local-only curve slides, not the physical loss-evidence clock.
    shift_ns: u64,
}
impl ConnectionStateConnected {
    pub(super) fn reset_local_guard(&mut self, now: u64) {
        self.loss_guard_ns = now;
        // The rate state restarts here: a loss event before it can no longer be undone.
        self.loss_undo.event = None;
        self.local_service.shift_ns = 0;
        self.local_service.due_ns = None;
        self.local_service.accounted_ns = 0;
    }
    /// A network outage is not local service: retire the cached plan (keep shift).
    pub(super) fn retire_local_plan(&mut self) {
        self.local_service.due_ns = None;
        self.local_service.accounted_ns = 0;
    }
    pub(super) fn guard_time_ns(&self) -> u64 {
        self.loss_guard_ns
    }
    pub(super) fn anchor_paused(&mut self, now: u64) {
        if self.is_app_limited {
            self.congestion_event_time_ns = now.saturating_sub(self.app_limit_time_offset);
        }
    }
    /// Time held by the pump-wide outgoing cap is not curve time. A hold covers
    /// the whole interval since `held_ns`, so what local service already slid
    /// inside it is not excluded a second time.
    pub(super) fn out_hold_pause(&mut self, now: u64) {
        if !self.out_share.held {
            return;
        }
        let local = self.local_service.shift_ns.saturating_sub(self.out_share.local_shift_ns);
        let pause = now.saturating_sub(self.out_share.held_ns).saturating_sub(local);
        let before = self.congestion_event_time_ns;
        self.congestion_event_time_ns = before.saturating_add(pause).min(now).max(before);
        self.stats.cc_out_total_paused_ns = self
            .stats
            .cc_out_total_paused_ns
            .saturating_add(self.congestion_event_time_ns - before);
        self.out_share.held_ns = now.max(self.out_share.held_ns);
        self.out_share.local_shift_ns = self.local_service.shift_ns;
    }
    /// Records, after a service, whether the shared level held this connection
    /// and what it would send at without it. A hold starts at `now`.
    pub(super) fn out_hold_set(&mut self, held: bool, want_upps: u64, now: u64) {
        if held && !self.out_share.held {
            self.out_share.held_ns = now;
            self.out_share.local_shift_ns = self.local_service.shift_ns;
        }
        self.out_share.held = held;
        self.out_share.want_upps = want_upps;
    }
}
/// Non-mutating preview of time that the EXISTING pacer cannot retain/convert.
/// In particular, a healthy frame-sized batch below its cap forfeits nothing.
fn clipped_ns(state: &ConnectionStateConnected, now: u64) -> u64 {
    // Real startup/epoch resets retire the obligation; ordinary plans are
    // created only with application backlog, so the existing cap is four.
    let s = &state.startup;
    let rate = state.stats.cc_rate_upps;
    if rate == 0 { return 0; }
    let charge = network_charge(state.current_tu);
    let elapsed = now.saturating_sub(s.pacing.last_ns);
    let earned = rate_mul_div(rate.saturating_mul(charge), elapsed, 1_000_000_000);
    let payment = s.pacing.debt.min(earned / 2);
    let raw = s.pacing.credit.saturating_add(earned - payment);
    let cap = charge * 1_000_000 * 4;
    rate_mul_div(raw.saturating_sub(cap), 1_000_000_000, rate.saturating_mul(charge).max(1))
}
fn excluded(state: &ConnectionStateConnected, now: u64, call: u64, entered: u64) -> (u64, u64) {
    let Some(due) = state.local_service.due_ns else { return (0, 0); };
    if now <= due.saturating_add(SERVICE_LATE_GRACE_NS) { return (0, 0); }
    let clip = clipped_ns(state, now);
    let pause = now.saturating_sub(state.local_service.observed_ns)
        .min(now.saturating_sub(due.saturating_add(SERVICE_LATE_GRACE_NS))).min(clip);
    let mut reason = 0;
    if clip > 0 {
        reason |= if call != state.local_service.call && entered > due.saturating_add(SERVICE_LATE_GRACE_NS) {
            LOCAL_SERVICE_LATE_CALL
        } else { LOCAL_SERVICE_WORK };
    }
    (pause, reason)
}
/// Same actual fill gate used by the pump and deferred-encoder regression.
/// A failed fill is not eligible; pending encoding with an emitted systematic
/// packet remains positive work, as does work not attempted before a deadline.
pub(super) fn local_service_has_work(has_data: bool, attempted_fill: bool, payload: usize) -> bool {
    has_data && (!attempted_fill || payload > 0)
}
/// Only the selected ordinary TX peer creates obligations, after all flight,
/// sequence-room, output and backlog gates. A grant that a real deadline
/// interrupted stays as byte-pacer credit, whose cap overflow `clipped_ns`
/// previews; it is not a separate obligation.
pub(super) fn local_service_obligation(state: &mut ConnectionStateConnected, now: u64,
    call: u64, eligible: bool, wait_ns: u64) {
    state.local_service.call = call;
    state.local_service.observed_ns = now;
    state.local_service.accounted_ns = 0;
    state.local_service.due_ns = eligible.then(|| now.saturating_add(wait_ns));
}
/// Before ACK growth/RTT admission or selected TX: exclude only demonstrated
/// forfeiture, bounded by the unserviced interval. No lost-time catch-up jump,
/// and no new pacing policy. Observations with no forfeiture are exact no-ops.
pub(super) fn service_connection(state: &mut ConnectionStateConnected, now: u64,
    call: u64, entered_ns: u64) {
    let (total, reason) = excluded(state, now, call, entered_ns);
    let new_episode = state.local_service.accounted_ns == 0;
    let pause = total.saturating_sub(state.local_service.accounted_ns);
    if pause > 0 {
        let start = now - pause;
        let mut local_only = if state.is_app_limited {
            state.delivery_growth.app_limited_since_ns.saturating_sub(start).min(pause)
        } else { pause };
        if state.is_app_limited {
            let before = state.app_limit_time_offset;
            state.app_limit_time_offset = before.saturating_sub(local_only);
            local_only = before.saturating_sub(state.app_limit_time_offset);
            state.anchor_paused(now);
        } else {
            let before = state.congestion_event_time_ns;
            state.congestion_event_time_ns = before.saturating_add(local_only).min(now);
            local_only = state.congestion_event_time_ns.saturating_sub(before);
        }
        state.local_service.shift_ns = state.local_service.shift_ns.saturating_add(local_only);
        state.startup.ack_ns = state.startup.ack_ns.saturating_add(pause).min(now);
        if new_episode { state.stats.cc_local_service_episodes += 1; }
        state.stats.cc_local_service_paused_ns = state.stats.cc_local_service_paused_ns.saturating_add(pause);
        state.stats.cc_local_service_reasons |= reason;
        if new_episode && reason & LOCAL_SERVICE_LATE_CALL != 0 { state.stats.cc_local_service_late_entries += 1; }
        if new_episode && reason & LOCAL_SERVICE_WORK != 0 { state.stats.cc_local_service_work_entries += 1; }
    }
    state.local_service.accounted_ns = state.local_service.accounted_ns.max(total);
    state.stats.cc_local_service_limited = total > 0;
    state.stats.cc_local_service_reason = if total > 0 { reason } else { 0 };
    state.stats.cc_local_service_observed_ns = now;
}
