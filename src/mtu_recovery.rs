//! Time-driven reachability recovery, independent of application message sizes. Records are only consulted after native
//! authenticated first-positive ACK admission.
pub(crate) const SMALL: u64 = 512;
pub(crate) const PERIOD: u64 = 250_000_000;
const IDLE_MAX_PERIOD: u64 = 5_000_000_000;
pub(crate) fn upward_retry_delay(failures: u64) -> u64 {
    (failures.min(11).pow(2) * PERIOD).clamp(500_000_000, 30_000_000_000)
}
const UPPER_LIFETIME: u64 = 30_000_000_000;
const MIN_GAIN: u64 = 8;
fn boundary_retry_delay(failures: u64, generic_budget: u64) -> u64 {
    generic_budget
        .max(5_000_000_000)
        .saturating_mul(1u64 << failures.min(3))
        .min(30_000_000_000)
}
fn settled_boundary_plan(
    current: u64,
    upper: u64,
    boundary_after: u64,
    hold: u64,
    last: u64,
) -> Option<(u64, u64)> {
    if upper <= current || upper - current > MIN_GAIN {
        return None;
    }
    Some((
        upper,
        boundary_after
            .max(hold)
            .max(last.saturating_add(upward_retry_delay(0))),
    ))
}
fn upward_plan(
    current: u64,
    upper: u64,
    until: u64,
    hold: u64,
    last: u64,
    failures: u64,
    now: u64,
) -> Option<(u64, u64)> {
    let coarse = [1452, 1472, 2048, 4096, 8192, 9216]
        .into_iter()
        .find(|&size| size > current)?;
    if now < until && upper > current {
        if upper - current > MIN_GAIN {
            return Some((
                current + (upper - current) / 2,
                last.saturating_add(upward_retry_delay(0)),
            ));
        }
        return Some((
            coarse,
            until
                .max(hold)
                .max(last.saturating_add(upward_retry_delay(failures))),
        ));
    }
    Some((
        coarse,
        hold.max(last.saturating_add(upward_retry_delay(failures))),
    ))
}
const BASE_STALL: u64 = 1_000_000_000;
const MAX_STALL: u64 = 30_000_000_000;
const REPEATED: usize = 2;
const UPWARD_HOLD: u64 = 10_000_000_000;
const RECORDS: usize = 4096;
const GENERIC_RECORDS: usize = 256;
const PACKET_RECORDS: usize = RECORDS - GENERIC_RECORDS;
pub(crate) const HISTORY_BYTES: usize = RECORDS * std::mem::size_of::<Sent>();
#[derive(Clone, Copy, Debug)]
struct Sent {
    sequence: u64,
    time: u64,
    bytes: u16,
    ordinary: bool,
    generic: bool,
    acknowledged: bool,
}
impl Sent {
    const EMPTY: Self = Self {
        sequence: u64::MAX,
        time: 0,
        bytes: 0,
        ordinary: false,
        generic: false,
        acknowledged: false,
    };
}
#[derive(Debug)]
pub(crate) struct Recovery {
    records: Box<[Sent]>,
    generic_cursor: usize,
    generic_count: usize,
    generic_srtt: u64,
    generic_rttvar: u64,
    pub(crate) next_probe: u64,
    last_probe: u64,
    idle_probe_period: u64,
    probe_current: bool,
    pub(crate) upward_after: u64,
    recent_upper: u64,
    upper_until: u64,
    boundary_after: u64,
    boundary_failures: u64,
    last_large_progress: u64,
    startup: Startup,
    geometry_guard: GeometryGuard,
    ceiling: u64,
}
// Separate from the first-trial assessment: successful startup keeps units short
// through the prompt second trial, not through later ordinary discovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GeometryGuard {
    FirstTrial,
    PromptSecond,
    SecondIssued,
    Done,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Startup {
    Candidate,
    Issued,
    Prompt,
    Done,
}
pub(crate) const STARTUP_TU: u64 = 1204;
const STARTUP_PROMPT_TU: u64 = 1452;
impl Recovery {
    pub(crate) fn new_connection(now: u64, ceiling: u64) -> Self {
        Self {
            startup: if ceiling > SMALL {
                Startup::Candidate
            } else {
                Startup::Done
            },
            geometry_guard: if ceiling > SMALL {
                GeometryGuard::FirstTrial
            } else {
                GeometryGuard::Done
            },
            ..Self::new(now, ceiling)
        }
    }
    fn new(now: u64, ceiling: u64) -> Self {
        Self {
            records: vec![Sent::EMPTY; RECORDS].into_boxed_slice(),
            generic_cursor: 0,
            generic_count: 0,
            generic_srtt: 0,
            generic_rttvar: 0,
            next_probe: now,
            last_probe: now,
            idle_probe_period: PERIOD,
            probe_current: false,
            upward_after: 0,
            recent_upper: 0,
            upper_until: 0,
            boundary_after: 0,
            boundary_failures: 0,
            last_large_progress: now,
            startup: Startup::Done,
            geometry_guard: GeometryGuard::Done,
            ceiling,
        }
    }
    pub(crate) fn sent(
        &mut self,
        sequence: u64,
        bytes: u64,
        now: u64,
        ordinary: bool,
        generic: bool,
    ) {
        debug_assert!(bytes <= u16::MAX as u64);
        let record = Sent {
            sequence,
            time: now,
            bytes: bytes as u16,
            ordinary,
            generic,
            acknowledged: false,
        };
        self.records[sequence as usize % PACKET_RECORDS] = record;
        if generic {
            self.records[PACKET_RECORDS + self.generic_cursor] = record;
            self.generic_cursor = (self.generic_cursor + 1) % GENERIC_RECORDS;
            self.generic_count = (self.generic_count + 1).min(GENERIC_RECORDS);
        }
    }
    fn generic_index(&self, sequence: u64) -> Option<usize> {
        let oldest = if self.generic_count == GENERIC_RECORDS {
            self.generic_cursor
        } else {
            0
        };
        let (mut lo, mut hi) = (0, self.generic_count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let index = PACKET_RECORDS + (oldest + mid) % GENERIC_RECORDS;
            match self.records[index].sequence.cmp(&sequence) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(index),
            }
        }
        None
    }
    fn observe_generic_rtt(&mut self, raw: u64) {
        let sample = raw.max(100_000);
        if self.generic_srtt == 0 {
            self.generic_srtt = sample;
            self.generic_rttvar = sample / 2;
        } else {
            self.generic_rttvar = self
                .generic_rttvar
                .saturating_mul(3)
                .saturating_add(self.generic_srtt.abs_diff(sample))
                / 4;
            self.generic_srtt = self.generic_srtt.saturating_mul(7).saturating_add(sample) / 8;
        }
    }
    fn stall_budget(&self) -> u64 {
        BASE_STALL
            .max(
                self.generic_srtt
                    .saturating_add(self.generic_rttvar.saturating_mul(4)),
            )
            .max(
                self.generic_srtt
                    .saturating_mul(2)
                    .saturating_add(crate::ship::ACK.max_delay_us as u64 * 1000),
            )
            .min(MAX_STALL)
    }
    pub(crate) fn sent_bytes(&self, sequence: u64) -> Option<u16> {
        let record = &self.records[sequence as usize % PACKET_RECORDS];
        if record.sequence == sequence {
            return Some(record.bytes);
        }
        self.generic_index(sequence).map(|i| self.records[i].bytes)
    }
    /// Exact retained time and actual ordinary UDP bytes for startup.
    /// Maintenance can supply an RTT sample, but never delivered work.
    pub(crate) fn startup_receipt(&self, sequence: u64) -> Option<(u64, u64)> {
        let mut record = &self.records[sequence as usize % PACKET_RECORDS];
        if record.sequence != sequence {
            record = &self.records[self.generic_index(sequence)?];
        }
        Some((record.time, if record.ordinary { record.bytes as u64 } else { 0 }))
    }
    pub(crate) fn is_generic(&self, sequence: u64) -> bool {
        let record = &self.records[sequence as usize % PACKET_RECORDS];
        if record.sequence == sequence {
            return record.generic;
        }
        self.generic_index(sequence).is_some()
    }
    pub(crate) fn probe_size(&self, current_tu: u64) -> u64 {
        if self.probe_current {
            current_tu
        } else {
            SMALL
        }
    }
    // App activity shortens a backed-off deadline from the last generic commit,
    // not from "now": resumption never adds a new delay or an extra burst.
    pub(crate) fn application_activity(&mut self) {
        if self.idle_probe_period == PERIOD {
            return;
        }
        self.idle_probe_period = PERIOD;
        self.next_probe = self.next_probe.min(self.last_probe.saturating_add(PERIOD));
    }
    // A native finalized generic loss withdraws idle backoff. Do not invent
    // a separate wall-clock health timeout: native RTT/loss rules own this.
    pub(crate) fn packet_finalized(&mut self, sequence: u64, lost: bool) {
        if lost && self.is_generic(sequence) {
            self.application_activity();
        }
    }
    pub(crate) fn scheduled_probe_sent(&mut self, now: u64, bytes: u64, idle: bool) {
        if !idle {
            self.application_activity();
        }
        self.last_probe = now;
        self.next_probe = now.saturating_add(self.idle_probe_period);
        if idle {
            self.idle_probe_period = (self.idle_probe_period * 2).min(IDLE_MAX_PERIOD);
        }
        self.probe_current = bytes == SMALL;
    }
    pub(crate) fn large_stalled(&self, now: u64) -> bool {
        now.saturating_sub(self.last_large_progress) >= self.stall_budget()
    }
    pub(crate) fn can_promote(&self, bytes: u64, sent: u64, now: u64) -> bool {
        (now >= self.upward_after || (now < self.upper_until && bytes < self.recent_upper))
            && self.upward_fresh(sent, now)
    }
    pub(crate) fn upward_fresh(&self, sent: u64, now: u64) -> bool {
        sent != 0
            && sent != u64::MAX
            && now.saturating_sub(sent) <= self.stall_budget().saturating_add(BASE_STALL)
    }
    pub(crate) fn upward_plan(
        &self,
        current: u64,
        last: u64,
        failures: u64,
        now: u64,
    ) -> Option<(u64, u64)> {
        if current >= self.ceiling {
            return None;
        }
        let (size, due) = settled_boundary_plan(
            current,
            self.recent_upper,
            self.boundary_after,
            self.upward_after,
            last,
        )
        .or_else(|| {
            upward_plan(
                current,
                self.recent_upper,
                self.upper_until,
                self.upward_after,
                last,
                failures,
                now,
            )
        })?;
        let (size, due) = match self.startup {
            Startup::Candidate if current == SMALL && last == 0 => (STARTUP_TU, due),
            Startup::Prompt if current == STARTUP_TU && size == STARTUP_PROMPT_TU => {
                (size, self.upward_after.max(last))
            }
            _ => (size, due),
        };
        Some((size.min(self.ceiling), due))
    }
    pub(crate) fn startup_state(&self) -> Startup {
        self.startup
    }
    pub(crate) fn assessment_unresolved(&self) -> bool {
        matches!(self.startup, Startup::Candidate | Startup::Issued)
    }
    pub(crate) fn geometry_guard_active(&self) -> bool {
        self.geometry_guard != GeometryGuard::Done
    }
    // No new clock: resolve an unavailable prompt trial from the ordinary plan
    // before taking the send tick's admission snapshot, even with no data.
    pub(crate) fn refresh_startup(&mut self, current: u64, last: u64, failures: u64, now: u64) {
        if current >= self.ceiling
            || (self.geometry_guard == GeometryGuard::PromptSecond
                && !self
                    .upward_plan(current, last, failures, now)
                    .is_some_and(|(size, due)| {
                        current == STARTUP_TU
                            && size == STARTUP_PROMPT_TU.min(self.ceiling)
                            && due <= now
                    }))
        {
            self.startup_cancel();
        }
    }
    pub(crate) fn upward_issued(&mut self, size: u64) {
        self.geometry_guard = match self.geometry_guard {
            GeometryGuard::FirstTrial if size == STARTUP_TU.min(self.ceiling) => {
                GeometryGuard::FirstTrial
            }
            GeometryGuard::PromptSecond if size == STARTUP_PROMPT_TU.min(self.ceiling) => {
                GeometryGuard::SecondIssued
            }
            _ => GeometryGuard::Done,
        };
        self.startup = if self.startup == Startup::Candidate && size == STARTUP_TU.min(self.ceiling)
        {
            Startup::Issued
        } else {
            Startup::Done
        };
    }
    pub(crate) fn upward_finished(&mut self, size: u64, promoted: bool) {
        self.geometry_guard = match self.geometry_guard {
            GeometryGuard::FirstTrial
                if promoted && size == STARTUP_TU && self.ceiling > STARTUP_TU =>
            {
                GeometryGuard::PromptSecond
            }
            _ => GeometryGuard::Done,
        };
        if self.startup == Startup::Issued {
            self.startup = if promoted && size == STARTUP_TU && self.ceiling > STARTUP_TU {
                Startup::Prompt
            } else {
                Startup::Done
            };
        }
    }
    pub(crate) fn startup_cancel(&mut self) {
        self.startup = Startup::Done;
        self.geometry_guard = GeometryGuard::Done;
    }
    fn arm_boundary(&mut self, current: u64, now: u64) {
        if self.recent_upper > current && self.recent_upper - current <= MIN_GAIN {
            if self.boundary_after == 0 {
                self.boundary_after = now.saturating_add(boundary_retry_delay(
                    self.boundary_failures,
                    self.stall_budget(),
                ));
            }
        } else {
            self.boundary_after = 0;
            self.boundary_failures = 0;
        }
    }
    pub(crate) fn upward_failed(&mut self, current: u64, bytes: u64, now: u64) {
        if bytes <= current {
            return;
        }
        let boundary = self.boundary_after != 0
            && bytes == self.recent_upper
            && self.recent_upper > current
            && self.recent_upper - current <= MIN_GAIN;
        self.recent_upper = if now < self.upper_until && self.recent_upper > current {
            self.recent_upper.min(bytes)
        } else {
            bytes
        };
        self.upper_until = now.saturating_add(UPPER_LIFETIME);
        if boundary {
            self.boundary_failures = self.boundary_failures.saturating_add(1);
            self.boundary_after = now.saturating_add(boundary_retry_delay(
                self.boundary_failures,
                self.stall_budget(),
            ));
        } else {
            self.arm_boundary(current, now);
        }
    }
    pub(crate) fn effective_tu(&mut self, old: u64, new: u64, now: u64) {
        if new < old {
            self.startup_cancel();
            self.recent_upper = old;
            self.upper_until = now.saturating_add(UPPER_LIFETIME);
            self.boundary_after = 0;
            self.boundary_failures = 0;
        } else if new >= self.recent_upper {
            self.recent_upper = 0;
            self.upper_until = 0;
            self.boundary_after = 0;
            self.boundary_failures = 0;
        }
        self.arm_boundary(new, now);
    }
    pub(crate) fn acknowledged(&mut self, sequence: u64, now: u64, current_tu: u64) -> bool {
        let record = &mut self.records[sequence as usize % PACKET_RECORDS];
        let mut sent = Sent::EMPTY;
        if record.sequence == sequence {
            sent = *record;
            *record = Sent::EMPTY;
        }
        if sent.generic || sent.sequence == u64::MAX {
            let Some(index) = self.generic_index(sequence) else {
                self.last_large_progress = now;
                return false;
            };
            let record = &mut self.records[index];
            if record.acknowledged {
                return false;
            }
            sent = *record;
            record.acknowledged = true;
            let raw = now.saturating_sub(sent.time);
            if raw > MAX_STALL + BASE_STALL {
                return false;
            }
            self.observe_generic_rtt(raw);
        }
        let stall = self.stall_budget();
        let max_proof_age = stall + BASE_STALL;
        if now.saturating_sub(sent.time) > max_proof_age {
            return false;
        }
        if sent.bytes as u64 > SMALL
            && (sent.ordinary || (sent.generic && sent.bytes as u64 == current_tu))
        {
            self.last_large_progress = now;
            return false;
        }
        if sent.bytes as u64 != SMALL {
            return false;
        }
        self.ready(now, current_tu)
    }
    pub(crate) fn ready(&self, now: u64, current_tu: u64) -> bool {
        if current_tu <= SMALL || !self.large_stalled(now) {
            return false;
        }
        let stall = self.stall_budget();
        let max_proof_age = stall + BASE_STALL;
        let mut failures = 0;
        let mut small_positives = 0;
        for r in self.records[PACKET_RECORDS..].iter() {
            let age = now.saturating_sub(r.time);
            if r.sequence == u64::MAX || r.time <= self.last_large_progress {
                continue;
            }
            if r.acknowledged && r.bytes as u64 == SMALL && age <= max_proof_age {
                small_positives += 1;
            } else if !r.acknowledged
                && r.bytes as u64 == current_tu
                && (stall..=stall + 2 * BASE_STALL).contains(&age)
            {
                failures += 1;
            }
        }
        failures >= REPEATED && small_positives >= REPEATED
    }
    pub(crate) fn downshifted(&mut self, now: u64) {
        self.upward_after = now.saturating_add(UPWARD_HOLD);
        self.records.fill(Sent::EMPTY);
        self.generic_cursor = 0;
        self.generic_count = 0;
        self.last_large_progress = now;
        self.startup_cancel();
    }
}

#[cfg(test)]
mod geometry_tests {
    use super::*;

    const SENT: u64 = 1_000_000_000;
    const ACK: u64 = SENT + 20_000_000;

    fn first_success(ceiling: u64) -> Recovery {
        let mut r = Recovery::new_connection(1, ceiling);
        assert_eq!(
            r.upward_plan(SMALL, 0, 0, SENT),
            Some((STARTUP_TU, 500_000_000))
        );
        r.upward_issued(STARTUP_TU);
        assert!(r.can_promote(STARTUP_TU, SENT, ACK));
        r.effective_tu(SMALL, STARTUP_TU, ACK);
        r.upward_finished(STARTUP_TU, true);
        r.refresh_startup(STARTUP_TU, SENT, 0, ACK);
        r
    }

    #[test]
    fn geometry_guard_success_spans_both_trials_not_later_discovery() {
        let mut r = Recovery::new_connection(1, 9216);
        assert!(r.assessment_unresolved());
        assert!(r.geometry_guard_active());
        r = first_success(9216);
        assert!(!r.assessment_unresolved());
        assert!(r.geometry_guard_active());
        assert_eq!(r.upward_plan(1204, SENT, 0, ACK), Some((1452, SENT)));
        r.upward_issued(1452);
        assert!(r.geometry_guard_active());
        assert!(!r.assessment_unresolved());
        r.effective_tu(1204, 1452, ACK + 20_000_000);
        r.upward_finished(1452, true);
        assert!(!r.geometry_guard_active());
        r.upward_issued(1472);
        assert!(!r.geometry_guard_active());
    }

    #[test]
    fn geometry_guard_second_failure_or_expiry_is_terminal() {
        for expired in [false, true] {
            let mut r = first_success(9216);
            r.upward_issued(1452);
            let now = if expired {
                ACK + 3_000_000_000
            } else {
                ACK + 20_000_000
            };
            if expired {
                assert!(!r.can_promote(1452, ACK, now));
            }
            r.upward_finished(1452, false);
            if !expired {
                r.upward_failed(1204, 1452, now);
            }
            assert!(!r.geometry_guard_active());
            r.upward_issued(1328);
            r.upward_finished(1328, true);
            assert!(!r.geometry_guard_active());
        }
    }

    #[test]
    fn geometry_guard_local_ceiling_bounds_prompt_and_can_end_at_first() {
        let mut r = first_success(1300);
        assert!(r.geometry_guard_active());
        assert_eq!(r.upward_plan(1204, SENT, 0, ACK), Some((1300, SENT)));
        r.upward_issued(1300);
        assert!(r.geometry_guard_active());
        r.effective_tu(1204, 1300, ACK);
        r.upward_finished(1300, true);
        r.refresh_startup(1300, ACK, 0, ACK);
        assert!(!r.geometry_guard_active());
        assert_eq!(r.upward_plan(1300, ACK, 0, ACK), None);
        assert!(!first_success(1204).geometry_guard_active());
        let mut r = Recovery::new_connection(1, 900);
        assert_eq!(r.upward_plan(SMALL, 0, 0, SENT), Some((900, 500_000_000)));
        r.upward_issued(900);
        r.effective_tu(SMALL, 900, ACK);
        r.upward_finished(900, true);
        assert!(!r.geometry_guard_active());
        assert!(!Recovery::new_connection(1, SMALL).geometry_guard_active());
    }

    #[test]
    fn geometry_guard_unavailable_prompt_does_not_wait_for_discovery() {
        for hold in [false, true] {
            let mut r = first_success(9216);
            if hold {
                r.upward_after = ACK + 10_000_000_000;
            } else {
                r.upward_failed(1204, 1452, ACK);
            }
            r.refresh_startup(1204, SENT, 0, ACK);
            assert!(!r.geometry_guard_active());
            r.refresh_startup(1204, SENT, 0, ACK + 40_000_000_000);
            assert!(!r.geometry_guard_active());
        }
    }

    #[test]
    fn idle_probe_ladder_cap_and_alternation() {
        let mut r = Recovery::new(1, 9216);
        let mut now = 1;
        for (i, delay) in [PERIOD, 500_000_000, 1_000_000_000, 2_000_000_000,
            4_000_000_000, 5_000_000_000, 5_000_000_000, 5_000_000_000]
            .into_iter().enumerate()
        {
            let size = r.probe_size(1452);
            assert_eq!(size, if i % 2 == 0 { SMALL } else { 1452 });
            r.scheduled_probe_sent(now, size, true);
            assert_eq!(r.next_probe, now + delay);
            now = r.next_probe;
        }
        // Clock overflow still saturates; no wraparound or unbounded stage.
        r.scheduled_probe_sent(u64::MAX - 1, SMALL, true);
        assert_eq!(r.next_probe, u64::MAX);
    }

    #[test]
    fn idle_probe_receipts_do_not_reset_but_finalized_losses_do() {
        let mut r = Recovery::new(1, 9216);
        for _ in 0..6 { r.scheduled_probe_sent(r.next_probe, SMALL, true); }
        let now = r.next_probe;
        r.sent(7, 1452, now, false, true);
        r.scheduled_probe_sent(now, 1452, true);
        r.acknowledged(7, now + 20_000_000, 1452);
        r.packet_finalized(7, false);
        assert_eq!(r.next_probe, now + IDLE_MAX_PERIOD);
        r.sent(8, SMALL, now + IDLE_MAX_PERIOD, false, true);
        r.scheduled_probe_sent(now + IDLE_MAX_PERIOD, SMALL, true);
        for _ in 0..4 { r.packet_finalized(8, true); }
        assert_eq!(r.next_probe, now + IDLE_MAX_PERIOD + PERIOD);
        r.scheduled_probe_sent(r.next_probe, 1452, true);
        assert_eq!(r.idle_probe_period, 2 * PERIOD);
    }

    #[test]
    fn idle_probe_activity_shortens_from_last_commit_not_activity_time() {
        let mut r = Recovery::new(1, 9216);
        for _ in 0..8 {
            r.scheduled_probe_sent(r.next_probe, SMALL, true);
        }
        let last = r.last_probe;
        r.application_activity();
        assert_eq!(r.next_probe, last + PERIOD);
        r.application_activity();
        assert_eq!(r.next_probe, last + PERIOD);
        r.scheduled_probe_sent(last + PERIOD, 1452, true);
        assert_eq!(r.next_probe, last + 2 * PERIOD);
    }

    #[test]
    fn active_generic_probes_retain_fixed_period_and_evidence_budget() {
        let mut r = Recovery::new(1, 9216);
        for _ in 0..20 {
            let now = r.next_probe;
            r.scheduled_probe_sent(now, r.probe_size(1452), false);
            assert_eq!(r.next_probe, now + PERIOD);
        }
        let budget = r.stall_budget();
        let progress = r.last_large_progress;
        for _ in 0..8 {
            r.scheduled_probe_sent(r.next_probe, SMALL, true);
        }
        assert_eq!(r.stall_budget(), budget);
        assert_eq!(r.last_large_progress, progress);
        assert!(r.large_stalled(progress + budget));
    }

    #[test]
    fn geometry_guard_failure_cancel_outage_and_shrink_never_rearm() {
        for phase in 0..3 {
            for outcome in 0..4 {
                let mut r = if phase == 0 {
                    Recovery::new_connection(1, 9216)
                } else {
                    first_success(9216)
                };
                if phase == 0 {
                    r.upward_issued(1204);
                }
                if phase == 2 {
                    r.upward_issued(1452);
                }
                match outcome {
                    0 => r.upward_finished(if phase == 0 { 1204 } else { 1452 }, false),
                    1 => r.startup_cancel(),
                    2 => r.downshifted(ACK),
                    _ => r.effective_tu(1204, SMALL, ACK),
                }
                assert!(!r.geometry_guard_active());
                r.upward_issued(1204);
                r.upward_finished(1204, true);
                r.refresh_startup(1204, 0, 0, ACK + 40_000_000_000);
                assert!(!r.geometry_guard_active());
                assert!(!r.assessment_unresolved());
            }
        }
    }
}
