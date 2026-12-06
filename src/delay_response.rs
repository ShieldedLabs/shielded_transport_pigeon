//! Queueing-delay response of the sender (PROTOCOL.md, "Congestion control").
//!
//! The sender keeps M, a recent minimum RTT, and holds its flight to what the rate sends in the delay bound
//! B = 1.5 M + 25 ms plus ack pace. Short drain probes keep M honest and classify the queue left once the
//! sender's own share has drained. A queue that stays belongs to a competitor: yielding to it would starve this
//! flow, so the sender changes from the SOLO regime to COMPETE, drops the delay bound and follows an RFC 9438
//! Cubic window until a probe finds the path empty again.
use super::*;

/// The delay bound B is this share of the recent minimum RTT M ...
const BOUND_MIN_RTT_PCT: u64 = 150;
/// ... plus this allowance for jitter.
const BOUND_SLACK_NS: u64 = 25_000_000;
/// Packets allowed in flight while a drain probe runs.
const DRAIN_FLIGHT: u64 = 4;
/// A probe holds the flight to this share of the delivered rate times the floor RTT.
const DRAIN_SHARE_PCT: u64 = 50;
/// Time constant of the busy share, and the share below which no probe starts.
const BUSY_TAU_NS: f64 = 2e9;
const BUSY_MIN: f64 = 0.25;
/// The drain phase of a probe ends after 2 RTT plus this at the latest.
const DRAIN_SLACK_NS: u64 = 300_000_000;
/// The sampling phase of a probe waits 1.5 RTT, the RTT capped at this, ...
const SAMPLING_RTT_MAX_NS: u64 = 2_500_000_000;
/// ... plus this.
const SAMPLING_SLACK_NS: u64 = 100_000_000;
/// A probe ends with this many post-drain samples.
const PROBE_SAMPLES: u64 = 3;
/// Shortest and longest time between drain probes. SOLO probes when no sample stood near M for the interval.
const PROBE_INTERVAL_MIN_NS: u64 = 8_000_000_000;
const PROBE_INTERVAL_MAX_NS: u64 = 24_000_000_000;
/// A sample within this of M keeps M fresh.
const MIN_RTT_FRESH_NS: u64 = 1_000_000;
/// In startup M is stale once no sample stood near it for this long, the shortest probe interval: the next
/// sample above it replaces it.
const STARTUP_STALE_MIN_NS: u64 = PROBE_INTERVAL_MIN_NS;
/// A probe whose post-drain minimum is below this share of the RTT before it found a queue of our own.
const PROBE_FOUND_PCT: u64 = 60;
/// A probe whose post-drain minimum is at least this share of the RTT before it drained nothing: the path
/// delay itself is what was measured.
const PROBE_FLAT_PCT: u64 = 85;
/// A post-drain minimum above this many times B + ack pace is OCCUPIED.
const OCCUPIED_BOUNDS: u64 = 2;
/// The second of the two probe verdicts that change the regime comes at least this long after the first.
const REGIME_CONFIRM_NS: u64 = 1_000_000_000;
/// SOLO probes early when the smoothed RTT stays above this many times B + ack pace ...
const EARLY_PROBE_BOUNDS: u64 = 3;
/// ... for 4 RTT, at least this long.
const EARLY_PROBE_MIN_NS: u64 = 2_000_000_000;
/// Acks count as flowing while the last one is no older than 4 ack paces, at least this.
const ACK_STALL_MIN_NS: u64 = 250_000_000;
/// Startup ends when the smoothed RTT stays above B for B, at least this long.
const STARTUP_EXIT_MIN_NS: u64 = 100_000_000;
/// Startup ended by the delay bound anchors the rate curve at this share of the measured delivery rate.
const STARTUP_EXIT_ANCHOR_PCT: u64 = 125;
/// Presumed-risk repair stops once the last loss event is this many RTTs old while the bound holds the sender.
const RISK_QUIET_RTTS: u64 = 32;
/// The bound counts as holding the sender for 2 RTT plus this after the smoothed RTT last stood above B.
const RISK_QUIET_HOLD_NS: u64 = 1_000_000_000;
/// Shortest standing-queue window.
const QWIN_MIN_NS: u64 = 50_000_000;
/// RFC 9438 Cubic constants C and beta.
const CUBIC_C: f64 = 0.4;
const CUBIC_BETA: f64 = 0.7;
/// Reno-friendly slope 3 x (1 - beta) / (1 + beta), packets per RTT (RFC 9438 section 4.3).
const CUBIC_ALPHA: f64 = 0.53;

/// The delay bound B in ns for a minimum RTT of `min_rtt_ns`.
/// The window of the RTT floor: a sample stays in the floor for one to two windows.
const FLOOR_AGE_NS: u64 = 300_000_000_000;
fn bound_ns(min_rtt_ns: u64) -> u64 {
    (min_rtt_ns.saturating_mul(BOUND_MIN_RTT_PCT) / 100).saturating_add(BOUND_SLACK_NS)
}
/// RFC 9438 K in seconds for a window maximum of `wmax` packets.
fn cubic_k(wmax: f64) -> f64 {
    (wmax * (1.0 - CUBIC_BETA) / CUBIC_C).cbrt()
}
/// RFC 9438 window in packets `t_s` seconds after the congestion event: the larger of the Cubic curve
/// C (t - K)^3 + Wmax and the Reno-friendly line beta Wmax + alpha t / RTT.
fn cubic_window(t_s: f64, k_s: f64, wmax: f64, rtt_s: f64) -> f64 {
    let d = t_s - k_s;
    let cubic = CUBIC_C * d * d * d + wmax;
    let reno = CUBIC_BETA * wmax + CUBIC_ALPHA * t_s / rtt_s;
    cubic.max(reno)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Regime {
    /// The delay bound holds the flight.
    #[default]
    Solo,
    /// A competitor keeps the queue occupied: no delay bound, Cubic window.
    Compete,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Probe {
    #[default]
    Idle,
    /// The flight is held to DRAIN_FLIGHT until it has drained.
    Draining,
    /// Drained: waiting for RTT samples of packets sent since.
    Sampling,
}
/// All times are monotonic ns; zero means unset.
#[derive(Debug, Default)]
pub(super) struct DelayResponse {
    /// M, the recent minimum RTT (zero until the first sample).
    min_rtt_ns: u64,
    /// When a sample last stood within MIN_RTT_FRESH_NS of M.
    fresh_ns: u64,
    /// The lowest RTT sample of the current and the previous FLOOR_AGE_NS window, which only a lower sample
    /// moves within a window. A competitor's queue is judged against it: M itself may be raised (a stale M at
    /// startup, a flat probe) to a queue another flow keeps full, and judged against that queue the queue would
    /// never look occupied. The window lets a lengthened path (a route change) through after one to two windows.
    floor_rtt_ns: u64,
    /// The lowest sample of the current window, and when that window began.
    floor_window_min_ns: u64,
    floor_ns: u64,
    probe: Probe,
    /// Smoothed RTT when the running probe started.
    probe_pre_rtt_ns: u64,
    /// When the running probe found the flight drained.
    probe_drained_ns: u64,
    /// When the running probe's phase ends at the latest.
    probe_deadline_ns: u64,
    /// Minimum and number of the running probe's post-drain samples.
    probe_post_ns: u64,
    probe_samples: u64,
    /// When the last probe ended.
    probe_end_ns: u64,
    /// SOLO: M is probed after this long without a sample near it.
    interval_ns: u64,
    /// Since when the smoothed RTT has stood above B without a break or a probe.
    over_since_ns: u64,
    /// SOLO: the last send pass that found the smoothed RTT above B.
    binding_ns: u64,
    /// The last accepted loss event.
    last_loss_event_ns: u64,
    /// Ack pace at the last send pass.
    ack_pace_ns: u64,
    /// Whether the last send pass ended with data waiting on the flight limit, when that pass ran, and the
    /// total time so spent.
    flight_gated: bool,
    gate_pass_ns: u64,
    flight_gated_ns: u64,
    /// Whether the last send pass ended with data waiting (on the flight limit or the pacer), and the share of
    /// recent time so spent (BUSY_TAU_NS average). A sender that is not waiting gains nothing from a probe's
    /// verdict, so it does not probe.
    busy: bool,
    busy_frac: f64,
    /// The running probe: when it started and the flight it holds the sender to (half the delivered rate
    /// times the floor RTT, at least DRAIN_FLIGHT).
    probe_start_ns: u64,
    probe_cap: u64,
    regime: Regime,
    /// A first probe verdict for the other regime, made at `verdict_ns`, awaits its confirmation.
    verdict_pending: bool,
    verdict_ns: u64,
    /// The scheduled probe: a verdict's confirmation, or COMPETE's next one.
    next_probe_ns: u64,
    /// COMPETE: time between probes.
    compete_interval_ns: u64,
    /// SOLO: since when the smoothed RTT has stood far above B, and `flight_gated_ns` at that time.
    high_since_ns: u64,
    high_gated_ns: u64,
    /// COMPETE: Cubic window maximum in packets, K in seconds, epoch (zero: starts at the next send pass) and
    /// the last send pass.
    cubic_wmax: f64,
    cubic_k_s: f64,
    cubic_epoch_ns: u64,
    cubic_pass_ns: u64,
    /// Back in SOLO: the rate curve resumes from the rate in force at the next send pass.
    resync: bool,
    /// Standing-queue window: the minimum RTT sample of the current and the previous window of about one
    /// smoothed RTT. Jitter is spikes and does not lift it; only a queue every packet waits in does.
    qwin_start_ns: u64,
    qwin_min_ns: u64,
    qwin_prev_min_ns: u64,
    qwin_len_ns: u64,
    /// SOLO: the rate is held to the delivered rate while the standing queue exceeds B.
    queue_clamped: bool,
    drain_probes: u64,
    regime_switches: u64,
}
/// The part of the delay response a loss event changes.
#[derive(Clone, Copy, Debug)]
pub(super) struct DelayLossState {
    regime: Regime,
    last_loss_event_ns: u64,
    cubic_wmax: f64,
    cubic_k_s: f64,
    cubic_epoch_ns: u64,
}
impl DelayResponse {
    /// Every delay-corrected RTT sample. M is the lowest sample since the last drain probe; a probe's samples
    /// are those of packets sent after the flight drained. `startup` is whether startup is still active.
    /// The RTT floor, at most `min_rtt_ns`; `min_rtt_ns` itself before the first sample set a floor.
    fn floor_or(&self, min_rtt_ns: u64) -> u64 {
        if self.floor_rtt_ns == 0 {
            min_rtt_ns
        } else {
            self.floor_rtt_ns.min(min_rtt_ns)
        }
    }
    pub(super) fn sample(&mut self, sample: u64, now: u64, startup: bool) {
        if sample == 0 {
            return;
        }
        if self.floor_ns == 0 || now.saturating_sub(self.floor_ns) >= FLOOR_AGE_NS {
            // A new window: the floor is the previous window's minimum until a lower sample arrives.
            self.floor_rtt_ns = if self.floor_window_min_ns == 0 {
                sample
            } else {
                self.floor_window_min_ns.min(sample)
            };
            self.floor_window_min_ns = sample;
            self.floor_ns = now.max(1);
        } else {
            self.floor_window_min_ns = self.floor_window_min_ns.min(sample);
            self.floor_rtt_ns = self.floor_rtt_ns.min(sample);
        }
        if self.qwin_start_ns == 0 || now.saturating_sub(self.qwin_start_ns) >= self.qwin_len_ns.max(QWIN_MIN_NS) {
            self.qwin_prev_min_ns = self.qwin_min_ns;
            self.qwin_min_ns = sample;
            self.qwin_start_ns = now.max(1);
        } else {
            self.qwin_min_ns = self.qwin_min_ns.min(sample);
        }
        if self.interval_ns == 0 {
            self.interval_ns = PROBE_INTERVAL_MIN_NS;
            self.fresh_ns = now;
        }
        if self.probe == Probe::Sampling && now.saturating_sub(sample) >= self.probe_drained_ns {
            self.probe_post_ns = if self.probe_samples == 0 {
                sample
            } else {
                self.probe_post_ns.min(sample)
            };
            self.probe_samples += 1;
            if self.probe_samples >= PROBE_SAMPLES {
                self.finish_probe(now, true);
            }
            return;
        }
        // Startup ends once the smoothed RTT stays above B. An M from before a long quiet time (the handshake,
        // before another flow filled the queue) does not describe the path startup is about to probe, and
        // would end it at its first samples, before it has delivered at any rate worth anchoring on. Sparse
        // samples in the quiet time (keepalives) stand above M and do not refresh it, so staleness is judged
        // by `fresh_ns`, not by the age of the last sample.
        if startup
            && sample > self.min_rtt_ns
            && now.saturating_sub(self.fresh_ns) >= STARTUP_STALE_MIN_NS
        {
            self.min_rtt_ns = sample;
            self.fresh_ns = now;
            return;
        }
        if self.min_rtt_ns == 0 || sample <= self.min_rtt_ns {
            self.min_rtt_ns = sample;
            self.fresh_ns = now;
        } else if sample <= self.min_rtt_ns + MIN_RTT_FRESH_NS {
            self.fresh_ns = now;
        }
    }
    /// Every send pass while no probe runs: whether one starts now. COMPETE probes on its timer alone. SOLO
    /// probes when no sample stood near M for the interval, for the confirmation an OCCUPIED verdict scheduled,
    /// and early when the smoothed RTT stays above 3 x (B + ack pace) for max(2 s, 4 RTT) while the flight
    /// limit held the sender for at least half of that time. `steady` is false in startup, an outage or an
    /// ack stall.
    fn probe_due(&mut self, now: u64, rtt_ns: u64, ack_pace_ns: u64, steady: bool) -> bool {
        let due = self.probe_due_inner(now, rtt_ns, ack_pace_ns, steady);
        // An application-limited sender is held by neither the bound nor the Cubic rate: the verdict would
        // change nothing it gets, and the probe would only delay it. The probe waits until it is busy.
        due && self.busy_frac >= BUSY_MIN
    }
    fn probe_due_inner(&mut self, now: u64, rtt_ns: u64, ack_pace_ns: u64, steady: bool) -> bool {
        let scheduled = self.next_probe_ns != 0 && now >= self.next_probe_ns;
        if self.regime == Regime::Compete {
            self.high_since_ns = 0;
            return scheduled;
        }
        let bound = bound_ns(self.floor_or(self.min_rtt_ns));
        // The ack-pace term is capped at B: at a starved rate ack pace is the packet interval, hundreds of ms,
        // which would put this threshold above a competitor's full queue.
        if !steady
            || rtt_ns
                <= bound
                    .saturating_add(ack_pace_ns.min(bound))
                    .saturating_mul(EARLY_PROBE_BOUNDS)
        {
            self.high_since_ns = 0;
        } else if self.high_since_ns == 0 {
            self.high_since_ns = now.max(1);
            self.high_gated_ns = self.flight_gated_ns;
        } else {
            let held = now.saturating_sub(self.high_since_ns);
            if held >= rtt_ns.saturating_mul(4).max(EARLY_PROBE_MIN_NS) {
                let gated = self.flight_gated_ns.saturating_sub(self.high_gated_ns);
                // Either way the window starts over (after the probe, when one starts).
                self.high_since_ns = now.max(1);
                self.high_gated_ns = self.flight_gated_ns;
                if gated >= held / 2 {
                    return true;
                }
            }
        }
        let since = self.fresh_ns.max(self.probe_end_ns);
        scheduled || (since != 0 && now.saturating_sub(since) >= self.interval_ns)
    }
    /// Once per send pass with a known M: runs the probe phases. `in_flight` is the packet count in flight.
    fn probe_pass(
        &mut self,
        now: u64,
        rtt_ns: u64,
        ack_pace_ns: u64,
        steady: bool,
        outage: bool,
        in_flight: u64,
        cap: u64,
    ) {
        match self.probe {
            Probe::Idle => {
                if self.probe_due(now, rtt_ns, ack_pace_ns, steady) && !outage {
                    self.probe = Probe::Draining;
                    self.probe_start_ns = now;
                    self.probe_cap = cap;
                    self.probe_pre_rtt_ns = rtt_ns;
                    self.probe_samples = 0;
                    self.probe_deadline_ns = now + 2 * rtt_ns + DRAIN_SLACK_NS;
                }
            }
            Probe::Draining => {
                if in_flight <= self.probe_cap || now >= self.probe_deadline_ns {
                    self.probe = Probe::Sampling;
                    self.probe_drained_ns = now;
                    self.probe_deadline_ns =
                        now + rtt_ns.min(SAMPLING_RTT_MAX_NS) * 3 / 2 + SAMPLING_SLACK_NS;
                }
            }
            Probe::Sampling => {
                if now >= self.probe_deadline_ns || outage {
                    self.finish_probe(
                        now,
                        now >= self.probe_deadline_ns && !outage && self.probe_samples > 0,
                    );
                }
            }
        }
    }
    /// A probe ends: classify the post-drain minimum against the bound B of the M the probe started with, move
    /// M by the regime's rule and count verdicts toward a regime change. The verdict is EMPTY at or below B,
    /// OCCUPIED above 2 x (B + ack pace), otherwise undecided. `sampled` is false for a probe that ended
    /// without a post-drain sample (no verdict).
    fn finish_probe(&mut self, now: u64, sampled: bool) {
        let (post, pre, old) = (self.probe_post_ns, self.probe_pre_rtt_ns, self.min_rtt_ns);
        let bound = bound_ns(old);
        let empty = sampled && post <= bound;
        let floor_bound = bound_ns(self.floor_or(old));
        let occupied = sampled
            && post
                > floor_bound
                    .saturating_add(self.ack_pace_ns.min(floor_bound))
                    .saturating_mul(OCCUPIED_BOUNDS);
        let was = self.regime;
        println!(
            "drain probe {:?}  cap {} pkts  drain {:.0} ms  total {:.0} ms  post-drain rtt: {:.1} ms  pre {:.1} ms  verdict {}",
            was,
            self.probe_cap,
            self.probe_drained_ns.saturating_sub(self.probe_start_ns) as f64 / 1e6,
            now.saturating_sub(self.probe_start_ns) as f64 / 1e6,
            post as f64 / 1e6,
            pre as f64 / 1e6,
            if !sampled { "none" } else if empty { "EMPTY" } else if occupied { "OCCUPIED" } else { "undecided" }
        );
        self.probe = Probe::Idle;
        self.probe_end_ns = now;
        self.probe_samples = 0;
        self.high_since_ns = 0;
        self.drain_probes += 1;
        // The other regime needs two verdicts for it in a row, the second at least REGIME_CONFIRM_NS after
        // the first.
        let toward = if was == Regime::Compete {
            empty
        } else {
            occupied
        };
        let confirmed = toward
            && self.verdict_pending
            && now.saturating_sub(self.verdict_ns) >= REGIME_CONFIRM_NS;
        if was == Regime::Compete {
            // M may fall, never rise.
            if sampled && post < old {
                self.min_rtt_ns = post;
                self.fresh_ns = now;
            }
        } else {
            let found = sampled && post.saturating_mul(100) < pre.saturating_mul(PROBE_FOUND_PCT);
            self.interval_ns = if found {
                PROBE_INTERVAL_MIN_NS
            } else {
                (self.interval_ns * 2).min(PROBE_INTERVAL_MAX_NS)
            };
            if empty {
                self.min_rtt_ns = post;
                self.fresh_ns = now;
            } else if !occupied
                && sampled
                && post.saturating_mul(100) >= pre.saturating_mul(PROBE_FLAT_PCT)
            {
                // The drain barely lowered the RTT, so we hold no queue of our own: the path delay itself rose
                // above B (a route change). Left undecided, M would stay stale for good.
                self.min_rtt_ns = post;
                self.fresh_ns = now;
                self.interval_ns = PROBE_INTERVAL_MIN_NS;
            }
        }
        if confirmed {
            self.verdict_pending = false;
            self.regime_switches += 1;
            if was == Regime::Compete {
                self.regime = Regime::Solo;
                self.next_probe_ns = 0;
                self.resync = true;
                self.interval_ns = PROBE_INTERVAL_MIN_NS;
                self.fresh_ns = now;
                self.over_since_ns = 0;
            } else {
                self.regime = Regime::Compete;
                self.resync = false;
                self.cubic_epoch_ns = 0;
                self.compete_interval_ns = PROBE_INTERVAL_MIN_NS;
                self.next_probe_ns = now + PROBE_INTERVAL_MIN_NS;
            }
            println!(
                "congestion regime {:?} -> {:?}  post-drain rtt: {:.1} ms  min rtt: {:.1} ms",
                was,
                self.regime,
                post as f64 / 1e6,
                self.min_rtt_ns as f64 / 1e6
            );
        } else if toward {
            if !self.verdict_pending {
                self.verdict_pending = true;
                self.verdict_ns = now;
            }
            self.next_probe_ns = self.verdict_ns.saturating_add(REGIME_CONFIRM_NS).max(now);
        } else {
            self.verdict_pending = false;
            self.next_probe_ns = 0;
            if was == Regime::Compete {
                self.compete_interval_ns = (self.compete_interval_ns * 2)
                    .clamp(PROBE_INTERVAL_MIN_NS, PROBE_INTERVAL_MAX_NS);
                self.next_probe_ns = now + self.compete_interval_ns;
            }
        }
    }
    pub(super) fn loss_event(&mut self, now: u64) {
        self.last_loss_event_ns = now;
    }
    /// What a loss event changes here (`loss_event`, `compete_event`), kept to undo the event (loss_undo.rs).
    pub(super) fn loss_state(&self) -> DelayLossState {
        DelayLossState {
            regime: self.regime,
            last_loss_event_ns: self.last_loss_event_ns,
            cubic_wmax: self.cubic_wmax,
            cubic_k_s: self.cubic_k_s,
            cubic_epoch_ns: self.cubic_epoch_ns,
        }
    }
    /// Puts back the state from before the loss event at `event_ns`. False, and nothing changed, if the regime
    /// changed since: the rate in force is then no longer what the event cut.
    pub(super) fn undo_loss_event(&mut self, saved: DelayLossState, event_ns: u64, now: u64) -> bool {
        if self.regime != saved.regime {
            return false;
        }
        self.last_loss_event_ns = saved.last_loss_event_ns;
        if saved.regime == Regime::Compete {
            // The Cubic window resumes where it stood at the event: the time spent cut does not grow it.
            self.cubic_wmax = saved.cubic_wmax;
            self.cubic_k_s = saved.cubic_k_s;
            self.cubic_epoch_ns = match saved.cubic_epoch_ns {
                0 => 0,
                epoch => epoch.saturating_add(now.saturating_sub(event_ns)).min(now).max(1),
            };
            self.cubic_pass_ns = now;
        }
        true
    }
    /// End of a send pass: whether data is left waiting on the flight limit.
    pub(super) fn pass_end(&mut self, flight_gated: bool, busy: bool) {
        self.flight_gated = flight_gated;
        self.busy = busy;
    }
    /// A TU change: the Cubic window maximum is in packets and follows the rate's conversion.
    pub(super) fn rescale(&mut self, old_charge: u64, charge: u64) {
        self.cubic_wmax *= old_charge as f64 / charge as f64;
    }
    /// The regime survives an outage, but verdicts from before it do not count and COMPETE restarts its Cubic
    /// window from the resume rate at the next send pass.
    pub(super) fn resume_outage(&mut self, now: u64) {
        self.cubic_epoch_ns = 0;
        self.verdict_pending = false;
        self.high_since_ns = 0;
        self.next_probe_ns = if self.regime == Regime::Compete {
            self.next_probe_ns.max(now + REGIME_CONFIRM_NS)
        } else {
            0
        };
    }
    pub(super) fn snapshot(&self, st: &mut ConnectionStats) {
        st.cc_min_rtt_ns = self.min_rtt_ns;
        st.cc_compete = self.regime == Regime::Compete;
        st.cc_drain_probes = self.drain_probes;
        st.cc_regime_switches = self.regime_switches;
    }
}
impl ConnectionStateConnected {
    /// Ends startup without a congestion event, at the measured delivery rate.
    fn end_startup_at_delivery(&mut self, now: u64) {
        let delivered = self.delivery_growth.ceiling() / self.delivery_allowance().max(1);
        let anchor =
            (delivered.saturating_mul(STARTUP_EXIT_ANCHOR_PCT) / 100).min(self.startup_rate(None));
        self.congestion_event_rate_upps = local_rate_limit(anchor, self.startup.max_pps).max(1);
        self.congestion_event_time_ns = now;
        self.reset_local_guard(now);
        self.app_limit_time_offset = 0;
        self.loss_count_in_window = 0;
        self.cc_startup_done = true;
        self.delivery_growth = DeliveryGrowth::new(now, self.congestion_event_rate_upps);
        println!(
            "startup ended by delay ...  rate discovered: {} pps",
            self.congestion_event_rate_upps / 1_000_000
        );
    }
    /// Once per send pass before the rate is computed: a regime change decided by the last probe takes effect
    /// on the rate controller.
    pub(super) fn delay_pre_rate(&mut self, now: u64, cc: &CongestionPolicy, max_pps: Option<u64>) {
        if self.delay.resync {
            // COMPETE -> SOLO keeps the rate: the curve restarts where a cut to the current rate would have left
            // it. With no rate in force (an outage began in between) the outage resume anchors the curve instead.
            self.delay.resync = false;
            let rate = self.stats.cc_rate_upps;
            if rate != 0 {
                self.congestion_event_rate_upps =
                    local_rate_limit((rate as f64 / cc.beta) as u64, max_pps).max(1);
                self.congestion_event_time_ns = now;
                self.app_limit_time_offset = 0;
            }
        }
        if self.delay.regime == Regime::Compete && self.startup_active() {
            self.end_startup_at_delivery(now);
        }
    }
    /// Once per send pass, SOLO after startup: while the standing queue (the lowest RTT of the last one to two
    /// smoothed RTTs) stays above B, the rate may not exceed the delivered rate, and the rate curve restarts at
    /// that rate each pass, so it does not grow. The flight bound alone only limits the queue while the rate is
    /// at or below the path rate; a rate above it grows the queue until the path collapses (#471, cellular).
    pub(super) fn queue_clamp(&mut self, now: u64, rate_upps: u64, cc: &CongestionPolicy, max_pps: Option<u64>) -> u64 {
        let d = &self.delay;
        let standing = d.qwin_prev_min_ns.min(d.qwin_min_ns);
        let active = d.regime == Regime::Solo
            && d.probe == Probe::Idle
            && !self.startup_active()
            && !self.is_app_limited
            && self.outage.since_ns.is_none()
            && d.min_rtt_ns != 0
            && d.qwin_prev_min_ns != 0
            && standing > bound_ns(d.min_rtt_ns);
        let delivered = self.delivery_growth.ceiling() / self.delivery_allowance().max(1);
        if active != self.delay.queue_clamped {
            println!(
                "queue clamp {}  standing rtt {:.1} ms  bound {:.1} ms  rate {} pps  delivered {} pps",
                if active { "ON" } else { "off" },
                standing as f64 / 1e6,
                bound_ns(d.min_rtt_ns) as f64 / 1e6,
                rate_upps / 1_000_000,
                delivered / 1_000_000
            );
            self.delay.queue_clamped = active;
        }
        if !active || delivered == 0 {
            return rate_upps;
        }
        let rate = rate_upps.min(delivered).max(RATE_FLOOR_UPPS);
        // The curve restarts each pass where a cut to `rate` would leave it: frozen at the delivered rate.
        self.congestion_event_rate_upps = local_rate_limit((rate as f64 / cc.beta) as u64, max_pps).max(1);
        self.congestion_event_time_ns = now;
        self.app_limit_time_offset = 0;
        rate
    }
    /// Once per send pass: in COMPETE the rate proposed to the local and delivery-growth limits is the Cubic
    /// window over the smoothed RTT instead of the rate curve's `curve_upps`. Never below RATE_FLOOR_UPPS.
    pub(super) fn compete_rate(
        &mut self,
        now: u64,
        curve_upps: u64,
        max_pps: Option<u64>,
    ) -> Option<u64> {
        if self.delay.regime != Regime::Compete || self.RTT_mean == u16::MAX {
            return None;
        }
        let rtt_s = self.RTT_mean.max(1) as f64 * 1e-4;
        if self.delay.cubic_epoch_ns == 0 {
            // Entry (or the first pass after an outage): the window the rate in force stands for, K = 0, so the
            // window starts at its maximum.
            let rate = self
                .delivery_growth
                .bound(local_rate_limit(curve_upps.max(1), max_pps))
                .max(RATE_FLOOR_UPPS);
            let d = &mut self.delay;
            d.cubic_wmax = rate as f64 * 1e-6 * rtt_s;
            d.cubic_k_s = 0.0;
            d.cubic_epoch_ns = now.max(1);
            d.cubic_pass_ns = now;
        }
        let d = &mut self.delay;
        if self.is_app_limited || self.out_share.held {
            // As the rate curve: time spent application-limited, or held by the pump-wide outgoing cap
            // (`out_hold_pause`), does not grow the window.
            d.cubic_epoch_ns = d
                .cubic_epoch_ns
                .saturating_add(now.saturating_sub(d.cubic_pass_ns))
                .min(now)
                .max(1);
        }
        d.cubic_pass_ns = now;
        let t_s = now.saturating_sub(d.cubic_epoch_ns) as f64 * 1e-9;
        let window = cubic_window(t_s, d.cubic_k_s, d.cubic_wmax, rtt_s);
        Some(((window / rtt_s * 1e6) as u64).max(RATE_FLOOR_UPPS))
    }
    /// The COMPETE response to an accepted congestion event: the window maximum becomes the window the current
    /// rate stands for and a new Cubic epoch starts at beta times it. Returns the rate at the event, which the
    /// caller records as the discovered rate; None outside COMPETE, where the rate curve's response applies.
    pub(super) fn compete_event(&mut self, now: u64) -> Option<u64> {
        if self.delay.regime != Regime::Compete || self.startup_active() {
            return None;
        }
        let rtt_s = self.RTT_mean.max(1) as f64 * 1e-4;
        let rate = self.stats.cc_rate_upps;
        let d = &mut self.delay;
        if rate == 0 {
            // No rate in force yet (an outage just ended): the rate curve's response applies and the window
            // restarts from it.
            d.cubic_epoch_ns = 0;
            return None;
        }
        d.cubic_wmax = rate as f64 * 1e-6 * rtt_s;
        d.cubic_k_s = cubic_k(d.cubic_wmax);
        d.cubic_epoch_ns = now.max(1);
        d.cubic_pass_ns = now;
        Some(rate)
    }
    /// Whether presumed-risk repair is off: after startup, with no loss event for RISK_QUIET_RTTS RTTs, while
    /// the delay bound is what holds the sender. Loss then comes from the path, not from the rate.
    pub(super) fn delay_quiets_risk(&self, now: u64) -> bool {
        if !self.cc_startup_done || self.RTT_mean == u16::MAX {
            return false;
        }
        let rtt = self.RTT_mean as u64 * 100_000;
        let d = &self.delay;
        d.binding_ns != 0
            && now.saturating_sub(d.binding_ns) <= RISK_QUIET_HOLD_NS + 2 * rtt
            && now.saturating_sub(d.last_loss_event_ns) >= RISK_QUIET_RTTS.saturating_mul(rtt)
    }
    /// Once per send pass, after the rate: packets allowed in flight at `rate_upps`. SOLO allows what the rate
    /// sends in min(smoothed RTT, B) plus ack pace, COMPETE in the smoothed RTT plus ack pace; a drain probe
    /// allows DRAIN_FLIGHT. Also runs the probes and ends startup once the smoothed RTT has stayed above B.
    pub(super) fn allowed_flight(&mut self, now: u64, rate_upps: u64) -> u64 {
        let rtt = self.RTT_mean as u64;
        let ack_pace_ns = self.ack_pace_estimate as u64 * 100_000;
        // Until the first sample there is no M and no bound. RTT_mean is in units of 100 us, and so is the
        // bound it is compared with; a probe ending in this pass moves the bound from the next pass on.
        let bound = (self.delay.min_rtt_ns != 0).then(|| bound_ns(self.delay.min_rtt_ns) / 100_000);
        // The probe's flight: half the delivered rate (the evidence ceiling over its allowance, at most the
        // rate) times the floor RTT. The sender's own queue drains at the other half; the pipe keeps flowing.
        let delivered = match self.delivery_growth.ceiling() / self.delivery_allowance().max(1) {
            0 => rate_upps,
            d => d.min(rate_upps),
        };
        self.delay.qwin_len_ns = rtt * 100_000;
        let floor_100us = self.delay.floor_or(self.delay.min_rtt_ns) / 100_000;
        let probe_cap = (rate_mul_div(delivered, floor_100us, 10_000) / 1_000_000 * DRAIN_SHARE_PCT / 100)
            .max(DRAIN_FLIGHT);
        {
            let d = &mut self.delay;
            if d.gate_pass_ns != 0 {
                let dt = now.saturating_sub(d.gate_pass_ns) as f64;
                let b = if d.busy { 1.0 } else { 0.0 };
                d.busy_frac += (b - d.busy_frac) * (dt / BUSY_TAU_NS).min(1.0);
            }
        }
        if let Some(bound) = bound {
            let outage = self.outage.since_ns.is_some();
            let steady = self.cc_startup_done
                && !outage
                && self.RTT_mean != u16::MAX
                && now.saturating_sub(self.last_ack_received_time)
                    <= (4 * ack_pace_ns).max(ACK_STALL_MIN_NS);
            let d = &mut self.delay;
            d.probe_pass(
                now,
                rtt * 100_000,
                ack_pace_ns,
                steady,
                outage,
                self.packets_in_flight,
                probe_cap,
            );
            let over = rtt > bound;
            // In COMPETE the bound is not what holds the sender.
            if over && !outage && d.regime != Regime::Compete {
                d.binding_ns = now;
            }
            if !over || outage || d.probe != Probe::Idle {
                d.over_since_ns = 0;
            } else if d.over_since_ns == 0 {
                d.over_since_ns = now;
            }
            // The queue this sender builds is deeper than the bound tolerates: the path rate is reached.
            let sustained = d.over_since_ns != 0
                && now.saturating_sub(d.over_since_ns)
                    >= (bound * 100_000).max(STARTUP_EXIT_MIN_NS);
            if sustained && self.startup_active() && !outage {
                self.end_startup_at_delivery(now);
            }
        }
        let compete = self.delay.regime == Regime::Compete;
        let flight_rtt = match bound {
            Some(bound) if !compete => rtt.min(bound),
            _ => rtt,
        };
        let bdp = rate_mul_div(rate_upps, flight_rtt, 10_000);
        let sawtooth = rate_mul_div(rate_upps, self.ack_pace_estimate as u64, 10_000);
        let mut allowed = (bdp.saturating_add(sawtooth) / 1_000_000).max(1);
        if bound.is_some() && self.delay.probe != Probe::Idle {
            allowed = allowed.min(self.delay.probe_cap.max(DRAIN_FLIGHT));
        }
        // The delay bound replaces the startup packet charge's scaling of the flight.
        if bound.is_none() || compete {
            let charge = network_charge(self.current_tu);
            allowed = rate_mul_div(allowed, charge, charge.max(self.startup.flight_charge)).max(1);
        }
        let d = &mut self.delay;
        d.ack_pace_ns = ack_pace_ns;
        if d.gate_pass_ns != 0 && d.flight_gated {
            d.flight_gated_ns += now.saturating_sub(d.gate_pass_ns);
        }
        d.gate_pass_ns = now;
        allowed
    }
}
