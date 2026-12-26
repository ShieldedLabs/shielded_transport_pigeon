pub(super) mod delay_response {
    //! Queueing-delay response of the sender (PROTOCOL.md, "Congestion control").
    //!
    //! The sender keeps M, a recent minimum RTT, and holds its flight to what the rate sends in the delay bound
    //! B = 1.5 M + 25 ms plus ack pace. Short drain probes keep M honest and classify the queue left once the
    //! sender's own share has drained. A queue that stays belongs to a competitor: yielding to it would starve this
    //! flow, so the sender changes from the SOLO regime to COMPETE, drops the delay bound and follows an RFC 9438
    //! Cubic window until a probe finds the path empty again.
    use crate::stp::*;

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
    /// The queue clamp's threshold is at least this much above the minimum RTT: a radio uplink waiting for transmit
    /// slots or retransmitting can hold every packet tens of ms above the minimum without being overloaded.
    const QCLAMP_MARGIN_NS: u64 = 75_000_000;
    fn clamp_threshold_ns(min_rtt_ns: u64) -> u64 {
        bound_ns(min_rtt_ns).max(min_rtt_ns + QCLAMP_MARGIN_NS)
    }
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
    pub(in crate::stp) struct DelayResponse {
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
        /// SOLO: start of high RTT and flight-gated counter then. COMPETE reuses
        /// the timer for low RTT. Finishing a probe resets it before switching.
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
    pub(in crate::stp) struct DelayLossState {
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
        /// The connection's RTT floor (zero before the first sample): the base a
        /// sample's queueing delay is measured from.
        pub(in crate::stp) fn base_rtt_ns(&self) -> u64 {
            self.floor_or(self.min_rtt_ns)
        }
        fn floor_or(&self, min_rtt_ns: u64) -> u64 {
            if self.floor_rtt_ns == 0 {
                min_rtt_ns
            } else {
                self.floor_rtt_ns.min(min_rtt_ns)
            }
        }
        pub(in crate::stp) fn sample(&mut self, sample: u64, now: u64, startup: bool) {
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
        /// A probe may be scheduled by the timer or by sustained evidence of a change.
        /// `steady` excludes startup, outages and ACK stalls. Only a drain can cast a vote.
        fn probe_due(&mut self, now: u64, rtt_ns: u64, ack_pace_ns: u64, steady: bool) -> bool {
            let due = self.probe_due_inner(now, rtt_ns, ack_pace_ns, steady);
            // An application-limited sender is held by neither the bound nor the Cubic rate: the verdict would
            // change nothing it gets, and the probe would only delay it. The probe waits until it is busy.
            due && self.busy_frac >= BUSY_MIN
        }
        fn probe_due_inner(&mut self, now: u64, rtt_ns: u64, ack_pace_ns: u64, steady: bool) -> bool {
            let scheduled = self.next_probe_ns != 0 && now >= self.next_probe_ns;
            let bound = bound_ns(self.base_rtt_ns());
            if self.regime == Regime::Compete {
                // A falling queue is a hint to check, never a verdict. Do not race a
                // confirmation, or spend the next burst probing on stale low RTT.
                if !steady || !self.busy || self.busy_frac < BUSY_MIN || self.verdict_pending
                    || rtt_ns > bound || now.saturating_sub(self.probe_end_ns) < 2_000_000_000
                {
                    self.high_since_ns = 0;
                    return scheduled;
                }
                if self.high_since_ns == 0 {
                    self.high_since_ns = now.max(1);
                }
                return scheduled || now.saturating_sub(self.high_since_ns) >= rtt_ns.saturating_mul(3).max(250_000_000);
            }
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
                        // Busy gating can defer a confirmation across an entire idle
                        // period. A late probe starts a new pair; never combine two
                        // unrelated bursts. Check at start, not after a long drain.
                        if self.verdict_pending && now.saturating_sub(self.verdict_ns) > REGIME_CONFIRM_NS * 4 {
                            self.verdict_pending = false;
                        }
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
        pub(in crate::stp) fn loss_event(&mut self, now: u64) {
            self.last_loss_event_ns = now;
        }
        /// What a loss event changes here (`loss_event`, `compete_event`), kept to undo the event (loss_undo.rs).
        pub(in crate::stp) fn loss_state(&self) -> DelayLossState {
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
        pub(in crate::stp) fn undo_loss_event(&mut self, saved: DelayLossState, event_ns: u64, now: u64) -> bool {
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
        pub(in crate::stp) fn pass_end(&mut self, flight_gated: bool, busy: bool) {
            self.flight_gated = flight_gated;
            self.busy = busy;
        }
        /// A TU change: the Cubic window maximum is in packets and follows the rate's conversion.
        pub(in crate::stp) fn rescale(&mut self, old_charge: u64, charge: u64) {
            self.cubic_wmax *= old_charge as f64 / charge as f64;
        }
        /// The regime survives an outage, but verdicts from before it do not count and COMPETE restarts its Cubic
        /// window from the resume rate at the next send pass.
        pub(in crate::stp) fn resume_outage(&mut self, now: u64) {
            self.cubic_epoch_ns = 0;
            self.verdict_pending = false;
            self.high_since_ns = 0;
            self.next_probe_ns = if self.regime == Regime::Compete {
                self.next_probe_ns.max(now + REGIME_CONFIRM_NS)
            } else {
                0
            };
        }
        pub(in crate::stp) fn snapshot(&self, st: &mut ConnectionStats) {
            st.cc_min_rtt_ns = self.min_rtt_ns;
            st.cc_compete = self.regime == Regime::Compete;
            st.cc_drain_probes = self.drain_probes;
            st.cc_regime_switches = self.regime_switches;
        }
    }
    impl ConnectionStateConnected {
        /// Ends startup without a congestion event, at the measured delivery rate. Only backlogged delivery
        /// evidence measures the path: evidence from an idle or application-limited window measures what the
        /// application offered, so without backlogged evidence the anchor is the startup rate reached.
        fn end_startup_at_delivery(&mut self, now: u64) {
            let delivered = if self.delivery_growth.backlogged() {
                self.delivery_growth.ceiling() / self.delivery_allowance().max(1)
            } else {
                u64::MAX
            };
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
        pub(in crate::stp) fn delay_pre_rate(&mut self, now: u64, cc: &CongestionPolicy, max_pps: Option<u64>) {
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
        /// smoothed RTTs) stays above max(B, M + 75 ms), the rate may not exceed the delivered rate, and the rate curve restarts at
        /// that rate each pass, so it does not grow. The flight bound alone only limits the queue while the rate is
        /// at or below the path rate; a rate above it grows the queue until the path collapses (#471, cellular).
        pub(in crate::stp) fn queue_clamp(&mut self, now: u64, rate_upps: u64, cc: &CongestionPolicy, max_pps: Option<u64>) -> u64 {
            let d = &self.delay;
            let standing = d.qwin_prev_min_ns.min(d.qwin_min_ns);
            let active = d.regime == Regime::Solo
                && d.probe == Probe::Idle
                && !self.startup_active()
                && !self.is_app_limited
                && self.outage.since_ns.is_none()
                && d.min_rtt_ns != 0
                && d.qwin_prev_min_ns != 0
                && standing > clamp_threshold_ns(d.min_rtt_ns);
            let delivered = self.delivery_growth.ceiling() / self.delivery_allowance().max(1);
            if active != self.delay.queue_clamped {
                println!(
                    "queue clamp {}  standing rtt {:.1} ms  bound {:.1} ms  rate {} pps  delivered {} pps",
                    if active { "ON" } else { "off" },
                    standing as f64 / 1e6,
                    clamp_threshold_ns(d.min_rtt_ns) as f64 / 1e6,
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
        pub(in crate::stp) fn compete_rate(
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
        pub(in crate::stp) fn compete_event(&mut self, now: u64) -> Option<u64> {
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
        pub(in crate::stp) fn delay_quiets_risk(&self, now: u64) -> bool {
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
        pub(in crate::stp) fn allowed_flight(&mut self, now: u64, rate_upps: u64) -> u64 {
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
                // Only a backlogged sender builds a queue: the time over B counts while data waits to be sent.
                if !over || outage || d.probe != Probe::Idle || self.is_app_limited {
                    d.over_since_ns = 0;
                } else if d.over_since_ns == 0 {
                    d.over_since_ns = now;
                }
                // The queue this sender builds is deeper than the bound tolerates: the path rate is reached. The
                // rate it is reached at is the backlogged delivery rate; until a backlogged delivery window has
                // closed there is none to anchor on, and startup continues.
                let sustained = d.over_since_ns != 0
                    && now.saturating_sub(d.over_since_ns)
                        >= (bound * 100_000).max(STARTUP_EXIT_MIN_NS);
                if sustained && self.startup_active() && !outage && self.delivery_growth.backlogged() {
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

    #[cfg(test)]
    mod switch_tests {
        use super::*;
        const MS: u64 = 1_000_000;
        const NOW: u64 = 10_000 * MS;
        fn busy(regime: Regime) -> DelayResponse {
            DelayResponse {
                regime, busy: true, busy_frac: 1.0, min_rtt_ns: 25 * MS,
                fresh_ns: NOW, interval_ns: PROBE_INTERVAL_MIN_NS,
                ..Default::default()
            }
        }
        #[test]
        fn falling_rtt_is_a_hint_not_a_vote() {
            let mut d = busy(Regime::Compete);
            d.next_probe_ns = NOW + PROBE_INTERVAL_MIN_NS;
            assert!(!d.probe_due(NOW, 30 * MS, 0, true));
            assert!(!d.probe_due(NOW + 200 * MS, 120 * MS, 0, true));
            assert!(!d.probe_due(NOW + 300 * MS, 30 * MS, 0, true));
            assert!(d.probe_due(NOW + 550 * MS, 30 * MS, 0, true));
            assert!(!d.verdict_pending);
            assert_eq!(d.regime, Regime::Compete);
            d.busy = false;
            assert!(!d.probe_due(NOW + 600 * MS, 30 * MS, 0, true));
            d.busy = true;
            assert!(!d.probe_due(NOW + 900 * MS, 30 * MS, 0, true));
        }
        #[test]
        fn stale_verdict_cannot_confirm_a_later_burst() {
            for (from, to, sample) in [(Regime::Solo, Regime::Compete, 300 * MS),
                                       (Regime::Compete, Regime::Solo, 25 * MS)] {
                let mut d = busy(from);
                d.probe_post_ns = sample;
                d.finish_probe(NOW, true);
                assert!(d.verdict_pending);
                d.busy_frac = 0.0;
                d.probe_pass(NOW + 2000 * MS, sample, 0, true, false, 0, 4);
                assert_eq!(d.probe, Probe::Idle);
                d.busy_frac = 1.0;
                for (offset, expected) in [(5000, from), (6500, to)] {
                    let now = NOW + offset * MS;
                    d.probe_pass(now, sample, 0, true, false, 0, 4);
                    assert_eq!(d.probe, Probe::Draining);
                    d.probe_post_ns = sample;
                    d.finish_probe(now + 100 * MS, true);
                    assert_eq!(d.regime, expected);
                }
            }
        }
    }

    /// Startup's delay exit and its anchor need backlogged delivery evidence (PROTOCOL.md, "Startup"; the pq34
    /// stall: an idle echo server saw its few RTT samples inflated by the other direction's queue, ended startup
    /// at 1.25 x the delivery of its idle windows, 4 pps, and then echoed 34 MB at that rate).
    #[cfg(test)]
    mod startup_exit_tests {
        use super::*;
        const MS: u64 = 1_000_000;
        const T0: u64 = 5_000 * MS;
        /// A PQ connection in startup with M = 20 ms.
        fn connected() -> ConnectionStateConnected {
            let ConnectionState::Connected(mut s) =
                new_connected_with_startup(None, None, None, CONNECT_MAGIC1_PQ3, 0, T0)
            else {
                unreachable!()
            };
            s.startup_sample(20 * MS, T0);
            s.delay.sample(20 * MS, T0, true);
            s.RTT_mean = 200;
            s
        }
        /// One closed delivery window ending at `now`: `packets` acknowledged over `span`, marked limited or not
        /// as the ACK handler marks it.
        fn window(s: &mut ConnectionStateConnected, now: u64, packets: u64, limited: bool) {
            s.risk_window_limited = limited;
            let rtt = s.RTT_mean as u64 * 100_000;
            let allowance = s.delivery_allowance();
            let closed = s.delivery_growth.acknowledged_samples(now, (packets, rtt), (packets, rtt), rtt, 1, allowance);
            assert!(closed.is_some(), "the window closes");
            let limited = std::mem::take(&mut s.risk_window_limited);
            s.delivery_growth.backlogged = !limited;
        }
        /// Send passes every 5 ms over `ms` with the smoothed RTT at `rtt_100us`.
        fn passes(s: &mut ConnectionStateConnected, from: u64, ms: u64, rtt_100us: u16) -> u64 {
            s.RTT_mean = rtt_100us;
            let mut t = from;
            while t < from + ms * MS {
                s.allowed_flight(t, 1_000_000_000);
                t += 5 * MS;
            }
            t
        }
        #[test]
        fn mtu_probe_does_not_reprice_compete_flight() {
            let mut s = connected();
            s.cc_startup_done = true;
            s.delay.regime = Regime::Compete;
            s.current_tu = 1472;
            s.RTT_mean = 4000; // 400 ms: 40 slots at 100 pps
            let mut buf = SendQueues::new(2, (1_000_000, 64 << 20, 64 << 20));
            commit_connected_send(&mut s, &mut buf, ConnectedSendKind::Data, T0, 1472, &[], 0);
            assert_eq!(s.allowed_flight(T0, RATE_FLOOR_UPPS), 40);
            let sent = T0 + 600 * MS;
            assert!(s.prepare_upward_probe(sent));
            assert_eq!(s.tu_probe_size, 2048);
            let debt = s.startup.pacing.debt;
            commit_connected_send(&mut s, &mut buf, ConnectedSendKind::MtuProbe, sent, 2048, &[], 0);
            assert_eq!(s.startup.pacing.debt - debt, network_charge(2048) * 1_000_000);
            assert_eq!(s.packets_in_flight, 1);
            let pending = s.allowed_flight(sent, RATE_FLOOR_UPPS);
            let now = sent + 1_000 * MS;
            s.finish_upward_probe(false, sent, now);
            commit_connected_send(&mut s, &mut buf, ConnectedSendKind::Data, now, 1472, &[], 0);
            let expired = s.allowed_flight(now, RATE_FLOOR_UPPS);
            assert_eq!((pending, expired), (40, 40));
            // A larger retained DATA packet, unlike a probe, still counts.
            commit_connected_send(&mut s, &mut buf, ConnectedSendKind::Data, now + MS, 2048, &[], 0);
            assert_eq!(s.allowed_flight(now + MS, RATE_FLOOR_UPPS), 29);
        }
        #[test]
        fn idle_sender_keeps_startup_through_inflated_rtt() {
            let mut s = connected();
            // The echo server during the client's upload: app-limited, one packet acknowledged per 100 ms.
            s.is_app_limited = true;
            let mut t = T0;
            for _ in 0..5 {
                t += 100 * MS;
                window(&mut s, t, 1, true);
            }
            assert!(s.delivery_growth.ceiling() < 100 * 1_000_000, "idle evidence is tiny");
            // Its few samples stand at 65 ms, above B = 55 ms, for 400 ms with nothing in flight.
            s.packets_in_flight = 0;
            passes(&mut s, t, 400, 650);
            assert!(s.startup_active(), "an idle sender's RTT is not its own queue");
        }
        #[test]
        fn backlogged_exit_waits_for_backlogged_evidence() {
            let mut s = connected();
            s.is_app_limited = true;
            let mut t = T0 + 100 * MS;
            window(&mut s, t, 1, true);
            // The echo starts; the RTT is still inflated and the next window is not closed yet.
            s.is_app_limited = false;
            s.packets_in_flight = 50;
            t = passes(&mut s, t, 300, 650);
            assert!(s.startup_active(), "no backlogged evidence: no exit");
            // A backlogged window delivers 2000 packets in 100 ms.
            window(&mut s, t, 2000, false);
            passes(&mut s, t, 10, 650);
            assert!(!s.startup_active(), "sustained over B with backlogged evidence ends startup");
            let anchor = s.congestion_event_rate_upps / 1_000_000;
            assert!(anchor >= 1_000, "anchored on the backlogged delivery, not idle evidence: {anchor} pps");
        }
        #[test]
        fn delay_exit_anchors_on_backlogged_delivery() {
            let mut s = connected();
            s.is_app_limited = false;
            s.packets_in_flight = 50;
            let t = T0 + 100 * MS;
            window(&mut s, t, 300, false);
            let delivered = s.delivery_growth.ceiling() / 4;
            let startup = s.startup_rate(None);
            passes(&mut s, t, 150, 650);
            assert!(!s.startup_active());
            let expect = local_rate_limit((delivered * STARTUP_EXIT_ANCHOR_PCT / 100).min(startup), s.startup.max_pps);
            assert_eq!(s.congestion_event_rate_upps, expect.max(1));
        }
        #[test]
        fn exit_without_backlogged_evidence_keeps_the_startup_rate() {
            let mut s = connected();
            s.is_app_limited = true;
            window(&mut s, T0 + 100 * MS, 1, true);
            let startup = s.startup_rate(None);
            s.end_startup_at_delivery(T0 + 100 * MS);
            assert_eq!(s.congestion_event_rate_upps, local_rate_limit(startup, s.startup.max_pps).max(1));
        }
    }
}
pub(super) mod regrowth {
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
        pub(in crate::stp) class: EventClass,
    }

    impl Regrowth {
        /// An accepted loss event.
        pub(in crate::stp) fn loss_event(&mut self) {
            self.class = EventClass::Loss;
        }
        /// A CE event.
        pub(in crate::stp) fn ce_event(&mut self) {
            self.class = EventClass::Marked;
        }
    }
}
pub(super) mod loss_undo {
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
    use crate::stp::*;

    /// How long after a loss event it can be undone, in RTTs at the event.
    const LOSS_UNDO_RTTS: u64 = 4;

    #[derive(Debug, Default)]
    pub(in crate::stp) struct LossUndo {
        /// The first and the latest loss signal counted in the current loss window.
        first_signal_seq: u64,
        last_signal_seq: u64,
        /// The last loss event, while it can be undone.
        pub(in crate::stp) event: Option<UndoableEvent>,
    }

    /// A loss event and the rate state from before it.
    #[derive(Debug)]
    pub(in crate::stp) struct UndoableEvent {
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
        pub(in crate::stp) fn loss_undo_signal(&mut self, seq: u64) {
            if self.loss_count_in_window <= 1 {
                self.loss_undo.first_signal_seq = seq;
            }
            self.loss_undo.last_signal_seq = seq;
        }
        /// Before a loss event changes the rate state: what undoing it puts back. None for the event that ends
        /// startup, which has no curve to go back to.
        pub(in crate::stp) fn loss_undo_event(&self, now: u64, cc: &CongestionPolicy) -> Option<UndoableEvent> {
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
                k_ns: curve_k_ns(cc, self.RTT_mean),
                class: self.regrowth.class,
                guard_ns: self.guard_time_ns(),
                delay: self.delay.loss_state(),
            })
        }
        /// After the acknowledgements of an ACK are taken: undoes the last loss event if they show it spurious.
        pub(in crate::stp) fn loss_undo_check(&mut self, now: u64, cc: &CongestionPolicy) -> bool {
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
            let k_ns = curve_k_ns(cc, self.RTT_mean);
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
}
pub(super) mod ack_capacity {
    //! The sender's recent capacity: the rate at which its data was acknowledged (PROTOCOL.md, "Congestion control").
    //!
    //! A loss event anchors the rate curve at the rate the sender was sending at. Into a deep queue that rate
    //! can stand above what the path delivers to this sender for as long as the queue takes to fill, so the
    //! anchor follows the send rate and not the capacity. Against a competing flow the sender then regrows to
    //! a rate that starves it: against TCP on a 20 Mbit/s link with a 200 ms queue it held about 95% of the
    //! link. With the anchor of a loss event capped at the rate acknowledgements actually arrived at, about 80%.
    use crate::stp::*;

    /// Acknowledged packets are counted over buckets of at least this much data-active time ...
    const BUCKET_NS: u64 = 1_000_000_000;
    /// ... and the capacity is the highest rate among this many of the last buckets. A sender that slowed down
    /// for a few seconds, application-limited or after a cut, keeps the capacity it showed before.
    const BUCKETS: usize = 8;
    /// Recent windows kept for the loss anchor cap.
    const RECENT_WINDOWS: usize = 4;

    /// Per-connection record of the rate at which data packets were acknowledged.
    #[derive(Debug, Default)]
    pub(crate) struct AckCapacity {
        /// Rates of the last closed buckets, in micro-packets per second; 0: none.
        rates_upps: [u64; BUCKETS],
        /// Count of closed buckets; the next one goes to this index modulo `BUCKETS`.
        closed: usize,
        /// Data-active time the open bucket has run.
        bucket_active_ns: u64,
        /// Data-active time run in total, the clock of the recent window.
        active_ns: u64,
        /// The recent window: open since the data-active time `recent_start_ns` (at least one feedback interval
        /// long), the packets acknowledged in it, and the rate, end and length of the last closed one.
        recent_open: bool,
        recent_start_ns: u64,
        recent_packets: u64,
        /// The last closed windows, newest first: (rate, end, length).
        recent: [(u64, u64, u64); RECENT_WINDOWS],
        bucket_packets: u64,
        /// Last reading of the bucket clock; 0 before the first ACK, when no bucket is open.
        clock_ns: u64,
        /// The sender was data-active at the last reading, so the clock runs from it.
        running: bool,
    }

    impl AckCapacity {
        /// The bucket clock runs only while the sender is data-active: time it is not belongs to no bucket.
        fn advance(&mut self, now: u64) {
            if self.clock_ns == 0 {
                return;
            }
            if self.running {
                let dt = now.saturating_sub(self.clock_ns);
                self.bucket_active_ns += dt;
                self.active_ns += dt;
            }
            self.clock_ns = self.clock_ns.max(now);
        }
        /// The sender is (`active`) or is not data-active from `now` on: DATA waiting or in flight.
        pub(in crate::stp) fn data_active(&mut self, now: u64, active: bool) {
            self.advance(now);
            // On resuming, the next recent window opens at the next ACK: a window spanning the first RTT
            // after a pause, when no ACK can arrive, would understate the rate.
            if active && !self.running {
                self.recent_open = false;
            }
            self.running = active;
        }
        /// Data-active time run in total at `now`.
        fn active_at(&self, now: u64) -> u64 {
            match self.running && self.clock_ns != 0 {
                true => self.active_ns + now.saturating_sub(self.clock_ns),
                false => self.active_ns,
            }
        }
        /// An ACK at `now` newly acknowledged `packets` data packets. A bucket closes at the first ACK by which
        /// it has run `BUCKET_NS` of data-active time and takes the rate over that time, so idle time between
        /// bursts does not lower it.
        pub(in crate::stp) fn acknowledged(&mut self, now: u64, packets: u64) {
            if self.clock_ns == 0 {
                self.clock_ns = now.max(1);
            }
            self.advance(now);
            self.bucket_packets += packets;
            let span = self.bucket_active_ns;
            if span >= BUCKET_NS {
                self.rates_upps[self.closed % BUCKETS] =
                    rate_mul_div(self.bucket_packets, 1_000_000_000_000_000, span);
                self.closed = self.closed.wrapping_add(1);
                self.bucket_packets = 0;
                self.bucket_active_ns = 0;
            }
        }
        /// The same ACK as seen by the recent window: the rate packets were acknowledged at over the last
        /// feedback interval (smoothed RTT + the peer's maximum ACK delay) of data-active time. A window starts at
        /// an ACK and counts the packets of the ACKs after it, so it holds only packets delivered within its span.
        /// Call after `acknowledged` for the same ACK.
        pub(in crate::stp) fn recent_acknowledged(&mut self, now: u64, packets: u64, rtt_ns: u64) {
            let now = self.active_at(now);
            if !self.recent_open {
                self.recent_open = true;
                self.recent_start_ns = now;
                self.recent_packets = 0;
                return;
            }
            self.recent_packets += packets;
            let span = now.saturating_sub(self.recent_start_ns);
            let window = rtt_ns.saturating_add(crate::ship::ACK.max_delay_us as u64 * 1000).max(1);
            if span >= window {
                self.recent.rotate_right(1);
                self.recent[0] = (rate_mul_div(self.recent_packets, 1_000_000_000_000_000, span), now, span);
                self.recent_start_ns = now;
                self.recent_packets = 0;
            }
        }
        /// The cap on a loss event's anchor at `now`: the highest closed bucket, or the highest rate of the last
        /// `RECENT_WINDOWS` recent windows that closed within `RECENT_WINDOWS + 2` of their lengths of data-active
        /// time, if that is higher. The buckets alone miss a sender that ramped up within the open bucket after
        /// closing one while application-limited (startup after a slow warmup): its anchor would be capped at the
        /// warmup rate, a few percent of the path. Several windows keep a burst of losses in the last one from
        /// understating the delivered rate, and keep the windows from before a pause valid until the first ones
        /// after it close.
        pub(in crate::stp) fn loss_cap_upps(&self, now: u64) -> Option<u64> {
            let now = self.active_at(now);
            let recent = self
                .recent
                .iter()
                .filter(|&&(rate, end, len)| {
                    rate != 0 && now.saturating_sub(end) <= len.saturating_mul(RECENT_WINDOWS as u64 + 2)
                })
                .map(|&(rate, _, _)| rate)
                .max();
            match (self.capacity_upps(), recent) {
                (Some(c), Some(r)) => Some(c.max(r)),
                (c, r) => c.or(r),
            }
        }
        /// The highest rate of the last buckets, in micro-packets per second. None before any was measured.
        pub(in crate::stp) fn capacity_upps(&self) -> Option<u64> {
            self.rates_upps.iter().copied().max().filter(|&rate| rate != 0)
        }
        /// The packet size changed: rates are in packets of the current size.
        pub(in crate::stp) fn rescale(&mut self, old_charge: u64, charge: u64) {
            for rate in &mut self.rates_upps {
                *rate = rate_mul_div(*rate, old_charge, charge);
            }
            self.bucket_packets = rate_mul_div(self.bucket_packets, old_charge, charge);
            for w in self.recent.iter_mut() {
                w.0 = rate_mul_div(w.0, old_charge, charge);
            }
            self.recent_packets = rate_mul_div(self.recent_packets, old_charge, charge);
        }
    }
}
pub(super) mod local_service {
    //! Scheduling evidence from forfeited eligible pacing time. Never changes pacing.
    use crate::stp::*;
    /// A pass is late only beyond the wake slack the pacer keeps credit for (which
    /// also covers the active-retry poll).
    pub(in crate::stp) const SERVICE_LATE_GRACE_NS: u64 = crate::startup::PACE_WAKE_SLACK_NS;
    const _: () = assert!(SERVICE_LATE_GRACE_NS >= ACTIVE_RETRY_NS);
    pub const LOCAL_SERVICE_LATE_CALL: u64 = 4;
    pub const LOCAL_SERVICE_WORK: u64 = 1;
    #[derive(Debug, Default)]
    pub(in crate::stp) struct LocalService {
        due_ns: Option<u64>,
        observed_ns: u64,
        call: u64,
        accounted_ns: u64,
        // Cumulative local-only curve slides, not the physical loss-evidence clock.
        shift_ns: u64,
    }
    impl ConnectionStateConnected {
        pub(in crate::stp) fn reset_local_guard(&mut self, now: u64) {
            self.loss_guard_ns = now;
            // The rate state restarts here: a loss event before it can no longer be undone.
            self.loss_undo.event = None;
            self.local_service.shift_ns = 0;
            self.local_service.due_ns = None;
            self.local_service.accounted_ns = 0;
        }
        /// A network outage is not local service: retire the cached plan (keep shift).
        pub(in crate::stp) fn retire_local_plan(&mut self) {
            self.local_service.due_ns = None;
            self.local_service.accounted_ns = 0;
        }
        pub(in crate::stp) fn guard_time_ns(&self) -> u64 {
            self.loss_guard_ns
        }
        pub(in crate::stp) fn anchor_paused(&mut self, now: u64) {
            if self.is_app_limited {
                self.congestion_event_time_ns = now.saturating_sub(self.app_limit_time_offset);
            }
        }
        /// Time held by the pump-wide outgoing cap is not curve time. A hold covers
        /// the whole interval since `held_ns`, so what local service already slid
        /// inside it is not excluded a second time.
        pub(in crate::stp) fn out_hold_pause(&mut self, now: u64) {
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
        pub(in crate::stp) fn out_hold_set(&mut self, held: bool, want_upps: u64, now: u64) {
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
        // created only with application backlog, so the cap is the backlogged one.
        let s = &state.startup;
        let rate = state.stats.cc_rate_upps;
        if rate == 0 { return 0; }
        let charge = network_charge(state.current_tu);
        let elapsed = now.saturating_sub(s.pacing.last_ns);
        let earned = rate_mul_div(rate.saturating_mul(charge), elapsed, 1_000_000_000);
        let payment = s.pacing.debt.min(earned / 2);
        let raw = s.pacing.credit.saturating_add(earned - payment);
        let cap = crate::startup::BytePacing::cap(rate, state.current_tu, state.pace_quantum_ns());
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
    pub(in crate::stp) fn local_service_has_work(has_data: bool, attempted_fill: bool, payload: usize) -> bool {
        has_data && (!attempted_fill || payload > 0)
    }
    /// Only the selected ordinary TX peer creates obligations, after all flight,
    /// sequence-room, output and backlog gates. A grant that a real deadline
    /// interrupted stays as byte-pacer credit, whose cap overflow `clipped_ns`
    /// previews; it is not a separate obligation.
    pub(in crate::stp) fn local_service_obligation(state: &mut ConnectionStateConnected, now: u64,
        call: u64, eligible: bool, wait_ns: u64) {
        state.local_service.call = call;
        state.local_service.observed_ns = now;
        state.local_service.accounted_ns = 0;
        state.local_service.due_ns = eligible.then(|| now.saturating_add(wait_ns));
    }
    /// Before ACK growth/RTT admission or selected TX: exclude only demonstrated
    /// forfeiture, bounded by the unserviced interval. No lost-time catch-up jump,
    /// and no new pacing policy. Observations with no forfeiture are exact no-ops.
    pub(in crate::stp) fn service_connection(state: &mut ConnectionStateConnected, now: u64,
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
}
pub(super) mod rate_cap {
    //! Optional local packet-rate caps: outgoing/incoming, per connection and for
    //! the whole pump. Local policy, not a wire parameter.
    //!
    //! Outgoing caps bound the congestion controller's DATA pacing rate. Incoming
    //! caps cannot stop a peer; over-cap data packets are counted as CE (like a
    //! full application receive ring) so the peer's congestion control backs off.

    /// Packets per second; `None` is unlimited (the default). A cap bounds ordinary
    /// DATA pacing in that direction. ACK, handshake, keepalive, probe and other
    /// control traffic is never counted, delayed or marked, so `Some(0)` stops
    /// application data without breaking the association. Byte rate is at most
    /// pps x datagram size (the current TU, 175..=9216 bytes, plus IP/UDP headers).
    ///
    /// Independent of these caps, and always on (there is no option to turn it off):
    /// while two or more of a pump's connections send data at once, the pump runs one
    /// pool window over them so that together they keep the shared uplink queue short,
    /// like one connection would (`pool_window`, PROTOCOL.md "Pool window"). A
    /// connection that sends alone is not affected.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct RateLimits {
        /// Each connection's send rate. Combined with the constructors' `max_pps`
        /// argument by taking the lower one.
        pub out_per_connection: Option<u64>,
        /// Sum of all connections' send rates: an equal share for every connection
        /// with data waiting; what a connection does not use goes to the others.
        pub out_total: Option<u64>,
        /// Each connection's receive rate. Advisory: excess data packets are
        /// delivered but reported to the peer as congestion (CE).
        pub in_per_connection: Option<u64>,
        /// Sum of all connections' receive rates; advisory in the same way.
        pub in_total: Option<u64>,
    }
    impl RateLimits {
        pub(crate) fn out_per_connection_with(&self, max_pps: Option<u64>) -> Option<u64> {
            match (self.out_per_connection, max_pps) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        }
    }

    const TOKEN: u64 = 1_000_000_000; // one packet, in packet-nanoseconds per second
    const OUT_WINDOW_NS: u64 = 100_000_000;

    /// Receive-side meter. Credit refills at `pps` up to `max(pps / 10, 4)` packets
    /// (100 ms of the cap, at least the sender's four-packet minimum credit cap; its
    /// backlogged burst, a pacing batch plus wake slack, is about 2 ms of rate): the
    /// cap is on the average over that time, so a sender or receiver that stalls
    /// for tens of milliseconds and then catches up is not marked below the cap.
    /// A shorter credit caps the instantaneous rate instead and holds such a peer
    /// at its duty cycle times the cap. Every packet takes one credit,
    /// if necessary as debt up to `max(pps / 10, 8)` packets (100 ms), and a packet
    /// that arrives without a whole credit is over the cap. The debt makes the
    /// signal a level, like a full receive ring: marking continues until the peer
    /// has been below the cap long enough to repay it, so its average converges on
    /// the cap. Marking only the excess packets would settle the peer above the cap
    /// by however many marks per second its congestion control absorbs. The debt is
    /// bounded so an overload is forgiven after a fixed time below the cap. A zero
    /// cap earns nothing: every packet is over it.
    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct ReceiveCap {
        /// Debt allowance plus credit: the packet is within the cap while a whole
        /// packet remains above the debt allowance.
        level: u64,
        last_ns: u64,
        started: bool,
    }
    impl ReceiveCap {
        /// Accounts one received packet; false when it is over `pps`.
        pub fn admit(&mut self, pps: u64, now: u64) -> bool {
            let pps = pps.min(1_000_000_000); // far above any reachable rate; no overflow below
            let (credit, debt) = match pps {
                0 => (0, TOKEN),
                _ => ((pps / 10).max(4) * TOKEN, (pps / 10).max(8) * TOKEN),
            };
            if !self.started {
                (self.started, self.level, self.last_ns) = (true, debt + credit, now);
            }
            let earned = pps.saturating_mul(now.saturating_sub(self.last_ns));
            self.last_ns = self.last_ns.max(now);
            self.level = self.level.saturating_add(earned).min(debt + credit);
            let within = self.level >= debt + TOKEN;
            self.level = self.level.saturating_sub(TOKEN);
            within
        }
    }

    /// One connection's part in the pump-wide outgoing cap.
    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct OutShare {
        /// Data was waiting and the shared level, not congestion control, set the
        /// rate at the last service: the curve and startup clocks are paused.
        pub held: bool,
        pub held_ns: u64,
        /// Local-service curve slide already applied at `held_ns`.
        pub local_shift_ns: u64,
        /// With data waiting: the rate congestion control and `max_pps` would allow
        /// without the shared level. Zero with nothing waiting.
        pub want_upps: u64,
        mark: u64,
        used_upps: [u64; 2],
    }
    impl OutShare {
        /// The cap appeared: usage is counted from `sequence`, with none known yet.
        fn start(&mut self, sequence: u64) {
            self.mark = sequence;
            self.used_upps = [0; 2];
        }
        /// Closes a usage window: `sequence` counts this connection's sent packets.
        fn roll(&mut self, sequence: u64, elapsed_ns: u64) {
            let sent = sequence.saturating_sub(self.mark);
            self.mark = sequence;
            let rate = (sent as u128 * 1_000_000_000_000_000 / elapsed_ns.max(1) as u128)
                .min(u64::MAX as u128) as u64;
            self.used_upps = [rate, self.used_upps[0]];
        }
        /// What the connection may send without the level, if it has data waiting,
        /// and at least what it recently sent (the larger of the last two windows).
        fn demand(&self) -> u64 {
            self.want_upps.max(self.used_upps[0]).max(self.used_upps[1])
        }
    }

    /// Pump-wide outgoing cap: one level (micro-packets/s) that bounds every
    /// connection's rate, chosen so the connections together stay within the total.
    #[derive(Debug)]
    pub(crate) struct OutTotal {
        pub level_upps: u64,
        next_ns: u64,
        /// Start of the open usage window; zero while there is no cap.
        window_ns: u64,
        /// A usage window has closed since the cap appeared.
        measured: bool,
        demands: Vec<u64>,
    }
    impl Default for OutTotal {
        fn default() -> Self {
            Self {
                level_upps: u64::MAX,
                next_ns: 0,
                window_ns: 0,
                measured: false,
                demands: Vec::new(),
            }
        }
    }
    impl OutTotal {
        /// Recomputes the level at most every 10 ms from each connection's
        /// `(share, sent packet count, in outage)`; usage windows close every
        /// 100 ms. A connection in an outage sends no DATA: it claims nothing.
        pub fn update<'a>(
            &mut self,
            total_pps: Option<u64>,
            now: u64,
            connections: impl Iterator<Item = (&'a mut OutShare, u64, bool)>,
        ) {
            let Some(total) = total_pps else {
                if self.window_ns != 0 {
                    *self = Self::default();
                }
                return;
            };
            if now < self.next_ns {
                return;
            }
            self.next_ns = now.saturating_add(OUT_WINDOW_NS / 10);
            let first = self.window_ns == 0;
            let elapsed = now.saturating_sub(self.window_ns);
            let roll = !first && elapsed >= OUT_WINDOW_NS;
            if first || roll {
                self.window_ns = now.max(1);
                self.measured = roll;
            }
            self.demands.clear();
            for (share, sequence, outage) in connections {
                if first {
                    share.start(sequence);
                } else if roll {
                    share.roll(sequence, elapsed);
                }
                if outage {
                    (share.held, share.want_upps) = (false, 0);
                } else {
                    self.demands.push(share.demand());
                }
            }
            let total = total.saturating_mul(1_000_000);
            self.level_upps = if self.measured {
                fair_level(total, &mut self.demands)
            } else {
                // No usage is known in the first window: an equal split is the
                // only level that cannot exceed the total.
                (total / (self.demands.len() as u64).max(1)).max(1)
            };
        }
    }

    /// The pump-wide send gate of the pool window (`crate::stp::pool_window`). While the
    /// pump is pooled the window grants the pool a byte budget each service pass; a gated
    /// (data-class) datagram -- DATA, repair, keep-alive, TU or recovery probe -- may leave
    /// only while that budget is positive, and is charged its wire size when it leaves.
    /// ACK-only datagrams are never gated or charged.
    #[derive(Debug, Default)]
    pub(crate) struct PoolGate {
        /// Bytes the pool may still send in this pass; `None` while not pooled (no gate).
        pub budget: Option<i64>,
        /// Service passes in which a connection had a gated datagram ready and the gate
        /// refused it, cumulative (the window reads it as evidence of demand).
        pub refusals: u64,
        /// Connections that had gated DATA waiting when served, in the last complete
        /// service pass and in the current one.
        pub waiting_last: u32,
        pub waiting_now: u32,
    }
    impl PoolGate {
        /// A new service pass starts with `waiting_at_start` connections that
        /// have DATA waiting; the count of the pass that ended is kept too.
        pub fn pass_start(&mut self, waiting_at_start: u32) {
            self.waiting_last = self.waiting_now.max(waiting_at_start);
            self.waiting_now = 0;
        }
        /// A connection served in this pass has gated DATA waiting.
        pub fn note_waiting(&mut self) {
            self.waiting_now = self.waiting_now.saturating_add(1);
        }
        /// Connections with DATA waiting at the gate now (the larger of the last
        /// complete pass and the current one, so a pass in progress counts).
        pub fn waiting(&self) -> u32 {
            self.waiting_last.max(self.waiting_now)
        }
        /// The FEC and risk planning hint of one connection: `total` divided among the
        /// connections with DATA waiting (itself counted).
        pub fn share(&self, total: u64, self_waiting: bool) -> u64 {
            let n = self.waiting() as u64;
            let n = if self_waiting { n.max(1) } else { n + 1 };
            (total / n).max(1)
        }
        /// A connection's deferrable datagram (an MTU probe) should give way:
        /// another connection has DATA waiting at the gate.
        pub fn others_waiting(&self, self_waiting: bool) -> bool {
            self.waiting() > u32::from(self_waiting)
        }
        /// A gated packet may leave now.
        pub fn ready(&self) -> bool {
            self.budget.is_none_or(|b| b > 0)
        }
        /// Takes one packet of `bytes` on the wire if one may leave now.
        pub fn admit(&mut self, bytes: u64) -> bool {
            if !self.ready() {
                return false;
            }
            if let Some(b) = self.budget.as_mut() {
                *b -= bytes as i64;
            }
            true
        }
    }

    /// One connection's turn at the gate in a service pass, before a data-class
    /// datagram is built. Not `gated`: always yes. A connection takes at most one
    /// gated packet per pass (`took`), so waiting connections are served
    /// round-robin. Sets `refused` when the gate itself said no.
    pub(crate) fn gate_ready(gate: &PoolGate, gated: bool, took: bool, refused: &mut bool) -> bool {
        if !gated {
            return true;
        }
        if took {
            return false;
        }
        if gate.ready() {
            true
        } else {
            *refused = true;
            false
        }
    }

    /// Takes the packet `gate_ready` allowed, once it has been sent.
    pub(crate) fn gate_take(gate: &mut PoolGate, gated: bool, bytes: u64, took: &mut bool) {
        if !gated {
            return;
        }
        gate.admit(bytes);
        *took = true;
    }

    /// An MTU probe (recovery or upward TU) gives its gate turn to other
    /// connections' waiting DATA for at most this long past its due time.
    pub(crate) const POOL_PROBE_DEFER_NS: u64 = 250_000_000;

    /// One connection's place at the pump-wide send gate.
    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) struct GateHold {
        /// The gate refused this connection in its last service.
        pub refused: bool,
        /// A due probe gave one gate turn to this connection's data; the next
        /// turn is the probe's.
        pub probe_yielded: bool,
        /// A due probe deferred to data in the current service.
        pub probe_deferred: bool,
        /// While gated: the FEC and risk planning hint (`PoolGate::share`).
        pub plan_upps: Option<u64>,
    }
    impl GateHold {
        /// While gated, a due MTU recovery probe (due at `due`) gives way to
        /// DATA: to the connection's own waiting data once (data first, and the
        /// probe goes at the following turn even if data keeps coming), and to
        /// other connections' waiting data until `POOL_PROBE_DEFER_NS` past `due`.
        pub fn probe_defers(&mut self, gated: bool, data_waiting: bool, others_waiting: bool, now: u64, due: u64) -> bool {
            if !gated {
                return false;
            }
            let own = data_waiting && !self.probe_yielded;
            self.probe_deferred |= own;
            own || (others_waiting && now < due.saturating_add(POOL_PROBE_DEFER_NS))
        }
        /// While gated and with DATA waiting (its own or another connection's), an
        /// upward TU probe due at `due` gives way until `POOL_PROBE_DEFER_NS`
        /// past it. The caller checks the gate and the waiting data.
        pub fn tu_probe_defers(due: Option<u64>, now: u64) -> bool {
            due.is_some_and(|due| now < due.saturating_add(POOL_PROBE_DEFER_NS))
        }
        /// Records the outcome of one service: `refused` when a data-class
        /// datagram was ready and the gate said no (counted in `refusals`).
        pub fn service(&mut self, refused: bool, refusals: &mut u64) {
            self.refused = refused;
            self.probe_deferred = false;
            if refused {
                *refusals += 1;
            }
        }
    }

    /// Max-min fair level: the largest rate L with `sum(min(demand, L)) <= total`.
    /// Demands below their equal share are met in full and the remainder is split
    /// among the rest; if every demand is met, L is what the largest could still
    /// take. At least one micro-packet/s, like the per-connection cap.
    pub(crate) fn fair_level(total_upps: u64, demands: &mut [u64]) -> u64 {
        demands.sort_unstable();
        let mut left = total_upps;
        for (i, demand) in demands.iter().enumerate() {
            let claimants = (demands.len() - i) as u64;
            let fair = left / claimants;
            if *demand >= fair || claimants == 1 {
                return fair.max(1);
            }
            left -= demand;
        }
        left.max(1)
    }

    #[cfg(test)]
    mod pool_gate_tests {
        use super::*;
        const S: u64 = 1_000_000_000;

        #[test]
        fn budget_admits_while_positive() {
            let mut g = PoolGate::default();
            // Not pooled: no budget, no gate.
            assert!(g.ready());
            g.budget = Some(3000);
            assert!(g.admit(1500));
            assert!(g.admit(1500));
            // At zero the gate refuses; a packet that overdraws is still the last one.
            assert!(!g.ready());
            assert!(!g.admit(1500));
            g.budget = Some(1);
            assert!(g.admit(1500));
            assert_eq!(g.budget, Some(-1499));
            assert!(!g.ready());
        }

        #[test]
        fn waiting_count_and_share() {
            let mut g = PoolGate::default();
            for _ in 0..40 {
                g.note_waiting();
            }
            // A pass in progress counts: 40 waiting, this one among them.
            assert_eq!(g.share(300, true), 7);
            // One that is not waiting would be the 41st.
            assert_eq!(g.share(300, false), 7);
            assert!(g.others_waiting(true));
            g.pass_start(0);
            assert_eq!(g.waiting(), 40);
            g.note_waiting();
            g.pass_start(0);
            // Only one waited in the last pass: alone, it gets everything.
            assert_eq!(g.waiting(), 1);
            assert_eq!(g.share(300, true), 300);
            assert!(!g.others_waiting(true));
            assert!(g.others_waiting(false));
            g.pass_start(0);
            assert_eq!(g.waiting(), 0);
            // Never below one.
            for _ in 0..1000 {
                g.note_waiting();
            }
            assert_eq!(g.share(300, true), 1);
        }

        #[test]
        fn one_gated_packet_per_connection_per_pass() {
            let mut g = PoolGate { budget: Some(100_000), ..Default::default() };
            let mut hold = GateHold::default();
            let (mut took, mut refused) = (false, false);
            assert!(gate_ready(&g, true, took, &mut refused));
            gate_take(&mut g, true, 1500, &mut took);
            assert_eq!(g.budget, Some(98_500));
            // The gate has budget left, but this connection had its turn.
            assert!(g.ready());
            assert!(!gate_ready(&g, true, took, &mut refused));
            assert!(!refused);
            // Not gated: always, and nothing is charged.
            assert!(gate_ready(&g, false, true, &mut refused));
            gate_take(&mut g, false, 1500, &mut took);
            assert_eq!(g.budget, Some(98_500));
            // An exhausted budget refuses, and the service counts it.
            g.budget = Some(0);
            let mut refused = false;
            assert!(!gate_ready(&g, true, false, &mut refused));
            assert!(refused);
            hold.service(refused, &mut g.refusals);
            assert_eq!(g.refusals, 1);
            assert!(hold.refused);
        }

        #[test]
        fn probe_defers_to_data_for_a_bounded_time() {
            let mut hold = GateHold::default();
            // Not gated: never defers.
            assert!(!hold.probe_defers(false, true, true, S, S));
            // Own data first, once.
            assert!(hold.probe_defers(true, true, false, S, S));
            assert!(hold.probe_deferred);
            hold.probe_yielded |= hold.probe_deferred;
            assert!(!hold.probe_defers(true, true, false, S, S));
            // Others' data: until POOL_PROBE_DEFER_NS past the due time.
            assert!(hold.probe_defers(true, false, true, S + POOL_PROBE_DEFER_NS - 1, S));
            assert!(!hold.probe_defers(true, false, true, S + POOL_PROBE_DEFER_NS, S));
            assert!(GateHold::tu_probe_defers(Some(S), S + 1));
            assert!(!GateHold::tu_probe_defers(Some(S), S + POOL_PROBE_DEFER_NS));
            assert!(!GateHold::tu_probe_defers(None, S));
        }
    }
}
pub(crate) mod startup {
    //! RTT-normalized network-byte startup and pacing: the one startup of every
    //! sending direction. Local sender policy, not a wire parameter. The normal
    //! controller and delivery ceilings live in stp.

    /// Default advisory startup hint: 125 MiB/s (131_072_000 network bytes/s),
    /// used when `NetworkThreadOptions::expected_send_bytes_per_second` is `None`.
    /// Overriding it is the only startup option. `Some(0)` is distinct: explicitly
    /// unknown, no shoulder.
    pub const DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND: u64 = 125 * 1024 * 1024;

    pub(crate) fn network_charge(tu: u64) -> u64 {
        tu.saturating_add(48) // IPv6 + UDP; conservatively overcharges IPv4.
    }

    /// Network bytes per R0 installed by the first usable RTT sample: four times the
    /// former 11680-byte seed (80% of ten 1460-byte reference segments).
    pub(crate) const SEED_NETWORK_BYTES_PER_RTT: u64 = 46_720;
    // Only the synthetic seed and growth clock use this floor; keep measured R0.
    const STARTUP_RTT_FLOOR_NS: u64 = 10_000_000;

    pub(crate) fn seed(rtt: u64) -> u64 {
        if rtt == 0 || rtt >= 6_553_500_000 {
            return 0;
        }
        mul_div(SEED_NETWORK_BYTES_PER_RTT, 1_000_000_000_000_000, rtt.max(STARTUP_RTT_FLOOR_NS))
    }

    fn mul_div(a: u64, b: u64, divisor: u64) -> u64 {
        (a as u128 * b as u128 / divisor as u128).min(u64::MAX as u128) as u64
    }

    const STARTUP_GROWTH: f64 = 4.0;

    pub(crate) fn byte_rate(seed: u64, rtt: u64, progress: u64, hint: u64) -> u64 {
        if seed == 0 || rtt == 0 {
            return seed;
        }
        let x = progress as f64 / rtt.max(STARTUP_RTT_FLOOR_NS) as f64;
        let growth = STARTUP_GROWTH.ln();
        // Shoulder width stays coupled to the former 1.5 curve: 8*ln(1.5)/ln(4).
        let width = 8.0 * 1.5f64.ln() / growth;
        let delay = width / 2.0;
        let mut age = x;
        if hint != 0 && hint as f64 > seed as f64 / 1_000_000.0 {
            let start = ((hint as f64 * 1_000_000.0 / seed as f64).ln() / growth - width / 4.0).max(0.0);
            let u = ((x - start) / width).clamp(0.0, 1.0);
            age -= delay * u * u * (3.0 - 2.0 * u);
        }
        (seed as f64 * (growth * age).min(40.0).exp()) as u64
    }

    #[derive(Debug)]
    pub(crate) struct Startup {
        pub hint: u64,
        pub max_pps: Option<u64>,
        pub rtt_ns: u64,
        pub seed_ubps: u64,
        pub progress_ns: u64,
        pub ack_ns: u64,
        pub flight_charge: u64,
        pub pacing: BytePacing,
    }
    impl Startup {
        pub fn new(now: u64, hint: u64, max_pps: Option<u64>) -> Self {
            Self {
                hint,
                max_pps,
                rtt_ns: 0,
                seed_ubps: 0,
                progress_ns: 0,
                ack_ns: now,
                flight_charge: 0,
                pacing: BytePacing {
                    startup_packets: 4,
                    last_ns: now,
                    ..Default::default()
                },
            }
        }
        pub fn rate(&self, progress: u64, tu: u64, bootstrap: u64) -> u64 {
            let raw = if self.seed_ubps == 0 {
                bootstrap
            } else {
                byte_rate(self.seed_ubps, self.rtt_ns, progress, self.hint) / network_charge(tu)
            };
            crate::stp::local_rate_limit(raw, self.max_pps).max(1)
        }
        pub fn delivered(&mut self, now: u64, bytes: u64, tu: u64, bootstrap: u64, paused: bool) {
            if self.rtt_ns == 0 {
                return;
            }
            let elapsed = now.saturating_sub(self.ack_ns);
            self.ack_ns = now;
            if paused || bytes == 0 {
                return;
            }
            let rate = self.rate(self.progress_ns, tu, bootstrap);
            let volume = mul_div(
                bytes,
                1_000_000_000_000_000,
                (rate * network_charge(tu)).max(1),
            );
            self.progress_ns = self
                .progress_ns
                .saturating_add(elapsed.min(self.rtt_ns).min(volume));
        }
    }

    /// Upper bound of the pacing quantum: credit for this much time at the pacing rate is
    /// released as one batch (one pump wake). Tuned by measurement (PACEWAKE).
    pub(crate) const PACE_QUANTUM_NS: u64 = 1_000_000;
    /// Lower bound of the quantum: the pump's shortest timed pacing wait.
    pub(crate) const PACE_QUANTUM_MIN_NS: u64 = 250_000;
    /// A batch never exceeds this many network bytes (or one packet, if larger).
    pub(crate) const PACE_MAX_BATCH_BYTES: u64 = 64 * 1024;
    /// Credit beyond the batch the pacer keeps for a late pump wake. Credit past it is
    /// forfeited (and local service may count it as local time).
    pub(crate) const PACE_WAKE_SLACK_NS: u64 = 1_000_000;
    /// Pacing quantum: at most an eighth of the path's base RTT, within the bounds above.
    pub(crate) fn pace_quantum_ns(base_rtt_ns: u64) -> u64 {
        if base_rtt_ns == 0 {
            return PACE_QUANTUM_NS;
        }
        (base_rtt_ns / 8).clamp(PACE_QUANTUM_MIN_NS, PACE_QUANTUM_NS)
    }

    /// Micro-network-byte credit/debt. Ordinary DATA is padded to the current TU
    /// and reserves it in full. Maintenance is live outside pacing, with bounded debt.
    #[derive(Debug, Default)]
    pub(crate) struct BytePacing {
        /// One post-confirmation pre-RTT allowance, in current-TU DATA packets.
        /// Maintenance does not consume it; reset/retry cannot replenish it.
        pub startup_packets: u64,
        pub last_ns: u64,
        pub credit: u64,
        pub debt: u64,
    }
    impl BytePacing {
        pub fn reset(&mut self, now: u64) {
            self.credit = 0;
            self.last_ns = now; // Never forgive an already incurred obligation.
        }
        /// Credit (micro network bytes) one batch releases: a quantum at `rate`, at least
        /// one packet, at most PACE_MAX_BATCH_BYTES.
        pub fn batch(rate: u64, tu: u64, quantum_ns: u64) -> u64 {
            let charge = network_charge(tu) * 1_000_000;
            mul_div(rate * network_charge(tu), quantum_ns, 1_000_000_000)
                .min(PACE_MAX_BATCH_BYTES * 1_000_000)
                .max(charge)
        }
        /// Credit cap while backlogged: a batch plus the wake slack at `rate`, and never
        /// below four packets.
        pub fn cap(rate: u64, tu: u64, quantum_ns: u64) -> u64 {
            let charge = network_charge(tu) * 1_000_000;
            Self::batch(rate, tu, quantum_ns)
                .saturating_add(mul_div(rate * network_charge(tu), PACE_WAKE_SLACK_NS, 1_000_000_000))
                .max(4 * charge)
        }
        pub fn grant(&mut self, rate: u64, tu: u64, now: u64, idle: bool, quantum_ns: u64) -> u64 {
            let charge = network_charge(tu) * 1_000_000;
            let elapsed = now.saturating_sub(self.last_ns);
            self.last_ns = now;
            let earned = mul_div(rate * network_charge(tu), elapsed, 1_000_000_000);
            let payment = self.debt.min(earned / 2);
            self.debt -= payment;
            self.credit = self.credit.saturating_add(earned - payment).min(if idle {
                charge
            } else {
                Self::cap(rate, tu, quantum_ns)
            });
            self.startup_packets + self.credit / charge
        }
        /// Time from the last grant until credit reaches one batch (debt takes half of
        /// what is earned while it lasts). Zero if a batch is already there.
        pub fn batch_wait_ns(&self, rate: u64, tu: u64, quantum_ns: u64) -> u64 {
            let need = Self::batch(rate, tu, quantum_ns).saturating_sub(self.credit);
            if need == 0 {
                return 0;
            }
            let earn = need + self.debt.min(need);
            mul_div(earn, 1_000_000_000, (rate * network_charge(tu)).max(1)) + 1
        }
        pub fn ready(&self, tu: u64) -> bool {
            self.startup_packets != 0 || self.credit >= network_charge(tu) * 1_000_000
        }
        /// Returns explicitly exempt maintenance bytes on debt-cap overflow.
        pub fn charge(&mut self, tu: u64, bytes: u64, data: bool) -> u64 {
            if data {
                if self.startup_packets != 0 {
                    self.startup_packets -= 1;
                    return 0;
                }
                // A queue-TU datagram below the current TU is charged its own size.
                let _ = tu;
                let charge = network_charge(bytes) * 1_000_000;
                self.debt = self.debt.saturating_add(charge.saturating_sub(self.credit));
                self.credit = self.credit.saturating_sub(charge);
                return 0;
            }
            let cost = network_charge(bytes) * 1_000_000;
            let admitted = cost.min((4 * 9264 * 1_000_000u64).saturating_sub(self.debt));
            self.debt += admitted;
            (cost - admitted).div_ceil(1_000_000)
        }
    }
}
pub(crate) mod ship {
    pub(crate) const CC: crate::stp::CongestionPolicy = crate::stp::CongestionPolicy {
        beta: 0.8,
        recovery_rtts: 9,
        rate_rp: 0.92,
        rate_pg: 1.02,
        rate_gs: 2.0,
        time_pg: 6.0,
        time_gs: 10.0,
        loss_threshold: 2,
        loss_timeout_rtts: 2.0,
        event_guard_rtts: 0.5,
        initial_rate_upps: 100_000_000,
        max_growth_uppsps: 1_000_000_000.0,
        relative_growth_per_rtt: 0.015,
    };
    pub(crate) const FEC: crate::fec_adapt::AdaptiveFecConfig = crate::fec_adapt::AdaptiveFecConfig {
        eps: 0.5,
        min_loss: 0.005,
        initial_loss: 0.01,
        max_redundancy: 1.0,
        extra_blocks: 1,
        bucket_ns: 1_000_000_000,
        min_packets: 500,
        slot_ns: 60_000_000_000,
        slots: 10,
        window_ns: 600_000_000_000,
    };
    pub(crate) const ACK: crate::ack::AckPolicy = crate::ack::AckPolicy {
        every_packets: 8,
        max_delay_us: 10_000,
    };
}
