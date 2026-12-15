//! Pool window: packet conservation across the connections of one pump while several of them send at
//! once, so that they share an uplink queue like one connection instead of stacking.
//!
//! A connection is *active* while it has application data in flight or waiting (`data_active`). The
//! pump is *pooled* while two or more connections are active. With at most one active connection the
//! window does not exist (no budget, no gate): a lone connection sends exactly as without the window.
//!
//! B = bytes in flight over the active connections beyond their own path pipes, plus held bytes:
//! connection i counts max(0, inflight_i - rate_i x base_i), inflight_i its data-class datagrams sent
//! and neither acknowledged nor declared lost (packets x its mean recent wire size), rate_i its delivery
//! rate (EWMA, 1 s time constant), base_i its RTT floor. So W bounds only the shared queue, and a
//! member's own pipe is neither gated nor cut. A gated datagram may leave only while B < W
//! (`PoolGate::budget` = W - B, recomputed at every service pass and decremented as datagrams leave).
//!
//! W (bytes) = max(floor, w):
//! - w starts at `INIT_PKTS` full packets. While the window binds (the gate refused a datagram since
//!   the last pass) and no shared signal has been seen, w grows by the bytes acknowledged (slow start);
//!   after the first shared signal by max(1, (D + q) / `GROW_NS`) full packets per whole flight of
//!   acknowledged bytes (pipes included), i.e. about one packet per max(RTT, `GROW_NS`). A shared signal
//!   multiplies w by `MD_PM`/1000 (never below 4 full packets), at most once per max(D + Q, 50 ms).
//! - floor: `FLOOR_PKTS` full packets per active connection, capped at max(4 full packets,
//!   sum rate_i x Q).
//! - D = delivery-weighted base RTT of the active connections, q = their delivery-weighted mean of
//!   (smoothed RTT - base RTT) over those with a fresh ACK, Q = `Q_NS`.
//! - Shared signals: (queue) q > Q; (loss) at least 2 packets newly declared lost pump-wide in one pass,
//!   not within a silence or `Timers::near` after it, and at least `LOSS_PM` per mille of the packets
//!   resolved (lost + acknowledged) pump-wide over the last one to two cut gaps.
//! - Entering the pooled state w starts at max(w, B); `RESET_NS` after leaving it w returns to its
//!   initial value (with slow start, held bytes and probe state).
//!
//! Deadlock safety and stalls:
//! - Bytes leave B when acknowledged or declared lost by their connection, when the connection closes,
//!   and when the connection has heard no ACK for `AGE_NS`.
//! - Silence: data in flight and no ACK pump-wide for `Timers::silent`. With no ACK pump-wide for
//!   `Timers::probe` and B >= W, two more full packets pump-wide are allowed (a probe), then again after
//!   2x and 4x that interval; the probe's permission lasts until it is used, an ACK arrives or the next
//!   probe. One answer on the shared link ends the silence for every connection.
//! - Hold: bytes declared lost while no ACK arrived pump-wide for `Timers::hold` stay in B ("held"):
//!   a stall keeps packets, a loss timeout is no evidence that they left the queue. Held bytes are
//!   released by acknowledged bytes and decay with time constant max(D + Q, `HELD_TAU_NS`) once ACKs
//!   flow; all are released at once by an ACK after a probe sent later than the hold began (the uplink
//!   is FIFO), by any positive receipt on any member after the hold began, or after `AGE_NS` without an
//!   ACK.
//!
//! ACK spreading: while two or more connections are ACK-active (application data received within
//! max(`ACK_GAP_NS`, 1 s), or, while the pump is pooled or was within that time, an ACK pending or an
//! ACK-only datagram sent within it), each connection's ACK-only datagrams are staggered: the first
//! goes at once, each later one at the first point of the connection's own grid (phase = rank among
//! the pump's connections x gap / n) at least gap/2 after its last one and not before the ACK's due
//! time. In steady load every connection sends one ACK-only datagram per gap, gap/n apart.

/// Connection-id maps, hashed with a multiply (ids are small integers; SipHash
/// dominated a pass over many connections).
type HashMap<K, V> = std::collections::HashMap<K, V, std::hash::BuildHasherDefault<IdHasher>>;
#[derive(Default, Clone, Copy)]
pub(crate) struct IdHasher(u64);
impl std::hash::Hasher for IdHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(b as u64);
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0.rotate_left(5) ^ n).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
}

const MS: u64 = 1_000_000;
/// Queue allowance Q: the queueing delay above which the pool cuts, and the floor's time span.
pub(crate) const Q_NS: u64 = 100 * MS;
/// Floor of W: this many full packets per active connection.
pub(crate) const FLOOR_PKTS: u64 = 2;
/// Multiplicative decrease of w on a shared signal, per mille.
pub(crate) const MD_PM: u64 = 700;
/// First silence probe after this long without an ACK pump-wide (at least 2 x RTT).
pub(crate) const PROBE_NS: u64 = 1000 * MS;
/// Hard age bound: a connection that heard no ACK for this long no longer counts in B.
pub(crate) const AGE_NS: u64 = 10_000 * MS;
/// Initial w, in full packets.
pub(crate) const INIT_PKTS: u64 = 32;
/// Lower bound of the held-bytes decay time constant once ACKs flow.
pub(crate) const HELD_TAU_NS: u64 = 1000 * MS;
/// ACK spreading period: one ACK-only datagram per connection per gap while spreading.
pub(crate) const ACK_GAP_NS: u64 = 100 * MS;
/// Out of the pooled state this long: w returns to its initial value.
pub(crate) const RESET_NS: u64 = 1000 * MS;
/// The loss signal needs at least this many lost per mille of the packets resolved.
pub(crate) const LOSS_PM: u64 = 10;
/// Additive growth: about one full packet per max(RTT, this).
pub(crate) const GROW_NS: u64 = 100 * MS;
/// The pool total from which a gated connection's FEC and risk planning hint is divided
/// (`PoolGate::share`); the value the gate's former rate clock used.
pub(crate) const PLAN_TOTAL: u64 = 10_000_000;

/// One connection, as seen at the start of a service pass.
#[derive(Clone, Copy)]
pub(crate) struct View {
    pub key: u64,
    pub active: bool,
    pub base_ns: u64,
    pub srtt_ns: u64,
    pub acked_bytes: u64,
    pub lost: u64,
    pub last_ack_ns: u64,
    pub sent_bytes: u64,
    pub sent_pkts: u64,
    pub inflight_pkts: u64,
    pub acked_pkts: u64,
    /// The connection's ACK due time (`ack_timer`, u64::MAX = none pending).
    pub ack_due: u64,
    /// Last arrival of application data from this peer (ns, 0 = never).
    pub last_data_rx_ns: u64,
}

#[derive(Default)]
struct Conn {
    acked: u64,
    t: u64,
    rate_bps: u64,
    seen: u64,
    lost: u64,
    sent_b: u64,
    sent_p: u64,
    /// Mean wire size of this connection's recent sends (EWMA, 1/8 per pass with sends).
    avg: u64,
    /// Data packets acknowledged, cumulative (for E in wire bytes).
    acked_p: u64,
    /// Left out of the views as quiet (see `Quiet`) since `t`.
    quiet: bool,
}

/// Connections the caller leaves out of the views while they are quiet: idle,
/// with nothing in flight, so their views are frozen. Their cumulative
/// counters still count; their delivery rate only decays, and that decay is
/// applied when they come back.
#[derive(Clone, Copy, Default)]
pub(crate) struct Quiet {
    pub lost: u64,
    pub acked_pkts: u64,
}

/// A quiet connection is seen by the caller at least this often; one not seen
/// for longer is gone.
pub(crate) const QUIET_SEEN_NS: u64 = 3000 * MS;

pub(crate) struct Window {
    full: u64,
    w: u64,
    slow_start: bool,
    conns: HashMap<u64, Conn>,
    /// Entries of `conns` marked quiet, and when stale ones were last dropped.
    quiet_n: usize,
    quiet_sweep: u64,
    // E: the pool's confirmed delivery (wire bytes/s), max over 10 s of non-silent time in 500 ms slots.
    slot_t: u64,
    slot_bytes: u64,
    est: std::collections::VecDeque<(u64, u64)>,
    e_bps: u64,
    act_clock: u64,
    last_pass: u64,
    acked_prev: u64,
    lost_prev: u64,
    last_ack: u64,
    silence_end: u64,
    silent: bool,
    last_cut: u64,
    last_probe: u64,
    refusals_prev: u64,
    t0: u64,
    /// Bytes declared lost during pump silence: kept in B until released (see the module comment).
    held: u64,
    hold_start: u64,
    probe_k: u32,
    /// A silence probe's permission (B at the probe + 2 full packets), until used, an ACK or the next probe.
    probe_w: u64,
    /// Last ACK-only send per connection.
    ack_last: HashMap<u64, u64>,
    last_active: u64,
    was_pooled: bool,
    unpooled_since: u64,
    acked_pkts_prev: u64,
    /// Loss-share window: two tumbling buckets of one cut gap each.
    lw_t: u64,
    lw_lost: [u64; 2],
    lw_acked: [u64; 2],
    /// Stagger: per-connection phase within the gap (rank among connected connections x gap / n).
    ack_phase: HashMap<u64, u64>,
    ack_phase_n: usize,
    /// ACK-active connections at the last pass.
    ack_n: usize,
    /// Smallest / largest smoothed RTT of the active connections with data in flight at the last pass
    /// (0 = none), for the RTT-relative timers.
    r_min: u64,
    r_max: u64,
}

/// Timer thresholds of one pass (ns): each is max(fixed, k x RTT), where the RTT is the smallest
/// smoothed RTT among the members with data in flight (the pump hears an ACK at least once per that
/// RTT when nothing stalls) or the largest one where the rule waits for the slowest member (near).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Timers {
    /// No ACK pump-wide for this long: newly declared losses are held (100 ms).
    pub hold: u64,
    /// No ACK pump-wide for this long with data in flight: silent (200 ms).
    pub silent: u64,
    /// A silence this long ends with a `silence_end` mark (500 ms).
    pub silence_end: u64,
    /// Losses within this long after a silence are not capacity evidence (1 s).
    pub near: u64,
    /// First silence probe after this long without an ACK (`PROBE_NS`).
    pub probe: u64,
}

impl Timers {
    pub fn new(r_min: u64, r_max: u64) -> Timers {
        Timers {
            hold: (100 * MS).max(r_min * 5 / 4),
            silent: (200 * MS).max(r_min * 3 / 2),
            silence_end: (500 * MS).max(r_min * 2),
            near: (1000 * MS).max(r_max * 2),
            probe: PROBE_NS.max(r_min * 2),
        }
    }
}

impl Window {
    /// `full`: the wire size of a full packet (bytes).
    pub fn new(full: u64) -> Window {
        Window {
            full,
            w: INIT_PKTS * full,
            slow_start: true,
            conns: HashMap::default(),
            quiet_n: 0,
            quiet_sweep: 0,
            slot_t: 0,
            slot_bytes: 0,
            est: Default::default(),
            e_bps: 0,
            act_clock: 0,
            last_pass: 0,
            acked_prev: 0,
            lost_prev: 0,
            last_ack: 0,
            silence_end: 0,
            silent: false,
            last_cut: 0,
            last_probe: 0,
            refusals_prev: 0,
            t0: 0,
            held: 0,
            hold_start: 0,
            probe_k: 0,
            probe_w: 0,
            ack_last: HashMap::default(),
            last_active: 0,
            was_pooled: false,
            unpooled_since: 0,
            acked_pkts_prev: 0,
            lw_t: 0,
            lw_lost: [0; 2],
            lw_acked: [0; 2],
            ack_phase: HashMap::default(),
            ack_phase_n: 0,
            ack_n: 0,
            r_min: 0,
            r_max: 0,
        }
    }

    /// Per service pass: the ACK-active count and, with two or more, the stagger phases.
    fn spread_pass(&mut self, now: u64, views: &[View]) {
        let gap = ACK_GAP_NS;
        // ACK-active: application data received within max(gap, 1 s); or, while the pump is pooled
        // (now or within that time), an ACK due now or an ACK-only datagram sent within it. Keep-alives
        // and probes of idle peers do not count: a single incoming transfer among idle peers is not spread.
        let hold = gap.max(1_000_000_000);
        let pooled = self.was_pooled || (self.unpooled_since != 0 && now.saturating_sub(self.unpooled_since) < hold);
        self.ack_n = views
            .iter()
            .filter(|v| {
                (v.last_data_rx_ns != 0 && now.saturating_sub(v.last_data_rx_ns) < hold)
                    || (pooled
                        && (v.ack_due != u64::MAX || self.ack_last.get(&v.key).is_some_and(|&l| now.saturating_sub(l) < hold)))
            })
            .count();
        if self.ack_n < 2 {
            return;
        }
        let n = views.len().max(1);
        if n != self.ack_phase_n || views.iter().any(|v| !self.ack_phase.contains_key(&v.key)) {
            let mut keys: Vec<u64> = views.iter().map(|v| v.key).collect();
            keys.sort_unstable();
            self.ack_phase.clear();
            for (i, k) in keys.iter().enumerate() {
                self.ack_phase.insert(*k, gap * i as u64 / n as u64);
            }
            self.ack_phase_n = n;
        }
    }

    /// May this connection send an ACK-only datagram now (`due`: the ACK's due time)? Always, unless
    /// two or more connections are ACK-active (see `spread_pass`): then a connection's first ACK-only
    /// datagram goes at once, and each later one waits for the first point of its own grid
    /// (phase = rank x gap / n) at least gap/2 after its last one and not before `due`. In steady load
    /// each connection sends once per gap at its phase, so the n connections' ACKs leave gap/n apart.
    pub fn ack_ok(&mut self, key: u64, now: u64, due: u64) -> bool {
        if self.ack_n < 2 {
            return true;
        }
        let gap = ACK_GAP_NS;
        let last = self.ack_last.get(&key).copied().unwrap_or(0);
        last == 0 || {
            let ph = self.ack_phase.get(&key).copied().unwrap_or(0) % gap;
            // Not before its phase point at/after the due time either: a pulse that makes
            // every connection's ACK due at once is spread over one gap, too.
            let base = (last + gap / 2).max(due);
            let r = (base + gap - ph) % gap;
            let next = if r == 0 { base } else { base + gap - r };
            now >= next
        }
    }
    /// Back to the initial window (w, slow start, held bytes, silence, probe state).
    fn reset(&mut self) {
        self.w = INIT_PKTS * self.full;
        self.slow_start = true;
        self.held = 0;
        self.hold_start = 0;
        self.silent = false;
        self.last_probe = 0;
        self.probe_k = 0;
        self.probe_w = 0;
        self.last_cut = 0;
    }
    /// An ACK-only datagram of connection `key` left at `now`.
    pub fn ack_sent(&mut self, key: u64, now: u64) {
        self.ack_last.insert(key, now);
    }

    /// While pooled and not silent: the floor (full packets/s) of every member's own rate, the pool's
    /// delivery E divided among the active connections (the window, not a member's own controller
    /// collapsed to its gated delivery, is the limit).
    pub fn pool_floor_pps(&self) -> Option<u64> {
        if !(self.last_active >= 2 && self.e_bps > 0 && !self.silent) {
            return None;
        }
        Some((self.e_bps / self.last_active / self.full.max(1)).max(1))
    }
    /// The pool's delivery rate E in full packets/s: the rate the surviving connection is handed
    /// when the pool dissolves.
    pub fn pool_handoff_pps(&self) -> Option<u64> {
        (self.e_bps > 0).then(|| (self.e_bps / self.full.max(1)).max(1))
    }

    /// A service pass starts at `now`. `acked_total`: bytes acknowledged pump-wide, cumulative;
    /// `refusals`: the gate's cumulative refusals. Returns the budget W - B, or None when the window
    /// does not apply (at most one active connection).
    pub fn pass(&mut self, now: u64, views: &[View], acked_total: u64, refusals: u64) -> Option<i64> {
        self.pass_quiet(now, views, Quiet::default(), acked_total, refusals)
    }
    /// A connection given in `views` was last given in a view, not left out
    /// as quiet: `quiet` marks it so before it is left out.
    pub fn quiet(&mut self, key: u64) {
        if let Some(c) = self.conns.get_mut(&key) {
            if !c.quiet {
                c.quiet = true;
                self.quiet_n += 1;
            }
        }
    }
    pub fn pass_quiet(
        &mut self,
        now: u64,
        views: &[View],
        quiet: Quiet,
        acked_total: u64,
        refusals: u64,
    ) -> Option<i64> {
        if self.t0 == 0 {
            self.t0 = now;
            self.last_pass = now;
            self.slot_t = now;
            self.last_ack = now;
            self.acked_prev = acked_total;
        }
        let dt = now.saturating_sub(self.last_pass);
        self.last_pass = now;
        let acked = acked_total.saturating_sub(self.acked_prev);
        self.acked_prev = acked_total;
        let acked_pkts: u64 = quiet.acked_pkts + views.iter().map(|v| v.acked_pkts).sum::<u64>();
        let acked_pkts_new = acked_pkts.saturating_sub(self.acked_pkts_prev);
        self.acked_pkts_prev = acked_pkts;
        let bound = refusals > self.refusals_prev;
        self.refusals_prev = refusals;
        let tm = Timers::new(self.r_min, self.r_max);
        let (mut r_min, mut r_max) = (u64::MAX, 0u64);

        let mut active = 0u64;
        let mut rate_sum = 0u64;
        let mut inflight_any = false;
        let mut b = 0u64;
        // All bytes in flight of the active members, pipes included (growth per RTT).
        let mut flight = 0u64;
        let (mut dw, mut dsum, mut qw, mut qsum) = (0u64, 0u128, 0u64, 0u128);
        let mut lost = quiet.lost;
        let mut lost_bytes_new = 0u64;
        let mut acked_wire = 0u64;
        for v in views {
            lost += v.lost;
            let full = self.full;
            let c = self.conns.entry(v.key).or_insert_with(|| Conn { avg: full, lost: v.lost, sent_b: v.sent_bytes, sent_p: v.sent_pkts, acked_p: v.acked_pkts, ..Default::default() });
            c.seen = now;
            if c.quiet {
                // Back from quiet: the decay its rate had over the passes it
                // missed (each pass of length a scales it by 1 - a/1 s).
                c.quiet = false;
                self.quiet_n -= 1;
                let el = now.saturating_sub(c.t);
                if c.t != 0 && el >= 10_000_000 {
                    c.rate_bps = (c.rate_bps as f64 * (-(el as f64) / 1e9).exp()) as u64;
                    c.t = now;
                }
            }
            let dp = v.sent_pkts.saturating_sub(c.sent_p);
            if dp > 0 {
                let mean = v.sent_bytes.saturating_sub(c.sent_b) / dp;
                c.avg = (c.avg * 7 + mean) / 8;
            }
            c.sent_p = v.sent_pkts;
            c.sent_b = v.sent_bytes;
            let unit = c.avg;
            // E counts WIRE bytes, as B does: acknowledged data packets x this connection's mean wire size.
            acked_wire += v.acked_pkts.saturating_sub(c.acked_p) * unit;
            c.acked_p = v.acked_pkts;
            lost_bytes_new += v.lost.saturating_sub(c.lost) * unit;
            c.lost = v.lost;
            let inflight = v.inflight_pkts * unit;
            // Delivery rate of this connection, EWMA with a 1 s time constant over 10 ms+ steps.
            if c.t == 0 {
                c.t = now;
                c.acked = v.acked_bytes;
            } else if now.saturating_sub(c.t) >= 10_000_000 {
                let el = now - c.t;
                let d = v.acked_bytes.saturating_sub(c.acked);
                let inst = (d as u128 * 1_000_000_000 / el as u128) as u64;
                let a = el.min(1_000_000_000);
                c.rate_bps = ((c.rate_bps as u128 * (1_000_000_000 - a) as u128 + inst as u128 * a as u128)
                    / 1_000_000_000) as u64;
                c.t = now;
                c.acked = v.acked_bytes;
            }
            if v.inflight_pkts > 0 {
                inflight_any = true;
            }
            if !v.active {
                continue;
            }
            if v.inflight_pkts > 0 {
                let r = if v.srtt_ns > 0 { v.srtt_ns } else { v.base_ns };
                if r > 0 {
                    r_min = r_min.min(r);
                    r_max = r_max.max(r);
                }
            }
            active += 1;
            rate_sum += c.rate_bps;
            // Hard age bound: a connection that heard nothing for AGE_NS no longer counts.
            let aged = inflight > 0 && now.saturating_sub(v.last_ack_ns) > AGE_NS;
            if !aged {
                flight += inflight;
                // Only the bytes beyond the connection's own path pipe count.
                let pipe = (c.rate_bps as u128 * v.base_ns as u128 / 1_000_000_000) as u64;
                b += inflight.saturating_sub(pipe);
            }
            if v.base_ns > 0 {
                let wgt = c.rate_bps.max(1);
                dw += wgt;
                dsum += wgt as u128 * v.base_ns as u128;
                // Fresh: an ACK within max(200 ms, this connection's RTT).
                let fresh = v.srtt_ns.max(200_000_000);
                if v.srtt_ns > 0 && now.saturating_sub(v.last_ack_ns) < fresh {
                    qw += wgt;
                    qsum += wgt as u128 * v.srtt_ns.saturating_sub(v.base_ns) as u128;
                }
            }
        }
        // Drop what was not seen: only needed when some non-quiet entry was
        // left out, and now and then for stale quiet ones.
        if views.len() + self.quiet_n != self.conns.len()
            || now.saturating_sub(self.quiet_sweep) >= QUIET_SEEN_NS
        {
            self.quiet_sweep = now;
            let quiet_n = &mut self.quiet_n;
            self.conns.retain(|_, c| {
                let keep =
                    c.seen == now || (c.quiet && now.saturating_sub(c.seen) < QUIET_SEEN_NS);
                if !keep && c.quiet {
                    *quiet_n -= 1;
                }
                keep
            });
        }
        if self.ack_last.len() > self.conns.len() * 2 + 64 {
            let conns = &self.conns;
            self.ack_last.retain(|k, _| conns.contains_key(k));
        }
        if r_max > 0 {
            (self.r_min, self.r_max) = (r_min, r_max);
        }
        let d_ns = if dw > 0 { (dsum / dw as u128) as u64 } else { 0 };
        let q_mean = if qw > 0 { (qsum / qw as u128) as u64 } else { 0 };

        // Pooled-state edges. Entering: w starts at max(w, B), so a connection already running is not
        // stopped dead while its flight drains. Out of it for RESET_NS: back to the initial window, so
        // what a later busy period did to w never reaches the next single transfer.
        if active >= 2 {
            if !self.was_pooled {
                self.w = self.w.max(b);
            }
            self.was_pooled = true;
        } else {
            if self.was_pooled {
                self.was_pooled = false;
                self.unpooled_since = now;
            }
            if self.unpooled_since != 0 && now.saturating_sub(self.unpooled_since) >= RESET_NS {
                self.unpooled_since = 0;
                self.reset();
            }
        }

        // Bytes declared lost while no ACK arrived pump-wide for `tm.hold` stay in B (a stall keeps
        // packets, the timeout is not evidence that they left the network); acknowledged bytes release them.
        if acked == 0 && now.saturating_sub(self.last_ack) >= tm.hold {
            if self.held == 0 && lost_bytes_new > 0 {
                self.hold_start = now;
            }
            self.held += lost_bytes_new;
        } else if acked > 0 && self.held > 0 && self.last_probe > self.hold_start {
            // FIFO uplink: an answer to a probe sent after the held bytes were declared lost means
            // they have all left the queue (delivered or dropped).
            self.held = 0;
        } else if !self.silent || acked > 0 {
            // ACKs flow again: release by the acknowledged bytes and, since a late ACK of a packet
            // already declared lost is not counted as acknowledged, decay with time constant max(D + Q, HELD_TAU_NS).
            let tau = (d_ns + Q_NS).max(HELD_TAU_NS);
            let decay = (self.held as u128 * dt.min(tau) as u128 / tau as u128) as u64;
            self.held = self.held.saturating_sub(acked + decay.max(1));
        }
        if now.saturating_sub(self.last_ack) > AGE_NS {
            self.held = 0;
        }
        if self.held > 0 {
            // Any positive receipt on any member after the hold began: the path is alive.
            let any_rx = views.iter().map(|v| v.last_ack_ns).max().unwrap_or(0);
            if any_rx > self.hold_start {
                self.held = 0;
            }
        }
        // Silence: data in flight and no ACK pump-wide.
        if acked > 0 {
            if self.silent && now.saturating_sub(self.last_ack) >= tm.silence_end {
                self.silence_end = now;
            }
            self.silent = false;
            self.last_ack = now;
        } else if !inflight_any && self.held == 0 {
            // Nothing in flight and nothing held: idle, not silent. (Held bytes count as in flight,
            // else a stall that turned everything into held bytes would never probe or age out.)
            self.last_ack = now;
        } else if now.saturating_sub(self.last_ack) >= tm.silent {
            self.silent = true;
        }

        // E: delivery per 500 ms slot; slot timestamps live on a clock that stops during silence.
        if !self.silent {
            self.act_clock += dt;
        }
        self.slot_bytes += acked_wire;
        if now.saturating_sub(self.slot_t) >= 500_000_000 {
            let el = now - self.slot_t;
            let bps = (self.slot_bytes as u128 * 1_000_000_000 / el as u128) as u64;
            if bps > 0 {
                self.est.push_back((self.act_clock, bps));
            }
            self.slot_t = now;
            self.slot_bytes = 0;
            while self.est.front().is_some_and(|(t, _)| self.act_clock.saturating_sub(*t) > 10_000_000_000) {
                self.est.pop_front();
            }
            self.e_bps = self.est.iter().map(|(_, b)| *b).max().unwrap_or(0);
        }

        // Shared signals.
        let new_lost = lost.saturating_sub(self.lost_prev);
        self.lost_prev = lost;
        let cut_gap = (d_ns + Q_NS).max(50_000_000);
        let near_silence = self.silent || now.saturating_sub(self.silence_end) < tm.near;
        let q_sig = active >= 2 && qw > 0 && q_mean > Q_NS;
        // The loss signal also needs the losses of the last one to two cut gaps to be at least LOSS_PM
        // per mille of the packets resolved then (lost + acknowledged): "2 packets in one pass" alone is
        // rate-blind, and at a high packet rate background loss would walk W down to the floor.
        if now.saturating_sub(self.lw_t) >= cut_gap {
            self.lw_t = now;
            self.lw_lost = [0, self.lw_lost[0]];
            self.lw_acked = [0, self.lw_acked[0]];
        }
        self.lw_lost[0] += new_lost;
        self.lw_acked[0] += acked_pkts_new;
        let l_sig = active >= 2 && new_lost >= 2 && !near_silence && self.loss_share_ok();
        if (q_sig || l_sig) && now.saturating_sub(self.last_cut) >= cut_gap {
            self.last_cut = now;
            self.slow_start = false;
            self.w = (self.w * MD_PM / 1000).max(self.full * 4);
        } else if bound && acked > 0 {
            // Growth only while the window binds.
            if self.slow_start {
                self.w += acked;
            } else {
                // max(1, (D + q) / GROW_NS) full packets per whole flight (pipes included) of
                // acknowledged bytes: about one packet per max(RTT, GROW_NS) of time.
                let mult = ((d_ns + q_mean) / GROW_NS).max(1);
                let per = self.w.max(flight);
                self.w += (acked as u128 * self.full as u128 * mult as u128 / per.max(1) as u128) as u64;
            }
        }

        // At most one queue allowance of the pool's delivery (never below 4 packets).
        let q_b = (rate_sum as u128 * Q_NS as u128 / 1_000_000_000) as u64;
        let floor = (FLOOR_PKTS * active * self.full).min(q_b.max(4 * self.full));
        let b = b + self.held;
        let mut w = self.w.max(floor);
        // Probe in complete silence: two full packets pump-wide (the link is shared, one answer from any
        // connection ends the silence), after tm.probe, then at doubling intervals (cap 4 x).
        if acked > 0 {
            self.probe_k = 0;
            self.probe_w = 0;
        }
        let gap = tm.probe << self.probe_k.min(2);
        if b >= w && now.saturating_sub(self.last_ack) >= tm.probe
            && now.saturating_sub(self.last_probe) >= gap
        {
            self.last_probe = now;
            self.probe_k += 1;
            w = b + 2 * self.full;
            self.probe_w = w;
        } else if self.probe_w > 0 {
            // The probe's permission stands until it is used (B reaches it) or an ACK / the next probe.
            w = w.max(self.probe_w);
        }
        self.last_active = active;
        self.spread_pass(now, views);
        (active >= 2).then(|| w as i64 - b as i64)
    }

    /// The loss-share condition of the loss signal over the current two-bucket window.
    fn loss_share_ok(&self) -> bool {
        let (wl, wa) = (self.lw_lost[0] + self.lw_lost[1], self.lw_acked[0] + self.lw_acked[1]);
        loss_share_ok(wl, wa)
    }
}

/// `lost` of `lost + acked` resolved packets is at least `LOSS_PM` per mille.
pub(crate) fn loss_share_ok(lost: u64, acked: u64) -> bool {
    lost * 1000 >= LOSS_PM * (lost + acked)
}

#[cfg(test)]
mod tests {
    use super::*;
    const MS: u64 = 1_000_000;

    /// A window as 40 pooled, ACK-active connections leave it.
    fn win() -> Window {
        let mut w = Window::new(1500);
        w.last_active = 40;
        w.ack_n = 40;
        w
    }
    fn views(n: u64, due: u64) -> Vec<View> {
        (0..n)
            .map(|k| View {
                key: k + 1, active: true, base_ns: 0, srtt_ns: 0, acked_bytes: 0, lost: 0, last_ack_ns: 0,
                sent_bytes: 0, sent_pkts: 0, inflight_pkts: 0, acked_pkts: 0,
                // Data just received at any test time: every connection is ACK-active.
                last_data_rx_ns: u64::MAX,
                ack_due: due,
            })
            .collect()
    }

    /// 40 connections all wanting an ACK every poll: staggered, at most one per 2.5 ms slot
    /// (plus the first round, sent at once).
    #[test]
    fn stagger_spreads_expiries() {
        for (spread, max5) in [("stagger", 2)] {
            let mut w = win();
            let v = views(40, 0);
            let t0 = 1_000 * MS;
            w.spread_pass(t0, &v);
            let mut sends = vec![];
            let mut t = t0;
            while t < t0 + 1_000 * MS {
                for c in &v {
                    if w.ack_ok(c.key, t, t) {
                        w.ack_sent(c.key, t);
                        sends.push(t);
                    }
                }
                t += MS / 4;
            }
            // Ignore the first 200 ms (first ACKs go at once).
            let late: Vec<u64> = sends.iter().copied().filter(|&s| s >= t0 + 200 * MS).collect();
            let peak = late.iter().map(|&s| late.iter().filter(|&&x| x >= s && x < s + 5 * MS).count()).max().unwrap();
            assert!(peak <= max5 && peak >= max5.min(2), "{spread:?}: peak {peak}");
            // About one per connection per gap.
            assert!((late.len() as i64 - 320).abs() <= 45, "{spread:?}: {} sends", late.len());
        }
    }

    /// One data-active connection among 39 idle ones whose probes are in flight: not pooled, no budget.
    /// Two data-active connections: pooled.
    #[test]
    fn idle_probes_do_not_pool() {
        let mut w = win();
        let mut v = views(40, u64::MAX);
        for (i, x) in v.iter_mut().enumerate() {
            x.active = i == 0;
            x.inflight_pkts = 1;
        }
        assert_eq!(w.pass(1_000 * MS, &v, 0, 0), None);
        v[1].active = true;
        assert!(w.pass(1_001 * MS, &v, 0, 0).is_some());
    }

    /// Leaving the pooled state for RESET_NS resets w and slow start; entering starts w at max(w, B).
    #[test]
    fn reset_after_pooled_period() {
        let mut w = win();
        let full = w.full;
        let mut v = views(2, u64::MAX);
        let mut t = 1_000 * MS;
        w.pass(t, &v, 0, 0);
        // A busy period cut the window to its minimum.
        w.w = 4 * full;
        w.slow_start = false;
        w.held = 10 * full;
        // One connection left: not pooled. Before RESET_NS nothing changes, after it w is initial.
        v[1].active = false;
        t += MS;
        assert_eq!(w.pass(t, &v, 0, 0), None);
        t += RESET_NS / 2;
        w.pass(t, &v, 0, 0);
        assert_eq!(w.w, 4 * full);
        t += RESET_NS;
        w.pass(t, &v, 0, 0);
        assert_eq!((w.w, w.slow_start, w.held), (INIT_PKTS * full, true, 0));
        // Re-entering with 100 packets in flight: w covers them.
        v[0].inflight_pkts = 100;
        v[1].active = true;
        t += MS;
        w.pass(t, &v, 0, 0);
        assert!(w.w >= 100 * full, "w {}", w.w / full);
    }

    fn w3() -> Window {
        Window::new(1500)
    }

    /// Timers: RTT-relative, never below the fixed values.
    #[test]
    fn timers_scale_with_rtt() {
        let fixed = Timers::new(0, 0);
        assert_eq!((fixed.hold, fixed.silent, fixed.silence_end, fixed.near, fixed.probe), (100 * MS, 200 * MS, 500 * MS, 1000 * MS, 1000 * MS));
        let short = Timers::new(18 * MS, 18 * MS);
        assert_eq!(short, fixed);
        let long = Timers::new(500 * MS, 600 * MS);
        assert_eq!((long.hold, long.silent, long.silence_end, long.near, long.probe), (625 * MS, 750 * MS, 1000 * MS, 1200 * MS, 1000 * MS));
    }

    /// Round trip 500 ms, two members, window-limited: the ACKs come in one clump per RTT (gap 450 ms).
    /// A loss declared in the gap is not a stall: the window neither holds it nor goes silent
    /// (fixed 100/200 ms thresholds would do both).
    #[test]
    fn hold_does_not_fire_between_acks_at_500ms() {
        for (v3, expect_hold) in [(true, false)] {
            let mut w = w3();
            let mut v = views(2, u64::MAX);
            for x in v.iter_mut() {
                x.base_ns = 480 * MS;
                x.srtt_ns = 500 * MS;
                x.inflight_pkts = 20;
            }
            let (mut acked, mut held_seen, mut silent_seen) = (0u64, false, false);
            let mut t = 1_000 * MS;
            for k in 0..200u64 {
                // ACK clump at the start of every 500 ms period, silence for the rest.
                let phase = k % 50;
                if phase < 5 {
                    acked += 4 * 1500;
                    for x in v.iter_mut() {
                        x.last_ack_ns = t;
                        x.acked_bytes += 2 * 1500;
                        x.acked_pkts += 2;
                    }
                }
                if phase == 30 {
                    v[0].lost += 2;
                }
                w.pass(t, &v, acked, 0);
                held_seen |= w.held > 0;
                silent_seen |= w.silent;
                t += 10 * MS;
            }
            assert_eq!(held_seen, expect_hold, "v3={v3}");
            assert_eq!(silent_seen, expect_hold, "v3={v3}");
        }
    }

    /// Fluid FIFO uplink at 450 kB/s, base RTT `rtt_ms`, `n` greedy members sending whatever the window
    /// allows. Returns (delivery / capacity over [t1, t2] s, median queue delay ms of packets sent then,
    /// first time s at which a 1 s delivery reached 0.9 x capacity).
    fn sim(mut w: Window, rtt_ms: u64, n: usize, cut_at: Option<u64>, t1: u64, t2: u64) -> (f64, f64, f64) {
        const C: u64 = 450_000;
        let full = 1500u64;
        let ser = full * 1_000_000_000 / C;
        let base = rtt_ms * MS;
        let mut v = views(n as u64, u64::MAX);
        let mut fly: std::collections::VecDeque<(usize, u64, u64)> = Default::default();
        let (mut link_free, mut refusals, mut acked_total, mut t) = (0u64, 0u64, 0u64, 1_000 * MS);
        let t_start = t;
        let (mut win_acked, mut qd) = (0u64, vec![]);
        let mut sec_acked = vec![0u64; 64];
        let mut rr = 0usize;
        while t < t_start + t2 * 1000 * MS {
            while fly.front().is_some_and(|f| f.1 <= t) {
                let (c, at, sent_t) = fly.pop_front().unwrap();
                let x = &mut v[c];
                x.acked_pkts += 1;
                x.acked_bytes += full;
                x.inflight_pkts -= 1;
                x.last_ack_ns = at;
                let s = at - sent_t;
                x.srtt_ns = if x.srtt_ns == 0 { s } else { (x.srtt_ns * 7 + s) / 8 };
                acked_total += full;
                let el = (at - t_start) / (1000 * MS);
                sec_acked[el as usize] += full;
                if at >= t_start + t1 * 1000 * MS {
                    win_acked += full;
                }
            }
            if cut_at.is_some_and(|c| t == t_start + c * 1000 * MS) {
                w.w = (w.w * 7 / 10).max(4 * full);
                w.slow_start = false;
            }
            let budget = w.pass(t, &v, acked_total, refusals).expect("pooled");
            let mut b = budget;
            while b > 0 {
                let c = rr % n;
                rr += 1;
                let depart = link_free.max(t) + ser;
                link_free = depart;
                fly.push_back((c, depart + base, t));
                let x = &mut v[c];
                x.inflight_pkts += 1;
                x.sent_pkts += 1;
                x.sent_bytes += full;
                if x.base_ns == 0 {
                    x.base_ns = base + ser;
                }
                if t >= t_start + t1 * 1000 * MS {
                    qd.push((depart - t - ser) / MS);
                }
                b -= full as i64;
            }
            refusals += 1;
            t += 2 * MS;
        }
        qd.sort_unstable();
        let first = sec_acked.iter().position(|&a| a * 10 >= C * 9).map_or(f64::INFINITY, |i| i as f64 + 1.0);
        (win_acked as f64 / (C * (t2 - t1)) as f64, qd.get(qd.len() / 2).copied().unwrap_or(0) as f64, first)
    }

    /// From the initial window: full use of the link within a bounded number of round trips at
    /// 20 ms and at 500 ms, the queue held near Q, and a multiplicative cut at 500 ms does not empty
    /// the pipe (it only shrinks the queue allowance).
    #[test]
    fn window_fills_bdp_plus_q_at_any_rtt() {
        for rtt in [20u64, 250, 500] {
            let (util, q50, first) = sim(w3(), rtt, 2, None, 10, 20);
            assert!(util > 0.95, "rtt {rtt}: util {util}");
            assert!(q50 < 150.0, "rtt {rtt}: queue p50 {q50} ms");
            // Within 4 s + 6 RTTs of the start.
            assert!(first <= 4.0 + 6.0 * rtt as f64 / 1000.0, "rtt {rtt}: 0.9 x C first at {first} s");
            let (util, _, _) = sim(w3(), rtt, 2, Some(10), 10, 13);
            assert!(util > 0.9, "rtt {rtt}: after a cut util {util}");
        }
    }

    /// The floor: 2 packets per member, but never more than one queue allowance of the pool's
    /// delivery (40 members at 450 kB/s: 30 packets, not 80); at least 4 packets (2 members, any RTT).
    #[test]
    fn floor_capped_by_queue_allowance() {
        let mut w = w3();
        let mut v = views(40, u64::MAX);
        let mut t = 1_000 * MS;
        // 40 members delivering 450 kB/s together for 5 s (EWMA settled).
        for _ in 0..500 {
            for x in v.iter_mut() {
                x.acked_bytes += 450_000 / 40 / 100;
                x.base_ns = 20 * MS;
                x.srtt_ns = 20 * MS;
                x.last_ack_ns = t;
            }
            w.pass(t, &v, 0, 0);
            t += 10 * MS;
        }
        w.w = 0;
        // Nothing in flight: the budget is W.
        let pk = w.pass(t, &v, 0, 0).unwrap() as u64 / 1500;
        assert!((27..=31).contains(&pk), "floor {pk} pkts");
        let mut w = w3();
        w.w = 0;
        let v = views(2, u64::MAX);
        assert_eq!(w.pass(1_000 * MS, &v, 0, 0).unwrap() / 1500, 4);
    }

    /// ACK-active: application data received, OR (pump pooled now or within 1 s) an ACK due / recently
    /// sent. No data received and not pooled (a lone incoming transfer's idle neighbours): not spread.
    #[test]
    fn ack_active_data_or_pooled() {
        let t = 10_000 * MS;
        let mut v = views(40, t);
        for x in v.iter_mut() {
            x.last_data_rx_ns = 0;
        }
        let mut w = win();
        w.spread_pass(t, &v);
        assert_eq!(w.ack_n, 0, "not pooled, no data received: no spreading");
        w.was_pooled = true;
        w.spread_pass(t, &v);
        assert_eq!(w.ack_n, 40, "pooled: ACK-due connections count");
        w.was_pooled = false;
        w.unpooled_since = t - 500 * MS;
        w.spread_pass(t, &v);
        assert_eq!(w.ack_n, 40, "pooled 0.5 s ago: still counts");
        w.unpooled_since = t - 2_000 * MS;
        w.spread_pass(t, &v);
        assert_eq!(w.ack_n, 0, "pooled 2 s ago: no");
        for x in v.iter_mut().take(3) {
            x.last_data_rx_ns = t - 100 * MS;
        }
        w.spread_pass(t, &v);
        assert_eq!(w.ack_n, 3, "not pooled: data received counts");
    }

    /// The loss-share rule: 2 lost of 198 resolved is 1 % and passes; 2 of 2000 (0.1 %) does not.
    #[test]
    fn loss_share_threshold() {
        assert!(loss_share_ok(2, 196));
        assert!(!loss_share_ok(2, 1998));
        assert!(loss_share_ok(1, 0));
    }

    /// Two pooled connections lose 2 packets in one pass every cut gap (110 ms) with no queue. At ~100
    /// packets acknowledged per gap that is ~2 % loss: the pool cuts on every gap down to 4 packets. At 20
    /// times the packet rate the same 2 losses are 0.1 %, background loss: W never cuts.
    #[test]
    fn loss_signal_needs_share_at_twenty_fold_rate() {
        fn run(acked_per_gap: u64) -> (u64, bool) {
            let full = 1500;
            let mut w = Window::new(full);
            let (mut acked_pkts, mut lost, mut acked_total) = (0u64, 0u64, 0u64);
            let mut t = 10_000 * MS;
            let gap_passes = 11; // 10 ms passes, cut gap max(D + Q, 50 ms) = 110 ms
            for i in 0..500u64 {
                t += 10 * MS;
                let a = acked_per_gap / gap_passes;
                acked_pkts += a;
                acked_total += a * full;
                if i % gap_passes == 5 {
                    lost += 2;
                }
                let views: Vec<View> = (0..2u64)
                    .map(|k| View {
                        key: k,
                        active: true,
                        base_ns: 10 * MS,
                        srtt_ns: 10 * MS,
                        acked_bytes: acked_pkts / 2 * full,
                        lost: if k == 0 { lost } else { 0 },
                        last_ack_ns: t,
                        sent_bytes: 0,
                        sent_pkts: 0,
                        inflight_pkts: 5,
                        acked_pkts: acked_pkts / 2,
                        ack_due: u64::MAX,
                        last_data_rx_ns: 0,
                    })
                    .collect();
                w.pass(t, &views, acked_total, 0);
            }
            (w.w / full, w.slow_start)
        }
        assert_eq!(run(100), (4, false), "~2 % loss: cuts to the 4-packet minimum");
        assert_eq!(run(2000), (INIT_PKTS, true), "0.1 % at 20x the rate: no cut");
    }

    /// The window never touches a lone connection: with one data-active connection (others idle)
    /// there is no budget, no floor, no ACK spreading and no FEC/risk planning hint.
    #[test]
    fn lone_connection_untouched() {
        let mut w = Window::new(1500);
        let mut t = 1_000 * MS;
        for i in 0..300u64 {
            t += 10 * MS;
            let views: Vec<View> = (0..40u64)
                .map(|k| View {
                    key: k,
                    active: k == 0,
                    base_ns: 20 * MS,
                    srtt_ns: 400 * MS,
                    acked_bytes: if k == 0 { i * 3000 } else { 0 },
                    lost: if k == 0 { i } else { 0 },
                    last_ack_ns: t,
                    sent_bytes: if k == 0 { i * 3000 } else { 0 },
                    sent_pkts: if k == 0 { i * 2 } else { 0 },
                    inflight_pkts: if k == 0 { 100 } else { 0 },
                    acked_pkts: if k == 0 { i * 2 } else { 0 },
                    ack_due: if k == 0 { t } else { u64::MAX },
                    last_data_rx_ns: if k == 1 { t } else { 0 },
                })
                .collect();
            assert_eq!(w.pass(t, &views, i * 3000, i), None);
            assert_eq!(w.pool_floor_pps(), None);
            // One connection receiving data among idle ones: ACKs are not spread.
            assert!(w.ack_ok(1, t, t));
            w.ack_sent(1, t);
        }
        let mut g = crate::stp::rate_cap::PoolGate::default();
        g.budget = w.pass(t + 10 * MS, &[], 0, 0);
        assert!(g.budget.is_none() && g.ready());
    }

    /// Idle connections left out as quiet (their totals given instead) give the same
    /// budget as when their frozen views are given every pass, and come back intact.
    #[test]
    fn quiet_matches_frozen_views() {
        let mut v = views(40, u64::MAX);
        for (i, x) in v.iter_mut().enumerate() {
            x.base_ns = 10 * MS;
            x.lost = i as u64;
            x.acked_pkts = 100 + i as u64;
            x.sent_pkts = 100 + i as u64;
            x.active = i < 3;
            x.inflight_pkts = if i < 3 { 20 } else { 0 };
            x.last_data_rx_ns = 0;
        }
        let (mut a, mut b) = (win(), win());
        let t0 = 1_000 * MS;
        assert_eq!(a.pass(t0, &v, 0, 0), b.pass(t0, &v, 0, 0));
        let quiet = Quiet {
            lost: v[3..].iter().map(|x| x.lost).sum(),
            acked_pkts: v[3..].iter().map(|x| x.acked_pkts).sum(),
        };
        for x in &v[3..] {
            b.quiet(x.key);
        }
        for step in 1..50u64 {
            let t = t0 + step * 20 * MS;
            for x in &mut v[..3] {
                x.sent_pkts += 5;
                x.acked_pkts += 4;
                x.acked_bytes += 4 * 1500;
                x.last_ack_ns = t;
            }
            v[0].lost += step % 7 / 6;
            let ba = a.pass(t, &v, step * 18_000, 0);
            let bb = b.pass_quiet(t, &v[..3], quiet, step * 18_000, 0);
            assert_eq!(ba, bb, "pass {step}");
        }
        assert_eq!(b.conns.len(), 40);
        assert_eq!(b.quiet_n, 37);
        // Back from quiet: given again, not quiet any more.
        let t = t0 + 50 * 20 * MS;
        assert_eq!(a.pass(t, &v, 49 * 18_000, 0), b.pass(t, &v, 49 * 18_000, 0));
        assert_eq!(b.quiet_n, 0);
        // A quiet connection never seen again is dropped after QUIET_SEEN_NS.
        b.quiet(40);
        b.pass_quiet(t + MS, &v[..39], Quiet { lost: v[39].lost, acked_pkts: v[39].acked_pkts }, 49 * 18_000, 0);
        assert_eq!(b.conns.len(), 40);
        b.pass(t + QUIET_SEEN_NS + 2 * MS, &v[..39], 49 * 18_000, 0);
        assert_eq!((b.conns.len(), b.quiet_n), (39, 0));
    }
}
