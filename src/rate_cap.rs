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
/// pps x datagram size (the current TU, 512..=9216 bytes, plus IP/UDP headers).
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
/// (100 ms of the cap, at least the sender's four-packet catch-up burst): the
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
