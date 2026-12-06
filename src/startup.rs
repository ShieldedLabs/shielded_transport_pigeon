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
    pub fn grant(&mut self, rate: u64, tu: u64, now: u64, idle: bool) -> u64 {
        let charge = network_charge(tu) * 1_000_000;
        let elapsed = now.saturating_sub(self.last_ns);
        self.last_ns = now;
        let earned = mul_div(rate * network_charge(tu), elapsed, 1_000_000_000);
        let payment = self.debt.min(earned / 2);
        self.debt -= payment;
        self.credit = self.credit.saturating_add(earned - payment).min(if idle {
            charge
        } else {
            4 * charge
        });
        self.startup_packets + self.credit / charge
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
            let charge = network_charge(tu.max(bytes)) * 1_000_000;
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
