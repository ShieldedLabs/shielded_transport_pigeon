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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confirmed_allowance_is_four_current_tu_packets_once_not_maintenance_debt() {
        let mut s = Startup::new(1, 0, Some(1));
        let p = &mut s.pacing;
        p.charge(512, 174, false);
        p.charge(512, 1204, false);
        let debt = p.debt;
        for left in (1..=4).rev() {
            let tu = if left > 2 { 512 } else { 1452 };
            assert_eq!(p.grant(1_000_000, tu, 1, false), left);
            assert!(p.ready(tu));
            p.charge(tu, tu, true);
            assert_eq!((p.credit, p.debt), (0, debt));
        }
        assert!(!p.ready(512));
        p.reset(1);
        assert_eq!(p.grant(1_000_000, 512, 1, false), 0);
        assert_eq!(p.startup_packets, 0);
        // New association, unlike reset/retry, gets a fresh allowance.
        assert_eq!(Startup::new(1, 0, None).pacing.startup_packets, 4);
    }

    #[test]
    fn startup_seed_and_growth_clock_have_ten_ms_floor() {
        let expected = 4_672_000_000_000;
        for rtt in [1, 100_000, 1_000_000, 5_000_000, 9_999_999, 10_000_000] {
            assert_eq!(seed(rtt), expected, "seed for R0={rtt}");
        }
        assert_eq!(seed(10_000_001), mul_div(46_720, 1_000_000_000_000_000, 10_000_001));
        for rtt in [100_000, 1_000_000, 5_000_000, 10_000_000] {
            for hint in [0, DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND] {
                for progress in [100_000, 5_000_000, 10_000_000, 30_000_000] {
                    assert_eq!(
                        byte_rate(expected, rtt, progress, hint),
                        byte_rate(expected, 10_000_000, progress, hint),
                        "growth clock for R0={rtt}, progress={progress}",
                    );
                }
            }
        }
    }

    #[test]
    fn shoulder_seed_curve_joins_and_reacceleration() {
        for rtt in [10_000_000, 50_000_000, 100_000_000, 600_000_000] {
            let seed = seed(rtt);
            assert!(mul_div(seed, rtt, 1_000_000_000_000_000).abs_diff(46_720) <= 1);
            for hint in [
                0,
                1,
                seed / 1_000_000,
                seed / 1_000_000 + 1,
                1_000_000,
                u64::MAX,
            ] {
                let mut prev = seed;
                for tick in 0..=3200 {
                    let p = rtt * tick / 100;
                    let rate = byte_rate(seed, rtt, p, hint);
                    assert!(rate >= prev && rate >= seed);
                    assert!(rate <= byte_rate(seed, rtt, p, 0));
                    if tick >= 100 {
                        let old = byte_rate(seed, rtt, p - rtt, hint);
                        // Finite-float slack, not a weakened bound: the 4x growth cap
                        // holds exactly in reals; f64 exp/ln rounding is relative
                        // (old / 1e12) and each u64 truncation of the two samples
                        // plus the 4x multiply adds under one unit, so +5 absolute
                        // is the necessary integer allowance for small rates.
                        assert!(rate <= old.saturating_mul(4).saturating_add(old / 1_000_000_000_000 + 5));
                    }
                    prev = rate;
                }
            }
            let width = 8.0 * 1.5f64.ln() / 4f64.ln();
            let start = 6.0 - width / 4.0;
            let hint = mul_div(seed, 4096, 1_000_000); // 4^6 x seed
            for join in [start, start + width] {
                let p = (rtt as f64 * join) as u64;
                let d = rtt / 100_000;
                let (l, m, r) = (
                    byte_rate(seed, rtt, p - d, hint),
                    byte_rate(seed, rtt, p, hint),
                    byte_rate(seed, rtt, p + d, hint),
                );
                assert!((m - l).abs_diff(r - m) <= (m / 1_000_000_000).max(300_000));
            }
            let after = (rtt as f64 * (start + width)) as u64;
            let end = byte_rate(seed, rtt, after, hint);
            let next = byte_rate(seed, rtt, after + rtt, hint);
            assert!(next.abs_diff(end.saturating_mul(4)) <= (end / 100_000_000).max(3_000_000));
        }
        // Exact 46720-byte/R0 seed (4x the former 11680), micro-network-bytes/s.
        assert_eq!(SEED_NETWORK_BYTES_PER_RTT, 4 * 11_680);
        assert_eq!(seed(20_000_000), 2_336_000_000_000);
        assert_eq!(seed(100_000_000), 467_200_000_000);
        assert_eq!(seed(1), 4_672_000_000_000); // startup-only 10 ms floor
        assert_eq!(seed(6_553_499_999), 7_129_015_031);
        assert_eq!(seed(0), 0);
        assert_eq!(seed(6_553_500_000), 0);
        assert_eq!(seed(u64::MAX), 0);
        assert!(byte_rate(1, 1, u64::MAX, 0) > 0);
    }
    #[test]
    fn shoulder_byte_credit_debt_idle_reset_and_maintenance() {
        let mut p = BytePacing::default();
        let slot = 560_000_000;
        assert_eq!(p.grant(100_000_000, 512, 10_000_000, false), 1);
        assert_eq!(p.credit, slot);
        p.charge(512, 23, true);
        assert_eq!((p.credit, p.debt), (0, 0));
        assert_eq!(p.grant(100_000_000, 512, 10_000_000, false), 0);
        p.charge(512, 512, true);
        assert_eq!(p.debt, slot);
        assert_eq!(p.grant(100_000_000, 512, 20_000_000, false), 0);
        assert_eq!((p.credit, p.debt), (slot / 2, slot / 2));
        assert_eq!(p.grant(100_000_000, 512, 30_000_000, false), 1);
        assert_eq!((p.credit, p.debt), (slot, 0));
        p.debt = slot;
        p.reset(90_000_000);
        assert_eq!((p.credit, p.debt, p.last_ns), (0, slot, 90_000_000));
        p.debt = 0;
        assert_eq!(p.grant(100_000_000, 512, 90_000_000_000, true), 1);
        p.charge(512, 512, true);
        assert_eq!(p.grant(100_000_000, 512, 90_000_000_000, false), 0);
        p.credit = 4 * slot;
        p.charge(512, 23, true);
        p.charge(1452, 1452, true);
        assert_eq!(p.credit, 180_000_000);
        assert!(!p.ready(1452));
        p.charge(1452, 1452, true);
        assert_eq!(p.debt, 1_320_000_000);
        p.debt = 9_000_000_000;
        assert_eq!(p.charge(512, 174, false), 0);
        assert_eq!(p.debt, 9_222_000_000);
        p.debt = 4 * 9264 * 1_000_000;
        assert_eq!(p.charge(512, 174, false), 222);
        p.charge(512, 512, true);
        let debt = p.debt;
        assert_eq!(p.charge(512, 174, false), 222);
        assert_eq!(p.debt, debt);
        p.last_ns = 0;
        p.credit = 0;
        p.debt = 4 * 9264 * 1_000_000;
        let mut sent = 0;
        for i in 1..=200 {
            let grant = p.grant(100_000_000, 512, i * 10_000_000, false);
            assert!(grant <= 1);
            if grant != 0 {
                p.charge(512, 512, true);
                sent += 1;
            }
            p.charge(512, 512, false);
        }
        assert_eq!(sent, 100);
        assert_eq!((p.credit, p.debt), (0, 4 * 9264 * 1_000_000));
    }
}
