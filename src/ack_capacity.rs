//! The sender's recent capacity: the rate at which its data was acknowledged (PROTOCOL.md, "Congestion control").
//!
//! A loss event anchors the rate curve at the rate the sender was sending at. Into a deep queue that rate
//! can stand above what the path delivers to this sender for as long as the queue takes to fill, so the
//! anchor follows the send rate and not the capacity. Against a competing flow the sender then regrows to
//! a rate that starves it: against TCP on a 20 Mbit/s link with a 200 ms queue it held about 95% of the
//! link. With the anchor of a loss event capped at the rate acknowledgements actually arrived at, about 80%.
use super::*;

/// Acknowledged packets are counted over buckets at least this long ...
const BUCKET_NS: u64 = 1_000_000_000;
/// ... and the capacity is the highest rate among this many of the last buckets. A sender that slowed down
/// for a few seconds, application-limited or after a cut, keeps the capacity it showed before.
const BUCKETS: usize = 8;

/// Per-connection record of the rate at which data packets were acknowledged.
#[derive(Debug, Default)]
pub(crate) struct AckCapacity {
    /// Rates of the last closed buckets, in micro-packets per second; 0: none.
    rates_upps: [u64; BUCKETS],
    /// Count of closed buckets; the next one goes to this index modulo `BUCKETS`.
    closed: usize,
    /// Start of the open bucket; 0 before the first ACK.
    bucket_start_ns: u64,
    bucket_packets: u64,
}

impl AckCapacity {
    /// An ACK at `now` newly acknowledged `packets` data packets. A bucket closes at the first ACK at least
    /// `BUCKET_NS` after it opened and takes the whole time to that ACK, so a quiet time lowers its rate.
    pub(super) fn acknowledged(&mut self, now: u64, packets: u64) {
        if self.bucket_start_ns == 0 {
            self.bucket_start_ns = now;
        }
        self.bucket_packets += packets;
        let span = now.saturating_sub(self.bucket_start_ns);
        if span >= BUCKET_NS {
            self.rates_upps[self.closed % BUCKETS] =
                rate_mul_div(self.bucket_packets, 1_000_000_000_000_000, span);
            self.closed = self.closed.wrapping_add(1);
            self.bucket_packets = 0;
            self.bucket_start_ns = now;
        }
    }
    /// The highest rate of the last buckets, in micro-packets per second. None before any was measured.
    pub(super) fn capacity_upps(&self) -> Option<u64> {
        self.rates_upps.iter().copied().max().filter(|&rate| rate != 0)
    }
    /// The packet size changed: rates are in packets of the current size.
    pub(super) fn rescale(&mut self, old_charge: u64, charge: u64) {
        for rate in &mut self.rates_upps {
            *rate = rate_mul_div(*rate, old_charge, charge);
        }
        self.bucket_packets = rate_mul_div(self.bucket_packets, old_charge, charge);
    }
}

#[cfg(test)]
#[path = "ack_capacity_tests.rs"]
mod tests;
