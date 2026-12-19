pub mod ack {
    pub const ACK_PAYLOAD_LEN: usize = 152;
    pub const ACK_BITMAP_BITS: u64 = 960;
    const HISTORY_BITS: u64 = 262144;
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct AckPolicy {
        pub every_packets: u16,
        pub max_delay_us: u32,
    }
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BitmapAck {
        pub highest: u64,
        pub receipt_base: u64,
        pub sample_seq: u64,
        pub sample_udp_payload_bytes: u16,
        pub delay_us: u32,
        pub ce_count: u64,
        pub bitmap: [u64; 15],
    }
    impl BitmapAck {
        pub fn base(&self) -> u64 {
            self.receipt_base
        }
        pub fn encode(&self) -> [u8; ACK_PAYLOAD_LEN] {
            let mut b = [0; ACK_PAYLOAD_LEN];
            b[..8].copy_from_slice(&self.receipt_base.to_le_bytes());
            b[8..16].copy_from_slice(&self.sample_seq.to_le_bytes());
            b[16..24].copy_from_slice(&self.ce_count.to_le_bytes());
            b[24..28].copy_from_slice(&self.delay_us.to_le_bytes());
            b[28] = 1;
            b[30..32].copy_from_slice(&self.sample_udp_payload_bytes.to_le_bytes());
            for (i, w) in self.bitmap.iter().enumerate() {
                b[32 + i * 8..40 + i * 8].copy_from_slice(&w.to_le_bytes());
            }
            b
        }
        pub fn decode(b: &[u8]) -> Option<Self> {
            if b.len() != ACK_PAYLOAD_LEN || b[28] != 1 || b[29] != 0 || b[30..32] == [0; 2] {
                return None;
            }
            let mut a = Self {
                highest: 0,
                receipt_base: u64::from_le_bytes(b[..8].try_into().ok()?),
                sample_seq: u64::from_le_bytes(b[8..16].try_into().ok()?),
                ce_count: u64::from_le_bytes(b[16..24].try_into().ok()?),
                sample_udp_payload_bytes: u16::from_le_bytes(b[30..32].try_into().ok()?),
                delay_us: u32::from_le_bytes(b[24..28].try_into().ok()?),
                bitmap: [0; 15],
            };
            if a.receipt_base >= crate::sequence::ACK_SPACE
                || a.sample_seq >= crate::sequence::ACK_SPACE
            {
                return None;
            }
            for (i, w) in a.bitmap.iter_mut().enumerate() {
                *w = u64::from_le_bytes(b[32 + i * 8..40 + i * 8].try_into().ok()?);
            }
            a.highest = a.sample_seq;
            for (i, &word) in a.bitmap.iter().enumerate() {
                if word != 0 {
                    let seq = a
                        .receipt_base
                        .checked_add(i as u64 * 64 + 63 - word.leading_zeros() as u64)?;
                    if seq >= crate::sequence::ACK_SPACE {
                        return None;
                    }
                    a.highest = a.highest.max(seq);
                }
            }
            Some(a)
        }
        pub fn contains(&self, seq: u64) -> bool {
            let Some(bit) = seq
                .checked_sub(self.base())
                .filter(|&n| n < ACK_BITMAP_BITS)
            else {
                return false;
            };
            self.bitmap[(bit / 64) as usize] & (1 << (bit % 64)) != 0
        }
        pub fn relevant(&self, waiting: &[u64], lost: &[u64]) -> Self {
            debug_assert_eq!(waiting.len(), lost.len());
            let mut a = self.clone();
            let base = self.base();
            let shift = base % 64;
            for (i, w) in a.bitmap.iter_mut().enumerate() {
                let slot = (base / 64 + i as u64) as usize % waiting.len();
                let mut mask = (waiting[slot] | lost[slot]) >> shift;
                if shift != 0 {
                    let next = (slot + 1) % waiting.len();
                    mask |= (waiting[next] | lost[next]) << (64 - shift);
                }
                *w &= mask;
            }
            a
        }
        pub fn acknowledged(&self) -> impl Iterator<Item = u64> + '_ {
            self.bitmap
                .iter()
                .enumerate()
                .flat_map(move |(i, &word)| {
                    let mut w = word;
                    std::iter::from_fn(move || {
                        if w == 0 {
                            return None;
                        }
                        let bit = w.trailing_zeros();
                        w &= w - 1;
                        Some(self.base() + i as u64 * 64 + bit as u64)
                    })
                })
                .chain((!self.contains(self.sample_seq)).then_some(self.sample_seq))
        }
    }
    #[derive(Debug)]
    pub struct AckReceiver {
        history: Box<[u64]>,
        highest: Option<u64>,
        sample_seq: u64,
        sample_time_ns: u64,
        sample_udp_payload_bytes: u16,
        ce_count: u64,
        pending: u16,
        last_arrival_ns: Option<u64>,
        mean_gap_ns: u64,
        gap_seq: Option<u64>,
        gap_since_ns: u64,
        last_ack_ns: Option<u64>,
        /// (page base, repeats left, fresh): fresh = receipts no ACK has carried yet.
        feedback_pages: std::collections::VecDeque<(u64, u8, bool)>,
    }
    impl Default for AckReceiver {
        fn default() -> Self {
            Self {
                history: vec![0; (HISTORY_BITS / 64) as usize].into_boxed_slice(),
                highest: None,
                sample_seq: 0,
                sample_time_ns: 0,
                sample_udp_payload_bytes: 0,
                ce_count: 0,
                pending: 0,
                last_arrival_ns: None,
                mean_gap_ns: 1_000_000,
                gap_seq: None,
                gap_since_ns: 0,
                last_ack_ns: None,
                feedback_pages: std::collections::VecDeque::new(),
            }
        }
    }
    impl AckReceiver {
        pub fn receive(&mut self, seq: u64, now: u64, ce: bool, timer: &mut u64) -> bool {
            self.receive_with_rtt(seq, now, ce, timer, 0, 1204)
        }
        pub fn receive_with_rtt(
            &mut self,
            seq: u64,
            now: u64,
            ce: bool,
            timer: &mut u64,
            rtt_us: u64,
            wire_bytes: usize,
        ) -> bool {
            let Ok(sample_udp_payload_bytes) = u16::try_from(wire_bytes) else {
                return false;
            };
            if sample_udp_payload_bytes == 0 || seq >= crate::sequence::ACK_SPACE {
                return false;
            }
            let old_highest = self.highest;
            if old_highest.is_some_and(|h| seq < h.saturating_sub(HISTORY_BITS - 1)) {
                return false;
            }
            if let Some(h) = old_highest {
                if seq > h {
                    if seq - h >= HISTORY_BITS {
                        self.history.fill(0);
                    } else {
                        for s in h + 1..=seq {
                            self.history[(s % HISTORY_BITS / 64) as usize] &= !(1 << (s % 64));
                        }
                    }
                }
            }
            let word = &mut self.history[(seq % HISTORY_BITS / 64) as usize];
            let mask = 1 << (seq % 64);
            if *word & mask != 0 {
                let deadline = {
                    self.last_ack_ns.map_or(now, |last| {
                        last.saturating_add((rtt_us * 1000 / 16).max(1_000_000))
                    })
                };
                *timer = (*timer).min(deadline);
                return false;
            }
            *word |= mask;
            self.highest = Some(old_highest.unwrap_or(seq).max(seq));
            self.sample_seq = seq;
            self.sample_time_ns = now;
            self.sample_udp_payload_bytes = sample_udp_payload_bytes;
            if ce {
                self.ce_count = self.ce_count.saturating_add(1);
            }
            let floor = self.highest.unwrap().saturating_sub(HISTORY_BITS - 1);
            self.feedback_pages
                .retain(|&(base, _, _)| base.saturating_add(ACK_BITMAP_BITS) > floor);
            let page = seq / ACK_BITMAP_BITS * ACK_BITMAP_BITS;
            if let Some((_, repeats, fresh)) = self
                .feedback_pages
                .iter_mut()
                .find(|(base, _, _)| *base == page)
            {
                *repeats = 3;
                *fresh = true;
            } else {
                self.feedback_pages.push_back((page, 3, true));
            }
            if let Some(last) = self.last_arrival_ns {
                let gap = now.saturating_sub(last).clamp(1000, 100_000_000);
                self.mean_gap_ns = (self.mean_gap_ns * 7 + gap) / 8;
            }
            self.last_arrival_ns = Some(now);
            let (every_packets, max_delay_us) = self.policy(rtt_us, wire_bytes);
            self.pending = self.pending.saturating_add(1);
            let deadline = {
                let highest = self.highest.unwrap();
                if old_highest.is_some_and(|h| seq > h + 1) && self.gap_seq.is_none() {
                    self.gap_seq = Some(old_highest.unwrap() + 1);
                    self.gap_since_ns = now;
                }
                if let Some(mut gap) = self.gap_seq {
                    gap = gap.max(highest.saturating_sub(HISTORY_BITS - 1));
                    while gap <= highest
                        && self.history[(gap % HISTORY_BITS / 64) as usize] & (1 << (gap % 64)) != 0
                    {
                        gap += 1;
                    }
                    self.gap_seq = (gap <= highest).then_some(gap);
                }
                let mut due = if old_highest.is_none() || self.pending >= every_packets.max(1) {
                    now
                } else {
                    now.saturating_add(max_delay_us as u64 * 1000)
                };
                let reorder_ns = (rtt_us * 1000 / 16).max(1_000_000);
                if ce || self.gap_seq.is_some() {
                    let matured = if ce
                        || self
                            .gap_seq
                            .is_some_and(|gap| highest.saturating_sub(gap) >= 16)
                    {
                        now
                    } else {
                        self.gap_since_ns.saturating_add(reorder_ns).max(now)
                    };
                    let guard_ns = reorder_ns
                        .max((every_packets as u64 * self.mean_gap_ns).min(max_delay_us as u64 * 1000));
                    let earliest = self
                        .last_ack_ns
                        .map_or(matured, |last| matured.max(last.saturating_add(guard_ns)));
                    due = due.min(earliest);
                }
                due
            };
            *timer = (*timer).min(deadline);
            true
        }
        fn policy(&self, rtt_us: u64, wire_bytes: usize) -> (u16, u32) {
            let AckPolicy {
                every_packets,
                max_delay_us,
            } = crate::ship::ACK;
            let pps = 1_000_000_000 / self.mean_gap_ns.max(1);
            let ack_bytes = (crate::stp::CONNECTED_HEADER_SIZE + ACK_PAYLOAD_LEN + 16) as u64;
            let budget_packets = (ack_bytes * 50).div_ceil(wire_bytes.max(1) as u64);
            let minimum = (every_packets as u64).max(budget_packets).clamp(1, 64);
            let n = pps.div_ceil(1000).clamp(minimum, 64);
            let budget_us = n * self.mean_gap_ns / 1000;
            let t = (rtt_us / 8)
                .clamp(1000, max_delay_us.max(1000) as u64)
                .max(budget_us)
                .min(max_delay_us as u64);
            (n as u16, t as u32)
        }
        pub fn ack(&self, now: u64) -> BitmapAck {
            let highest = self.highest.unwrap_or(0);
            let base = self
                .feedback_pages
                .front()
                .map_or(highest.saturating_sub(ACK_BITMAP_BITS - 1), |&(base, _, _)| {
                    base
                });
            let mut bitmap = [0; 15];
            let floor = highest.saturating_sub(HISTORY_BITS - 1);
            for bit in 0..ACK_BITMAP_BITS {
                let seq = base + bit;
                if seq >= floor
                    && seq <= highest
                    && self.history[(seq % HISTORY_BITS / 64) as usize] & (1 << (seq % 64)) != 0
                {
                    bitmap[(bit / 64) as usize] |= 1 << (bit % 64);
                }
            }
            let mut a = BitmapAck {
                highest: self.sample_seq,
                receipt_base: base,
                sample_seq: self.sample_seq,
                delay_us: (now.saturating_sub(self.sample_time_ns) / 1000).min(u32::MAX as u64) as u32,
                sample_udp_payload_bytes: self.sample_udp_payload_bytes,
                ce_count: self.ce_count,
                bitmap,
            };
            a.highest = a.acknowledged().max().unwrap_or(a.sample_seq);
            a
        }
        pub fn sent(&mut self, now: u64) {
            self.pending = 0;
            self.last_ack_ns = Some(now);
            if let Some((page, repeats, _)) = self.feedback_pages.pop_front() {
                if repeats > 1 {
                    self.feedback_pages.push_back((page, repeats - 1, false));
                }
            }
        }
        pub fn feedback_deadline(&self, now: u64) -> u64 {
            if self.feedback_pages.is_empty() {
                u64::MAX
            } else if self.feedback_pages.iter().any(|&(_, _, fresh)| fresh) {
                // One page goes per ACK, round-robin. A page with receipts that no ACK
                // has carried goes at once: else, while an old page still repeats, the
                // newest page is reported only every other ACK and its packets wait two
                // ACK delays (20 ms with timer-driven ACKs at TU 175), past the sender's
                // loss timeout (about SRTT + 1 ms): spurious losses that cut the rate.
                now
            } else {
                now.saturating_add(crate::ship::ACK.max_delay_us as u64 * 1000)
            }
        }
    }
    pub fn update_ce_count(previous: &mut u64, incoming: u64) -> bool {
        if incoming <= *previous {
            return false;
        }
        *previous = incoming;
        true
    }
    pub fn update_ce_count_bounded(previous: &mut u64, incoming: u64, sent: u64) -> bool {
        incoming <= sent && update_ce_count(previous, incoming)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Feedback pages go three times each, round-robin, one per ACK. There is no pooled
        /// exception: the pool window never thins ACK feedback (decision of 2026-12-16).
        #[test]
        fn feedback_pages_repeat_three_times() {
            let mut r = AckReceiver::default();
            let mut timer = u64::MAX;
            assert!(r.receive(5, 1_000_000, false, &mut timer));
            assert!(r.receive(ACK_BITMAP_BITS + 5, 1_000_000, false, &mut timer));
            let mut bases = vec![];
            let mut now = 2_000_000;
            while r.feedback_deadline(now) != u64::MAX {
                bases.push(r.ack(now).receipt_base);
                r.sent(now);
                now += 1_000_000;
            }
            let p = ACK_BITMAP_BITS;
            assert_eq!(bases, vec![0, p, 0, p, 0, p]);
        }
    }
}
pub mod sequence {
    //! Connected packet nonces: dense data [0,2^63), independent ACK [2^63,2^64). The wire carries low 31 counter bits; ACK
    //! class restores bit 63 internally.
    pub const ACK_SPACE: u64 = 1 << 63;
    const REPLAY_BITS: u64 = 262144;
    pub const COUNTER_MASK: u32 = 0x7fff_ffff;
    const COUNTER_CYCLE: u64 = 1 << 31;
    const MAX_COUNTER: u64 = ACK_SPACE - 2;
    /// Nearest legal full counter to the largest authenticated counter (initially 0). At an exact half-cycle tie choose the
    /// smaller counter. No wrap at either end.
    pub fn reconstruct(low: u32, largest: Option<u64>, ack: bool) -> u64 {
        let anchor = largest.unwrap_or(0) & !ACK_SPACE;
        let base = (anchor & !(COUNTER_CYCLE - 1)) | (low & COUNTER_MASK) as u64;
        let mut best = None;
        for candidate in [
            base.checked_sub(COUNTER_CYCLE),
            Some(base),
            base.checked_add(COUNTER_CYCLE),
        ]
        .into_iter()
        .flatten()
        {
            if candidate > MAX_COUNTER {
                continue;
            }
            if best
                .is_none_or(|b: u64| (candidate.abs_diff(anchor), candidate) < (b.abs_diff(anchor), b))
            {
                best = Some(candidate);
            }
        }
        best.expect("every low counter has a legal representative") | if ack { ACK_SPACE } else { 0 }
    }
    pub fn to_wire(nonce: u64) -> u64 {
        nonce
    }
    pub fn is_ack_space(wire: u64) -> bool {
        wire & ACK_SPACE != 0
    }
    #[derive(Debug, Clone)]
    struct Space {
        highest: Option<u64>,
        history: Box<[u64]>,
    }
    impl Default for Space {
        fn default() -> Self {
            Self {
                highest: None,
                history: vec![0; (REPLAY_BITS / 64) as usize].into_boxed_slice(),
            }
        }
    }
    impl Space {
        fn fresh(&self, seq: u64) -> bool {
            let Some(h) = self.highest else { return true };
            if seq > h {
                return true;
            }
            seq >= h.saturating_sub(REPLAY_BITS - 1)
                && self.history[(seq % REPLAY_BITS / 64) as usize] & (1 << (seq % 64)) == 0
        }
        fn commit(&mut self, seq: u64) -> bool {
            if let Some(h) = self.highest {
                if seq < h.saturating_sub(REPLAY_BITS - 1) {
                    return false;
                }
                if seq > h {
                    if seq - h >= REPLAY_BITS {
                        self.history.fill(0);
                    } else {
                        for s in h + 1..=seq {
                            self.history[(s % REPLAY_BITS / 64) as usize] &= !(1 << (s % 64));
                        }
                    }
                }
            }
            let word = &mut self.history[(seq % REPLAY_BITS / 64) as usize];
            let bit = 1 << (seq % 64);
            if *word & bit != 0 {
                return false;
            }
            *word |= bit;
            self.highest = Some(self.highest.unwrap_or(seq).max(seq));
            true
        }
    }
    #[derive(Debug, Clone, Default)]
    pub struct ReceiveSequences {
        data: Space,
        ack: Space,
        authenticated: [Option<u64>; 2],
    }
    impl ReceiveSequences {
        pub fn candidate(&self, wire: u64) -> u64 {
            wire
        }
        pub fn compact_candidate(&self, wire: u32, ack: bool) -> u64 {
            reconstruct(wire, self.authenticated[ack as usize], ack)
        }
        pub fn authenticated(&mut self, nonce: u64) {
            let anchor = &mut self.authenticated[is_ack_space(nonce) as usize];
            let counter = nonce & !ACK_SPACE;
            *anchor = Some(anchor.unwrap_or(counter).max(counter));
        }
        pub(crate) fn fresh(&self, nonce: u64) -> bool {
            if nonce & ACK_SPACE != 0 {
                self.ack.fresh(nonce & !ACK_SPACE)
            } else {
                self.data.fresh(nonce)
            }
        }
        pub fn commit(&mut self, nonce: u64) -> bool {
            if nonce & ACK_SPACE != 0 {
                self.ack.commit(nonce & !ACK_SPACE)
            } else {
                self.data.commit(nonce)
            }
        }
    }
}
pub mod receive_memory {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    #[derive(Debug)]
    pub struct ReceiveMemoryBudget {
        limit: usize,
        used: AtomicUsize,
        peak: AtomicUsize,
        parent: Option<Arc<Self>>,
        workers: AtomicUsize,
        worker_peak: AtomicUsize,
        worker_limit: usize,
    }
    impl ReceiveMemoryBudget {
        pub fn new(limit: usize) -> Arc<Self> {
            Arc::new(Self {
                limit,
                ..Default::default()
            })
        }
        pub(crate) fn connection_with_limit(parent: &Arc<Self>, limit: usize) -> Arc<Self> {
            assert!(
                limit <= parent.limit,
                "connection receive cap exceeds process budget"
            );
            Arc::new(Self {
                limit,
                parent: Some(parent.clone()),
                ..Default::default()
            })
        }
        pub(crate) fn with_worker_limit(mut self: Arc<Self>, limit: usize) -> Arc<Self> {
            assert!(limit <= crate::stp::MAX_FEC_DECODE_WORKERS);
            Arc::get_mut(&mut self)
                .expect("configure worker limit before sharing budget")
                .worker_limit = limit;
            self
        }
        pub(crate) fn acquire_worker(&self) -> bool {
            if let Ok(old) = self
                .workers
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    (n < self.worker_limit).then_some(n + 1)
                })
            {
                self.worker_peak.fetch_max(old + 1, Ordering::Relaxed);
                true
            } else {
                false
            }
        }
        pub(crate) fn worker_peak(&self) -> usize {
            self.worker_peak.load(Ordering::Relaxed)
        }
        pub(crate) fn release_worker(&self) {
            self.workers.fetch_sub(1, Ordering::AcqRel);
        }
        pub(crate) fn worker_limit_reached(&self) -> bool {
            self.workers.load(Ordering::Acquire) >= self.worker_limit
        }
        /// No charged receive memory and no decode worker.
        pub(crate) fn holds_nothing(&self) -> bool {
            self.used.load(Ordering::Acquire) == 0 && self.workers.load(Ordering::Acquire) == 0
        }
        pub fn limit(&self) -> usize {
            self.limit
        }
        pub fn used(&self) -> usize {
            self.used.load(Ordering::Acquire)
        }
        pub fn peak(&self) -> usize {
            self.peak.load(Ordering::Acquire)
        }
        pub(crate) fn reserve(self: &Arc<Self>, bytes: usize) -> Option<Reservation> {
            self.acquire(bytes).then(|| Reservation {
                budget: self.clone(),
                bytes,
            })
        }
        fn acquire(&self, bytes: usize) -> bool {
            if self.parent.as_ref().is_some_and(|p| !p.acquire(bytes)) {
                return false;
            }
            if let Ok(old) = self
                .used
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                    used.checked_add(bytes).filter(|&n| n <= self.limit)
                })
            {
                self.peak.fetch_max(old + bytes, Ordering::Relaxed);
                true
            } else {
                if let Some(p) = &self.parent {
                    p.release(bytes);
                }
                false
            }
        }
        fn release(&self, bytes: usize) {
            self.used.fetch_sub(bytes, Ordering::AcqRel);
            if let Some(p) = &self.parent {
                p.release(bytes);
            }
        }
    }
    impl Default for ReceiveMemoryBudget {
        fn default() -> Self {
            Self {
                limit: 4 << 30,
                used: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                parent: None,
                workers: AtomicUsize::new(0),
                worker_peak: AtomicUsize::new(0),
                worker_limit: crate::stp::MAX_FEC_DECODE_WORKERS,
            }
        }
    }
    #[derive(Debug)]
    pub(crate) struct Reservation {
        budget: Arc<ReceiveMemoryBudget>,
        bytes: usize,
    }
    impl Reservation {
        pub(crate) fn shrink(&mut self, bytes: usize) {
            assert!(bytes <= self.bytes);
            self.budget.release(self.bytes - bytes);
            self.bytes = bytes;
        }
        pub(crate) fn grow(&mut self, bytes: usize) -> bool {
            if bytes <= self.bytes {
                return true;
            }
            if !self.budget.acquire(bytes - self.bytes) {
                return false;
            }
            self.bytes = bytes;
            true
        }
        pub(crate) fn bytes(&self) -> usize {
            self.bytes
        }
        pub(crate) fn absorb(&mut self, mut donor: Reservation) -> Result<(), Reservation> {
            if !Arc::ptr_eq(&self.budget, &donor.budget) {
                return Err(donor);
            }
            let Some(bytes) = self.bytes.checked_add(donor.bytes) else {
                return Err(donor);
            };
            self.bytes = bytes;
            donor.bytes = 0;
            Ok(())
        }
    }
    impl Drop for Reservation {
        fn drop(&mut self) {
            self.budget.release(self.bytes);
        }
    }
}
pub(crate) mod mtu_recovery {
    //! Time-driven reachability recovery, independent of application message sizes. Records are only consulted after native
    //! authenticated first-positive ACK admission.
    /// The encrypted ACK datagram: connected header + ACK plaintext + AEAD tag (174).
    const ACK_DATAGRAM: u64 =
        (crate::stp::CONNECTED_HEADER_SIZE + crate::ack::ACK_PAYLOAD_LEN + 16) as u64;
    /// The minimum TU, in UDP payload bytes: the one number behind the TU a connection
    /// starts with, the floor recovery lowers to, the size of the small reachability and
    /// outage probes, the receiver's cut-off for non-ACK packets
    /// (`stp::MIN_CONNECTED_PAYLOAD`) and the FEC geometry base (`stp::FEC_MIN_BLOCK_BYTES`
    /// and everything derived from it). Any value from `ACK_DATAGRAM + 1` (packet class is
    /// told by size) up to `STARTUP_TU` is valid; it is the smallest, 175.
    pub(crate) const MIN_TU: u64 = ACK_DATAGRAM + 1;
    const _: () = assert!(MIN_TU > ACK_DATAGRAM, "MIN_TU must exceed the encrypted ACK datagram");
    const _: () = assert!(MIN_TU <= STARTUP_TU, "MIN_TU above the startup trial");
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
    // Candidate -> Issued (first STARTUP_TU trial) -> on its declared loss Retry -> RetryIssued
    // (the one prompt resend); a promoted success of either goes to Prompt.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Startup {
        Candidate,
        Issued,
        Retry,
        RetryIssued,
        Prompt,
        Done,
    }
    pub(crate) const STARTUP_TU: u64 = 1204;
    const STARTUP_PROMPT_TU: u64 = 1452;
    impl Recovery {
        pub(crate) fn new_connection(now: u64, ceiling: u64) -> Self {
            // A connection starts at MIN_TU (pqIK3: at its 448-byte handshake datagram size,
            // set by the caller). Below STARTUP_TU it assesses the path with the
            // STARTUP_TU trial first; at STARTUP_TU that trial is moot, so it starts as if the
            // trial had succeeded and goes straight to the prompt STARTUP_PROMPT_TU step.
            let (startup, geometry_guard) = if ceiling <= MIN_TU {
                (Startup::Done, GeometryGuard::Done)
            } else if MIN_TU < STARTUP_TU {
                (Startup::Candidate, GeometryGuard::FirstTrial)
            } else if ceiling > STARTUP_TU {
                (Startup::Prompt, GeometryGuard::PromptSecond)
            } else {
                (Startup::Done, GeometryGuard::Done)
            };
            Self {
                startup,
                geometry_guard,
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
                MIN_TU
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
            self.probe_current = bytes == MIN_TU;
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
                // The initial TU is MIN_TU, or the 448-byte handshake size for pqIK3.
                Startup::Candidate if current < STARTUP_TU && last == 0 => (STARTUP_TU, due),
                // One lost datagram is weak evidence: resend the trial at once, without the
                // send-attempt floor. Its first loss recorded no failed-size bound.
                Startup::Retry if current < STARTUP_TU => (STARTUP_TU, self.upward_after.max(last)),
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
            matches!(
                self.startup,
                Startup::Candidate | Startup::Issued | Startup::Retry | Startup::RetryIssued
            )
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
            self.startup = match self.startup {
                Startup::Candidate if size == STARTUP_TU.min(self.ceiling) => Startup::Issued,
                Startup::Retry if size == STARTUP_TU.min(self.ceiling) => Startup::RetryIssued,
                _ => Startup::Done,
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
            if matches!(self.startup, Startup::Issued | Startup::RetryIssued) {
                self.startup = if promoted && size == STARTUP_TU && self.ceiling > STARTUP_TU {
                    Startup::Prompt
                } else {
                    Startup::Done
                };
            }
        }
        /// The upward probe of `size` was declared lost. The first startup trial's loss arms its
        /// one prompt retry and returns true: the caller records no failed-size bound and no
        /// upward failure for it. Any other loss finishes the attempt and returns false.
        pub(crate) fn upward_lost(&mut self, size: u64) -> bool {
            if self.startup == Startup::Issued && size == STARTUP_TU.min(self.ceiling) {
                self.startup = Startup::Retry;
                return true;
            }
            self.upward_finished(size, false);
            false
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
            if sent.bytes as u64 > MIN_TU
                && (sent.ordinary || (sent.generic && sent.bytes as u64 == current_tu))
            {
                self.last_large_progress = now;
                return false;
            }
            if sent.bytes as u64 != MIN_TU {
                return false;
            }
            self.ready(now, current_tu)
        }
        pub(crate) fn ready(&self, now: u64, current_tu: u64) -> bool {
            if current_tu <= MIN_TU || !self.large_stalled(now) {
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
                if r.acknowledged && r.bytes as u64 == MIN_TU && age <= max_proof_age {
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
        /// Outage resumption keeps the current TU (spec 3.16.3), and outage probe loss is
        /// ignored outage loss (3.16.2). A stalled peer can drop the current-TU outage probes
        /// and later receipt the small ones; restart the blackhole evidence window so only
        /// probes sent after resumption count toward a downshift.
        pub(crate) fn outage_resumed(&mut self, now: u64) {
            self.last_large_progress = now;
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
}
pub(crate) mod encoding {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    pub(crate) fn encode(input: &[u8]) -> String {
        let mut out = String::with_capacity(input.len().saturating_add(2) / 3 * 4);
        for chunk in input.chunks(3) {
            let a = chunk[0];
            out.push(ALPHABET[(a >> 2) as usize] as char);
            let b = chunk.get(1).copied().unwrap_or(0);
            out.push(ALPHABET[(((a & 3) << 4) | (b >> 4)) as usize] as char);
            if chunk.len() > 1 {
                let c = chunk.get(2).copied().unwrap_or(0);
                out.push(ALPHABET[(((b & 15) << 2) | (c >> 6)) as usize] as char);
                if chunk.len() > 2 {
                    out.push(ALPHABET[(c & 63) as usize] as char);
                }
            }
        }
        out
    }
    fn digit(byte: u8) -> Option<u8> {
        Some(match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        })
    }
    pub(crate) fn decode(input: &str) -> Option<Vec<u8>> {
        let bytes = input.as_bytes();
        if bytes.len() % 4 == 1 {
            return None;
        }
        let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
        for chunk in bytes.chunks(4) {
            let a = digit(chunk[0])?;
            let b = digit(chunk[1])?;
            out.push((a << 2) | (b >> 4));
            if chunk.len() == 2 {
                if b & 15 != 0 {
                    return None;
                }
                continue;
            }
            let c = digit(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk.len() == 3 {
                if c & 3 != 0 {
                    return None;
                }
                continue;
            }
            out.push((c << 6) | digit(chunk[3])?);
        }
        Some(out)
    }
}
