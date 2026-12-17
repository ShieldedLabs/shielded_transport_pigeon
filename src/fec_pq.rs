//! FEC for the post-quantum (`pqIK3`) connect magic: Wirehair V3 with the PQ profile ("WHV3PQ26").
//!
//! The Noise IK magic keeps Wirehair V1 (`crate::fec`); nothing here is used on that path.
//!
//! Rules (PROTOCOL.md, "PQ FEC"):
//! - symbol size S is a multiple of 64 in `MIN_SYMBOL..=MAX_SYMBOL` (576..=16384), carried as `S/64 - 1` in one byte;
//! - a unit holds at most `UNIT_CAP` (32 MiB) bytes and `MAX_K` (60,000) symbols; 60,000 x 576 >= 32 MiB, so every
//!   S admits a full unit, and every non-last unit of a segmented message is exactly `UNIT_CAP` bytes;
//! - a unit of one symbol (K = 1, only the last unit of a segmented message) is a repetition code: block 0 is the
//!   unit, every repair id carries the unit zero-padded to S;
//! - when a datagram cannot carry one S-byte symbol, the symbol travels as `n` pieces (see [`piece_plan`]).
//!
//! The codec's keys depend only on K, so one [`w3::EncoderPlan`] per K serves every message of that K at any S.
//! Plans of small K are cached process-wide ([`cached_plan`]).
use crate::wirehair3 as w3;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Unit cap C: the largest single unit and the exact length of every non-last unit of a segmented message.
pub const UNIT_CAP: usize = 32 << 20;
/// Smallest PQ symbol: the least multiple of 64 with `MAX_K * S >= UNIT_CAP`.
pub const MIN_SYMBOL: usize = 576;
/// Largest PQ symbol (16 KiB); `S/64 - 1` then fits one byte.
pub const MAX_SYMBOL: usize = 16384;
pub const SYMBOL_ALIGN: usize = 64;
/// Most source symbols per unit.
pub const MAX_K: usize = 60_000;
/// Rows a decoder keeps beyond K before it gives up on a unit.
pub const DECODER_EXTRA_ROWS: u32 = 24;
/// Plans are cached for K up to this (the inline, small-message range).
pub const PLAN_CACHE_MAX_K: usize = 256;
/// Most cached plans (LRU).
pub const PLAN_CACHE_ENTRIES: usize = 64;

const _: () = assert!(MAX_K * MIN_SYMBOL >= UNIT_CAP && MAX_K * (MIN_SYMBOL - SYMBOL_ALIGN) < UNIT_CAP);

pub fn valid_symbol(s: usize) -> bool {
    s % SYMBOL_ALIGN == 0 && (MIN_SYMBOL..=MAX_SYMBOL).contains(&s)
}
/// Wire code of S (`S/64 - 1`).
pub fn symbol_code(s: usize) -> Option<u8> {
    valid_symbol(s).then(|| (s / SYMBOL_ALIGN - 1) as u8)
}
/// S from its wire code; `None` for codes below `MIN_SYMBOL`.
pub fn symbol_from_code(code: u8) -> Option<usize> {
    let s = (code as usize + 1) * SYMBOL_ALIGN;
    valid_symbol(s).then_some(s)
}
/// Sender's S for a datagram with `room` bytes for symbol data: the largest valid S that fits, rounded down to a
/// multiple of 64, or `MIN_SYMBOL` (sent in pieces) when not even that fits.
pub fn symbol_for_room(room: usize) -> usize {
    (room / SYMBOL_ALIGN * SYMBOL_ALIGN).clamp(MIN_SYMBOL, MAX_SYMBOL)
}
/// Source symbols of a unit, `None` when the unit is invalid (K = 1 is valid here; callers restrict it).
pub fn block_count(len: usize, s: usize) -> Option<usize> {
    if !valid_symbol(s) || len == 0 || len > UNIT_CAP {
        return None;
    }
    let k = len.div_ceil(s);
    (k <= MAX_K).then_some(k)
}
/// Units of a message of `total` bytes.
pub fn unit_count(total: usize) -> usize {
    total.div_ceil(UNIT_CAP)
}
/// `(offset, len)` of unit `index` of a `total`-byte message.
pub fn unit_extent(total: usize, index: usize) -> Option<(usize, usize)> {
    let offset = index.checked_mul(UNIT_CAP)?;
    (offset < total).then(|| (offset, (total - offset).min(UNIT_CAP)))
}

/// How one S-byte symbol is split into datagrams. `first_room` and `cont_room` are the symbol bytes a first piece
/// and a continuation piece can carry. Returns `(n, base, extra)`: `n` pieces; piece `j` holds `base` bytes, plus one
/// for the last `extra` pieces (`j >= n - extra`), so pieces differ by at most one byte and the first (the one with
/// the larger header) is never the bigger one. `n == 1` when the symbol fits a first piece. `None` if `n` would
/// exceed `MAX_PIECES` or a room is zero.
pub fn piece_plan(s: usize, first_room: usize, cont_room: usize) -> Option<(usize, usize, usize)> {
    if first_room == 0 || cont_room == 0 {
        return None;
    }
    if s <= first_room {
        return Some((1, s, 0));
    }
    let room = first_room.min(cont_room);
    let n = s.div_ceil(room);
    (n <= MAX_PIECES).then(|| (n, s / n, s % n))
}
/// `(start, len)` of piece `j` under `piece_plan`'s `(n, base, extra)`.
pub fn piece_range(n: usize, base: usize, extra: usize, j: usize) -> (usize, usize) {
    let small = n - extra;
    if j < small {
        (j * base, base)
    } else {
        (small * base + (j - small) * (base + 1), base + 1)
    }
}
/// Receive memory reserved per PQ connection for partial symbols (pieces awaiting the rest of their chain).
pub const PIECE_STATE_BYTES: usize = PIECE_SLOTS * (MIN_SYMBOL + 128);
/// Most partial pieces a PQ connection holds; the oldest is evicted first.
pub const PIECE_SLOTS: usize = 64;
/// Most pieces per symbol: MIN_SYMBOL over the smallest piece room STP allows (TU 175) stays below this.
pub const MAX_PIECES: usize = 8;

/// Effective symbol loss when each symbol needs all `n` of its datagrams: `1 - (1 - p)^n`. Exactly `p` for `n <= 1`.
pub fn symbol_loss(p: f64, n: usize) -> f64 {
    if n <= 1 || !(p > 0.0) {
        return p;
    }
    1.0 - (1.0 - p.min(1.0)).powi(n as i32)
}
/// The same in parts per million (the unit STP's repair planning uses). Identity for `n <= 1`.
pub fn symbol_loss_ppm(ppm: u32, n: usize) -> u32 {
    if n <= 1 {
        return ppm;
    }
    (symbol_loss(ppm as f64 / 1e6, n) * 1e6).round().min(1e6) as u32
}

static PLANS: Mutex<Vec<(u32, Arc<w3::EncoderPlan>)>> = Mutex::new(Vec::new());
static PLAN_HITS: AtomicU64 = AtomicU64::new(0);
static PLAN_MISSES: AtomicU64 = AtomicU64::new(0);

/// `(hits, misses)` of the plan cache since process start.
pub fn plan_cache_stats() -> (u64, u64) {
    (PLAN_HITS.load(Ordering::Relaxed), PLAN_MISSES.load(Ordering::Relaxed))
}
/// The PQ encoder plan for K (`2..=PLAN_CACHE_MAX_K`), from the LRU cache or built and cached.
pub fn cached_plan(k: usize) -> Option<Arc<w3::EncoderPlan>> {
    if !(2..=PLAN_CACHE_MAX_K).contains(&k) {
        return None;
    }
    {
        let mut plans = PLANS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = plans.iter().position(|(pk, _)| *pk as usize == k) {
            let hit = plans.remove(i);
            let plan = hit.1.clone();
            plans.push(hit);
            PLAN_HITS.fetch_add(1, Ordering::Relaxed);
            return Some(plan);
        }
    }
    PLAN_MISSES.fetch_add(1, Ordering::Relaxed);
    let desc = w3::Descriptor::new_pq((k * MIN_SYMBOL) as u64, MIN_SYMBOL as u32).ok()?;
    let plan = Arc::new(w3::EncoderPlan::new(desc).ok()?);
    let mut plans = PLANS.lock().unwrap_or_else(|e| e.into_inner());
    if !plans.iter().any(|(pk, _)| *pk as usize == k) {
        if plans.len() >= PLAN_CACHE_ENTRIES {
            plans.remove(0);
        }
        plans.push((k as u32, plan.clone()));
    }
    Some(plan)
}

/// Extends a borrow of data owned by an `Arc` held next to the borrower.
///
/// SAFETY (callers): the `Arc` is stored in the same struct as the borrower, declared AFTER it (so dropped after it),
/// never replaced while the borrower lives, and its contents are never mutated (it is shared).
#[allow(unsafe_code)]
fn extend<T: ?Sized>(r: &T) -> &'static T {
    unsafe { &*(r as *const T) }
}

/// A finished PQ encoder for one unit.
pub struct Encoder {
    // Field order matters: `enc` borrows `plan` and `message` and must drop first.
    enc: Option<w3::Encoder<'static>>,
    _plan: Option<Arc<w3::EncoderPlan>>,
    message: Arc<Vec<u8>>,
    start: usize,
    len: usize,
    s: usize,
}
impl Encoder {
    fn unit(&self) -> &[u8] {
        &self.message[self.start..self.start + self.len]
    }
    /// Writes block `id` into `out` (at least S bytes); returns its length.
    pub fn block_into(&self, id: u32, out: &mut [u8]) -> Option<usize> {
        if out.len() < self.s {
            return None;
        }
        match &self.enc {
            Some(enc) => enc.emit_packet_into(id, out).ok(),
            None => {
                let unit = self.unit();
                out[..unit.len()].copy_from_slice(unit);
                if id == 0 {
                    return Some(unit.len());
                }
                out[unit.len()..self.s].fill(0);
                Some(self.s)
            }
        }
    }
}

enum JobState {
    Start,
    Running(w3::EncoderJob<'static>),
    Done(Encoder),
    Failed,
}
/// Builds an [`Encoder`] in bounded steps on the caller's thread. Small K use a cached plan and finish in the first
/// step; larger K run a Wirehair V3 [`w3::EncoderJob`] under the caller's [`crate::wirehair::EncodeBudget`].
pub struct EncodeJob {
    // Field order matters: `state` may borrow `message`.
    state: JobState,
    message: Arc<Vec<u8>>,
    start: usize,
    len: usize,
    s: usize,
    k: usize,
}
#[allow(unsafe_code)]
unsafe impl Send for EncodeJob {}
#[allow(unsafe_code)]
unsafe impl Send for Encoder {}
impl EncodeJob {
    /// A job for `message[start..start + len]` at symbol size `s`; `None` for an invalid unit.
    pub fn new(message: Arc<Vec<u8>>, start: usize, len: usize, s: usize) -> Option<Self> {
        let k = block_count(len, s)?;
        if start.checked_add(len)? > message.len() {
            return None;
        }
        Some(Self { state: JobState::Start, message, start, len, s, k })
    }
    pub fn run(&mut self, budget: &mut crate::wirehair::EncodeBudget) -> crate::wirehair::JobPoll {
        use crate::wirehair::{JobPoll, WirehairResult};
        loop {
            match &mut self.state {
                JobState::Done(_) => return JobPoll::Ready,
                JobState::Failed => return JobPoll::Failed(WirehairResult::Error),
                JobState::Running(job) => {
                    return match job.run(budget) {
                        w3::JobPoll::Pending => JobPoll::Pending,
                        w3::JobPoll::Failed(_) => {
                            self.state = JobState::Failed;
                            JobPoll::Failed(WirehairResult::Error)
                        }
                        w3::JobPoll::Ready => {
                            let JobState::Running(job) = std::mem::replace(&mut self.state, JobState::Failed) else {
                                unreachable!()
                            };
                            if let Some(enc) = job.into_encoder() {
                                self.state = JobState::Done(self.encoder(Some(enc), None));
                            }
                            continue;
                        }
                    };
                }
                JobState::Start => {
                    if !budget.take() {
                        return JobPoll::Pending;
                    }
                    self.state = self.start_state();
                }
            }
        }
    }
    fn encoder(&self, enc: Option<w3::Encoder<'static>>, plan: Option<Arc<w3::EncoderPlan>>) -> Encoder {
        Encoder { enc, _plan: plan, message: self.message.clone(), start: self.start, len: self.len, s: self.s }
    }
    fn start_state(&self) -> JobState {
        if self.k == 1 {
            return JobState::Done(self.encoder(None, None));
        }
        let Ok(desc) = w3::Descriptor::new_pq(self.len as u64, self.s as u32) else {
            return JobState::Failed;
        };
        // The unit's bytes live in `self.message` (heap, shared, immutable), which outlives `state`.
        let unit = extend(&self.message[self.start..self.start + self.len]);
        if let Some(plan) = cached_plan(self.k) {
            let p = extend(&*plan);
            return match w3::Encoder::with_pq_plan(p, desc, unit) {
                Ok(enc) => JobState::Done(self.encoder(Some(enc), Some(plan))),
                Err(_) => JobState::Failed,
            };
        }
        match w3::EncoderJob::new(desc, unit) {
            Ok(job) => JobState::Running(job),
            Err(_) => JobState::Failed,
        }
    }
    /// The encoder once [`Self::run`] returned `Ready`.
    pub fn finish(self) -> Option<Encoder> {
        let Self { state, .. } = self;
        match state {
            JobState::Done(e) => Some(e),
            _ => None,
        }
    }
}

/// Memory a [`Decoder`] for this unit may hold, including its output.
pub fn decoder_charge(len: usize, s: usize) -> Option<usize> {
    let k = block_count(len, s)?;
    if k == 1 {
        return len.checked_add(4096);
    }
    let desc = w3::Descriptor::new_pq(len as u64, s as u32).ok()?;
    let r = w3::Decoder::requirements(&desc, DECODER_EXTRA_ROWS);
    usize::try_from(r.arena_bytes).ok()?.checked_add(len)?.checked_add(4096)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Push {
    NeedMore,
    Done,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushError {
    /// Wrong length or conflicting duplicate: ignore the packet.
    BadBlock,
    /// The unit cannot be decoded any more.
    Failed,
}
/// A PQ decoder for one unit (single-threaded; decode workers run one per unit).
pub struct Decoder {
    len: usize,
    s: usize,
    k: usize,
    dec: Option<w3::Decoder>,
    single: Option<Vec<u8>>,
}
impl Decoder {
    pub fn new(len: usize, s: usize) -> Option<Self> {
        let k = block_count(len, s)?;
        let dec = if k == 1 {
            None
        } else {
            Some(w3::Decoder::new(w3::Descriptor::new_pq(len as u64, s as u32).ok()?, DECODER_EXTRA_ROWS).ok()?)
        };
        Some(Self { len, s, k, dec, single: None })
    }
    /// Length of block `id`.
    pub fn block_len(len: usize, s: usize, id: u32) -> usize {
        let k = len.div_ceil(s);
        if (id as usize) + 1 < k || id as usize >= k {
            s
        } else {
            len - (k - 1) * s
        }
    }
    pub fn add(&mut self, id: u32, data: &[u8]) -> Result<Push, PushError> {
        if data.len() != Self::block_len(self.len, self.s, id) {
            return Err(PushError::BadBlock);
        }
        let Some(dec) = &mut self.dec else {
            if id != 0 && data[self.len..].iter().any(|&b| b != 0) {
                return Err(PushError::BadBlock);
            }
            match &self.single {
                Some(have) if have[..] != data[..self.len] => return Err(PushError::BadBlock),
                Some(_) => {}
                None => self.single = Some(data[..self.len].to_vec()),
            }
            return Ok(Push::Done);
        };
        if dec.is_decoded() {
            return Ok(Push::Done);
        }
        match dec.push_packet(id, data) {
            Ok(w3::DecodeStatus::Decoded) => Ok(Push::Done),
            Ok(w3::DecodeStatus::NeedMore) => Ok(Push::NeedMore),
            Err(w3::Error::PoolFull) => Err(PushError::Failed),
            Err(w3::Error::InvalidSize | w3::Error::BadSeed | w3::Error::UnsupportedProfile) => Err(PushError::Failed),
            Err(_) => Err(PushError::BadBlock),
        }
    }
    pub fn is_done(&self) -> bool {
        match &self.dec {
            Some(d) => d.is_decoded(),
            None => self.single.is_some(),
        }
    }
    /// Writes the decoded unit into `out` (`len` bytes).
    pub fn recover_into(&self, out: &mut [u8]) -> bool {
        if out.len() != self.len {
            return false;
        }
        match (&self.dec, &self.single) {
            (Some(d), _) => d.is_decoded() && d.recover_into(out).is_ok(),
            (None, Some(v)) => {
                out.copy_from_slice(v);
                true
            }
            _ => false,
        }
    }
    pub fn k(&self) -> usize {
        self.k
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wirehair::{EncodeBudget, JobPoll};

    fn message(len: usize, seed: u64) -> Arc<Vec<u8>> {
        let mut x = seed | 1;
        Arc::new(
            (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x >> 32) as u8
                })
                .collect(),
        )
    }
    fn encoder(msg: &Arc<Vec<u8>>, start: usize, len: usize, s: usize) -> (Encoder, usize) {
        let mut job = EncodeJob::new(msg.clone(), start, len, s).expect("job");
        let mut calls = 0;
        loop {
            calls += 1;
            match job.run(&mut EncodeBudget::steps(4)) {
                JobPoll::Pending => assert!(calls < 10_000_000),
                JobPoll::Ready => return (job.finish().expect("encoder"), calls),
                JobPoll::Failed(e) => panic!("encode failed {e:?}"),
            }
        }
    }
    /// Sends ids skipping every `drop_every`-th (0 = none) until decoded; returns ids used.
    fn round_trip(len: usize, s: usize, drop_every: u32) -> u32 {
        let msg = message(len, len as u64 ^ s as u64);
        let (enc, _) = encoder(&msg, 0, len, s);
        let mut dec = Decoder::new(len, s).expect("decoder");
        let mut buf = vec![0u8; s];
        let mut used = 0;
        for id in 0u32.. {
            if drop_every != 0 && id % drop_every == 0 {
                continue;
            }
            let n = enc.block_into(id, &mut buf).expect("block");
            assert_eq!(n, Decoder::block_len(len, s, id));
            used += 1;
            match dec.add(id, &buf[..n]) {
                Ok(Push::Done) => break,
                Ok(Push::NeedMore) => {}
                Err(e) => panic!("push {e:?} len={len} s={s} id={id}"),
            }
            assert!(id < 4 * MAX_K as u32);
        }
        let mut out = vec![0u8; len];
        assert!(dec.recover_into(&mut out));
        assert!(out == msg[..], "len={len} s={s}");
        used
    }

    #[test]
    fn symbol_codes() {
        assert_eq!(symbol_code(576), Some(8));
        assert_eq!(symbol_code(16384), Some(255));
        assert_eq!(symbol_code(1408), Some(21));
        for bad in [0, 63, 512, 575, 577, 600, 1400, 16448] {
            assert_eq!(symbol_code(bad), None, "{bad}");
            assert!(block_count(4096, bad).is_none(), "{bad}");
            assert!(Decoder::new(4096, bad).is_none(), "{bad}");
            assert!(EncodeJob::new(message(4096, 1), 0, 4096, bad).is_none(), "{bad}");
        }
        for code in 0..8u8 {
            assert_eq!(symbol_from_code(code), None);
        }
        for code in 8..=255u8 {
            assert_eq!(symbol_code(symbol_from_code(code).unwrap()), Some(code));
        }
        assert_eq!(symbol_for_room(1430 - 20), 1408);
        assert_eq!(symbol_for_room(100), MIN_SYMBOL);
        assert_eq!(symbol_for_room(1 << 20), MAX_SYMBOL);
    }

    #[test]
    fn unit_limits() {
        assert_eq!(block_count(UNIT_CAP, MIN_SYMBOL), Some(58255));
        assert_eq!(block_count(UNIT_CAP + 1, MAX_SYMBOL), None);
        assert_eq!(block_count(0, 1024), None);
        assert_eq!(block_count(1, 1024), Some(1));
        assert_eq!(unit_count(UNIT_CAP), 1);
        assert_eq!(unit_count(UNIT_CAP + 1), 2);
        assert_eq!(unit_extent(UNIT_CAP + 1, 1), Some((UNIT_CAP, 1)));
        assert_eq!(unit_extent(UNIT_CAP + 1, 2), None);
        // K > MAX_K is unreachable with valid S; the codec itself refuses it too.
        assert!(w3::Descriptor::new_pq(60_001 * 64, 64).is_err());
    }

    #[test]
    fn round_trips() {
        for (len, s) in [(1409, 1408), (2 * 1408, 1408), (2 * 1408 + 1, 1408), (5000, 576), (100_000, 1152), (300_000, 1408)] {
            round_trip(len, s, 0);
            round_trip(len, s, 3);
        }
    }

    #[test]
    fn round_trip_one_mib_with_loss() {
        let used = round_trip(1 << 20, 1408, 7);
        assert!(used as usize >= (1usize << 20).div_ceil(1408));
    }

    #[test]
    fn systematic_blocks_are_message_slices() {
        for (len, s) in [(3000, 1408), (5000, 576), (70_000, 1408)] {
            let msg = message(len, 5);
            let (enc, _) = encoder(&msg, 0, len, s);
            let mut buf = vec![0u8; s];
            for id in 0..len.div_ceil(s) {
                let n = enc.block_into(id as u32, &mut buf).unwrap();
                assert_eq!(&buf[..n], &msg[id * s..(id * s + s).min(len)], "len={len} s={s} id={id}");
            }
        }
    }

    /// Through `crate::fec` as STP's receiver uses it: originals inline, then a decoder from them plus repairs.
    #[test]
    fn fec_layer_source_only_then_repairs() {
        use crate::fec::{DecodeStatus, MessageDecoder, MessageEncodeJob, MessageLayout, SourceOnly};
        for (len, s, drop_every) in [(3000, 1408, 2u32), (70_000, 1408, 3), (5000, 576, 4)] {
            let msg = message(len, 9);
            let layout = MessageLayout::new_pq(len, s).unwrap();
            let mut job = MessageEncodeJob::new(msg.clone(), layout).unwrap();
            assert!(matches!(job.run(&mut EncodeBudget::unlimited()), JobPoll::Ready));
            let mut enc = job.finish().unwrap();
            let mut src = SourceOnly::new(layout);
            let mut dec: Option<MessageDecoder> = None;
            let mut buf = vec![0u8; s];
            let mut done = None;
            for id in 0u32..1000 {
                if id % drop_every == 0 {
                    continue;
                }
                let n = enc.block_into(id, &mut buf).unwrap();
                if (id as usize) < layout.k && dec.is_none() {
                    src.insert(id, &buf[..n]).unwrap();
                    continue;
                }
                let d = dec.get_or_insert_with(|| src.decoder().unwrap());
                if d.add(id, &buf[..n]).unwrap() == DecodeStatus::Done {
                    done = d.recover();
                    break;
                }
            }
            assert!(done.unwrap() == msg[..], "len={len} s={s}");
        }
    }

    #[test]
    fn repetition_unit() {
        let msg = message(10_000, 3);
        let (enc, _) = encoder(&msg, 9_000, 1000, 1152);
        let mut buf = vec![0u8; 1152];
        assert_eq!(enc.block_into(0, &mut buf), Some(1000));
        for id in [1u32, 7] {
            assert_eq!(enc.block_into(id, &mut buf), Some(1152));
            let mut dec = Decoder::new(1000, 1152).unwrap();
            assert_eq!(dec.add(id, &buf), Ok(Push::Done));
            let mut out = vec![0; 1000];
            assert!(dec.recover_into(&mut out));
            assert_eq!(&out[..], &msg[9000..]);
            buf[1100] = 1;
            assert_eq!(dec.add(id, &buf), Err(PushError::BadBlock));
        }
    }

    #[test]
    fn plan_cache_hit() {
        let k = 77;
        let s = 1024;
        let len = (k - 1) * s + 5;
        round_trip(len, s, 0);
        let (h0, _) = plan_cache_stats();
        round_trip(len, 2048 * 2, 0); // other S, other K
        round_trip(len + 3, s, 0); // same K, other length
        let (h1, _) = plan_cache_stats();
        assert!(h1 > h0, "second use of K={k} must hit the cache");
        assert!(PLANS.lock().unwrap().len() <= PLAN_CACHE_ENTRIES);
    }

    #[test]
    fn large_unit_uses_sliced_job() {
        let len = 4 << 20;
        let msg = message(len, 11);
        let (_, calls) = encoder(&msg, 0, len, 1408);
        assert!(calls > 10, "a large unit is built over many budget slices, got {calls}");
    }

    #[test]
    fn pieces() {
        // TU 512: first piece room is small, two pieces of 288.
        assert_eq!(piece_plan(576, 1000, 1000), Some((1, 576, 0)));
        let (n, b, e) = piece_plan(576, 470, 480).unwrap();
        assert_eq!((n, b, e), (2, 288, 0));
        let (n, b, e) = piece_plan(576, 120, 140).unwrap();
        assert_eq!(n, 5);
        let mut at = 0;
        for j in 0..n {
            let (start, len) = piece_range(n, b, e, j);
            assert_eq!(start, at);
            assert!(len <= 120);
            at += len;
        }
        assert_eq!(at, 576);
        assert_eq!(piece_plan(576, 10, 10), None);
    }

    #[test]
    fn loss_function() {
        assert_eq!(symbol_loss(0.03, 1), 0.03);
        assert_eq!(symbol_loss_ppm(30_000, 1), 30_000);
        assert!((symbol_loss(0.1, 2) - 0.19).abs() < 1e-12);
        assert_eq!(symbol_loss_ppm(100_000, 2), 190_000);
        assert_eq!(symbol_loss_ppm(1_000_000, 5), 1_000_000);
        assert_eq!(symbol_loss_ppm(0, 5), 0);
    }

    #[test]
    #[ignore = "32 MiB units; run with --release --ignored"]
    fn round_trip_unit_cap() {
        round_trip(UNIT_CAP, 1408, 50);
        round_trip(UNIT_CAP, MIN_SYMBOL, 0);
    }
}
