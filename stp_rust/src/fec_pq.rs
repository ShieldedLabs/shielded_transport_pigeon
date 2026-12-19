//! FEC for the post-quantum (`pqIK3`) connect magic: Wirehair V3 with the PQ profile (upstream "WHV3K001", seed fixed per K).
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

/// How a B-byte symbol block is split into datagrams. `first_room` and `cont_room` are the symbol bytes a first
/// piece and a continuation piece can carry (each capped at `MAX_PIECE_BYTES`). Returns `(n, len0)`: piece 0 fills
/// the first datagram (`len0 = min(B, first_room)`), and the other `B - len0` bytes are split evenly over the `n - 1`
/// continuations (`piece_range`). `n == 1` when the block fits a first piece. `None` if `n` would exceed
/// `MAX_PIECES` or a room is zero.
pub fn piece_plan(b: usize, first_room: usize, cont_room: usize) -> Option<(usize, usize)> {
    let (first_room, cont_room) = (first_room.min(MAX_PIECE_BYTES), cont_room.min(MAX_PIECE_BYTES));
    if first_room == 0 || cont_room == 0 {
        return None;
    }
    if b <= first_room {
        return Some((1, b));
    }
    let n = 1 + (b - first_room).div_ceil(cont_room);
    (n <= MAX_PIECES).then_some((n, first_room))
}
/// `(start, len)` of piece `j` of an `n`-piece split of a B-byte block whose piece 0 holds `len0` bytes: the
/// continuations hold `(B - len0) / (n - 1)` bytes each, plus one for the last `(B - len0) % (n - 1)` of them.
pub fn piece_range(n: usize, len0: usize, b: usize, j: usize) -> (usize, usize) {
    if j == 0 {
        return (0, len0);
    }
    let m = n - 1;
    let (base, extra) = ((b - len0) / m, (b - len0) % m);
    let (k, small) = (j - 1, m - extra);
    if k < small {
        (len0 + k * base, base)
    } else {
        (len0 + small * base + (k - small) * (base + 1), base + 1)
    }
}
/// The symbol size S for a datagram of `payload` bytes whose symbol frames carry a `header`-byte header: the
/// largest multiple of 64 whose frame fits one datagram if a 576-byte one does, else (piece trains) the largest
/// multiple of 64 that fills the fewest datagrams able to carry 576 bytes: `n` = least piece count with
/// `MIN_SYMBOL <= first_room + (n - 1) * cont_room`, S = that capacity rounded down to 64. Returns `(S, n)`;
/// `None` when even `MAX_PIECES` datagrams cannot carry 576 bytes.
pub fn symbol_for_payload(payload: usize, header: usize) -> Option<(usize, usize)> {
    let room = payload.checked_sub(header)?;
    if room >= MIN_SYMBOL {
        return Some((symbol_for_room(room), 1));
    }
    let (first, cont) = (room.min(MAX_PIECE_BYTES), payload.checked_sub(1)?.min(MAX_PIECE_BYTES));
    if first == 0 || cont == 0 {
        return None;
    }
    let n = 1 + (MIN_SYMBOL - first).div_ceil(cont);
    if n > MAX_PIECES {
        return None;
    }
    let s = (first + (n - 1) * cont) / SYMBOL_ALIGN * SYMBOL_ALIGN;
    debug_assert!(s >= MIN_SYMBOL && s <= MAX_PIECED_SYMBOL && piece_plan(s, first, cont).map(|p| p.0) == Some(n));
    Some((s, n))
}
/// Largest S `symbol_for_payload` picks for a piece train (two pieces just below the whole-symbol threshold:
/// 575 + 594 or 575 + 603 bytes, rounded down to 64). Symbols up to this size may go out as piece trains.
pub const MAX_PIECED_SYMBOL: usize = 1152;
/// Receive memory reserved per PQ connection for partial symbols (pieces awaiting the rest of their chain): each
/// held piece is at most a kind-6 header plus `MAX_PIECE_BYTES`.
pub const PIECE_STATE_BYTES: usize = PIECE_SLOTS * (MIN_SYMBOL + 128);
const _: () = assert!(MIN_SYMBOL + 128 >= MAX_PIECE_BYTES + 29);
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

/// The cached PQ encoder plan for K, if a local encoder put one there: a lookup only (no
/// build, no LRU promotion), so what a peer sends cannot build, insert or reorder plans.
/// None for K <= [`SYM_MAX_K`], whose plans are symbolic (no tape to decode with).
fn peek_plan(k: usize) -> Option<Arc<w3::EncoderPlan>> {
    if !(SYM_MAX_K + 1..=PLAN_CACHE_MAX_K).contains(&k) {
        return None;
    }
    let plans = PLANS.lock().unwrap_or_else(|e| e.into_inner());
    plans.iter().find(|(pk, _)| *pk as usize == k).map(|(_, p)| p.clone())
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
/// Units whose solve is at most this many bytes of rows (`K * S`) are decoded inside
/// [`Decoder::add`] even when deferred: about 130 us on an Apple M core.
pub const INLINE_SOLVE_BYTES: usize = 256 << 10;
/// Systematic ids one [`Decoder::run`] step registers with the solver (no data moves:
/// each is a few stores, about 2 ns).
const REGISTER_STEP_IDS: usize = 16 << 10;
/// A small unit (K <= [`SYM_MAX_K`]) is solved inside [`Decoder::add`] only while its
/// coefficient-vector decode, about 90 us plus 45 us per MiB of `missing * rows * S`
/// output sums on an Apple M core, stays near 180 us: `missing * K * S` at most this.
/// A heavier one goes to the decode service, which writes the sums in bounded steps.
pub const INLINE_SYM_MAX_BYTES: usize = 2 << 20;
/// Largest K whose decode can be symbolic (Wirehair V3 decodes up to 64 rows that way).
const SYM_MAX_K: usize = 64;

/// A PQ decoder for one unit, owned by the pump.
///
/// Systematic blocks are written straight into the output, so a unit whose K source
/// blocks all arrive needs no solve (like the IK `Originals` path). The Wirehair V3
/// solver is created on the first repair block; the systematic blocks already at their
/// homes in the output are then registered with it in place (no copies), and the solve
/// writes only the missing blocks to their homes in the output.
/// A deferred decoder ([`Self::set_deferred`]) does that work in bounded steps through
/// [`Self::run`]; otherwise [`Self::add`] finishes it before returning.
///
/// The in-place solve reads the registered blocks from `out` across steps, so `out` must
/// not change under it. Only [`Self::add`] writes `out`, and only at the home of a block
/// not yet held: a held block (one the solver may read) is compared, never rewritten,
/// and a late block lands on a home the solve only writes (with the same value).
pub struct Decoder {
    len: usize,
    s: usize,
    k: usize,
    out: Vec<u8>,
    /// Systematic blocks present in `out` (bitset).
    seen: Vec<u64>,
    sys: usize,
    dec: Option<w3::Decoder>,
    /// The encoder plan of this K, when the local cache had it as `dec` was made: the
    /// solve then skips building its own plan (up to `w3::PLAN_SOLVE_MAX_MISSING` missing).
    plan: Option<Arc<w3::EncoderPlan>>,
    /// Systematic ids below this were registered in place with `dec`.
    replay: usize,
    done: bool,
    deferred: bool,
}
impl Decoder {
    pub fn new(len: usize, s: usize) -> Option<Self> {
        let k = block_count(len, s)?;
        if k > 1 {
            w3::Descriptor::new_pq(len as u64, s as u32).ok()?;
        }
        Some(Self {
            len,
            s,
            k,
            out: Vec::new(),
            seen: vec![0; k.div_ceil(64)],
            sys: 0,
            dec: None,
            plan: None,
            replay: 0,
            done: false,
            deferred: false,
        })
    }
    /// Leave solver work to [`Self::run`] (unless the unit is at most
    /// [`INLINE_SOLVE_BYTES`]).
    pub fn set_deferred(&mut self, deferred: bool) {
        self.deferred = deferred;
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
    fn has(&self, id: usize) -> bool {
        self.seen[id / 64] >> (id % 64) & 1 != 0
    }
    /// Pushes a repair row into the solver. A full row pool drops the row: a sender keeps
    /// repairing while a deferred solve is pending, and K + [`DECODER_EXTRA_ROWS`] rows
    /// are as many as a solve can use.
    fn feed(dec: &mut w3::Decoder, id: u32, data: &[u8]) -> Result<(), PushError> {
        match dec.push_packet_deferred(id, data) {
            Ok(_) | Err(w3::Error::PoolFull) => Ok(()),
            Err(e) => Err(Self::map(e)),
        }
    }
    /// Registers systematic block `id`, already at its home in `out`, as a row (a full
    /// pool drops it, as [`Self::feed`]).
    fn register(dec: &mut w3::Decoder, id: u32) -> Result<(), PushError> {
        match dec.push_in_place(id) {
            Ok(_) | Err(w3::Error::PoolFull) => Ok(()),
            Err(e) => Err(Self::map(e)),
        }
    }
    fn map(e: w3::Error) -> PushError {
        match e {
            w3::Error::PoolFull | w3::Error::InvalidSize | w3::Error::BadSeed | w3::Error::UnsupportedProfile | w3::Error::NotReady => {
                PushError::Failed
            }
            _ => PushError::BadBlock,
        }
    }
    pub fn add(&mut self, id: u32, data: &[u8]) -> Result<Push, PushError> {
        if data.len() != Self::block_len(self.len, self.s, id) {
            return Err(PushError::BadBlock);
        }
        if self.k == 1 {
            if id != 0 && data[self.len..].iter().any(|&b| b != 0) {
                return Err(PushError::BadBlock);
            }
            if self.done {
                return if self.out[..] == data[..self.len] { Ok(Push::Done) } else { Err(PushError::BadBlock) };
            }
            self.out = data[..self.len].to_vec();
            self.done = true;
            return Ok(Push::Done);
        }
        if self.out.is_empty() {
            self.out = vec![0u8; self.len];
        }
        let i = id as usize;
        if i < self.k {
            let held = self.done || self.has(i);
            let at = &mut self.out[i * self.s..i * self.s + data.len()];
            if held {
                // A duplicate (or a block after completion) must match what is held. It is
                // never rewritten: a pending in-place solve may be reading it.
                return if at[..] == *data { Ok(if self.done { Push::Done } else { Push::NeedMore }) } else { Err(PushError::BadBlock) };
            }
            // Not held: no solve reads this home (a pending one at most writes it, with
            // the same bytes), so the block goes home now even mid-solve.
            at.copy_from_slice(data);
            self.seen[i / 64] |= 1 << (i % 64);
            self.sys += 1;
            if self.sys == self.k {
                // Every source block arrived: nothing to solve.
                self.dec = None;
                self.done = true;
                return Ok(Push::Done);
            }
            if i < self.replay {
                if let Some(dec) = &mut self.dec {
                    // A solve already running does not take it; a later attempt does.
                    Self::register(dec, id)?;
                }
            }
        } else {
            if self.done {
                return Ok(Push::Done);
            }
            if self.dec.is_none() {
                let desc = w3::Descriptor::new_pq(self.len as u64, self.s as u32).map_err(|_| PushError::Failed)?;
                self.dec = Some(w3::Decoder::new_deferred(desc, DECODER_EXTRA_ROWS).map_err(|_| PushError::Failed)?);
                self.plan = peek_plan(self.k);
                self.replay = 0;
            }
            Self::feed(self.dec.as_mut().expect("solver"), id, data)?;
        }
        // A small unit is solved here, unless its symbolic decode would be long
        // (`missing * K * S`, rows taken as K): the service splits that one.
        let inline = self.k * self.s <= INLINE_SOLVE_BYTES && (self.k > SYM_MAX_K || (self.k - self.sys) * self.k * self.s <= INLINE_SYM_MAX_BYTES);
        if !self.deferred || inline {
            return self.run(&mut crate::wirehair::EncodeBudget::unlimited());
        }
        Ok(if self.done { Push::Done } else { Push::NeedMore })
    }
    /// True while [`Self::run`] has work to do without new blocks.
    pub fn pending(&self) -> bool {
        match &self.dec {
            Some(d) if !self.done => {
                self.replay < self.k || if self.plan.is_some() { d.solve_pending_with_plan() } else { d.solve_pending() }
            }
            _ => false,
        }
    }
    /// Advances registration and the in-place solve, one bounded step per budget step.
    pub fn run(&mut self, budget: &mut crate::wirehair::EncodeBudget) -> Result<Push, PushError> {
        while self.pending() && budget.take() {
            let dec = self.dec.as_mut().expect("solver");
            if self.replay < self.k {
                let to = self.k.min(self.replay + REGISTER_STEP_IDS);
                for i in self.replay..to {
                    if self.seen[i / 64] >> (i % 64) & 1 != 0 {
                        Self::register(dec, i as u32)?;
                    }
                }
                self.replay = to;
            } else {
                let step = &mut crate::wirehair::EncodeBudget::steps(1);
                let st = match &self.plan {
                    Some(plan) => dec.run_solve_in_place_with_plan(plan, &mut self.out, step),
                    None => dec.run_solve_in_place(&mut self.out, step),
                }
                .map_err(Self::map)?;
                if st == w3::DecodeStatus::Decoded {
                    // Every missing block is at its home in `out`.
                    self.dec = None;
                    self.plan = None;
                    self.done = true;
                }
            }
        }
        Ok(if self.done { Push::Done } else { Push::NeedMore })
    }
    pub fn is_done(&self) -> bool {
        self.done
    }
    /// The decoded unit (`len` bytes), once done; the decoder is spent after.
    pub fn take(&mut self) -> Option<Vec<u8>> {
        self.done.then(|| std::mem::take(&mut self.out))
    }
    /// Writes the decoded unit into `out` (`len` bytes).
    pub fn recover_into(&self, out: &mut [u8]) -> bool {
        if out.len() != self.len || !self.done || self.out.len() != self.len {
            return false;
        }
        out.copy_from_slice(&self.out);
        true
    }
    pub fn k(&self) -> usize {
        self.k
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Pieces: one symbol (S <= MAX_PIECED_SYMBOL) split over several datagrams on a path whose datagram cannot carry a
// 576-byte symbol frame (TU < 618 for kind 4, < 627 for kind 6).
//
// First piece: kind byte `((n + 1) << 4) | base` (base 4 or 6, n = 2..=MAX_PIECES pieces, so 0x34..0x96), then the
// usual PQ kind-4/6 header (L covers header + piece 0 only) and piece 0. Continuation: one kind byte
// `0xC0 | d` (d = 1..=PIECE_MAX_GAP) meaning "my predecessor piece is the packet with nonce - d", then the piece
// bytes, then padding. Piece 0 holds the first `L - (header - 3)` bytes of the B-byte block; the continuations split
// the rest evenly (`piece_range`). Each piece is the first and only frame of its datagram.
// ---------------------------------------------------------------------------------------------------------------

/// Largest nonce gap a continuation can express (`0xC1..=0xCF`).
pub const PIECE_MAX_GAP: u64 = 15;
/// Continuation kind bytes are `PIECE_CONT_KIND | d`.
pub const PIECE_CONT_KIND: u8 = 0xC0;
/// Pieces older than this many nonces behind the newest are dropped.
pub const PIECE_NONCE_WINDOW: u64 = 1024;
/// A piece never holds more than this: pieces travel only in datagrams that cannot carry a 576-byte symbol frame
/// (payload below 576 + 29 bytes), and the sender caps both rooms at it (`piece_plan`).
pub const MAX_PIECE_BYTES: usize = MIN_SYMBOL + PQ_SEGMENT_HEADER - 1;
const PQ_HEADER: usize = 20;
const PQ_SEGMENT_HEADER: usize = 29;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PieceKind {
    First { base: u8, n: usize },
    Continuation { gap: u64 },
}
pub fn first_piece_kind(base: u8, n: usize) -> u8 {
    debug_assert!(matches!(base, 4 | 6) && (2..=MAX_PIECES).contains(&n));
    (((n + 1) as u8) << 4) | base
}
pub fn continuation_kind(gap: u64) -> Option<u8> {
    (1..=PIECE_MAX_GAP).contains(&gap).then(|| PIECE_CONT_KIND | gap as u8)
}
pub fn piece_kind(kind: u8) -> Option<PieceKind> {
    let (hi, lo) = (kind >> 4, kind & 0x0f);
    if hi == PIECE_CONT_KIND >> 4 && lo != 0 {
        return Some(PieceKind::Continuation { gap: lo as u64 });
    }
    let n = (hi as usize).checked_sub(1)?;
    ((2..=MAX_PIECES).contains(&n) && matches!(lo, 4 | 6)).then_some(PieceKind::First { base: lo, n })
}

/// `(header bytes, block length B)` of a PQ symbol frame header in `frame` (kind byte ignored, base given).
/// Pieces are only valid for S <= `MAX_PIECED_SYMBOL`.
fn header_block(base: u8, frame: &[u8]) -> Option<(usize, usize)> {
    let id = u32::from_le_bytes(frame.get(11..15)?.try_into().ok()?);
    let (hdr, unit_len, code) = if base == 4 {
        (PQ_HEADER, u32::from_le_bytes(frame.get(15..19)?.try_into().ok()?) as usize, *frame.get(19)?)
    } else {
        let total = u32::from_le_bytes(frame.get(24..28)?.try_into().ok()?) as usize;
        (PQ_SEGMENT_HEADER, unit_extent(total, *frame.get(28)? as usize)?.1, *frame.get(15)?)
    };
    let s = symbol_from_code(code)?;
    if s > MAX_PIECED_SYMBOL {
        return None;
    }
    block_count(unit_len, s)?;
    Some((hdr, Decoder::block_len(unit_len, s, id)))
}

/// Sender: splits a complete PQ symbol frame (`[4 or 6][L][header][B bytes]`, nothing after it) for datagrams of
/// `payload` bytes. `None` when it fits one datagram (n = 1: no change at all) or cannot be split. Returns the
/// first piece's frame and the continuation pieces' bytes; each continuation goes out as
/// `[continuation_kind(gap)][bytes]` in a later datagram, `gap` (1..=15) nonces after its predecessor.
pub fn split_symbol_frame(frame: &[u8], payload: usize) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    if frame.len() <= payload {
        return None;
    }
    let base = frame[0];
    let (hdr, b) = header_block(base, frame)?;
    if frame.len() != hdr + b {
        return None;
    }
    let (n, len0) = piece_plan(b, payload.checked_sub(hdr)?, payload.checked_sub(1)?)?;
    if n < 2 {
        return None;
    }
    let data = &frame[hdr..];
    let mut first = frame[..hdr + len0].to_vec();
    first[0] = first_piece_kind(base, n);
    first[1..3].copy_from_slice(&((hdr - 3 + len0) as u16).to_le_bytes());
    let rest = (1..n)
        .map(|j| {
            let (start, len) = piece_range(n, len0, b, j);
            data[start..start + len].to_vec()
        })
        .collect();
    Some((first, rest))
}

struct HeldPiece {
    nonce: u64,
    /// `None` for a first piece.
    prev: Option<u64>,
    /// First piece: `(base, n, header bytes, B, piece 0 bytes)`.
    first: Option<(u8, usize, usize, usize, usize)>,
    /// First piece: its frame bytes (header + piece 0). Continuation: the datagram after the kind byte,
    /// at most `MAX_PIECE_BYTES` (the piece and possibly padding; cut once B is known).
    bytes: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PieceInput {
    /// The datagram does not start with a piece kind.
    NotPiece,
    /// Held, waiting for the rest of its train.
    Held,
    /// A train completed: the reassembled symbol frame (`[4 or 6][L][header][B bytes]`).
    Complete(Vec<u8>),
    /// Discarded (malformed, duplicate, or a fork).
    Dropped,
}

/// Receiver: bounded reassembly of piece trains for one connection. Holds at most `PIECE_SLOTS` pieces of at most
/// `MAX_PIECE_BYTES + 29` bytes each (`PIECE_STATE_BYTES`, part of the PQ per-connection receive cap); the oldest
/// is evicted first, and pieces more than `PIECE_NONCE_WINDOW` nonces old are dropped.
#[derive(Default)]
pub struct PieceAssembler {
    /// STP's charge of `PIECE_STATE_BYTES` against the connection's receive budget, taken at the first piece.
    pub(crate) reservation: Option<crate::receive_memory::Reservation>,
    held: std::collections::VecDeque<HeldPiece>,
    newest: u64,
    pub dropped: u64,
    pub evicted: u64,
}
impl std::fmt::Debug for PieceAssembler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PieceAssembler {{ held: {}, dropped: {}, evicted: {} }}", self.held.len(), self.dropped, self.evicted)
    }
}
impl PieceAssembler {
    pub fn held(&self) -> usize {
        self.held.len()
    }
    fn find(&self, nonce: u64) -> Option<usize> {
        self.held.iter().position(|p| p.nonce == nonce)
    }
    /// Feeds one authenticated datagram payload received with `nonce`.
    pub fn push(&mut self, nonce: u64, payload: &[u8]) -> PieceInput {
        let Some(kind) = payload.first().and_then(|&k| piece_kind(k)) else {
            return PieceInput::NotPiece;
        };
        self.newest = self.newest.max(nonce);
        let floor = self.newest.saturating_sub(PIECE_NONCE_WINDOW);
        let before = self.held.len();
        self.held.retain(|p| p.nonce >= floor);
        self.evicted += (before - self.held.len()) as u64;
        if nonce < floor || self.find(nonce).is_some() {
            self.dropped += 1;
            return PieceInput::Dropped;
        }
        let piece = match kind {
            PieceKind::First { base, n } => {
                let Some((hdr, b)) = header_block(base, payload) else {
                    self.dropped += 1;
                    return PieceInput::Dropped;
                };
                // Piece 0's length comes from L; the split it implies is checked before anything is held.
                let l = u16::from_le_bytes([payload[1], payload[2]]) as usize;
                let len0 = l.saturating_sub(hdr - 3);
                if l < hdr - 3 || !piece_split_valid(b, n, len0) || payload.len() < hdr + len0 {
                    self.dropped += 1;
                    return PieceInput::Dropped;
                }
                HeldPiece { nonce, prev: None, first: Some((base, n, hdr, b, len0)), bytes: payload[..hdr + len0].to_vec() }
            }
            PieceKind::Continuation { gap } => {
                let Some(prev) = nonce.checked_sub(gap) else {
                    self.dropped += 1;
                    return PieceInput::Dropped;
                };
                if let Some(sibling) = self.held.iter().position(|p| p.prev == Some(prev)) {
                    // Fork: two continuations claim one predecessor. Discard the train.
                    self.discard_train(sibling);
                    self.dropped += 1;
                    return PieceInput::Dropped;
                }
                let end = payload.len().min(1 + MAX_PIECE_BYTES);
                HeldPiece { nonce, prev: Some(prev), first: None, bytes: payload[1..end].to_vec() }
            }
        };
        if self.held.len() >= PIECE_SLOTS {
            self.held.pop_front();
            self.evicted += 1;
        }
        self.held.push_back(piece);
        self.try_complete(nonce)
    }
    /// Removes the piece at `i`, its predecessors back to the first piece, and their descendants.
    fn discard_train(&mut self, i: usize) {
        let mut doomed = vec![self.held[i].nonce];
        let mut prev = self.held[i].prev;
        for _ in 0..MAX_PIECES {
            let Some(p) = prev.and_then(|p| self.find(p)) else { break };
            doomed.push(self.held[p].nonce);
            prev = self.held[p].prev;
        }
        for _ in 0..MAX_PIECES {
            let more: Vec<u64> = self
                .held
                .iter()
                .filter(|p| p.prev.is_some_and(|pr| doomed.contains(&pr)) && !doomed.contains(&p.nonce))
                .map(|p| p.nonce)
                .collect();
            if more.is_empty() {
                break;
            }
            doomed.extend(more);
        }
        self.held.retain(|p| !doomed.contains(&p.nonce));
    }
    fn try_complete(&mut self, nonce: u64) -> PieceInput {
        // Walk back to the first piece.
        let mut cur = self.find(nonce).unwrap();
        for _ in 0..MAX_PIECES {
            if self.held[cur].first.is_some() {
                break;
            }
            match self.held[cur].prev.and_then(|p| self.find(p)) {
                Some(p) => cur = p,
                None => return PieceInput::Held,
            }
        }
        let Some((base, n, hdr, b, len0)) = self.held[cur].first else {
            return PieceInput::Held;
        };
        let mut chain = vec![cur];
        while chain.len() < n {
            let last = self.held[*chain.last().unwrap()].nonce;
            match self.held.iter().position(|p| p.prev == Some(last)) {
                Some(next) => chain.push(next),
                None => return PieceInput::Held,
            }
        }
        let first = &self.held[chain[0]].bytes;
        let mut frame = Vec::with_capacity(hdr + b);
        frame.extend_from_slice(&first[..]);
        frame[0] = base;
        frame[1..3].copy_from_slice(&((hdr - 3 + b) as u16).to_le_bytes());
        let mut ok = true;
        for (j, &i) in chain.iter().enumerate().skip(1) {
            let len = piece_range(n, len0, b, j).1;
            match self.held[i].bytes.get(..len) {
                Some(bytes) => frame.extend_from_slice(bytes),
                None => ok = false,
            }
        }
        let nonces: Vec<u64> = chain.iter().map(|&i| self.held[i].nonce).collect();
        self.held.retain(|p| !nonces.contains(&p.nonce));
        if !ok {
            self.dropped += 1;
            return PieceInput::Dropped;
        }
        PieceInput::Complete(frame)
    }
}
/// Whether an `n`-piece split of a B-byte block with a `len0`-byte piece 0 is valid: piece 0 is non-empty and
/// shorter than B, every continuation is non-empty, and every piece fits `MAX_PIECE_BYTES`.
fn piece_split_valid(b: usize, n: usize, len0: usize) -> bool {
    (2..=MAX_PIECES).contains(&n)
        && (1..=MAX_PIECE_BYTES).contains(&len0)
        && len0 < b
        && b - len0 >= n - 1
        && (b - len0).div_ceil(n - 1) <= MAX_PIECE_BYTES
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

    /// Pocket loss: drop ids in a few short windows at about 0.3 inside, none outside.
    fn pocket_lost(k: usize, windows: &[(usize, usize)], seed: u64) -> Vec<bool> {
        let mut lost = vec![false; k];
        let mut x = seed | 1;
        for &(at, n) in windows {
            for l in &mut lost[at..(at + n).min(k)] {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *l = x % 10 < 3;
            }
        }
        lost
    }

    /// The deferred in-place solve keeps `out` stable: a late systematic block during
    /// the solve goes home (as w3's `decoder_in_place_late_systematic`), a duplicate is
    /// only compared, a conflicting duplicate is refused without touching `out`.
    #[test]
    fn deferred_in_place_late_and_duplicate_blocks() {
        let (len, s) = (2 << 20, 1408);
        let msg = message(len, 77);
        let (enc, _) = encoder(&msg, 0, len, s);
        let k = block_count(len, s).unwrap();
        let lost = pocket_lost(k, &[(100, 36), (900, 32)], 9);
        let missing: Vec<usize> = (0..k).filter(|&i| lost[i]).collect();
        assert!(missing.len() >= 4, "{missing:?}");
        let late = missing[1];
        let mut dec = Decoder::new(len, s).unwrap();
        dec.set_deferred(true);
        let mut buf = vec![0u8; s];
        for i in (0..k).filter(|&i| !lost[i]) {
            let n = enc.block_into(i as u32, &mut buf).unwrap();
            assert_eq!(dec.add(i as u32, &buf[..n]), Ok(Push::NeedMore));
        }
        for r in 0..missing.len() as u32 + 2 {
            let n = enc.block_into(k as u32 + r, &mut buf).unwrap();
            assert_eq!(dec.add(k as u32 + r, &buf[..n]), Ok(Push::NeedMore));
        }
        // Registration, then the first solve steps.
        let mut steps = 0;
        while dec.replay < dec.k || steps < 3 {
            assert_eq!(dec.run(&mut EncodeBudget::steps(1)), Ok(Push::NeedMore));
            steps += 1;
        }
        assert!(dec.pending() && dec.dec.as_ref().unwrap().solve_pending());
        let n = enc.block_into(late as u32, &mut buf).unwrap();
        assert_eq!(dec.add(late as u32, &buf[..n]), Ok(Push::NeedMore));
        let held = 5usize;
        let n = enc.block_into(held as u32, &mut buf).unwrap();
        assert_eq!(dec.add(held as u32, &buf[..n]), Ok(Push::NeedMore));
        buf[7] ^= 1;
        assert_eq!(dec.add(held as u32, &buf[..n]), Err(PushError::BadBlock));
        assert_eq!(dec.out[held * s..held * s + n], msg[held * s..held * s + n]);
        loop {
            steps += 1;
            assert!(steps < 100_000);
            match dec.run(&mut EncodeBudget::steps(1)) {
                Ok(Push::Done) => break,
                Ok(Push::NeedMore) => assert!(dec.pending()),
                Err(e) => panic!("{e:?}"),
            }
        }
        let mut out = vec![0u8; len];
        assert!(dec.recover_into(&mut out));
        assert!(out == msg[..]);
    }

    /// With this K's encoder plan in the local cache, a deferred decode solves with it
    /// (a lookup only: the receiver never builds one) and gives the message.
    #[test]
    fn deferred_decode_with_cached_plan() {
        for (k, s) in [(200usize, 1408usize), (130, 9152)] {
            let len = k * s - 5;
            let msg = message(len, k as u64);
            let (enc, _) = encoder(&msg, 0, len, s);
            assert!(cached_plan(k).is_some());
            assert!(peek_plan(k).is_some() && peek_plan(64).is_none());
            let lost = pocket_lost(k, &[(20, 36), (90, 32)], k as u64);
            let m = lost.iter().filter(|&&l| l).count() as u32;
            let mut dec = Decoder::new(len, s).unwrap();
            dec.set_deferred(true);
            let mut buf = vec![0u8; s];
            for id in (0..k as u32).filter(|&i| !lost[i as usize]).chain(k as u32..k as u32 + m + 1) {
                let n = enc.block_into(id, &mut buf).unwrap();
                assert_eq!(dec.add(id, &buf[..n]), Ok(Push::NeedMore));
            }
            assert!(dec.plan.is_some());
            let mut steps = 0;
            while dec.run(&mut EncodeBudget::steps(1)) != Ok(Push::Done) {
                steps += 1;
                assert!(steps < 100_000 && dec.pending(), "K={k}");
            }
            let mut out = vec![0u8; len];
            assert!(dec.recover_into(&mut out) && out == msg[..], "K={k}");
        }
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
        assert_eq!(piece_plan(576, 1000, 1000), Some((1, 576)));
        // Piece 0 fills its room; the continuations split the rest evenly.
        assert_eq!(piece_plan(896, 470, 489), Some((2, 470)));
        let (n, len0) = piece_plan(576, 124, 152).unwrap();
        assert_eq!((n, len0), (4, 124));
        let mut at = 0;
        for j in 0..n {
            let (start, len) = piece_range(n, len0, 576, j);
            assert_eq!(start, at);
            assert!(len <= if j == 0 { 124 } else { 152 });
            at += len;
        }
        assert_eq!(at, 576);
        assert_eq!(piece_range(4, 124, 576, 1), (124, 150));
        assert_eq!(piece_range(4, 124, 576, 3), (124 + 150 + 151, 151));
        assert_eq!(piece_plan(576, 10, 10), None);
        // Rooms are capped at MAX_PIECE_BYTES.
        assert_eq!(piece_plan(1152, 1000, 1000), Some((2, MAX_PIECE_BYTES)));
    }

    /// S per TU (connected datagrams: 22 bytes of overhead): `(n, S, piece 0, continuation pieces, fill)` where fill
    /// is the share of the n datagram payloads the train uses (headers, kind bytes and symbol bytes).
    #[test]
    fn symbol_for_payload_table() {
        let row = |tu: usize, hdr: usize| {
            let payload = tu - OVERHEAD;
            let (s, n) = symbol_for_payload(payload, hdr).unwrap();
            let (first, cont) = ((payload - hdr).min(MAX_PIECE_BYTES), (payload - 1).min(MAX_PIECE_BYTES));
            if n == 1 {
                assert!(s + hdr <= payload && (s == MAX_SYMBOL || s + SYMBOL_ALIGN + hdr > payload), "tu {tu}");
                return (n, s, s, 0, (hdr + s) as f64 / payload as f64);
            }
            let cap = first + (n - 1) * cont;
            // n is the least piece count carrying 576 bytes; S is the largest multiple of 64 the n datagrams carry.
            assert!(MIN_SYMBOL <= cap && MIN_SYMBOL > first + (n - 2) * cont, "tu {tu} n {n}");
            assert!(s % SYMBOL_ALIGN == 0 && s <= cap && s + SYMBOL_ALIGN > cap, "tu {tu} S {s}");
            assert!(s <= MAX_PIECED_SYMBOL && n <= MAX_PIECES);
            assert_eq!(piece_plan(s, first, cont), Some((n, first)));
            let last = piece_range(n, first, s, n - 1).1;
            assert!(last <= cont);
            let fill = (hdr + (n - 1) + s) as f64 / (n * payload) as f64;
            // Whatever the TU, the train wastes less than 64 bytes of its datagrams.
            assert!(n * payload - (hdr + (n - 1) + s) < SYMBOL_ALIGN, "tu {tu}");
            (n, s, first, last, fill)
        };
        for hdr in [PQ_HEADER, PQ_SEGMENT_HEADER] {
            for tu in [175, 200, 300, 448, 512, 600, 617, 618, 626, 627, 1280] {
                let (n, s, p0, p, fill) = row(tu, hdr);
                eprintln!("hdr {hdr} TU {tu}: n {n} S {s} piece0 {p0} cont {p} fill {:.1}%", fill * 100.0);
            }
            // Every TU from the minimum to the whole-symbol threshold has a valid train.
            for tu in 175..=700 {
                row(tu, hdr);
            }
        }
        assert_eq!(row(175, PQ_HEADER).0..=row(175, PQ_HEADER).1, 4..=576);
        assert_eq!(row(175, PQ_SEGMENT_HEADER).0..=row(175, PQ_SEGMENT_HEADER).1, 4..=576);
        assert_eq!((row(300, PQ_HEADER).0, row(300, PQ_HEADER).1), (3, 768));
        assert_eq!((row(448, PQ_HEADER).0, row(448, PQ_HEADER).1), (2, 768));
        assert_eq!((row(448, PQ_SEGMENT_HEADER).0, row(448, PQ_SEGMENT_HEADER).1), (2, 768));
        assert_eq!((row(512, PQ_HEADER).0, row(512, PQ_HEADER).1), (2, 896));
        assert_eq!((row(512, PQ_SEGMENT_HEADER).0, row(512, PQ_SEGMENT_HEADER).1), (2, 896));
        assert_eq!((row(600, PQ_HEADER).0, row(600, PQ_HEADER).1), (2, 1088));
        // Thresholds: the largest pieced S just below, a whole 576-byte symbol at and above.
        assert_eq!((row(617, PQ_HEADER).0, row(617, PQ_HEADER).1), (2, MAX_PIECED_SYMBOL));
        assert_eq!((row(618, PQ_HEADER).0, row(618, PQ_HEADER).1), (1, MIN_SYMBOL));
        assert_eq!((row(626, PQ_SEGMENT_HEADER).0, row(626, PQ_SEGMENT_HEADER).1), (2, MAX_PIECED_SYMBOL));
        assert_eq!((row(627, PQ_SEGMENT_HEADER).0, row(627, PQ_SEGMENT_HEADER).1), (1, MIN_SYMBOL));
        assert_eq!(row(1280, PQ_HEADER).1, 1216);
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

    /// A PQ kind-4 frame for block `id` of a `len`-byte unit at S = 576.
    fn symbol_frame(len: usize, id: u32) -> Vec<u8> {
        symbol_frame_s(len, id, MIN_SYMBOL)
    }
    /// The same at S = `s`.
    fn symbol_frame_s(len: usize, id: u32, s: usize) -> Vec<u8> {
        let b = Decoder::block_len(len, s, id);
        let mut f = vec![4u8, 0, 0];
        f[1..3].copy_from_slice(&((17 + b) as u16).to_le_bytes());
        f.extend_from_slice(&0xABCD_u64.to_le_bytes());
        f.extend_from_slice(&id.to_le_bytes());
        f.extend_from_slice(&(len as u32).to_le_bytes());
        f.push(symbol_code(s).unwrap());
        f.extend((0..b).map(|i| (i * 7 + id as usize) as u8));
        f
    }
    /// Datagrams `(nonce, payload)` of a train starting at `nonce`, `gap` nonces apart.
    fn train(frame: &[u8], payload: usize, nonce: u64, gap: u64) -> Vec<(u64, Vec<u8>)> {
        let (first, rest) = split_symbol_frame(frame, payload).expect("split");
        assert!(first.len() <= payload);
        let mut out = vec![(nonce, first)];
        for (j, piece) in rest.into_iter().enumerate() {
            let mut d = vec![continuation_kind(gap).unwrap()];
            d.extend_from_slice(&piece);
            d.resize(payload, 0xff);
            out.push((nonce + gap * (j as u64 + 1), d));
        }
        out
    }
    const TUS: [usize; 2] = [175, 512];
    const OVERHEAD: usize = 22;

    #[test]
    fn pieces_round_trip_any_order() {
        for tu in TUS {
            let payload = tu - OVERHEAD;
            let (s, n) = symbol_for_payload(payload, PQ_HEADER).unwrap();
            for id in [3u32, 8] {
                let frame = symbol_frame_s(5000, id, s);
                if frame.len() <= payload {
                    // A short final block that fits one datagram is sent whole.
                    assert!(split_symbol_frame(&frame, payload).is_none());
                    continue;
                }
                let t = train(&frame, payload, 1000, 1);
                let b = frame.len() - 20;
                assert_eq!(t.len(), 1 + (b - (payload - 20)).div_ceil(payload - 1), "tu {tu} B {b}");
                assert!(t.iter().all(|(_, d)| d.len() <= payload));
                if id == 3 {
                    // A full block: the train fills its n datagrams but for under 64 bytes.
                    assert_eq!(t.len(), n, "tu {tu}");
                    assert_eq!(t[0].1.len(), payload);
                    assert!(n * payload - (frame.len() + n - 1) < SYMBOL_ALIGN);
                }
                for order in 0..3 {
                    let mut t = t.clone();
                    match order {
                        1 => t.reverse(),
                        2 => t.rotate_left(1),
                        _ => {}
                    }
                    let mut a = PieceAssembler::default();
                    let mut got = None;
                    for (k, (nonce, d)) in t.iter().enumerate() {
                        match a.push(*nonce, d) {
                            PieceInput::Complete(f) => {
                                assert_eq!(k, t.len() - 1);
                                got = Some(f);
                            }
                            PieceInput::Held => assert!(k < t.len() - 1),
                            other => panic!("{other:?}"),
                        }
                    }
                    assert_eq!(got.unwrap(), frame, "tu {tu} id {id} order {order}");
                    assert_eq!(a.held(), 0);
                }
            }
        }
    }

    #[test]
    fn pieces_with_gaps_and_interleaved_datagrams() {
        let frame = symbol_frame(5000, 2);
        let mut a = PieceAssembler::default();
        let t = train(&frame, 175 - OVERHEAD, 50, PIECE_MAX_GAP);
        let n = t.len();
        for (k, (nonce, d)) in t.into_iter().enumerate() {
            // Non-piece datagrams in between are not pieces.
            assert_eq!(a.push(nonce - 1, &[1, 0, 0]), PieceInput::NotPiece);
            let r = a.push(nonce, &d);
            assert_eq!(matches!(r, PieceInput::Complete(_)), k == n - 1);
        }
        assert!(continuation_kind(PIECE_MAX_GAP + 1).is_none());
        assert!(continuation_kind(0).is_none());
    }

    #[test]
    fn pieces_loss_duplicate_missing_first_and_fork() {
        for tu in TUS {
            let payload = tu - OVERHEAD;
            let frame = symbol_frame_s(5000, 1, symbol_for_payload(payload, PQ_HEADER).unwrap().0);
            let t = train(&frame, payload, 100, 1);
            // Any piece lost: the symbol is lost (never completes).
            for lost in 0..t.len() {
                let mut a = PieceAssembler::default();
                for (k, (nonce, d)) in t.iter().enumerate() {
                    if k != lost {
                        assert!(!matches!(a.push(*nonce, d), PieceInput::Complete(_)));
                    }
                }
                assert!(a.held() < t.len());
            }
            // A duplicate (same nonce) is dropped and does not disturb the train.
            let mut a = PieceAssembler::default();
            assert_eq!(a.push(t[0].0, &t[0].1), PieceInput::Held);
            assert_eq!(a.push(t[0].0, &t[0].1), PieceInput::Dropped);
            let mut last = PieceInput::Held;
            for (nonce, d) in &t[1..] {
                last = a.push(*nonce, d);
            }
            assert_eq!(last, PieceInput::Complete(frame.clone()));
            // A copy of a continuation under another nonce with the same gap points at another predecessor and
            // never joins this train; with a gap pointing at the same predecessor it is a fork: train discarded.
            let mut a = PieceAssembler::default();
            a.push(t[0].0, &t[0].1);
            assert_eq!(a.push(t[1].0, &t[1].1), if t.len() == 2 { PieceInput::Complete(frame.clone()) } else { PieceInput::Held });
            if t.len() > 2 {
                let mut fork = t[1].1.clone();
                fork[0] = continuation_kind(2).unwrap();
                assert_eq!(a.push(t[1].0 + 1, &fork), PieceInput::Dropped);
                assert_eq!(a.held(), 0, "fork discards the train");
                for (nonce, d) in &t[2..] {
                    assert!(!matches!(a.push(*nonce, d), PieceInput::Complete(_)));
                }
            }
            // Missing first piece: continuations are held only within the bound, oldest evicted first.
            let mut a = PieceAssembler::default();
            for round in 0..(PIECE_SLOTS as u64 + 10) {
                let t = train(&frame, payload, 10_000 + round * 20, 1);
                for (nonce, d) in &t[1..] {
                    assert!(!matches!(a.push(*nonce, d), PieceInput::Complete(_)));
                }
                assert!(a.held() <= PIECE_SLOTS);
            }
            assert!(a.evicted > 0);
            // Malformed first pieces, all dropped before anything is held: L past the datagram, L shorter than the
            // header, piece 0 empty or the whole block, continuations too small for n or too large for
            // MAX_PIECE_BYTES, S above MAX_PIECED_SYMBOL.
            let mut a = PieceAssembler::default();
            let set_l = |l: usize| {
                let mut bad = t[0].1.clone();
                bad[1..3].copy_from_slice(&(l as u16).to_le_bytes());
                bad
            };
            let b = frame.len() - 20;
            let n = t.len();
            for l in [t[0].1.len() - 2, 16, 17, 17 + b, 17 + b - (n - 1) + 1] {
                assert_eq!(a.push(1, &set_l(l)), PieceInput::Dropped, "tu {tu} L {l}");
            }
            let mut bad = t[0].1.clone();
            bad[19] = symbol_code(1216).unwrap();
            assert_eq!(a.push(2, &bad), PieceInput::Dropped);
            assert_eq!(a.held(), 0);
            assert!(!piece_split_valid(1152, 2, 1));
            assert!(piece_split_valid(1152, 2, 1152 - MAX_PIECE_BYTES));
            assert!(!piece_split_valid(1152, 2, 1152 - MAX_PIECE_BYTES - 1));
            assert!(!piece_split_valid(1152, 2, MAX_PIECE_BYTES + 1));
            assert!(!piece_split_valid(1000, MAX_PIECES + 1, 100));
            assert_eq!(piece_kind(0x24), None);
            assert_eq!(piece_kind(0xA4), None);
            assert_eq!(piece_kind(0x34), Some(PieceKind::First { base: 4, n: 2 }));
            assert_eq!(piece_kind(0x96), Some(PieceKind::First { base: 6, n: 8 }));
            assert_eq!(piece_kind(0xC0), None);
            assert_eq!(piece_kind(0xFF), None);
        }
    }

    #[test]
    fn no_pieces_when_the_symbol_fits() {
        // TU 1280 (IPv6 minimum MTU): S = 1216 fits one datagram; nothing is split.
        let payload = 1280 - OVERHEAD;
        assert_eq!(symbol_for_room(payload - 20), 1216);
        let frame = symbol_frame(5000, 1);
        assert!(split_symbol_frame(&frame, payload).is_none());
        // TU 618 is the smallest that carries a 576-byte symbol in one kind-4 datagram (22 + 20 + 576).
        assert!(split_symbol_frame(&frame, 618 - OVERHEAD).is_none());
        assert!(split_symbol_frame(&frame, 617 - OVERHEAD).is_some());
    }
}
