//! Pure Rust Wirehair V3 fountain code, wire-compatible with the C++ reference (catid/wirehair `codec/v3`, encoding
//! version 1, profile `STANDARD_2026_12`): same descriptor, same packet supports, same precode and heavy pencil, hence
//! the same repair bytes and the same decode outcome for any set of received packets.
//!
//! Wirehair FEC was created by Christopher A. Taylor: <https://wirehairfec.com>. Copyright (c) 2018, Christopher A.
//! Taylor. All rights reserved. BSD 3-clause license; this port is derived from upstream catid/wirehair (fab0d13)
//! under it; see the full notice in `wirehair3/LICENSE`.
//!
//! Layout: [`prf`] (parameter schedule, SipHash-2-4 key derivation, packet supports, LDPC precode and heavy tags, a
//! line-for-line port of `wh3_prf.cpp`), [`kernels`] (runtime-selected bulk block kernels; portable scalar today),
//! [`solver`] (the linear solver) and the facade below.
//!
//! The code is the linear system of the upstream math docs: `N = K + S_ldpc + h` intermediate blocks `D`; packet `i`
//! is the XOR of `D` over its 5- or 6-column support; LDPC rows XOR to zero; `h` heavy rows satisfy
//! `(A + theta * B) D = 0` with `theta = x` in GF(2^64) (`x^64 + x^4 + x^3 + x + 1`), applied to each 8-byte
//! little-endian word. Encoding solves the systematic instance (ids `0..K`), decoding the received one. A
//! full-column-rank system has exactly one solution, so the solver here (not a transliteration of upstream's
//! `wh3_pencil_solver.cpp`) produces byte-identical output, and it reports `Decoded` exactly when upstream does:
//! after the first push that gives the system full column rank.
//!
//! Scope, by design for STP: `block_bytes` must be a multiple of 64 (so no sub-word tail field), `K <= 60000`
//! (regime Pc16 only), single thread, no C ABI, no borrowed-output decoder, no batch emission.
#![allow(clippy::needless_range_loop)]

pub mod kernels;
mod fr;
mod gj;
pub(crate) mod pencil;
pub mod prf;
pub mod solver;
pub mod tape;

#[cfg(test)]
mod adv;
#[cfg(test)]
mod jobs_test;
#[cfg(test)]
mod pq_test;
#[cfg(test)]
mod bench;

use kernels::KernelTable;
use solver::{Graph, RowSource, SolveError, Workspace};
pub use solver::ParallelFor;

/// Serialized descriptor length.
pub const DESCRIPTOR_BYTES: usize = 32;
/// Wire encoding version.
pub const ENCODING_VERSION: u32 = 1;
/// The standard profile id (`"WHV32026"`).
pub const PROFILE_STANDARD_2026_12: u64 = 0x5748_5633_3230_3236;
/// The PQ profile id (`"WHV3PQ26"`): like the standard profile, but the PRF
/// keys use `m1 = 0` (no message length, no block size) and the seed is
/// fixed per K ([`pq_seed`]), so the code depends on K alone and one
/// [`EncoderPlan`] per K serves every message length and block size.
pub const PROFILE_PQ_2026_12: u64 = 0x5748_5633_5051_3236;
/// The fixed PQ seed.
pub const PQ_SEED: u32 = 0;
/// K values whose PQ code fails with [`PQ_SEED`] (precode/tag build or
/// the systematic encoder solve), with their replacement seeds. Found by
/// the offline sweep `pq_sweep` over K = 2..=60000.
pub const PQ_SEED_EXCEPTIONS: &[(u32, u32)] = &[];

/// The PQ profile seed for `k` blocks.
pub fn pq_seed(k: u32) -> u32 {
    PQ_SEED_EXCEPTIONS.iter().find(|e| e.0 == k).map_or(PQ_SEED, |e| e.1)
}

/// Smallest supported block count.
pub const MIN_BLOCKS: u32 = 2;
/// Largest supported block count (upstream regime Pc16).
pub const MAX_BLOCKS: u32 = 60_000;
/// `block_bytes` must be a positive multiple of this (one 64-byte strip).
pub const BLOCK_ALIGN: u32 = 64;
/// Upstream maximum block size.
pub const MAX_BLOCK_BYTES: u32 = 64 * 1024 * 1024;
/// Default extra repair slots of a decoder (upstream default).
pub const DEFAULT_MAX_EXTRA_REPAIRS: u32 = 16;
/// Upper bound on extra repair slots (upstream maximum).
pub const MAX_EXTRA_REPAIRS: u32 = 1024;

/// Error codes, named as upstream `WirehairV3Result`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidInput,
    InvalidSize,
    UnsupportedVersion,
    UnsupportedProfile,
    BufferTooSmall,
    PoolFull,
    DuplicateConflict,
    BadSeed,
    NotReady,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;

/// Decoder state after a push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeStatus {
    NeedMore,
    Decoded,
}

/// The 32-byte session descriptor: `"WHV3"`, u32 version, u64 profile, u64 message bytes, u32 block bytes,
/// u32 seed, all little-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Descriptor {
    profile: u64,
    message_bytes: u64,
    block_bytes: u32,
    seed: u32,
    block_count: u32,
    final_block_bytes: u32,
}

impl Descriptor {
    /// Validates and builds a PQ-profile descriptor ([`PROFILE_PQ_2026_12`];
    /// the seed is [`pq_seed`] of K).
    pub fn new_pq(message_bytes: u64, block_bytes: u32) -> Result<Self> {
        let mut d = Self::new(message_bytes, block_bytes, 0)?;
        d.profile = PROFILE_PQ_2026_12;
        d.seed = pq_seed(d.block_count);
        Ok(d)
    }

    /// The profile id.
    pub fn profile(&self) -> u64 {
        self.profile
    }

    /// Validates and builds a standard-profile descriptor.
    pub fn new(message_bytes: u64, block_bytes: u32, seed: u32) -> Result<Self> {
        if block_bytes == 0 || !block_bytes.is_multiple_of(BLOCK_ALIGN) || block_bytes > MAX_BLOCK_BYTES || message_bytes == 0 {
            return Err(Error::InvalidSize);
        }
        let bb = block_bytes as u64;
        let k = message_bytes.div_ceil(bb);
        if k < MIN_BLOCKS as u64 || k > MAX_BLOCKS as u64 || message_bytes > usize::MAX as u64 {
            return Err(Error::InvalidSize);
        }
        let rem = (message_bytes % bb) as u32;
        Ok(Descriptor {
            profile: PROFILE_STANDARD_2026_12,
            message_bytes,
            block_bytes,
            seed,
            block_count: k as u32,
            final_block_bytes: if rem != 0 { rem } else { block_bytes },
        })
    }

    pub fn serialize(&self) -> [u8; DESCRIPTOR_BYTES] {
        let mut o = [0u8; DESCRIPTOR_BYTES];
        o[0..4].copy_from_slice(b"WHV3");
        o[4..8].copy_from_slice(&ENCODING_VERSION.to_le_bytes());
        o[8..16].copy_from_slice(&self.profile.to_le_bytes());
        o[16..24].copy_from_slice(&self.message_bytes.to_le_bytes());
        o[24..28].copy_from_slice(&self.block_bytes.to_le_bytes());
        o[28..32].copy_from_slice(&self.seed.to_le_bytes());
        o
    }

    /// Parses and validates a serialized descriptor (upstream check order).
    pub fn validate(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < DESCRIPTOR_BYTES {
            return Err(Error::InvalidInput);
        }
        if &bytes[0..4] != b"WHV3" {
            return Err(Error::InvalidInput);
        }
        let le32 = |o: usize| u32::from_le_bytes(bytes[o..o + 4].try_into().unwrap());
        let le64 = |o: usize| u64::from_le_bytes(bytes[o..o + 8].try_into().unwrap());
        if le32(4) != ENCODING_VERSION {
            return Err(Error::UnsupportedVersion);
        }
        match le64(8) {
            PROFILE_STANDARD_2026_12 => Self::new(le64(16), le32(24), le32(28)),
            PROFILE_PQ_2026_12 => {
                let d = Self::new_pq(le64(16), le32(24))?;
                if le32(28) != d.seed {
                    return Err(Error::InvalidInput);
                }
                Ok(d)
            }
            _ => Err(Error::UnsupportedProfile),
        }
    }

    pub fn message_bytes(&self) -> u64 {
        self.message_bytes
    }
    pub fn block_bytes(&self) -> u32 {
        self.block_bytes
    }
    pub fn seed(&self) -> u32 {
        self.seed
    }
    /// `K`.
    pub fn block_count(&self) -> u32 {
        self.block_count
    }
    /// Length of systematic packet `K - 1`.
    pub fn final_block_bytes(&self) -> u32 {
        self.final_block_bytes
    }
    /// Wire length of packet `id`.
    pub fn packet_bytes(&self, id: u32) -> u32 {
        if id.wrapping_add(1) == self.block_count { self.final_block_bytes } else { self.block_bytes }
    }
}

/// Memory requirements of a codec object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requirements {
    /// Heap bytes this port allocates up front for the object (its own layout, not upstream's arena).
    pub arena_bytes: u64,
    pub message_bytes: u64,
    pub block_bytes: u32,
    pub final_block_bytes: u32,
    pub block_count: u32,
    /// Intermediate block count `N`.
    pub intermediate_count: u32,
}

fn graph_keys(desc: &Descriptor) -> prf::PrfKeys {
    let k = desc.block_count;
    if desc.profile == PROFILE_PQ_2026_12 {
        prf::derive_prf_keys_m1(PROFILE_PQ_2026_12, 0, desc.seed, k)
    } else {
        prf::derive_prf_keys(PROFILE_STANDARD_2026_12, desc.message_bytes, desc.block_bytes, desc.seed, k)
    }
}

fn build_graph(desc: &Descriptor) -> Result<Graph> {
    let k = desc.block_count;
    let pm = prf::get_pc_params(k).ok_or(Error::InvalidSize)?;
    let keys = graph_keys(desc);
    let mut pre = prf::Precode { offsets: Vec::new(), cols: Vec::new(), tag_coords_3: Vec::new(), tag_r: Vec::new() };
    if !prf::build_precode_and_tags(&pm, &keys, &mut pre) {
        return Err(Error::BadSeed);
    }
    Ok(Graph { pm, keys, pre })
}

fn requirements(desc: &Descriptor, extra_rows: u64, include_rx: bool) -> Requirements {
    let pm = prf::get_pc_params(desc.block_count).expect("validated descriptor");
    let n = pm.n as u64;
    let sb = desc.block_bytes as u64;
    let rows = desc.block_count as u64 + extra_rows;
    let rx = if include_rx { rows * sb } else { sb };
    // D table + received rows + graph + rough solver scratch.
    let graph = (pm.s as u64 + 1) * 4 + n * 3 * 2 + n * 3 + 3 * pm.tag_m as u64 * 16;
    let scratch = (rows + pm.s as u64) * 32 + n * 40 + (3 * pm.tag_m as u64 + 2 * pm.h as u64) * sb;
    Requirements {
        arena_bytes: n * sb + rx + graph + scratch,
        message_bytes: desc.message_bytes,
        block_bytes: desc.block_bytes,
        final_block_bytes: desc.final_block_bytes,
        block_count: desc.block_count,
        intermediate_count: pm.n,
    }
}

/// XOR of the strip-major intermediate blocks over packet `id`'s support.
fn emit_from_strips(g: &Graph, d: &tape::Strips, id: u32, out: &mut [u8]) -> Result<()> {
    let mut cols = [0u16; 6];
    let deg = prf::sample_support(&g.pm, &g.keys, id, &mut cols, 0).ok_or(Error::BadSeed)? as usize;
    d.xor_cols(&cols[..deg], out);
    Ok(())
}

/// XOR of the intermediate blocks over packet `id`'s support.
fn emit_from_d(g: &Graph, k: &KernelTable, d: &[u8], sb: usize, id: u32, out: &mut [u8]) -> Result<()> {
    let mut cols = [0u16; 6];
    let deg = prf::sample_support(&g.pm, &g.keys, id, &mut cols, 0).ok_or(Error::BadSeed)? as usize;
    let c0 = cols[0] as usize;
    out.copy_from_slice(&d[c0 * sb..(c0 + 1) * sb]);
    for &c in &cols[1..deg] {
        let c = c as usize;
        (k.xor_into)(out, &d[c * sb..(c + 1) * sb]);
    }
    Ok(())
}

/// Symbolic small-K mode: the intermediate blocks are solved as GF(2^64)
/// coefficient vectors over the input rows (one lane per row, 8 lanes per
/// 64-byte strip), and a block is then formed by lane-wise multiply-adds
/// of the rows. Bit-exact with the data path; cheaper when the coefficient
/// vectors are much shorter than a block. These are the largest row counts
/// that use it, measured at S = 1216 (Apple M-series, scalar kernels):
/// decode is a single solve plus one K-term sum per lost block, so it wins
/// up to K = 64 (64 vs 107 us). Every encoder repair costs K mul-adds:
/// ~0.05 us each at S = 1216 with a hardware carry-less multiply, so the
/// encoder goes up to K = 32 (break-even near 28 repairs); ~0.32 us with
/// the portable kernel, so it stops at K = 16 (35 us setup + 5 us per
/// repair, vs 91 us + 0.1 us).
const SYM_MAX_LANES_DEC: usize = 64;
/// The symbolic decode is used while `missing * lanes^2` is at most this: measured
/// against the solve on data at block sizes 1216 and 9152, it is ahead for any loss
/// up to 32 lanes, and up to about 11 missing blocks at 64 lanes.
const SYM_MAX_WORK: usize = 48_000;
/// Output-sum mul-add bytes (`rows * block bytes` per missing block) one step of an
/// in-place symbolic decode writes: about 45 us on an Apple M core.
const SYM_EMIT_STEP_BYTES: usize = 1 << 20;
const SYM_MAX_LANES_ENC: usize = 16;
const SYM_MAX_LANES_ENC_FAST_MUL: usize = 32;

/// Bytes per coefficient vector over `lanes` rows (whole 64-byte strips).
fn sym_bytes(lanes: usize) -> usize {
    lanes.div_ceil(8) * 64
}

/// Unit right-hand sides: row `j` is the vector with lane `j` = 1.
struct UnitRows {
    data: Vec<u8>,
    sbc: usize,
}

impl UnitRows {
    fn new(lanes: usize) -> Self {
        let sbc = sym_bytes(lanes);
        let mut data = vec![0u8; lanes * sbc];
        for j in 0..lanes {
            data[j * sbc + j * 8] = 1;
        }
        UnitRows { data, sbc }
    }
}

impl RowSource for UnitRows {
    fn row(&self, i: usize) -> &[u8] {
        &self.data[i * self.sbc..(i + 1) * self.sbc]
    }
}

/// Forms packet `id` from symbolic intermediates `c` (`sbc` bytes each) and
/// the `lanes` input rows: out = sum over j of coef_j * row_j.
#[allow(clippy::too_many_arguments)]
fn emit_from_coef(g: &Graph, k: &KernelTable, c: &[u8], sbc: usize, lanes: usize, rows: &dyn RowSource, id: u32, cv: &mut [u8], out: &mut [u8]) -> Result<()> {
    emit_from_d(g, k, c, sbc, id, cv)?;
    out.fill(0);
    for j in 0..lanes {
        let w = u64::from_le_bytes(cv[j * 8..j * 8 + 8].try_into().unwrap());
        match w {
            0 => {}
            1 => (k.xor_into)(out, rows.row(j)),
            _ => (k.muladd)(out, rows.row(j), w),
        }
    }
    Ok(())
}

/// The zero-padded final block of `message` (checks its length).
fn last_block(desc: &Descriptor, message: &[u8]) -> Result<Vec<u8>> {
    if message.len() as u64 != desc.message_bytes {
        return Err(Error::InvalidSize);
    }
    let sb = desc.block_bytes as usize;
    let k = desc.block_count as usize;
    let mut last = vec![0u8; sb];
    last[..desc.final_block_bytes as usize].copy_from_slice(&message[(k - 1) * sb..]);
    Ok(last)
}

struct MessageRows<'a> {
    msg: &'a [u8],
    sb: usize,
    last: &'a [u8],
    k: usize,
}

impl RowSource for MessageRows<'_> {
    fn row(&self, i: usize) -> &[u8] {
        if i + 1 == self.k { self.last } else { &self.msg[i * self.sb..(i + 1) * self.sb] }
    }
}

/// The message-independent part of an encoder for one [`Descriptor`]: the
/// code graph and, for small K, the intermediate blocks as coefficient
/// vectors over the source blocks. Build it once and pass it to
/// [`Encoder::with_plan`] for every message with the same descriptor; with a
/// symbolic plan the encoder setup is then only a few copies. The graph
/// depends on the whole descriptor (the PRF keys bind message length, block
/// size, seed and K), so a plan is reusable only for an identical descriptor.
#[derive(Clone)]
pub struct EncoderPlan {
    desc: Descriptor,
    graph: Graph,
    kern: &'static KernelTable,
    /// Coefficient vectors (n x `sym_bytes(K)`), empty when the message
    /// must be solved on data.
    coef: Vec<u8>,
    /// The data work of the encoder solve (message independent), when not
    /// symbolic.
    tape: Option<std::sync::Arc<tape::Tape>>,
    /// What [`Decoder::run_solve_with_plan`] needs besides the tape.
    direct: Option<std::sync::Arc<solver::DirectForm>>,
}

impl EncoderPlan {
    pub fn new(desc: Descriptor) -> Result<Self> {
        let mut job = EncoderPlanJob::new(desc)?;
        loop {
            let mut budget = i64::MAX;
            if let Some(r) = job.run_units(&mut budget) {
                return r;
            }
        }
    }

    pub fn descriptor(&self) -> Descriptor {
        self.desc
    }

    /// True when encoders from this plan need no solve of their own.
    pub fn is_symbolic(&self) -> bool {
        !self.coef.is_empty()
    }
}

/// Plan work units (roughly ns on an Apple M core) one [`EncoderPlanJob`]
/// step (and so one plan step of an [`EncoderJob`]) runs.
pub const PLAN_STEP_UNITS: i64 = 70_000;

/// [`EncoderPlan::new`] in bounded slices: call [`Self::step`] until it
/// returns the plan. The result is identical to [`EncoderPlan::new`] (it is
/// the same code, run with an unlimited budget there).
pub struct EncoderPlanJob {
    desc: Descriptor,
    kern: &'static KernelTable,
    pm: prf::PcParams,
    keys: prf::PrfKeys,
    pre: prf::Precode,
    pre_job: Option<prf::PrecodeJob>,
    graph: Option<Graph>,
    ids: Vec<u32>,
    ws: Workspace,
    job: solver::PlanJob,
    done: bool,
}

impl EncoderPlanJob {
    pub fn new(desc: Descriptor) -> Result<Self> {
        let k = desc.block_count;
        let pm = prf::get_pc_params(k).ok_or(Error::InvalidSize)?;
        let keys = if desc.profile == PROFILE_PQ_2026_12 {
            prf::derive_prf_keys_m1(PROFILE_PQ_2026_12, 0, desc.seed, k)
        } else {
            prf::derive_prf_keys(PROFILE_STANDARD_2026_12, desc.message_bytes, desc.block_bytes, desc.seed, k)
        };
        Ok(EncoderPlanJob {
            desc,
            kern: kernels::select(),
            pm,
            keys,
            pre: prf::Precode { offsets: Vec::new(), cols: Vec::new(), tag_coords_3: Vec::new(), tag_r: Vec::new() },
            pre_job: Some(prf::PrecodeJob::new(&pm, &keys)),
            graph: None,
            ids: Vec::new(),
            ws: Workspace::default(),
            job: solver::PlanJob::default(),
            done: false,
        })
    }

    /// Gives the plan the op storage of an old tape to fill (capacity only).
    fn recycle_tape(&mut self, t: tape::Tape) {
        self.ws.tape = t;
    }

    /// Diagnostics: 0 while building the graph, else 1 + the plan phase.
    #[doc(hidden)]
    pub fn phase(&self) -> u8 {
        if self.pre_job.is_some() { 0 } else { 1 + self.job.phase() }
    }

    /// One bounded step ([`PLAN_STEP_UNITS`]); `Some` with the plan (or the
    /// error) when finished. Calling again after that returns `Some(Err(InvalidInput))`.
    pub fn step(&mut self) -> Option<Result<EncoderPlan>> {
        let mut budget = PLAN_STEP_UNITS;
        self.run_units(&mut budget)
    }

    fn run_units(&mut self, budget: &mut i64) -> Option<Result<EncoderPlan>> {
        if self.done {
            return Some(Err(Error::InvalidInput));
        }
        let r = self.run_inner(budget);
        if r.is_some() {
            self.done = true;
        }
        r
    }

    fn run_inner(&mut self, budget: &mut i64) -> Option<Result<EncoderPlan>> {
        let desc = self.desc;
        let k = desc.block_count as usize;
        if let Some(pj) = &mut self.pre_job {
            match pj.step(&mut self.pre, budget) {
                None => return None,
                Some(false) => return Some(Err(Error::BadSeed)),
                Some(true) => {
                    self.pre_job = None;
                    let pre = core::mem::replace(&mut self.pre, prf::Precode { offsets: Vec::new(), cols: Vec::new(), tag_coords_3: Vec::new(), tag_r: Vec::new() });
                    self.graph = Some(Graph { pm: self.pm, keys: self.keys, pre });
                    self.ids = (0..k as u32).collect();
                    if *budget <= 0 {
                        return None;
                    }
                }
            }
        }
        let graph = self.graph.as_ref().expect("graph built");
        let kern = self.kern;
        let sb = desc.block_bytes as usize;
        let sym_max = if kern.fast_mul { SYM_MAX_LANES_ENC_FAST_MUL } else { SYM_MAX_LANES_ENC };
        let mut coef = Vec::new();
        let mut tape = None;
        let mut direct = None;
        if k <= sym_max && sym_bytes(k) < sb {
            let unit = UnitRows::new(k);
            coef = vec![0u8; graph.pm.n as usize * unit.sbc];
            if solver::solve(graph, kern, &self.ids, &unit, unit.sbc, &mut self.ws, &mut coef).is_err() {
                return Some(Err(Error::BadSeed));
            }
        } else {
            match self.job.step(graph, &self.ids, &mut self.ws, budget)? {
                Ok(()) => {
                    direct = Some(std::sync::Arc::new(self.job.take_direct_form(&mut self.ws, graph.pm.n as usize)));
                    tape = Some(std::sync::Arc::new(core::mem::take(&mut self.ws.tape)));
                }
                Err(_) => return Some(Err(Error::BadSeed)),
            }
        }
        let graph = self.graph.take().expect("graph built");
        Some(Ok(EncoderPlan { desc, graph, kern, coef, tape, direct }))
    }
}

/// Encoder over a borrowed message.
pub struct Encoder<'a> {
    desc: Descriptor,
    msg: &'a [u8],
    plan: std::borrow::Cow<'a, EncoderPlan>,
    /// Intermediate blocks on data (empty for a symbolic plan).
    d: tape::Strips,
    last: Vec<u8>,
}

impl<'a> Encoder<'a> {
    pub fn requirements(desc: &Descriptor) -> Requirements {
        requirements(desc, 0, false)
    }

    /// Builds the code and solves for the intermediate blocks of `message` (exactly `message_bytes` long).
    pub fn new(desc: Descriptor, message: &'a [u8]) -> Result<Self> {
        Self::from_plan(std::borrow::Cow::Owned(EncoderPlan::new(desc)?), message)
    }

    /// Like [`Self::new`] with a prepared plan for the same descriptor.
    pub fn with_plan(plan: &'a EncoderPlan, message: &'a [u8]) -> Result<Self> {
        Self::from_plan(std::borrow::Cow::Borrowed(plan), message)
    }

    /// Like [`Self::new`], running the strip groups of the solve through
    /// `par` (see [`ParallelFor`]); the result is bit-identical.
    pub fn new_parallel(desc: Descriptor, message: &'a [u8], par: &ParallelFor<'_>) -> Result<Self> {
        Self::from_plan_par(std::borrow::Cow::Owned(EncoderPlan::new(desc)?), message, Some(par))
    }

    /// Like [`Self::with_plan`], running the strip groups through `par`.
    pub fn with_plan_parallel(plan: &'a EncoderPlan, message: &'a [u8], par: &ParallelFor<'_>) -> Result<Self> {
        Self::from_plan_par(std::borrow::Cow::Borrowed(plan), message, Some(par))
    }

    /// PQ profile: one plan per K serves every message length and block
    /// size. `plan` must come from a PQ descriptor with the same K as `desc`.
    pub fn with_pq_plan(plan: &'a EncoderPlan, desc: Descriptor, message: &'a [u8]) -> Result<Self> {
        if plan.desc.profile != PROFILE_PQ_2026_12 || desc.profile != PROFILE_PQ_2026_12 || plan.desc.block_count != desc.block_count {
            return Err(Error::InvalidInput);
        }
        Self::from_plan_desc(std::borrow::Cow::Borrowed(plan), desc, message, None)
    }

    /// Like [`Self::new`], reusing the storage of `prev` (any descriptor;
    /// it is consumed): its intermediate blocks and, when it owns its plan,
    /// the plan's op storage. Same result as [`Self::new`]; it saves the
    /// allocation and first-touch cost of those buffers (~2 ms at K=60000).
    /// Hold a spent encoder only while another one is coming: it keeps all
    /// of its memory.
    pub fn new_reusing(desc: Descriptor, message: &'a [u8], prev: Encoder<'_>) -> Result<Self> {
        let Encoder { plan, d, .. } = prev;
        let mut job = EncoderPlanJob::new(desc)?;
        if let std::borrow::Cow::Owned(p) = plan {
            if let Some(t) = p.tape.and_then(|t| std::sync::Arc::try_unwrap(t).ok()) {
                job.recycle_tape(t);
            }
        }
        let plan = loop {
            let mut budget = i64::MAX;
            if let Some(r) = job.run_units(&mut budget) {
                break r?;
            }
        };
        Self::from_plan_desc_in(std::borrow::Cow::Owned(plan), desc, message, None, d)
    }

    fn from_plan(plan: std::borrow::Cow<'a, EncoderPlan>, message: &'a [u8]) -> Result<Self> {
        Self::from_plan_par(plan, message, None)
    }

    fn from_plan_par(plan: std::borrow::Cow<'a, EncoderPlan>, message: &'a [u8], par: Option<&ParallelFor<'_>>) -> Result<Self> {
        let desc = plan.desc;
        Self::from_plan_desc(plan, desc, message, par)
    }

    fn from_plan_desc(plan: std::borrow::Cow<'a, EncoderPlan>, desc: Descriptor, message: &'a [u8], par: Option<&ParallelFor<'_>>) -> Result<Self> {
        Self::from_plan_desc_in(plan, desc, message, par, tape::Strips::default())
    }

    fn from_plan_desc_in(plan: std::borrow::Cow<'a, EncoderPlan>, desc: Descriptor, message: &'a [u8], par: Option<&ParallelFor<'_>>, mut d: tape::Strips) -> Result<Self> {
        let last = last_block(&desc, message)?;
        if plan.tape.is_none() {
            d = tape::Strips::default();
        }
        if let Some(t) = &plan.tape {
            let sb = desc.block_bytes as usize;
            let k = desc.block_count as usize;
            let rows = MessageRows { msg: message, sb, last: &last, k };
            solver::exec_tape(t, plan.kern, &rows, sb, plan.graph.pm.n as usize, &mut d, par);
        }
        Ok(Encoder { desc, msg: message, plan, d, last })
    }

    pub fn descriptor(&self) -> Descriptor {
        self.desc
    }

    /// Writes packet `id` (systematic or repair) to the front of `out`; returns its length.
    pub fn emit_packet_into(&self, id: u32, out: &mut [u8]) -> Result<usize> {
        let sb = self.desc.block_bytes as usize;
        let len = self.desc.packet_bytes(id) as usize;
        if out.len() < len {
            return Err(Error::BufferTooSmall);
        }
        if id < self.desc.block_count {
            let off = id as usize * sb;
            out[..len].copy_from_slice(&self.msg[off..off + len]);
            return Ok(len);
        }
        let p = &*self.plan;
        if p.is_symbolic() {
            let k = self.desc.block_count as usize;
            let rows = MessageRows { msg: self.msg, sb, last: &self.last, k };
            let mut cv = [0u8; SYM_MAX_LANES_DEC * 8];
            let sbc = sym_bytes(k);
            emit_from_coef(&p.graph, p.kern, &p.coef, sbc, k, &rows, id, &mut cv[..sbc], &mut out[..sb])?;
        } else {
            emit_from_strips(&p.graph, &self.d, id, &mut out[..sb])?;
        }
        Ok(sb)
    }

    /// Like [`Self::emit_packet_into`] but only for repair ids (`id >= K`).
    pub fn emit_repair_into(&self, id: u32, out: &mut [u8]) -> Result<usize> {
        if id < self.desc.block_count {
            return Err(Error::InvalidInput);
        }
        self.emit_packet_into(id, out)
    }
}

/// Result of driving an [`EncoderJob`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobPoll {
    /// Budget spent with work left.
    Pending,
    /// Setup is complete; take the encoder with [`EncoderJob::into_encoder`].
    Ready,
    /// Setup failed with this error (the blocking constructor fails the same way).
    Failed(Error),
}

/// Work units (source blocks of one strip group, see `Tape::advance`) one
/// [`EncoderJob`] step runs; also the blocks one step allocates or copies.
pub const JOB_STEP_WORDS: usize = 16 << 10;
/// Input rows one [`EncoderJob`] step stages.
pub const JOB_STAGE_ROWS: usize = 4096;

/// An encoder setup that runs in budgeted slices, mirroring the V1
/// [`crate::wirehair::EncoderJob`]: create it, call [`Self::run`] until it
/// returns [`JobPoll::Ready`], then [`Self::into_encoder`]. The encoder is
/// bit-identical to [`Encoder::new`] / [`Encoder::with_plan`].
///
/// One step is either [`PLAN_STEP_UNITS`] of plan work (graph, peel,
/// elimination; message independent, absent with [`Self::with_plan`]; see
/// [`EncoderPlanJob`]) or [`JOB_STEP_WORDS`] words of the data tape.
pub struct EncoderJob<'a> {
    desc: Descriptor,
    msg: &'a [u8],
    plan: Option<std::borrow::Cow<'a, EncoderPlan>>,
    plan_job: Option<Box<EncoderPlanJob>>,
    last: Vec<u8>,
    d: tape::Strips,
    scratch: Vec<tape::Blk>,
    group: usize,
    pos: usize,
    /// Input rows of the current group already staged.
    staged: usize,
    state: JobPoll,
    steps: u64,
}

impl<'a> EncoderJob<'a> {
    /// A job that builds its own plan in its first step.
    pub fn new(desc: Descriptor, message: &'a [u8]) -> Result<Self> {
        let last = last_block(&desc, message)?;
        Ok(Self::make(desc, message, None, last))
    }

    /// A job over a prepared plan: only the data tape remains.
    pub fn with_plan(plan: &'a EncoderPlan, message: &'a [u8]) -> Result<Self> {
        let last = last_block(&plan.desc, message)?;
        Ok(Self::make(plan.desc, message, Some(std::borrow::Cow::Borrowed(plan)), last))
    }

    fn make(desc: Descriptor, msg: &'a [u8], plan: Option<std::borrow::Cow<'a, EncoderPlan>>, last: Vec<u8>) -> Self {
        EncoderJob { desc, msg, plan, plan_job: None, last, d: tape::Strips::default(), scratch: Vec::new(), group: 0, pos: 0, staged: 0, state: JobPoll::Pending, steps: 0 }
    }

    /// Steps run so far.
    pub fn steps_run(&self) -> u64 {
        self.steps
    }

    pub fn poll(&self) -> JobPoll {
        self.state
    }

    /// Runs steps while `budget` allows.
    pub fn run(&mut self, budget: &mut crate::wirehair::EncodeBudget) -> JobPoll {
        while self.state == JobPoll::Pending && budget.take() {
            self.steps += 1;
            self.step();
        }
        self.state
    }

    fn step(&mut self) {
        let Some(plan) = &self.plan else {
            if self.plan_job.is_none() {
                match EncoderPlanJob::new(self.desc) {
                    Ok(j) => self.plan_job = Some(Box::new(j)),
                    Err(e) => {
                        self.state = JobPoll::Failed(e);
                        return;
                    }
                }
            }
            match self.plan_job.as_mut().expect("plan job").step() {
                None => {}
                Some(Ok(p)) => {
                    self.plan = Some(std::borrow::Cow::Owned(p));
                    self.plan_job = None;
                }
                Some(Err(e)) => self.state = JobPoll::Failed(e),
            }
            return;
        };
        let Some(t) = &plan.tape else {
            self.state = JobPoll::Ready;
            return;
        };
        let sb = self.desc.block_bytes as usize;
        let strips = sb / tape::STRIP;
        let n = plan.graph.pm.n as usize;
        let lay = tape::Layout { nslots: n, strips };
        if self.d.lay.is_none() {
            // Output storage: reserved here, filled group by group below.
            self.d.lay = Some(lay);
            self.d.blocks = Vec::with_capacity(n * strips);
            return;
        }
        let g = self.group;
        let gs = lay.group_strips(g);
        let (d0, d1) = (lay.group_start(g), lay.group_start(g) + n * gs);
        // Fresh memory is zero-filled (first touch) in bounded slices.
        if self.d.blocks.len() < d1 {
            let to = d1.min(self.d.blocks.len() + JOB_STEP_WORDS);
            self.d.blocks.resize(to, [0u64; 8]);
            return;
        }
        let (sl, xl) = (tape::stage_len(t, &lay, g), tape::extra_len(t, &lay, g));
        if self.scratch.len() < sl + xl {
            let to = (sl + xl).min(self.scratch.len() + JOB_STEP_WORDS);
            self.scratch.resize(to, [0u64; 8]);
            return;
        }
        let k = self.desc.block_count as usize;
        let rows = MessageRows { msg: self.msg, sb, last: &self.last, k };
        let (stage, x) = self.scratch.split_at_mut(sl);
        let nst = t.row_order.len();
        if self.staged < nst {
            let to = nst.min(self.staged + JOB_STAGE_ROWS);
            tape::stage_rows(t, &rows, &lay, g, stage, self.staged, to);
            self.staged = to;
            return;
        }
        let end = t.advance(self.pos, JOB_STEP_WORDS);
        tape::exec_group(t, plan.kern, &lay, g, stage, &mut self.d.blocks[d0..d1], &mut x[..xl], self.pos, end);
        self.pos = end;
        if end == t.len() {
            self.group += 1;
            self.pos = 0;
            self.staged = 0;
            if self.group == lay.groups() {
                self.state = JobPoll::Ready;
            }
        }
    }

    /// The finished encoder (None until [`JobPoll::Ready`]).
    pub fn into_encoder(self) -> Option<Encoder<'a>> {
        if self.state != JobPoll::Ready {
            return None;
        }
        Some(Encoder { desc: self.desc, msg: self.msg, plan: self.plan?, d: self.d, last: self.last })
    }
}

struct SlotRows<'a> {
    data: &'a [u8],
    sb: usize,
}

impl RowSource for SlotRows<'_> {
    fn row(&self, i: usize) -> &[u8] {
        &self.data[i * self.sb..(i + 1) * self.sb]
    }
}

/// Decoder rows: copied packets in `slots`, in-place systematic blocks in the caller's message.
struct MixedRows<'a> {
    slots: &'a [u8],
    sb: usize,
    ids: &'a [u32],
    ext: &'a [bool],
    msg: &'a [u8],
    /// Zero-padded final block, used when that block is in place and short.
    last: &'a [u8],
    /// Blocks of `msg` that are whole (`block_bytes` long).
    whole: usize,
    /// What row [`ZERO_ROW`] reads: one block of zeros.
    zero: &'a [u8],
}

#[cfg(test)]
thread_local! {
    /// Test hook: the solve from an encoder plan finds its matrix singular.
    static PLAN_SOLVE_FAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Row number of the all-zero row (a missing block in a solve from an encoder plan).
const ZERO_ROW: u32 = u32::MAX;
/// Missing blocks up to which [`Decoder::run_solve_with_plan`] solves from the encoder plan.
pub const PLAN_SOLVE_MAX_MISSING: usize = 32;
/// Whether solving `l` missing blocks from the encoder plan beats the decoder's own
/// plan: it saves that plan (about K units) and pays `l * l` block multiplications
/// in each of the `groups` strip groups (4 of them cost a unit).
fn plan_solve_pays(l: usize, groups: usize, k: usize) -> bool {
    (1..=PLAN_SOLVE_MAX_MISSING).contains(&l) && l * l * groups <= 4 * k
}

/// Tape words one step of that solve copies from the plan.
const PLAN_COPY_WORDS: usize = 1 << 16;
/// Rows one step of it places.
const PLAN_ROWS_STEP: usize = 1 << 14;

impl RowSource for MixedRows<'_> {
    #[inline]
    fn row(&self, i: usize) -> &[u8] {
        if i == ZERO_ROW as usize {
            return self.zero;
        }
        if !self.ext[i] {
            return &self.slots[i * self.sb..(i + 1) * self.sb];
        }
        let id = self.ids[i] as usize;
        if id < self.whole { &self.msg[id * self.sb..(id + 1) * self.sb] } else { self.last }
    }
}

/// Decoded blocks come from the kept intermediates (`strips`, or `d` in symbolic mode).
const OUT_D: u8 = 0;
/// Blocks that were missing are in `rec`, received ones in `slots`.
const OUT_REC: u8 = 1;
/// Every block is in the caller's message buffer ([`Decoder::run_solve_in_place`]).
const OUT_IN_PLACE: u8 = 2;

/// Missing blocks whose bytes one [`Decoder::run_solve`] step writes per strip group.
pub const JOB_EMIT_BLOCKS: usize = 1024;
/// Missing blocks ahead whose destination the emit loop prefetches.
const EMIT_PREFETCH: usize = 12;
/// Missing blocks ahead whose source columns the emit loop prefetches.
const EMIT_SRC_AHEAD: usize = 2;


/// Decoder.
pub struct Decoder {
    desc: Descriptor,
    graph: Graph,
    kern: &'static KernelTable,
    cap: usize,
    ids: Vec<u32>,
    slots: Vec<u8>,
    /// Row index + 1 of each systematic id, 0 when not received.
    sys_row: Vec<u32>,
    sys_count: u32,
    /// Repair id -> row index.
    repair_rows: std::collections::HashMap<u32, u32>,
    d: Vec<u8>,
    strips: tape::Strips,
    ws: Workspace,
    decoded: bool,
    /// Symbolic mode: `d` holds coefficient vectors over this many rows.
    sym_lanes: usize,
    /// Symbolic in-place decode: the next block id whose output sum is still to be
    /// written to the caller's buffer (the coefficient solve is done; `decoded` is set,
    /// but the solve is reported done only once this is `None`).
    sym_emit: Option<u32>,
    /// The resumable solve ([`Self::run_solve`]) in progress.
    job: Option<Box<SolveJob>>,
    /// Row count of the last rejected solve: no new attempt until more rows arrive.
    tried: usize,
    /// The precode graph still being built ([`Self::new_deferred`]).
    pre_job: Option<Box<prf::PrecodeJob>>,
    /// Per row: its block is in the caller's message buffer ([`Self::push_in_place`]), not in `slots`.
    row_ext: Vec<bool>,
    /// Some row is in place: a solve needs the message buffer.
    in_place: bool,
    /// Where decoded blocks are (`OUT_*`).
    out_mode: u8,
    /// Systematic ids not received when the solve started, ascending.
    miss: Vec<u32>,
    /// Their recovered blocks (`OUT_REC`), `block_bytes` each.
    rec: Vec<u8>,
    /// Zero-padded copy of an in-place short final block.
    last_pad: Vec<u8>,
    /// A solve from an encoder plan failed: the decoder's own plan from now on.
    plan_off: bool,
    /// One block of zeros: what a solve from an encoder plan reads for a missing block.
    zero_row: Vec<u8>,
}

/// A resumable [`Decoder`] solve over its first `rows` rows: the matrix-only plan in
/// [`PLAN_STEP_UNITS`] steps (rank/inactive rejection before any data work), then the data
/// tape exactly as [`EncoderJob`] runs it.
struct SolveJob {
    rows: usize,
    plan: solver::PlanJob,
    planned: bool,
    scratch: Vec<tape::Blk>,
    group: usize,
    pos: usize,
    staged: usize,
    /// Missing blocks written for the current group.
    emitted: usize,
    /// Rows whose copied systematic block went to the message (in-place finish).
    copied: usize,
    /// Solve from an encoder plan ([`Decoder::planned_step`]): its setup phase, 0 when
    /// this is the decoder's own plan.
    via: u8,
    /// Its repair rows (decoder row numbers), one per missing block.
    reps: Vec<u32>,
    /// Bitmap of the missing blocks.
    missing: Vec<u64>,
    /// Stage position of each missing block.
    upos: Vec<u32>,
    /// First of the slots holding `rho`.
    rho0: u32,
    /// The matrix M (`rho = M * missing`), row major; its inverse once the setup is done.
    mat: Vec<u64>,
}

impl Decoder {
    pub fn requirements(desc: &Descriptor, max_extra_repairs: u32) -> Requirements {
        requirements(desc, max_extra_repairs.clamp(1, MAX_EXTRA_REPAIRS) as u64, true)
    }

    /// `max_extra_repairs` is the number of rows kept beyond `K` (0 selects the default 16; max 1024).
    pub fn new(desc: Descriptor, max_extra_repairs: u32) -> Result<Self> {
        let graph = build_graph(&desc)?;
        Self::make(desc, max_extra_repairs, graph, None)
    }

    /// Like [`Self::new`] but the precode graph is built in bounded steps by the
    /// first [`Self::run_solve`] calls (a blocking [`Self::push_packet`] finishes it).
    pub fn new_deferred(desc: Descriptor, max_extra_repairs: u32) -> Result<Self> {
        let k = desc.block_count;
        let pm = prf::get_pc_params(k).ok_or(Error::InvalidSize)?;
        let keys = graph_keys(&desc);
        let pre = prf::Precode { offsets: Vec::new(), cols: Vec::new(), tag_coords_3: Vec::new(), tag_r: Vec::new() };
        let job = prf::PrecodeJob::new(&pm, &keys);
        Self::make(desc, max_extra_repairs, Graph { pm, keys, pre }, Some(Box::new(job)))
    }

    /// Like [`Self::new`], reusing the buffers of `prev` (any descriptor; it
    /// is consumed): received-row storage and intermediate blocks. Same behaviour as [`Self::new`]; it saves the allocation
    /// and first-touch cost of those buffers. A spent decoder keeps all of
    /// its memory, so hold one only while another decode is coming.
    pub fn new_reusing(desc: Descriptor, max_extra_repairs: u32, prev: Decoder) -> Result<Self> {
        let graph = build_graph(&desc)?;
        Self::make_in(desc, max_extra_repairs, graph, None, Some(prev))
    }

    /// [`Self::new_deferred`] reusing the buffers of `prev`, as [`Self::new_reusing`].
    pub fn new_deferred_reusing(desc: Descriptor, max_extra_repairs: u32, prev: Decoder) -> Result<Self> {
        let k = desc.block_count;
        let pm = prf::get_pc_params(k).ok_or(Error::InvalidSize)?;
        let keys = graph_keys(&desc);
        let pre = prf::Precode { offsets: Vec::new(), cols: Vec::new(), tag_coords_3: Vec::new(), tag_r: Vec::new() };
        let job = prf::PrecodeJob::new(&pm, &keys);
        Self::make_in(desc, max_extra_repairs, Graph { pm, keys, pre }, Some(Box::new(job)), Some(prev))
    }

    /// Finishes the deferred precode graph: `Ok(true)` once built. Bounded by `units`
    /// unless `units` is `i64::MAX`.
    fn build_step(&mut self, units: &mut i64) -> Result<bool> {
        let Some(job) = &mut self.pre_job else { return Ok(true) };
        match job.step(&mut self.graph.pre, units) {
            None => Ok(false),
            Some(false) => Err(Error::BadSeed),
            Some(true) => {
                self.pre_job = None;
                Ok(true)
            }
        }
    }

    fn make(desc: Descriptor, max_extra_repairs: u32, graph: Graph, pre_job: Option<Box<prf::PrecodeJob>>) -> Result<Self> {
        Self::make_in(desc, max_extra_repairs, graph, pre_job, None)
    }

    fn make_in(desc: Descriptor, max_extra_repairs: u32, graph: Graph, pre_job: Option<Box<prf::PrecodeJob>>, prev: Option<Decoder>) -> Result<Self> {
        if max_extra_repairs > MAX_EXTRA_REPAIRS {
            return Err(Error::InvalidInput);
        }
        let extra = if max_extra_repairs == 0 { DEFAULT_MAX_EXTRA_REPAIRS } else { max_extra_repairs };
        let sb = desc.block_bytes as usize;
        let k = desc.block_count as usize;
        let cap = k + extra as usize;
        let (mut ids, mut slots, mut sys_row, mut repair_rows, mut d, strips, ws, mut row_ext, mut rec) = match prev {
            // Every row is fully written when inserted, so old slot contents need no clearing.
            // The solver workspace is not carried over: reusing it measured slower (K=60000: +5 ms).
            Some(p) => (p.ids, p.slots, p.sys_row, p.repair_rows, p.d, p.strips, Workspace::default(), p.row_ext, p.rec),
            None => (Vec::new(), Vec::new(), Vec::new(), std::collections::HashMap::new(), Vec::new(), tape::Strips::default(), Workspace::default(), Vec::new(), Vec::new()),
        };
        row_ext.clear();
        row_ext.reserve(cap);
        rec.clear();
        ids.clear();
        ids.reserve(cap);
        if slots.is_empty() {
            slots = vec![0u8; cap * sb];
        } else {
            slots.resize(cap * sb, 0);
        }
        sys_row.clear();
        sys_row.resize(k, 0);
        repair_rows.clear();
        repair_rows.reserve(extra as usize * 2);
        d.clear();
        Ok(Decoder {
            desc,
            kern: kernels::select(),
            cap,
            ids,
            slots,
            sys_row,
            sys_count: 0,
            repair_rows,
            d,
            strips,
            graph,
            ws,
            decoded: false,
            sym_lanes: 0,
            sym_emit: None,
            job: None,
            tried: 0,
            pre_job,
            row_ext,
            in_place: false,
            out_mode: OUT_D,
            miss: Vec::new(),
            rec,
            last_pad: Vec::new(),
            plan_off: false,
            zero_row: Vec::new(),
        })
    }

    pub fn descriptor(&self) -> Descriptor {
        self.desc
    }

    pub fn is_decoded(&self) -> bool {
        self.finished()
    }

    /// Received packet count held by the decoder.
    pub fn received(&self) -> usize {
        self.ids.len()
    }

    fn row(&self, i: usize) -> &[u8] {
        let sb = self.desc.block_bytes as usize;
        &self.slots[i * sb..(i + 1) * sb]
    }

    /// Adds packet `id`; `data` must be exactly [`Descriptor::packet_bytes`] long.
    pub fn push_packet(&mut self, id: u32, data: &[u8]) -> Result<DecodeStatus> {
        self.push_packet_with(id, data, None)
    }

    /// Like [`Self::push_packet`]; a solve this push triggers runs its strip
    /// groups through `par` (see [`ParallelFor`]). Results are identical.
    pub fn push_packet_parallel(&mut self, id: u32, data: &[u8], par: &ParallelFor<'_>) -> Result<DecodeStatus> {
        self.push_packet_with(id, data, Some(par))
    }

    fn push_packet_with(&mut self, id: u32, data: &[u8], par: Option<&ParallelFor<'_>>) -> Result<DecodeStatus> {
        if !self.insert(id, data)? {
            return Ok(if self.finished() { DecodeStatus::Decoded } else { DecodeStatus::NeedMore });
        }
        // With in-place rows a solve needs the message buffer: see `solve_in_place`.
        if self.ids.len() < self.desc.block_count as usize || self.in_place {
            return Ok(DecodeStatus::NeedMore);
        }
        // A blocking solve replaces any resumable one in progress (it would share `ws`).
        self.job = None;
        self.build_step(&mut { i64::MAX })?;
        self.try_decode(par)
    }

    /// Adds packet `id` like [`Self::push_packet`] but never solves: a due solve runs
    /// in bounded steps through [`Self::run_solve`] ([`Self::solve_pending`]).
    pub fn push_packet_deferred(&mut self, id: u32, data: &[u8]) -> Result<DecodeStatus> {
        self.insert(id, data)?;
        Ok(if self.finished() { DecodeStatus::Decoded } else { DecodeStatus::NeedMore })
    }

    /// True while [`Self::run_solve`] has work: a deferred graph to build, a solve in progress, or at least K rows
    /// and more of them than at the last rejected attempt.
    pub fn solve_pending(&self) -> bool {
        self.sym_emit.is_some()
            || !self.decoded
                && (self.pre_job.is_some() || self.job.is_some() || (self.ids.len() >= self.desc.block_count as usize && self.ids.len() > self.tried))
    }

    /// Advances the pending solve while `budget` allows, one bounded step per budget
    /// step: a [`PLAN_STEP_UNITS`] plan slice or [`JOB_STEP_WORDS`] words of the data
    /// tape (like [`EncoderJob`]). The result is bit-identical to a blocking solve.
    /// `Decoded` once solved; `NeedMore` while unsolved (see [`Self::solve_pending`]).
    pub fn run_solve(&mut self, budget: &mut crate::wirehair::EncodeBudget) -> Result<DecodeStatus> {
        if self.in_place && !self.decoded {
            return Err(Error::InvalidInput);
        }
        while self.solve_pending() && budget.take() {
            self.solve_step(None, None)?;
        }
        Ok(if self.finished() { DecodeStatus::Decoded } else { DecodeStatus::NeedMore })
    }

    /// Registers systematic packet `id` (`id < K`) as received *in place*: the caller
    /// keeps a message buffer ([`Descriptor::message_bytes`] long) and has stored the
    /// packet at its home offset `id * block_bytes`. Nothing is copied. The block must
    /// stay unchanged until the decoder reports `Decoded`. A decoder with in-place rows
    /// solves only through [`Self::run_solve_in_place`] / [`Self::solve_in_place`], which
    /// read those rows from the buffer and write every other block to its home offset;
    /// repair packets (and systematic ones the caller did not store) still go through
    /// [`Self::push_packet_deferred`]. An id that is already known is ignored (there is
    /// no data to compare).
    pub fn push_in_place(&mut self, id: u32) -> Result<DecodeStatus> {
        if id >= self.desc.block_count {
            return Err(Error::InvalidInput);
        }
        if self.decoded {
            return Ok(if self.finished() { DecodeStatus::Decoded } else { DecodeStatus::NeedMore });
        }
        if self.sys_row[id as usize] != 0 {
            return Ok(DecodeStatus::NeedMore);
        }
        if self.ids.len() >= self.cap {
            return Err(Error::PoolFull);
        }
        self.ids.push(id);
        self.row_ext.push(true);
        self.sys_row[id as usize] = self.ids.len() as u32;
        self.sys_count += 1;
        self.in_place = true;
        Ok(DecodeStatus::NeedMore)
    }

    /// [`Self::run_solve`] for a decoder fed through [`Self::push_in_place`]: `msg` is the
    /// caller's message buffer (exactly [`Descriptor::message_bytes`]). In-place rows are
    /// read from it; while the data tape runs, every block that was not in place is
    /// written to its home offset, so on `Decoded` the buffer holds the whole message and
    /// nothing is left to recover or copy. The decoder keeps no decoded data of its own:
    /// [`Self::recover_block`] and [`Self::recover_into`] return `NotReady` afterwards.
    /// Pass the same buffer to every call of one solve.
    pub fn run_solve_in_place(&mut self, msg: &mut [u8], budget: &mut crate::wirehair::EncodeBudget) -> Result<DecodeStatus> {
        if msg.len() as u64 != self.desc.message_bytes {
            return Err(Error::InvalidSize);
        }
        while self.solve_pending() && budget.take() {
            self.solve_step(Some(&mut *msg), None)?;
        }
        Ok(if self.finished() { DecodeStatus::Decoded } else { DecodeStatus::NeedMore })
    }

    /// Whether [`Self::run_solve_with_plan`] and [`Self::run_solve_in_place_with_plan`] have
    /// work: a solve in progress, or at least K rows of which one is untried. Unlike
    /// [`Self::solve_pending`] it does not count the precode graph of a
    /// [`Self::new_deferred`] decoder, which a solve from the plan never needs.
    pub fn solve_pending_with_plan(&self) -> bool {
        self.sym_emit.is_some() || !self.decoded && (self.job.is_some() || (self.ids.len() >= self.desc.block_count as usize && self.ids.len() > self.tried))
    }

    /// [`Self::run_solve`] with the encoder's plan of this code at hand (the same
    /// descriptor, or in the PQ profile any descriptor of the same K), as a transport
    /// that also sends has it cached. With few blocks missing (at most
    /// [`PLAN_SOLVE_MAX_MISSING`], fewer when blocks are long and K small), the decoder
    /// then makes no plan of its own and builds no precode graph: it runs the encoder's
    /// data tape with the missing blocks as zeros and corrects them from as many repair
    /// rows, which costs one extra strip group of data work instead of the whole matrix
    /// plan. Otherwise, and when those repair rows do not determine the missing blocks,
    /// it is [`Self::run_solve`].
    /// Pass the same plan to every call of one solve.
    pub fn run_solve_with_plan(&mut self, plan: &EncoderPlan, budget: &mut crate::wirehair::EncodeBudget) -> Result<DecodeStatus> {
        if self.in_place && !self.decoded {
            return Err(Error::InvalidInput);
        }
        while self.solve_pending_with_plan() && budget.take() {
            self.solve_step(None, Some(plan))?;
        }
        Ok(if self.finished() { DecodeStatus::Decoded } else { DecodeStatus::NeedMore })
    }

    /// [`Self::run_solve_in_place`] with the encoder's plan at hand, as
    /// [`Self::run_solve_with_plan`].
    pub fn run_solve_in_place_with_plan(&mut self, plan: &EncoderPlan, msg: &mut [u8], budget: &mut crate::wirehair::EncodeBudget) -> Result<DecodeStatus> {
        if msg.len() as u64 != self.desc.message_bytes {
            return Err(Error::InvalidSize);
        }
        while self.solve_pending_with_plan() && budget.take() {
            self.solve_step(Some(&mut *msg), Some(plan))?;
        }
        Ok(if self.finished() { DecodeStatus::Decoded } else { DecodeStatus::NeedMore })
    }

    /// Blocking [`Self::run_solve_in_place`]: with at least K rows, one whole solve
    /// attempt now (`NeedMore` when the rows do not determine the message yet).
    pub fn solve_in_place(&mut self, msg: &mut [u8]) -> Result<DecodeStatus> {
        if msg.len() as u64 != self.desc.message_bytes {
            return Err(Error::InvalidSize);
        }
        if self.finished() {
            return Ok(DecodeStatus::Decoded);
        }
        if self.sym_emit.is_none() {
            if self.ids.len() < self.desc.block_count as usize {
                return Ok(DecodeStatus::NeedMore);
            }
            self.job = None;
            self.build_step(&mut { i64::MAX })?;
            self.solve_step(Some(&mut *msg), None)?;
        }
        while self.job.is_some() || self.sym_emit.is_some() {
            self.solve_step(Some(&mut *msg), None)?;
        }
        Ok(if self.finished() { DecodeStatus::Decoded } else { DecodeStatus::NeedMore })
    }

    /// The row source of a solve: `msg` is the in-place message buffer, if any.
    fn mixed_rows<'a>(&'a self, msg: &'a [u8]) -> MixedRows<'a> {
        let sb = self.desc.block_bytes as usize;
        MixedRows { slots: &self.slots, sb, ids: &self.ids, ext: &self.row_ext, msg, last: &self.last_pad, whole: msg.len() / sb, zero: &self.zero_row }
    }

    /// Zero-padded copy of a short final block that is in place.
    fn pad_last(&mut self, msg: &[u8]) {
        let sb = self.desc.block_bytes as usize;
        let k = self.desc.block_count as usize;
        let len = self.desc.final_block_bytes() as usize;
        let ext = self.sys_row[k - 1].checked_sub(1).is_some_and(|r| self.row_ext[r as usize]);
        if ext && len < sb {
            self.last_pad.clear();
            self.last_pad.extend_from_slice(&msg[(k - 1) * sb..]);
            self.last_pad.resize(sb, 0);
        }
    }

    /// After a symbolic in-place solve: every block that is not in place goes to `msg`.
    /// One bounded step of the in-place symbolic output: from block `sym_emit` on, writes
    /// the blocks that are not in place home, until about [`SYM_EMIT_STEP_BYTES`] of
    /// output-sum mul-adds; the last step sets the decoder finished.
    fn sym_emit_step(&mut self, msg: &mut [u8]) -> Result<()> {
        let sb = self.desc.block_bytes as usize;
        let Some(from) = self.sym_emit else { return Ok(()) };
        let mut tmp = vec![0u8; sb];
        let mut cv = [0u8; SYM_MAX_LANES_DEC * 8];
        let sbc = sym_bytes(self.sym_lanes);
        let mut room = SYM_EMIT_STEP_BYTES;
        for id in from..self.desc.block_count {
            if room == 0 {
                self.sym_emit = Some(id);
                return Ok(());
            }
            let len = self.desc.packet_bytes(id) as usize;
            let home = id as usize * sb;
            match self.sys_row[id as usize].checked_sub(1) {
                Some(r) if self.row_ext[r as usize] => {}
                Some(r) => msg[home..home + len].copy_from_slice(&self.row(r as usize)[..len]),
                None => {
                    let rows = self.mixed_rows(msg);
                    emit_from_coef(&self.graph, self.kern, &self.d, sbc, self.sym_lanes, &rows, id, &mut cv[..sbc], &mut tmp)?;
                    msg[home..home + len].copy_from_slice(&tmp[..len]);
                    room = room.saturating_sub(self.sym_lanes * sb);
                }
            }
        }
        self.sym_emit = None;
        self.out_mode = OUT_IN_PLACE;
        Ok(())
    }

    /// One bounded step of the pending solve. `msg` is the in-place message buffer
    /// ([`Self::run_solve_in_place`]); without it the recovered blocks go to `rec`.
    ///
    /// The plan is made for the missing systematic blocks only
    /// ([`solver::PlanJob::with_outputs`]) and the intermediate blocks are not kept:
    /// every strip group runs in the same chunk, then its bytes of the missing blocks
    /// are written out.
    /// The plan of the solve in progress is made: sets up its data steps.
    fn begin_data(&mut self, msg: Option<&[u8]>) {
        let sb = self.desc.block_bytes as usize;
        let n = self.graph.pm.n as usize;
        let nmiss = self.miss.len();
        let lay = tape::Layout { nslots: n, strips: sb / tape::STRIP };
        self.strips.lay = Some(lay);
        // One group chunk, reused by every group; grown (zeroed) by the data steps.
        self.strips.blocks.clear();
        self.strips.blocks.reserve(n * lay.group());
        self.rec.clear();
        match msg {
            Some(m) => self.pad_last(m),
            // Fresh zeroed memory comes lazily from the OS; a reused buffer is
            // cleared in bounded slices by the data steps.
            None if self.rec.capacity() < nmiss * sb => self.rec = vec![0u8; nmiss * sb],
            None => {}
        }
        let job = self.job.as_mut().expect("job");
        job.planned = true;
        (job.group, job.pos, job.staged, job.emitted) = (0, 0, 0, 0);
        if nmiss == 0 {
            // Nothing to recover: the plan's verdict is all that was needed.
            job.group = lay.groups();
        }
    }

    /// Starts a solve from encoder plan `p` over the first `rows` rows if it applies:
    /// `p` is of this code, few blocks are missing and there is a repair row for each.
    fn start_planned(&mut self, p: &EncoderPlan, rows: usize) -> bool {
        let k = self.desc.block_count;
        let pq = p.desc.profile == PROFILE_PQ_2026_12 && self.desc.profile == PROFILE_PQ_2026_12 && p.desc.block_count == k && p.desc.seed == self.desc.seed;
        if self.plan_off || !(pq || p.desc == self.desc) || p.direct.is_none() || p.tape.is_none() {
            return false;
        }
        let l = (0..k as usize).filter(|&i| self.sys_row[i] == 0).take(PLAN_SOLVE_MAX_MISSING + 1).count();
        let sb = self.desc.block_bytes as usize;
        let groups = tape::Layout { nslots: self.graph.pm.n as usize, strips: sb / tape::STRIP }.groups();
        if !plan_solve_pays(l, groups, k as usize) {
            return false;
        }
        let reps: Vec<u32> = (0..rows as u32).filter(|&r| self.ids[r as usize] >= k).take(l).collect();
        if reps.len() < l {
            return false;
        }
        self.miss.clear();
        self.miss.extend((0..k).filter(|&i| self.sys_row[i as usize] == 0));
        let mut missing = vec![0u64; (k as usize).div_ceil(64)];
        for &i in &self.miss {
            missing[i as usize / 64] |= 1 << (i % 64);
        }
        if self.zero_row.len() != sb {
            self.zero_row = vec![0u8; sb];
        }
        let plan = solver::PlanJob::with_outputs(Vec::new());
        self.job = Some(Box::new(SolveJob { rows, plan, planned: false, scratch: Vec::new(), group: 0, pos: 0, staged: 0, emitted: 0, copied: 0, via: 1, reps, missing, upos: Vec::new(), rho0: 0, mat: Vec::new() }));
        true
    }

    /// One bounded step of the setup of a solve from encoder plan `p`, which replaces
    /// the decoder's own plan. With the missing blocks read as zero, the plan's tape
    /// up to its pass 2 gives `D0`, and for each chosen repair row
    /// `rho = repair ^ (its support summed over D0)` is a combination `M * missing` of
    /// the missing blocks over GF(2^64), every tape op being linear there. One run of
    /// the tape on an impulse message (missing block `j` is a one in lane `j`, all else
    /// zero) reads `M` off the `rho` slots, and `missing = M^-1 * rho` is applied to each
    /// strip group after its tape run. `false`: not this way (singular `M`).
    fn planned_step(&mut self, p: &EncoderPlan, msg: Option<&[u8]>) -> bool {
        let (Some(pt), Some(df)) = (&p.tape, &p.direct) else { return false };
        let job = self.job.as_mut().expect("job");
        let l = self.miss.len();
        let n = self.graph.pm.n as usize;
        let sd = p.graph.pm.rule.max_supp_deg as usize;
        let t = &mut self.ws.tape;
        let zero = [0u64; 8];
        match job.via {
            1 => {
                if job.pos == 0 {
                    t.begin_copy(pt, 0);
                    job.pos = 1;
                }
                let to = pt.p2_start.min(t.len() + PLAN_COPY_WORDS);
                t.copy_ops(pt, to);
                if to == pt.p2_start {
                    job.upos.clear();
                    job.upos.resize(l, u32::MAX);
                    (job.via, job.pos) = (2, 0);
                }
            }
            2 => {
                // The plan's rows in its order, a missing block as the zero row.
                let to = pt.row_order.len().min(job.pos + PLAN_ROWS_STEP);
                for (pos, &i) in pt.row_order[..to].iter().enumerate().skip(job.pos) {
                    if job.missing[i as usize / 64] >> (i % 64) & 1 != 0 {
                        let Ok(u) = self.miss.binary_search(&i) else { return false };
                        job.upos[u] = pos as u32;
                        t.row_order.push(ZERO_ROW);
                    } else {
                        t.row_order.push(self.sys_row[i as usize] - 1);
                    }
                }
                job.pos = to;
                if to == pt.row_order.len() {
                    (job.via, job.pos) = (3, 0);
                }
            }
            3 => {
                if job.upos.contains(&u32::MAX) {
                    return false;
                }
                // Then the repair rows, and the op of each one's rho.
                let base = t.row_order.len() as u32;
                t.row_order.extend_from_slice(&job.reps);
                t.nrows = t.row_order.len();
                let ids: Vec<u32> = job.reps.iter().map(|&r| self.ids[r as usize]).collect();
                let mut cols = vec![0u16; l * sd];
                if !prf::sample_support_batch(&p.graph.pm, &p.graph.keys, Some(&ids), 0, l, &mut cols) {
                    return false;
                }
                job.rho0 = t.alloc(l);
                let mut mask = Vec::new();
                for r in 0..l {
                    let at = t.begin(false, job.rho0 + r as u32);
                    t.push_src(tape::SRC | (base + r as u32));
                    df.push_sum(t, &cols[r * sd..(r + 1) * sd], &mut mask);
                    t.end_srcs(at);
                }
                job.mat.clear();
                job.mat.resize(l * l, 0);
                (job.via, job.group, job.pos, job.staged) = (4, 0, 0, 0);
            }
            4 => {
                // The impulse run: missing block `u` in strip `u / 8`, lane `u % 8`.
                let lay = tape::Layout { nslots: n, strips: l.div_ceil(8) };
                let g = job.group;
                let gs = lay.group_strips(g);
                let chunk = n * lay.group();
                if self.strips.blocks.len() < chunk {
                    let to = chunk.min(self.strips.blocks.len() + JOB_STEP_WORDS);
                    self.strips.blocks.resize(to, zero);
                    return true;
                }
                // Group 0 is the widest; the stage stays zero but for the impulses.
                let need = tape::stage_len(t, &lay, 0) + tape::extra_len(t, &lay, 0);
                if job.scratch.len() < need {
                    let to = need.min(job.scratch.len() + JOB_STEP_WORDS);
                    job.scratch.resize(to, zero);
                    return true;
                }
                let (sl, xl) = (tape::stage_len(t, &lay, g), tape::extra_len(t, &lay, g));
                let (stage, x) = job.scratch.split_at_mut(sl);
                let first = g * lay.group() * 8;
                let us = first..l.min(first + gs * 8);
                if job.staged == 0 {
                    for u in us.clone() {
                        stage[job.upos[u] as usize * gs + (u - first) / 8][u % 8] = 1;
                    }
                    job.staged = 1;
                }
                if job.pos < t.len() {
                    let end = t.advance(job.pos, JOB_STEP_WORDS);
                    tape::exec_group(t, self.kern, &lay, g, stage, &mut self.strips.blocks[..n * gs], &mut x[..xl], job.pos, end);
                    job.pos = end;
                    return true;
                }
                for r in 0..l {
                    let s = (job.rho0 as usize - t.ndata + r) * gs;
                    for u in us.clone() {
                        job.mat[r * l + u] = x[s + (u - first) / 8][u % 8];
                    }
                }
                for u in us {
                    stage[job.upos[u] as usize * gs + (u - first) / 8][u % 8] = 0;
                }
                (job.group, job.pos, job.staged) = (g + 1, 0, 0);
                if job.group == lay.groups() {
                    job.via = 5;
                }
            }
            _ => {
                #[cfg(test)]
                if PLAN_SOLVE_FAIL.with(|c| c.get()) {
                    return false;
                }
                // T = M^-1 by Gauss-Jordan on [M | I]; rows as bytes for the kernels.
                let w = (2 * l * 8).next_multiple_of(tape::STRIP);
                let mut a = vec![0u8; l * w];
                for r in 0..l {
                    for c in 0..l {
                        a[r * w + c * 8..][..8].copy_from_slice(&job.mat[r * l + c].to_le_bytes());
                    }
                    a[r * w + (l + r) * 8] = 1;
                }
                let lane = |a: &[u8], r: usize, c: usize| u64::from_le_bytes(a[r * w + c * 8..][..8].try_into().expect("lane"));
                let mut piv = vec![0u8; w];
                for c in 0..l {
                    let Some(pr) = (c..l).find(|&r| lane(&a, r, c) != 0) else { return false };
                    piv.copy_from_slice(&a[pr * w..(pr + 1) * w]);
                    a.copy_within(c * w..(c + 1) * w, pr * w);
                    let inv = kernels::gf64_inv(lane(&piv, 0, c));
                    (self.kern.mul_in_place)(&mut piv, inv);
                    a[c * w..(c + 1) * w].copy_from_slice(&piv);
                    for r in (0..l).filter(|&r| r != c) {
                        let f = lane(&a, r, c);
                        if f != 0 {
                            (self.kern.muladd)(&mut a[r * w..(r + 1) * w], &piv, f);
                        }
                    }
                }
                // missing[u] = XOR over r of T[u][r] * rho[r], which the data steps apply.
                for u in 0..l {
                    for r in 0..l {
                        job.mat[u * l + r] = lane(&a, u, l + r);
                    }
                }
                self.begin_data(msg);
            }
        }
        true
    }

    /// Whether `lanes` rows are solved on coefficient vectors (one lane per row) and
    /// the missing blocks combined from the row data by multiplications. That
    /// combination costs `missing * lanes` block multiplications, so with many blocks
    /// missing the solve on data is the cheaper one ([`SYM_MAX_WORK`]).
    fn sym_solve(&self, lanes: usize) -> bool {
        let sb = self.desc.block_bytes as usize;
        if !(lanes <= SYM_MAX_LANES_DEC && sym_bytes(lanes) < sb) {
            return false;
        }
        let miss = self.sys_row[..self.desc.block_count as usize].iter().filter(|&&r| r == 0).count();
        miss * lanes * lanes <= SYM_MAX_WORK
    }

    /// Solved and, in place, every missing block written home.
    fn finished(&self) -> bool {
        self.decoded && self.sym_emit.is_none()
    }

    fn solve_step(&mut self, mut msg: Option<&mut [u8]>, plan: Option<&EncoderPlan>) -> Result<()> {
        if self.sym_emit.is_some() {
            return match msg {
                Some(m) => self.sym_emit_step(m),
                None => Err(Error::InvalidInput),
            };
        }
        let sb = self.desc.block_bytes as usize;
        let k = self.desc.block_count as usize;
        let via = self.job.as_ref().map_or(0, |j| j.via);
        if via != 0 && !self.job.as_ref().is_some_and(|j| j.planned) {
            if !plan.is_some_and(|p| self.planned_step(p, msg.as_deref())) {
                // It cannot be done this way: the decoder's own plan takes over.
                self.job = None;
                self.plan_off = true;
            }
            return Ok(());
        }
        if let (None, Some(p)) = (&self.job, plan) {
            let lanes = self.ids.len();
            if lanes >= k && !self.sym_solve(lanes) && self.start_planned(p, lanes) {
                return Ok(());
            }
        }
        // A solve from an encoder plan never needs the precode graph.
        if self.pre_job.is_some() && via == 0 {
            self.build_step(&mut { PLAN_STEP_UNITS })?;
            return Ok(());
        }
        if self.job.is_none() {
            let lanes = self.ids.len();
            if self.sym_solve(lanes) {
                // Symbolic mode: a single small solve.
                self.tried = lanes;
                self.try_decode(None)?;
                if let (true, Some(msg)) = (self.decoded, msg) {
                    // The output sums follow in bounded steps.
                    self.pad_last(msg);
                    self.sym_emit = Some(0);
                }
                return Ok(());
            }
            self.miss.clear();
            self.miss.extend((0..k as u32).filter(|&i| self.sys_row[i as usize] == 0));
            let plan = solver::PlanJob::with_outputs(self.miss.clone());
            self.job = Some(Box::new(SolveJob { rows: lanes, plan, planned: false, scratch: Vec::new(), group: 0, pos: 0, staged: 0, emitted: 0, copied: 0, via: 0, reps: Vec::new(), missing: Vec::new(), upos: Vec::new(), rho0: 0, mat: Vec::new() }));
            return Ok(());
        }
        let n = self.graph.pm.n as usize;
        let nmiss = self.miss.len();
        if !self.job.as_ref().is_some_and(|j| j.planned) {
            let job = self.job.as_mut().expect("job");
            let mut units = PLAN_STEP_UNITS;
            match job.plan.step(&self.graph, &self.ids[..job.rows], &mut self.ws, &mut units) {
                None => {}
                Some(Ok(())) => self.begin_data(msg.as_deref()),
                Some(Err(e)) => {
                    self.tried = job.rows;
                    self.job = None;
                    if e == SolveError::BadSeed {
                        return Err(Error::BadSeed);
                    }
                }
            }
            return Ok(());
        }
        let lay = self.strips.lay.expect("solve layout");
        let job = self.job.as_mut().expect("job");
        if job.group == lay.groups() {
            // Systematic blocks that were copied into slots go home too.
            if let Some(m) = &mut msg {
                let mut room = JOB_STEP_WORDS * tape::STRIP / 2;
                while job.copied < job.rows && room > 0 {
                    let r = job.copied;
                    job.copied += 1;
                    let id = self.ids[r];
                    if !self.row_ext[r] && (id as usize) < k {
                        let len = self.desc.packet_bytes(id) as usize;
                        let home = id as usize * sb;
                        m[home..home + len].copy_from_slice(&self.slots[r * sb..r * sb + len]);
                        room = room.saturating_sub(len);
                    }
                }
                if job.copied < job.rows {
                    return Ok(());
                }
            }
            self.out_mode = if msg.is_some() { OUT_IN_PLACE } else { OUT_REC };
            self.job = None;
            self.sym_lanes = 0;
            self.decoded = true;
            return Ok(());
        }
        let t = &self.ws.tape;
        let g = job.group;
        let gs = lay.group_strips(g);
        // Fresh memory is zero-filled (first touch) in bounded slices.
        let chunk = n * lay.group();
        if self.strips.blocks.len() < chunk {
            let to = chunk.min(self.strips.blocks.len() + JOB_STEP_WORDS);
            self.strips.blocks.resize(to, [0u64; 8]);
            return Ok(());
        }
        if msg.is_none() && self.rec.len() < nmiss * sb {
            let to = (nmiss * sb).min(self.rec.len() + JOB_STEP_WORDS * tape::STRIP);
            self.rec.resize(to, 0);
            return Ok(());
        }
        let (sl, xl) = (tape::stage_len(t, &lay, g), tape::extra_len(t, &lay, g));
        if job.scratch.len() < sl + xl {
            let to = (sl + xl).min(job.scratch.len() + JOB_STEP_WORDS);
            job.scratch.resize(to, [0u64; 8]);
            return Ok(());
        }
        let (stage, x) = job.scratch.split_at_mut(sl);
        let nst = t.row_order.len();
        if job.staged < nst {
            let to = nst.min(job.staged + JOB_STAGE_ROWS);
            let rows = MixedRows { slots: &self.slots, sb, ids: &self.ids, ext: &self.row_ext, msg: msg.as_deref().unwrap_or(&[]), last: &self.last_pad, whole: self.desc.message_bytes as usize / sb, zero: &self.zero_row };
            tape::stage_rows(t, &rows, &lay, g, stage, job.staged, to);
            job.staged = to;
            return Ok(());
        }
        let d = &mut self.strips.blocks[..n * gs];
        if job.pos < t.len() {
            let end = t.advance(job.pos, JOB_STEP_WORDS);
            tape::exec_group(t, self.kern, &lay, g, stage, d, &mut x[..xl], job.pos, end);
            job.pos = end;
            return Ok(());
        }
        // This group's bytes of the missing blocks.
        if job.emitted < nmiss {
            let to = nmiss.min(job.emitted + JOB_EMIT_BLOCKS);
            let off = g * lay.group() * tape::STRIP;
            let sd = self.graph.pm.rule.max_supp_deg as usize;
            // Solve from an encoder plan: this group's rho, as bytes for the kernel.
            let gb = gs * tape::STRIP;
            let mut rho = [0u8; PLAN_SOLVE_MAX_MISSING * tape::GROUP_MAX * tape::STRIP];
            if job.via != 0 {
                for r in 0..nmiss {
                    let s = (job.rho0 as usize - t.ndata + r) * gs;
                    tape::put_blocks(&mut rho[r * gb..(r + 1) * gb], &x[s..s + gs]);
                }
            }
            for i in job.emitted..to {
                // The destinations are cold and far apart: fetch them a few blocks ahead.
                if let Some(&ahead) = self.miss.get(i + EMIT_PREFETCH) {
                    let at = match &msg {
                        Some(m) => m.as_ptr().wrapping_add(ahead as usize * sb + off),
                        None => self.rec.as_ptr().wrapping_add((i + EMIT_PREFETCH) * sb + off),
                    };
                    for j in 0..gs {
                        kernels::prefetch(at.wrapping_add(j * tape::STRIP));
                    }
                }
                let id = self.miss[i];
                let plen = self.desc.packet_bytes(id) as usize;
                if off >= plen {
                    continue;
                }
                let len = (gs * tape::STRIP).min(plen - off);
                let dst = match &mut msg {
                    Some(m) => &mut m[id as usize * sb + off..][..len],
                    None => &mut self.rec[i * sb + off..][..len],
                };
                if job.via != 0 {
                    // missing[i] = XOR over r of T[i][r] * rho[r].
                    let mut acc = [0u8; tape::GROUP_MAX * tape::STRIP];
                    for r in 0..nmiss {
                        (self.kern.muladd)(&mut acc[..gb], &rho[r * gb..(r + 1) * gb], job.mat[i * nmiss + r]);
                    }
                    dst.copy_from_slice(&acc[..len]);
                } else if t.nout != 0 {
                    let s = (t.out0 as usize - t.ndata + i) * gs;
                    tape::put_blocks(dst, &x[s..s + gs]);
                } else {
                    let mut acc = [[0u64; 8]; tape::GROUP_MAX];
                    // Its sources are spread over the whole chunk: fetch the ones of a later block.
                    if let Some(cs) = self.ws.out_cols.get((i + EMIT_SRC_AHEAD) * sd..(i + EMIT_SRC_AHEAD + 1) * sd) {
                        for &c in cs {
                            if c != prf::SENTINEL16 {
                                let at = d.as_ptr().wrapping_add(c as usize * gs) as *const u8;
                                kernels::prefetch(at);
                                if gs > 2 {
                                    kernels::prefetch(at.wrapping_add(2 * tape::STRIP));
                                }
                            }
                        }
                    }
                    tape::sum_cols(d, gs, &self.ws.out_cols[i * sd..(i + 1) * sd], &mut acc);
                    tape::put_blocks(dst, &acc[..gs]);
                }
            }
            job.emitted = to;
            if to < nmiss {
                return Ok(());
            }
        }
        job.group += 1;
        job.pos = 0;
        job.staged = 0;
        job.emitted = 0;
        Ok(())
    }

    /// Writes decoded block `id < K` (its [`Descriptor::packet_bytes`]) to the front of `out`.
    pub fn recover_block(&self, id: u32, out: &mut [u8]) -> Result<()> {
        if !self.decoded {
            return Err(Error::NotReady);
        }
        if id >= self.desc.block_count {
            return Err(Error::InvalidInput);
        }
        let sb = self.desc.block_bytes as usize;
        let len = self.desc.packet_bytes(id) as usize;
        if out.len() < len {
            return Err(Error::BufferTooSmall);
        }
        if self.out_mode == OUT_IN_PLACE {
            return Err(Error::NotReady);
        }
        if let Some(r) = self.sys_row[id as usize].checked_sub(1) {
            out[..len].copy_from_slice(&self.row(r as usize)[..len]);
        } else if self.out_mode == OUT_REC {
            out[..len].copy_from_slice(&self.recovered(id)[..len]);
        } else if out.len() >= sb {
            self.emit_decoded(id, &mut out[..sb])?;
        } else {
            let mut tmp = vec![0u8; sb];
            self.emit_decoded(id, &mut tmp)?;
            out[..len].copy_from_slice(&tmp[..len]);
        }
        Ok(())
    }

    /// Stores packet `id`: `Ok(true)` when it is a new row, `Ok(false)` for a consistent
    /// duplicate or any packet after decoding.
    fn insert(&mut self, id: u32, data: &[u8]) -> Result<bool> {
        let len = self.desc.packet_bytes(id) as usize;
        if data.len() != len {
            return Err(Error::InvalidSize);
        }
        let sb = self.desc.block_bytes as usize;
        let k = self.desc.block_count;
        if self.decoded {
            if id < k && self.out_mode == OUT_D {
                let mut tmp = vec![0u8; sb];
                self.emit_decoded(id, &mut tmp)?;
                return if tmp[..len] == *data { Ok(false) } else { Err(Error::DuplicateConflict) };
            }
            if id < k && self.out_mode == OUT_REC {
                let have = match self.sys_row[id as usize].checked_sub(1) {
                    Some(r) => self.row(r as usize),
                    None => self.recovered(id),
                };
                return if have[..len] == *data { Ok(false) } else { Err(Error::DuplicateConflict) };
            }
            return Ok(false);
        }
        let prev = if id < k {
            self.sys_row[id as usize].checked_sub(1)
        } else {
            self.repair_rows.get(&id).copied()
        };
        if let Some(r) = prev {
            // An in-place row's data is the caller's: nothing here to compare with.
            if self.row_ext[r as usize] {
                return Ok(false);
            }
            return if self.row(r as usize)[..len] == *data { Ok(false) } else { Err(Error::DuplicateConflict) };
        }
        if self.ids.len() >= self.cap {
            return Err(Error::PoolFull);
        }
        let r = self.ids.len();
        self.ids.push(id);
        self.row_ext.push(false);
        let slot = &mut self.slots[r * sb..(r + 1) * sb];
        slot[..len].copy_from_slice(data);
        slot[len..].fill(0);
        if id < k {
            self.sys_row[id as usize] = r as u32 + 1;
            self.sys_count += 1;
        } else {
            self.repair_rows.insert(id, r as u32);
        }
        Ok(true)
    }

    fn try_decode(&mut self, par: Option<&ParallelFor<'_>>) -> Result<DecodeStatus> {
        let sb = self.desc.block_bytes as usize;
        let lanes = self.ids.len();
        let sym = self.sym_solve(lanes);
        if !sym && par.is_none() {
            // The resumable solve, run to its end: it recovers only the missing blocks.
            self.job = None;
            self.solve_step(None, None)?;
            while self.job.is_some() {
                self.solve_step(None, None)?;
            }
            return Ok(if self.finished() { DecodeStatus::Decoded } else { DecodeStatus::NeedMore });
        }
        let n = self.graph.pm.n as usize;
        let r = if sym {
            // Symbolic mode needs only n coefficient vectors.
            let unit = UnitRows::new(lanes);
            if self.d.len() < n * unit.sbc {
                self.d.resize(n * unit.sbc, 0);
            }
            solver::solve(&self.graph, self.kern, &self.ids, &unit, unit.sbc, &mut self.ws, &mut self.d[..n * unit.sbc])
        } else {
            // Matrix-only plan first: a rejected attempt touches no data.
            solver::plan(&self.graph, &self.ids, &mut self.ws).map(|()| {
                let rows = SlotRows { data: &self.slots, sb };
                solver::exec_tape(&self.ws.tape, self.kern, &rows, sb, n, &mut self.strips, par);
            })
        };
        match r {
            Ok(()) => {
                self.sym_lanes = if sym { lanes } else { 0 };
                self.out_mode = OUT_D;
                self.decoded = true;
                Ok(DecodeStatus::Decoded)
            }
            Err(SolveError::RankDeficient | SolveError::TooManyInactive) => Ok(DecodeStatus::NeedMore),
            Err(SolveError::BadSeed) => Err(Error::BadSeed),
        }
    }

    /// Writes the whole message (`message_bytes`) into `out`.
    pub fn recover_into(&self, out: &mut [u8]) -> Result<()> {
        if !self.decoded {
            return Err(Error::NotReady);
        }
        let total = self.desc.message_bytes as usize;
        if out.len() < total {
            return Err(Error::BufferTooSmall);
        }
        if self.out_mode == OUT_IN_PLACE {
            return Err(Error::NotReady);
        }
        let sb = self.desc.block_bytes as usize;
        let k = self.desc.block_count as usize;
        let mut tmp = vec![0u8; sb];
        for i in 0..k {
            let len = self.desc.packet_bytes(i as u32) as usize;
            let dst = &mut out[i * sb..i * sb + len];
            if let Some(r) = self.sys_row[i].checked_sub(1) {
                dst.copy_from_slice(&self.row(r as usize)[..len]);
            } else if self.out_mode == OUT_REC {
                dst.copy_from_slice(&self.recovered(i as u32)[..len]);
            } else if i + 1 < k {
                self.emit_decoded(i as u32, dst)?;
            } else {
                self.emit_decoded(i as u32, &mut tmp)?;
                dst.copy_from_slice(&tmp[..len]);
            }
        }
        Ok(())
    }

    /// The recovered block of `id`, which was missing when the solve started (`OUT_REC`).
    fn recovered(&self, id: u32) -> &[u8] {
        let sb = self.desc.block_bytes as usize;
        let i = self.miss.binary_search(&id).expect("missing block");
        &self.rec[i * sb..(i + 1) * sb]
    }

    /// Forms block `id` (`sb` bytes) from the solved intermediates.
    fn emit_decoded(&self, id: u32, out: &mut [u8]) -> Result<()> {
        let sb = self.desc.block_bytes as usize;
        if self.sym_lanes == 0 {
            return emit_from_strips(&self.graph, &self.strips, id, &mut out[..sb]);
        }
        let rows = SlotRows { data: &self.slots, sb };
        let sbc = sym_bytes(self.sym_lanes);
        let mut cv = [0u8; SYM_MAX_LANES_DEC * 8];
        emit_from_coef(&self.graph, self.kern, &self.d, sbc, self.sym_lanes, &rows, id, &mut cv[..sbc], out)
    }
}
