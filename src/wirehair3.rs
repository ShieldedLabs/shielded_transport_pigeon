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
mod bench;

use kernels::KernelTable;
use solver::{Graph, RowSource, SolveError, Workspace};

/// Serialized descriptor length.
pub const DESCRIPTOR_BYTES: usize = 32;
/// Wire encoding version.
pub const ENCODING_VERSION: u32 = 1;
/// The standard profile id (`"WHV32026"`).
pub const PROFILE_STANDARD_2026_12: u64 = 0x5748_5633_3230_3236;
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
    message_bytes: u64,
    block_bytes: u32,
    seed: u32,
    block_count: u32,
    final_block_bytes: u32,
}

impl Descriptor {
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
        o[8..16].copy_from_slice(&PROFILE_STANDARD_2026_12.to_le_bytes());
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
        if le64(8) != PROFILE_STANDARD_2026_12 {
            return Err(Error::UnsupportedProfile);
        }
        Self::new(le64(16), le32(24), le32(28))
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

fn build_graph(desc: &Descriptor) -> Result<Graph> {
    let k = desc.block_count;
    let pm = prf::get_pc_params(k).ok_or(Error::InvalidSize)?;
    let keys = prf::derive_prf_keys(PROFILE_STANDARD_2026_12, desc.message_bytes, desc.block_bytes, desc.seed, k);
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
}

impl EncoderPlan {
    pub fn new(desc: Descriptor) -> Result<Self> {
        let graph = build_graph(&desc)?;
        let kern = kernels::select();
        let sb = desc.block_bytes as usize;
        let k = desc.block_count as usize;
        let sym_max = if kern.fast_mul { SYM_MAX_LANES_ENC_FAST_MUL } else { SYM_MAX_LANES_ENC };
        let mut coef = Vec::new();
        if k <= sym_max && sym_bytes(k) < sb {
            let ids: Vec<u32> = (0..k as u32).collect();
            let unit = UnitRows::new(k);
            coef = vec![0u8; graph.pm.n as usize * unit.sbc];
            solver::solve(&graph, kern, &ids, &unit, unit.sbc, &mut Workspace::default(), &mut coef).map_err(|_| Error::BadSeed)?;
        }
        Ok(EncoderPlan { desc, graph, kern, coef })
    }

    pub fn descriptor(&self) -> Descriptor {
        self.desc
    }

    /// True when encoders from this plan need no solve of their own.
    pub fn is_symbolic(&self) -> bool {
        !self.coef.is_empty()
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

    fn from_plan(plan: std::borrow::Cow<'a, EncoderPlan>, message: &'a [u8]) -> Result<Self> {
        let desc = plan.desc;
        if message.len() as u64 != desc.message_bytes {
            return Err(Error::InvalidSize);
        }
        let sb = desc.block_bytes as usize;
        let k = desc.block_count as usize;
        let mut last = vec![0u8; sb];
        let fb = desc.final_block_bytes as usize;
        last[..fb].copy_from_slice(&message[(k - 1) * sb..]);
        let mut d = tape::Strips::default();
        if !plan.is_symbolic() {
            let ids: Vec<u32> = (0..k as u32).collect();
            let rows = MessageRows { msg: message, sb, last: &last, k };
            solver::solve_strips(&plan.graph, plan.kern, &ids, &rows, sb, &mut Workspace::default(), &mut d).map_err(|_| Error::BadSeed)?;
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

struct SlotRows<'a> {
    data: &'a [u8],
    sb: usize,
}

impl RowSource for SlotRows<'_> {
    fn row(&self, i: usize) -> &[u8] {
        &self.data[i * self.sb..(i + 1) * self.sb]
    }
}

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
}

impl Decoder {
    pub fn requirements(desc: &Descriptor, max_extra_repairs: u32) -> Requirements {
        requirements(desc, max_extra_repairs.clamp(1, MAX_EXTRA_REPAIRS) as u64, true)
    }

    /// `max_extra_repairs` is the number of rows kept beyond `K` (0 selects the default 16; max 1024).
    pub fn new(desc: Descriptor, max_extra_repairs: u32) -> Result<Self> {
        if max_extra_repairs > MAX_EXTRA_REPAIRS {
            return Err(Error::InvalidInput);
        }
        let extra = if max_extra_repairs == 0 { DEFAULT_MAX_EXTRA_REPAIRS } else { max_extra_repairs };
        let graph = build_graph(&desc)?;
        let sb = desc.block_bytes as usize;
        let k = desc.block_count as usize;
        let cap = k + extra as usize;
        Ok(Decoder {
            desc,
            kern: kernels::select(),
            cap,
            ids: Vec::with_capacity(cap),
            slots: vec![0u8; cap * sb],
            sys_row: vec![0; k],
            sys_count: 0,
            repair_rows: std::collections::HashMap::with_capacity(extra as usize * 2),
            d: Vec::new(),
            strips: tape::Strips::default(),
            graph,
            ws: Workspace::default(),
            decoded: false,
            sym_lanes: 0,
        })
    }

    pub fn descriptor(&self) -> Descriptor {
        self.desc
    }

    pub fn is_decoded(&self) -> bool {
        self.decoded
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
        let len = self.desc.packet_bytes(id) as usize;
        if data.len() != len {
            return Err(Error::InvalidSize);
        }
        let sb = self.desc.block_bytes as usize;
        let k = self.desc.block_count;
        if self.decoded {
            if id < k {
                let mut tmp = vec![0u8; sb];
                self.emit_decoded(id, &mut tmp)?;
                return if tmp[..len] == *data { Ok(DecodeStatus::Decoded) } else { Err(Error::DuplicateConflict) };
            }
            return Ok(DecodeStatus::Decoded);
        }
        let prev = if id < k {
            self.sys_row[id as usize].checked_sub(1)
        } else {
            self.repair_rows.get(&id).copied()
        };
        if let Some(r) = prev {
            return if self.row(r as usize)[..len] == *data { Ok(DecodeStatus::NeedMore) } else { Err(Error::DuplicateConflict) };
        }
        if self.ids.len() >= self.cap {
            return Err(Error::PoolFull);
        }
        let r = self.ids.len();
        self.ids.push(id);
        let slot = &mut self.slots[r * sb..(r + 1) * sb];
        slot[..len].copy_from_slice(data);
        slot[len..].fill(0);
        if id < k {
            self.sys_row[id as usize] = r as u32 + 1;
            self.sys_count += 1;
        } else {
            self.repair_rows.insert(id, r as u32);
        }
        if self.ids.len() < k as usize {
            return Ok(DecodeStatus::NeedMore);
        }
        self.try_decode()
    }

    fn try_decode(&mut self) -> Result<DecodeStatus> {
        let sb = self.desc.block_bytes as usize;
        let lanes = self.ids.len();
        let sym = lanes <= SYM_MAX_LANES_DEC && sym_bytes(lanes) < sb;
        let n = self.graph.pm.n as usize;
        let r = if sym {
            // Symbolic mode needs only n coefficient vectors.
            let unit = UnitRows::new(lanes);
            if self.d.len() < n * unit.sbc {
                self.d.resize(n * unit.sbc, 0);
            }
            solver::solve(&self.graph, self.kern, &self.ids, &unit, unit.sbc, &mut self.ws, &mut self.d[..n * unit.sbc])
        } else {
            let rows = SlotRows { data: &self.slots, sb };
            solver::solve_strips(&self.graph, self.kern, &self.ids, &rows, sb, &mut self.ws, &mut self.strips)
        };
        match r {
            Ok(()) => {
                self.sym_lanes = if sym { lanes } else { 0 };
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
        let sb = self.desc.block_bytes as usize;
        let k = self.desc.block_count as usize;
        let mut tmp = vec![0u8; sb];
        for i in 0..k {
            let len = self.desc.packet_bytes(i as u32) as usize;
            let dst = &mut out[i * sb..i * sb + len];
            if let Some(r) = self.sys_row[i].checked_sub(1) {
                dst.copy_from_slice(&self.row(r as usize)[..len]);
            } else if i + 1 < k {
                self.emit_decoded(i as u32, dst)?;
            } else {
                self.emit_decoded(i as u32, &mut tmp)?;
                dst.copy_from_slice(&tmp[..len]);
            }
        }
        Ok(())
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
