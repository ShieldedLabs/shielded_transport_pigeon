//! Linear solver for the Wirehair V3 system (not a transliteration of the
//! upstream pencil solver; see the module docs in `wirehair3.rs`).
//!
//! The system over intermediate blocks `D[0..N)` is
//!
//! * one binary row per received packet: `XOR_{j in supp(id)} D_j = Y_id`,
//! * `s` binary LDPC rows: `XOR_{j in row} D_j = 0`,
//! * `h` heavy rows: `(A_r + theta * B_r) . D = 0` over GF(2^64).
//!
//! It is solved by
//!
//! 1. inactivation peeling over GF(2) (hub columns start inactive),
//! 2. symbolic propagation of every peeled column as a bit vector over the
//!    `u` inactive columns, and of the heavy rows through the 3m buckets,
//! 3. Gauss-Jordan over GF(2) on the residual binary rows, then Gauss-Jordan
//!    over GF(2^64) on the heavy rows restricted to the remaining free
//!    columns (at most `h` of them for a solvable system),
//! 4. back substitution.
//!
//! The solution of a full-column-rank system is unique, so the output is
//! the same as upstream's no matter which pivots are chosen, and the solver
//! succeeds exactly when the system has full column rank.

use super::kernels::KernelTable;
use super::tape::{self, Tape, SRC, STRIP};
use super::gj;
use super::pencil;
use super::prf::{PcParams, Precode, PrfKeys};

/// Supplies the right-hand side of received packet row `i` (`S` bytes).
pub trait RowSource {
    fn row(&self, i: usize) -> &[u8];
}

impl RowSource for [&[u8]] {
    fn row(&self, i: usize) -> &[u8] {
        self[i]
    }
}

/// Static per-descriptor graph: parameters, keys and the precode/tags.
#[derive(Clone)]
pub struct Graph {
    pub pm: PcParams,
    pub keys: PrfKeys,
    pub pre: Precode,
}

/// Reusable scratch for [`solve`]; buffers keep their capacity across calls.
#[derive(Default)]
pub struct Workspace {
    /// Pass 2 ops, recorded during pass 1.
    pass2_ops: Vec<u32>,
    row_off: Vec<u32>,
    row_cols: Vec<u32>,
    col_off: Vec<u32>,
    col_rows: Vec<u32>,
    row_hot: Vec<u64>,
    /// Column CSR fill cursors.
    col_fill: Vec<u32>,
    row_used: Vec<bool>,
    col_state: Vec<u8>,
    col_uidx: Vec<u32>,
    queue: Vec<u32>,
    order: Vec<(u32, u32)>,
    inactive: Vec<u32>,
    fbits: Vec<u64>,
    hcol: Vec<(u64, u64)>,
    /// Heavy RHS inputs: their (A, B) masks.
    hmask: Vec<(u64, u64)>,
    /// The slots of those inputs.
    hsrc: Vec<u32>,
    /// Per output row and input chunk: the 4-bit input pattern.
    hpat: Vec<u8>,
    resid_rows: Vec<u32>,
    dense: Vec<u64>,
    heavy_a: Vec<u64>,
    heavy_b: Vec<u64>,
    gj: gj::GjWs,
    bucket_bits: Vec<u64>,
    tmp_cols: Vec<super::prf::Col>,
    /// Slot of each input row (rows are loaded in the order they are used).
    row_pos: Vec<u32>,
    /// Tag bucket member lists (CSR over the 3m buckets).
    bkt_off: Vec<u32>,
    bkt_cur: Vec<u32>,
    bkt_cols: Vec<u32>,
    /// Phase timestamps of the last plan (profiling).
    pub prof: Vec<(&'static str, std::time::Instant)>,
    scratch: Vec<tape::Blk>,
    /// The recorded data work of the last [`plan`].
    pub tape: Tape,
    /// Inactive-column count of the last solve (for tests and tuning).
    pub last_inactive: usize,
    /// Supports of the requested output blocks ([`PlanJob::with_outputs`]):
    /// `max_supp_deg` columns each, `SENTINEL` padded.
    pub out_cols: Vec<super::prf::Col>,
    /// Their inactive-dependence masks (`uw` words each) while the plan weighs skipping pass 2.
    out_mask: Vec<u64>,
}

const ACTIVE: u8 = 0;
const PEELED: u8 = 1;
const INACTIVE: u8 = 2;

/// The matrix facts of a finished plan that give single blocks of the final `D`
/// from the state before pass 2 ([`Tape::p2_start`]): column `c` is its slot then
/// (peeled columns only) XOR the inactive columns in its F row.
#[derive(Clone, Default)]
pub struct DirectForm {
    fbits: Vec<u64>,
    uw: usize,
    n: usize,
    inactive: Vec<u32>,
    col_state: Vec<u8>,
}

impl DirectForm {
    /// Pushes, on the op open on `tape`, the sources whose XOR is the XOR of the
    /// final `D` over `cols` (`SENTINEL` entries skipped). `mask` is scratch.
    pub fn push_sum(&self, tape: &mut Tape, cols: &[super::prf::Col], mask: &mut Vec<u64>) {
        mask.clear();
        mask.resize(self.uw, 0);
        for &c in cols {
            if c != super::prf::SENTINEL {
                xor_frow(mask, &self.fbits, self.n, self.uw, c as usize);
                if self.col_state[c as usize] != INACTIVE {
                    tape.push_src(c as u32);
                }
            }
        }
        for (w, &word) in mask.iter().enumerate() {
            let mut m = word;
            while m != 0 {
                tape.push_src(self.inactive[w * 64 + m.trailing_zeros() as usize]);
                m &= m - 1;
            }
        }
    }

    /// Bytes held.
    pub fn bytes(&self) -> usize {
        self.fbits.len() * 8 + self.inactive.len() * 4 + self.col_state.len()
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SolveError {
    /// The received rows do not have full column rank.
    RankDeficient,
    /// The support sampler failed (all 16 retries rejected).
    BadSeed,
    /// Peeling left more inactive columns than `PcParams::default_ucap`
    /// (upstream's `eff_u_cap`): upstream reports `NeedMore` here and so does
    /// the decoder; the encoder reports `BadSeed`.
    TooManyInactive,
}

/// Solves for `D` (written to `d`, `N * S` bytes, block-major).
/// `ids[i]` is the packet id of row `i`, whose data comes from `src.row(i)`.
/// [`plan`] followed by the tape run over every strip.
pub fn solve(
    g: &Graph,
    k: &KernelTable,
    ids: &[u32],
    src: &dyn RowSource,
    block_bytes: usize,
    ws: &mut Workspace,
    d: &mut [u8],
) -> Result<(), SolveError> {
    plan(g, ids, ws)?;
    let n = g.pm.n as usize;
    let sb = block_bytes;
    debug_assert_eq!(d.len(), n * sb);
    let mut strips = tape::Strips::default();
    strips.reset(n, sb / STRIP);
    let mut scratch = core::mem::take(&mut ws.scratch);
    for (gi, chunk) in strips.group_chunks().into_iter().enumerate() {
        tape::run_group(&ws.tape, k, src, sb / STRIP, gi, &mut scratch, chunk);
    }
    ws.scratch = scratch;
    let lay = strips.lay.expect("sized");
    for strip in 0..lay.strips {
        for c in 0..n {
            let o = c * sb + strip * STRIP;
            let b = &strips.blocks[lay.at(c, strip)];
            for l in 0..8 {
                d[o + l * 8..o + l * 8 + 8].copy_from_slice(&b[l].to_le_bytes());
            }
        }
    }
    Ok(())
}

/// Solves on data into strip-major storage: [`plan`], then the tape for
/// every strip group (`sb` = block bytes, a multiple of 64).
pub fn solve_strips(
    g: &Graph,
    k: &KernelTable,
    ids: &[u32],
    src: &dyn RowSource,
    sb: usize,
    ws: &mut Workspace,
    d: &mut tape::Strips,
) -> Result<(), SolveError> {
    plan(g, ids, ws)?;
    d.reset(g.pm.n as usize, sb / STRIP);
    let mut scratch = core::mem::take(&mut ws.scratch);
    for (gi, chunk) in d.group_chunks().into_iter().enumerate() {
        tape::run_group(&ws.tape, k, src, sb / STRIP, gi, &mut scratch, chunk);
    }
    ws.scratch = scratch;
    Ok(())
}

/// Runs `f(i)` for every `i` in `0..n`, possibly on several threads, and
/// returns when all calls have returned. The codec never starts threads; a
/// caller supplies this, e.g. over `std::thread::scope`.
pub type ParallelFor<'p> = dyn Fn(usize, &(dyn Fn(usize) + Sync)) + Sync + 'p;

/// Runs a recorded tape into `d` (resized for `sb`-byte blocks), one strip
/// group per `par` task. Groups are independent, so the output is
/// identical however the tasks are scheduled.
pub fn exec_tape(t: &Tape, k: &KernelTable, src: &(dyn RowSource + Sync), sb: usize, n: usize, d: &mut tape::Strips, par: Option<&ParallelFor<'_>>) {
    let strips = sb / STRIP;
    d.reset(n, strips);
    let chunks = d.group_chunks();
    match par {
        None => {
            let mut scratch = Vec::new();
            for (gi, chunk) in chunks.into_iter().enumerate() {
                tape::run_group(t, k, src, strips, gi, &mut scratch, chunk);
            }
        }
        Some(par) => {
            let ng = chunks.len();
            let chunks: Vec<std::sync::Mutex<&mut [tape::Blk]>> = chunks.into_iter().map(std::sync::Mutex::new).collect();
            let pool: std::sync::Mutex<Vec<Vec<tape::Blk>>> = std::sync::Mutex::new(Vec::new());
            par(ng, &|gi| {
                let mut scratch = pool.lock().unwrap().pop().unwrap_or_default();
                let mut chunk = chunks[gi].lock().unwrap();
                tape::run_group(t, k, src, strips, gi, &mut scratch, &mut chunk);
                pool.lock().unwrap().push(scratch);
            });
        }
    }
}

/// The matrix-only half of a solve: peels, eliminates and checks rank on
/// the coefficient bits alone and records every block operation on
/// `ws.tape` (slots `0..N` end up holding `D`; source slot `SRC | i` is row
/// `i`, packet `ids[i]`). No block data is touched, so a rejected attempt
/// costs only the matrix work.
pub fn plan(g: &Graph, ids: &[u32], ws: &mut Workspace) -> Result<(), SolveError> {
    let mut job = PlanJob::default();
    loop {
        let mut budget = i64::MAX;
        if let Some(r) = job.step(g, ids, ws, &mut budget) {
            return r;
        }
    }
}

/// Phases of [`PlanJob`], in order.
const PH_START: u8 = 0;
const PH_ROWS: u8 = 1;
const PH_PRE_ROWS: u8 = 2;
const PH_COL_ALLOC: u8 = 3;
const PH_COL_PREFIX: u8 = 4;
const PH_COL_FILL: u8 = 5;
const PH_PEEL_SETUP: u8 = 7;
const PH_PEEL_DEG1: u8 = 8;
const PH_PEEL_HUBS: u8 = 9;
const PH_PEEL: u8 = 10;
const PH_PEEL_TAIL: u8 = 11;
const PH_UIDX: u8 = 12;
const PH_SYMBOLIC: u8 = 13;
const PH_PASS1_INIT: u8 = 14;
const PH_PASS1: u8 = 15;
const PH_RESID_SCAN: u8 = 16;
const PH_RESID: u8 = 17;
const PH_FWEIGHT: u8 = 18;
const PH_HEAVY: u8 = 19;
const PH_HEAVY_FIN: u8 = 20;
const PH_HEAVY_RHS: u8 = 21;
const PH_GJ_START: u8 = 22;
const PH_GJ: u8 = 23;
const PH_PENCIL: u8 = 24;
const PH_PASS2: u8 = 25;
const PH_DONE: u8 = 26;
const PH_PIVROWS: u8 = 27;
const PH_FBITS: u8 = 28;
const PH_LOAD_POS: u8 = 29;
const PH_BKT_COUNT: u8 = 30;
const PH_BKT_FILL: u8 = 31;
const PH_BKT_REC: u8 = 32;
const PH_PASS1_END: u8 = 33;
const PH_OUT_SUPP: u8 = 34;
const PH_OUT_DIRECT: u8 = 35;

/// Approximate costs (work units, ~ns on an Apple M core) of plan loop items.
const C_ROW: i64 = 40;
const C_ENTRY: i64 = 2;
const C_PEEL_ITER: i64 = 20;
const C_PEEL_TOUCH: i64 = 10;
const C_RECORD: i64 = 25;

/// Items `i..` of a loop over `i..n` that fit in `budget` at `cost` each (at least one).
#[inline]
fn chunk_end(i: usize, n: usize, budget: &mut i64, cost: i64) -> usize {
    let room = (*budget / cost.max(1)).max(1) as usize;
    let hi = n.min(i.saturating_add(room));
    *budget = budget.saturating_sub((hi - i) as i64 * cost);
    hi
}

/// Width (words) of F slab `j` for `uw` words per column: 8, the last one
/// rounded up to a power of two.
#[inline]
fn slab_w(uw: usize, j: usize) -> usize {
    (uw - 8 * j).min(8).next_power_of_two()
}

/// Words per column of the slabbed F storage (slab `j` holds words
/// `8j..8j+8` of all `n` columns at `n * 8 * j`, `slab_w` words per column).
#[inline]
fn fbits_words(uw: usize) -> usize {
    8 * (uw.div_ceil(8) - 1) + slab_w(uw, uw.div_ceil(8) - 1)
}

/// XORs into `dst` (`uw` words) the F words of column `c`.
#[inline]
fn xor_frow(dst: &mut [u64], fbits: &[u64], n: usize, uw: usize, c: usize) {
    for j in 0..uw.div_ceil(8) {
        let sw = slab_w(uw, j);
        let src = &fbits[n * 8 * j + c * sw..];
        for (x, y) in dst[8 * j..(8 * j + 8).min(uw)].iter_mut().zip(src) {
            *x ^= *y;
        }
    }
}

/// Adds F slab rows of columns `c0..` (tag coordinates `tc`, 3 per column)
/// to their three tag buckets.
fn bucket_slab<const SW: usize>(bb: &mut [u64], fb: &[u64], tc: &[u8], m: usize, c0: usize) {
    for (i, t) in tc.chunks_exact(3).enumerate() {
        let c = c0 + i;
        let src: [u64; SW] = fb[c * SW..c * SW + SW].try_into().unwrap();
        for (axis, &t) in t.iter().enumerate() {
            let b = axis * m + t as usize;
            let dst = &mut bb[b * SW..b * SW + SW];
            for k in 0..SW {
                dst[k] ^= src[k];
            }
        }
    }
}

/// One F slab pass over peel steps: `F[v] = XOR of F over the row` (`F[v]`
/// itself is still zero; inactive columns hold unit vectors).
fn sym_slab<const SW: usize>(fb: &mut [u64], order: &[(u32, u32)], row_off: &[u32], row_cols: &[u32]) {
    for &(v, r) in order {
        let mut acc = [0u64; SW];
        for &c in &row_cols[row_off[r as usize] as usize..row_off[r as usize + 1] as usize] {
            let src: &[u64; SW] = fb[c as usize * SW..c as usize * SW + SW].try_into().unwrap();
            for t in 0..SW {
                acc[t] ^= src[t];
            }
        }
        fb[v as usize * SW..v as usize * SW + SW].copy_from_slice(&acc);
    }
}

/// End of a chunk of `order[lo..]` whose rows cost `base + per_entry * entries`
/// each, within `budget` (at least one item).
#[inline]
fn chunk_order(ws: &Workspace, lo: usize, budget: &mut i64, base: i64, per_entry: i64) -> usize {
    let len = ws.order.len();
    let mut hi = lo;
    while hi < len {
        let r = ws.order[hi].1 as usize;
        *budget -= base + per_entry * (ws.row_off[r + 1] - ws.row_off[r]) as i64;
        hi += 1;
        if *budget <= 0 {
            break;
        }
    }
    hi
}

/// The matrix plan ([`plan`]) as a resumable computation: each
/// [`PlanJob::step`] does a bounded amount of work. Running the steps to the
/// end gives exactly what [`plan`] gives (it is the same code).
#[derive(Default)]
pub struct PlanJob {
    phase: u8,
    i: usize,
    peel: Option<PeelRun>,
    u: usize,
    uw: usize,
    use_buckets: bool,
    /// Heavy RHS through 4-input combination slots (`hgrp` = first, 16 per chunk), 0 = off.
    hgrp: u32,
    per_col: bool,
    fweight: usize,
    bucket0: u32,
    q: usize,
    rhs0: u32,
    gj: gj::GjRun,
    pivots: Vec<(u32, u32)>,
    free: Vec<usize>,
    slab: usize,
    /// Output blocks wanted instead of all of `D` ([`Self::with_outputs`]).
    outs: Vec<u32>,
    want_outs: bool,
    /// Outputs straight from pass-1 values (no pass 2) are still a candidate.
    out_direct: bool,
    out_srcs: usize,
    /// So few outputs that pass 2 cannot pay: its ops are not even recorded.
    out_forced: bool,
}

/// Peeling state carried between steps.
struct PeelRun {
    st: PeelState,
    live: Vec<u32>,
    live_ready: bool,
    u_buf: Vec<u32>,
}

impl PlanJob {
    /// A plan for a caller that needs only packets `outs` (ids below K), not
    /// all of `D`. Their supports are left in [`Workspace::out_cols`]. When
    /// forming them from the pass-1 values and the inactive columns is less
    /// work than pass 2, pass 2 is not recorded: the tape then ends with one
    /// op per output into slots `tape.out0..` (`tape.nout` of them) and the
    /// peeled `D` slots are NOT final. Otherwise the tape is the usual one
    /// (`tape.nout == 0`) and outputs are the XOR of their support in `D`.
    pub fn with_outputs(outs: Vec<u32>) -> Self {
        PlanJob { outs, want_outs: true, ..Default::default() }
    }

    /// Current phase (diagnostics).
    pub fn phase(&self) -> u8 {
        self.phase
    }

    /// True once the plan finished (successfully or not).
    pub fn done(&self) -> bool {
        self.phase == PH_DONE
    }

    /// Runs plan work until `budget` (work units, roughly ns) is spent; at
    /// least one item of work runs per call. `Some` when finished. The tape
    /// is built in `ws.tape`.
    pub fn step(&mut self, g: &Graph, ids: &[u32], ws: &mut Workspace, budget: &mut i64) -> Option<Result<(), SolveError>> {
        if self.phase == PH_DONE {
            return Some(Ok(()));
        }
        let mut tape = core::mem::take(&mut ws.tape);
        let r = self.run(g, ids, ws, &mut tape, budget);
        ws.tape = tape;
        if r.is_some() {
            self.phase = PH_DONE;
            self.peel = None;
            ws.prof.push(("end", std::time::Instant::now()));
        }
        r
    }

    /// After a finished plan that recorded pass 2: what [`DirectForm`] needs, moved
    /// out of `ws` (`n` columns).
    pub fn take_direct_form(&self, ws: &mut Workspace, n: usize) -> DirectForm {
        DirectForm {
            fbits: core::mem::take(&mut ws.fbits),
            uw: self.uw,
            n,
            inactive: core::mem::take(&mut ws.inactive),
            col_state: core::mem::take(&mut ws.col_state),
        }
    }

    fn enter(&mut self, ws: &mut Workspace, phase: u8, name: Option<&'static str>) {
        self.phase = phase;
        self.i = 0;
        if let Some(name) = name {
            ws.prof.push((name, std::time::Instant::now()));
        }
    }

    #[allow(clippy::too_many_lines)]
    fn run(&mut self, g: &Graph, ids: &[u32], ws: &mut Workspace, tape: &mut Tape, budget: &mut i64) -> Option<Result<(), SolveError>> {
        let pm = &g.pm;
        let n = pm.n as usize;
        let s = pm.s as usize;
        let h = pm.h as usize;
        let mrx = ids.len();
        let m_rows = mrx + s;
        let sd = pm.rule.max_supp_deg as usize;
        let m = pm.tag_m as usize;
        let nb = 3 * m;
        loop {
            match self.phase {
                PH_START => {
                    tape.clear(n);
                    tape.nrows = mrx;
                    ws.prof.clear();
                    ws.row_off.clear();
                    ws.row_cols.clear();
                    ws.row_off.push(0);
                    // Exact capacity up front: growth by reallocation copies (slow steps).
                    ws.row_off.reserve(m_rows + 1);
                    ws.row_cols.reserve(mrx * sd + g.pre.cols.len());
                    ws.row_hot.clear();
                    ws.row_hot.reserve(m_rows);
                    ws.col_off.clear();
                    ws.col_off.resize(n + 2, 0);
                    self.enter(ws, PH_ROWS, Some("Row"));
                }
                // ---- Row CSR: packet rows then LDPC rows.
                PH_ROWS => {
                    let lo = self.i;
                    let hi = chunk_end(lo, mrx, budget, C_ROW);
                    ws.tmp_cols.clear();
                    ws.tmp_cols.resize((hi - lo) * sd, 0);
                    if !super::prf::sample_support_batch(pm, &g.keys, Some(&ids[lo..hi]), 0, hi - lo, &mut ws.tmp_cols) {
                        return Some(Err(SolveError::BadSeed));
                    }
                    // Row lists, column counts and peel row state in one pass. Branch-free:
                    // sentinels sit at the end of a row, are written past the row's end
                    // (overwritten by the next row) and counted in the dummy col_off[n + 1].
                    let mut len = ws.row_cols.len();
                    ws.row_cols.resize(len + (hi - lo) * sd, 0);
                    let rc = &mut ws.row_cols[..];
                    let co = &mut ws.col_off[..];
                    for i in 0..hi - lo {
                        let (mut deg, mut x) = (0u32, 0u32);
                        for (t, &c) in ws.tmp_cols[i * sd..(i + 1) * sd].iter().enumerate() {
                            let ok = (c != super::prf::SENTINEL) as u32;
                            let c = (c as usize).min(n);
                            rc[len + t] = c as u32;
                            co[c + 1] += 1;
                            deg += ok;
                            x ^= c as u32 & ok.wrapping_neg();
                        }
                        len += deg as usize;
                        ws.row_hot.push((deg as u64) << 32 | x as u64);
                        ws.row_off.push(len as u32);
                    }
                    ws.row_cols.truncate(len);
                    self.i = hi;
                    if hi == mrx {
                        self.enter(ws, PH_PRE_ROWS, None);
                    }
                }
                PH_PRE_ROWS => {
                    let lo = self.i;
                    // Chunked by entries: a few LDPC rows are long.
                    let off = &g.pre.offsets[..=s];
                    let room = (*budget / (6 * C_ENTRY)).max(1) as u64;
                    let lim = off[lo] as u64 + room;
                    let hi = (lo + 1).max(lo + off[lo + 1..].partition_point(|&x| (x as u64) <= lim)).min(s);
                    *budget -= (off[hi] - off[lo]) as i64 * 6 * C_ENTRY + (hi - lo) as i64 * 4;
                    for r in lo..hi {
                        let (b, e) = (g.pre.offsets[r] as usize, g.pre.offsets[r + 1] as usize);
                        let mut x = 0u32;
                        for &c in &g.pre.cols[b..e] {
                            ws.row_cols.push(c as u32);
                            ws.col_off[c as usize + 1] += 1;
                            x ^= c as u32;
                        }
                        debug_assert!(e - b < DEAD as usize);
                        ws.row_hot.push(((e - b) as u64) << 32 | x as u64);
                        ws.row_off.push(ws.row_cols.len() as u32);
                    }
                    self.i = hi;
                    if hi == s {
                        self.enter(ws, PH_COL_PREFIX, Some("Column"));
                    }
                }
                // ---- Column CSR.
                PH_COL_PREFIX => {
                    for i in 0..n {
                        ws.col_off[i + 1] += ws.col_off[i];
                    }
                    ws.col_fill.clear();
                    ws.col_fill.extend_from_slice(&ws.col_off[..n]);
                    *budget -= 2 * n as i64;
                    ws.col_rows.clear();
                    self.enter(ws, PH_COL_ALLOC, None);
                }
                PH_COL_ALLOC => {
                    // Grown in slices: first touch of fresh pages is slow.
                    let total = ws.row_cols.len();
                    let to = chunk_end(ws.col_rows.len(), total, budget, 1);
                    ws.col_rows.resize(to, 0);
                    if to == total {
                        self.enter(ws, PH_COL_FILL, None);
                    }
                }
                PH_COL_FILL => {
                    let lo = self.i;
                    let hi = chunk_end(lo, m_rows, budget, 14 * C_ENTRY);
                    for r in lo..hi {
                        for idx in ws.row_off[r]..ws.row_off[r + 1] {
                            let c = ws.row_cols[idx as usize] as usize;
                            let cur = ws.col_fill[c];
                            ws.col_rows[cur as usize] = r as u32;
                            ws.col_fill[c] = cur + 1;
                        }
                    }
                    self.i = hi;
                    if hi == m_rows {
                        self.enter(ws, PH_PEEL_SETUP, Some("Peeling"));
                    }
                }
                // ---- Peeling with inactivation (exact port of upstream's
                // run_inactivation_peel, so the inactive count u matches upstream).
                PH_PEEL_SETUP => {
                    ws.row_used.clear();
                    ws.row_used.resize(m_rows, false);
                    ws.col_state.clear();
                    ws.col_state.resize(n, ACTIVE);
                    ws.order.clear();
                    ws.inactive.clear();
                    let mut st = PeelState {
                        mrx,
                        deg1: core::mem::take(&mut ws.queue),
                        pkt_head: 0,
                        pkt_tail: 0,
                        pre_top: 0,
                        parent: Vec::new(),
                        next: Vec::new(),
                        val: Vec::new(),
                        bucket: [-1; 24],
                        peak: 0,
                    };
                    st.deg1.clear();
                    st.deg1.resize(m_rows, 0);
                    st.parent.resize(n, -1);
                    *budget -= (m_rows + n) as i64 / 4;
                    self.peel = Some(PeelRun { st, live: Vec::new(), live_ready: false, u_buf: Vec::new() });
                    self.enter(ws, PH_PEEL_DEG1, None);
                }
                PH_PEEL_DEG1 => {
                    // Initial degree-1 rows: packet rows FIFO, precode rows on the stack.
                    let st = &mut self.peel.as_mut().unwrap().st;
                    let lo = self.i;
                    let hi = chunk_end(lo, m_rows, budget, 1);
                    for r in lo..hi {
                        if ws.row_hot[r] >> 32 == 1 {
                            if r < mrx {
                                st.deg1[st.pkt_tail] = r as u32;
                                st.pkt_tail += 1;
                            } else {
                                st.deg1[m_rows - 1 - st.pre_top] = r as u32;
                                st.pre_top += 1;
                            }
                        }
                    }
                    self.i = hi;
                    if hi == m_rows {
                        self.enter(ws, PH_PEEL_HUBS, None);
                        self.i = n - pm.p as usize;
                    }
                }
                PH_PEEL_HUBS => {
                    let st = &mut self.peel.as_mut().unwrap().st;
                    while self.i < n {
                        let v = self.i;
                        *budget -= C_PEEL_ITER + C_PEEL_TOUCH * peel_kill(st, ws, v) as i64;
                        ws.inactive.push(v as u32);
                        self.i += 1;
                        if *budget <= 0 {
                            break;
                        }
                    }
                    if self.i == n {
                        self.enter(ws, PH_PEEL, None);
                    }
                }
                PH_PEEL => {
                    let ucap = pm.default_ucap as usize;
                    match peel_run(self.peel.as_mut().unwrap(), ws, n, m_rows, ucap, budget) {
                        None => {}
                        Some(false) => {
                            ws.queue = core::mem::take(&mut self.peel.as_mut().unwrap().st.deg1);
                            ws.last_inactive = ws.inactive.len();
                            return Some(Err(SolveError::TooManyInactive));
                        }
                        Some(true) => {
                            ws.queue = core::mem::take(&mut self.peel.as_mut().unwrap().st.deg1);
                            self.peel = None;
                            self.enter(ws, PH_PEEL_TAIL, None);
                        }
                    }
                }
                PH_PEEL_TAIL => {
                    for v in 0..n {
                        if ws.col_state[v] == ACTIVE {
                            ws.col_state[v] = INACTIVE;
                            ws.inactive.push(v as u32);
                        }
                    }
                    *budget -= n as i64 / 2;
                    let u = ws.inactive.len();
                    ws.last_inactive = u;
                    if u > pm.default_ucap as usize {
                        return Some(Err(SolveError::TooManyInactive));
                    }
                    self.u = u;
                    self.uw = u.div_ceil(64).max(1);
                    self.enter(ws, PH_UIDX, None);
                }
                PH_UIDX => {
                    ws.col_uidx.clear();
                    ws.col_uidx.resize(n, u32::MAX);
                    for (i, &c) in ws.inactive.iter().enumerate() {
                        ws.col_uidx[c as usize] = i as u32;
                    }
                    ws.fbits.clear();
                    *budget -= n as i64 / 2;
                    self.enter(ws, PH_FBITS, None);
                }
                PH_FBITS => {
                    // Zero-filled in slices: first touch of fresh pages is slow.
                    let total = n * fbits_words(self.uw);
                    let to = chunk_end(ws.fbits.len(), total, budget, 1);
                    ws.fbits.resize(to, 0);
                    if to == total {
                        // Unit vectors for inactive columns; a row's XOR then needs no
                        // case for them (and the pivot column is still zero).
                        for (i, &c) in ws.inactive.iter().enumerate() {
                            let j = i / 512;
                            ws.fbits[n * 8 * j + c as usize * slab_w(self.uw, j) + (i % 512) / 64] |= 1u64 << (i % 64);
                        }
                        self.slab = 0;
                        self.enter(ws, PH_SYMBOLIC, Some("Symbolic"));
                    }
                }
                // ---- Symbolic propagation of peeled columns: F (inactive dependence
                // bits) in slabs of up to 8 words, so each slab pass stays in cache.
                PH_SYMBOLIC => {
                    let j = self.slab;
                    let sw = slab_w(self.uw, j);
                    let len = ws.order.len();
                    let lo = self.i;
                    let hi = chunk_order(ws, lo, budget, 6, 1 + sw as i64 / 2);
                    let fb = &mut ws.fbits[n * 8 * j..n * 8 * j + n * sw];
                    let (order, ro, rc) = (&ws.order[lo..hi], &ws.row_off[..], &ws.row_cols[..]);
                    match sw {
                        1 => sym_slab::<1>(fb, order, ro, rc),
                        2 => sym_slab::<2>(fb, order, ro, rc),
                        4 => sym_slab::<4>(fb, order, ro, rc),
                        _ => sym_slab::<8>(fb, order, ro, rc),
                    }
                    self.i = hi;
                    if hi == len {
                        self.i = 0;
                        self.slab += 1;
                        if self.slab * 8 >= self.uw {
                            self.enter(ws, PH_LOAD_POS, Some("Data"));
                        }
                    }
                }
                // ---- Data pass 1: D0 for peeled columns with inactive = 0 (inactive
                // sources are skipped). When the heavy right-hand sides go through the
                // tag buckets, each bucket is one multi-source XOR afterwards.
                PH_LOAD_POS => {
                    // Rows are staged in the order the tape reads them: peeled
                    // rows in peel order, then the residual rows.
                    ws.row_pos.clear();
                    ws.row_pos.resize(mrx, 0);
                    tape.row_order.clear();
                    for &(_, r) in &ws.order {
                        if (r as usize) < mrx {
                            ws.row_pos[r as usize] = SRC | tape.row_order.len() as u32;
                            tape.row_order.push(r);
                        }
                    }
                    for r in 0..mrx {
                        if !ws.row_used[r] {
                            ws.row_pos[r] = SRC | tape.row_order.len() as u32;
                            tape.row_order.push(r as u32);
                        }
                    }
                    *budget -= (ws.order.len() + mrx) as i64 * 3;
                    tape.marks.clear();
                    self.enter(ws, PH_PASS1_INIT, None);
                }
                PH_PASS1_INIT => {
                    self.use_buckets = ws.order.len() > nb;
                    self.bucket0 = tape.alloc(nb);
                    // Both passes plus the buckets, so the tape grows without copies.
                    let pass = ws.row_cols.len() + 3 * ws.order.len();
                    tape.reserve(2 * pass + 3 * ws.order.len() + 2 * nb);
                    // Each output takes at most its support and every inactive column.
                    self.out_forced = self.want_outs && self.outs.len() * (sd + self.u) <= ws.order.len();
                    ws.pass2_ops.clear();
                    if !self.out_forced {
                        ws.pass2_ops.reserve(pass);
                    }
                    ws.bkt_off.clear();
                    ws.bkt_off.resize(nb + 1, 0);
                    self.enter(ws, if self.use_buckets { PH_BKT_COUNT } else { PH_PASS1 }, None);
                }
                PH_BKT_COUNT => {
                    let len = ws.order.len();
                    let lo = self.i;
                    let hi = chunk_end(lo, len, budget, 6);
                    for &(v, _) in &ws.order[lo..hi] {
                        let tc = &g.pre.tag_coords_3[v as usize * 3..v as usize * 3 + 3];
                        for (axis, &t) in tc.iter().enumerate() {
                            ws.bkt_off[axis * m + t as usize + 1] += 1;
                        }
                    }
                    self.i = hi;
                    if hi == len {
                        for b in 0..nb {
                            ws.bkt_off[b + 1] += ws.bkt_off[b];
                        }
                        ws.bkt_cols.clear();
                        ws.bkt_cols.resize(3 * len, 0);
                        ws.bkt_cur.clear();
                        ws.bkt_cur.extend_from_slice(&ws.bkt_off[..nb]);
                        self.enter(ws, PH_PASS1, None);
                    }
                }
                PH_PASS1 => {
                    let len = ws.order.len();
                    let lo = self.i;
                    let hi = chunk_order(ws, lo, budget, C_RECORD + 10, 9);
                    // Pass 2's ops (same rows, inactive columns kept) are recorded
                    // here too, while the row is at hand, and appended in PH_PASS2.
                    let mut p2 = std::mem::take(&mut ws.pass2_ops);
                    for i in lo..hi {
                        let (v, r) = ws.order[i];
                        let (v, r) = (v as usize, r as usize);
                        let first = if r < mrx { Some(ws.row_pos[r]) } else { None };
                        let cols = &ws.row_cols[ws.row_off[r] as usize..ws.row_off[r + 1] as usize];
                        let cs = &ws.col_state[..];
                        let v = v as u32;
                        if self.out_forced {
                            tape.set_filtered(v, first, cols, |c| c != v && cs[c as usize] != INACTIVE);
                        } else {
                            tape.set_filtered_dual(&mut p2, v, first, cols, |c| c != v && cs[c as usize] != INACTIVE, |c| c != v);
                        }
                    }
                    ws.pass2_ops = p2;
                    self.i = hi;
                    if hi == len {
                        self.enter(ws, if self.use_buckets { PH_BKT_FILL } else { PH_PASS1_END }, None);
                    }
                }
                // Tag buckets (heavy right-hand sides): bucket b = XOR of the D0 of the
                // peeled columns with tag coordinate b, gathered after pass 1.
                PH_BKT_FILL => {
                    let len = ws.order.len();
                    let lo = self.i;
                    let hi = chunk_end(lo, len, budget, 8);
                    for &(v, _) in &ws.order[lo..hi] {
                        let tc = &g.pre.tag_coords_3[v as usize * 3..v as usize * 3 + 3];
                        for (axis, &t) in tc.iter().enumerate() {
                            let b = axis * m + t as usize;
                            ws.bkt_cols[ws.bkt_cur[b] as usize] = v;
                            ws.bkt_cur[b] += 1;
                        }
                    }
                    self.i = hi;
                    if hi == len {
                        self.enter(ws, PH_BKT_REC, None);
                    }
                }
                PH_BKT_REC => {
                    let lo = self.i;
                    let per = (3 * ws.order.len() / nb.max(1)) as i64;
                    let hi = chunk_end(lo, nb, budget, 10 + 2 * per);
                    for b in lo..hi {
                        let (x0, x1) = (ws.bkt_off[b] as usize, ws.bkt_off[b + 1] as usize);
                        if x1 > x0 {
                            tape.set(self.bucket0 + b as u32, &ws.bkt_cols[x0..x1]);
                        }
                    }
                    self.i = hi;
                    if hi == nb {
                        self.enter(ws, PH_PASS1_END, None);
                    }
                }
                PH_PASS1_END => {
                    tape.marks.push(tape.len());
                    self.enter(ws, PH_RESID_SCAN, Some("Residual"));
                }
                // ---- Residual binary rows.
                PH_RESID_SCAN => {
                    ws.resid_rows.clear();
                    for r in 0..m_rows {
                        if !ws.row_used[r] {
                            ws.resid_rows.push(r as u32);
                        }
                    }
                    *budget -= m_rows as i64 / 2;
                    let q = ws.resid_rows.len();
                    self.q = q;
                    ws.dense.clear();
                    ws.dense.resize(q * self.uw, 0);
                    tape.marks.push(tape.len());
                    // Dense right-hand sides: q residual rows then 2h heavy rows.
                    self.rhs0 = tape.alloc(q + 2 * h);
                    self.enter(ws, PH_RESID, None);
                }
                PH_RESID => {
                    let uw = self.uw;
                    let lo = self.i;
                    let hi = chunk_end(lo, self.q, budget, 8 * (4 + uw as i64));
                    for qi in lo..hi {
                        let r = ws.resid_rows[qi] as usize;
                        let at = tape.begin(false, self.rhs0 + qi as u32);
                        if r < mrx {
                            tape.push_src(ws.row_pos[r]);
                        }
                        let row = &mut ws.dense[qi * uw..(qi + 1) * uw];
                        for idx in ws.row_off[r]..ws.row_off[r + 1] {
                            let c = ws.row_cols[idx as usize] as usize;
                            xor_frow(row, &ws.fbits, n, uw, c);
                            if ws.col_state[c] != INACTIVE {
                                tape.push_src(c as u32);
                            }
                        }
                        tape.end_srcs(at);
                    }
                    self.i = hi;
                    if hi == self.q {
                        self.enter(ws, PH_FWEIGHT, Some("Heavy"));
                    }
                }
                // ---- Heavy rows: heavy_a/heavy_b (h x u) = TagA/TagB (h x n) * F (n x u).
                // Either per column (cost ~ total F weight; wins at small K) or through
                // the 3m tag buckets (cost ~ n * uw + 3m * h * uw).
                PH_FWEIGHT => {
                    let uw = self.uw;
                    if self.i == 0 {
                        self.fweight = 0;
                    }
                    let lo = self.i;
                    let total = ws.fbits.len();
                    let hi = chunk_end(lo, total, budget, 1);
                    self.fweight += ws.fbits[lo..hi].iter().map(|x| x.count_ones() as usize).sum::<usize>();
                    self.i = hi;
                    if hi == total {
                        ws.heavy_a.clear();
                        ws.heavy_a.resize(h * uw, 0);
                        ws.heavy_b.clear();
                        ws.heavy_b.resize(h * uw, 0);
                        self.per_col = self.fweight <= 3 * n * uw + nb * h * uw;
                        if self.per_col {
                            ws.hcol.clear();
                            ws.hcol.resize(uw * 64, (0, 0));
                        } else {
                            ws.bucket_bits.clear();
                            ws.bucket_bits.resize(nb * fbits_words(uw), 0);
                        }
                        self.slab = 0;
                        self.enter(ws, PH_HEAVY, None);
                    }
                }
                PH_HEAVY => {
                    let uw = self.uw;
                    let lo = self.i;
                    if self.per_col {
                        // hcol[j] = (A column j, B column j) as h-bit masks, then transpose.
                        let avg = (self.fweight / n.max(1)) as i64;
                        let hi = chunk_end(lo, n, budget, 2 + uw as i64 / 2 + 2 * avg);
                        let mut fbuf = vec![0u64; uw];
                        for c in lo..hi {
                            let f = &mut fbuf[..];
                            f.fill(0);
                            xor_frow(f, &ws.fbits, n, uw, c);
                            if f.iter().all(|&x| x == 0) {
                                continue;
                            }
                            let tc = &g.pre.tag_coords_3[c * 3..c * 3 + 3];
                            let (t0, t1, t2) = (g.pre.tag_r[tc[0] as usize], g.pre.tag_r[m + tc[1] as usize], g.pre.tag_r[2 * m + tc[2] as usize]);
                            let (ma, mb) = (t0.a ^ t1.a ^ t2.a, t0.b ^ t1.b ^ t2.b);
                            for (w, &fw) in f.iter().enumerate() {
                                let mut bits = fw;
                                while bits != 0 {
                                    let j = bits.trailing_zeros() as usize;
                                    bits &= bits - 1;
                                    let e = &mut ws.hcol[w * 64 + j];
                                    e.0 ^= ma;
                                    e.1 ^= mb;
                                }
                            }
                        }
                        self.i = hi;
                    } else {
                        // Bucket F sums, slab by slab (same slab layout, nb rows).
                        let j = self.slab;
                        let sw = slab_w(uw, j);
                        let hi = chunk_end(lo, n, budget, 4 + sw as i64);
                        let fb = &ws.fbits[n * 8 * j..n * 8 * j + n * sw];
                        let bb = &mut ws.bucket_bits[nb * 8 * j..nb * 8 * j + nb * sw];
                        let tc = &g.pre.tag_coords_3[lo * 3..hi * 3];
                        match sw {
                            1 => bucket_slab::<1>(bb, fb, tc, m, lo),
                            2 => bucket_slab::<2>(bb, fb, tc, m, lo),
                            4 => bucket_slab::<4>(bb, fb, tc, m, lo),
                            _ => bucket_slab::<8>(bb, fb, tc, m, lo),
                        }
                        self.i = hi;
                        if hi == n && (self.slab + 1) * 8 < uw {
                            self.slab += 1;
                            self.i = 0;
                        }
                    }
                    if self.i == n {
                        self.enter(ws, PH_HEAVY_FIN, None);
                    }
                }
                PH_HEAVY_FIN => {
                    let uw = self.uw;
                    if self.per_col {
                        let mut blk = [0u64; 64];
                        for w in 0..uw {
                            for part in 0..2 {
                                for j in 0..64 {
                                    let e = ws.hcol[w * 64 + j];
                                    blk[j] = if part == 0 { e.0 } else { e.1 };
                                }
                                transpose64(&mut blk);
                                let dst = if part == 0 { &mut ws.heavy_a } else { &mut ws.heavy_b };
                                for r in 0..h {
                                    dst[r * uw + w] = blk[r];
                                }
                            }
                        }
                        *budget -= uw as i64 * 1000;
                    } else {
                        let mut bits = vec![0u64; uw];
                        for b in 0..nb {
                            let t = g.pre.tag_r[b];
                            bits.fill(0);
                            xor_frow(&mut bits, &ws.bucket_bits, nb, uw, b);
                            let bits = &bits[..];
                            let mut ma = t.a;
                            while ma != 0 {
                                let r = ma.trailing_zeros() as usize;
                                ma &= ma - 1;
                                for (x, y) in ws.heavy_a[r * uw..r * uw + uw].iter_mut().zip(bits) {
                                    *x ^= *y;
                                }
                            }
                            let mut mb = t.b;
                            while mb != 0 {
                                let r = mb.trailing_zeros() as usize;
                                mb &= mb - 1;
                                for (x, y) in ws.heavy_b[r * uw..r * uw + uw].iter_mut().zip(bits) {
                                    *x ^= *y;
                                }
                            }
                        }
                        *budget -= (nb * h * uw) as i64 / 2;
                    }
                    // Heavy right-hand sides: rows [0, h) for A, [h, 2h) for B, from the
                    // peeled D0 values, either per column or through the buckets.
                    tape.marks.push(tape.len());
                    self.enter(ws, PH_HEAVY_RHS, None);
                }
                PH_HEAVY_RHS => {
                    if self.i == 0 {
                        self.hgrp = 0;
                    }
                    if self.i == 0 {
                        // Sort the inputs (peeled columns, or the tag buckets) per 4 output
                        // rows into 15 pattern buckets when that beats one gather per row.
                        ws.hmask.clear();
                        ws.hsrc.clear();
                        if self.use_buckets {
                            for b in 0..nb {
                                if ws.bkt_off[b + 1] > ws.bkt_off[b] {
                                    let t = g.pre.tag_r[b];
                                    ws.hmask.push((t.a, t.b));
                                    ws.hsrc.push(self.bucket0 + b as u32);
                                }
                            }
                        } else {
                            for &(v, _) in &ws.order {
                                let v = v as usize;
                                let tc = &g.pre.tag_coords_3[v * 3..v * 3 + 3];
                                let (t0, t1, t2) = (g.pre.tag_r[tc[0] as usize], g.pre.tag_r[m + tc[1] as usize], g.pre.tag_r[2 * m + tc[2] as usize]);
                                ws.hmask.push((t0.a ^ t1.a ^ t2.a, t0.b ^ t1.b ^ t2.b));
                                ws.hsrc.push(v as u32);
                            }
                        }
                        // Four Russians over the inputs: per chunk of 4 inputs, the
                        // combinations some output row uses (and their prefixes) become
                        // slots; each output row then takes one slot per chunk.
                        let direct: usize = ws.hmask.iter().map(|mk| (mk.0.count_ones() + mk.1.count_ones()) as usize).sum();
                        let nc = ws.hmask.len().div_ceil(4);
                        ws.hpat.clear();
                        ws.hpat.resize(2 * h * nc, 0);
                        let mut need = vec![0u16; nc];
                        let mut cost = 0usize;
                        for j in 0..2 * h {
                            for c in 0..nc {
                                let mut p = 0u8;
                                for (t, mk) in ws.hmask[4 * c..(4 * c + 4).min(ws.hmask.len())].iter().enumerate() {
                                    let m = if j < h { mk.0 >> j } else { mk.1 >> (j - h) };
                                    p |= ((m & 1) as u8) << t;
                                }
                                ws.hpat[j * nc + c] = p;
                                need[c] |= 1 << p;
                                cost += (p != 0) as usize;
                            }
                        }
                        for nd in need.iter_mut() {
                            for p in (1..16u16).rev() {
                                if *nd >> p & 1 != 0 {
                                    *nd |= 1 << (p & (p - 1));
                                }
                            }
                            for p in 1..16u16 {
                                if *nd >> p & 1 != 0 && p.count_ones() >= 2 {
                                    cost += 2;
                                }
                            }
                        }
                        if cost < direct {
                            self.hgrp = tape.alloc(16 * nc);
                            for (c, &nd) in need.iter().enumerate() {
                                for p in 3..16u32 {
                                    if nd >> p & 1 != 0 && p.count_ones() >= 2 {
                                        let at = tape.begin(false, self.hgrp + 16 * c as u32 + p);
                                        let rest = p & (p - 1);
                                        let src = if rest.count_ones() == 1 { ws.hsrc[4 * c + rest.trailing_zeros() as usize] } else { self.hgrp + 16 * c as u32 + rest };
                                        tape.push_src(src);
                                        tape.push_src(ws.hsrc[4 * c + p.trailing_zeros() as usize]);
                                        tape.end_srcs(at);
                                    }
                                }
                            }
                            *budget -= 4 * cost as i64;
                        }
                    }
                    if self.hgrp != 0 {
                        let nc = ws.hmask.len().div_ceil(4);
                        let lo = self.i;
                        let hi = chunk_end(lo, 2 * h, budget, 4 + 3 * nc as i64);
                        for j in lo..hi {
                            let at = tape.begin(false, self.rhs0 + (self.q + j) as u32);
                            for c in 0..nc {
                                let p = ws.hpat[j * nc + c] as u32;
                                if p != 0 {
                                    tape.push_src(if p.count_ones() == 1 { ws.hsrc[4 * c + p.trailing_zeros() as usize] } else { self.hgrp + 16 * c as u32 + p });
                                }
                            }
                            tape.end_srcs(at);
                        }
                        self.i = hi;
                        if hi == 2 * h {
                            self.enter(ws, PH_GJ_START, Some("Gauss-Jordan"));
                        }
                        continue;
                    }
                    // Output row j (< 2h) gathers the inputs whose mask has bit j.
                    let per = if self.use_buckets { nb } else { ws.order.len() } as i64;
                    let lo = self.i;
                    let hi = chunk_end(lo, 2 * h, budget, 4 + 5 * per);
                    for j in lo..hi {
                        let at = tape.begin(false, self.rhs0 + (self.q + j) as u32);
                        let (part_b, r) = (j >= h, j % h);
                        if !self.use_buckets {
                            for &(v, _) in &ws.order {
                                let v = v as usize;
                                let tc = &g.pre.tag_coords_3[v * 3..v * 3 + 3];
                                let (t0, t1, t2) = (g.pre.tag_r[tc[0] as usize], g.pre.tag_r[m + tc[1] as usize], g.pre.tag_r[2 * m + tc[2] as usize]);
                                let mk = if part_b { t0.b ^ t1.b ^ t2.b } else { t0.a ^ t1.a ^ t2.a };
                                if mk >> r & 1 != 0 {
                                    tape.push_src(v as u32);
                                }
                            }
                        } else {
                            for b in 0..nb {
                                if ws.bkt_off[b + 1] > ws.bkt_off[b] {
                                    let t = g.pre.tag_r[b];
                                    let mk = if part_b { t.b } else { t.a };
                                    if mk >> r & 1 != 0 {
                                        tape.push_src(self.bucket0 + b as u32);
                                    }
                                }
                            }
                        }
                        tape.end_srcs(at);
                    }
                    self.i = hi;
                    if hi == 2 * h {
                        self.enter(ws, PH_GJ_START, Some("Gauss-Jordan"));
                    }
                }
                // ---- Gauss-Jordan over GF(2) on residual rows; the 2h heavy rows (A
                // then B parts) ride along as rows that are reduced but never pivots.
                PH_GJ_START => {
                    let q = self.q;
                    let nrows = q + 2 * h;
                    ws.dense.truncate(q * self.uw);
                    ws.dense.extend_from_slice(&ws.heavy_a);
                    ws.dense.extend_from_slice(&ws.heavy_b);
                    tape.marks.push(tape.len());
                    self.pivots.clear();
                    self.gj = gj::GjRun::start(nrows, self.u, tape, &mut ws.gj);
                    *budget -= (nrows * self.uw) as i64 / 4;
                    self.enter(ws, PH_GJ, None);
                }
                PH_GJ => {
                    let (q, uw, u) = (self.q, self.uw, self.u);
                    let nrows = q + 2 * h;
                    let done = self.gj.block(&mut ws.dense, uw, u, nrows, q, tape, self.rhs0, &mut ws.gj, &mut self.pivots);
                    // A block: up to BLOCK pivots, each a pass over one word of the rows,
                    // plus (at most) one lazy-word flush over the remaining words.
                    let left = uw.saturating_sub(self.pivots.len() / 64).max(1);
                    *budget -= (gj::BLOCK * nrows * 2 + nrows * 8 * left) as i64 * 2 / 3 + (nrows as i64) * 16;
                    if done {
                        self.enter(ws, PH_PENCIL, Some("Heavy"));
                    }
                }
                PH_PENCIL => {
                    let (q, uw, u) = (self.q, self.uw, self.u);
                    let rhs0 = self.rhs0;
                    let mut is_pivot = vec![false; u];
                    for &(col, _) in &self.pivots {
                        is_pivot[col as usize] = true;
                    }
                    let free: Vec<usize> = (0..u).filter(|&c| !is_pivot[c]).collect();
                    let f = free.len();
                    if f > h {
                        return Some(Err(SolveError::RankDeficient));
                    }
                    // ---- Heavy core: the binary pencil (A + theta B) over the free columns.
                    let mut pa = [0u64; 64];
                    let mut pb = [0u64; 64];
                    for r in 0..h {
                        for (j, &c) in free.iter().enumerate() {
                            let (w, bit) = (c / 64, 1u64 << (c % 64));
                            pa[r] |= ((ws.dense[(q + r) * uw + w] & bit != 0) as u64) << j;
                            pb[r] |= ((ws.dense[(q + h + r) * uw + w] & bit != 0) as u64) << j;
                        }
                    }
                    // rhs_a ^= theta * rhs_b (heavy rows are never permuted). Recorded only
                    // when f > 0: with no free column the pencil has nothing to solve.
                    if f > 0 {
                        for r in 0..h {
                            tape.mulx_xor(rhs0 + (q + r) as u32, rhs0 + (q + h + r) as u32);
                        }
                    }
                    let free_out = tape.alloc(f);
                    if pencil::solve(tape, h, f, &mut pa[..h], &mut pb[..h], rhs0 + q as u32, free_out).is_err() {
                        return Some(Err(SolveError::RankDeficient));
                    }
                    // Free inactive columns.
                    for (j, &c) in free.iter().enumerate() {
                        tape.set(ws.inactive[c], &[free_out + j as u32]);
                    }
                    *budget -= (h * h * 64 + f * 32) as i64;
                    self.free = free;
                    self.enter(ws, PH_PIVROWS, None);
                }
                PH_PIVROWS => {
                    // Pivot inactive columns: row = pivot + free columns.
                    let (uw, rhs0, free) = (self.uw, self.rhs0, &self.free);
                    let lo = self.i;
                    let hi = chunk_end(lo, self.pivots.len(), budget, 20 + 4 * free.len() as i64);
                    for &(col, pr) in &self.pivots[lo..hi] {
                        let pr = pr as usize;
                        let pphys = ws.gj.perm[pr] as usize;
                        let dcol = ws.inactive[col as usize];
                        let at = tape.begin(false, dcol);
                        tape.push_src(rhs0 + pphys as u32);
                        for &fc in free {
                            if ws.dense[pr * uw + fc / 64] & (1u64 << (fc % 64)) != 0 {
                                tape.push_src(ws.inactive[fc]);
                            }
                        }
                        tape.end_srcs(at);
                    }
                    self.i = hi;
                    if hi == self.pivots.len() {
                        tape.marks.push(tape.len());
                        if self.want_outs {
                            self.enter(ws, PH_OUT_SUPP, Some("Outputs"));
                        } else {
                            self.enter(ws, PH_PASS2, Some("Data"));
                        }
                    }
                }
                // ---- Wanted outputs: supports, and (while it can pay) the inactive
                // columns each depends on: out = XOR of D0 over its peeled support
                // ^ XOR of the inactive columns in the XOR of its support's F rows.
                PH_OUT_SUPP => {
                    let l = self.outs.len();
                    let uw = self.uw;
                    let p2 = ws.pass2_ops.len().saturating_sub(2 * ws.order.len());
                    if self.i == 0 {
                        ws.out_cols.clear();
                        ws.out_cols.resize(l * sd, 0);
                        // About u/2 inactive sources per output: not worth weighing
                        // when even half of that exceeds pass 2.
                        self.out_direct = self.out_forced || l * (self.u / 4 + 2) < p2;
                        self.out_srcs = 0;
                        ws.out_mask.clear();
                        if self.out_direct {
                            ws.out_mask.resize(l * uw, 0);
                        }
                    }
                    let lo = self.i;
                    let hi = chunk_end(lo, l, budget, C_ROW + if self.out_direct { 2 * (sd * uw) as i64 } else { 0 });
                    if !super::prf::sample_support_batch(pm, &g.keys, Some(&self.outs[lo..hi]), 0, hi - lo, &mut ws.out_cols[lo * sd..hi * sd]) {
                        return Some(Err(SolveError::BadSeed));
                    }
                    if self.out_direct {
                        for i in lo..hi {
                            let mask = &mut ws.out_mask[i * uw..(i + 1) * uw];
                            let mut cnt = 0usize;
                            for &c in &ws.out_cols[i * sd..(i + 1) * sd] {
                                if c != super::prf::SENTINEL {
                                    xor_frow(mask, &ws.fbits, n, uw, c as usize);
                                    cnt += (ws.col_state[c as usize] != INACTIVE) as usize;
                                }
                            }
                            cnt += mask.iter().map(|w| w.count_ones() as usize).sum::<usize>();
                            self.out_srcs += cnt;
                        }
                    }
                    self.i = hi;
                    if hi == l {
                        if self.out_direct && (self.out_forced || self.out_srcs < p2) {
                            tape.out0 = tape.alloc(l);
                            tape.nout = l;
                            self.enter(ws, PH_OUT_DIRECT, None);
                            if l == 0 {
                                return Some(Ok(()));
                            }
                        } else {
                            self.out_direct = false;
                            self.enter(ws, PH_PASS2, Some("Data"));
                        }
                    }
                }
                PH_OUT_DIRECT => {
                    let l = self.outs.len();
                    let uw = self.uw;
                    let lo = self.i;
                    let hi = chunk_end(lo, l, budget, C_RECORD + 2 * self.u as i64);
                    for i in lo..hi {
                        let at = tape.begin(false, tape.out0 + i as u32);
                        for &c in &ws.out_cols[i * sd..(i + 1) * sd] {
                            if c != super::prf::SENTINEL && ws.col_state[c as usize] != INACTIVE {
                                tape.push_src(c as u32);
                            }
                        }
                        for (w, &word) in ws.out_mask[i * uw..(i + 1) * uw].iter().enumerate() {
                            let mut m = word;
                            while m != 0 {
                                tape.push_src(ws.inactive[w * 64 + m.trailing_zeros() as usize]);
                                m &= m - 1;
                            }
                        }
                        tape.end_srcs(at);
                    }
                    self.i = hi;
                    if hi == l {
                        return Some(Ok(()));
                    }
                }
                // ---- Data pass 2: final peeled values.
                PH_PASS2 => {
                    // Copy the ops recorded in pass 1, in budgeted chunks.
                    let len = ws.pass2_ops.len();
                    let lo = self.i;
                    let hi = (lo + (*budget).max(1) as usize).min(len);
                    if lo == 0 {
                        tape.reserve(len);
                        tape.p2_start = tape.len();
                    }
                    tape.append_raw(&ws.pass2_ops[lo..hi]);
                    *budget -= (hi - lo) as i64;
                    self.i = hi;
                    if hi == len {
                        return Some(Ok(()));
                    }
                }
                _ => return Some(Ok(())),
            }
            if *budget <= 0 {
                return None;
            }
        }
    }
}

/// Peel row state: degree in the high 32 bits, XOR of the active columns
/// in the low 32 (upstream `rs_hot`, widened so Pc32 N > 65535 fits).
/// Dead rows have degree DEAD.
const DEAD: u64 = 0xFFFF;

/// Kills column `v` (peeled or inactivated): updates the degree and xor of
/// its live rows, queues rows that reach degree 1 (packet rows FIFO,
/// precode rows LIFO) and unions the two active columns of rows that reach
/// degree 2 (upstream `peel_kill_col`).
fn peel_kill(st: &mut PeelState, ws: &mut Workspace, v: usize) -> u32 {
    ws.col_state[v] = INACTIVE; // provisional "not active"; the caller sets the final state
    for idx in ws.col_off[v]..ws.col_off[v + 1] {
        let r = ws.col_rows[idx as usize] as usize;
        let hot = ws.row_hot[r];
        let d = hot >> 32;
        if d == 0 || d == DEAD {
            continue;
        }
        let nd = d - 1;
        let hot = (hot - (1u64 << 32)) ^ v as u64;
        ws.row_hot[r] = hot;
        if nd == 1 {
            if r < st.mrx {
                st.deg1[st.pkt_tail] = r as u32;
                st.pkt_tail += 1;
            } else {
                let m = st.deg1.len();
                st.deg1[m - 1 - st.pre_top] = r as u32;
                st.pre_top += 1;
            }
        } else if nd == 2 {
            let mut a = u32::MAX;
            for i in ws.row_off[r]..ws.row_off[r + 1] {
                let c = ws.row_cols[i as usize];
                if ws.col_state[c as usize] == ACTIVE {
                    a = c;
                    break;
                }
            }
            let b = ((hot & 0xFFFF_FFFF) as u32) ^ a;
            let mut ra = st.find(a as usize);
            let mut rb = st.find(b as usize);
            if ra != rb {
                if st.parent[ra] > st.parent[rb] {
                    core::mem::swap(&mut ra, &mut rb);
                }
                st.parent[ra] += st.parent[rb];
                st.parent[rb] = ra as i32;
                let sz = (-st.parent[ra]) as u64;
                let bh = (64 - sz.leading_zeros()) as usize;
                let node = st.next.len();
                st.next.push(st.bucket[bh]);
                st.val.push(ra as u32);
                st.bucket[bh] = node as i32;
                if bh > st.peak {
                    st.peak = bh;
                }
            }
        }
    }
    ws.col_off[v + 1] - ws.col_off[v]
}

struct PeelState {
    mrx: usize,
    deg1: Vec<u32>,
    pkt_head: usize,
    pkt_tail: usize,
    pre_top: usize,
    parent: Vec<i32>,
    next: Vec<i32>,
    val: Vec<u32>,
    bucket: [i32; 24],
    peak: usize,
}

impl PeelState {
    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] >= 0 {
            let p = self.parent[x] as usize;
            if self.parent[p] >= 0 {
                self.parent[x] = self.parent[p];
            }
            x = self.parent[x] as usize;
        }
        x
    }
}

/// The main loop of upstream `run_inactivation_peel` (`wh3_pencil_solver.cpp`),
/// ported decision for decision, so the inactive count (compared against
/// `default_ucap`) is the one upstream gets for the same rows in the same
/// order. Fills `order` (pivot column, row), `inactive`, `col_state` and
/// `row_used`. Runs until `budget` is spent: `None` to be continued,
/// `Some(true)` when finished, `Some(false)` as soon as the inactive count
/// exceeds `ucap` (upstream finishes the peel and then rejects, with the same
/// outcome; stopping early keeps a rejected attempt at O(rows + ucap * live rows)).
fn peel_run(pr: &mut PeelRun, ws: &mut Workspace, n: usize, m_rows: usize, ucap: usize, budget: &mut i64) -> Option<bool> {
    let PeelRun { st, live, live_ready, u_buf } = pr;
    loop {
        if *budget <= 0 {
            return None;
        }
        *budget -= C_PEEL_ITER;
        if ws.inactive.len() > ucap {
            return Some(false);
        }
        let mut deg1_row = usize::MAX;
        while st.pkt_head < st.pkt_tail {
            let r = st.deg1[st.pkt_head] as usize;
            st.pkt_head += 1;
            if ws.row_hot[r] >> 32 == 1 {
                deg1_row = r;
                break;
            }
        }
        if deg1_row == usize::MAX {
            while st.pre_top > 0 {
                st.pre_top -= 1;
                let r = st.deg1[m_rows - 1 - st.pre_top] as usize;
                if ws.row_hot[r] >> 32 == 1 {
                    deg1_row = r;
                    break;
                }
            }
        }
        if deg1_row != usize::MAX {
            let piv = (ws.row_hot[deg1_row] & 0xFFFF_FFFF) as usize;
            ws.row_hot[deg1_row] = DEAD << 32;
            *budget -= C_PEEL_TOUCH * peel_kill(st, ws, piv) as i64;
            ws.col_state[piv] = PEELED;
            ws.row_used[deg1_row] = true;
            ws.order.push((piv as u32, deg1_row as u32));
            continue;
        }

        let mut did_dsu = false;
        while st.peak > 0 {
            let node = st.bucket[st.peak];
            if node < 0 {
                st.peak -= 1;
                continue;
            }
            st.bucket[st.peak] = st.next[node as usize];
            let v = st.val[node as usize] as usize;
            if ws.col_state[v] != ACTIVE || st.parent[v] >= 0 {
                continue;
            }
            ws.inactive.push(v as u32);
            *budget -= C_PEEL_TOUCH * peel_kill(st, ws, v) as i64;
            did_dsu = true;
            break;
        }
        if did_dsu {
            continue;
        }

        let mut best_row = usize::MAX;
        let mut best_deg = DEAD;
        if !*live_ready {
            live.clear();
            for r in 0..m_rows {
                let d = ws.row_hot[r] >> 32;
                if d >= 2 && d != DEAD {
                    live.push(r as u32);
                    if d < best_deg {
                        best_deg = d;
                        best_row = r;
                    }
                }
            }
            *budget -= m_rows as i64;
            *live_ready = live.len() <= n;
        } else {
            *budget -= live.len() as i64;
            let mut w = 0;
            for i in 0..live.len() {
                let r = live[i] as usize;
                let d = ws.row_hot[r] >> 32;
                if d >= 2 && d != DEAD {
                    live[w] = r as u32;
                    w += 1;
                    if d < best_deg {
                        best_deg = d;
                        best_row = r;
                    }
                }
            }
            live.truncate(w);
        }
        if best_row == usize::MAX {
            return Some(true);
        }
        if ws.row_off[best_row + 1] - ws.row_off[best_row] > 64 {
            *live_ready = false;
        }
        u_buf.clear();
        for i in ws.row_off[best_row]..ws.row_off[best_row + 1] {
            let c = ws.row_cols[i as usize];
            if ws.col_state[c as usize] == ACTIVE {
                u_buf.push(c);
            }
        }
        // Stable sort by initial column degree.
        let deg = |c: u32| ws.col_off[c as usize + 1] - ws.col_off[c as usize];
        for a in 1..u_buf.len() {
            let key = u_buf[a];
            let kd = deg(key);
            let mut b = a;
            while b > 0 && deg(u_buf[b - 1]) > kd {
                u_buf[b] = u_buf[b - 1];
                b -= 1;
            }
            u_buf[b] = key;
        }
        ws.row_hot[best_row] = DEAD << 32;
        for t in 1..u_buf.len() {
            *budget -= C_PEEL_TOUCH * peel_kill(st, ws, u_buf[t] as usize) as i64;
        }
        let piv = u_buf[0] as usize;
        *budget -= C_PEEL_TOUCH * peel_kill(st, ws, piv) as i64;
        ws.col_state[piv] = PEELED;
        for t in 1..u_buf.len() {
            ws.inactive.push(u_buf[t]);
        }
        ws.row_used[best_row] = true;
        ws.order.push((piv as u32, best_row as u32));
    }
}

/// Records `D[v] = Y_r ^ XOR_{c in row r, c != v} D[c]`; in pass 1
/// (`skip_inactive`) the inactive columns count as zero.
/// In-place transpose of a 64x64 bit matrix: bit `j` of row `i` becomes bit
/// `i` of row `j`.
pub(crate) fn transpose64(a: &mut [u64; 64]) {
    let mut j = 32;
    let mut m: u64 = 0x0000_0000_FFFF_FFFF;
    while j != 0 {
        let mut k = 0;
        while k < 64 {
            let t = ((a[k] >> j) ^ a[k + j]) & m;
            a[k] ^= t << j;
            a[k + j] ^= t;
            k = (k + j + 1) & !j;
        }
        j >>= 1;
        m ^= m << j;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn transpose64_matches_naive() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut a = [0u64; 64];
        for v in a.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *v = x;
        }
        let mut t = a;
        super::transpose64(&mut t);
        for i in 0..64 {
            for j in 0..64 {
                assert_eq!((a[i] >> j) & 1, (t[j] >> i) & 1);
            }
        }
    }
}
