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
    row_off: Vec<u32>,
    row_cols: Vec<u32>,
    col_off: Vec<u32>,
    col_rows: Vec<u32>,
    row_hot: Vec<u32>,
    row_used: Vec<bool>,
    col_state: Vec<u8>,
    col_uidx: Vec<u32>,
    queue: Vec<u32>,
    order: Vec<(u32, u32)>,
    inactive: Vec<u32>,
    fbits: Vec<u64>,
    hcol: Vec<(u64, u64)>,
    resid_rows: Vec<u32>,
    dense: Vec<u64>,
    heavy_a: Vec<u64>,
    heavy_b: Vec<u64>,
    gj: gj::GjWs,
    bucket_bits: Vec<u64>,
    bucket_used: Vec<bool>,
    tmp_cols: Vec<u16>,
    row0: u32,
    /// Phase timestamps of the last plan (profiling).
    pub prof: Vec<(&'static str, std::time::Instant)>,
    scratch: Vec<tape::Blk>,
    /// The recorded data work of the last [`plan`].
    pub tape: Tape,
    /// Inactive-column count of the last solve (for tests and tuning).
    pub last_inactive: usize,
}

const ACTIVE: u8 = 0;
const PEELED: u8 = 1;
const INACTIVE: u8 = 2;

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
    let t = &ws.tape;
    let lay = tape::Layout { nslots: t.nslots, strips: sb / STRIP };
    let mut buf = vec![[0u64; 8]; lay.len()];
    tape::exec_groups(t, k, src, &lay, 0..lay.groups(), &mut buf);
    for strip in 0..lay.strips {
        for c in 0..n {
            let o = c * sb + strip * STRIP;
            let b = &buf[lay.at(c, strip)];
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
    let pm = &g.pm;
    let n = pm.n as usize;
    let a = pm.a as usize;
    let s = pm.s as usize;
    let h = pm.h as usize;
    let mrx = ids.len();
    let m_rows = mrx + s;
    let sd = pm.rule.max_supp_deg as usize;
    let mut tape = core::mem::take(&mut ws.tape);
    tape.clear(n);
    tape.nrows = mrx;
    let row0 = tape.alloc(mrx);
    tape.load_rows(row0, mrx);
    ws.row0 = row0;
    ws.prof.clear();
    let r = plan_inner(g, ids, ws, &mut tape, n, a, s, h, mrx, m_rows, sd);
    ws.prof.push(("end", std::time::Instant::now()));
    ws.tape = tape;
    r
}

#[allow(clippy::too_many_arguments)]
fn plan_inner(
    g: &Graph,
    ids: &[u32],
    ws: &mut Workspace,
    tape: &mut Tape,
    n: usize,
    a: usize,
    s: usize,
    h: usize,
    mrx: usize,
    m_rows: usize,
    sd: usize,
) -> Result<(), SolveError> {
    let pm = &g.pm;

    ws.prof.push(("Row", std::time::Instant::now()));
    // ---- Row CSR: packet rows then LDPC rows.
    ws.tmp_cols.clear();
    ws.tmp_cols.resize(mrx * sd, 0);
    if !super::prf::sample_support_batch(pm, &g.keys, Some(ids), 0, mrx, &mut ws.tmp_cols) {
        return Err(SolveError::BadSeed);
    }
    ws.row_off.clear();
    ws.row_cols.clear();
    ws.row_off.push(0);
    for i in 0..mrx {
        for &c in &ws.tmp_cols[i * sd..(i + 1) * sd] {
            if c != super::prf::SENTINEL16 {
                ws.row_cols.push(c as u32);
            }
        }
        ws.row_off.push(ws.row_cols.len() as u32);
    }
    for r in 0..s {
        let (b, e) = (g.pre.offsets[r] as usize, g.pre.offsets[r + 1] as usize);
        ws.row_cols.extend(g.pre.cols[b..e].iter().map(|&c| c as u32));
        ws.row_off.push(ws.row_cols.len() as u32);
    }

    ws.prof.push(("Column", std::time::Instant::now()));
    // ---- Column CSR.
    ws.col_off.clear();
    ws.col_off.resize(n + 1, 0);
    for &c in &ws.row_cols {
        ws.col_off[c as usize + 1] += 1;
    }
    for i in 0..n {
        ws.col_off[i + 1] += ws.col_off[i];
    }
    ws.col_rows.clear();
    ws.col_rows.resize(ws.row_cols.len(), 0);
    {
        // Reuse row_deg as fill cursor.
        ws.row_hot.clear();
        ws.row_hot.extend_from_slice(&ws.col_off[..n]);
        for r in 0..m_rows {
            for idx in ws.row_off[r]..ws.row_off[r + 1] {
                let c = ws.row_cols[idx as usize] as usize;
                let cur = ws.row_hot[c];
                ws.col_rows[cur as usize] = r as u32;
                ws.row_hot[c] = cur + 1;
            }
        }
    }

    ws.prof.push(("Peeling", std::time::Instant::now()));
    // ---- Peeling with inactivation (exact port of upstream's
    // run_inactivation_peel, so the inactive count u matches upstream).
    if !peel_upstream(ws, n, n - pm.p as usize, mrx, m_rows, pm.default_ucap as usize) {
        ws.last_inactive = ws.inactive.len();
        return Err(SolveError::TooManyInactive);
    }
    let _ = a;

    let u = ws.inactive.len();
    ws.last_inactive = u;
    if u > pm.default_ucap as usize {
        return Err(SolveError::TooManyInactive);
    }
    let uw = u.div_ceil(64).max(1);
    ws.col_uidx.clear();
    ws.col_uidx.resize(n, u32::MAX);
    for (i, &c) in ws.inactive.iter().enumerate() {
        ws.col_uidx[c as usize] = i as u32;
    }

    ws.prof.push(("Symbolic", std::time::Instant::now()));
    // ---- Symbolic propagation of peeled columns.
    ws.fbits.clear();
    ws.fbits.resize(n * uw, 0);
    for &(v, r) in &ws.order {
        let v = v as usize;
        for idx in ws.row_off[r as usize]..ws.row_off[r as usize + 1] {
            let c = ws.row_cols[idx as usize] as usize;
            if c == v {
                continue;
            }
            if ws.col_state[c] == INACTIVE {
                let ui = ws.col_uidx[c] as usize;
                ws.fbits[v * uw + ui / 64] ^= 1u64 << (ui % 64);
            } else {
                for w in 0..uw {
                    let y = ws.fbits[c * uw + w];
                    ws.fbits[v * uw + w] ^= y;
                }
            }
        }
    }
    // Unit vectors for inactive columns.
    for (i, &c) in ws.inactive.iter().enumerate() {
        ws.fbits[c as usize * uw + i / 64] |= 1u64 << (i % 64);
    }

    ws.prof.push(("Data", std::time::Instant::now()));
    // ---- Data pass 1: D0 for peeled columns with inactive = 0 (inactive
    // sources are skipped). When the heavy right-hand sides go through the
    // tag buckets, each bucket is one multi-source XOR afterwards.
    let m = pm.tag_m as usize;
    let nb = 3 * m;
    let use_buckets = ws.order.len() > nb;
    tape.marks.clear();
    let bucket0 = tape.alloc(nb);
    if use_buckets {
        ws.bucket_used.clear();
        ws.bucket_used.resize(nb, false);
        for &(v, _) in &ws.order {
            let tc = &g.pre.tag_coords_3[v as usize * 3..v as usize * 3 + 3];
            for (axis, &t) in tc.iter().enumerate() {
                ws.bucket_used[axis * m + t as usize] = true;
            }
        }
        for b in 0..nb {
            if ws.bucket_used[b] {
                tape.set(bucket0 + b as u32, &[]);
            }
        }
    }
    for i in 0..ws.order.len() {
        let (v, r) = ws.order[i];
        let fan = if use_buckets {
            let tc = &g.pre.tag_coords_3[v as usize * 3..v as usize * 3 + 3];
            Some([bucket0 + tc[0] as u32, bucket0 + (m as u32 + tc[1] as u32), bucket0 + (2 * m as u32 + tc[2] as u32)])
        } else {
            None
        };
        record_peel(tape, ws, mrx, v as usize, r as usize, true, fan);
    }
    tape.marks.push(tape.len());

    ws.prof.push(("Residual", std::time::Instant::now()));
    // ---- Residual binary rows.
    ws.resid_rows.clear();
    for r in 0..m_rows {
        if !ws.row_used[r] {
            ws.resid_rows.push(r as u32);
        }
    }
    let q = ws.resid_rows.len();
    ws.dense.clear();
    ws.dense.resize(q * uw, 0);
    tape.marks.push(tape.len());
    // Dense right-hand sides: q residual rows then 2h heavy rows.
    let rhs0 = tape.alloc(q + 2 * h);
    for (qi, &r) in ws.resid_rows.iter().enumerate() {
        let r = r as usize;
        let at = tape.begin(false, rhs0 + qi as u32);
        if r < mrx {
            tape.push_src(ws.row0 + r as u32);
        }
        let row = &mut ws.dense[qi * uw..(qi + 1) * uw];
        for idx in ws.row_off[r]..ws.row_off[r + 1] {
            let c = ws.row_cols[idx as usize] as usize;
            for (x, y) in row.iter_mut().zip(&ws.fbits[c * uw..c * uw + uw]) {
                *x ^= *y;
            }
            if ws.col_state[c] != INACTIVE {
                tape.push_src(c as u32);
            }
        }
        tape.end_srcs(at);
    }

    ws.prof.push(("Heavy", std::time::Instant::now()));
    // ---- Heavy rows: heavy_a/heavy_b (h x u) = TagA/TagB (h x n) * F (n x u).
    // Either per column (cost ~ total F weight; wins at small K) or through
    // the 3m tag buckets (cost ~ n * uw + 3m * h * uw).
    ws.heavy_a.clear();
    ws.heavy_a.resize(h * uw, 0);
    ws.heavy_b.clear();
    ws.heavy_b.resize(h * uw, 0);
    let fweight: usize = ws.fbits[..n * uw].iter().map(|x| x.count_ones() as usize).sum();
    if fweight <= 3 * n * uw + nb * h * uw {
        // hcol[j] = (A column j, B column j) as h-bit masks, then transpose.
        ws.hcol.clear();
        ws.hcol.resize(uw * 64, (0, 0));
        for c in 0..n {
            let f = &ws.fbits[c * uw..c * uw + uw];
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
    } else {
        ws.bucket_bits.clear();
        ws.bucket_bits.resize(nb * uw, 0);
        for c in 0..n {
            let tc = &g.pre.tag_coords_3[c * 3..c * 3 + 3];
            for (axis, &t) in tc.iter().enumerate() {
                let b = axis * m + t as usize;
                for (x, y) in ws.bucket_bits[b * uw..b * uw + uw].iter_mut().zip(&ws.fbits[c * uw..c * uw + uw]) {
                    *x ^= *y;
                }
            }
        }
        for b in 0..nb {
            let t = g.pre.tag_r[b];
            let bits = &ws.bucket_bits[b * uw..b * uw + uw];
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
    }
    // Heavy right-hand sides: rows [0, h) for A, [h, 2h) for B, from the
    // peeled D0 values, either per column or through the buckets, whichever
    // has fewer sources; applied four sources at a time.
    tape.marks.push(tape.len());
    // Output row j (< 2h) gathers the inputs whose mask has bit j.
    for j in 0..2 * h {
        let at = tape.begin(false, rhs0 + (q + j) as u32);
        let (part_b, r) = (j >= h, j % h);
        if !use_buckets {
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
                if ws.bucket_used[b] {
                    let t = g.pre.tag_r[b];
                    let mk = if part_b { t.b } else { t.a };
                    if mk >> r & 1 != 0 {
                        tape.push_src(bucket0 + b as u32);
                    }
                }
            }
        }
        tape.end_srcs(at);
    }

    ws.prof.push(("Gauss-Jordan", std::time::Instant::now()));
    // ---- Gauss-Jordan over GF(2) on residual rows; the 2h heavy rows (A
    // then B parts) ride along as rows that are reduced but never pivots.
    let nrows = q + 2 * h;
    ws.dense.truncate(q * uw);
    ws.dense.extend_from_slice(&ws.heavy_a);
    ws.dense.extend_from_slice(&ws.heavy_b);
    tape.marks.push(tape.len());
    let mut pivots: Vec<(u32, u32)> = Vec::new(); // (column, logical row)
    gj::eliminate(&mut ws.dense, uw, u, nrows, q, tape, rhs0, &mut ws.gj, &mut pivots);
    let mut is_pivot = vec![false; u];
    for &(col, _) in &pivots {
        is_pivot[col as usize] = true;
    }
    let free: Vec<usize> = (0..u).filter(|&c| !is_pivot[c]).collect();
    let f = free.len();
    if f > h {
        return Err(SolveError::RankDeficient);
    }

    ws.prof.push(("Heavy", std::time::Instant::now()));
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
    pencil::solve(tape, h, f, &mut pa[..h], &mut pb[..h], rhs0 + q as u32, free_out).map_err(|_| SolveError::RankDeficient)?;
    // Free inactive columns.
    for (j, &c) in free.iter().enumerate() {
        tape.set(ws.inactive[c], &[free_out + j as u32]);
    }
    // Pivot inactive columns: row = pivot + free columns.
    for &(col, pr) in &pivots {
        let pr = pr as usize;
        let pphys = ws.gj.perm[pr] as usize;
        let dcol = ws.inactive[col as usize];
        let at = tape.begin(false, dcol);
        tape.push_src(rhs0 + pphys as u32);
        for &fc in &free {
            if ws.dense[pr * uw + fc / 64] & (1u64 << (fc % 64)) != 0 {
                tape.push_src(ws.inactive[fc]);
            }
        }
        tape.end_srcs(at);
    }

    tape.marks.push(tape.len());
    ws.prof.push(("Data", std::time::Instant::now()));
    // ---- Data pass 2: final peeled values.
    for i in 0..ws.order.len() {
        let (v, r) = ws.order[i];
        record_peel(tape, ws, mrx, v as usize, r as usize, false, None);
    }
    Ok(())
}

/// Peel row state: degree in the high 16 bits, XOR of the active columns
/// in the low 16 (upstream `rs_hot`; N < 65536). Dead rows have degree DEAD.
const DEAD: u32 = 0xFFFF;

/// Kills column `v` (peeled or inactivated): updates the degree and xor of
/// its live rows, queues rows that reach degree 1 (packet rows FIFO,
/// precode rows LIFO) and unions the two active columns of rows that reach
/// degree 2 (upstream `peel_kill_col`).
fn peel_kill(st: &mut PeelState, ws: &mut Workspace, v: usize) {
    ws.col_state[v] = INACTIVE; // provisional "not active"; the caller sets the final state
    for idx in ws.col_off[v]..ws.col_off[v + 1] {
        let r = ws.col_rows[idx as usize] as usize;
        let hot = ws.row_hot[r];
        let d = hot >> 16;
        if d == 0 || d == DEAD {
            continue;
        }
        let nd = d - 1;
        let hot = (hot - (1 << 16)) ^ v as u32;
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
            let b = (hot & 0xFFFF) ^ a;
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

/// Peeling with inactivation, a port of upstream `run_inactivation_peel`
/// (`wh3_pencil_solver.cpp`), decision for decision, so the inactive count
/// (compared against `default_ucap`) is the one upstream gets for the same
/// rows in the same order. Fills `order` (pivot column, row), `inactive`,
/// `col_state` and `row_used`.
///
/// The inactive count only grows, so the peel stops (returns false) as soon
/// as it exceeds `ucap`: upstream finishes the peel and then rejects, with the
/// same outcome. This keeps a rejected attempt at O(rows + ucap * live rows).
fn peel_upstream(ws: &mut Workspace, n: usize, first_hub: usize, mrx: usize, m_rows: usize, ucap: usize) -> bool {
    ws.row_hot.clear();
    for r in 0..m_rows {
        let (b, e) = (ws.row_off[r] as usize, ws.row_off[r + 1] as usize);
        debug_assert!(e - b < DEAD as usize);
        ws.row_hot.push(((e - b) as u32) << 16 | ws.row_cols[b..e].iter().fold(0, |x, &c| x ^ c));
    }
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
    // Initial degree-1 rows: packet rows FIFO, precode rows on the stack.
    for r in 0..m_rows {
        if ws.row_hot[r] >> 16 == 1 {
            if r < mrx {
                st.deg1[st.pkt_tail] = r as u32;
                st.pkt_tail += 1;
            } else {
                st.deg1[m_rows - 1 - st.pre_top] = r as u32;
                st.pre_top += 1;
            }
        }
    }
    for v in first_hub..n {
        peel_kill(&mut st, ws, v);
        ws.inactive.push(v as u32);
    }
    let mut live: Vec<u32> = Vec::new();
    let mut live_ready = false;
    let mut u_buf: Vec<u32> = Vec::new();
    let mut ok = true;
    loop {
        if ws.inactive.len() > ucap {
            ok = false;
            break;
        }
        let mut deg1_row = usize::MAX;
        while st.pkt_head < st.pkt_tail {
            let r = st.deg1[st.pkt_head] as usize;
            st.pkt_head += 1;
            if ws.row_hot[r] >> 16 == 1 {
                deg1_row = r;
                break;
            }
        }
        if deg1_row == usize::MAX {
            while st.pre_top > 0 {
                st.pre_top -= 1;
                let r = st.deg1[m_rows - 1 - st.pre_top] as usize;
                if ws.row_hot[r] >> 16 == 1 {
                    deg1_row = r;
                    break;
                }
            }
        }
        if deg1_row != usize::MAX {
            let piv = (ws.row_hot[deg1_row] & 0xFFFF) as usize;
            ws.row_hot[deg1_row] = DEAD << 16;
            peel_kill(&mut st, ws, piv);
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
            peel_kill(&mut st, ws, v);
            did_dsu = true;
            break;
        }
        if did_dsu {
            continue;
        }

        let mut best_row = usize::MAX;
        let mut best_deg = DEAD;
        if !live_ready {
            live.clear();
            for r in 0..m_rows {
                let d = ws.row_hot[r] >> 16;
                if d >= 2 && d != DEAD {
                    live.push(r as u32);
                    if d < best_deg {
                        best_deg = d;
                        best_row = r;
                    }
                }
            }
            live_ready = live.len() <= n;
        } else {
            let mut w = 0;
            for i in 0..live.len() {
                let r = live[i] as usize;
                let d = ws.row_hot[r] >> 16;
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
            break;
        }
        if ws.row_off[best_row + 1] - ws.row_off[best_row] > 64 {
            live_ready = false;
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
        ws.row_hot[best_row] = DEAD << 16;
        for t in 1..u_buf.len() {
            peel_kill(&mut st, ws, u_buf[t] as usize);
        }
        let piv = u_buf[0] as usize;
        peel_kill(&mut st, ws, piv);
        ws.col_state[piv] = PEELED;
        for t in 1..u_buf.len() {
            ws.inactive.push(u_buf[t]);
        }
        ws.row_used[best_row] = true;
        ws.order.push((piv as u32, best_row as u32));
    }
    ws.queue = st.deg1;
    if !ok {
        return false;
    }
    for v in 0..n {
        if ws.col_state[v] == ACTIVE {
            ws.col_state[v] = INACTIVE;
            ws.inactive.push(v as u32);
        }
    }
    ws.inactive.len() <= ucap
}

/// Records `D[v] = Y_r ^ XOR_{c in row r, c != v} D[c]`; in pass 1
/// (`skip_inactive`) the inactive columns count as zero.
#[inline]
fn record_peel(tape: &mut Tape, ws: &Workspace, mrx: usize, v: usize, r: usize, skip_inactive: bool, fan: Option<[u32; 3]>) {
    let at = tape.begin(false, v as u32);
    if r < mrx {
        tape.push_src(ws.row0 + r as u32);
    }
    for idx in ws.row_off[r]..ws.row_off[r + 1] {
        let c = ws.row_cols[idx as usize];
        if c as usize == v || (skip_inactive && ws.col_state[c as usize] == INACTIVE) {
            continue;
        }
        tape.push_src(c);
    }
    match fan {
        Some(f) => tape.end_srcs_fan(at, f),
        None => tape.end_srcs(at),
    }
}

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
