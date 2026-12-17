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
use super::fr;
use super::gj;
use super::pencil;
use super::prf::{PcParams, Precode, PrfKeys};

/// Supplies the right-hand side of received packet row `i` (`S` bytes).
pub trait RowSource {
    fn row(&self, i: usize) -> &[u8];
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
    row_deg: Vec<u32>,
    row_xor: Vec<u32>,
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
    dense_rhs: Vec<u8>,
    heavy_a: Vec<u64>,
    heavy_b: Vec<u64>,
    heavy_rhs: Vec<u8>,
    bucket_touched: Vec<bool>,
    fr: fr::Fr4,
    gj: gj::GjWs,
    bucket_bits: Vec<u64>,
    bucket_data: Vec<u8>,
    tmp_cols: Vec<u16>,
    free_out: Vec<u8>,
    pencil: pencil::PencilWs,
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
}

/// Solves for `D` (written to `d`, `N * S` bytes, block-major).
/// `ids[i]` is the packet id of row `i`, whose data comes from `src.row(i)`.
pub fn solve(
    g: &Graph,
    k: &KernelTable,
    ids: &[u32],
    src: &dyn RowSource,
    block_bytes: usize,
    ws: &mut Workspace,
    d: &mut [u8],
) -> Result<(), SolveError> {
    let pm = &g.pm;
    let n = pm.n as usize;
    let a = pm.a as usize;
    let s = pm.s as usize;
    let h = pm.h as usize;
    let sb = block_bytes;
    let mrx = ids.len();
    let m_rows = mrx + s;
    let sd = pm.rule.max_supp_deg as usize;
    debug_assert_eq!(d.len(), n * sb);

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
        ws.row_deg.clear();
        ws.row_deg.extend_from_slice(&ws.col_off[..n]);
        for r in 0..m_rows {
            for idx in ws.row_off[r]..ws.row_off[r + 1] {
                let c = ws.row_cols[idx as usize] as usize;
                let cur = ws.row_deg[c];
                ws.col_rows[cur as usize] = r as u32;
                ws.row_deg[c] = cur + 1;
            }
        }
    }

    // ---- Peeling with inactivation.
    ws.col_state.clear();
    ws.col_state.resize(n, ACTIVE);
    for st in &mut ws.col_state[a..] {
        *st = INACTIVE;
    }
    ws.row_deg.clear();
    ws.row_deg.resize(m_rows, 0);
    ws.row_xor.clear();
    ws.row_xor.resize(m_rows, 0);
    ws.row_used.clear();
    ws.row_used.resize(m_rows, false);
    ws.queue.clear();
    for r in 0..m_rows {
        let mut deg = 0;
        let mut x = 0;
        for idx in ws.row_off[r]..ws.row_off[r + 1] {
            let c = ws.row_cols[idx as usize];
            if (c as usize) < a {
                deg += 1;
                x ^= c;
            }
        }
        ws.row_deg[r] = deg;
        ws.row_xor[r] = x;
        if deg == 1 {
            ws.queue.push(r as u32);
        }
    }
    ws.order.clear();
    ws.inactive.clear();
    ws.inactive.extend(a as u32..n as u32);
    let mut active_left = a;
    let mut qhead = 0usize;
    loop {
        while qhead < ws.queue.len() {
            let r = ws.queue[qhead] as usize;
            qhead += 1;
            if ws.row_used[r] || ws.row_deg[r] != 1 {
                continue;
            }
            let v = ws.row_xor[r] as usize;
            ws.row_used[r] = true;
            ws.col_state[v] = PEELED;
            ws.order.push((v as u32, r as u32));
            active_left -= 1;
            for idx in ws.col_off[v]..ws.col_off[v + 1] {
                let rr = ws.col_rows[idx as usize] as usize;
                ws.row_deg[rr] -= 1;
                ws.row_xor[rr] ^= v as u32;
                if ws.row_deg[rr] == 1 && !ws.row_used[rr] {
                    ws.queue.push(rr as u32);
                }
            }
        }
        if active_left == 0 {
            break;
        }
        if qhead > 0 {
            ws.queue.drain(..qhead);
            qhead = 0;
        }
        // Pick the unused row of minimum active degree >= 2.
        let mut best = usize::MAX;
        let mut best_deg = u32::MAX;
        for r in 0..m_rows {
            let dg = ws.row_deg[r];
            if dg >= 2 && dg < best_deg && !ws.row_used[r] {
                best = r;
                best_deg = dg;
                if dg == 2 {
                    break;
                }
            }
        }
        if best == usize::MAX {
            // Remaining active columns appear in no usable row.
            for c in 0..a {
                if ws.col_state[c] == ACTIVE {
                    ws.col_state[c] = INACTIVE;
                    ws.inactive.push(c as u32);
                }
            }
            break;
        }
        // Inactivate all active columns of that row but the last one.
        let mut kept = false;
        for idx in (ws.row_off[best]..ws.row_off[best + 1]).rev() {
            let c = ws.row_cols[idx as usize] as usize;
            if ws.col_state[c] != ACTIVE {
                continue;
            }
            if !kept {
                kept = true;
                continue;
            }
            ws.col_state[c] = INACTIVE;
            ws.inactive.push(c as u32);
            active_left -= 1;
            for j in ws.col_off[c]..ws.col_off[c + 1] {
                let rr = ws.col_rows[j as usize] as usize;
                ws.row_deg[rr] -= 1;
                ws.row_xor[rr] ^= c as u32;
                if ws.row_deg[rr] == 1 && !ws.row_used[rr] {
                    ws.queue.push(rr as u32);
                }
            }
        }
    }

    let u = ws.inactive.len();
    ws.last_inactive = u;
    let uw = u.div_ceil(64).max(1);
    ws.col_uidx.clear();
    ws.col_uidx.resize(n, u32::MAX);
    for (i, &c) in ws.inactive.iter().enumerate() {
        ws.col_uidx[c as usize] = i as u32;
    }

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

    // ---- Data pass 1: D0 for peeled columns with inactive = 0.
    for &c in &ws.inactive {
        d[c as usize * sb..(c as usize + 1) * sb].fill(0);
    }
    // Strip-chunked so a chunk of every block stays cache resident; when the
    // heavy right-hand sides go through buckets, accumulate them here too.
    let m = pm.tag_m as usize;
    let nb = 3 * m;
    let use_buckets = ws.order.len() > nb;
    if use_buckets {
        ws.bucket_data.clear();
        ws.bucket_data.resize(nb * sb, 0);
    }
    let chunk = chunk_bytes(sb);
    for o in (0..sb).step_by(chunk) {
        let w = chunk.min(sb - o);
        for &(v, r) in &ws.order {
            let v = v as usize;
            peel_value(k, ws, src, mrx, sb, v, r as usize, d, o, w);
            if use_buckets {
                let tc = &g.pre.tag_coords_3[v * 3..v * 3 + 3];
                let dv = &d[v * sb + o..v * sb + o + w];
                for (axis, &t) in tc.iter().enumerate() {
                    let b = axis * m + t as usize;
                    (k.xor_into)(&mut ws.bucket_data[b * sb + o..b * sb + o + w], dv);
                }
            }
        }
    }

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
    ws.dense_rhs.clear();
    ws.dense_rhs.resize(q * sb, 0);
    for (qi, &r) in ws.resid_rows.iter().enumerate() {
        let r = r as usize;
        let rhs = &mut ws.dense_rhs[qi * sb..(qi + 1) * sb];
        if r < mrx {
            rhs.copy_from_slice(src.row(r));
        }
        let row = &mut ws.dense[qi * uw..(qi + 1) * uw];
        for idx in ws.row_off[r]..ws.row_off[r + 1] {
            let c = ws.row_cols[idx as usize] as usize;
            for (x, y) in row.iter_mut().zip(&ws.fbits[c * uw..c * uw + uw]) {
                *x ^= *y;
            }
            if ws.col_state[c] != INACTIVE {
                (k.xor_into)(rhs, &d[c * sb..(c + 1) * sb]);
            }
        }
    }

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
    ws.heavy_rhs.clear();
    ws.heavy_rhs.resize(2 * h * sb, 0);
    let mut ins: Vec<&[u8]> = Vec::with_capacity(nb.min(ws.order.len()));
    let mut masks: Vec<u128> = Vec::with_capacity(ins.capacity());
    if !use_buckets {
        for &(v, _) in &ws.order {
            let v = v as usize;
            let tc = &g.pre.tag_coords_3[v * 3..v * 3 + 3];
            let (t0, t1, t2) = (g.pre.tag_r[tc[0] as usize], g.pre.tag_r[m + tc[1] as usize], g.pre.tag_r[2 * m + tc[2] as usize]);
            ins.push(&d[v * sb..(v + 1) * sb]);
            masks.push((t0.a ^ t1.a ^ t2.a) as u128 | (((t0.b ^ t1.b ^ t2.b) as u128) << h));
        }
    } else {
        ws.bucket_touched.clear();
        ws.bucket_touched.resize(nb, false);
        for &(v, _) in &ws.order {
            let tc = &g.pre.tag_coords_3[v as usize * 3..v as usize * 3 + 3];
            for (axis, &t) in tc.iter().enumerate() {
                ws.bucket_touched[axis * m + t as usize] = true;
            }
        }
        for b in 0..nb {
            if ws.bucket_touched[b] {
                let t = g.pre.tag_r[b];
                ins.push(&ws.bucket_data[b * sb..(b + 1) * sb]);
                masks.push(t.a as u128 | ((t.b as u128) << h));
            }
        }
    }
    let zero = if 2 * h == 128 { u128::MAX } else { (1u128 << (2 * h)) - 1 };
    fr::apply(k, sb, &mut ws.heavy_rhs, &ins, &masks, zero, &mut ws.fr);
    drop(ins);

    // ---- Gauss-Jordan over GF(2) on residual rows; the 2h heavy rows (A
    // then B parts) ride along as rows that are reduced but never pivots.
    let nrows = q + 2 * h;
    ws.dense.truncate(q * uw);
    ws.dense.extend_from_slice(&ws.heavy_a);
    ws.dense.extend_from_slice(&ws.heavy_b);
    ws.dense_rhs.truncate(q * sb);
    ws.dense_rhs.extend_from_slice(&ws.heavy_rhs);
    let mut pivots: Vec<(u32, u32)> = Vec::new(); // (column, logical row)
    gj::eliminate(k, &mut ws.dense, uw, u, nrows, q, &mut ws.dense_rhs, sb, &mut ws.gj, &mut pivots);
    let mut is_pivot = vec![false; u];
    for &(col, _) in &pivots {
        is_pivot[col as usize] = true;
    }
    let free: Vec<usize> = (0..u).filter(|&c| !is_pivot[c]).collect();
    let f = free.len();
    if f > h {
        return Err(SolveError::RankDeficient);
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
        // rhs_a ^= theta * rhs_b (heavy rows are never permuted)
        let (ha, hb) = ws.dense_rhs[q * sb..].split_at_mut(h * sb);
        let (ra, rb) = (&mut ha[r * sb..(r + 1) * sb], &hb[r * sb..(r + 1) * sb]);
        (k.mul_x_xor_into)(ra, rb);
    }
    ws.free_out.clear();
    ws.free_out.resize(f * sb, 0);
    pencil::solve(k, h, f, &mut pa[..h], &mut pb[..h], &mut ws.dense_rhs[q * sb..(q + h) * sb], sb, &mut ws.free_out, &mut ws.pencil)
        .map_err(|_| SolveError::RankDeficient)?;
    let hr = &ws.free_out;
    // Free inactive columns.
    for (j, &c) in free.iter().enumerate() {
        let col = ws.inactive[c] as usize;
        d[col * sb..(col + 1) * sb].copy_from_slice(&hr[j * sb..(j + 1) * sb]);
    }
    // Pivot inactive columns: row = pivot + free columns.
    for &(col, pr) in &pivots {
        let pr = pr as usize;
        let pphys = ws.gj.perm[pr] as usize;
        let dcol = ws.inactive[col as usize] as usize;
        let (lo, rest) = d.split_at_mut(dcol * sb);
        let (dst, hi) = rest.split_at_mut(sb);
        dst.copy_from_slice(&ws.dense_rhs[pphys * sb..(pphys + 1) * sb]);
        for &fc in &free {
            if ws.dense[pr * uw + fc / 64] & (1u64 << (fc % 64)) != 0 {
                let fcol = ws.inactive[fc] as usize;
                let srcb = if fcol < dcol { &lo[fcol * sb..(fcol + 1) * sb] } else { &hi[(fcol - dcol - 1) * sb..(fcol - dcol) * sb] };
                (k.xor_into)(dst, srcb);
            }
        }
    }

    // ---- Data pass 2: final peeled values.
    let chunk = chunk_bytes(sb);
    for o in (0..sb).step_by(chunk) {
        let w = chunk.min(sb - o);
        for idx in 0..ws.order.len() {
            let (v, r) = ws.order[idx];
            peel_value(k, ws, src, mrx, sb, v as usize, r as usize, d, o, w);
        }
    }
    Ok(())
}

/// `D[v] = Y_r ^ XOR_{c in row r, c != v} D[c]`.
#[inline]
#[allow(clippy::too_many_arguments)]
fn peel_value(k: &KernelTable, ws: &Workspace, src: &dyn RowSource, mrx: usize, sb: usize, v: usize, r: usize, d: &mut [u8], o: usize, w: usize) {
    let (lo, rest) = d.split_at_mut(v * sb);
    let (dst, hi) = rest.split_at_mut(sb);
    let dst = &mut dst[o..o + w];
    let mut srcs: [&[u8]; 16] = [&[]; 16];
    let mut ns = 0;
    let mut acc = false;
    if r < mrx {
        srcs[0] = &src.row(r)[o..o + w];
        ns = 1;
    }
    for idx in ws.row_off[r]..ws.row_off[r + 1] {
        let c = ws.row_cols[idx as usize] as usize;
        if c == v {
            continue;
        }
        if ns == srcs.len() {
            (k.xor_many)(dst, &srcs, acc);
            acc = true;
            ns = 0;
        }
        srcs[ns] = if c < v { &lo[c * sb + o..c * sb + o + w] } else { &hi[(c - v - 1) * sb + o..(c - v - 1) * sb + o + w] };
        ns += 1;
    }
    if ns > 0 {
        (k.xor_many)(dst, &srcs[..ns], acc);
    } else if !acc {
        dst.fill(0);
    }
}

/// Bytes per chunk of the peeling passes (a multiple of 64). Whole blocks
/// measured fastest with the scalar kernels on Apple M-series (128..512-byte
/// chunks were 10..50% slower); a strip-major tape executor may change this.
fn chunk_bytes(sb: usize) -> usize {
    sb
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
