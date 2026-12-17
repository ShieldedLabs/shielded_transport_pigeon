//! Blocked Gauss-Jordan elimination over GF(2) with deferred block data.
//!
//! Coefficient bits are eliminated eagerly, pivot by pivot. Block data is
//! deferred: within a block of up to [`BLOCK`] pivots each row only records
//! which block pivots it absorbed (a bit mask). At the end of the block the
//! pivot rows' values at their pivot times `P_t` are formed, and every row
//! applies its mask through 4-bit combination tables and one multi-source
//! XOR (the M4RI idea), instead of one block XOR per elimination.

use super::tape::Tape;

/// Pivots per block: 6 groups of 4.
pub const BLOCK: usize = 24;
const GROUPS: usize = BLOCK / 4;

#[derive(Default)]
pub struct GjWs {
    /// Logical row -> physical data row.
    pub perm: Vec<u32>,
    blk: Vec<u32>,
    /// Per row: pivots of the current 64-column word it absorbed (bit
    /// words right of that word are updated lazily, M4RI style).
    wmask: Vec<u64>,
    /// Pivots of the current word: (logical row, mask absorbed before pivoting).
    wpiv: Vec<(usize, u64)>,
    /// Combination tables for the lazy words.
    wtab: Vec<u64>,
    /// The word `wmask`/`wpiv` refer to.
    wcur: usize,
    /// Word `wcur` of every row, contiguous (valid while `wload`).
    wcol: Vec<u64>,
    wload: bool,
}

/// Brings the bit words right of word `w` up to date with the pivots of
/// word `w` recorded in `ws.wpiv`/`ws.wmask`.
fn flush_word(bits: &mut [u64], uw: usize, nrows: usize, ws: &mut GjWs) {
    let w = ws.wcur;
    if ws.wload {
        for (i, &x) in ws.wcol[..nrows].iter().enumerate() {
            bits[i * uw + w] = x;
        }
        ws.wload = false;
    }
    let np = ws.wpiv.len();
    let tw = uw - w - 1;
    if np == 0 {
        return;
    }
    if tw == 0 {
        ws.wpiv.clear();
        ws.wmask[..nrows].fill(0);
        return;
    }
    // Tails of the pivot rows at their pivot times.
    for t in 0..np {
        let (r, mut m) = ws.wpiv[t];
        while m != 0 {
            let si = m.trailing_zeros() as usize;
            m &= m - 1;
            let rs = ws.wpiv[si].0;
            for x in w + 1..uw {
                bits[r * uw + x] ^= bits[rs * uw + x];
            }
        }
    }
    // Tables: wtab[g][v] = XOR of pivot tails 8g+i for bits i of v.
    let ng = np.div_ceil(8);
    ws.wtab.clear();
    ws.wtab.resize(ng * 256 * tw, 0);
    for g in 0..ng {
        let cnt = (np - 8 * g).min(8);
        let tg = &mut ws.wtab[g * 256 * tw..(g + 1) * 256 * tw];
        for v in 1..1usize << cnt {
            let low = v.trailing_zeros() as usize;
            let rest = v & (v - 1);
            let r = ws.wpiv[8 * g + low].0;
            for x in 0..tw {
                tg[v * tw + x] = tg[rest * tw + x] ^ bits[r * uw + w + 1 + x];
            }
        }
    }
    for i in 0..nrows {
        let m = ws.wmask[i];
        if m == 0 {
            continue;
        }
        ws.wmask[i] = 0;
        let row = &mut bits[i * uw + w + 1..i * uw + uw];
        for g in 0..ng {
            let v = ((m >> (8 * g)) & 255) as usize;
            if v != 0 {
                let e = &ws.wtab[(g * 256 + v) * tw..(g * 256 + v + 1) * tw];
                for (a, b) in row.iter_mut().zip(e) {
                    *a ^= *b;
                }
            }
        }
    }
    ws.wpiv.clear();
}

/// Resumable elimination: [`GjRun::start`], then [`GjRun::block`] until it
/// returns true. Each block eliminates up to [`BLOCK`] pivots.
#[derive(Default)]
pub struct GjRun {
    rank: usize,
    col: usize,
    tab: u32,
    done: bool,
}

impl GjRun {
    pub fn start(nrows: usize, tape: &mut Tape, ws: &mut GjWs) -> Self {
        ws.perm.clear();
        ws.perm.extend(0..nrows as u32);
        ws.blk.clear();
        ws.blk.resize(nrows, 0);
        ws.wmask.clear();
        ws.wmask.resize(nrows, 0);
        ws.wpiv.clear();
        ws.wcur = 0;
        ws.wload = false;
        ws.wcol.clear();
        ws.wcol.resize(nrows, 0);
        let tab = tape.alloc(GROUPS * 16);
        GjRun { rank: 0, col: 0, tab, done: false }
    }

    /// One block of pivots; true when the elimination is complete.
    #[allow(clippy::too_many_arguments)]
    pub fn block(
        &mut self,
        bits: &mut [u64],
        uw: usize,
        u: usize,
        nrows: usize,
        eligible: usize,
        tape: &mut Tape,
        base: u32,
        ws: &mut GjWs,
        pivots: &mut Vec<(u32, u32)>,
    ) -> bool {
        if self.done || self.col >= u || self.rank >= eligible {
            flush_word(bits, uw, nrows, ws);
            self.done = true;
            return true;
        }
        let tab = self.tab;
        let mut rank = self.rank;
        let mut col = self.col;
        let mut before = [0u32; BLOCK];
        let mut pphys = [0usize; BLOCK];
        let mut n = 0usize;
        while col < u && n < BLOCK && rank < eligible {
            let (w, sh) = (col / 64, col % 64);
            if w != ws.wcur || !ws.wload {
                flush_word(bits, uw, nrows, ws);
                ws.wcur = w;
                for i in 0..nrows {
                    ws.wcol[i] = bits[i * uw + w];
                }
                ws.wload = true;
            }
            let bit = 1u64 << sh;
            let Some(pr) = (rank..eligible).find(|&i| ws.wcol[i] & bit != 0) else {
                col += 1;
                continue;
            };
            if pr != rank {
                for x in w + 1..uw {
                    bits.swap(pr * uw + x, rank * uw + x);
                }
                ws.wcol.swap(pr, rank);
                ws.perm.swap(pr, rank);
                ws.blk.swap(pr, rank);
                ws.wmask.swap(pr, rank);
            }
            before[n] = ws.blk[rank];
            ws.blk[rank] = 0;
            ws.wpiv.push((rank, ws.wmask[rank]));
            ws.wmask[rank] = 0;
            // Branch-free: every other row XORs the pivot row's current word
            // under a mask; the words to its right are deferred to flush_word.
            let pw = ws.wcol[rank];
            let blkbit = 1u32 << n;
            let wbit = 1u64 << (ws.wpiv.len() - 1);
            // The pivot row would XOR itself to zero: skip it by restoring after.
            let (pm, pb) = (ws.wmask[rank], ws.blk[rank]);
            for ((x, b), m) in ws.wcol[..nrows].iter_mut().zip(&mut ws.blk[..nrows]).zip(&mut ws.wmask[..nrows]) {
                let mask = 0u64.wrapping_sub((*x >> sh) & 1);
                *x ^= pw & mask;
                *b ^= blkbit & mask as u32;
                *m ^= wbit & mask;
            }
            ws.wcol[rank] = pw;
            ws.wmask[rank] = pm;
            ws.blk[rank] = pb;
            pivots.push((col as u32, rank as u32));
            pphys[n] = ws.perm[rank] as usize;
            n += 1;
            rank += 1;
            col += 1;
        }
        if n == 0 {
            flush_word(bits, uw, nrows, ws);
            self.done = true;
            return true;
        }
        // P_t = (row at block start) ^ sum of earlier P's absorbed before pivoting.
        for t in 0..n {
            let mut m = before[t];
            if m == 0 {
                continue;
            }
            let at = tape.begin(true, base + pphys[t] as u32);
            while m != 0 {
                let s = m.trailing_zeros() as usize;
                m &= m - 1;
                tape.push_src(base + pphys[s] as u32);
            }
            tape.end_srcs(at);
        }
        // Tables: tab[g][v] = XOR of P_{4g+i} for bits i of v.
        let ngroups = n.div_ceil(4);
        for g in 0..ngroups {
            let tb = tab + (g * 16) as u32;
            for v in 1..16usize {
                let low = v.trailing_zeros() as usize;
                if 4 * g + low >= n {
                    continue;
                }
                let rest_v = v & (v - 1);
                let p = base + pphys[4 * g + low] as u32;
                if rest_v == 0 {
                    tape.set(tb + v as u32, &[p]);
                } else if (rest_v.ilog2() as usize) + 4 * g < n {
                    tape.set(tb + v as u32, &[tb + rest_v as u32, p]);
                }
            }
        }
        // Apply the deferred masks.
        for i in 0..nrows {
            let m = ws.blk[i];
            if m == 0 {
                continue;
            }
            ws.blk[i] = 0;
            let at = tape.begin(true, base + ws.perm[i]);
            for g in 0..ngroups {
                let v = (m >> (4 * g)) & 15;
                if v != 0 {
                    tape.push_src(tab + g as u32 * 16 + v);
                }
            }
            tape.end_srcs(at);
        }
        self.rank = rank;
        self.col = col;
        false
    }
}

/// Eliminates over `nrows` rows of `uw` words (`bits`) and records the data
/// work on their blocks (physical row `i` is tape slot `base + i`; the
/// combination tables use `GROUPS * 16` slots from `tab`). Only rows `< eligible` may become
/// pivots; the others (heavy rows) are just reduced. Appends `(column,
/// logical row)` for each pivot. Afterwards logical row `i` has its bits at
/// `bits[i]` and its data at physical row `ws.perm[i]`.
#[allow(clippy::too_many_arguments)]
pub fn eliminate(
    bits: &mut [u64],
    uw: usize,
    u: usize,
    nrows: usize,
    eligible: usize,
    tape: &mut Tape,
    base: u32,
    ws: &mut GjWs,
    pivots: &mut Vec<(u32, u32)>,
) {
    let mut run = GjRun::start(nrows, tape, ws);
    while !run.block(bits, uw, u, nrows, eligible, tape, base, ws, pivots) {}
}
