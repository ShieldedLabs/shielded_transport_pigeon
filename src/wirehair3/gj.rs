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
            let (w, bit) = (col / 64, 1u64 << (col % 64));
            let Some(pr) = (rank..eligible).find(|&i| bits[i * uw + w] & bit != 0) else {
                col += 1;
                continue;
            };
            if pr != rank {
                for x in w..uw {
                    bits.swap(pr * uw + x, rank * uw + x);
                }
                ws.perm.swap(pr, rank);
                ws.blk.swap(pr, rank);
            }
            before[n] = ws.blk[rank];
            ws.blk[rank] = 0;
            let (head, tail) = bits.split_at_mut(rank * uw);
            let (prow, rest) = tail.split_at_mut(uw);
            let prow = &prow[w..];
            for i in 0..rank {
                let row = &mut head[i * uw + w..(i + 1) * uw];
                if row[0] & bit != 0 {
                    for (x, y) in row.iter_mut().zip(prow) {
                        *x ^= *y;
                    }
                    ws.blk[i] ^= 1 << n;
                }
            }
            for i in rank + 1..nrows {
                let o = (i - rank - 1) * uw;
                let row = &mut rest[o + w..o + uw];
                if row[0] & bit != 0 {
                    for (x, y) in row.iter_mut().zip(prow) {
                        *x ^= *y;
                    }
                    ws.blk[i] ^= 1 << n;
                }
            }
            pivots.push((col as u32, rank as u32));
            pphys[n] = ws.perm[rank] as usize;
            n += 1;
            rank += 1;
            col += 1;
        }
        if n == 0 {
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
