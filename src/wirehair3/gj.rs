//! Blocked Gauss-Jordan elimination over GF(2) with deferred block data.
//!
//! Coefficient bits are eliminated eagerly, pivot by pivot. Block data is
//! deferred: within a block of up to [`BLOCK`] pivots each row only records
//! which block pivots it absorbed (a bit mask). At the end of the block the
//! pivot rows' values at their pivot times `P_t` are formed, and every row
//! applies its mask through 4-bit combination tables and one multi-source
//! XOR (the M4RI idea), instead of one block XOR per elimination.

use super::kernels::KernelTable;

/// Pivots per block: 6 groups of 4.
pub const BLOCK: usize = 24;
const GROUPS: usize = BLOCK / 4;

#[derive(Default)]
pub struct GjWs {
    /// Logical row -> physical data row.
    pub perm: Vec<u32>,
    blk: Vec<u32>,
    tab: Vec<u8>,
}

/// Eliminates over `nrows` rows of `uw` words (`bits`) and their data blocks
/// (`data`, physical rows, `sb` bytes each). Only rows `< eligible` may become
/// pivots; the others (heavy rows) are just reduced. Appends `(column,
/// logical row)` for each pivot. Afterwards logical row `i` has its bits at
/// `bits[i]` and its data at physical row `ws.perm[i]`.
#[allow(clippy::too_many_arguments)]
pub fn eliminate(
    k: &KernelTable,
    bits: &mut [u64],
    uw: usize,
    u: usize,
    nrows: usize,
    eligible: usize,
    data: &mut [u8],
    sb: usize,
    ws: &mut GjWs,
    pivots: &mut Vec<(u32, u32)>,
) {
    ws.perm.clear();
    ws.perm.extend(0..nrows as u32);
    ws.blk.clear();
    ws.blk.resize(nrows, 0);
    if ws.tab.len() < GROUPS * 16 * sb {
        ws.tab.resize(GROUPS * 16 * sb, 0);
    }
    let mut rank = 0usize;
    let mut col = 0usize;
    let mut before = [0u32; BLOCK];
    let mut pphys = [0usize; BLOCK];
    while col < u && rank < eligible {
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
            break;
        }
        // P_t = (row at block start) ^ sum of earlier P's absorbed before pivoting.
        for t in 0..n {
            let mut m = before[t];
            if m == 0 {
                continue;
            }
            let mut srcs: [&[u8]; BLOCK] = [&[]; BLOCK];
            let mut ns = 0;
            let dst_row = pphys[t];
            // Split `data` so the destination is disjoint from the sources.
            let (lo, rest) = data.split_at_mut(dst_row * sb);
            let (dst, hi) = rest.split_at_mut(sb);
            while m != 0 {
                let s = m.trailing_zeros() as usize;
                m &= m - 1;
                let p = pphys[s];
                srcs[ns] = if p < dst_row { &lo[p * sb..(p + 1) * sb] } else { &hi[(p - dst_row - 1) * sb..(p - dst_row) * sb] };
                ns += 1;
            }
            (k.xor_many)(dst, &srcs[..ns], true);
        }
        // Tables: tab[g][v] = XOR of P_{4g+i} for bits i of v.
        let ngroups = n.div_ceil(4);
        for g in 0..ngroups {
            let base = g * 16 * sb;
            for v in 1..16usize {
                let low = v.trailing_zeros() as usize;
                if 4 * g + low >= n {
                    continue;
                }
                let rest_v = v & (v - 1);
                let p = &data[pphys[4 * g + low] * sb..(pphys[4 * g + low] + 1) * sb];
                let (lo, hi) = ws.tab.split_at_mut(base + v * sb);
                let dst = &mut hi[..sb];
                if rest_v == 0 {
                    dst.copy_from_slice(p);
                } else if (rest_v.ilog2() as usize) + 4 * g < n {
                    (k.xor_many)(dst, &[&lo[base + rest_v * sb..base + (rest_v + 1) * sb], p], false);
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
            let mut srcs: [&[u8]; GROUPS] = [&[]; GROUPS];
            let mut ns = 0;
            for g in 0..ngroups {
                let v = ((m >> (4 * g)) & 15) as usize;
                if v != 0 {
                    srcs[ns] = &ws.tab[(g * 16 + v) * sb..(g * 16 + v + 1) * sb];
                    ns += 1;
                }
            }
            let p = ws.perm[i] as usize;
            (k.xor_many)(&mut data[p * sb..(p + 1) * sb], &srcs[..ns], true);
        }
    }
}
