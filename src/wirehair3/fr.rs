//! "Four Russians" binary matrix application to block data. Inputs are taken
//! in groups of 4; each group gets a 16-entry table of its combinations, and
//! each output gathers one table entry per group with a multi-source XOR, so
//! an output with `n` groups costs `n` loads and one store per strip.

use super::kernels::KernelTable;

/// Groups whose tables are held at once.
const BATCH_GROUPS: usize = 6;

/// Scratch for [`apply`]: `BATCH_GROUPS * 16` blocks.
#[derive(Default)]
pub struct Fr4 {
    tab: Vec<u8>,
}


/// For each output row `r` (`< 128`), sets `outs[r]` to the XOR of the inputs
/// `i` whose `masks[i]` has bit `r`. Outputs with no input are zeroed when
/// they are in `zero_mask` and left alone otherwise.
pub fn apply(k: &KernelTable, sb: usize, outs: &mut [u8], ins: &[&[u8]], masks: &[u128], zero_mask: u128, fr: &mut Fr4) {
    debug_assert_eq!(ins.len(), masks.len());
    let mut touched = 0u128;
    let per_batch = 4 * BATCH_GROUPS;
    if fr.tab.len() < BATCH_GROUPS * 16 * sb {
        fr.tab.resize(BATCH_GROUPS * 16 * sb, 0);
    }
    let mut b0 = 0;
    while b0 < ins.len() {
        let b1 = (b0 + per_batch).min(ins.len());
        let ngroups = (b1 - b0).div_ceil(4);
        let mut any = 0u128;
        // Nibbles: nib[gi][r] = which inputs of group gi feed output r.
        let mut nib = [[0u8; 128]; BATCH_GROUPS];
        // Build the needed table entries of each group.
        for gi in 0..ngroups {
            let g0 = b0 + 4 * gi;
            let g1 = (g0 + 4).min(b1);
            let mut gany = 0u128;
            for (i, &m) in masks[g0..g1].iter().enumerate() {
                gany |= m;
                let mut rows = m;
                while rows != 0 {
                    let r = rows.trailing_zeros() as usize;
                    rows &= rows - 1;
                    nib[gi][r] |= 1 << i;
                }
            }
            any |= gany;
            let mut need = 0u32;
            let mut rows = gany;
            while rows != 0 {
                let r = rows.trailing_zeros() as usize;
                rows &= rows - 1;
                need |= 1 << nib[gi][r];
            }
            for v in (3..16usize).rev() {
                if need & (1 << v) != 0 && (v & (v - 1)) != 0 {
                    need |= 1 << (v & (v - 1));
                }
            }
            let tab = &mut fr.tab[gi * 16 * sb..(gi + 1) * 16 * sb];
            for v in 3..16usize {
                if need & (1 << v) == 0 || (v & (v - 1)) == 0 {
                    continue;
                }
                let base = v & (v - 1);
                let low = v.trailing_zeros() as usize;
                let (lo, hi) = tab.split_at_mut(v * sb);
                let dst = &mut hi[..sb];
                if base & (base - 1) == 0 {
                    (k.xor_many)(dst, &[ins[g0 + base.trailing_zeros() as usize], ins[g0 + low]], false);
                } else {
                    (k.xor_many)(dst, &[&lo[base * sb..(base + 1) * sb], ins[g0 + low]], false);
                }
            }
        }
        let mut rows = any;
        while rows != 0 {
            let r = rows.trailing_zeros();
            rows &= rows - 1;
            let mut srcs: [&[u8]; BATCH_GROUPS] = [&[]; BATCH_GROUPS];
            let mut ns = 0;
            for gi in 0..ngroups {
                let g0 = b0 + 4 * gi;
                let v = nib[gi][r as usize] as usize;
                if v == 0 {
                    continue;
                }
                srcs[ns] = if v & (v - 1) == 0 {
                    ins[g0 + v.trailing_zeros() as usize]
                } else {
                    &fr.tab[(gi * 16 + v) * sb..(gi * 16 + v + 1) * sb]
                };
                ns += 1;
            }
            let bit = 1u128 << r;
            let dst = &mut outs[r as usize * sb..(r as usize + 1) * sb];
            (k.xor_many)(dst, &srcs[..ns], touched & bit != 0);
            touched |= bit;
        }
        b0 = b1;
    }
    let mut z = zero_mask & !touched;
    while z != 0 {
        let r = z.trailing_zeros() as usize;
        z &= z - 1;
        outs[r * sb..(r + 1) * sb].fill(0);
    }
}
