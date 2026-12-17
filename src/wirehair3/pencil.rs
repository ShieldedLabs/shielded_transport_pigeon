//! The heavy core: solve `(A + theta B) x = rhs` for binary `h x f` matrices
//! `A`, `B` (`f <= h <= 48`) over GF(2^64), following upstream
//! `docs/math/03-binary-pencil-and-krylov.md`:
//!
//! 1. recursive singular-B deflation over GF(2) (Theorem 3.1),
//! 2. binary left inverse of the full-column-rank `B_core`, giving
//!    `(T + theta I) z = y` with binary `T`,
//! 3. cyclic Krylov companion decomposition of `T`, so each chain needs one
//!    GF(2^64) vector-scalar product and otherwise only XOR and `xtime`.
//!
//! All matrix work is on `u64` bit masks; the block data sees XORs, `xtime`s
//! and one scalar product per chain.

use super::fr;
use super::kernels::{gf64_inv, KernelTable};

/// One deflation step: pivot row `p`, column `q`, null vector `v`, and the
/// off-pivot entries `ua`, `ub` of row `p`.
#[derive(Clone, Copy)]
struct Step {
    p: u8,
    q: u8,
    v: u64,
    ua: u64,
    ub: u64,
}

#[derive(Default)]
pub struct PencilWs {
    fr: fr::Fr4,
    y: Vec<u8>,
    x: Vec<u8>,
}

#[inline]
fn parity(x: u64) -> u64 {
    (x.count_ones() & 1) as u64
}

#[inline]
fn msb(x: u64) -> u32 {
    63 - x.leading_zeros()
}

/// Returns `Err(())` when the pencil has a nontrivial binary null vector
/// (rank deficient). On success writes `f` blocks to `out` (column order).
/// `a`, `b` and `rhs` (`h` rows of `sb` bytes) are consumed as scratch.
#[allow(clippy::too_many_arguments, clippy::result_unit_err)]
pub fn solve(
    k: &KernelTable,
    h: usize,
    f: usize,
    a: &mut [u64],
    b: &mut [u64],
    rhs: &mut [u8],
    sb: usize,
    out: &mut [u8],
    ws: &mut PencilWs,
) -> Result<(), ()> {
    debug_assert!(h <= 64 && f <= 64);
    if f > h {
        return Err(());
    }
    if f == 0 {
        return Ok(());
    }
    let full = |n: usize| if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
    let mut row_act = full(h);
    let mut col_act = full(f);
    let mut steps: [Step; 64] = [Step { p: 0, q: 0, v: 0, ua: 0, ub: 0 }; 64];
    let mut nsteps = 0usize;

    // ---- 1. Singular-B deflation.
    loop {
        if col_act == 0 {
            break;
        }
        // Column vectors of B over active rows; find a dependency.
        let mut colvec = [0u64; 64];
        for r in 0..h {
            if row_act >> r & 1 != 0 {
                colvec[r] = b[r] & col_act;
            }
        }
        super::solver::transpose64(&mut colvec);
        let mut pv = [0u64; 64];
        let mut pc = [0u64; 64];
        let mut kernel = 0u64;
        let mut cols = col_act;
        while cols != 0 {
            let j = cols.trailing_zeros() as usize;
            cols &= cols - 1;
            let mut vec = colvec[j];
            let mut comb = 1u64 << j;
            while vec != 0 {
                let m = msb(vec) as usize;
                if pv[m] == 0 {
                    pv[m] = vec;
                    pc[m] = comb;
                    break;
                }
                vec ^= pv[m];
                comb ^= pc[m];
            }
            if vec == 0 {
                kernel = comb;
                break;
            }
        }
        if kernel == 0 {
            break;
        }
        let v = kernel;
        let mut amask = 0u64;
        let mut rows = row_act;
        while rows != 0 {
            let r = rows.trailing_zeros() as usize;
            rows &= rows - 1;
            amask |= parity(a[r] & v) << r;
        }
        if amask == 0 {
            return Err(());
        }
        let p = amask.trailing_zeros() as usize;
        let q = v.trailing_zeros() as usize;
        let qbit = 1u64 << q;
        let mut rows = row_act;
        while rows != 0 {
            let r = rows.trailing_zeros() as usize;
            rows &= rows - 1;
            a[r] = (a[r] & !qbit) | (((amask >> r) & 1) << q);
            b[r] &= !qbit;
        }
        let mut el = amask & !(1u64 << p);
        while el != 0 {
            let r = el.trailing_zeros() as usize;
            el &= el - 1;
            a[r] ^= a[p];
            b[r] ^= b[p];
            let (dst, src) = two_rows(rhs, r, p, sb);
            (k.xor_into)(dst, src);
        }
        col_act &= !qbit;
        row_act &= !(1u64 << p);
        steps[nsteps] = Step { p: p as u8, q: q as u8, v, ua: a[p] & col_act, ub: b[p] & col_act };
        nsteps += 1;
    }

    // ---- 2. Left inverse of B_core, T = L A_core.
    let mc = col_act.count_ones() as usize;
    let mut core_cols = [0u8; 64];
    {
        let mut c = col_act;
        let mut i = 0;
        while c != 0 {
            core_cols[i] = c.trailing_zeros() as u8;
            c &= c - 1;
            i += 1;
        }
    }
    let mut core_idx = [0u8; 64];
    for i in 0..mc {
        core_idx[core_cols[i] as usize] = i as u8;
    }
    let compress = |m: u64| -> u64 {
        let mut r = 0u64;
        let mut bits = m & col_act;
        while bits != 0 {
            let j = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            r |= 1u64 << core_idx[j];
        }
        r
    };
    let mut lcomb = [0u64; 64]; // per core column index: combination of rows
    if mc > 0 {
        let mut bb = [0u64; 64];
        let mut comb = [0u64; 64];
        let mut rows = row_act;
        while rows != 0 {
            let r = rows.trailing_zeros() as usize;
            rows &= rows - 1;
            bb[r] = b[r] & col_act;
            comb[r] = 1u64 << r;
        }
        let mut unpiv = row_act;
        for i in 0..mc {
            let bit = 1u64 << core_cols[i];
            let mut cand = unpiv;
            let mut pr = usize::MAX;
            while cand != 0 {
                let r = cand.trailing_zeros() as usize;
                cand &= cand - 1;
                if bb[r] & bit != 0 {
                    pr = r;
                    break;
                }
            }
            if pr == usize::MAX {
                return Err(()); // cannot happen: B_core has full column rank
            }
            unpiv &= !(1u64 << pr);
            let (pb, pcomb) = (bb[pr], comb[pr]);
            let sh = core_cols[i] as u32;
            for r in 0..64 {
                let m = (((bb[r] >> sh) & 1) as u64).wrapping_neg() & (((row_act & !(1u64 << pr)) >> r) & 1).wrapping_neg();
                bb[r] ^= pb & m;
                comb[r] ^= pcomb & m;
            }
            lcomb[i] = pr as u64; // temporarily the pivot row
        }
        for i in 0..mc {
            lcomb[i] = comb[lcomb[i] as usize];
        }
    }
    let mut t = [0u64; 64];
    for i in 0..mc {
        let mut acc = 0u64;
        let mut rows = lcomb[i];
        while rows != 0 {
            let r = rows.trailing_zeros() as usize;
            rows &= rows - 1;
            acc ^= a[r];
        }
        t[i] = compress(acc & col_act);
    }

    // ---- 3. Krylov chains of T.
    let tv = |v: u64| -> u64 {
        let mut r = 0u64;
        for i in 0..mc {
            r |= parity(t[i] & v) << i;
        }
        r
    };
    let mut w = [0u64; 64];
    let mut piv_vec = [0u64; 64];
    let mut piv_comb = [0u64; 64];
    let mut chains: [(u8, u8, u64); 64] = [(0, 0, 0); 64];
    let mut nchains = 0usize;
    let sift = |v: u64, piv_vec: &[u64; 64], piv_comb: &[u64; 64]| -> (u64, u64) {
        let mut rem = v;
        let mut cm = 0u64;
        while rem != 0 {
            let m = msb(rem) as usize;
            if piv_vec[m] == 0 {
                break;
            }
            rem ^= piv_vec[m];
            cm ^= piv_comb[m];
        }
        (rem, cm)
    };
    let mut kk = 0usize;
    while kk < mc {
        let seed = (0..mc).find(|&i| piv_vec[i] == 0).unwrap();
        let start = kk;
        let mut v = 1u64 << seed;
        loop {
            let (rem, cm) = sift(v, &piv_vec, &piv_comb);
            if rem != 0 {
                w[kk] = v;
                let m = msb(rem) as usize;
                piv_vec[m] = rem;
                piv_comb[m] = cm ^ (1u64 << kk);
                kk += 1;
                v = tv(v);
            } else {
                chains[nchains] = (start as u8, (kk - start) as u8, cm);
                nchains += 1;
                break;
            }
        }
    }
    // G = W^-1 L: row kk of G is a combination of rhs rows.
    let mut g = [0u64; 64];
    for j in 0..mc {
        let (_, cm) = sift(1u64 << j, &piv_vec, &piv_comb);
        let mut bits = cm;
        while bits != 0 {
            let r = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            g[r] ^= lcomb[j];
        }
    }

    // ---- Data: y' = G rhs.
    ws.y.clear();
    ws.y.resize(mc * sb, 0);
    ws.x.clear();
    ws.x.resize(mc * sb, 0);
    {
        let mut ins: [&[u8]; 64] = [&[]; 64];
        let mut masks = [0u128; 64];
        let mut rm = [0u128; 64];
        for (i, &gi) in g[..mc].iter().enumerate() {
            let mut bits = gi;
            while bits != 0 {
                let r = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                rm[r] |= 1u128 << i;
            }
        }
        let mut n = 0;
        for r in 0..h {
            let m = rm[r];
            if m != 0 {
                ins[n] = &rhs[r * sb..(r + 1) * sb];
                masks[n] = m;
                n += 1;
            }
        }
        fr::apply(k, sb, &mut ws.y, &ins[..n], &masks[..n], full(mc) as u128, &mut ws.fr);
    }
    // Chains in reverse.
    for ci in (0..nchains).rev() {
        let (start, len, cm) = chains[ci];
        let (start, len) = (start as usize, len as usize);
        let self_mask = (cm >> start) & full(len);
        let pinv = gf64_inv((1u64 << len) | self_mask);
        let last = start + len - 1;
        // Horner fold into x[last].
        {
            let y = &ws.y;
            let xl = &mut ws.x[last * sb..(last + 1) * sb];
            xl.copy_from_slice(&y[last * sb..(last + 1) * sb]);
            for j in (start..last).rev() {
                (k.xtime_xor)(xl, &y[j * sb..(j + 1) * sb]);
            }
            (k.mul_in_place)(xl, pinv);
        }
        for j in (start..last).rev() {
            let (lo, hi) = ws.x.split_at_mut((j + 1) * sb);
            let xj = &mut lo[j * sb..];
            xj.copy_from_slice(&ws.y[(j + 1) * sb..(j + 2) * sb]);
            (k.mul_x_xor_into)(xj, &hi[..sb]);
            if (self_mask >> (j + 1 - start)) & 1 != 0 {
                (k.xor_into)(xj, &hi[(last - j - 1) * sb..(last - j) * sb]);
            }
        }
        let mut dep = cm & full(start);
        while dep != 0 {
            let r = dep.trailing_zeros() as usize;
            dep &= dep - 1;
            (k.xor_into)(&mut ws.y[r * sb..(r + 1) * sb], &ws.x[last * sb..(last + 1) * sb]);
        }
    }
    // z = W x, scattered to the core columns.
    {
        let mut ins: [&[u8]; 64] = [&[]; 64];
        let mut masks = [0u128; 64];
        for kk in 0..mc {
            let mut m = 0u128;
            let mut bits = w[kk];
            while bits != 0 {
                let i = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                m |= 1u128 << core_cols[i];
            }
            ins[kk] = &ws.x[kk * sb..(kk + 1) * sb];
            masks[kk] = m;
        }
        fr::apply(k, sb, out, &ins[..mc], &masks[..mc], col_act as u128, &mut ws.fr);
    }
    // ---- Deflation back substitution, newest first.
    for st in steps[..nsteps].iter().rev() {
        let (p, q) = (st.p as usize, st.q as usize);
        let (lo, rest) = out.split_at_mut(q * sb);
        let (wq, hi) = rest.split_at_mut(sb);
        let col = |j: usize| -> &[u8] {
            if j < q { &lo[j * sb..(j + 1) * sb] } else { &hi[(j - q - 1) * sb..(j - q) * sb] }
        };
        wq.fill(0);
        let mut bits = st.ub;
        while bits != 0 {
            let j = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            (k.xor_into)(wq, col(j));
        }
        // wq = theta * (sum ub) ^ rhs[p] ^ sum ua
        if st.ub != 0 {
            (k.xtime_xor)(wq, &rhs[p * sb..(p + 1) * sb]);
        } else {
            wq.copy_from_slice(&rhs[p * sb..(p + 1) * sb]);
        }
        let mut bits = st.ua;
        while bits != 0 {
            let j = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            (k.xor_into)(wq, col(j));
        }
        let mut bits = st.v & !(1u64 << q);
        while bits != 0 {
            let j = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let dst = if j < q { &mut lo[j * sb..(j + 1) * sb] } else { &mut hi[(j - q - 1) * sb..(j - q) * sb] };
            (k.xor_into)(dst, wq);
        }
    }
    Ok(())
}

#[inline]
fn two_rows(buf: &mut [u8], i: usize, j: usize, sb: usize) -> (&mut [u8], &[u8]) {
    if i < j {
        let (lo, hi) = buf.split_at_mut(j * sb);
        (&mut lo[i * sb..(i + 1) * sb], &hi[..sb])
    } else {
        let (lo, hi) = buf.split_at_mut(i * sb);
        (&mut hi[..sb], &lo[j * sb..(j + 1) * sb])
    }
}
