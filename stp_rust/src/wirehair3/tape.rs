//! The data half of a solve: a tape of block operations recorded by the
//! matrix-only plan ([`super::solver::plan`]) and replayed per 64-byte strip.
//!
//! Every value the solve touches is a *slot* of one 64-byte strip: slots
//! `0..n` are the intermediate blocks `D`, the rest are scratch (pass-1
//! buckets, Gauss-Jordan right-hand sides and tables, pencil vectors). A slot
//! id with [`SRC`] set names input row `id & !SRC` instead. Strips are
//! independent, so a caller can run disjoint strip ranges on different
//! threads, or a few strips per call for a time-budgeted setup.

use super::kernels::KernelTable;
use super::solver::RowSource;

/// One 64-byte strip of a block, as little-endian `u64` lanes.
pub type Blk = [u64; 8];

/// Bytes per strip.
pub const STRIP: usize = 64;

/// Source ids with this bit set are staged input rows (`SRC | p`, see [`Tape::row_order`]).
pub const SRC: u32 = 1 << 31;

const OP_SET: u32 = 0;
const OP_ACC: u32 = 1;
const OP_MULX_XOR: u32 = 2;
const OP_XTIME_XOR: u32 = 3;
const OP_MUL: u32 = 4;
/// Rows ahead that staging prefetches.
const PF_ROWS: usize = 32;

/// A recorded sequence of strip operations.
#[derive(Default, Clone, PartialEq)]
pub struct Tape {
    ops: Vec<u32>,
    consts: Vec<u64>,
    /// Slots per strip.
    pub nslots: usize,
    /// Number of input rows the tape reads.
    pub nrows: usize,
    /// Slots `0..ndata` are the intermediate blocks `D` (the output); slots
    /// from `ndata` on are scratch.
    pub ndata: usize,
    /// Input row read at stage position `p` (source `SRC | p`). Rows are
    /// staged in the order the tape first reads them.
    pub row_order: Vec<u32>,
    /// Phase boundaries (op-word positions), for profiling.
    pub marks: Vec<usize>,
    /// Output slots of a plan made for selected outputs
    /// ([`super::solver::PlanJob::with_outputs`]): `nout` slots from `out0`.
    pub out0: u32,
    pub nout: usize,
    /// Op words before pass 2 (the final values of the peeled columns), when the
    /// plan recorded one: up to there slot `c` of a peeled column holds its pass-1
    /// value and the inactive columns are final ([`super::solver::DirectForm`]).
    pub p2_start: usize,
}

impl Tape {
    /// Timing experiment (bench only): op statistics, and optionally the ops stably
    /// sorted by source count (the result of running such a tape is meaningless).
    #[cfg(test)]
    pub fn exp_sort_by_count(&mut self, sort: bool) -> String {
        let mut spans = Vec::new();
        let mut pos = 0;
        let mut hist = [0usize; 12];
        let mut changes = 0;
        let mut last = usize::MAX;
        while pos < self.ops.len() {
            let n = (self.ops[pos] >> 4) as usize;
            hist[n.min(11)] += 1;
            changes += (n != last) as usize;
            last = n;
            spans.push((self.ops[pos] & 15, n, pos));
            pos += 2 + n;
        }
        let mut out = format!("{} ops, {} count changes, hist by srcs {:?}", spans.len(), changes, hist);
        // Distance (in ops) from each slot source to the op that last wrote it, per segment.
        let mut wrote = vec![usize::MAX; self.nslots];
        let mut cuts = vec![0usize];
        cuts.extend(self.marks.iter().copied());
        cuts.push(self.ops.len());
        let mut seg = 0;
        let mut dh = vec![[0usize; 16]; cuts.len()];
        let mut stage = vec![0usize; cuts.len()];
        for (j, &(op, n, pos)) in spans.iter().enumerate() {
            while pos >= cuts[seg + 1] {
                seg += 1;
            }
            if op != OP_MUL {
                for &sl in &self.ops[pos + 2..pos + 2 + n] {
                    if sl & SRC != 0 {
                        stage[seg] += 1;
                    } else if wrote[sl as usize] != usize::MAX {
                        let dist = j - wrote[sl as usize];
                        dh[seg][(usize::BITS - dist.leading_zeros()).min(15) as usize] += 1;
                    } else {
                        dh[seg][0] += 1;
                    }
                }
            }
            let dst = self.ops[pos + 1];
            if dst & SRC == 0 {
                wrote[dst as usize] = j;
            }
        }
        for sg in 0..cuts.len() - 1 {
            out += &format!("\n    seg {sg}: stage srcs {}, slot srcs by log2(op distance) {:?}", stage[sg], dh[sg]);
        }
        if sort {
            spans.sort_by_key(|x| (x.0, x.1));
            let mut ops = Vec::with_capacity(self.ops.len());
            for (_, n, pos) in spans {
                ops.extend_from_slice(&self.ops[pos..pos + 2 + n]);
            }
            self.ops = ops;
            self.marks.clear();
        }
        out
    }

    pub fn clear(&mut self, nslots: usize) {
        self.ops.clear();
        self.consts.clear();
        self.nslots = nslots;
        self.ndata = nslots;
        self.nrows = 0;
        self.row_order.clear();
        self.out0 = 0;
        self.nout = 0;
        self.p2_start = 0;
    }

    /// Starts this tape as `src` without its pass 2: slots and constants now, the
    /// op words through [`Self::copy_ops`]. Rows ([`Self::row_order`]) are the caller's.
    pub fn begin_copy(&mut self, src: &Tape, extra_words: usize) {
        self.clear(src.nslots);
        self.ndata = src.ndata;
        self.marks.clear();
        self.consts.extend_from_slice(&src.consts);
        self.ops.reserve(src.p2_start + extra_words);
    }

    /// Copies the next op words of `src`, up to position `to`.
    pub fn copy_ops(&mut self, src: &Tape, to: usize) {
        let from = self.ops.len();
        self.ops.extend_from_slice(&src.ops[from..to]);
    }

    /// Reserves `count` scratch slots; returns the first.
    pub fn alloc(&mut self, count: usize) -> u32 {
        let b = self.nslots;
        self.nslots += count;
        b as u32
    }

    /// Reserves room for `words` more op words.
    pub fn reserve(&mut self, words: usize) {
        self.ops.reserve(words);
    }

    /// Words of recorded ops (for budgeting).
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    #[inline]
    fn head(&mut self, op: u32, dst: u32, n: usize) {
        debug_assert!(n < 1 << 27);
        self.ops.push(op | (n as u32) << 4);
        self.ops.push(dst);
    }

    /// `dst = XOR of srcs` (zero when empty). `dst` must not be in `srcs`.
    pub fn set(&mut self, dst: u32, srcs: &[u32]) {
        self.head(OP_SET, dst, srcs.len());
        self.ops.extend_from_slice(srcs);
    }

    /// `dst ^= XOR of srcs`.
    pub fn acc(&mut self, dst: u32, srcs: &[u32]) {
        if srcs.is_empty() {
            return;
        }
        self.head(OP_ACC, dst, srcs.len());
        self.ops.extend_from_slice(srcs);
    }

    /// Starts a `set`/`acc` whose sources follow through [`Self::push_src`];
    /// returns the position to pass to [`Self::end_srcs`].
    pub fn begin(&mut self, accumulate: bool, dst: u32) -> usize {
        let at = self.ops.len();
        self.head(if accumulate { OP_ACC } else { OP_SET }, dst, 0);
        at
    }

    #[inline]
    pub fn push_src(&mut self, s: u32) {
        self.ops.push(s);
    }

    pub fn end_srcs(&mut self, at: usize) {
        let n = self.ops.len() - at - 2;
        if n == 0 && self.ops[at] & 15 == OP_ACC {
            self.ops.truncate(at);
            return;
        }
        self.ops[at] = (self.ops[at] & 15) | (n as u32) << 4;
    }

    /// `dst = first ^ XOR of the cols kept by `keep`` (branch-free filter).
    pub fn set_filtered(&mut self, dst: u32, first: Option<u32>, cols: &[u32], keep: impl Fn(u32) -> bool) {
        let at = self.ops.len();
        self.ops.push(OP_SET);
        self.ops.push(dst);
        if let Some(f) = first {
            self.ops.push(f);
        }
        let k0 = self.ops.len();
        self.ops.resize(k0 + cols.len(), 0);
        let buf = &mut self.ops[k0..];
        let mut k = 0;
        for &c in cols {
            buf[k] = c;
            k += keep(c) as usize;
        }
        self.ops.truncate(k0 + k);
        let n = self.ops.len() - at - 2;
        self.ops[at] = OP_SET | (n as u32) << 4;
    }

    /// [`Self::set_filtered`] into this tape (`keep`) and, at once, the same
    /// op with filter `keep2` appended to `other` (raw op words, for
    /// [`Self::append_raw`] later).
    pub fn set_filtered_dual(&mut self, other: &mut Vec<u32>, dst: u32, first: Option<u32>, cols: &[u32], keep: impl Fn(u32) -> bool, keep2: impl Fn(u32) -> bool) {
        let at = self.ops.len();
        let at2 = other.len();
        let h = 2 + first.is_some() as usize;
        self.ops.resize(at + h + cols.len(), 0);
        other.resize(at2 + h + cols.len(), 0);
        let buf = &mut self.ops[at + h..];
        let buf2 = &mut other[at2 + h..];
        let (mut k, mut k2) = (0, 0);
        for &c in cols {
            buf[k] = c;
            buf2[k2] = c;
            k += keep(c) as usize;
            k2 += keep2(c) as usize;
        }
        self.ops.truncate(at + h + k);
        other.truncate(at2 + h + k2);
        self.ops[at] = OP_SET | ((h - 2 + k) as u32) << 4;
        self.ops[at + 1] = dst;
        other[at2] = OP_SET | ((h - 2 + k2) as u32) << 4;
        other[at2 + 1] = dst;
        if let Some(f) = first {
            self.ops[at + 2] = f;
            other[at2 + 2] = f;
        }
    }

    /// Appends op words recorded elsewhere (see [`Self::set_filtered_dual`]).
    pub fn append_raw(&mut self, words: &[u32]) {
        self.ops.extend_from_slice(words);
    }

    /// `dst ^= x * src` (each 8-byte lane in GF(2^64)).
    pub fn mulx_xor(&mut self, dst: u32, src: u32) {
        self.head(OP_MULX_XOR, dst, 1);
        self.ops.push(src);
    }

    /// `dst = x * dst ^ src`.
    pub fn xtime_xor(&mut self, dst: u32, src: u32) {
        self.head(OP_XTIME_XOR, dst, 1);
        self.ops.push(src);
    }

    /// `dst *= c`.
    pub fn mul(&mut self, dst: u32, c: u64) {
        self.head(OP_MUL, dst, 1);
        self.ops.push(self.consts.len() as u32);
        self.consts.push(c);
    }

    /// Op boundary for resumable execution: the op-word position after
    /// running about `cost` units of work from `pos` (a unit is one source
    /// block; a loaded row counts 3).
    pub fn advance(&self, mut pos: usize, cost: usize) -> usize {
        let mut spent = 0;
        while pos < self.ops.len() && spent < cost {
            let w = self.ops[pos];
            let n = (w >> 4) as usize;
            spent += match w & 15 {
                OP_MUL => 16,
                _ => n + 1,
            };
            pos += 2 + n;
        }
        pos
    }
}

#[inline(always)]
fn ld_row(row: &[u8], off: usize) -> Blk {
    let b = &row[off..off + STRIP];
    let mut x = [0u64; 8];
    for (l, v) in x.iter_mut().enumerate() {
        *v = u64::from_le_bytes(b[l * 8..l * 8 + 8].try_into().unwrap());
    }
    x
}

/// Block storage of one group run: staged input rows, `D` slots and scratch slots.
struct Bufs<'a> {
    stage: &'a [Blk],
    d: &'a mut [Blk],
    x: &'a mut [Blk],
    n: usize,
}

impl Bufs<'_> {
    #[inline(always)]
    fn load<const G: usize>(&self, s: u32) -> [Blk; G] {
        let (buf, b) = if s & SRC != 0 {
            (self.stage, (s & !SRC) as usize * G)
        } else if (s as usize) < self.n {
            (&*self.d, s as usize * G)
        } else {
            (&*self.x, (s as usize - self.n) * G)
        };
        core::array::from_fn(|j| buf[b + j])
    }

    #[inline(always)]
    fn slot<const G: usize>(&mut self, s: usize) -> &mut [Blk] {
        if s < self.n { &mut self.d[s * G..s * G + G] } else { &mut self.x[(s - self.n) * G..(s - self.n) * G + G] }
    }
}

#[inline(always)]
fn xor_blk(a: &mut Blk, b: &Blk) {
    for l in 0..8 {
        a[l] ^= b[l];
    }
}

fn to_bytes(b: &Blk) -> [u8; 64] {
    let mut o = [0u8; 64];
    for l in 0..8 {
        o[l * 8..l * 8 + 8].copy_from_slice(&b[l].to_le_bytes());
    }
    o
}

fn from_bytes(o: &[u8; 64]) -> Blk {
    ld_row(o, 0)
}

/// Runs tape words `[from, to)` for `G` adjacent strips over `bufs`.
fn exec<const G: usize>(t: &Tape, k: &KernelTable, bufs: &mut Bufs<'_>, from: usize, to: usize) {
    let ops = &t.ops[..to];
    let mut pos = from;
    while pos < to {
        let w = ops[pos];
        let n = (w >> 4) as usize;
        let dst = ops[pos + 1] as usize;
        let srcs = &ops[pos + 2..pos + 2 + n];
        pos += 2 + n;
        match w & 15 {
            OP_SET | OP_ACC => {
                let mut a: [Blk; G] = if w & 15 == OP_ACC { bufs.load(dst as u32) } else { [[0u64; 8]; G] };
                for &s in srcs {
                    let b: [Blk; G] = bufs.load(s);
                    for j in 0..G {
                        xor_blk(&mut a[j], &b[j]);
                    }
                }
                bufs.slot::<G>(dst).copy_from_slice(&a);
            }
            OP_MULX_XOR => {
                let b: [Blk; G] = bufs.load(srcs[0]);
                let a = bufs.slot::<G>(dst);
                for j in 0..G {
                    for l in 0..8 {
                        a[j][l] ^= super::kernels::gf64_mul_x(b[j][l]);
                    }
                }
            }
            OP_XTIME_XOR => {
                let b: [Blk; G] = bufs.load(srcs[0]);
                let a = bufs.slot::<G>(dst);
                for j in 0..G {
                    for l in 0..8 {
                        a[j][l] = super::kernels::gf64_mul_x(a[j][l]) ^ b[j][l];
                    }
                }
            }
            _ => {
                let c = t.consts[srcs[0] as usize];
                let a = bufs.slot::<G>(dst);
                for j in 0..G {
                    let mut by = to_bytes(&a[j]);
                    (k.mul_in_place)(&mut by, c);
                    a[j] = from_bytes(&by);
                }
            }
        }
    }
}

/// Strips executed together (one tape pass per group) for large systems.
/// Each slot of a group is [`Layout::group`] consecutive blocks, so every
/// source fetch is that many 64-byte blocks, contiguous.
pub const GROUP: usize = 2;
/// Group size for systems of at most [`GROUP_WIDE_SLOTS`] slots, whose
/// working set stays in cache with wider groups.
pub const GROUP_WIDE: usize = 4;
/// See [`GROUP_WIDE`].
pub const GROUP_WIDE_SLOTS: usize = 40000;
/// The largest group size.
pub const GROUP_MAX: usize = 4;
const _: () = assert!(GROUP >= 1 && GROUP <= GROUP_MAX && GROUP_WIDE >= 1 && GROUP_WIDE <= GROUP_MAX);

/// XOR of columns `cols` (`SENTINEL16` entries skipped) of group chunk `d`
/// (`gs` blocks per column) into the first `gs` blocks of `out`.
pub fn sum_cols(d: &[Blk], gs: usize, cols: &[super::prf::Col], out: &mut [Blk; GROUP_MAX]) {
    #[inline(always)]
    fn go<const G: usize>(d: &[Blk], cols: &[super::prf::Col], out: &mut [Blk; GROUP_MAX]) {
        let mut a = [[0u64; 8]; G];
        for &c in cols {
            if c != super::prf::SENTINEL {
                let b: &[Blk; G] = d[c as usize * G..][..G].try_into().expect("group");
                for j in 0..G {
                    for l in 0..8 {
                        a[j][l] ^= b[j][l];
                    }
                }
            }
        }
        out[..G].copy_from_slice(&a);
    }
    match gs {
        1 => go::<1>(d, cols, out),
        2 => go::<2>(d, cols, out),
        3 => go::<3>(d, cols, out),
        4 => go::<4>(d, cols, out),
        _ => unreachable!("GROUP <= 4"),
    }
}

/// Writes `blks` as bytes to `out`, which may end inside a block.
pub fn put_blocks(out: &mut [u8], blks: &[Blk]) {
    let full = out.len() / STRIP;
    for (o, b) in out.chunks_exact_mut(STRIP).zip(blks) {
        for l in 0..8 {
            o[l * 8..l * 8 + 8].copy_from_slice(&b[l].to_le_bytes());
        }
    }
    let rem = out.len() - full * STRIP;
    if rem != 0 {
        let by = to_bytes(&blks[full]);
        out[full * STRIP..].copy_from_slice(&by[..rem]);
    }
}

/// Layout of a strip-major buffer for a block of `strips` strips: groups of
/// [`Layout::group`] strips (the last may be smaller), each `nslots` slots of
/// `group size` blocks.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub nslots: usize,
    pub strips: usize,
}

impl Layout {
    /// Strips per group (the last group may have fewer).
    #[inline]
    pub fn group(&self) -> usize {
        if self.nslots <= GROUP_WIDE_SLOTS { GROUP_WIDE } else { GROUP }
    }
    pub fn groups(&self) -> usize {
        self.strips.div_ceil(self.group())
    }
    /// Strips in group `g`.
    pub fn group_strips(&self, g: usize) -> usize {
        let gr = self.group();
        gr.min(self.strips - g * gr)
    }
    /// First block of group `g`.
    pub fn group_start(&self, g: usize) -> usize {
        g * self.group() * self.nslots
    }
    pub fn len(&self) -> usize {
        self.strips * self.nslots
    }
    pub fn is_empty(&self) -> bool {
        self.strips == 0
    }
    /// Block index of (`slot`, `strip`).
    #[inline]
    pub fn at(&self, slot: usize, strip: usize) -> usize {
        let gr = self.group();
        let g = strip / gr;
        self.group_start(g) + slot * self.group_strips(g) + strip % gr
    }
}

/// Blocks of group `g`'s stage buffer (staged input rows).
pub fn stage_len(t: &Tape, lay: &Layout, g: usize) -> usize {
    t.row_order.len() * lay.group_strips(g)
}

/// Blocks of group `g`'s scratch slots (slots `ndata..nslots`).
pub fn extra_len(t: &Tape, lay: &Layout, g: usize) -> usize {
    (t.nslots - t.ndata) * lay.group_strips(g)
}

/// Stages input rows for group `g`: stage positions `[from, to)` (see
/// [`Tape::row_order`]) into `stage` (`stage_len` blocks). Rows are read in
/// the order the tape uses them, prefetched a few rows ahead; the stage is
/// written sequentially.
pub fn stage_rows<R: RowSource + ?Sized>(t: &Tape, rows: &R, lay: &Layout, g: usize, stage: &mut [Blk], from: usize, to: usize) {
    let gs = lay.group_strips(g);
    let off = g * lay.group() * STRIP;
    let order = &t.row_order;
    for p in from..to {
        if let Some(&r) = order.get(p + PF_ROWS) {
            let pr = rows.row(r as usize);
            super::kernels::prefetch(pr.as_ptr().wrapping_add(off));
            if gs > 1 {
                super::kernels::prefetch(pr.as_ptr().wrapping_add(off + gs * STRIP - 1));
            }
        }
        let row = rows.row(order[p] as usize);
        for j in 0..gs {
            stage[p * gs + j] = ld_row(row, off + j * STRIP);
        }
    }
}

/// Runs tape words `[from, to)` on group `g`: `stage` holds the staged rows
/// ([`stage_rows`]), `d` the group's `D` blocks (its chunk of a [`Strips`]),
/// `x` its scratch slots ([`extra_len`] blocks).
#[allow(clippy::too_many_arguments)]
pub fn exec_group(t: &Tape, k: &KernelTable, lay: &Layout, g: usize, stage: &[Blk], d: &mut [Blk], x: &mut [Blk], from: usize, to: usize) {
    let n = t.ndata;
    let mut bufs = Bufs { stage, d, x, n };
    match lay.group_strips(g) {
        1 => exec::<1>(t, k, &mut bufs, from, to),
        2 => exec::<2>(t, k, &mut bufs, from, to),
        3 => exec::<3>(t, k, &mut bufs, from, to),
        4 => exec::<4>(t, k, &mut bufs, from, to),
        _ => unreachable!("GROUP <= 4"),
    }
}

/// Intermediate blocks `D` in strip-major groups ([`Layout`] with
/// `nslots = N`): the output of a solve on data.
#[derive(Clone, Default)]
pub struct Strips {
    pub lay: Option<Layout>,
    pub blocks: Vec<Blk>,
}

impl Strips {
    /// Sizes the storage for `n` blocks of `strips` strips.
    pub fn reset(&mut self, n: usize, strips: usize) {
        let lay = Layout { nslots: n, strips };
        self.lay = Some(lay);
        if self.blocks.capacity() < lay.len() {
            // Fresh zeroed allocation: the OS supplies zero pages lazily, so the
            // pages are touched once (by the solve), not also by a memset here.
            self.blocks = vec![[0u64; 8]; lay.len()];
        } else {
            self.blocks.resize(lay.len(), [0u64; 8]);
        }
    }

    /// The disjoint per-group chunks of the storage, group 0 first.
    pub fn group_chunks(&mut self) -> Vec<&mut [Blk]> {
        let lay = self.lay.expect("sized");
        let mut out = Vec::with_capacity(lay.groups());
        let mut rest = &mut self.blocks[..];
        for g in 0..lay.groups() {
            let (a, b) = rest.split_at_mut(lay.group_strips(g) * lay.nslots);
            out.push(a);
            rest = b;
        }
        out
    }

    /// `out` (whole strips) = XOR of blocks `cols`.
    pub fn xor_cols(&self, cols: &[super::prf::Col], out: &mut [u8]) {
        let lay = self.lay.expect("sized");
        for st in 0..lay.strips {
            let mut a = self.blocks[lay.at(cols[0] as usize, st)];
            for &c in &cols[1..] {
                xor_blk(&mut a, &self.blocks[lay.at(c as usize, st)]);
            }
            let o = &mut out[st * STRIP..(st + 1) * STRIP];
            for l in 0..8 {
                o[l * 8..l * 8 + 8].copy_from_slice(&a[l].to_le_bytes());
            }
        }
    }
}

/// Runs the whole tape for group `g` into `out`, that group's chunk of a
/// [`Strips`] with `nslots = t.ndata` (see [`Strips::group_chunks`]);
/// `scratch` (resized as needed) holds the staged rows and scratch slots.
pub fn run_group<R: RowSource + ?Sized>(t: &Tape, k: &KernelTable, rows: &R, strips: usize, g: usize, scratch: &mut Vec<Blk>, out: &mut [Blk]) {
    let lay = Layout { nslots: t.ndata, strips };
    let (sl, xl) = (stage_len(t, &lay, g), extra_len(t, &lay, g));
    if scratch.capacity() < sl + xl {
        *scratch = vec![[0u64; 8]; sl + xl];
    } else if scratch.len() < sl + xl {
        scratch.resize(sl + xl, [0u64; 8]);
    }
    let (stage, x) = scratch.split_at_mut(sl);
    stage_rows(t, rows, &lay, g, stage, 0, t.row_order.len());
    exec_group(t, k, &lay, g, stage, out, &mut x[..xl], 0, t.len());
}
