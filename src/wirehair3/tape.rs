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

/// Slot ids with this bit set are input rows.
pub const SRC: u32 = 1 << 31;

const OP_SET: u32 = 0;
const OP_ACC: u32 = 1;
const OP_MULX_XOR: u32 = 2;
const OP_XTIME_XOR: u32 = 3;
const OP_MUL: u32 = 4;
const OP_LOAD: u32 = 5;
const OP_SETF: u32 = 6;
/// Rows per load op.
pub const LOAD_CHUNK: usize = 256;

/// A recorded sequence of strip operations.
#[derive(Default, Clone, PartialEq)]
pub struct Tape {
    ops: Vec<u32>,
    consts: Vec<u64>,
    /// Slots per strip.
    pub nslots: usize,
    /// Number of input rows the tape reads.
    pub nrows: usize,
    /// Phase boundaries (op-word positions), for profiling.
    pub marks: Vec<usize>,
}

impl Tape {
    pub fn clear(&mut self, nslots: usize) {
        self.ops.clear();
        self.consts.clear();
        self.nslots = nslots;
        self.nrows = 0;
    }

    /// Reserves `count` scratch slots; returns the first.
    pub fn alloc(&mut self, count: usize) -> u32 {
        let b = self.nslots;
        self.nslots += count;
        b as u32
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

    /// Turns the `set` begun at `at` into one that also XORs the result into
    /// the three slots `fan` (pass-1 tag buckets).
    pub fn end_srcs_fan(&mut self, at: usize, fan: [u32; 3]) {
        let n = self.ops.len() - at - 2;
        self.ops[at] = OP_SETF | (n as u32) << 4;
        self.ops.extend_from_slice(&fan);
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

    /// Copies input rows `0..n` to slots `dst..dst + n` (row order, so the
    /// strided reads of the inputs are sequential).
    /// Recorded in chunks of [`LOAD_CHUNK`] rows so one op stays small.
    pub fn load_rows(&mut self, dst: u32, n: usize) {
        let mut r = 0;
        while r < n {
            let c = LOAD_CHUNK.min(n - r);
            self.head(OP_LOAD, dst + r as u32, 2);
            self.ops.push(r as u32);
            self.ops.push(c as u32);
            r += c;
        }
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
                OP_LOAD => 3 * self.ops[pos + 3] as usize,
                OP_SETF => n + 5,
                OP_MUL => 16,
                _ => n + 1,
            };
            pos += 2 + n + if w & 15 == OP_SETF { 3 } else { 0 };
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

#[inline(always)]
fn load<const G: usize, R: RowSource + ?Sized>(buf: &[Blk], rows: &R, off: usize, s: u32) -> [Blk; G] {
    if s & SRC == 0 {
        let b = s as usize * G;
        core::array::from_fn(|j| buf[b + j])
    } else {
        let row = rows.row((s & !SRC) as usize);
        core::array::from_fn(|j| ld_row(row, off + j * STRIP))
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

/// Runs tape words `[from, to)` for `G` adjacent strips starting at `strip`
/// (input bytes `strip * 64 ..`) over `buf`: `tape.nslots` slots, each the
/// `G` strips of one block (`buf[slot * G + j]` is strip `strip + j`).
pub fn exec<const G: usize, R: RowSource + ?Sized>(t: &Tape, k: &KernelTable, rows: &R, strip: usize, buf: &mut [Blk], from: usize, to: usize) {
    debug_assert!(buf.len() >= t.nslots * G);
    let off = strip * STRIP;
    let ops = &t.ops[..to];
    let mut pos = from;
    while pos < to {
        let w = ops[pos];
        let n = (w >> 4) as usize;
        let dst = ops[pos + 1] as usize;
        let srcs = &ops[pos + 2..pos + 2 + n];
        pos += 2 + n;
        match w & 15 {
            OP_SETF => {
                let mut a: [Blk; G] = [[0u64; 8]; G];
                for &s in srcs {
                    let b: [Blk; G] = load(buf, rows, off, s);
                    for j in 0..G {
                        xor_blk(&mut a[j], &b[j]);
                    }
                }
                buf[dst * G..dst * G + G].copy_from_slice(&a);
                for &f in &ops[pos..pos + 3] {
                    let f = f as usize * G;
                    for j in 0..G {
                        xor_blk(&mut buf[f + j], &a[j]);
                    }
                }
                pos += 3;
            }
            OP_SET | OP_ACC => {
                let mut a: [Blk; G] = if w & 15 == OP_ACC { load(buf, rows, off, dst as u32) } else { [[0u64; 8]; G] };
                for &s in srcs {
                    let b: [Blk; G] = load(buf, rows, off, s);
                    for j in 0..G {
                        xor_blk(&mut a[j], &b[j]);
                    }
                }
                buf[dst * G..dst * G + G].copy_from_slice(&a);
            }
            OP_MULX_XOR => {
                let b: [Blk; G] = load(buf, rows, off, srcs[0]);
                let a = &mut buf[dst * G..dst * G + G];
                for j in 0..G {
                    for l in 0..8 {
                        a[j][l] ^= super::kernels::gf64_mul_x(b[j][l]);
                    }
                }
            }
            OP_XTIME_XOR => {
                let b: [Blk; G] = load(buf, rows, off, srcs[0]);
                let a = &mut buf[dst * G..dst * G + G];
                for j in 0..G {
                    for l in 0..8 {
                        a[j][l] = super::kernels::gf64_mul_x(a[j][l]) ^ b[j][l];
                    }
                }
            }
            OP_LOAD => {
                let r0 = srcs[0] as usize;
                for r in 0..srcs[1] as usize {
                    let b: [Blk; G] = load(buf, rows, off, SRC | (r0 + r) as u32);
                    buf[(dst + r) * G..(dst + r) * G + G].copy_from_slice(&b);
                }
            }
            _ => {
                let c = t.consts[srcs[0] as usize];
                for j in 0..G {
                    let mut by = to_bytes(&buf[dst * G + j]);
                    (k.mul_in_place)(&mut by, c);
                    buf[dst * G + j] = from_bytes(&by);
                }
            }
        }
    }
}

/// Strips executed together (one tape pass per group). Each slot of a
/// group is `GROUP` consecutive blocks, so every source fetch is
/// `GROUP * 64` contiguous bytes.
pub const GROUP: usize = 2;
const _: () = assert!(GROUP >= 1 && GROUP <= 4);

/// Layout of a strip-major buffer for a block of `strips` strips: groups of
/// [`GROUP`] strips (the last may be smaller), each `nslots` slots of
/// `group size` blocks.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub nslots: usize,
    pub strips: usize,
}

impl Layout {
    pub fn groups(&self) -> usize {
        self.strips.div_ceil(GROUP)
    }
    /// Strips in group `g`.
    pub fn group_strips(&self, g: usize) -> usize {
        GROUP.min(self.strips - g * GROUP)
    }
    /// First block of group `g`.
    pub fn group_start(&self, g: usize) -> usize {
        g * GROUP * self.nslots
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
        let g = strip / GROUP;
        self.group_start(g) + slot * self.group_strips(g) + strip % GROUP
    }
}

/// Runs tape words `[from, to)` on group `g` (`buf` = that group's blocks).
pub fn exec_group<R: RowSource + ?Sized>(t: &Tape, k: &KernelTable, rows: &R, lay: &Layout, g: usize, buf: &mut [Blk], from: usize, to: usize) {
    let strip = g * GROUP;
    match lay.group_strips(g) {
        1 => exec::<1, R>(t, k, rows, strip, buf, from, to),
        2 => exec::<2, R>(t, k, rows, strip, buf, from, to),
        3 => exec::<3, R>(t, k, rows, strip, buf, from, to),
        4 => exec::<4, R>(t, k, rows, strip, buf, from, to),
        _ => unreachable!("GROUP <= 4"),
    }
}

/// Runs the whole tape for groups `groups`; `buf` holds exactly those groups.
pub fn exec_groups<R: RowSource + ?Sized>(t: &Tape, k: &KernelTable, rows: &R, lay: &Layout, groups: core::ops::Range<usize>, buf: &mut [Blk]) {
    let mut o = 0;
    for g in groups {
        let len = lay.group_strips(g) * lay.nslots;
        exec_group(t, k, rows, lay, g, &mut buf[o..o + len], 0, t.ops.len());
        o += len;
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
        self.blocks.resize(lay.len(), [0u64; 8]);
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
    pub fn xor_cols(&self, cols: &[u16], out: &mut [u8]) {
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

/// Runs the whole tape for group `g` in `scratch` (resized as needed) and
/// copies the `D` slots to `out`, that group's chunk of a [`Strips`] with
/// `nslots = n` (see [`Strips::group_chunks`]).
pub fn run_group<R: RowSource + ?Sized>(t: &Tape, k: &KernelTable, rows: &R, strips: usize, g: usize, scratch: &mut Vec<Blk>, out: &mut [Blk]) {
    let lay = Layout { nslots: t.nslots, strips };
    let gs = lay.group_strips(g);
    let n = out.len() / gs;
    debug_assert_eq!(out.len(), n * gs);
    if scratch.len() < t.nslots * gs {
        scratch.resize(t.nslots * gs, [0u64; 8]);
    }
    exec_group(t, k, rows, &lay, g, &mut scratch[..t.nslots * gs], 0, t.len());
    out.copy_from_slice(&scratch[..n * gs]);
}
