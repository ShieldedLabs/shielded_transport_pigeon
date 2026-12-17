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

/// A recorded sequence of strip operations.
#[derive(Default, Clone)]
pub struct Tape {
    ops: Vec<u32>,
    consts: Vec<u64>,
    /// Slots per strip.
    pub nslots: usize,
    /// Number of input rows the tape reads.
    pub nrows: usize,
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

    /// `dst *= c`.
    pub fn mul(&mut self, dst: u32, c: u64) {
        self.head(OP_MUL, dst, 1);
        self.ops.push(self.consts.len() as u32);
        self.consts.push(c);
    }

    /// Op index boundaries for resumable execution: returns the op-word
    /// position after executing about `words` words starting at `pos`.
    pub fn advance(&self, mut pos: usize, words: usize) -> usize {
        let end = (pos + words).min(self.ops.len());
        while pos < end {
            let n = (self.ops[pos] >> 4) as usize;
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

#[inline(always)]
fn load(buf: &[Blk], rows: &[&[u8]], off: usize, s: u32) -> Blk {
    if s & SRC == 0 {
        buf[s as usize]
    } else {
        ld_row(rows[(s & !SRC) as usize], off)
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

/// Runs tape words `[from, to)` for strip `strip` (input bytes
/// `strip * 64 ..`) over `buf` (`tape.nslots` slots of this strip).
pub fn exec(t: &Tape, k: &KernelTable, rows: &[&[u8]], strip: usize, buf: &mut [Blk], from: usize, to: usize) {
    debug_assert!(buf.len() >= t.nslots);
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
            OP_SET | OP_ACC => {
                let mut a = if w & 15 == OP_ACC { buf[dst] } else { [0u64; 8] };
                for &s in srcs {
                    let b = load(buf, rows, off, s);
                    xor_blk(&mut a, &b);
                }
                buf[dst] = a;
            }
            OP_MULX_XOR => {
                let b = load(buf, rows, off, srcs[0]);
                let a = &mut buf[dst];
                for l in 0..8 {
                    a[l] ^= super::kernels::gf64_mul_x(b[l]);
                }
            }
            OP_XTIME_XOR => {
                let b = load(buf, rows, off, srcs[0]);
                let a = &mut buf[dst];
                for l in 0..8 {
                    a[l] = super::kernels::gf64_mul_x(a[l]) ^ b[l];
                }
            }
            _ => {
                let c = t.consts[srcs[0] as usize];
                let mut by = to_bytes(&buf[dst]);
                (k.mul_in_place)(&mut by, c);
                buf[dst] = from_bytes(&by);
            }
        }
    }
}

/// Runs the whole tape for strips `strips` of a strip-major buffer
/// (`buf.len() == strips.len() * tape.nslots`, strip `strips.start` first).
pub fn exec_strips(t: &Tape, k: &KernelTable, rows: &[&[u8]], strips: core::ops::Range<usize>, buf: &mut [Blk]) {
    let ns = t.nslots;
    for (i, s) in strips.enumerate() {
        exec(t, k, rows, s, &mut buf[i * ns..(i + 1) * ns], 0, t.ops.len());
    }
}
