//! Resumable Wirehair encoder construction.
//!
//! [`EncoderJob`] runs exactly the computation of `Codec::initialize_encoder` followed by
//! `Codec::encode_feed`, split into bounded steps so a caller (the STP pump) can interleave
//! it with other work without ever blocking for a whole encode. Every step calls the same
//! per-row / per-pivot / per-window helpers the blocking loops call, in the same order, so
//! the finished codec is identical to a blocking one (same recovery blocks, same state).
//!
//! A step is bounded: it touches at most about [`STEP_BYTES`] of block data, or performs one
//! indivisible unit that is itself bounded by the code's geometry (one greedy-peeling scan,
//! one dense-row group of `dense_count` block operations, one elimination window of at most
//! 2^7 + column_count block operations, one Gaussian-elimination pivot).
use super::*;
use std::time::Instant;

/// Approximate block bytes one step may process before the driver checks its budget.
pub const STEP_BYTES: usize = 16 << 10;
/// Input rows opportunistically peeled per step (no block data is touched there).
const PEEL_IDS_PER_STEP: u32 = 64;

/// How much work one `EncoderJob::run` call may do.
#[derive(Clone, Copy, Debug)]
pub struct EncodeBudget {
    steps: u64,
    deadline: Option<Instant>,
}
impl EncodeBudget {
    /// At most `steps` bounded steps (deterministic; used by tests).
    pub fn steps(steps: u64) -> Self {
        EncodeBudget {
            steps,
            deadline: None,
        }
    }
    /// Steps until `deadline`; at least one step runs if `deadline` is not yet reached when
    /// the run starts, and a run may overshoot it by at most one step.
    pub fn until(deadline: Instant) -> Self {
        EncodeBudget {
            steps: u64::MAX,
            deadline: Some(deadline),
        }
    }
    /// No bound: run to completion.
    pub fn unlimited() -> Self {
        EncodeBudget {
            steps: u64::MAX,
            deadline: None,
        }
    }
    /// Takes one step from the budget; false when it is spent.
    pub fn take(&mut self) -> bool {
        if self.steps == 0 {
            return false;
        }
        if let Some(deadline) = self.deadline
            && Instant::now() >= deadline
        {
            self.steps = 0;
            return false;
        }
        self.steps -= 1;
        true
    }
    pub fn is_spent(&self) -> bool {
        self.steps == 0 || self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

/// Result of driving an [`EncoderJob`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobPoll {
    /// Budget spent with work left.
    Pending,
    /// The encoder is complete; take it with [`EncoderJob::into_codec`].
    Ready,
    /// Construction failed with this result (the blocking encoder fails the same way).
    Failed(WirehairResult),
}

enum Phase {
    /// Validate and install the input (`encode_feed_input`).
    Input(InputSource),
    /// Zero-fill the lazily reserved workspace.
    Workspace,
    /// `opportunistic_peeling` for input rows `id..`.
    Peel {
        id: u16,
    },
    Greedy,
    /// `allocate_matrix`, deferred and mixing columns.
    Matrix,
    PeelDiagonal {
        row: u16,
    },
    DenseRows {
        prng: PcgRandom,
        column: usize,
    },
    /// Heavy rows, invertible block, triangle setup.
    Heavy,
    TriangleLight,
    /// `entry` is (`next_pivot`, `first_heavy_pivot`) when the heavy part began: a blocking
    /// `triangle` that succeeds leaves exactly those, so they are restored on completion.
    TriangleHeavy {
        entry: (u32, u32),
    },
    ColumnValues {
        pivot: u16,
    },
    DenseValues {
        prng: PcgRandom,
        column: usize,
    },
    SubdiagonalWindows(Box<WindowCursor>),
    SubdiagonalColumns {
        pivot: u32,
        column: u32,
    },
    BackSubWindows(Box<WindowCursor>),
    /// Per-pivot back-substitution tail, counting down; `None` once pivot 0 is done.
    BackSubPivots {
        pivot: Option<u32>,
    },
    Substitute {
        row: u16,
    },
    Done,
    Failed(WirehairResult),
}

/// An encoder under construction. Dropping it at any point simply frees it.
pub struct EncoderJob {
    codec: Codec,
    phase: Phase,
    steps: u64,
}

impl EncoderJob {
    /// Starts an encoder for `message` (cheap: chooses the code and reserves memory).
    pub fn new(
        message: InputSource,
        message_bytes: u64,
        block_bytes: u32,
        profile: WireProfile,
    ) -> Result<EncoderJob, WirehairResult> {
        if message.is_none_source() || message_bytes < 1 || block_bytes < 1 {
            return Err(R::InvalidInput);
        }
        let mut codec = Codec::new();
        codec.set_wire_profile(profile);
        let result = codec.initialize_encoder_with(message_bytes, block_bytes, true);
        if result != R::Success {
            return Err(result);
        }
        Ok(EncoderJob {
            codec,
            phase: Phase::Input(message),
            steps: 0,
        })
    }
    /// Runs bounded steps until the job completes or `budget` is spent.
    pub fn run(&mut self, budget: &mut EncodeBudget) -> JobPoll {
        loop {
            match self.poll() {
                JobPoll::Pending => {}
                done => return done,
            }
            if !budget.take() {
                return JobPoll::Pending;
            }
            self.step();
            self.steps += 1;
        }
    }
    pub fn poll(&self) -> JobPoll {
        match self.phase {
            Phase::Done => JobPoll::Ready,
            Phase::Failed(r) => JobPoll::Failed(r),
            _ => JobPoll::Pending,
        }
    }
    /// The current phase, for diagnostics.
    pub fn phase_name(&self) -> &'static str {
        match self.phase {
            Phase::Input(_) => "input",
            Phase::Workspace => "workspace",
            Phase::Peel { .. } => "peel",
            Phase::Greedy => "greedy",
            Phase::Matrix => "matrix",
            Phase::PeelDiagonal { .. } => "peel-diagonal",
            Phase::DenseRows { .. } => "dense-rows",
            Phase::Heavy => "heavy",
            Phase::TriangleLight => "triangle-light",
            Phase::TriangleHeavy { .. } => "triangle-heavy",
            Phase::ColumnValues { .. } => "column-values",
            Phase::DenseValues { .. } => "dense-values",
            Phase::SubdiagonalWindows(_) => "subdiagonal-windows",
            Phase::SubdiagonalColumns { .. } => "subdiagonal-columns",
            Phase::BackSubWindows(_) => "backsub-windows",
            Phase::BackSubPivots { .. } => "backsub-pivots",
            Phase::Substitute { .. } => "substitute",
            Phase::Done => "done",
            Phase::Failed(_) => "failed",
        }
    }
    /// Steps run so far.
    pub fn steps_run(&self) -> u64 {
        self.steps
    }
    /// The finished codec; `None` unless the job is `Ready`.
    pub fn into_codec(self) -> Option<Codec> {
        match self.phase {
            Phase::Done => Some(self.codec),
            _ => None,
        }
    }
    fn rows_per_step(&self) -> usize {
        (STEP_BYTES / self.codec.block_bytes.max(1)).max(1)
    }
    fn fail(&mut self, result: WirehairResult) {
        self.codec.mode = Mode::Failed;
        self.phase = Phase::Failed(result);
    }
    /// One bounded step.
    fn step(&mut self) {
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        self.phase = match phase {
            Phase::Input(message) => {
                let result = self.codec.encode_feed_input(message);
                if result != R::Success {
                    Phase::Failed(result)
                } else {
                    Phase::Workspace
                }
            }
            Phase::Workspace => match self.codec.fill_workspace_step(STEP_BYTES) {
                Step::Done => Phase::Peel { id: 0 },
                _ => Phase::Workspace,
            },
            Phase::Peel { id } => {
                let end = (id as u32 + PEEL_IDS_PER_STEP).min(self.codec.block_count as u32);
                for id in id as u32..end {
                    if !self.codec.opportunistic_peeling(id as u16, id) {
                        self.fail(R::BadPeelSeed);
                        return;
                    }
                }
                if end >= self.codec.block_count as u32 {
                    self.codec.greedy_peeling_begin();
                    Phase::Greedy
                } else {
                    Phase::Peel { id: end as u16 }
                }
            }
            Phase::Greedy => match self.codec.greedy_peeling_step() {
                Step::More => Phase::Greedy,
                Step::Done => Phase::Matrix,
                // solve_matrix maps a greedy failure to Error.
                Step::Fail => {
                    self.fail(R::Error);
                    return;
                }
            },
            Phase::Matrix => {
                if !self.codec.allocate_matrix() {
                    self.fail(R::Oom);
                    return;
                }
                self.codec.set_deferred_columns();
                self.codec.set_mixing_columns_for_deferred_rows();
                Phase::PeelDiagonal {
                    row: self.codec.peel_head_rows,
                }
            }
            Phase::PeelDiagonal { mut row } => {
                for _ in 0..self.rows_per_step() {
                    if row == LIST_TERM {
                        break;
                    }
                    row = self.codec.peel_diagonal_row(row);
                }
                if row == LIST_TERM {
                    self.codec.copy_deferred_rows();
                    Phase::DenseRows {
                        prng: self.codec.dense_prng(),
                        column: 0,
                    }
                } else {
                    Phase::PeelDiagonal { row }
                }
            }
            Phase::DenseRows { mut prng, column } => {
                let column = if column < self.codec.block_count as usize {
                    self.codec.multiply_dense_rows_group(&mut prng, column)
                } else {
                    column
                };
                if column >= self.codec.block_count as usize {
                    Phase::Heavy
                } else {
                    Phase::DenseRows { prng, column }
                }
            }
            Phase::Heavy => {
                let c = &mut self.codec;
                c.set_heavy_rows();
                tools::add_invertible_gf2_matrix(
                    &mut c.ge_matrix,
                    c.defer_count as u32,
                    c.ge_pitch as u32,
                    c.dense_count as u32,
                );
                c.setup_triangle();
                Phase::TriangleLight
            }
            Phase::TriangleLight => {
                let c = &mut self.codec;
                let step = if c.next_pivot < c.first_heavy_column {
                    c.triangle_non_heavy_steps(1)
                } else {
                    Step::Done
                };
                match step {
                    Step::More => Phase::TriangleLight,
                    // solve_matrix maps a triangle failure to NeedMore, encode_feed to
                    // BadPeelSeed.
                    Step::Fail => {
                        self.fail(R::BadPeelSeed);
                        return;
                    }
                    Step::Done => Phase::TriangleHeavy {
                        entry: (c.next_pivot, c.first_heavy_pivot),
                    },
                }
            }
            Phase::TriangleHeavy { entry } => match self.codec.triangle_heavy_steps(1) {
                Step::More => Phase::TriangleHeavy { entry },
                Step::Fail => {
                    self.fail(R::BadPeelSeed);
                    return;
                }
                Step::Done => {
                    (self.codec.next_pivot, self.codec.first_heavy_pivot) = entry;
                    Phase::ColumnValues { pivot: 0 }
                }
            },
            Phase::ColumnValues { mut pivot } => {
                let c = &mut self.codec;
                let column_count = c.defer_count.wrapping_add(c.mix_count);
                for _ in 0..(STEP_BYTES / c.block_bytes.max(1)).max(1) {
                    if pivot >= column_count {
                        break;
                    }
                    pivot = c.initialize_column_value(pivot);
                }
                if pivot >= column_count {
                    c.initialize_column_values_finish();
                    Phase::DenseValues {
                        prng: c.dense_prng(),
                        column: 0,
                    }
                } else {
                    Phase::ColumnValues { pivot }
                }
            }
            Phase::DenseValues { mut prng, column } => {
                let column = if column < self.codec.block_count as usize {
                    self.codec.multiply_dense_values_group(&mut prng, column)
                } else {
                    column
                };
                if column >= self.codec.block_count as usize {
                    Phase::SubdiagonalWindows(Box::new(self.codec.add_subdiagonal_begin()))
                } else {
                    Phase::DenseValues { prng, column }
                }
            }
            Phase::SubdiagonalWindows(mut cursor) => {
                if self.codec.add_subdiagonal_window(&mut cursor) {
                    Phase::SubdiagonalWindows(cursor)
                } else {
                    Phase::SubdiagonalColumns {
                        pivot: cursor.pivot_i,
                        column: cursor.pivot_i + 1,
                    }
                }
            }
            Phase::SubdiagonalColumns { pivot, column } => {
                let column_count = self.codec.defer_count as u32 + self.codec.mix_count as u32;
                if column < column_count {
                    self.codec.add_subdiagonal_column(pivot, column);
                }
                if column + 1 < column_count {
                    Phase::SubdiagonalColumns {
                        pivot,
                        column: column + 1,
                    }
                } else {
                    Phase::BackSubWindows(Box::new(self.codec.back_substitute_begin()))
                }
            }
            Phase::BackSubWindows(mut cursor) => {
                if self.codec.back_substitute_window(&mut cursor) {
                    Phase::BackSubWindows(cursor)
                } else {
                    Phase::BackSubPivots {
                        pivot: Some(cursor.pivot_i),
                    }
                }
            }
            Phase::BackSubPivots { pivot } => match pivot {
                Some(p) => {
                    self.codec.back_substitute_pivot(p);
                    Phase::BackSubPivots {
                        pivot: p.checked_sub(1),
                    }
                }
                None => Phase::Substitute {
                    row: self.codec.peel_head_rows,
                },
            },
            Phase::Substitute { mut row } => {
                for _ in 0..self.rows_per_step() {
                    if row == LIST_TERM {
                        break;
                    }
                    row = self.codec.substitute_row(row);
                }
                if row == LIST_TERM {
                    self.codec.recovery_ready = true;
                    Phase::Done
                } else {
                    Phase::Substitute { row }
                }
            }
            done @ (Phase::Done | Phase::Failed(_)) => done,
        };
        if let Phase::Failed(r) = self.phase {
            self.fail(r);
        }
    }
}
