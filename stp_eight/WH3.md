# Wirehair V3 (profile WHV3K001) in Eight

`stp/wirehair3/` is a port of `stp_rust/src/wirehair3.rs` and
`stp_rust/src/wirehair3/*.rs`. Its output is byte-identical to Rust. Import
`stp/wirehair3/wirehair3`. Names follow the Rust API with a `wh3_` prefix:
`wh3_descriptor_new_pq`, `wh3_encoder_with_pq_plan`,
`wh3_decoder_run_solve_in_place`, and so on. Results are `uint64` codes:
`WH3_OK`, the statuses `WH3_NEED_MORE` / `WH3_DECODED`, or an error
(`wh3_is_err`, `wh3_error_name`).

Files: `prf.8` (PRF, parameters, LDPC/precode sampler), `gj.8`, `pencil.8`,
`solver.8` (matrix plan, peeling, GE), `tape.8` (op tape, strip layout,
execution), `kernels.8` (GF(2^64) kernels, buffers) and `wirehair3.8`
(Descriptor, EncoderPlan, Encoder, EncoderJob, Decoder).

Differences from Rust:
- Everything runs on one thread. There is no `ParallelFor`: the `par`
  variants are absent, and every solve takes the single-thread path. That
  path gives the same bytes.
- The kernels are portable. The XOR sums use `base/simd` (16-byte
  vectors), and the GF(2^64) multiply is table-driven scalar code. There
  are no AVX2, GFNI or PMULL backends.
- Buffers are page mappings. Those up to 16 MiB are reused through a
  per-thread cache (`kernels.8`).
- `Decoder` test hooks (such as `PLAN_SOLVE_FAIL`) are not ported.
  `wh3_plan_solves` counts the solves set up from an encoder plan.

Tests, run from the repository root with an optimized build
(`EIGHT_OPT=1 sh 8.exe FILE -out BIN`):
- `tests/wh3_vectors.8` checks the golden vectors (K 2 to 60,000) and
  the upstream boundary, byte-exact, decode-witness and bad-seed checks,
  plus random round trips.
- `tests/wh3_adv.8` checks the adversarial push results and the PQ
  profile vectors, and reuses one PQ plan across descriptors.
- `tests/wh3_compare.8` takes a mode argument:
  - `fail` runs Rust `wh3_compare fail` with the same seeds.
  - `speed` times encoding and decoding.
  - `modes` runs every decoder entry point (deferred, budgeted, in-place,
    encoder-plan, blocking `solve_in_place`) and EncoderJob against
    `push_packet`.
