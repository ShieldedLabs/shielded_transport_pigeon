# Wirehair V3 (WHV3K001) in Brevis

`transport_stp/wirehair3/` is a port of `stp_rust/src/wirehair3.rs` and
`stp_rust/src/wirehair3/*.rs` (profile WHV3K001, also used as the PQ
profile). It is byte-identical to Rust on every vector in
`stp_rust/tests/data/wirehair3/`. Use it with `#invocā "../wirehair3/wh3.lbc"`
(the path is relative to the including file).

## Files

| file | Rust source | contents |
|---|---|---|
| `wh3.lbc` | `wirehair3.rs` | entry: incorporates the files below |
| `kernels.lbc` | `kernels.rs`, `kernels/scalar.rs` | GF(2^64) (x^64+x^4+x^3+x+1) block kernels, portable + amd64 PCLMULQDQ |
| `prf.lbc` | `prf.rs` | parameters, SipHash keys, support sampling, `PrecodeJob` |
| `tape.lbc` | `tape.rs` | block-op program (tape) and its executor |
| `solver.lbc` | `solver.rs`, `gj.rs`, `pencil.rs`, `fr.rs` | peeling, inactivation, dense GJ, tape emission; workspace bounds |
| `codec.lbc` | `wirehair3.rs` | Descriptor, EncoderPlan, Encoder/EncoderJob, Decoder |

## Memory model

Nothing allocates behind the caller's back. Every object takes a workspace
`(@n8 ws, n64 ws_bytes)` that it keeps using for its lifetime; size it with
the `*_workspace_bytes` functions (generous upper bounds). An undersized
workspace gives `WH3_E_OUT_OF_MEMORY`, never a trap. The `Wh3_*` structs
themselves are caller memory too (allocate with `situlā_adlocā` or a field of
your own struct). Re-initialising an object over the same workspace (for
example `wh3_decoder_new` again per message) is the intended reuse.

The input message is borrowed by an encoder: keep it alive and unchanged
while the encoder is used. A plan is read-only once ready; several encoders
can borrow one plan in turn (`wh3_encoder_with_pq_plan`).

## Errors and results

Functions return an error code `n64` (`WH3_OK` = 0) or a tuple
`(value, error,)`. The codes mirror `wirehair::Error` (codec.lbc:23-33):
`WH3_E_INVALID_INPUT` 2, `WH3_E_INVALID_SIZE` 3,
`WH3_E_UNSUPPORTED_VERSION` 4, `WH3_E_UNSUPPORTED_PROFILE` 5,
`WH3_E_BUFFER_TOO_SMALL` 7, `WH3_E_OUT_OF_MEMORY` 8, `WH3_E_POOL_FULL` 9,
`WH3_E_DUPLICATE_CONFLICT` 10, `WH3_E_BAD_SEED` 11, `WH3_E_NOT_READY` 12.
`DecodeStatus` is `WH3_NEED_MORE` 0 / `WH3_DECODED` 1 (codec.lbc:36-37);
`JobPoll` is `WH3_JOB_PENDING` 0 / `WH3_JOB_READY` 1 / `WH3_JOB_FAILED` 2
(codec.lbc:40-42). Budgets (`wirehair::EncodeBudget`) are `Wh3_Budget`
(codec.lbc:50) with `wh3_budget_unlimited(b)` and `wh3_budget_steps(b, n)`.

## API (Rust -> Brevis), codec.lbc

| Rust | Brevis | line |
|---|---|---|
| `Descriptor` | `plexus Wh3_Descriptor { profile; message_bytes; block_bytes; seed; block_count; final_block_bytes }` | 44 |
| `Descriptor::new(len, S, seed)` | `wh3_descriptor_new(@d, len, S, seed) -> err` | 65 |
| `pq_seed(k)` / `PQ_SEED` | `wh3_pq_seed(k)` / `WH3_PQ_SEED` | 81, 11 |
| `Descriptor::new_pq(len, S)` | `wh3_descriptor_new_pq(@d, len, S) -> err` | 83 |
| `Descriptor::to_bytes` | `wh3_descriptor_serialize(@d, @out32)` | 106 |
| `Descriptor::from_bytes` | `wh3_descriptor_validate(@bytes, len, @d) -> err` | 117 |
| `packet_bytes(id)` | `wh3_descriptor_packet_bytes(@d, id)` | 126 |
| `intermediate_count` | `wh3_descriptor_intermediate_count(@d)` | 132 |
| `EncoderPlan` | `plexus Wh3_EncoderPlan` | 148 |
| `EncoderPlan::requirements` | `wh3_plan_workspace_bytes(@d)` | 866 |
| `EncoderPlan::new(desc)` | `wh3_plan_new(@plan, @d, ws, ws_bytes) -> err` | 248 |
| `EncoderPlanJob` (budgeted) | `wh3_plan_begin(...)`, `wh3_plan_step(@plan, @s64 budget) -> state` | 169, 207 |
| `Encoder` / `EncoderJob` | `plexus Wh3_Encoder` (a job is an encoder that is not READY yet) | 260 |
| `Encoder::requirements` | `wh3_encoder_workspace_bytes(@d, with_plan)` | 875 |
| `Encoder::new(desc, msg)` | `wh3_encoder_new(@e, @d, msg, len, ws, ws_bytes) -> err` | 402 |
| `Encoder::with_plan(plan, msg)` | `wh3_encoder_with_plan(@e, @plan, msg, len, ws, ws_bytes) -> err` | 410 |
| `Encoder::with_pq_plan(plan, desc, msg)` | `wh3_encoder_with_pq_plan(@e, @plan, @d, msg, len, ws, ws_bytes) -> err` | 418 |
| `EncoderJob::new(desc, msg)` | `wh3_encoder_job_new(@e, @d, msg, len, ws, ws_bytes) -> err` | 285 |
| `EncoderJob::with_plan` / PQ | `wh3_encoder_job_with_plan`, `wh3_encoder_job_with_pq_plan` | 313, 299 |
| `EncoderJob::run(budget)` | `wh3_encoder_job_run(@e, @budget) -> JobPoll` | 384 |
| `EncoderJob::into_encoder` | the same `@e` once `wh3_encoder_job_ready(@e)` | 391 |
| `emit_packet_into(id, out)` | `wh3_encoder_emit_packet_into(@e, id, out, cap) -> (bytes, err)` | 439 |
| `emit_repair_into(id, out)` | `wh3_encoder_emit_repair_into(@e, id, out, cap) -> (bytes, err)` | 456 |
| `Decoder` | `plexus Wh3_Decoder` | 472 |
| `Decoder::requirements(desc, extra)` | `wh3_decoder_workspace_bytes(@d, extra)` | 495 |
| `Decoder::new(desc, extra)` | `wh3_decoder_new(@dc, @d, extra, ws, ws_bytes) -> err` | 562 |
| `Decoder::new_deferred(desc, extra)` | `wh3_decoder_new_deferred(@dc, @d, extra, ws, ws_bytes) -> err` | 528 |
| `push_packet(id, data)` | `wh3_decoder_push_packet(@dc, id, data, len) -> (status, err)` | 804 |
| `push_packet_deferred(id, data)` | `wh3_decoder_push_packet_deferred(@dc, id, data, len) -> (status, err)` | 796 |
| `push_in_place(id)` | `wh3_decoder_push_in_place(@dc, id) -> (status, err)` | 821 |
| `solve_pending()` / `_with_plan` | `wh3_decoder_solve_pending(@dc)` / `wh3_decoder_solve_pending_with_plan(@dc)` | 638, 645 |
| `run_solve(budget)` / `_with_plan` | `wh3_decoder_run_solve(@dc, @budget)` / `wh3_decoder_run_solve_with_plan(@dc, @plan, @budget) -> (status, err)` | 760, 788 |
| `run_solve_in_place(msg, budget)` | `wh3_decoder_run_solve_in_place(@dc, msg, len, @budget) -> (status, err)` | 770 |
| `run_solve_in_place_with_plan(plan, msg, budget)` | `wh3_decoder_run_solve_in_place_with_plan(@dc, @plan, msg, len, @budget) -> (status, err)` | 781 |
| `status()` / `received()` | `wh3_decoder_status(@dc)`, `wh3_decoder_received(@dc)`, `wh3_decoder_is_decoded(@dc)` | 579-581 |
| `recover_block(id, out)` | `wh3_decoder_recover_block(@dc, id, out, cap) -> (bytes, err)` | 838 |
| `recover_into(out)` | `wh3_decoder_recover_into(@dc, out, cap) -> err` | 852 |

Constants (codec.lbc:6-19): `WH3_DESCRIPTOR_BYTES` 32, `WH3_PROFILE_K001`
(= `_STANDARD_2026_12` = `_PQ_2026_12`), `WH3_BLOCK_ALIGN` 64,
`WH3_MAX_BLOCK_BYTES`, `WH3_DEFAULT_MAX_EXTRA_REPAIRS` 16,
`WH3_MAX_EXTRA_REPAIRS` 1024, `WH3_PLAN_STEP_UNITS`,
`WH3_PLAN_SOLVE_MAX_MISSING` 32. `extra` = 0 means the default (16).

### Decoder modes, as fec_pq.rs uses them

- **Incremental**: `wh3_decoder_new` + `wh3_decoder_push_packet`. From K
  received packets on, each new packet runs a solve (unbudgeted); the status
  turns `WH3_DECODED` on the first full-rank set. Then `recover_into` or
  `recover_block`.
- **Deferred / budgeted**: `wh3_decoder_new_deferred` (the precode graph is
  built inside the solve job), `push_packet_deferred`, and while
  `wh3_decoder_solve_pending(dc)` call `wh3_decoder_run_solve(dc, budget)`
  with a step budget. A rank-deficient attempt is not retried until more
  packets arrive.
- **In place**: systematic packet `id` written by the caller straight to
  `msg + id*S`, announced with `wh3_decoder_push_in_place(dc, id)`; repairs go
  through `push_packet_deferred`; `wh3_decoder_run_solve_in_place(dc, msg,
  len, budget)` fills the missing systematic blocks into `msg`. After
  in-place decoding, `recover_*` return `WH3_E_NOT_READY` (the message is
  already in `msg`); a duplicate systematic packet is compared against `msg`.
- The `*_with_plan` decoder variants accept the plan for API parity but do
  not use it: Rust's plan-assisted solve (at most
  `WH3_PLAN_SOLVE_MAX_MISSING` missing blocks) gives the same results, so the
  Brevis decoder always runs the general solve. It is correct but does not
  get Rust's speedup for that case.

## Kernels

`kernels.lbc` has the portable kernels (Rust's scalar ones: 4-bit-window
tables, `x` and `1` special cases). On `TARGET_CPU_AMD64` it adds, alongside
the V1 SSE routines it reuses from `fulcra/stp_gf256_amd64.lbc` (XOR, copy,
multi-source XOR set):

- `wh3_amd64_muladd_clmul` / `wh3_amd64_scale_clmul`: block `dst ^= c*src` /
  `dst = c*dst` with PCLMULQDQ;
- `wh3_amd64_gf64_mul`: scalar multiply, flag-free SSE;
- `wh3_amd64_pclmul`: CPUID gate. `wh3_use_clmul` is probed lazily
  (0 not probed, 2 absent, 3 in use); setting it to 2 forces the
  portable kernels (`wh3_unit_test DIR KMAX portable`).

The tape executor fuses a COPY/ZERO/XOR followed by XORs into the same
block into one multi-source pass.

## Tests (transport_stp/bench, all in run_tests.sh)

- `wh3_vectors_test.lbc`: mirror of `tests/wirehair3_vectors.rs` over
  `golden/*.txt` (K 2 to 60000): descriptor bytes, geometry, every listed
  packet (bytes or FNV), every decode line (Decoded at exactly the listed
  packet count, then a byte-exact message). 14084 checks.
- `wh3_unit_test.lbc DIR [KMAX] [portable]`: random round trips, upstream
  boundary digests (K 2 to 60000), byte-exact repairs, decode witnesses,
  bad-seed witnesses, `pq_vectors.txt`, PQ plan reuse
  (`with_pq_plan` == `new`), in-place and deferred/budgeted decode with
  `recover_block`, and `adversarial.txt` (per-push results of all 132
  scenarios, `adv.rs` id sequences). 6640 checks.
- `wh3_sweep_test.lbc [Ks] [patterns]`: decode success from exactly K, K+1
  and K+2 packets (random loss, shuffled order), each recovery checked.
  With 300 patterns at K = 2, 16, 64, 128, 1000, 10000 and 60000 there
  were no failures at K, K+1 or K+2 (Rust's `wh3_compare fail` shows the
  same at the tested K).
- `wh3_compare.lbc fail|speed [Ks] [..]`: twin of
  `stp_rust/examples/wh3_compare.rs` (Linux only).

## Speed

`wh3_compare speed 128,10000,60000 1408` against
`cargo run --release --example wh3_compare -- speed 128,10000,60000 1408`,
on the same machine, run alternately (12 cores, load average 8-16 from
other jobs, so ±10%):

| K | Rust enc ms | Brevis enc ms | Rust dec ms | Brevis dec ms | repair emit MB/s Rust / Brevis |
|---|---|---|---|---|---|
| 128 | 0.44-0.46 | 0.94-0.97 | 0.35-0.36 | 0.95-0.96 | 4400-4560 / 2600-2760 |
| 10000 | 15.9-17.2 | 26.8-28.9 | 20.6-24.2 | 24.8-27.1 | 2900-4200 / 1230-1330 |
| 60000 | 131-135 | 190-219 | 179-184 | 215-231 | 1170-1250 / 1570-1850 |

Remaining gap: Rust executes the tape strip-mined (groups of 64-byte strips
held in registers across many ops), which this port does not; at small K
the fixed per-solve costs (graph build, dense elimination with scalar
GF(2^64) calls) dominate.
