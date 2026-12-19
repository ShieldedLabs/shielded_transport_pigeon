# fec_pq: the post-quantum FEC layer in Eight

`stp/fec_pq/fec_pq.8` is a port of `stp_rust/src/fec_pq.rs`: Wirehair V3
(profile WHV3K001, see WH3.md) for the PQ connect magic, with units, symbol
sizes, the plan cache, budgeted encoding and decoding, and symbol pieces.
Import it as `using #import _ "<rel>/stp/fec_pq/fec_pq"`; that also imports
wirehair3.

Tests: `tests/fec_pq_test.8` ports every unit test in fec_pq.rs except
`fec_layer_source_only_then_repairs` (it tests `crate::fec`) and the ignored
`round_trip_unit_cap`. It also covers the fec_pq checks in
`stp_rust/tests/pq_fec.rs`. It runs from `run_unit.sh`.

Cross-check: a Rust dumper and an Eight dumper wrote ~31,000 lines and the two
outputs were byte-identical. The dumpers were not committed. They covered:
symbol_for_room, symbol_from_code, block_count and decoder_charge over
7 S × 13 lengths, unit_count and unit_extent, piece_plan and every
piece_range over a 93 × 15 × 14 grid, symbol_for_payload, symbol_loss and
symbol_loss_ppm, all 256 piece kinds, split_symbol_frame with
PieceAssembler reassembly, the FNV-64 of the encoded blocks of 12 units
(K = 1 to 1737, including the budgeted job path), and in-place and deferred
decodes with losses.

## API (Rust name → Eight name:line in stp/fec_pq/fec_pq.8)

| Rust | Eight | Notes |
|---|---|---|
| `UNIT_CAP`, `MIN_SYMBOL`, … `MAX_PIECE_BYTES` | `FEC_PQ_UNIT_CAP`:22 … `FEC_PQ_MAX_PIECE_BYTES`:43 | every pub const, with the prefix `FEC_PQ_` |
| `valid_symbol` | `fec_pq_valid_symbol`:48 | |
| `symbol_code` | `fec_pq_symbol_code`:52 | 0 = None |
| `symbol_from_code` | `fec_pq_symbol_from_code`:57 | 0 = None |
| `symbol_for_room` | `fec_pq_symbol_for_room`:64 | |
| `block_count` | `fec_pq_block_count`:71 | 0 = None |
| `unit_count` | `fec_pq_unit_count`:78 | |
| `unit_extent` | `fec_pq_unit_extent(total, i, *off, *len) bool`:82 | |
| `piece_plan` | `fec_pq_piece_plan(b, first, cont, *n, *len0) bool`:94 | |
| `piece_range` | `fec_pq_piece_range(n, len0, b, j, *start, *len)`:106 | |
| `symbol_for_payload` | `fec_pq_symbol_for_payload(payload, header, *s, *n) bool`:121 | |
| `symbol_loss` | `fec_pq_symbol_loss`:151 | |
| `symbol_loss_ppm` | `fec_pq_symbol_loss_ppm`:158 | |
| `plan_cache_stats` | `fec_pq_plan_cache_stats(*hits, *misses)`:182 | |
| `cached_plan` → `Arc<EncoderPlan>` | `fec_pq_cached_plan(k) *FecPqPlan`:204 | null = None; the caller owns a reference: `fec_pq_plan_release`:187 |
| `Encoder` | `FecPqEncoder`:251 | free it with `fec_pq_encoder_free`:276 |
| `Encoder::block_into` | `fec_pq_encoder_block_into(e, id, out, out_len) uint64`:262 | 0 = None |
| `EncodeJob` | `FecPqEncodeJob`:288 | |
| `EncodeJob::new` | `fec_pq_encode_job_new(j, msg, msg_len, start, len, s) bool`:301 | |
| `EncodeJob::run` → `JobPoll` | `fec_pq_encode_job_run(j, *Wh3Budget) uint64`:351 | `WH3_JOB_PENDING` / `_READY` / `_FAILED` |
| `EncodeJob::finish` | `fec_pq_encode_job_finish(j, *e) bool`:379 | the job is spent either way; `fec_pq_encode_job_free`:387 drops an unfinished job |
| `decoder_charge` | `fec_pq_decoder_charge`:395 | 0 = None |
| `Push` / `PushError` | `FEC_PQ_NEED_MORE`, `FEC_PQ_DONE`:406; `FEC_PQ_BAD_BLOCK`, `FEC_PQ_FAILED`:409 | one u64 code |
| `Decoder` | `FecPqDecoder`:419 | free it with `fec_pq_decoder_free`:456 |
| `Decoder::new` | `fec_pq_decoder_new(d, len, s) bool`:434 | |
| `set_deferred` | `fec_pq_decoder_set_deferred`:463 | |
| `Decoder::block_len` | `fec_pq_decoder_block_len(len, s, id)`:465 | |
| `add` | `fec_pq_decoder_add(d, id, data, len) uint64`:498 | |
| `pending` | `fec_pq_decoder_pending`:565 | |
| `run` | `fec_pq_decoder_run(d, *Wh3Budget) uint64`:573 | |
| `is_done` / `k` | `fec_pq_decoder_is_done`:603 / `fec_pq_decoder_k`:604 | |
| `take` → `Vec<u8>` | `fec_pq_decoder_take(d) [*]uint8`:607 | null = None; release it with `fec_pq_unit_free(p, len)`:613 |
| `recover_into` | `fec_pq_decoder_recover_into(d, out, out_len) bool`:615 | |
| `PieceKind` | `FecPqPieceKind{tag, base, n, gap}`:639 | `tag` is `FEC_PQ_PIECE_NONE` (None), `_FIRST` or `_CONTINUATION` |
| `first_piece_kind` | `fec_pq_first_piece_kind`:645 | |
| `continuation_kind` | `fec_pq_continuation_kind`:650 | 0 = None |
| `piece_kind` | `fec_pq_piece_kind`:654 | |
| `split_symbol_frame` → `(Vec, Vec<Vec>)` | `fec_pq_split_symbol_frame(frame, len, payload, *FecPqSplit) bool`:716 | `FecPqSplit`:704 holds a copy of the first piece. Continuation j (1..n) is `rest_len[j]` bytes at `frame + rest_start[j]`, not copied. |
| `PieceInput` | `FEC_PQ_PIECE_NOT_PIECE`, `_HELD`, `_COMPLETE`, `_DROPPED`:754 | |
| `PieceAssembler` | `FecPqPieceAssembler`:785 | zero it to start; release it with `fec_pq_piece_assembler_free`:802 |
| `PieceAssembler::held` | `fec_pq_piece_assembler_held`:798 | |
| `PieceAssembler::push` | `fec_pq_piece_assembler_push(a, nonce, payload, len) uint64`:847 | on `_COMPLETE`, the frame is `fec_pq_piece_assembler_frame(a)`:799, `a.frame_len` bytes, valid until the next push |
| `dropped`, `evicted`, `reservation` | fields of `FecPqPieceAssembler` | `reservation` is an integrator-owned u64 that this module never touches |

## Differences from Rust

- An `Option` result becomes either a bool with out parameters, or 0 or null
  where 0 or null is never a valid value.
- An `Arc<Vec<u8>>` message becomes a caller-owned buffer, which must outlive
  its job and encoder. The `Arc<EncoderPlan>` becomes the reference-counted
  `FecPqPlan`.
- The plan cache is a process-wide global without a lock (Rust uses a
  Mutex). Use it from one thread.
- Memory comes from `wh3_alloc` and `wh3_free`. The assembler allocates one
  arena of `FEC_PQ_PIECE_ARENA_BYTES` at its first piece, and frees it with
  `fec_pq_piece_assembler_free`. Rust instead allocates a Vec for each piece.
