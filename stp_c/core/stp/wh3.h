/*
 * wh3.h -- Wirehair V3, profile "WHV3K001" with seed 0 (the PQ profile): the pqIK3 FEC codec.
 *
 * The shape of Rust src/wirehair3.rs as fec_pq.rs uses it (EncodeJob ->
 * Encoder::block_into; Decoder push/solve/recover; cached_plan), in the
 * style of cx_wirehair.h so send.c / coded.c drive both codecs alike.
 * Units hold len bytes (1..32 MiB) at symbol size S (576..16384, a
 * multiple of 64), K = ceil(len / S) in 2..60000; K = 1 is the STP
 * repetition code and never reaches the codec (stp_pqfec.h).
 *
 * Wirehair V3 is systematic: block ids < K are the unit's own bytes (the
 * last one len - (K-1)*S bytes), ids >= K are repairs of S bytes.
 *
 * Implementation: wh3.c over the C port of the Rust codec (wh3_codec.h,
 * wh3_solver.h, wh3_prf.h, ...), bit-exact with Rust (tests/stp_wh3).
 */
#ifndef STP_WH3_H
#define STP_WH3_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cx_base.h"

typedef enum {
    WH3_NEED_MORE = 0,          /* keep feeding */
    WH3_DONE = 1,               /* recovered: wh3_recover */
    WH3_ERROR = 2,              /* bad block: wrong length / conflicting duplicate (ignore it) */
    WH3_EXHAUSTED = 3,          /* the unit cannot be decoded any more (fec_pq PushError::Failed) */
} wh3_result;

#define WH3_DECODER_EXTRA_ROWS 24u
#define WH3_PLAN_CACHE_MAX_K   256u
#define WH3_PLAN_CACHE_ENTRIES 64u

/* Whether this build can produce and use repair symbols. */
bool wh3_has_repairs(void);

/* ---- encoder (fec_pq.rs EncodeJob / Encoder) ----
 * begin keeps a pointer to unit (len bytes) while the encoder lives; step
 * works until deadline (UINT64_MAX: to the end) and returns 1 ready, 0
 * still building, -1 failed. Small K take a cached plan (wh3_plan_*). */
typedef struct wh3_encoder wh3_encoder;
cx_err wh3_encoder_begin(const uint8_t *unit, uint32_t len, uint32_t s, wh3_encoder **out);
int    wh3_encoder_step(wh3_encoder *e, cx_ns deadline);
bool   wh3_encoder_ready(const wh3_encoder *e);
/* Writes block id into out (cap >= S); returns its length, 0 when the id
 * cannot be produced (bad args, not ready). */
size_t wh3_encode(const wh3_encoder *e, uint32_t id, uint8_t *out, size_t cap);
void   wh3_encoder_free(wh3_encoder *e);

/* ---- decoder (fec_pq.rs Decoder over w3::Decoder) ----
 * bound: bytes kept between calls beyond the unit's own output buffer
 * (decoder_charge minus len); 0 for invalid parameters. new allocates
 * (the caller charges bound first; the solver's rows are allocated on the
 * first repair block). out is the unit's output buffer (len bytes): it
 * must stay put and is written only by the decoder from then on --
 * systematic blocks go home there, the solve reads them in place and
 * writes the missing blocks there. decode feeds one block (len =
 * pqf_block_len; data may already be at its home in out); a duplicate
 * must match what is held (else WH3_ERROR, the block is ignored).
 * WH3_EXHAUSTED: the unit cannot be decoded any more. recover copies the
 * unit to out (nothing to do when it is the decoder's out). */
typedef struct wh3_decoder wh3_decoder;
size_t     wh3_decoder_bound(uint32_t len, uint32_t s);
cx_err     wh3_decoder_new(uint32_t len, uint32_t s, uint8_t *out, wh3_decoder **res);
wh3_result wh3_decode(wh3_decoder *d, uint32_t id, const uint8_t *data, size_t n);
cx_err     wh3_recover(wh3_decoder *d, uint8_t *out);
void       wh3_decoder_free(wh3_decoder *d);
/* The out buffer d was made with. */
uint8_t   *wh3_decoder_out(const wh3_decoder *d);
/* Deferred decoding (fec_pq.rs set_deferred / pending / run): a deferred
 * decoder leaves solve work above the inline limit (INLINE_SOLVE_BYTES of
 * K*S, or a long symbolic decode) to wh3_decoder_run, which does bounded
 * steps until deadline (UINT64_MAX: to the end); pending is true while run
 * has work that needs no new blocks. Not deferred (the default), decode
 * finishes the solve before returning. */
void       wh3_decoder_set_deferred(wh3_decoder *d, bool deferred);
bool       wh3_decoder_pending(const wh3_decoder *d);
wh3_result wh3_decoder_run(wh3_decoder *d, cx_ns deadline);

/* ---- plan cache hooks (fec_pq.rs cached_plan, plan_cache_stats) ----
 * Plans depend only on K; K <= WH3_PLAN_CACHE_MAX_K are cached process-wide
 * (LRU of WH3_PLAN_CACHE_ENTRIES). warm builds one ahead of need. */
void wh3_plan_cache_stats(uint64_t *hits, uint64_t *misses);
bool wh3_plan_warm(uint32_t k);

#endif
