/*
 * wh3_pencil.h -- Wirehair V3 heavy core (C port of Rust STP
 * src/wirehair3/pencil.rs): solve (A + theta B) x = rhs for binary h x f
 * matrices A, B (f <= h <= 64) over GF(2^64) by singular-B deflation, a
 * binary left inverse and cyclic Krylov chains. Matrix work on bit masks;
 * the block data work is recorded on the tape.
 */
#ifndef CX_STP_WH3_PENCIL_H
#define CX_STP_WH3_PENCIL_H

#include "wh3_tape.h"

/* false when the pencil is rank deficient. On success records the work that
 * writes the f solution blocks to slots out..out+f. a, b (h entries) and the
 * rhs slots rhs..rhs+h are consumed as scratch. */
bool wh3_pencil_solve(wh3_tape *tape, size_t h, size_t f, uint64_t *a, uint64_t *b, uint32_t rhs, uint32_t out);

/* In-place transpose of a 64x64 bit matrix (bit j of row i -> bit i of row j). */
void wh3_transpose64(uint64_t a[64]);

#endif
