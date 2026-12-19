/*
 * wh3_gj.h -- Wirehair V3 blocked Gauss-Jordan elimination over GF(2) with
 * deferred block data (C port of Rust STP src/wirehair3/gj.rs).
 *
 * Coefficient bits are eliminated eagerly, pivot by pivot. Block data is
 * deferred: within a block of up to WH3_GJ_BLOCK pivots each row records
 * which block pivots it absorbed; at the end of the block the data work is
 * recorded on the tape through combination tables (M4RI).
 */
#ifndef CX_STP_WH3_GJ_H
#define CX_STP_WH3_GJ_H

#include "wh3_tape.h"

#define WH3_GJ_BLOCK 48u

typedef struct { size_t r; uint64_t m; } wh3_gj_piv;
WH3_VEC_DECL(wh3_gjpv, wh3_gj_piv)
WH3_VEC_PUSH(wh3_gjpv, wh3_gj_piv)

typedef struct wh3_gj_ws {
    wh3_u32v perm; /* logical row -> physical data row */
    wh3_u64v blk;
    wh3_u64v wmask;
    wh3_gjpv wpiv;
    wh3_u64v wtab;
    size_t wcur;
    wh3_u64v wcol;
    bool wload;
} wh3_gj_ws;

void wh3_gj_ws_free(wh3_gj_ws *ws);

typedef struct wh3_gj_run {
    size_t rank, col;
    uint32_t tab;
    bool done;
    size_t bs, gb;
} wh3_gj_run;

/* u is the column count (an upper bound on the pivots). */
wh3_gj_run wh3_gj_start(size_t nrows, size_t u, wh3_tape *tape, wh3_gj_ws *ws);
/* One block of pivots; true when the elimination is complete. Appends
 * (column, logical row) pivots. */
bool wh3_gj_block(wh3_gj_run *run, uint64_t *bits, size_t uw, size_t u, size_t nrows, size_t eligible,
                  wh3_tape *tape, uint32_t base, wh3_gj_ws *ws, wh3_p32v *pivots);
void wh3_gj_eliminate(uint64_t *bits, size_t uw, size_t u, size_t nrows, size_t eligible, wh3_tape *tape,
                      uint32_t base, wh3_gj_ws *ws, wh3_p32v *pivots);

#endif
