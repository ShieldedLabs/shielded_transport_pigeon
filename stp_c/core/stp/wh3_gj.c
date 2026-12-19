/*
 * wh3_gj.c -- Wirehair V3 blocked Gauss-Jordan (C port of Rust gj.rs).
 */
#include "wh3_gj.h"
#include "wh3_kernels.h"

#define GB 6u
#define SMALL_U 128u
#define SMALL_BLOCK 24u

void wh3_gj_ws_free(wh3_gj_ws *ws)
{
    wh3_u32v_free(&ws->perm);
    wh3_u64v_free(&ws->blk);
    wh3_u64v_free(&ws->wmask);
    wh3_gjpv_free(&ws->wpiv);
    wh3_u64v_free(&ws->wtab);
    wh3_u64v_free(&ws->wcol);
}

/* Brings the bit words right of word wcur up to date with its pivots. */
static void flush_word(uint64_t *bits, size_t uw, size_t nrows, wh3_gj_ws *ws)
{
    size_t w = ws->wcur;
    if (ws->wload) {
        for (size_t i = 0; i < nrows; i++) bits[i * uw + w] = ws->wcol.p[i];
        ws->wload = false;
    }
    size_t np = ws->wpiv.len;
    size_t tw = uw - w - 1;
    if (np == 0) return;
    if (tw == 0) {
        ws->wpiv.len = 0;
        memset(ws->wmask.p, 0, nrows * sizeof(uint64_t));
        return;
    }
    for (size_t t = 0; t < np; t++) {
        size_t r = ws->wpiv.p[t].r;
        uint64_t m = ws->wpiv.p[t].m;
        while (m) {
            size_t si = wh3_ctz64(m);
            m &= m - 1;
            size_t rs = ws->wpiv.p[si].r;
            for (size_t x = w + 1; x < uw; x++) bits[r * uw + x] ^= bits[rs * uw + x];
        }
    }
    size_t ng = (np + 7) / 8;
    wh3_u64v_assign0(&ws->wtab, ng * 256 * tw);
    for (size_t g = 0; g < ng; g++) {
        size_t cnt = np - 8 * g < 8 ? np - 8 * g : 8;
        uint64_t *tg = ws->wtab.p + g * 256 * tw;
        for (size_t v = 1; v < ((size_t)1 << cnt); v++) {
            size_t low = wh3_ctz64(v);
            size_t rest = v & (v - 1);
            size_t r = ws->wpiv.p[8 * g + low].r;
            for (size_t x = 0; x < tw; x++) tg[v * tw + x] = tg[rest * tw + x] ^ bits[r * uw + w + 1 + x];
        }
    }
    for (size_t i = 0; i < nrows; i++) {
        uint64_t m = ws->wmask.p[i];
        if (!m) continue;
        ws->wmask.p[i] = 0;
        uint64_t *row = bits + i * uw + w + 1;
        for (size_t g = 0; g < ng; g++) {
            size_t v = (size_t)((m >> (8 * g)) & 255);
            if (v) {
                const uint64_t *e = ws->wtab.p + (g * 256 + v) * tw;
                for (size_t x = 0; x < tw; x++) row[x] ^= e[x];
            }
        }
    }
    ws->wpiv.len = 0;
}

wh3_gj_run wh3_gj_start(size_t nrows, size_t u, wh3_tape *tape, wh3_gj_ws *ws)
{
    ws->perm.len = 0;
    wh3_u32v_reserve(&ws->perm, nrows);
    for (size_t i = 0; i < nrows; i++) ws->perm.p[i] = (uint32_t)i;
    ws->perm.len = nrows;
    wh3_u64v_assign0(&ws->blk, nrows);
    wh3_u64v_assign0(&ws->wmask, nrows);
    ws->wpiv.len = 0;
    ws->wcur = 0;
    ws->wload = false;
    wh3_u64v_assign0(&ws->wcol, nrows);
    wh3_gj_run run = { 0 };
    if (u < SMALL_U) {
        run.bs = SMALL_BLOCK;
        run.gb = 4;
    } else {
        run.bs = WH3_GJ_BLOCK;
        run.gb = GB;
    }
    size_t um = u > 1 ? u : 1;
    size_t m = run.bs < um ? run.bs : um;
    run.tab = wh3_tape_alloc(tape, ((m + run.gb - 1) / run.gb) << run.gb);
    return run;
}

#define SWAP(T, a, b) do { T t_ = (a); (a) = (b); (b) = t_; } while (0)

bool wh3_gj_block(wh3_gj_run *run, uint64_t *bits, size_t uw, size_t u, size_t nrows, size_t eligible,
                  wh3_tape *tape, uint32_t base, wh3_gj_ws *ws, wh3_p32v *pivots)
{
    if (run->done || run->col >= u || run->rank >= eligible) {
        flush_word(bits, uw, nrows, ws);
        run->done = true;
        return true;
    }
    uint32_t tab = run->tab;
    size_t rank = run->rank, col = run->col;
    uint64_t before[WH3_GJ_BLOCK];
    size_t pphys[WH3_GJ_BLOCK];
    size_t n = 0;
    while (col < u && n < run->bs && rank < eligible) {
        size_t w = col / 64, sh = col % 64;
        if (w != ws->wcur || !ws->wload) {
            flush_word(bits, uw, nrows, ws);
            ws->wcur = w;
            for (size_t i = 0; i < nrows; i++) ws->wcol.p[i] = bits[i * uw + w];
            ws->wload = true;
        }
        uint64_t bit = (uint64_t)1 << sh;
        size_t pr = rank;
        while (pr < eligible && !(ws->wcol.p[pr] & bit)) pr++;
        if (pr == eligible) {
            col++;
            continue;
        }
        if (pr != rank) {
            for (size_t x = w + 1; x < uw; x++) SWAP(uint64_t, bits[pr * uw + x], bits[rank * uw + x]);
            SWAP(uint64_t, ws->wcol.p[pr], ws->wcol.p[rank]);
            SWAP(uint32_t, ws->perm.p[pr], ws->perm.p[rank]);
            SWAP(uint64_t, ws->blk.p[pr], ws->blk.p[rank]);
            SWAP(uint64_t, ws->wmask.p[pr], ws->wmask.p[rank]);
        }
        before[n] = ws->blk.p[rank];
        ws->blk.p[rank] = 0;
        wh3_gjpv_push(&ws->wpiv, (wh3_gj_piv){ rank, ws->wmask.p[rank] });
        ws->wmask.p[rank] = 0;
        uint64_t pw = ws->wcol.p[rank];
        uint64_t blkbit = (uint64_t)1 << n;
        uint64_t wbit = (uint64_t)1 << (ws->wpiv.len - 1);
        uint64_t pm = ws->wmask.p[rank], pb = ws->blk.p[rank];
        uint64_t *wc = ws->wcol.p, *bk = ws->blk.p, *wm = ws->wmask.p;
        for (size_t i = 0; i < nrows; i++) {
            uint64_t mask = (uint64_t)0 - ((wc[i] >> sh) & 1);
            wc[i] ^= pw & mask;
            bk[i] ^= blkbit & mask;
            wm[i] ^= wbit & mask;
        }
        wc[rank] = pw;
        wm[rank] = pm;
        bk[rank] = pb;
        wh3_p32v_push(pivots, (wh3_pair32){ (uint32_t)col, (uint32_t)rank });
        pphys[n] = ws->perm.p[rank];
        n++;
        rank++;
        col++;
    }
    if (n == 0) {
        flush_word(bits, uw, nrows, ws);
        run->done = true;
        return true;
    }
    for (size_t t = 0; t < n; t++) {
        uint64_t m = before[t];
        if (!m) continue;
        size_t at = wh3_tape_begin(tape, true, base + (uint32_t)pphys[t]);
        while (m) {
            size_t s = wh3_ctz64(m);
            m &= m - 1;
            wh3_tape_push_src(tape, base + (uint32_t)pphys[s]);
        }
        wh3_tape_end_srcs(tape, at);
    }
    size_t gb = run->gb, ge = (size_t)1 << gb;
    size_t ngroups = (n + gb - 1) / gb;
    for (size_t g = 0; g < ngroups; g++) {
        uint32_t tb = tab + (uint32_t)(g * ge);
        for (size_t v = 1; v < ge; v++) {
            size_t low = wh3_ctz64(v);
            if (gb * g + low >= n) continue;
            size_t rest = v & (v - 1);
            uint32_t p = base + (uint32_t)pphys[gb * g + low];
            if (rest == 0) {
                wh3_tape_set1(tape, tb + (uint32_t)v, p);
            } else {
                size_t lg = 63 - (size_t)__builtin_clzll(rest);
                if (lg + gb * g < n) wh3_tape_set2(tape, tb + (uint32_t)v, tb + (uint32_t)rest, p);
            }
        }
    }
    for (size_t i = 0; i < nrows; i++) {
        uint64_t m = ws->blk.p[i];
        if (!m) continue;
        ws->blk.p[i] = 0;
        size_t at = wh3_tape_begin(tape, true, base + ws->perm.p[i]);
        for (size_t g = 0; g < ngroups; g++) {
            size_t v = (size_t)(m >> (gb * g)) & (ge - 1);
            if (v) wh3_tape_push_src(tape, tab + (uint32_t)(g * ge + v));
        }
        wh3_tape_end_srcs(tape, at);
    }
    run->rank = rank;
    run->col = col;
    return false;
}

void wh3_gj_eliminate(uint64_t *bits, size_t uw, size_t u, size_t nrows, size_t eligible, wh3_tape *tape,
                      uint32_t base, wh3_gj_ws *ws, wh3_p32v *pivots)
{
    wh3_gj_run run = wh3_gj_start(nrows, u, tape, ws);
    while (!wh3_gj_block(&run, bits, uw, u, nrows, eligible, tape, base, ws, pivots)) {
    }
}
