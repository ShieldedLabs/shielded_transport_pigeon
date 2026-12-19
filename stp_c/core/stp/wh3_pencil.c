/*
 * wh3_pencil.c -- Wirehair V3 heavy core (C port of Rust pencil.rs).
 */
#include "wh3_pencil.h"
#include "wh3_kernels.h"

typedef struct { uint8_t p, q; uint64_t v, ua, ub; } step_t;
typedef struct { uint8_t start, len; uint64_t cm; } chain_t;

static inline uint64_t parity(uint64_t x) { return (uint64_t)(__builtin_popcountll(x) & 1); }
static inline unsigned msb(uint64_t x) { return 63u - (unsigned)__builtin_clzll(x); }
static inline uint64_t full(size_t n) { return n == 64 ? ~(uint64_t)0 : ((uint64_t)1 << n) - 1; }

void wh3_transpose64(uint64_t a[64])
{
    unsigned j = 32;
    uint64_t m = 0x00000000FFFFFFFFull;
    while (j != 0) {
        unsigned k = 0;
        while (k < 64) {
            uint64_t t = ((a[k] >> j) ^ a[k + j]) & m;
            a[k] ^= t << j;
            a[k + j] ^= t;
            k = (k + j + 1) & ~j;
        }
        j >>= 1;
        m ^= m << j;
    }
}

static void sift(uint64_t v, const uint64_t *piv_vec, const uint64_t *piv_comb, uint64_t *rem_out, uint64_t *cm_out)
{
    uint64_t rem = v, cm = 0;
    while (rem) {
        unsigned m = msb(rem);
        if (!piv_vec[m]) break;
        rem ^= piv_vec[m];
        cm ^= piv_comb[m];
    }
    *rem_out = rem;
    *cm_out = cm;
}

bool wh3_pencil_solve(wh3_tape *tape, size_t h, size_t f, uint64_t *a, uint64_t *b, uint32_t rhs, uint32_t out)
{
    if (f > h) return false;
    if (f == 0) return true;
    uint64_t row_act = full(h), col_act = full(f);
    step_t steps[64];
    size_t nsteps = 0;

    /* 1. Singular-B deflation. */
    for (;;) {
        if (!col_act) break;
        uint64_t colvec[64] = { 0 };
        for (size_t r = 0; r < h; r++)
            if (row_act >> r & 1) colvec[r] = b[r] & col_act;
        wh3_transpose64(colvec);
        uint64_t pv[64] = { 0 }, pc[64] = { 0 };
        uint64_t kernel = 0, cols = col_act;
        while (cols) {
            unsigned j = wh3_ctz64(cols);
            cols &= cols - 1;
            uint64_t vec = colvec[j], comb = (uint64_t)1 << j;
            while (vec) {
                unsigned m = msb(vec);
                if (!pv[m]) {
                    pv[m] = vec;
                    pc[m] = comb;
                    break;
                }
                vec ^= pv[m];
                comb ^= pc[m];
            }
            if (!vec) {
                kernel = comb;
                break;
            }
        }
        if (!kernel) break;
        uint64_t v = kernel, amask = 0, rows = row_act;
        while (rows) {
            unsigned r = wh3_ctz64(rows);
            rows &= rows - 1;
            amask |= parity(a[r] & v) << r;
        }
        if (!amask) return false;
        unsigned p = wh3_ctz64(amask), q = wh3_ctz64(v);
        uint64_t qbit = (uint64_t)1 << q;
        rows = row_act;
        while (rows) {
            unsigned r = wh3_ctz64(rows);
            rows &= rows - 1;
            a[r] = (a[r] & ~qbit) | (((amask >> r) & 1) << q);
            b[r] &= ~qbit;
        }
        uint64_t el = amask & ~((uint64_t)1 << p);
        while (el) {
            unsigned r = wh3_ctz64(el);
            el &= el - 1;
            a[r] ^= a[p];
            b[r] ^= b[p];
            wh3_tape_acc1(tape, rhs + r, rhs + p);
        }
        col_act &= ~qbit;
        row_act &= ~((uint64_t)1 << p);
        steps[nsteps++] = (step_t){ (uint8_t)p, (uint8_t)q, v, a[p] & col_act, b[p] & col_act };
    }

    /* 2. Left inverse of B_core, T = L A_core. */
    size_t mc = (size_t)__builtin_popcountll(col_act);
    uint8_t core_cols[64] = { 0 }, core_idx[64] = { 0 };
    {
        uint64_t c = col_act;
        size_t i = 0;
        while (c) {
            core_cols[i++] = (uint8_t)wh3_ctz64(c);
            c &= c - 1;
        }
    }
    for (size_t i = 0; i < mc; i++) core_idx[core_cols[i]] = (uint8_t)i;
    uint64_t lcomb[64] = { 0 };
    if (mc > 0) {
        uint64_t bb[64] = { 0 }, comb[64] = { 0 };
        uint64_t rows = row_act;
        while (rows) {
            unsigned r = wh3_ctz64(rows);
            rows &= rows - 1;
            bb[r] = b[r] & col_act;
            comb[r] = (uint64_t)1 << r;
        }
        uint64_t unpiv = row_act;
        for (size_t i = 0; i < mc; i++) {
            uint64_t bit = (uint64_t)1 << core_cols[i];
            uint64_t cand = unpiv;
            int pr = -1;
            while (cand) {
                unsigned r = wh3_ctz64(cand);
                cand &= cand - 1;
                if (bb[r] & bit) {
                    pr = (int)r;
                    break;
                }
            }
            if (pr < 0) return false;
            unpiv &= ~((uint64_t)1 << pr);
            uint64_t pb = bb[pr], pcomb = comb[pr];
            unsigned sh = core_cols[i];
            uint64_t others = row_act & ~((uint64_t)1 << pr);
            for (unsigned r = 0; r < 64; r++) {
                uint64_t m = ((uint64_t)0 - ((bb[r] >> sh) & 1)) & ((uint64_t)0 - ((others >> r) & 1));
                bb[r] ^= pb & m;
                comb[r] ^= pcomb & m;
            }
            lcomb[i] = (uint64_t)pr;
        }
        for (size_t i = 0; i < mc; i++) lcomb[i] = comb[lcomb[i]];
    }
    uint64_t t[64] = { 0 };
    for (size_t i = 0; i < mc; i++) {
        uint64_t acc = 0, rows = lcomb[i];
        while (rows) {
            unsigned r = wh3_ctz64(rows);
            rows &= rows - 1;
            acc ^= a[r];
        }
        uint64_t res = 0, bits = acc & col_act;
        while (bits) {
            unsigned j = wh3_ctz64(bits);
            bits &= bits - 1;
            res |= (uint64_t)1 << core_idx[j];
        }
        t[i] = res;
    }

    /* 3. Krylov chains of T. */
    uint64_t w[64] = { 0 }, piv_vec[64] = { 0 }, piv_comb[64] = { 0 };
    chain_t chains[64];
    size_t nchains = 0, kk = 0;
    while (kk < mc) {
        size_t seed = 0;
        while (piv_vec[seed]) seed++;
        size_t start = kk;
        uint64_t v = (uint64_t)1 << seed;
        for (;;) {
            uint64_t rem, cm;
            sift(v, piv_vec, piv_comb, &rem, &cm);
            if (rem) {
                w[kk] = v;
                unsigned m = msb(rem);
                piv_vec[m] = rem;
                piv_comb[m] = cm ^ ((uint64_t)1 << kk);
                kk++;
                uint64_t tvv = 0;
                for (size_t i = 0; i < mc; i++) tvv |= parity(t[i] & v) << i;
                v = tvv;
            } else {
                chains[nchains++] = (chain_t){ (uint8_t)start, (uint8_t)(kk - start), cm };
                break;
            }
        }
    }
    uint64_t g[64] = { 0 };
    for (size_t j = 0; j < mc; j++) {
        uint64_t rem, cm;
        sift((uint64_t)1 << j, piv_vec, piv_comb, &rem, &cm);
        while (cm) {
            unsigned r = wh3_ctz64(cm);
            cm &= cm - 1;
            g[r] ^= lcomb[j];
        }
    }

    /* Data: y' = G rhs. */
    uint32_t y = wh3_tape_alloc(tape, mc);
    uint32_t x = wh3_tape_alloc(tape, mc);
    {
        uint64_t rm[64] = { 0 };
        for (size_t i = 0; i < mc; i++) {
            uint64_t bits = g[i];
            while (bits) {
                unsigned r = wh3_ctz64(bits);
                bits &= bits - 1;
                rm[r] |= (uint64_t)1 << i;
            }
        }
        for (size_t i = 0; i < mc; i++) {
            size_t at = wh3_tape_begin(tape, false, y + (uint32_t)i);
            for (size_t r = 0; r < h; r++)
                if (rm[r] >> i & 1) wh3_tape_push_src(tape, rhs + (uint32_t)r);
            wh3_tape_end_srcs(tape, at);
        }
    }
    for (size_t ci = nchains; ci-- > 0;) {
        size_t start = chains[ci].start, len = chains[ci].len;
        uint64_t cm = chains[ci].cm;
        uint64_t self_mask = (cm >> start) & full(len);
        uint64_t pinv = wh3_kernels_gf64_inv(((uint64_t)1 << len) | self_mask);
        size_t last = start + len - 1;
        uint32_t xl = x + (uint32_t)last;
        wh3_tape_set1(tape, xl, y + (uint32_t)last);
        for (size_t j = last; j-- > start;) wh3_tape_xtime_xor(tape, xl, y + (uint32_t)j);
        wh3_tape_mul(tape, xl, pinv);
        for (size_t j = last; j-- > start;) {
            uint32_t xj = x + (uint32_t)j;
            wh3_tape_set1(tape, xj, y + (uint32_t)j + 1);
            wh3_tape_mulx_xor(tape, xj, x + (uint32_t)j + 1);
            if ((self_mask >> (j + 1 - start)) & 1) wh3_tape_acc1(tape, xj, xl);
        }
        uint64_t dep = cm & full(start);
        while (dep) {
            unsigned r = wh3_ctz64(dep);
            dep &= dep - 1;
            wh3_tape_acc1(tape, y + r, xl);
        }
    }
    {
        uint64_t wm[64] = { 0 };
        for (size_t k2 = 0; k2 < mc; k2++) {
            uint64_t bits = w[k2];
            while (bits) {
                unsigned i = wh3_ctz64(bits);
                bits &= bits - 1;
                wm[core_cols[i]] |= (uint64_t)1 << k2;
            }
        }
        uint64_t cols = col_act;
        while (cols) {
            unsigned c = wh3_ctz64(cols);
            cols &= cols - 1;
            size_t at = wh3_tape_begin(tape, false, out + c);
            uint64_t m = wm[c];
            while (m) {
                unsigned k2 = wh3_ctz64(m);
                m &= m - 1;
                wh3_tape_push_src(tape, x + k2);
            }
            wh3_tape_end_srcs(tape, at);
        }
    }
    for (size_t si = nsteps; si-- > 0;) {
        const step_t *st = &steps[si];
        uint32_t wq = out + st->q, rp = rhs + st->p;
        if (st->ub) {
            size_t at = wh3_tape_begin(tape, false, wq);
            uint64_t bits = st->ub;
            while (bits) {
                unsigned j = wh3_ctz64(bits);
                bits &= bits - 1;
                wh3_tape_push_src(tape, out + j);
            }
            wh3_tape_end_srcs(tape, at);
            wh3_tape_xtime_xor(tape, wq, rp);
        } else {
            wh3_tape_set1(tape, wq, rp);
        }
        size_t at = wh3_tape_begin(tape, true, wq);
        uint64_t bits = st->ua;
        while (bits) {
            unsigned j = wh3_ctz64(bits);
            bits &= bits - 1;
            wh3_tape_push_src(tape, out + j);
        }
        wh3_tape_end_srcs(tape, at);
        bits = st->v & ~((uint64_t)1 << st->q);
        while (bits) {
            unsigned j = wh3_ctz64(bits);
            bits &= bits - 1;
            wh3_tape_acc1(tape, out + j, wq);
        }
    }
    return true;
}
