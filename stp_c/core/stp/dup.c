/*
 * dup.c -- intentional adjacent copies (3.9.1). The first frame byte may
 * carry 0x10 (first copy, canonical = nonce) or 0x20 (second copy,
 * canonical = nonce - 1) on a base kind 1..6. Every other frame byte with
 * such a nibble is stripped too (robust receiver); only the first byte
 * controls suppression. The canonical history is a.canon (STP_HIST
 * window). A duplicate or older canonical identity suppresses only the
 * whole frames of the packet; fragments and symbols are idempotent and are
 * processed. Before a fresh identity is committed every whole frame is
 * reserved (copied out), so a later memory failure cannot lose a message
 * whose copy would then be suppressed.
 */
#include <stdlib.h>
#include <string.h>
#include "stp_internal.h"
#include "rx.h"


uint8_t stp_frame_base(uint8_t k)
{
    uint8_t hi = k & 0xf0, lo = k & 0x0f;
    if ((hi == 0x10 || hi == 0x20) && lo >= 1 && lo <= 6) return lo;
    return k;
}

void stp_dup_end(stp_dup *d)
{
    for (size_t i = d->next; i < d->nres; i++) free(d->res[i]);
    if (d->res != d->inl) free(d->res);
    d->res = d->inl;
    d->nres = d->next = 0;
}

bool stp_dup_begin(stp_assoc *a, uint64_t nonce, const uint8_t *pt, size_t n, stp_dup *d)
{
    memset(d, 0, sizeof *d);
    d->res = d->inl;
    if (n == 0 || stp_frame_base(pt[0]) == pt[0]) return true;      /* not flagged */
    if ((pt[0] & 0xf0) == 0x20 && nonce == 0) {                      /* no original */
        d->skip = true;
        return true;
    }
    uint64_t canon = (pt[0] & 0xf0) == 0x20 ? nonce - 1 : nonce;
    if (stp_hist_check(&a->canon, canon) != 0) {
        d->skip = true;
        return true;
    }
    uint64_t max = a->rxs->cur;
    size_t cap = sizeof d->inl / sizeof d->inl[0];
    for (size_t off = 0; off < n;) {
        uint8_t k = pt[off];
        if (k == STP_K_PAD || n - off < 3) break;
        size_t L = cx_rd16(pt + off + 1);
        if (L > n - off - 3) break;
        if (stp_frame_base(k) == STP_K_WHOLE) {
            if (L > max) break;                 /* the parser stops there */
            if (d->nres == cap) {
                size_t nc = cap * 2;
                uint8_t **nr = malloc(nc * sizeof *nr);
                if (!nr) goto refuse;
                memcpy(nr, d->res, d->nres * sizeof *nr);
                if (d->res != d->inl) free(d->res);
                d->res = nr;
                cap = nc;
            }
            uint8_t *m = malloc(L ? L : 1);
            if (!m) goto refuse;
            memcpy(m, pt + off + 3, L);
            d->res[d->nres++] = m;
        }
        off += 3 + L;
    }
    stp_hist_commit(&a->canon, canon);
    return true;
refuse:
    stp_dup_end(d);
    return false;
}

uint8_t *stp_dup_take(stp_dup *d, const uint8_t *body, size_t L)
{
    if (d->next < d->nres) return d->res[d->next++];
    uint8_t *m = malloc(L ? L : 1);
    if (m) memcpy(m, body, L);
    return m;
}
