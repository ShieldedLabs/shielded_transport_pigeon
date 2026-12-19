/*
 * epoch.c -- directional key epochs (spec 3.7).
 *
 * Outbound: one current key; rotation by REKEY when 600 s have elapsed
 * since its first encryption and its own update was confirmed by an ACK
 * receipting a data nonce of the epoch (epoch 0 starts confirmed).
 * Inbound: current, optional previous (retired 10 s after the update) and
 * next = REKEY(current), with the per-space bounds L, Cmin, F, P of 3.7.3.
 */
#include <string.h>
#include "stp_internal.h"

static void rekey_copy(uint8_t out[32], const uint8_t in[32])
{
    memcpy(out, in, 32);
    cx_noise_rekey(out);
}

/* ------------------------------------------------------------- outbound */

void stp_txkey_init(stp_txkey *k, const uint8_t key[32])
{
    memset(k, 0, sizeof *k);
    memcpy(k->key, key, 32);
    k->confirmed = true;                /* epoch 0 needs no confirmation */
}

cx_err stp_txkey_prepare(stp_txkey *k, cx_ns now)
{
    if (!k->used || !k->confirmed || now - k->first_use < STP_REKEY_AGE)
        return CX_OK;
    if (k->e == STP_EPOCH_MAX) return CX_E_CLOSED;
    cx_noise_rekey(k->key);
    k->e++;
    k->used = false;
    k->has_first_data = false;
    k->confirmed = false;
    return CX_OK;
}

void stp_txkey_sealed(stp_txkey *k, int space, uint64_t ctr, cx_ns now)
{
    if (!k->used) { k->used = true; k->first_use = now; }
    if (space == STP_DATA && !k->has_first_data) {
        k->has_first_data = true;
        k->first_data = ctr;
    }
}

void stp_txkey_receipt(stp_txkey *k, uint64_t highest, uint64_t next_data)
{
    if (!k->confirmed && k->has_first_data && highest >= k->first_data &&
        highest < next_data)
        k->confirmed = true;
}

/* -------------------------------------------------------------- inbound */

void stp_rxkey_init(stp_rxkey *k, const uint8_t key[32])
{
    memset(k, 0, sizeof *k);
    memcpy(k->cur, key, 32);
    rekey_copy(k->next, k->cur);
}

void stp_rxkey_expire(stp_rxkey *k, cx_ns now)
{
    if (k->has_prev && now >= k->prev_expiry) {
        cx_wipe(k->prev, 32);
        k->has_prev = false;
    }
}

static int trial(const uint8_t key[32], uint64_t nonce, const uint8_t *pkt,
                 size_t len, uint8_t *pt)
{
    uint8_t n12[CX_AEAD_NONCE_BYTES];
    cx_aead_nonce(n12, nonce);
    return cx_aead_open(pt, key, n12, pkt, STP_HDR, pkt + STP_HDR,
                        len - STP_HDR);
}

static void opt_max(stp_opt *o, uint64_t v)
{
    if (!o->has || v > o->v) { o->v = v; o->has = true; }
}

static void opt_min(stp_opt *o, uint64_t v)
{
    if (!o->has || v < o->v) { o->v = v; o->has = true; }
}

int stp_rxkey_open(stp_rxkey *k, int space, uint64_t ctr, uint64_t nonce,
                   bool phase, const uint8_t *pkt, size_t len, uint8_t *pt,
                   cx_ns now)
{
    stp_rxkey_expire(k, now);
    stp_rxbounds *b = &k->sp[space];

    if (phase == (bool)(k->e & 1)) {
        /* (1) current phase: no other key is tried */
        if (b->F.has && ctr <= b->F.v) return -1;
        if (trial(k->cur, nonce, pkt, len, pt) != 0) return -1;
        opt_max(&b->L, ctr);
        opt_min(&b->Cmin, ctr);
        return 0;
    }

    /* (2) previous key, inside its window */
    if (k->has_prev && (!b->P.has || ctr > b->P.v) &&
        (!b->Cmin.has || ctr < b->Cmin.v)) {
        if (trial(k->prev, nonce, pkt, len, pt) == 0) {
            opt_max(&b->L, ctr);
            opt_max(&b->F, ctr);
            return 0;
        }
    }

    /* (3) next key: an epoch update by the peer */
    if (k->e < STP_EPOCH_MAX && (!b->L.has || ctr > b->L.v)) {
        if (trial(k->next, nonce, pkt, len, pt) != 0) return -1;
        memcpy(k->prev, k->cur, 32);
        memcpy(k->cur, k->next, 32);
        rekey_copy(k->next, k->cur);
        k->has_prev = true;
        k->prev_expiry = now + STP_PREV_KEEP;
        k->e++;
        for (int s = 0; s < 2; s++) {
            k->sp[s].P = k->sp[s].F;
            k->sp[s].F = k->sp[s].L;
            k->sp[s].Cmin.has = false;
        }
        opt_max(&b->L, ctr);
        opt_min(&b->Cmin, ctr);
        return 0;
    }
    return -1;
}
