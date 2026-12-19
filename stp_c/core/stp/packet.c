/*
 * packet.c -- ordinary packet header, counter reconstruction, replay
 * history, sealing and the inbound admission pipeline (spec 3.5, 3.6,
 * 3.10.1).
 */
#include <string.h>
#include "stp_internal.h"

/* ------------------------------------------- 3.6.2 compact reconstruction */

uint64_t stp_reconstruct(const stp_opt *h, uint32_t low31)
{
    uint64_t anchor = h->has ? h->v : 0;
    uint64_t base = (anchor & ~STP_LOW_MASK) | (low31 & STP_LOW_MASK);
    uint64_t cand[3];
    int n = 0;
    if (base >= 0x80000000ull) cand[n++] = base - 0x80000000ull;
    if (base <= STP_NONCE_MAX) cand[n++] = base;
    if (base <= STP_NONCE_MAX - 0x80000000ull) cand[n++] = base + 0x80000000ull;
    uint64_t best = cand[0];
    uint64_t bestd = best > anchor ? best - anchor : anchor - best;
    for (int i = 1; i < n; i++) {
        uint64_t d = cand[i] > anchor ? cand[i] - anchor : anchor - cand[i];
        if (d < bestd || (d == bestd && cand[i] < best)) { best = cand[i]; bestd = d; }
    }
    return best;
}

/* ------------------------------------------------- 3.6.3 replay history */

int stp_hist_check(const stp_hist *h, uint64_t pos)
{
    if (!h->has || pos > h->top) return 0;
    if (h->top - pos >= STP_HIST) return 2;
    return (h->bits[(pos % STP_HIST) / 64] >> (pos % 64)) & 1 ? 1 : 0;
}

bool stp_hist_get(const stp_hist *h, uint64_t pos)
{
    return stp_hist_check(h, pos) == 1;
}

void stp_hist_commit(stp_hist *h, uint64_t pos)
{
    if (!h->has) {
        memset(h->bits, 0, sizeof h->bits);
        h->has = true;
        h->top = pos;
    } else if (pos > h->top) {
        if (pos - h->top >= STP_HIST) {
            memset(h->bits, 0, sizeof h->bits);
        } else {
            for (uint64_t q = h->top + 1; q <= pos; q++) {
                if (q % 64 == 0 && pos - q >= 63) {
                    h->bits[(q % STP_HIST) / 64] = 0;
                    q += 63;
                } else {
                    h->bits[(q % STP_HIST) / 64] &= ~(1ull << (q % 64));
                }
            }
        }
        h->top = pos;
    } else if (h->top - pos >= STP_HIST) {
        return;                         /* stale: never committed */
    }
    h->bits[(pos % STP_HIST) / 64] |= 1ull << (pos % 64);
}

/* --------------------------------------------------------------- output */

cx_err stp_seal_send(stp_assoc *a, int space, const uint8_t *pt, size_t ptlen,
                     cx_ns now, uint64_t *nonce)
{
    uint8_t *o = a->s->obuf;
    if (ptlen + STP_OVERHEAD > STP_UDP_MAX) return CX_E_ARG;
    if (stp_txkey_prepare(&a->tx, now) != CX_OK) {
        CX_WARN("stp", "link %u: send epoch exhausted, closing", a->link->id);
        stp_retire(a, CX_STP_EV_DISCONNECTED, CX_STP_R_PROTOCOL);
        return CX_E_CLOSED;
    }
    uint64_t ctr = a->next_ctr[space];
    if (ctr > STP_NONCE_MAX) {
        CX_WARN("stp", "link %u: nonce space exhausted, closing", a->link->id);
        stp_retire(a, CX_STP_EV_DISCONNECTED, CX_STP_R_PROTOCOL);
        return CX_E_CLOSED;
    }
    uint32_t compact = (uint32_t)(ctr & STP_LOW_MASK) | ((a->tx.e & 1u) << 31);
    cx_wr16(o, a->local_prefix);
    cx_wr32(o + 2, compact);
    uint8_t n12[CX_AEAD_NONCE_BYTES];
    cx_aead_nonce(n12, space == STP_ACKS ? (ctr | STP_ACK_BIT) : ctr);
    cx_aead_seal(o + STP_HDR, a->tx.key, n12, o, STP_HDR, pt, ptlen);
    a->next_ctr[space] = ctr + 1;
    stp_txkey_sealed(&a->tx, space, ctr, now);
    size_t n = ptlen + STP_OVERHEAD;
    a->bytes_out += n;
    /* A local transmit failure is a tolerated local drop: the nonce is
     * committed and the packet counts as sent-and-lost (3.16.1). */
    a->xmit_refused = stp_xmit(a, o, n) != CX_OK;
    *nonce = ctr;
    return CX_OK;
}

cx_err stp_send_data(stp_assoc *a, uint8_t *pt, size_t used, size_t udp_len,
                     int role, void *tx_first, uint32_t tx_n, cx_ns now)
{
    if (udp_len < CX_STP_TU_MIN_SEND || udp_len > STP_UDP_MAX || udp_len == STP_ACK_UDP)
        return CX_E_ARG;
    size_t ptlen = udp_len - STP_OVERHEAD;
    if (used > ptlen) return CX_E_ARG;
    memset(pt + used, 0xff, ptlen - used);      /* 3.5.3 padding */
    uint64_t ctr;
    cx_err e = stp_seal_send(a, STP_DATA, pt, ptlen, now, &ctr);
    if (e != CX_OK) return e;
    a->data_sent++;
    stp_sent_record(a, ctr, udp_len, role, tx_first, tx_n, now);
    stp_live_data_sent(a, role, ctr, now);
    return CX_OK;
}

/* ------------------------------------------------ 3.10.1 admission order */

void stp_input(stp_assoc *a, const uint8_t *p, size_t n, uint8_t ecn, cx_ns now)
{
    if (n >= 6) a->s->work++;           /* pump progress (Rust: should_sleep = false) */
    if (!stp_alive(a) || n > STP_UDP_MAX || n < STP_HDR) return;

    /* (2) handshake dispatch: the special reply header first (3.2.4). */
    if (n == CX_NOISE_REPLY_BYTES && p[2] == 0xff && p[3] == 0xff &&
        p[4] == 0xff && p[5] == 0xff && a->state == STP_A_HELLO) {
        if (!a->srv_hs) stp_hs_reply(a, p, n, now);
        return;
    }
    /* pqIK3 KeyFetch / ServerHello fragments (PROTOCOL.md §3.4, §4.2). */
    if (n == STP_PQ_DGRAM && p[2] == 0xff && p[3] == 0xff && p[4] == 0xff &&
        a->state == STP_A_HELLO) {
        if (!a->srv_hs && a->pqc) stp_pq_reply(a, p, n, now);
        return;
    }
    /* A self-migration attempt's ServerHello (pq_client.c): a fragment for
     * its hs_id; anything else takes the live path below. */
    if (n == STP_PQ_DGRAM && a->pqm && a->state == STP_A_CONNECTED && p[2] == 0xff &&
        p[3] == 0xff && p[4] == 0xff && stp_pq_mig_reply(a, p, n, now))
        return;
    if (p[0] & 1) return;               /* ClientHello: the listener's (server.c) */
    /* A responder awaiting confirmation (3.4.4) takes the initiator's first
     * packet under the new keys; it connects once that authenticates. */
    if (a->state != STP_A_CONNECTED && !a->srv_hs) return;

    /* (3) header and sender prefix */
    if (cx_rd16(p) != a->peer_prefix) return;
    if (n < STP_OVERHEAD) return;

    /* (4) class by exact UDP length (3.5.1) */
    int space = n == STP_ACK_UDP ? STP_ACKS : STP_DATA;
    uint32_t compact = cx_rd32(p + 2);
    bool phase = compact >> 31;

    /* (5) reconstruct against H, then (6) epoch and AEAD (3.7.3) */
    stp_hist *rp = &a->replay[space];
    stp_opt h = { rp->top, rp->has };
    uint64_t ctr = stp_reconstruct(&h, compact & STP_LOW_MASK);
    uint64_t nonce = space == STP_ACKS ? (ctr | STP_ACK_BIT) : ctr;
    uint8_t *pt = a->s->pbuf;
    if (stp_rxkey_open(&a->rx, space, ctr, nonce, phase, p, n, pt, now) != 0)
        return;
    if (a->srv_hs) {
        stp_srv_confirm(a, now);
        if (!stp_alive(a)) return;      /* pbuf is only written by input */
    }
    size_t ptlen = n - STP_OVERHEAD;

    /* (7) class consistency is structural here: data UDP length != 174 so
     * data plaintext != 152, and ACK plaintext is exactly 152.
     * (8)-(9) H update and replay commit (H == Q of the history). */
    if (stp_hist_check(rp, ctr) != 0) return;
    stp_hist_commit(rp, ctr);
    a->bytes_in += n;

    if (space == STP_ACKS) {
        /* (11) ACK semantic validation, then (12) activity refresh */
        /* Rust: an ACK that arrives IP CE-marked is a congestion signal too */
        if (!stp_ack_input(a, pt, (ecn & 3) == 3, now)) return;
        a->st_acks_in++;
        return;
    }

    /* (10) short data spends its nonce but is rejected */
    if (ptlen < STP_MIN_DATA_PT) return;

    /* (12) fresh authenticated admitted peer packet refreshes activity */
    a->last_peer = now;
    if (n > a->tu_in) a->tu_in = (uint16_t)n;

    /* (13) frames, (14) receipt and ACK scheduling unless refused */
    bool withhold = false, app = false;
    if (!stp_frames(a, ctr, pt, ptlen, now, &withhold, &app)) return;
    if (!stp_alive(a)) return;
    if (app) stp_live_app_activity(a, now);
    if (withhold) return;
    /* Rust RateLimits in_* (stp.rs ~11963): an admitted non-padding packet
     * over either meter is CE-marked in the feedback; both meters are charged. */
    a->st_rx++;
    bool cap = false;
    if (pt[0] != 0xff) {
        uint64_t ic = atomic_load_explicit(&a->s->rl_in_conn, memory_order_relaxed);
        uint64_t it = atomic_load_explicit(&a->s->rl_in_total, memory_order_relaxed);
        bool c1 = ic && !cc_receive_cap_admit(&a->in_cap, ic, (uint64_t)now);
        bool c2 = it && !cc_receive_cap_admit(&a->s->in_total, it, (uint64_t)now);
        cap = c1 || c2;
    }
    /* Rust stp.rs ~12875: IP CE, the full app ring and the caps all count
     * into the cumulative CE; the local causes are tallied when not IP CE. */
    bool ecn_marked = (ecn & 3) == 3;
    bool app_full = a->link->app_full;
    if (ecn_marked) a->st_rx_ce++;
    else {
        if (app_full) a->st_rx_app_ce++;
        if (cap) a->st_rx_cap_ce++;
    }
    stp_ack_record(a, ctr, n, ecn_marked || app_full || cap, now);
}
