/*
 * handshake.c -- initiator side of the Noise IK handshake (spec 3.2-3.4):
 * application offer, ClientHello construction and byte-identical retries,
 * ServerHello processing, Connected and attempt expiry.
 */
#include <string.h>
#include "stp_internal.h"

#define HS_FIRST_RETRY CX_MS(10)
#define HS_RETRY       (CX_MS(2500) + CX_MS(1))   /* strictly > 2.5 s */

/* Offer blocks (3.2.3): count byte, then `slots` LE u64 ids. Noise IK has
 * CX_NOISE_OFFER_IDS (32) slots in 257 bytes, pqIK3 CX_PQ_OFFER_IDS (64)
 * in 513. The block is 1 + 8 * slots bytes. */
void stp_offer_build(uint8_t *offer, int slots, const uint64_t *ids, int n)
{
    memset(offer, 0, 1 + 8 * (size_t)slots);
    if (n < 0) n = 0;
    if (n > slots) n = slots;                   /* callers check: never truncates */
    offer[0] = (uint8_t)n;
    for (int i = 0; i < n; i++)
        cx_wr64(offer + 1 + 8 * i, ids[i]);
}

int stp_offer_parse(const uint8_t *offer, int slots, uint64_t *ids)
{
    int n = offer[0];
    if (n < 1 || n > slots) return -1;
    for (int i = 0; i < n; i++) {
        ids[i] = cx_rd64(offer + 1 + 8 * i);
        if (!ids[i]) return -1;
        for (int j = 0; j < i; j++)
            if (ids[j] == ids[i]) return -1;
    }
    for (size_t i = 1 + 8 * (size_t)n; i < 1 + 8 * (size_t)slots; i++)
        if (offer[i]) return -1;
    return n;
}

bool stp_offer_has(const uint8_t *offer, int slots, uint64_t id)
{
    for (int i = 0; i < offer[0] && i < slots; i++)
        if (cx_rd64(offer + 1 + 8 * i) == id) return true;
    return false;
}

cx_err stp_hs_begin(stp_assoc *a, cx_ns now)
{
    stp_link *l = a->link;
    if (l->pqid) {                              /* pqIK3 (pq_client.c): up to 64 ids */
        stp_offer_build(a->offer, CX_PQ_OFFER_IDS, a->s->alpn, (int)a->s->alpn_n);
        return stp_pq_hs_begin(a, now);
    }
    /* Noise IK carries at most 32 ids: a longer list is a config error, not
     * truncated (cx_stp_connect refuses it up front; this guards the rest). */
    if (a->s->alpn_n > CX_NOISE_OFFER_IDS) return CX_E_ARG;
    stp_offer_build(a->offer, CX_NOISE_OFFER_IDS, a->s->alpn, (int)a->s->alpn_n);
    if (cx_noise_ik_initiator_hello(&a->hs, a->hello, l->s_sec, l->s_pub,
                                    l->ep.key, NULL, a->offer) != 0)
        return CX_E_CRYPTO;
    a->local_prefix = cx_noise_prefix(l->s_pub);
    a->peer_prefix = cx_noise_prefix(l->ep.key);
    a->state = STP_A_HELLO;
    a->hs_sent = 1;
    a->hs_next = now + HS_FIRST_RETRY;
    a->hs_first = now;                          /* H's clock: per attempt, retries keep it */
    a->hs_refused = stp_xmit(a, a->hello, CX_NOISE_HELLO_BYTES) != CX_OK;
    return CX_OK;
}

void stp_hs_service(stp_assoc *a, cx_ns now)
{
    stp_link *l = a->link;
    if (a->state != STP_A_HELLO) return;
    if (l->cand == a) {                         /* redial attempt: its own 30 s (3.17.4) */
        if (now - a->cand_origin > STP_HS_EXPIRE) {
            stp_roam_redial_expired(l, now);
            return;
        }
    } else if (l->restarting && now >= l->restart_deadline) {
        stp_retire(a, CX_STP_EV_CONNECT_FAILED, CX_STP_R_RECONNECT_FAILED);
        return;
    }
    if (l->cand != a && now - l->origin > STP_HS_EXPIRE) {      /* equality still belongs */
        stp_retire(a, CX_STP_EV_CONNECT_FAILED,
                   l->restarting ? CX_STP_R_RECONNECT_FAILED
                                 : CX_STP_R_HANDSHAKE_TIMEOUT);
        return;
    }
    if (l->pqid) {                              /* pqIK3: KeyFetch, paced flights */
        stp_pq_hs_send(a, now);
        return;
    }
    if (now >= a->hs_next) {
        a->hs_refused = stp_xmit(a, a->hello, CX_NOISE_HELLO_BYTES) != CX_OK;   /* same bytes */
        a->hs_sent++;
        a->hs_next = now + HS_RETRY;
        if (a->hs_refused && l->cand == a) {    /* sending blocked: no redial now */
            stp_roam_redial_refused(l);
            return;
        }
    }
}

cx_ns stp_hs_deadline(const stp_assoc *a)
{
    if (a->state != STP_A_HELLO) return STP_NEVER;
    const stp_link *l = a->link;
    cx_ns d = l->pqid ? stp_pq_hs_deadline(a) : a->hs_next;
    if (l->cand == a) {
        cx_ns exp = a->cand_origin + STP_HS_EXPIRE + 1;
        return exp < d ? exp : d;
    }
    cx_ns exp = l->origin + STP_HS_EXPIRE + 1;
    if (exp < d) d = exp;
    if (l->restarting && l->restart_deadline < d) d = l->restart_deadline;
    return d;
}

bool stp_hs_reply(stp_assoc *a, const uint8_t *p, size_t n, cx_ns now)
{
    uint8_t choice[CX_NOISE_CHOICE_BYTES];
    cx_noise_keys k;
    if (cx_noise_ik_initiator_reply(&a->hs, p, n, choice, &k) != 0) return false;
    a->magic2 = cx_rd64(choice);
    if (!stp_offer_has(a->offer, CX_NOISE_OFFER_IDS, a->magic2)) {
        cx_wipe(&k, sizeof k);
        CX_WARN("stp", "link %u: ServerHello chose an unoffered protocol",
                a->link->id);
        return false;
    }
    stp_txkey_init(&a->tx, k.tx);
    stp_rxkey_init(&a->rx, k.rx);
    memcpy(a->hash, k.hash, sizeof a->hash);
    cx_wipe(&k, sizeof k);
    cx_noise_hs_wipe(&a->hs);
    stp_hs_connected(a, now);
    return true;
}

/* The initiator's handshake finished (IK or pqIK3): keys, magic2 and hash
 * are set. Connect, or win the redial (3.17.4). */
void stp_hs_connected(stp_assoc *a, cx_ns now)
{
    /* H (3.16.2), from the attempt's first ClientHello: a reply to a
     * repeated hello can only make it too large, which lengthens the
     * first-flight outage delay (capped at 10 s), never shortens it. Only
     * that delay uses H, never S or V. At least 1 ns: 0 means unknown. */
    a->hs_rtt = now > a->hs_first ? now - a->hs_first : 1;
    a->state = STP_A_CONNECTED;
    if (a->link->cand == a) {                   /* 3.17.4: it replaces the old one */
        stp_roam_redial_won(a->link);
        if (a->link->closed || a->state != STP_A_CONNECTED) return;
    }
    a->link->restarting = false;
    a->link->progress = now;
    stp_live_connected(a, now);
    CX_INFO("stp", "link %u: connected (gen %u, %d hello sends)", a->link->id,
            a->gen, a->hs_sent);

    cx_stp_event ev;
    memset(&ev, 0, sizeof ev);
    ev.kind = CX_STP_EV_CONNECTED;
    ev.link = a->link->id;
    ev.generation = a->gen;
    ev.magic2 = a->magic2;
    memcpy(ev.handshake_hash, a->hash, sizeof ev.handshake_hash);
    stp_emit(a->s, &ev);
}
