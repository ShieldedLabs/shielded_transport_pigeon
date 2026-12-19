/*
 * pq_client.c -- the pqIK3 initiator (PROTOCOL.md "PQ hello" §3.4-§4; Rust
 * stp.rs PqInitiating / service_pq_initiator).
 *
 * A link opened by cx_stp_connect_pq carries its pqIK3 identity (l->pqid)
 * and the responder's 32-byte id in ep.key. Each association attempt:
 *
 *   1. KeyFetch, when the responder's blob is not in the key cache: one
 *      request datagram, resent byte for byte every 200 ms until the first
 *      response fragment arrives; eight response fragments reassembled; the blob must
 *      hash to the id and pass the ML-KEM modulus check before it is cached.
 *      Incomplete 1 s after the response's scheduled copy-3 end (measured
 *      from the first request):
 *      CONNECT_FAILED(KEY_FETCH_FAILED).
 *   2. The ClientHello: message 1 in 30 fragments, three paced copies,
 *      the whole flight restarted 1 s after copy 3's scheduled end, until a
 *      complete ServerHello arrives or the 30 s connect deadline passes.
 *   3. The ServerHello: 26 fragments, first copy of each index kept. A
 *      complete one that does not decrypt is dropped and the flight
 *      restarted (same bytes); one that does connects, as for IK (the
 *      first packet confirms, 3.4.4).
 *
 * Hourly self-migration (PROTOCOL.md; Rust PqMigration / service_pq_migration
 * / pq_migration_reply): a connected pqIK3 initiator association keeps the
 * responder's keys (a->pqm). cfg.pq_migrate_ms after it was established, and
 * then one interval after each attempt started, it sends a fresh ClientHello
 * (new hs_id and ephemerals, offer = the live application only) from its own
 * socket while staying fully live. ServerHello fragments for that hs_id are
 * taken before the live packet path. A complete ServerHello that decrypts
 * and chooses the same application makes a fresh association
 * (stp_assoc_successor: same link and socket, new generation, nothing carried
 * over); the old one ends DISCONNECTED(REPLACED) after its other events, then
 * CONNECTED. One that does not decrypt restarts the flight; an attempt that
 * outlives cfg.pq_migrate_timeout_ms, or a different application, is dropped
 * silently.
 */
#include <stdlib.h>
#include <string.h>

#include "stp_internal.h"

enum { PH_FETCH = 1, PH_HELLO = 2 };

struct stp_pq_cli {
    uint8_t phase;
    uint8_t hs_id[STP_PQ_HSID];
    uint32_t have;                      /* fragments of the KF response / ServerHello */
    stp_pq_pacer pacer;                 /* the ClientHello flight */
    cx_ns fetch_fail;                   /* KeyFetch deadline (from the first request) */
    cx_ns kf_last;                      /* when the KeyFetchRequest last went out */
    cx_pq_initiator ini;
    cx_pq_peer peer;                    /* responder blob (KeyFetch reassembly first) */
    uint8_t msg1[CX_PQ_MSG1_BYTES];
    uint8_t msg2[CX_PQ_MSG2_BYTES];
};

/* ---- key cache (§4.3): LRU of up to 1024 validated blobs by id ---- */

struct stp_pq_cache {
    uint32_t n;
    uint64_t tick;
    struct { uint64_t used; cx_pq_peer *peer; } e[STP_PQ_CACHE_SLOTS];
};

const cx_pq_peer *stp_pq_cache_get(cx_stp *s, const uint8_t id[CX_PQ_ID_BYTES])
{
    struct stp_pq_cache *c = s->pqcache;
    if (!c) return NULL;
    for (uint32_t i = 0; i < c->n; i++)
        if (memcmp(c->e[i].peer->id, id, CX_PQ_ID_BYTES) == 0) {
            c->e[i].used = ++c->tick;
            return c->e[i].peer;
        }
    return NULL;
}

void stp_pq_cache_put(cx_stp *s, const cx_pq_peer *peer)
{
    if (stp_pq_cache_get(s, peer->id)) return;
    struct stp_pq_cache *c = s->pqcache;
    if (!c && !(c = s->pqcache = calloc(1, sizeof *c))) return;
    uint32_t slot = c->n;
    if (c->n == STP_PQ_CACHE_SLOTS) {           /* evict the least recently used */
        slot = 0;
        for (uint32_t i = 1; i < c->n; i++)
            if (c->e[i].used < c->e[slot].used) slot = i;
    } else {
        cx_pq_peer *p = malloc(sizeof *p);
        if (!p) return;
        c->e[slot].peer = p;
        c->n++;
    }
    *c->e[slot].peer = *peer;
    c->e[slot].used = ++c->tick;
}

void stp_pq_cache_free(cx_stp *s)
{
    struct stp_pq_cache *c = s->pqcache;
    if (!c) return;
    for (uint32_t i = 0; i < c->n; i++) free(c->e[i].peer);
    free(c);
    s->pqcache = NULL;
}

cx_err cx_stp_pq_add_peer(cx_stp *s, const uint8_t *blob, size_t len,
                          uint8_t id_out[CX_PQ_ID_BYTES])
{
    cx_pq_peer p;
    if (!s || !blob) return CX_E_ARG;
    if (cx_pq_peer_from_blob(&p, blob, len) != 0) return CX_E_ARG;
    stp_pq_cache_put(s, &p);
    if (id_out) memcpy(id_out, p.id, CX_PQ_ID_BYTES);
    return CX_OK;
}

/* ---- the attempt ---- */

void stp_pq_cli_free(stp_assoc *a)
{
    if (a->pqc) {
        cx_wipe(a->pqc, sizeof *a->pqc);
        free(a->pqc);
        a->pqc = NULL;
    }
}

void stp_pq_mig_free(stp_assoc *a)
{
    if (!a->pqm) return;
    cx_wipe(a->pqm, sizeof *a->pqm);
    free(a->pqm);
    a->pqm = NULL;
}

static cx_ns fetch_window(void)
{
    cx_ns t = 2 * STP_PQ_COPY_GAP;
    for (int c = 0; c < 3; c++) t += STP_PQ_KF_FRAGS * stp_pq_spacing[c];
    return t + STP_PQ_KF_FAIL;
}

static cx_err hello_start(stp_assoc *a, cx_ns now)
{
    struct stp_pq_cli *q = a->pqc;
    if (cx_random(q->hs_id, sizeof q->hs_id) != CX_OK) return CX_E_CRYPTO;
    if (cx_pq_initiator_write1(&q->ini, a->link->pqid, &q->peer, a->offer,
                               NULL, NULL, q->msg1) != 0)
        return CX_E_CRYPTO;
    q->phase = PH_HELLO;
    q->have = 0;
    stp_pq_pacer_start(&q->pacer, STP_PQ_CH_FRAGS, now);
    return CX_OK;
}

cx_err stp_pq_hs_begin(stp_assoc *a, cx_ns now)
{
    stp_link *l = a->link;
    if (!a->pqc && !(a->pqc = calloc(1, sizeof *a->pqc))) return CX_E_NOMEM;
    struct stp_pq_cli *q = a->pqc;
    a->local_prefix = cx_noise_prefix(l->pqid->pub.id);
    a->peer_prefix = cx_noise_prefix(l->ep.key);
    a->state = STP_A_HELLO;
    a->hs_sent = 0;
    a->hs_first = now;
    a->hs_next = STP_NEVER;
    const cx_pq_peer *known = stp_pq_cache_get(a->s, l->ep.key);
    if (known) {
        q->peer = *known;
        cx_err e = hello_start(a, now);
        if (e != CX_OK) return e;
        stp_pq_hs_send(a, now);
        return CX_OK;
    }
    uint8_t d[STP_PQ_DGRAM];
    stp_pq_kf_req(d, l->ep.key);
    q->phase = PH_FETCH;
    q->have = 0;
    q->fetch_fail = now + fetch_window();
    q->kf_last = now;
    a->hs_refused = stp_xmit(a, d, sizeof d) != CX_OK;
    CX_INFO("stp", "link %u: pqIK3 KeyFetch", l->id);
    return CX_OK;
}

void stp_pq_hs_send(stp_assoc *a, cx_ns now)
{
    struct stp_pq_cli *q = a->pqc;
    stp_link *l = a->link;
    if (!q) return;
    if (q->phase == PH_FETCH) {
        if (now >= q->fetch_fail) {
            CX_WARN("stp", "link %u: pqIK3 KeyFetch failed", l->id);
            if (l->cand == a) stp_roam_redial_refused(l);
            else stp_retire(a, CX_STP_EV_CONNECT_FAILED, CX_STP_R_KEY_FETCH_FAILED);
            return;
        }
        /* Resend the identical request while no response fragment has
         * arrived (lost, or dropped by the responder's KeyFetch rate limit). */
        if (q->have == 0 && now >= q->kf_last + STP_PQ_KF_RESEND) {
            uint8_t d[STP_PQ_DGRAM];
            stp_pq_kf_req(d, l->ep.key);
            q->kf_last = now;
            a->hs_refused = stp_xmit(a, d, sizeof d) != CX_OK;
            if (a->hs_refused && l->cand == a) stp_roam_redial_refused(l);
        }
        return;
    }
    if (stp_pq_pacer_finished(&q->pacer) && now >= stp_pq_pacer_end(&q->pacer) + STP_PQ_CH_RETRY) {
        q->have = 0;                            /* a fresh flight, a fresh ServerHello */
        stp_pq_pacer_start(&q->pacer, STP_PQ_CH_FRAGS, now);
    }
    int i;
    uint8_t d[STP_PQ_DGRAM];
    while ((i = stp_pq_pacer_next(&q->pacer, now)) >= 0) {
        stp_pq_ch_frag(d, q->msg1, q->hs_id, (unsigned)i);
        a->hs_refused = stp_xmit(a, d, sizeof d) != CX_OK;
        if (i == 0) a->hs_sent++;               /* flights started */
        if (a->hs_refused && l->cand == a) {    /* sending blocked: no redial now */
            stp_roam_redial_refused(l);
            return;
        }
    }
}

cx_ns stp_pq_hs_deadline(const stp_assoc *a)
{
    const struct stp_pq_cli *q = a->pqc;
    if (!q) return STP_NEVER;
    if (q->phase == PH_FETCH) {
        cx_ns resend = q->kf_last + STP_PQ_KF_RESEND;
        return q->have == 0 && resend < q->fetch_fail ? resend : q->fetch_fail;
    }
    if (stp_pq_pacer_running(&q->pacer)) return stp_pq_pacer_due(&q->pacer);
    if (stp_pq_pacer_finished(&q->pacer)) return stp_pq_pacer_end(&q->pacer) + STP_PQ_CH_RETRY;
    return STP_NEVER;
}

static void fetched(stp_assoc *a, cx_ns now)
{
    struct stp_pq_cli *q = a->pqc;
    stp_link *l = a->link;
    int rc = cx_pq_peer_from_blob_with_id(&q->peer, q->peer.blob, CX_PQ_BLOB_BYTES, l->ep.key);
    if (rc != 0) {                              /* wrong or malformed blob */
        CX_WARN("stp", "link %u: pqIK3 KeyFetch returned a bad blob (%d)", l->id, rc);
        if (l->cand == a) stp_roam_redial_refused(l);
        else stp_retire(a, CX_STP_EV_CONNECT_FAILED, CX_STP_R_KEY_FETCH_FAILED);
        return;
    }
    stp_pq_cache_put(a->s, &q->peer);
    if (hello_start(a, now) != CX_OK) {
        stp_retire(a, CX_STP_EV_CONNECT_FAILED, CX_STP_R_PROTOCOL);
        return;
    }
    stp_pq_hs_send(a, now);
}

static void mig_arm(stp_assoc *a, const cx_pq_peer *peer, cx_ns now);

/* The transport keys of a completed handshake (as IK: one REKEY each way). */
static void install(stp_assoc *a, cx_pq_established *est, uint64_t magic2)
{
    a->magic2 = magic2;
    stp_tx_set_pq(a);
    cx_noise_rekey(est->i2r);
    cx_noise_rekey(est->r2i);
    stp_txkey_init(&a->tx, est->i2r);
    stp_rxkey_init(&a->rx, est->r2i);
    memset(a->hash, 0, sizeof a->hash);
    memcpy(a->hash, est->hash, CX_PQ_HASH_BYTES);
    cx_wipe(est, sizeof *est);
}

bool stp_pq_reply(stp_assoc *a, const uint8_t *p, size_t n, cx_ns now)
{
    struct stp_pq_cli *q = a->pqc;
    uint16_t prefix;
    const uint8_t *slice, *hs_id;
    int i;
    if (q->phase == PH_FETCH) {
        if ((i = stp_pq_kf_parse(p, n, &prefix, &slice)) < 0 || prefix != a->peer_prefix) return false;
        if (q->have & (1u << i)) return false;  /* first copy kept */
        stp_pq_place(q->peer.blob, CX_PQ_BLOB_BYTES, STP_PQ_KF_SLICE, (unsigned)i, slice);
        q->have |= 1u << i;
        if (q->have == STP_PQ_ALL_KF) fetched(a, now);
        return true;
    }
    if ((i = stp_pq_sh_parse(p, n, &prefix, &hs_id, &slice)) < 0 || prefix != a->peer_prefix ||
        memcmp(hs_id, q->hs_id, STP_PQ_HSID) != 0)
        return false;
    if (q->have & (1u << i)) return false;
    stp_pq_place(q->msg2, CX_PQ_MSG2_BYTES, STP_PQ_SH_SLICE, (unsigned)i, slice);
    q->have |= 1u << i;
    if (q->have != STP_PQ_ALL_SH) return true;

    cx_pq_established est;
    uint8_t choice[CX_PQ_CHOICE_BYTES];
    uint64_t magic2 = 0;
    bool ok = cx_pq_initiator_read2(&q->ini, q->msg2, CX_PQ_MSG2_BYTES, &est, choice) == 0;
    if (ok) {
        magic2 = cx_rd64(choice);
        if (!stp_offer_has(a->offer, CX_PQ_OFFER_IDS, magic2)) {
            CX_WARN("stp", "link %u: pqIK3 ServerHello chose an unoffered protocol", a->link->id);
            ok = false;
        }
    }
    if (!ok) {                                  /* drop it, send the same flight again */
        cx_wipe(&est, sizeof est);
        q->have = 0;
        stp_pq_pacer_start(&q->pacer, STP_PQ_CH_FRAGS, now);
        stp_pq_hs_send(a, now);
        return false;
    }
    install(a, &est, magic2);
    cx_pq_peer peer = q->peer;
    stp_pq_cli_free(a);
    mig_arm(a, &peer, now);
    cx_wipe(&peer, sizeof peer);
    stp_hs_connected(a, now);
    return true;
}

/* ---- hourly self-migration ---- */

static cx_ns mig_interval(const cx_stp *s)
{
    return s->cfg.pq_migrate_ms ? CX_MS((cx_ns)s->cfg.pq_migrate_ms) : CX_SEC(3600);
}

static cx_ns mig_timeout(const cx_stp *s)
{
    return s->cfg.pq_migrate_timeout_ms ? CX_MS((cx_ns)s->cfg.pq_migrate_timeout_ms) : STP_HS_EXPIRE;
}

static void mig_arm(stp_assoc *a, const cx_pq_peer *peer, cx_ns now)
{
    if (!a->pqm && !(a->pqm = calloc(1, sizeof *a->pqm))) {
        CX_WARN("stp", "link %u: no memory for pqIK3 self-migration", a->link->id);
        return;
    }
    a->pqm->peer = *peer;
    a->pqm->phase = 0;
    a->pqm_due = now + mig_interval(a->s);
    a->pqm_deadline = STP_NEVER;
}

static void mig_drop(stp_assoc *a)
{
    struct stp_pq_cli *q = a->pqm;
    q->phase = 0;
    stp_pq_pacer_stop(&q->pacer);
    cx_wipe(&q->ini, sizeof q->ini);
    a->pqm_deadline = STP_NEVER;
}

static void mig_send(stp_assoc *a, cx_ns now)
{
    struct stp_pq_cli *q = a->pqm;
    if (stp_pq_pacer_finished(&q->pacer) && now >= stp_pq_pacer_end(&q->pacer) + STP_PQ_CH_RETRY) {
        q->have = 0;
        stp_pq_pacer_start(&q->pacer, STP_PQ_CH_FRAGS, now);
    }
    int i;
    uint8_t d[STP_PQ_DGRAM];
    while ((i = stp_pq_pacer_next(&q->pacer, now)) >= 0) {
        stp_pq_ch_frag(d, q->msg1, q->hs_id, (unsigned)i);
        (void)stp_xmit(a, d, sizeof d);
    }
}

void stp_pq_mig_service(stp_assoc *a, cx_ns now)
{
    struct stp_pq_cli *q = a->pqm;
    if (!q || a->state != STP_A_CONNECTED) return;
    if (q->phase == PH_HELLO) {
        if (now >= a->pqm_deadline) {
            CX_INFO("stp", "link %u gen %u: pqIK3 self-migration timed out", a->link->id, a->gen);
            mig_drop(a);
            return;
        }
        mig_send(a, now);
        return;
    }
    if (now < a->pqm_due) return;
    a->pqm_due = now + mig_interval(a->s);
    /* not while a redial attempt is in flight (3.17.4), the path is down or
     * the association runs over a J4T6 relay (not supported here):
     * the next interval tries again */
    if (a->link->cand || a->outage || a->via_relay || !a->link->pqid) return;
    uint8_t offer[CX_PQ_OFFER_BYTES];
    stp_offer_build(offer, CX_PQ_OFFER_IDS, &a->magic2, 1);
    if (cx_random(q->hs_id, sizeof q->hs_id) != CX_OK ||
        cx_pq_initiator_write1(&q->ini, a->link->pqid, &q->peer, offer, NULL, NULL, q->msg1) != 0) {
        CX_WARN("stp", "link %u: pqIK3 self-migration could not start", a->link->id);
        return;
    }
    q->phase = PH_HELLO;
    q->have = 0;
    a->pqm_start = now;
    a->pqm_deadline = now + mig_timeout(a->s);
    CX_INFO("stp", "link %u gen %u: pqIK3 self-migration", a->link->id, a->gen);
    stp_pq_pacer_start(&q->pacer, STP_PQ_CH_FRAGS, now);
    mig_send(a, now);
}

cx_ns stp_pq_mig_deadline(const stp_assoc *a)
{
    const struct stp_pq_cli *q = a->pqm;
    if (!q) return STP_NEVER;
    if (q->phase != PH_HELLO) return a->pqm_due;
    cx_ns d = a->pqm_deadline;
    if (stp_pq_pacer_running(&q->pacer)) {
        cx_ns x = stp_pq_pacer_due(&q->pacer);
        if (x < d) d = x;
    } else if (stp_pq_pacer_finished(&q->pacer)) {
        cx_ns x = stp_pq_pacer_end(&q->pacer) + STP_PQ_CH_RETRY;
        if (x < d) d = x;
    }
    return d;
}

bool stp_pq_mig_reply(stp_assoc *a, const uint8_t *p, size_t n, cx_ns now)
{
    struct stp_pq_cli *q = a->pqm;
    uint16_t prefix;
    const uint8_t *slice, *hs_id;
    int i;
    if (!q || q->phase != PH_HELLO) return false;
    if ((i = stp_pq_sh_parse(p, n, &prefix, &hs_id, &slice)) < 0 || prefix != a->peer_prefix ||
        memcmp(hs_id, q->hs_id, STP_PQ_HSID) != 0)
        return false;
    if (q->have & (1u << i)) return true;
    stp_pq_place(q->msg2, CX_PQ_MSG2_BYTES, STP_PQ_SH_SLICE, (unsigned)i, slice);
    q->have |= 1u << i;
    if (q->have != STP_PQ_ALL_SH) return true;

    cx_pq_established est;
    uint8_t choice[CX_PQ_CHOICE_BYTES];
    if (cx_pq_initiator_read2(&q->ini, q->msg2, CX_PQ_MSG2_BYTES, &est, choice) != 0) {
        q->have = 0;                            /* drop it, send the same flight again */
        stp_pq_pacer_start(&q->pacer, STP_PQ_CH_FRAGS, now);
        mig_send(a, now);
        return true;
    }
    if (cx_rd64(choice) != a->magic2) {         /* a different application: fails silently */
        cx_wipe(&est, sizeof est);
        CX_INFO("stp", "link %u: pqIK3 self-migration: another application chosen", a->link->id);
        mig_drop(a);
        return true;
    }
    stp_link *l = a->link;
    if (l->cand) stp_roam_redial_cancel(l);     /* the migration supersedes a redial */
    stp_assoc *c = stp_assoc_successor(a);
    if (!c) {
        cx_wipe(&est, sizeof est);
        mig_drop(a);
        return true;
    }
    c->local_prefix = a->local_prefix;
    c->peer_prefix = a->peer_prefix;
    c->hs_first = a->pqm_start;
    c->hs_sent = 1;
    c->migrated = true;
    install(c, &est, a->magic2);
    cx_pq_peer peer = q->peer;
    mig_drop(a);
    mig_arm(c, &peer, now);
    cx_wipe(&peer, sizeof peer);
    l->cand = c;                                /* stp_hs_connected: it replaces l->a */
    stp_hs_connected(c, now);
    return true;
}
