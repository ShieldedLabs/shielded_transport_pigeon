/*
 * assoc.c -- the cx_stp object: links, association lifecycle, the public
 * API of cx_stp.h, event emission, socket I/O and the service loop.
 *
 * Lifetime: an association that is retired or closed is moved to a zombie
 * list and a closed link is flagged; both are freed by a sweep when no
 * cx_stp entry point is active (s->depth == 0), so event callbacks may call
 * cx_stp_send / cx_stp_close freely.
 */
#include <assert.h>
#ifdef _WIN32
#include <winsock2.h>   /* struct pollfd, POLLIN (WSAPoll) */
#else
#include <poll.h>
#endif
#include <stdlib.h>
#include <string.h>
#include "stp_internal.h"
#include "cx_netwatch.h"
#include "rx.h"
#include "stp_tx.h"
#include <stdio.h>

cx_ns stp_now(void) { return cx_now(); }

/* --------------------------------------------------------------- events */

void stp_emit(cx_stp *s, cx_stp_event *ev)
{
    if (s->fn) {
        s->fn(s->ctx, ev);
    } else if (ev->kind == CX_STP_EV_MESSAGE) {
        free(ev->msg);
    }
}

bool stp_deliver(stp_assoc *a, uint8_t *msg, size_t n)
{
    if (!stp_alive(a)) { free(msg); return false; }
    cx_stp_event ev;
    memset(&ev, 0, sizeof ev);
    ev.kind = CX_STP_EV_MESSAGE;
    ev.link = a->link->id;
    ev.generation = a->gen;
    ev.msg = msg;
    ev.msg_len = n;
    atomic_fetch_add_explicit(&a->s->ctr.received, 1, memory_order_relaxed);
    stp_emit(a->s, &ev);
    return stp_alive(a);
}

/* ----------------------------------------------------------- lifecycle */

static void assoc_free(stp_assoc *a)
{
    stp_tx_free(a, false);
    stp_rx_free(a);
    stp_sent_free(a);
    if (a->udp) cx_udp_close(a->udp);
    cx_noise_hs_wipe(&a->hs);
    stp_pq_cli_free(a);
    stp_pq_mig_free(a);
    stp_pq_srv_free(a);
    cx_wipe(a, sizeof *a);
    free(a);
}

void stp_assoc_free(stp_assoc *a) { assoc_free(a); }

static void zombify(stp_assoc *a)
{
    stp_link *l = a->link;
    if (l->srv) stp_srv_zombify(a);
    a->state = STP_A_DEAD;
    if (l->a == a) l->a = NULL;
    if (l->cand == a) l->cand = NULL;
    cx_wipe(&a->tx, sizeof a->tx);
    cx_wipe(&a->rx, sizeof a->rx);
    a->znext = a->s->zombies;
    a->s->zombies = a;
}

void stp_zombify(stp_assoc *a) { zombify(a); }

void stp_retire(stp_assoc *a, cx_stp_event_kind ev_kind, cx_stp_reason why)
{
    if (a->state == STP_A_DEAD) return;
    stp_link *l = a->link;
    cx_stp *s = a->s;
    bool main = l->a == a;
    bool told = !l->srv || a->srv_told;        /* a responder's unconfirmed one is unseen */
    zombify(a);
    if (main && !l->srv) stp_roam_redial_cancel(l);    /* 3.17.4: no redial outlives it */
    if (l->closed) { stp_tx_free(a, false); return; }
    stp_tx_free(a, true);                       /* SENT(false) first */
    if (main && l->srv && (!ev_kind || !told || l->closed)) {
        stp_srv_peer_gone(l);                   /* the peer leaves with it */
        return;
    }
    if (!ev_kind || !told || l->closed) return;
    if (ev_kind == CX_STP_EV_CONNECT_FAILED) l->restarting = false;
    CX_INFO("stp", "link %u gen %u: %s reason %d", l->id, a->gen,
            ev_kind == CX_STP_EV_DISCONNECTED ? "disconnected" : "connect failed",
            (int)why);
    cx_stp_event ev;
    memset(&ev, 0, sizeof ev);
    ev.kind = ev_kind;
    ev.link = l->id;
    ev.generation = a->gen;
    ev.reason = why;
    stp_emit(s, &ev);
    if (main && l->srv && !l->closed) stp_srv_peer_gone(l);
}

static cx_err assoc_start(stp_link *l, cx_ns now, bool cand)
{
    cx_stp *s = l->s;
    bool br = !cand && stp_br_wanted(s, l);
    if (br && !s->cfg.i4t6) return CX_E_UNSUPPORTED;     /* no broker configured */
    stp_assoc *a = calloc(1, sizeof *a);
    if (!a) return CX_E_NOMEM;
    a->link = l;
    a->s = s;
    a->sent = calloc(STP_SENT_PAGES, sizeof *a->sent);
    if (!a->sent) { free(a); return CX_E_NOMEM; }
    stp_ack_init(a);
    if (!s->use_pipe && !br) {
        cx_err e = cx_udp_open(&l->ep.host, l->ep.port, &a->udp);
        if (e != CX_OK) {
            stp_sent_free(a);
            free(a);
            return e;
        }
        (void)cx_udp_ecn(a->udp);          /* ECT(0) out, CE in (best effort) */
    }
    if (stp_rx_init(a) != CX_OK || stp_tx_init(a) != CX_OK) {
        assoc_free(a);
        return CX_E_NOMEM;
    }
    a->gen = ++l->gen;
    if (cand) {                 /* 3.17.4: beside l->a, which stays */
        a->cand_origin = now;
        l->cand = a;
        cx_err e = stp_hs_begin(a, now);
        if (e != CX_OK) {
            l->cand = NULL;
            assoc_free(a);
        }
        return e;
    }
    l->a = a;
    cx_err e = br ? stp_br_attach(a, now) : stp_hs_begin(a, now);
    if (e != CX_OK) {
        l->a = NULL;
        assoc_free(a);
        return e;
    }
    stp_roam_baseline(l);       /* 3.17.1: this association's own source */
    return CX_OK;
}

cx_err stp_assoc_start(stp_link *l, cx_ns now) { return assoc_start(l, now, false); }

/* pqIK3 self-migration (pq_client.c): a fresh association of old's link on
 * old's socket, which it takes over (old keeps running until the caller
 * retires it, sending into nothing). Nothing else carries over. The caller
 * installs keys, sets l->cand to it and calls stp_hs_connected. */
stp_assoc *stp_assoc_successor(stp_assoc *old)
{
    stp_link *l = old->link;
    stp_assoc *a = calloc(1, sizeof *a);
    if (!a) return NULL;
    a->link = l;
    a->s = l->s;
    a->sent = calloc(STP_SENT_PAGES, sizeof *a->sent);
    if (!a->sent) { free(a); return NULL; }
    stp_ack_init(a);
    if (stp_rx_init(a) != CX_OK || stp_tx_init(a) != CX_OK) {
        assoc_free(a);
        return NULL;
    }
    a->gen = ++l->gen;
    a->udp = old->udp;
    old->udp = NULL;
    a->state = STP_A_HELLO;
    return a;
}
cx_err stp_assoc_start_cand(stp_link *l, cx_ns now) { return assoc_start(l, now, true); }

static cx_err xmit(stp_assoc *a, const uint8_t *p, size_t n)
{
    cx_stp *s = a->s;
    if (a->link->srv) return stp_srv_xmit(a, p, n);
    if (s->use_pipe) return s->pipe.send ? s->pipe.send(s->pipe.ctx, a->link->id, p, n) : CX_OK;
    if (a->via_br) return stp_br_send(a, p, n);
    if (!a->udp) return CX_E_CLOSED;
    return a->tx_tc ? cx_udp_send_tc(a->udp, p, n, a->tx_tc) : cx_udp_send(a->udp, p, n);
}

cx_err stp_xmit(stp_assoc *a, const uint8_t *p, size_t n)
{
    cx_err e = xmit(a, p, n);
    if (e != CX_OK) a->st_send_drops++;         /* Rust local_send_drops */
    return e;
}

void stp_service(stp_assoc *a, cx_ns now)
{
    if (!stp_alive(a)) return;
    if (a->br_wait) { stp_br_wait_service(a, now); return; }
    if (a->state == STP_A_HELLO) {
        if (a->srv_hs) stp_srv_hs_service(a, now);
        else stp_hs_service(a, now);
        return;
    }
    stp_rxkey_expire(&a->rx, now);
    if (a->state == STP_A_CONNECTED && a->txs) {
        /* receive moderation (Rust stp.rs pump walk): the path's min RTT;
         * an active connection's pacing quantum caps the hold */
        stp_rxmod_path(&a->s->rxm, a->txs->cc.target_min_rtt);
        if (stp_tx_active(a)) {
            uint64_t q = cc_pace_quantum(&a->txs->cc.s);
            if (q < a->s->rx_hold_cap) a->s->rx_hold_cap = q;
        }
    }
    stp_sent_service(a, now);
    if (stp_alive(a)) stp_rx_service(a, now);
    if (stp_alive(a) && !a->outage) stp_tx_pump(a, now);
    if (stp_alive(a)) stp_live_service(a, now);
    if (stp_alive(a)) stp_ack_service(a, now);
    if (stp_alive(a) && a->pqm) stp_pq_mig_service(a, now);
}

static cx_ns mind(cx_ns x, cx_ns y) { return x < y ? x : y; }

cx_ns stp_assoc_deadline(const stp_assoc *a)
{
    if (a->state == STP_A_DEAD) return STP_NEVER;
    if (a->br_wait) {                           /* bridge readiness wakes via its fd */
        cx_ns d = a->link->origin + STP_HS_EXPIRE + 1;
        return a->link->restarting ? mind(d, a->link->restart_deadline) : d;
    }
    if (a->state == STP_A_HELLO) return a->srv_hs ? stp_srv_hs_deadline(a) : stp_hs_deadline(a);
    cx_ns d = stp_ack_deadline(a);
    d = mind(d, stp_sent_deadline(a));
    d = mind(d, stp_live_deadline(a));
    d = mind(d, stp_rx_deadline(a));
    if (!a->outage) d = mind(d, stp_tx_deadline(a));
    if (a->rx.has_prev) d = mind(d, a->rx.prev_expiry);
    if (a->pqm) d = mind(d, stp_pq_mig_deadline(a));
    return d;
}

/* ------------------------------------------------------------- sweeping */

static void link_free(stp_link *l);

static void sweep(cx_stp *s)
{
    if (s->depth > 0) return;
    while (s->zombies) {
        stp_assoc *a = s->zombies;
        s->zombies = a->znext;
        assoc_free(a);
    }
    stp_link **pp = &s->links;
    while (*pp) {
        stp_link *l = *pp;
        if (l->closed) {
            *pp = l->next;
            link_free(l);
        } else {
            pp = &l->next;
        }
    }
    stp_br_sweep(s);
    if (s->srv) stp_srv_sweep(s);
}

static stp_link *find(const cx_stp *s, cx_link_id id)
{
    for (stp_link *l = s->links; l; l = l->next)
        if (l->id == id && !l->closed) return l;
    if (!s->srv) return NULL;
    stp_link *l = stp_srv_find(s, id);         /* an accepted peer */
    if (l) stp_srv_mark(l);                     /* the caller may change its deadline */
    return l;
}

/* A fresh link id: never 0 and never one a live (or not yet swept) link
 * still holds, so (link, generation) names one association even after the
 * 32-bit counter wraps. */
cx_link_id stp_link_id_new(cx_stp *s)
{
    for (;;) {
        cx_link_id id = s->next_id++;
        if (!id) continue;
        bool used = false;
        for (const stp_link *l = s->links; l && !used; l = l->next) used = l->id == id;
        if (!used && s->srv) used = stp_srv_find(s, id) != NULL;
        if (!used) return id;
    }
}

/* ------------------------------------------------- app->pump control ring */

/* One control, admitted on any thread, applied by the pump in ring order
 * (Brevis stp_endpoint_try_receive_maximum). It names its association by
 * link and handshake hash: a restart, reconnect or replacement in between
 * makes it STALE instead of landing on the newer association. */
typedef struct stp_ctl {
    uint32_t kind;                              /* STP_CTL_RMAX, STP_CTL_LISTEN */
    uint32_t slot;                              /* LISTEN: the listen slot */
    cx_link_id link;
    uint8_t hash[64];
    uint64_t bytes;
    uint64_t token;
} stp_ctl;

enum { STP_CTL_RMAX = 0, STP_CTL_LISTEN = 1 };

/* Admit one record; under ctl_mu so ctl_seq numbers records in ring order. */
static cx_err ctl_push_locked(cx_stp *s, const stp_ctl *c)
{
    cx_err e = cx_chan_push(s->ctl, c);
    if (e == CX_OK) s->ctl_seq++;
    return e;
}

/* Listen record `seq` for `slot` (Rust 07e470c ListenTable::install): live
 * unless a cx_stp_stop_listen of that slot came after it was admitted. The
 * identity is read from the app-side slot, which cannot have changed hands
 * since (a stop in between would have voided the record), so no secret
 * travels through the ring. */
/* Wipe an installed entry (and free its pqIK3 identity). */
static void listen_drop(struct stp_listen *e)
{
    if (e->pq) {
        cx_wipe(e->pq, sizeof *e->pq);
        free(e->pq);
    }
    cx_wipe(e, sizeof *e);
}

static void listen_install(cx_stp *s, uint64_t seq, uint32_t slot)
{
    if (slot >= STP_LISTEN_SLOTS) return;
    struct stp_listen *e = &s->lis[slot];
    bool pq = false;
    uint8_t seed[CX_PQ_SEED_BYTES];
    pthread_mutex_lock(&s->ctl_mu);
    if (seq >= atomic_load(&s->lstop[slot]) && s->lslot[slot].used) {
        listen_drop(e);
        e->has = true;
        e->seq = seq;
        memcpy(e->sec, s->lslot[slot].sec, 32);
        memcpy(e->pub, s->lslot[slot].pub, 32);
        e->prefix = cx_noise_prefix(e->pub);
        if ((pq = s->lslot[slot].pq)) memcpy(seed, s->lslot[slot].seed, sizeof seed);
    }
    pthread_mutex_unlock(&s->ctl_mu);
    if (pq) {                                   /* expanded here, on the pump */
        e->pq = malloc(sizeof *e->pq);
        if (e->pq) cx_pq_identity_from_seed(e->pq, seed);
        else e->has = false;
        cx_wipe(seed, sizeof seed);
    }
}

/* Drop (and wipe) entries voided by cx_stp_stop_listen. */
static void listen_sweep(cx_stp *s)
{
    for (uint32_t i = 0; i < STP_LISTEN_SLOTS; i++)
        if (s->lis[i].has && !stp_listen_live(s, i)) listen_drop(&s->lis[i]);
}

static void ctl_notify(void *wk) { cx_waker_signal(wk); }

static stp_link *find(const cx_stp *s, cx_link_id id);

static void ctl_apply(cx_stp *s, const stp_ctl *c)
{
    cx_stp_event ev;
    memset(&ev, 0, sizeof ev);
    ev.kind = CX_STP_EV_RECEIVE_MAX;
    ev.link = c->link;
    ev.token = c->token;
    stp_link *l = find(s, c->link);
    stp_assoc *a = l ? l->a : NULL;
    if (!a || a->state != STP_A_CONNECTED || !stp_alive(a)) {
        ev.rmax_status = CX_STP_RMAX_UNKNOWN;
    } else {
        ev.generation = a->gen;
        if (!cx_equal(a->hash, c->hash, 64)) {
            ev.rmax_status = CX_STP_RMAX_STALE;
        } else if (!c->bytes || c->bytes > a->rxs->max) {
            ev.rmax_status = CX_STP_RMAX_INVALID;
        } else {
            /* New identities are judged by it from now on; identities that
             * already hold data keep their snapshot (rx_adm). */
            a->rxs->cur = c->bytes;
            ev.rmax_status = CX_STP_RMAX_APPLIED;
            ev.receive_max = c->bytes;
        }
    }
    stp_emit(s, &ev);
}

static void ctl_service(cx_stp *s)
{
    stp_ctl c;
    listen_sweep(s);
    while (cx_chan_pop(s->ctl, &c)) {
        uint64_t seq = s->ctl_popped++;         /* every record, in ring order */
        if (c.kind == STP_CTL_LISTEN) listen_install(s, seq, c.slot);
        else ctl_apply(s, &c);
    }
}

static bool listen_add(cx_stp *s, const uint8_t pub[32], const uint8_t *secret, const uint8_t *seed);

bool cx_stp_try_listen(cx_stp *s, const uint8_t secret[32])
{
    if (!s || !secret) return false;
    uint8_t pub[32];
    cx_x25519_base(pub, secret);
    static const uint8_t zero[32];
    if (cx_equal(pub, zero, 32)) return false;  /* not a usable identity */
    return listen_add(s, pub, secret, NULL);
}

bool cx_stp_try_listen_pq(cx_stp *s, const uint8_t seed[128])
{
    if (!s || !seed) return false;
    cx_pq_identity *id = malloc(sizeof *id);   /* only for its id */
    if (!id) return false;
    cx_pq_identity_from_seed(id, seed);
    uint8_t pub[32];
    memcpy(pub, id->pub.id, 32);
    cx_wipe(id, sizeof *id);
    free(id);
    return listen_add(s, pub, NULL, seed);
}

/* Claim (or reuse) a slot for pub: an X25519 secret or a pqIK3 seed. */
static bool listen_add(cx_stp *s, const uint8_t pub[32], const uint8_t *secret, const uint8_t *seed)
{
    pthread_mutex_lock(&s->ctl_mu);
    uint32_t slot = STP_LISTEN_SLOTS;
    for (uint32_t i = 0; i < STP_LISTEN_SLOTS && slot == STP_LISTEN_SLOTS; i++)
        if (s->lslot[i].used && cx_equal(s->lslot[i].pub, pub, 32)) slot = i;  /* listening: reuse */
    for (uint32_t i = 0; i < STP_LISTEN_SLOTS && slot == STP_LISTEN_SLOTS; i++)
        if (!s->lslot[i].used) slot = i;
    bool ok = false;
    if (slot < STP_LISTEN_SLOTS) {
        bool was = s->lslot[slot].used;
        uint8_t old[32];
        memcpy(old, s->lslot[slot].sec, 32);
        s->lslot[slot].used = true;
        s->lslot[slot].pq = seed != NULL;
        if (secret) memcpy(s->lslot[slot].sec, secret, 32);
        else memset(s->lslot[slot].sec, 0, 32);
        if (seed) memcpy(s->lslot[slot].seed, seed, CX_PQ_SEED_BYTES);
        memcpy(s->lslot[slot].pub, pub, 32);
        stp_ctl c;
        memset(&c, 0, sizeof c);
        c.kind = STP_CTL_LISTEN;
        c.slot = slot;
        ok = ctl_push_locked(s, &c) == CX_OK;
        if (!ok) {                              /* not admitted: the slot is as before */
            s->lslot[slot].used = was;
            memcpy(s->lslot[slot].sec, old, 32);
            if (!was) cx_wipe(&s->lslot[slot], sizeof s->lslot[slot]);
        }
        cx_wipe(old, sizeof old);
    }
    pthread_mutex_unlock(&s->ctl_mu);
    return ok;
}

void cx_stp_stop_listen(cx_stp *s, const uint8_t public_key[32])
{
    if (!s || !public_key) return;
    pthread_mutex_lock(&s->ctl_mu);
    for (uint32_t i = 0; i < STP_LISTEN_SLOTS; i++) {
        if (!s->lslot[i].used || !cx_equal(s->lslot[i].pub, public_key, 32)) continue;
        /* Every record admitted so far (index < ctl_seq) is void for this
         * slot, and so is the pump's installed entry: no new incoming
         * handshake for this key from now on (Rust 07e470c stop_listen). */
        atomic_store(&s->lstop[i], s->ctl_seq);
        cx_wipe(&s->lslot[i], sizeof s->lslot[i]);
    }
    pthread_mutex_unlock(&s->ctl_mu);
    cx_waker_signal(s->ctl_wk);                 /* the pump wipes the entry */
}

cx_err cx_stp_try_receive_max(cx_stp *s, cx_link_id link, const uint8_t handshake_hash[64],
                              size_t bytes, uint64_t token)
{
    if (!s || !handshake_hash) return CX_E_ARG;
    stp_ctl c;
    memset(&c, 0, sizeof c);
    c.link = link;
    memcpy(c.hash, handshake_hash, 64);
    c.bytes = bytes;
    c.token = token;
    c.kind = STP_CTL_RMAX;
    pthread_mutex_lock(&s->ctl_mu);
    cx_err e = ctl_push_locked(s, &c);
    pthread_mutex_unlock(&s->ctl_mu);
    return e;
}

cx_err cx_stp_close_exact(cx_stp *s, cx_link_id link, const uint8_t handshake_hash[64])
{
    if (!s || !handshake_hash) return CX_E_ARG;
    stp_link *l = find(s, link);
    if (!l || !l->a || !cx_equal(l->a->hash, handshake_hash, 64)) return CX_E_CLOSED;
    cx_stp_close(s, link);
    return CX_OK;
}

/* ----------------------------------------------------------- public API */

cx_err cx_stp_new(const cx_stp_config *cfg, cx_stp_event_fn fn, void *ctx, cx_stp **out)
{
    if (!out) return CX_E_ARG;
    cx_stp *s = calloc(1, sizeof *s);
    if (!s) return CX_E_NOMEM;
    stp_rxmod_init(&s->rxm);
    if (cfg) s->cfg = *cfg;
    else s->cfg.i4t6_mode = 1;
    if (!s->cfg.receive_max) s->cfg.receive_max = STP_RECEIVE_MAX_DEFAULT;
    if (s->cfg.receive_max_default > s->cfg.receive_max) { free(s); return CX_E_ARG; }
    s->rmax[0] = s->rmax[1] = s->cfg.receive_max;
    s->rmax_def[0] = s->rmax_def[1] = s->cfg.receive_max_default ? s->cfg.receive_max_default
                                                                 : s->cfg.receive_max;
    if (!s->cfg.receiver_slots) s->cfg.receiver_slots = STP_SLOTS_DEFAULT;
    if (!s->cfg.tu_ceiling || s->cfg.tu_ceiling > CX_STP_TU_MAX) s->cfg.tu_ceiling = CX_STP_TU_MAX;
    if (s->cfg.tu_ceiling < CX_STP_TU_MIN_SEND) s->cfg.tu_ceiling = CX_STP_TU_MIN_SEND;
    if (s->cfg.alpn_n) {                        /* 1..64 distinct nonzero ids */
        if (!s->cfg.alpn || s->cfg.alpn_n > CX_PQ_OFFER_IDS) { free(s); return CX_E_ARG; }
        for (uint32_t i = 0; i < s->cfg.alpn_n; i++) {
            uint64_t id = s->cfg.alpn[i];
            bool bad = !id;
            for (uint32_t j = 0; j < i; j++) bad |= s->alpn[j] == id;
            if (bad) { free(s); return CX_E_ARG; }
            s->alpn[i] = id;
        }
        s->alpn_n = s->cfg.alpn_n;
    } else {
        s->alpn[0] = CX_STP_MAGIC2_CURSUS;
        s->alpn_n = 1;
    }
    s->cfg.alpn = NULL;                         /* copied: the caller's array may go */
    /* logical send queues (Rust SendQueueConfig) */
    s->nq = s->cfg.send_queues ? s->cfg.send_queues : 1;
    if (s->nq > CX_STP_MAX_QUEUES || (s->cfg.queue_bytes_n && !s->cfg.queue_bytes) ||
        s->cfg.queue_bytes_n > s->nq) { free(s); return CX_E_ARG; }
    uint64_t qdef = s->cfg.queue_bytes_default ? s->cfg.queue_bytes_default : (uint64_t)4 << 20;
    uint64_t qmax = 0;
    for (uint32_t i = 0; i < s->nq; i++) {
        uint64_t v = i < s->cfg.queue_bytes_n && s->cfg.queue_bytes[i] ? s->cfg.queue_bytes[i] : qdef;
        s->q_limit[i] = v;
        if (v > qmax) qmax = v;
    }
    s->cfg.queue_bytes = NULL;
    s->q_global = s->cfg.send_global_bytes ? s->cfg.send_global_bytes
                : (qmax > ((uint64_t)16 << 20) ? qmax * 4 : (uint64_t)64 << 20);
    s->q_max_msgs = s->cfg.max_queued_messages ? s->cfg.max_queued_messages : 65536;
    atomic_init(&s->rl_out_conn, s->cfg.rate_limits.out_per_connection);
    atomic_init(&s->rl_out_total, s->cfg.rate_limits.out_total);
    atomic_init(&s->rl_in_conn, s->cfg.rate_limits.in_per_connection);
    atomic_init(&s->rl_in_total, s->cfg.rate_limits.in_total);
    cc_out_total_init(&s->out_total);
    if (cx_waker_new(&s->ctl_wk) != CX_OK) { free(s); return CX_E_NOMEM; }
    if (cx_chan_new(sizeof(stp_ctl), ctl_notify, s->ctl_wk, &s->ctl) != CX_OK) {
        cx_waker_free(s->ctl_wk);
        free(s);
        return CX_E_NOMEM;
    }
    if (pthread_mutex_init(&s->ctl_mu, NULL) != 0) {
        cx_chan_free(s->ctl);
        cx_waker_free(s->ctl_wk);
        free(s);
        return CX_E_NOMEM;
    }
    for (uint32_t i = 0; i < STP_LISTEN_SLOTS; i++) atomic_init(&s->lstop[i], 0);
    s->src_period_dflt = s->cfg.src_period <= 0;
    if (s->src_period_dflt) s->cfg.src_period = STP_SRC_PERIOD;
    /* OS network watcher (Rust netwatch): its events are debounced like the
     * app shell's; with it, no periodic check is needed. Desktop without
     * one (refused, or turned off): the Rust 5 s fallback poll. */
    cx_err nwe = s->cfg.netwatch < 0 ? CX_E_IO : cx_netwatch_open(&s->nw);
    if (nwe == CX_OK) s->src_period_off = s->src_period_dflt;
    else {
        s->nw = NULL;
        if (nwe != CX_E_UNSUPPORTED && s->src_period_dflt) s->cfg.src_period = CX_NETWATCH_FALLBACK;
    }
    s->fn = fn;
    s->ctx = ctx;
    s->next_id = 1;
    *out = s;
    return CX_OK;
}

void cx_stp_destroy(cx_stp *s)
{
    if (!s) return;
    for (stp_link *l = s->links; l; l = l->next) {
        if (l->a) {
            stp_assoc *a = l->a;
            zombify(a);
        }
        if (l->cand) zombify(l->cand);
        l->closed = true;
    }
    if (s->srv) stp_srv_close_all(s);
    s->depth = 0;
    sweep(s);
    if (s->srv) stp_srv_destroy(s);
    if (s->br) cx_i4t6_close(s->br);
    cx_netwatch_close(s->nw);
    stp_ctl c;                                  /* unapplied controls are cancelled silently */
    while (cx_chan_pop(s->ctl, &c)) { }
    cx_chan_free(s->ctl);
    cx_waker_free(s->ctl_wk);
    pthread_mutex_destroy(&s->ctl_mu);
    for (uint32_t i = 0; i < STP_LISTEN_SLOTS; i++) listen_drop(&s->lis[i]);
    stp_pq_cache_free(s);
    free(s->oconns);
    cx_wipe(s, sizeof *s);                      /* listen identities included */
    free(s);
}

static void link_free(stp_link *l)
{
    if (l->pqid) {
        cx_wipe(l->pqid, sizeof *l->pqid);
        free(l->pqid);
    }
    cx_wipe(l, sizeof *l);
    free(l);
}

static cx_err connect_link(cx_stp *s, stp_link *l, cx_link_id *out);

cx_err cx_stp_connect(cx_stp *s, const cx_endpoint *ep, const uint8_t from_secret[32], cx_link_id *out)
{
    /* The local identity is required (SPEC "dynamic listen identities" 3,
     * Rust 87a5023 Control::Connect needs a key pair): there is no ephemeral
     * default, so a missing one is a programmer error. */
    assert(from_secret != NULL);
    if (!s || !ep || !from_secret) return CX_E_ARG;
    /* Noise IK offers at most 32 ids (3.2.3): a longer configured list
     * (allowed for pqIK3) is refused here, never truncated. */
    if (s->alpn_n > CX_NOISE_OFFER_IDS) return CX_E_ARG;
    stp_link *l = calloc(1, sizeof *l);
    if (!l) return CX_E_NOMEM;
    l->s = s;
    l->id = stp_link_id_new(s);
    l->ep = *ep;
    memcpy(l->s_sec, from_secret, 32);
    uint32_t ki = STP_KEY_CACHE;
    for (uint32_t i = 0; i < STP_KEY_CACHE; i++)
        if (s->keyc[i].has && cx_equal(s->keyc[i].sec, from_secret, 32)) { ki = i; break; }
    if (ki == STP_KEY_CACHE) {                  /* computed once per identity */
        ki = s->keyc_next;
        s->keyc_next = (ki + 1) % STP_KEY_CACHE;
        memcpy(s->keyc[ki].sec, from_secret, 32);
        cx_x25519_base(s->keyc[ki].pub, from_secret);
        s->keyc[ki].has = true;
    }
    memcpy(l->s_pub, s->keyc[ki].pub, 32);
    return connect_link(s, l, out);
}

cx_err cx_stp_connect_pq(cx_stp *s, const cx_endpoint *ep, const uint8_t seed[128], cx_link_id *out)
{
    assert(seed != NULL);
    if (!s || !ep || !seed) return CX_E_ARG;
    stp_link *l = calloc(1, sizeof *l);
    if (!l) return CX_E_NOMEM;
    if (!(l->pqid = malloc(sizeof *l->pqid))) { free(l); return CX_E_NOMEM; }
    cx_pq_identity_from_seed(l->pqid, seed);
    l->s = s;
    l->id = stp_link_id_new(s);
    l->ep = *ep;
    memcpy(l->s_pub, l->pqid->pub.id, 32);
    return connect_link(s, l, out);
}

static cx_err connect_link(cx_stp *s, stp_link *l, cx_link_id *out)
{
    const cx_endpoint *ep = &l->ep;
    cx_ns now = stp_now();
    l->origin = now;
    l->next = s->links;
    s->links = l;
    /* Self-connect guard (Rust 87a5023 src/stp.rs:8541-8556: no key pair with
     * public != address.key -> ConnectFailed(InvalidAddress)). Reported on the
     * next poll like any other connect failure; nothing goes on the wire. */
    if (cx_equal(l->s_pub, ep->key, 32)) {
        l->fail_pending = CX_STP_R_INVALID_ADDRESS;
        if (out) *out = l->id;
        return CX_OK;
    }
    cx_err e = stp_assoc_start(l, now);
    if (e == CX_E_UNSUPPORTED) l->fail_pending = CX_STP_R_BRIDGE_FAILED;
    else if (e == CX_E_IO) l->fail_pending = CX_STP_R_NO_ROUTE;
    else if (e != CX_OK) {
        s->links = l->next;
        link_free(l);
        return e;
    }
    if (out) *out = l->id;
    return CX_OK;
}

void cx_stp_close(cx_stp *s, cx_link_id link)
{
    stp_link *l = s ? find(s, link) : NULL;
    if (!l) return;
    l->closed = true;
    if (l->a) {
        stp_assoc *a = l->a;
        zombify(a);
        stp_tx_free(a, false);
    }
    if (l->cand) zombify(l->cand);
    cx_wipe(l->s_sec, sizeof l->s_sec);
    sweep(s);
}

/* Common checks of cx_stp_send_q / cx_stp_send_source_q, counted like the
 * Rust lockfree try_send drops. */
static cx_err send_check(cx_stp *s, stp_link *l, uint32_t generation, uint32_t queue, uint64_t n)
{
    if (!l || !l->a || l->a->gen != generation || !stp_alive(l->a)) {
        atomic_fetch_add_explicit(&s->ctr.send_dropped_unknown, 1, memory_order_relaxed);
        return CX_E_CLOSED;
    }
    if (n > (uint64_t)1 << 30) {
        atomic_fetch_add_explicit(&s->ctr.send_dropped_oversized, 1, memory_order_relaxed);
        return CX_E_TOO_LARGE;
    }
    if (queue >= s->nq) {
        atomic_fetch_add_explicit(&s->ctr.send_dropped_invalid_queue, 1, memory_order_relaxed);
        return CX_E_ARG;
    }
    return CX_OK;
}

static cx_err send_counted(cx_stp *s, cx_err e)
{
    if (e == CX_OK) atomic_fetch_add_explicit(&s->ctr.sent, 1, memory_order_relaxed);
    else if (e == CX_E_AGAIN) atomic_fetch_add_explicit(&s->ctr.send_head_blocked, 1, memory_order_relaxed);
    return e;
}

cx_err cx_stp_send_q(cx_stp *s, cx_link_id link, uint32_t generation, uint32_t queue,
                     const uint8_t *msg, size_t n, uint64_t *handle)
{
    if (!s) return CX_E_CLOSED;
    if (n && !msg) return CX_E_ARG;
    cx_err e = send_check(s, find(s, link), generation, queue, n);
    if (e != CX_OK) return e;
    uint64_t h = ++s->next_handle;
    e = send_counted(s, stp_tx_enqueue(find(s, link)->a, queue, msg, n, h));
    if (e == CX_OK && handle) *handle = h;
    return e;
}

cx_err cx_stp_send(cx_stp *s, cx_link_id link, uint32_t generation,
                   const uint8_t *msg, size_t n, uint64_t *handle)
{
    return cx_stp_send_q(s, link, generation, 0, msg, n, handle);
}

cx_err cx_stp_send_source_q(cx_stp *s, cx_link_id link, uint32_t generation, uint32_t queue,
                            uint64_t len, const cx_stp_source *src, uint64_t *handle)
{
    if (!s) return CX_E_CLOSED;
    if (!src || !src->read) return CX_E_ARG;
    cx_err e = send_check(s, find(s, link), generation, queue, len);
    if (e != CX_OK) return e;
    uint64_t h = ++s->next_handle;
    e = send_counted(s, stp_tx_enqueue_src(find(s, link)->a, queue, len, src, h));
    if (e == CX_OK && handle) *handle = h;
    return e;
}

cx_err cx_stp_send_source(cx_stp *s, cx_link_id link, uint32_t generation, uint64_t len,
                          const cx_stp_source *src, uint64_t *handle)
{
    return cx_stp_send_source_q(s, link, generation, 0, len, src, handle);
}

void cx_stp_cancel(cx_stp *s, cx_link_id link, uint64_t handle)
{
    stp_link *l = s ? find(s, link) : NULL;
    if (l && l->a) stp_tx_cancel(l->a, handle);
}

bool cx_stp_send_progress(const cx_stp *s, cx_link_id link, uint64_t handle,
                          uint64_t *acked, uint64_t *len)
{
    const stp_link *l = s ? find(s, link) : NULL;
    return l && l->a && stp_tx_progress(l->a, handle, acked, len);
}

void cx_stp_set_app_full(cx_stp *s, cx_link_id link, bool full)
{
    stp_link *l = s ? find(s, link) : NULL;
    if (l) l->app_full = full;
}

cx_ns cx_stp_last_progress(const cx_stp *s, cx_link_id link)
{
    const stp_link *l = s ? find(s, link) : NULL;
    return l ? l->progress : 0;
}

cx_ns cx_stp_rtt(const cx_stp *s, cx_link_id link)
{
    const stp_link *l = s ? find(s, link) : NULL;
    const stp_assoc *a = l ? l->a : NULL;
    if (!a) return 0;
    return a->has_rtt ? a->srtt : a->hs_rtt;
}

uint32_t cx_stp_msg_packets(const cx_stp *s, cx_link_id link, size_t n)
{
    const stp_link *l = s ? find(s, link) : NULL;
    return l && l->a ? stp_tx_msg_packets(l->a, n) : 0;
}

cx_ns cx_stp_recv_progress(const cx_stp *s, cx_link_id link, cx_ns since, uint64_t *got, uint64_t *total, uint64_t *key)
{
    const stp_link *l = s ? find(s, link) : NULL;
    *got = *total = 0;
    if (key) *key = 0;
    if (!l || !l->a) return 0;
    cx_ns last = stp_rx_last_data(l->a);
    if (last >= since) stp_rx_progress(l->a, since, got, total, key);
    return last;
}

size_t cx_stp_pollfds(cx_stp *s, struct pollfd *fds, size_t cap)
{
    size_t n = 0;
    if (n < cap) {                              /* the control ring's waker */
        fds[n].fd = cx_waker_fd(s->ctl_wk);
        fds[n].events = POLLIN;
        fds[n].revents = 0;
        n++;
    }
    if (s->srv) n += stp_srv_pollfds(s, fds + n, cap - n);
    if (stp_br_fd(s) >= 0 && n < cap) {
        fds[n].fd = stp_br_fd(s);
        fds[n].events = POLLIN;
        fds[n].revents = 0;
        n++;
    }
    if (s->nw && n < cap) {
        fds[n].fd = cx_netwatch_fd(s->nw);
        fds[n].events = POLLIN;
        fds[n].revents = 0;
        n++;
    }
    /* Up to 2 fds per link (the association and a redial attempt, 3.17.4)
     * plus the bridge. Callers pass a fixed cap (threads.c: 64 of fds[65],
     * the last slot is the waker); the n < cap guards keep us in bounds, a
     * link past the cap is only serviced by its deadline. */
    for (stp_link *l = s->links; l && n < cap; l = l->next) {
        if (l->closed) continue;
        stp_assoc *as[2] = { l->a, l->cand };
        for (int i = 0; i < 2 && n < cap; i++) {
            if (!as[i] || !as[i]->udp) continue;
            fds[n].fd = cx_udp_fd(as[i]->udp);
            fds[n].events = s->rx_hold_until ? 0 : POLLIN;   /* receive hold: not watched */
            fds[n].revents = 0;
            n++;
        }
    }
    return n;
}

static void drain(cx_stp *s, stp_link *l, cx_ns now)
{
    /* cx_udp_recv batches (recvmmsg): drain until CX_E_AGAIN, or batched
     * datagrams would wait while the fd polls empty. */
    for (;;) {
        stp_assoc *main = l->a;
        for (;;) {
            stp_assoc *a = l->a;
            if (!a || !a->udp || l->closed) break;
            size_t n = 0;
            uint8_t ecn = 0;
            cx_err e = cx_udp_recv_ecn(a->udp, s->rbuf, sizeof s->rbuf, &n, &ecn);
            if (e != CX_OK) break;              /* AGAIN: empty */
            s->rx_round++;
            stp_input(a, s->rbuf, n, ecn, now);
        }
        for (;;) {                              /* a redial attempt (3.17.4) */
            stp_assoc *a = l->cand;
            if (!a || !a->udp || l->closed || l->a != main) break;
            size_t n = 0;
            uint8_t ecn = 0;
            cx_err e = cx_udp_recv_ecn(a->udp, s->rbuf, sizeof s->rbuf, &n, &ecn);
            if (e != CX_OK) break;
            s->rx_round++;
            stp_input(a, s->rbuf, n, ecn, now);
        }
        /* An attempt that won became l->a: read its socket too. */
        if (l->closed || l->a == main) return;
    }
}

static void link_service(stp_link *l, cx_ns now)
{
    cx_stp *s = l->s;
    if (l->fail_pending) {
        cx_stp_event ev;
        memset(&ev, 0, sizeof ev);
        ev.kind = CX_STP_EV_CONNECT_FAILED;
        ev.link = l->id;
        ev.generation = l->gen;
        ev.reason = l->fail_pending;
        l->fail_pending = CX_STP_R_NONE;
        l->restarting = false;
        stp_emit(s, &ev);
        return;
    }
    if (!l->a && l->restarting) {
        if (now >= l->restart_deadline) {
            l->restarting = false;
            cx_stp_event ev;
            memset(&ev, 0, sizeof ev);
            ev.kind = CX_STP_EV_CONNECT_FAILED;
            ev.link = l->id;
            ev.generation = l->gen;
            ev.reason = CX_STP_R_RECONNECT_FAILED;
            stp_emit(s, &ev);
            return;
        }
        if (now >= l->retry_next) {
            l->retry_next = now + STP_SRC_PERIOD;
            (void)stp_assoc_start(l, now);
        }
        return;
    }
    if (l->cand) stp_service(l->cand, now);
    if (l->a && stp_live_redial_due(l->a, now)) stp_roam_redial(l, now);
    if (l->a) stp_service(l->a, now);
}

/* Rust RateLimits out_* for this cx_stp's own links, appended to s->oconns
 * from base: the per-connection cap, and the share of out_total. Returns the
 * number appended. The server pool appends its members first (server.c). */
uint32_t stp_rate_links(cx_stp *s, uint32_t base)
{
    uint64_t oc = atomic_load_explicit(&s->rl_out_conn, memory_order_relaxed);
    uint32_t n = 0;
    for (stp_link *l = s->links; l; l = l->next) {
        stp_assoc *a = l->a;
        if (l->closed || !a || !a->txs) continue;
        if (a->out_max_pps != oc) tx_cc_set_max_pps(a, oc);
        if (base + n == s->oconns_cap) {
            uint32_t cap = s->oconns_cap ? s->oconns_cap * 2 : 8;
            cc_out_conn *o = realloc(s->oconns, cap * sizeof *o);
            if (!o) break;
            s->oconns = o;
            s->oconns_cap = cap;
        }
        s->oconns[base + n].share = &a->txs->cc.s.out_share;
        s->oconns[base + n].seq = a->next_ctr[STP_DATA];
        s->oconns[base + n].outage = a->outage;
        a->txs->cc.out_total = &s->out_total;
        n++;
    }
    return n;
}

static void loop_stats(cx_stp *s, cx_ns now)
{
    atomic_fetch_add_explicit(&s->loop_iter, 1, memory_order_relaxed);
    if (s->loop_last && now > s->loop_last) {
        uint64_t gap = (uint64_t)(now - s->loop_last);
        if (gap > atomic_load_explicit(&s->loop_gap_max, memory_order_relaxed))
            atomic_store_explicit(&s->loop_gap_max, gap, memory_order_relaxed);
        if (gap > 1000000) atomic_fetch_add_explicit(&s->loop_gap1, 1, memory_order_relaxed);
        if (gap > 10000000) atomic_fetch_add_explicit(&s->loop_gap10, 1, memory_order_relaxed);
        if (gap > 100000000) atomic_fetch_add_explicit(&s->loop_gap100, 1, memory_order_relaxed);
    }
    s->loop_last = now;
}

bool cx_stp_poll(cx_stp *s, const struct pollfd *fds, size_t n, cx_ns now)
{
    (void)fds; (void)n;                         /* every socket is drained */
    loop_stats(s, now);
    uint64_t work0 = s->work;
    s->spin = false;
    s->rx_hold_until = 0;
    s->rx_round = 0;
    s->rx_hold_cap = UINT64_MAX;
    s->depth++;
    /* after a progress pass the embedder skipped its wait, so no wake was
     * consumed: leave the waker set (the ring is read regardless) and save
     * a read syscall per pass; the first pass after a sleep drains it */
    if (!s->again) cx_waker_drain(s->ctl_wk);
    ctl_service(s);                             /* app controls, in ring order */
    for (stp_link *l = s->links; l; l = l->next)
        if (!l->closed) drain(s, l, now);
    stp_br_poll(s, now);
    if (s->nw && now >= s->next_watch_poll) {
        s->next_watch_poll = now + STP_NETWATCH_POLL_NS;
        if (cx_netwatch_poll(s->nw)) cx_stp_network_changed(s);
    }
    stp_roam_service(s, now);
    if (!s->srv) {                              /* else the server pool pass does it */
        uint32_t m = stp_rate_links(s, 0);
        cc_out_total_update(&s->out_total, atomic_load_explicit(&s->rl_out_total, memory_order_relaxed),
                            (uint64_t)now, s->oconns, m);
    }
    for (stp_link *l = s->links; l; l = l->next)
        if (!l->closed) link_service(l, now);
    if (s->srv) stp_srv_poll(s, now);
    s->depth--;
    sweep(s);
    s->again = s->work != work0 || s->spin;     /* progress or a near pacing slot */
    stp_rxmod_drained(&s->rxm, now, s->rx_round);
    if (!s->again) {
        /* the wait after this pass: a steady stream is drained in batches */
        uint64_t hold = stp_rxmod_hold_ns(&s->rxm, now, s->rx_hold_cap);
        if (hold) s->rx_hold_until = now + hold;
    }
    return s->again;
}

void cx_stp_send_ready(cx_stp *s, cx_ns now)
{
    for (stp_link *l = s->links; l; l = l->next)
        if (!l->closed && l->a) {
            stp_live_send_ready(l->a, now);
            if (!l->closed && l->cand) stp_live_send_ready(l->cand, now);
        }
    if (s->srv) stp_srv_send_ready(s, now);
}

cx_ns cx_stp_next_deadline(const cx_stp *s)
{
    if (s->again) return 0;                     /* last pass made progress */
    if (cx_chan_len(s->ctl)) return 0;          /* controls wait in the ring */
    cx_ns d = mind(stp_roam_deadline(s), stp_br_deadline(s));
    if (s->rx_hold_until) d = mind(d, s->rx_hold_until);   /* end of a receive hold */
    if (s->srv) d = mind(d, stp_srv_deadline(s));
    for (const stp_link *l = s->links; l; l = l->next) {
        if (l->closed) continue;
        if (l->fail_pending) return 0;
        if (l->cand) d = mind(d, stp_assoc_deadline(l->cand));
        if (l->a) d = mind(d, stp_assoc_deadline(l->a));
        else if (l->restarting) d = mind(d, mind(l->restart_deadline, l->retry_next));
    }
    return d;
}

void cx_stp_network_changed(cx_stp *s)
{
    if (!s) return;
    atomic_fetch_add_explicit(&s->ctr.network_events, 1, memory_order_relaxed);
    cx_ns now = stp_now();
    if (!s->net_pending) s->net_first = now;
    s->net_pending = true;
    s->net_last = now;
}

void cx_stp_addresses_changed(cx_stp *s)
{
    cx_stp_network_changed(s);
}

cx_err cx_stp_get_stats(const cx_stp *s, cx_link_id link, cx_stp_stats *out)
{
    const stp_link *l = s ? find(s, link) : NULL;
    if (!l || !out) return CX_E_NOTFOUND;
    memset(out, 0, sizeof *out);
    const stp_assoc *a = l->a;
    if (!a) return CX_E_STATE;
    out->tu_out = stp_tx_tu(a);
    out->tu_in = a->tu_in;
    out->srtt_us = (uint32_t)(a->srtt / 1000);
    out->rttvar_us = (uint32_t)(a->rttvar / 1000);
    out->bytes_in = a->bytes_in;
    out->bytes_out = a->bytes_out;
    out->packets_lost = a->lost;
    out->epoch_out = a->tx.e;
    out->epoch_in = a->rx.e;
    out->via_i4t6 = a->via_br;
    out->seq_numbers_used = a->next_ctr[STP_DATA];
    out->packets_sent = a->data_sent;
    out->ack_packets_sent = a->next_ctr[STP_ACKS];
    out->ack_packets_received = a->st_acks_in;
    out->rx_packets = a->st_rx;
    out->rx_ce_marks = a->st_rx_ce;
    out->rx_app_overload_ce_marks = a->st_rx_app_ce;
    out->rx_rate_cap_ce_marks = a->st_rx_cap_ce;
    out->local_send_drops = a->st_send_drops;
    out->out_max_pps = a->out_max_pps;
    stp_tx_stats(a, out);
    return CX_OK;
}

void cx_stp_get_counters(const cx_stp *s, cx_stp_counters *out)
{
    memset(out, 0, sizeof *out);
    if (!s) return;
#define LD(f) atomic_load_explicit(&((cx_stp *)s)->ctr.f, memory_order_relaxed)
    out->sent = LD(sent);
    out->received = LD(received);
    out->send_dropped_unknown = LD(send_dropped_unknown);
    out->send_dropped_oversized = LD(send_dropped_oversized);
    out->send_dropped_invalid_queue = LD(send_dropped_invalid_queue);
    out->send_head_blocked = LD(send_head_blocked);
    out->network_events = LD(network_events);
    out->network_checks = LD(network_checks);
    out->network_teardowns = LD(network_teardowns);
    out->hello_queued = LD(hello_queued);
    out->hello_duplicates = LD(hello_duplicates);
    out->hello_backlog_full = LD(hello_backlog_full);
#undef LD
}

void cx_stp_get_network_stats(const cx_stp *s, cx_stp_network_stats *out)
{
    memset(out, 0, sizeof *out);
    if (!s) return;
    cx_stp *m = (cx_stp *)s;
    out->loop_iterations = atomic_load_explicit(&m->loop_iter, memory_order_relaxed);
    out->max_loop_gap_ns = atomic_load_explicit(&m->loop_gap_max, memory_order_relaxed);
    out->loop_gaps_over_1ms = atomic_load_explicit(&m->loop_gap1, memory_order_relaxed);
    out->loop_gaps_over_10ms = atomic_load_explicit(&m->loop_gap10, memory_order_relaxed);
    out->loop_gaps_over_100ms = atomic_load_explicit(&m->loop_gap100, memory_order_relaxed);
}

void cx_stp_set_rate_limits(cx_stp *s, const cx_stp_rate_limits *rl)
{
    if (!s || !rl) return;
    atomic_store_explicit(&s->rl_out_conn, rl->out_per_connection, memory_order_relaxed);
    atomic_store_explicit(&s->rl_out_total, rl->out_total, memory_order_relaxed);
    atomic_store_explicit(&s->rl_in_conn, rl->in_per_connection, memory_order_relaxed);
    atomic_store_explicit(&s->rl_in_total, rl->in_total, memory_order_relaxed);
    if (s->ctl_wk) cx_waker_signal(s->ctl_wk);
}

void cx_stp_get_rate_limits(const cx_stp *s, cx_stp_rate_limits *out)
{
    memset(out, 0, sizeof *out);
    if (!s) return;
    cx_stp *m = (cx_stp *)s;
    out->out_per_connection = atomic_load_explicit(&m->rl_out_conn, memory_order_relaxed);
    out->out_total = atomic_load_explicit(&m->rl_out_total, memory_order_relaxed);
    out->in_per_connection = atomic_load_explicit(&m->rl_in_conn, memory_order_relaxed);
    out->in_total = atomic_load_explicit(&m->rl_in_total, memory_order_relaxed);
}

void cx_stp_test_use_pipe(cx_stp *s, const cx_stp_test_pipe *pipe)
{
    s->use_pipe = pipe != NULL;
    if (pipe) s->pipe = *pipe;
    if (pipe && s->nw) {        /* tests drive network events themselves */
        cx_netwatch_close(s->nw);
        s->nw = NULL;
        s->src_period_off = false;
        if (s->src_period_dflt) s->cfg.src_period = STP_SRC_PERIOD;
    }
}

void cx_stp_test_deliver(cx_stp *s, cx_link_id link, const uint8_t *p, size_t n, cx_ns now)
{
    stp_link *l = find(s, link);
    if (!l || !l->a) return;
    s->depth++;
    /* a handshake reply goes to a pending redial attempt (3.17.4) */
    bool reply = l->cand && n >= 6 && p[4] == 0xff && p[5] == 0xff;
    stp_input(reply ? l->cand : l->a, p, n, 0, now);
    s->depth--;
    sweep(s);
}

/* Test-tool diagnostics (declared by the tool, not in cx_stp.h). */
void stp_tx_debug_dump(const stp_assoc *a, cx_ns now);
void cx_stp_debug_dump(const cx_stp *s, cx_link_id link)
{
    const stp_link *l = s ? find(s, link) : NULL;
    stp_tx_debug_dump(l ? l->a : NULL, cx_now());
    const stp_rx *r = l && l->a ? l->a->rxs : NULL;
    if (r)
        fprintf(stderr, "rxdump: floor=%llu seen_max=%llu count=%u stale=%llu refused=%llu conflict=%llu decoded=%llu "
                "systematic=%llu room=%llu backstop=%llu last_data_age=%lld\n", (unsigned long long)r->floor,
                (unsigned long long)r->seen_max, r->count, (unsigned long long)r->n_stale,
                (unsigned long long)r->n_refused, (unsigned long long)r->n_conflict, (unsigned long long)r->n_decoded,
                (unsigned long long)r->n_systematic, (unsigned long long)r->n_room, (unsigned long long)r->n_backstop,
                (long long)(cx_now() - r->last_data));
    for (uint32_t i = 0; r && i < r->count; i++) {
        const rx_slot *x = &r->slots[r->order[i]];
        fprintf(stderr, "rxdump: slot id=%llu role=%u kind=%u total=%u covered=%u has_total=%d niv=%u M=%u K=%u W=%u "
                "root=%llu root_total=%u off=%u nsrc=%u dec=%p nex=%u age=%lld\n", (unsigned long long)x->id, x->role,
                x->kind, x->total, x->covered, x->has_total, x->niv, x->M, x->K, x->W, (unsigned long long)x->root_id,
                x->root_total, x->off, x->nsrc, (void *)x->dec, x->nex, (long long)(cx_now() - x->last));
    }
}
