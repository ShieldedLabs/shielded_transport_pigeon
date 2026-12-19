/*
 * send.c -- WP-STP-SEND message queue and packing, a port of Rust main
 * 87a5023's UnreliableSendBuffer (stp.rs):
 *
 *  - a message that fits one frame (len <= payload - 3) is sent once as a
 *    whole frame, or chopped into two plain fragments across a packet
 *    boundary; it is not retransmitted.  With duplication on
 *    (fec_duplicate_now) a packet carrying a whole frame is sent twice.
 *  - a larger message is one Wirehair FEC unit (kind 4, block bytes
 *    payload - 21) or, beyond the adaptive unit cap, a series of kind 6
 *    segments.  One unit is active at a time: its K source symbols, then
 *    the proactive repairs planned at admission (fec_plan_at_unit_admission
 *    under the frozen budget-root risk), the end-of-message tail
 *    (fec_tail_plan) and a top-up for every symbol learned lost.
 *  - a finished unit is retained while its message's root is open, and
 *    after the queue drains (sealed) until the P4 forget cap, sending
 *    rescue repairs when late losses raise its plan.
 *
 * Per-packet bookkeeping lives in a ring indexed like ack.c's sent ring
 * (nonce % STP_SENT_RING, pages committed on use, tx_peek / tx_make);
 * tx_first points at that record.
 *
 * A message's SENT event: delivered=true when every unit gathered enough
 * acknowledged symbols (k + 2, or all k sources) and every whole/plain
 * packet (or its duplicate) was acknowledged; delivered=false once a part
 * is forgotten or lost without that.
 */
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "stp_tx.h"
#include "stp_u128.h"

#define TX_FEC_RETAIN_SOURCE_BYTES ((uint32_t)64 << 20)
#define TX_FEC_RETAIN_SLOTS        4096u
#define TX_P4_MIN_HOLD             CX_MS(250)
#define TX_P4_GATE_SILENCE         CX_MS(250)

static const fec_config tx_fec_cfg = FEC_SHIP_INIT;

static uint32_t pt_cap(uint16_t tu) { return (uint32_t)tu - STP_OVERHEAD; }
static uint64_t new_id(struct stp_tx *t) { return t->next_id++; }

/* ------------------------------------------------------------ messages */

static void sent_event(stp_assoc *a, uint64_t handle, bool delivered)
{
    cx_stp_event ev;
    memset(&ev, 0, sizeof ev);
    ev.kind = CX_STP_EV_SENT;
    ev.link = a->link->id;
    ev.generation = a->gen;
    ev.send_handle = handle;
    ev.delivered = delivered;
    stp_emit(a->s, &ev);
}

static void wait_pop(struct stp_tx *t, tx_msg *m);

static void msg_unlink(struct stp_tx *t, tx_msg *m)
{
    wait_pop(t, m);
    if (m->prev) m->prev->next = m->next; else t->head = m->next;
    if (m->next) m->next->prev = m->prev; else t->tail = m->prev;
    m->prev = m->next = NULL;
}

static void msg_free(tx_msg *m)
{
    if (m->streamed && m->src.release) m->src.release(m->src.ctx);
    free(m->stage);
    free(m->data);
    free(m);
}

/* m leaves the queue limits (admitted, cancelled, failed or dropped). */
static void q_release(stp_assoc *a, struct stp_tx *t, tx_msg *m)
{
    if (!m->qcounted) return;
    m->qcounted = false;
    t->qbytes[m->queue] -= m->qheld;
    t->queued -= m->qheld;
    t->qmsgs--;
    a->s->q_bytes -= m->qheld;
    a->s->q_msgs--;
    m->qheld = 0;
}

/* The queue's waiting lists: messages not started yet, copied ones first
 * (5.8.3), each FIFO. */
static void wait_push(struct stp_tx *t, tx_msg *m)
{
    tx_sq *s = &t->sq[m->queue];
    int l = m->streamed;
    m->wnext = NULL;
    m->wprev = s->wtail[l];
    if (s->wtail[l]) s->wtail[l]->wnext = m; else s->whead[l] = m;
    s->wtail[l] = m;
    m->waiting = true;
    t->nwait++;
}

static void wait_pop(struct stp_tx *t, tx_msg *m)
{
    if (!m->waiting) return;
    tx_sq *s = &t->sq[m->queue];
    int l = m->streamed;
    if (m->wprev) m->wprev->wnext = m->wnext; else s->whead[l] = m->wnext;
    if (m->wnext) m->wnext->wprev = m->wprev; else s->wtail[l] = m->wprev;
    m->wprev = m->wnext = NULL;
    m->waiting = false;
    t->nwait--;
}

/* Emit SENT once every part settled; free once nothing points at m. */
static void msg_check(stp_assoc *a, tx_msg *m)
{
    struct stp_tx *t = a->txs;
    if (!m->finished && m->all_admitted && m->pend == 0 && t->sq[m->queue].cur != m) {
        m->finished = true;
        msg_unlink(t, m);
        if (!m->cancelled) sent_event(a, m->handle, !m->failed);
        if (!stp_alive(a) || a->txs != t) {
            /* the event handler closed us; stp_tx_free owns the rest */
        }
    }
    if (m->finished && m->refs == 0) msg_free(m);
}

/* ------------------------------------------------------------ FEC slots */

static int fec_alloc(struct stp_tx *t)
{
    if (t->ffree < 0) {
        int ncap = t->fcap ? t->fcap * 2 : 16;
        tx_fec *nf = realloc(t->f, sizeof *nf * (size_t)ncap);
        if (!nf) return -1;
        memset(nf + t->fcap, 0, sizeof *nf * (size_t)(ncap - t->fcap));
        for (int i = ncap - 1; i >= t->fcap; i--) {
            nf[i].next = t->ffree;
            t->ffree = i;
        }
        t->f = nf;
        t->fcap = ncap;
    }
    int i = t->ffree;
    t->ffree = t->f[i].next;
    tx_fec *f = &t->f[i];
    uint32_t gen = f->gen;
    memset(f, 0, sizeof *f);
    f->gen = gen + 1;
    f->state = TXF_ACTIVE;
    f->next = -1;
    return i;
}

static void fec_drop_data(tx_fec *f)
{
    if (f->enc) cx_wh_encoder_free(f->enc);
    f->enc = NULL;
    if (f->enc3) wh3_encoder_free(f->enc3);
    f->enc3 = NULL;
    if (f->buf && f->m) f->m->live_bytes -= f->len;
    free(f->buf);
    f->buf = NULL;
}

static void fec_release(stp_assoc *a, int i)
{
    struct stp_tx *t = a->txs;
    tx_fec *f = &t->f[i];
    tx_msg *m = f->m;
    fec_drop_data(f);
    free(f->dbits);
    f->dbits = NULL;
    f->state = TXF_FREE;
    f->gen++;
    f->next = t->ffree;
    t->ffree = i;
    if (m) {
        m->refs--;
        msg_check(a, m);
    }
}

/* Rust p4_delivered_enough: every source symbol acknowledged (systematic
 * code: delivered), else k + 2 receipts. One coding group always here. */
static bool fec_delivered_enough(const tx_fec *f)
{
    return f->src_delivered >= f->k || f->delivered >= f->k + 2;
}

/* ------------------------------------------- retention quota (Rust RetentionQuota) */

static uint64_t rq_byte_limit(const struct stp_tx *t) { return t->rq_byte_limit; }
static uint32_t rq_slot_limit(const struct stp_tx *t) { return t->rq_slot_limit; }
/* An empty quota could hold b bytes: waiting for room is not futile. */
static bool rq_fits(const struct stp_tx *t, uint64_t b) { return b <= rq_byte_limit(t) && rq_slot_limit(t) != 0; }
static bool rq_has_room(const struct stp_tx *t, const tx_sq *s, uint64_t b)
{
    return b <= rq_byte_limit(t) - (s->rq_bytes < rq_byte_limit(t) ? s->rq_bytes : rq_byte_limit(t)) &&
           s->rq_slots < rq_slot_limit(t);
}
static bool rq_acquire(const struct stp_tx *t, tx_sq *s, uint64_t b)
{
    if (!rq_has_room(t, s, b)) return false;
    s->rq_bytes += b;
    s->rq_slots++;
    return true;
}
static void rq_release(tx_sq *s, uint64_t b)
{
    s->rq_bytes -= b <= s->rq_bytes ? b : s->rq_bytes;
    if (s->rq_slots) s->rq_slots--;
}

/* Give the unit's verdict to its message (once). */
static void fec_settle(stp_assoc *a, tx_fec *f, bool ok)
{
    if (f->settled) return;
    f->settled = true;
    tx_msg *m = f->m;
    if (!ok) m->failed = true;
    else if (m->acked < f->off + f->len) {
        /* progress: a unit counts whole once decodable */
    }
    m->pend--;
    msg_check(a, m);
}

/* No more rescue for slot i: drop its data, keep accounting until its
 * packets resolve. */
static void fec_forget(stp_assoc *a, int i)
{
    struct stp_tx *t = a->txs;
    tx_fec *f = &t->f[i];
    if (f->state == TXF_FREE || f->state == TXF_GONE) return;
    tx_sq *s = &t->sq[f->q];
    /* Rust p4_forget_unit / slot drop: the quota leases and the id window
     * entry go with the unit; a startup-retained unit let go before it was
     * delivered is counted (released_unconfirmed). */
    if (f->sr) {
        s->sr_released += !fec_delivered_enough(f);
        rq_release(s, f->sr_bytes);
        f->sr = false;
        f->sr_bytes = 0;
    }
    if (f->lease) { rq_release(s, f->lease); f->lease = 0; }
    if (f->win) { f->win = false; t->win_unseen--; }
    f->detached = false;
    if (f->state == TXF_RETAINED) {
        s->nretained--;
        if (f->ready) { f->ready = false; s->rescue_ready--; }
    }
    if (s->active == i) s->active = -1;
    if (s->suspended == i) s->suspended = -1;
    f->state = TXF_GONE;
    fec_drop_data(f);
    t->st_forgot++;
    if (f->inflight == 0) {
        fec_settle(a, f, f->delivered >= f->k);
        fec_release(a, i);
    }
}

static bool fec_bit(const tx_fec *f, uint32_t o)
{
    return o < f->dcap && (f->dbits[o >> 3] >> (o & 7)) & 1;
}

/* Ordinal o of slot f acknowledged (first time counts). */
static void fec_mark_delivered(stp_assoc *a, tx_fec *f, uint32_t o)
{
    if (o >= f->dcap) {
        uint32_t nc = f->dcap ? f->dcap : 64;
        while (nc <= o) nc *= 2;
        uint8_t *nb = realloc(f->dbits, nc / 8);
        if (!nb) return;
        memset(nb + f->dcap / 8, 0, (nc - f->dcap) / 8);
        f->dbits = nb;
        f->dcap = nc;
    }
    if (fec_bit(f, o)) return;
    f->dbits[o >> 3] |= (uint8_t)(1u << (o & 7));
    f->delivered++;
    if (o < f->k) f->src_delivered++;
    if (!f->settled) {
        tx_msg *m = f->m;
        uint64_t got = (uint64_t)(f->delivered < f->k ? f->delivered : f->k) * f->bb;
        if (got > f->len) got = f->len;
        /* m->acked sums units: recompute this unit's share */
        (void)got;
        if (fec_delivered_enough(f)) {
            m->acked += f->len;
            fec_settle(a, f, true);
        }
    }
}

/* ------------------------------------------------------------ frames */

static const uint8_t *fec_src(const tx_fec *f)
{
    return f->buf ? f->buf : f->m->data + f->off;
}

/* Header bytes of a symbol frame of f. */
static uint32_t fec_hdr(const tx_fec *f)
{
    if (f->pq) return f->seg ? PQF_SEG_HDR : PQF_HDR;
    return f->seg ? 37u : 21u;
}

/* Bytes of symbol `id` (source ids < k are the message bytes, the last
 * one short; repairs are bb). */
static uint32_t fec_block_len(const tx_fec *f, uint32_t id)
{
    if (id + 1 < f->k) return f->bb;
    if (id + 1 == f->k) return f->len - (f->k - 1) * f->bb;
    return f->bb;
}

/* Rust FEC_ENCODE_SLICE_NS: pump time per send tick for building encoders. */
#define FEC_ENCODE_SLICE_NS 400000
/* Rust ACTIVE_RETRY_NS: the wake while an encoder is building. */
#define FEC_BUILD_RETRY_NS 500000

static void fec_encoder_failed(stp_assoc *a, tx_fec *f)
{
    if (f->enc) cx_wh_encoder_free(f->enc);
    f->enc = NULL;
    if (f->enc3) wh3_encoder_free(f->enc3);
    f->enc3 = NULL;
    f->enc_failed = true;
    CX_WARN("stp", "link %u: wirehair encoder failed (len %u bb %u)", a->link->id, f->len, f->bb);
}

/* Advance f's building encoder until deadline; true when it is settled
 * (ready or failed), as Rust FecEncoderState::drive. */
static bool fec_encoder_drive(stp_assoc *a, tx_fec *f, cx_ns deadline)
{
    if (f->pq) {
        if (!f->enc3) return true;
        int r3 = wh3_encoder_step(f->enc3, deadline);
        if (r3 < 0) fec_encoder_failed(a, f);
        return r3 != 0;
    }
    if (!f->enc) return true;
    int r = cx_wh_encoder_step(f->enc, deadline);
    if (r < 0) fec_encoder_failed(a, f);
    return r != 0;
}

/* Rust FecEncoderState::start + the first drive in start_fec_group: small
 * units (k <= FEC_INLINE_MAX_BLOCKS) are built whole, larger ones get what is
 * left of this tick's slice and continue in later ticks. */
static void fec_encoder_start(stp_assoc *a, tx_fec *f)
{
    if (f->pq) {                    /* Wirehair V3; K = 1 repeats the unit, no encoder */
        if (f->k < 2) return;
        if (wh3_encoder_begin(fec_src(f), f->len, f->bb, &f->enc3) != CX_OK) {
            f->enc3 = NULL;
            fec_encoder_failed(a, f);
            return;
        }
        cx_ns dl3 = f->k <= FEC_INLINE_MAX_BLOCKS || !a->txs->enc_deadline ? UINT64_MAX : a->txs->enc_deadline;
        (void)fec_encoder_drive(a, f, dl3);
        return;
    }
    if (cx_wh_encoder_begin(fec_src(f), f->len, (uint16_t)f->bb, &f->enc) != CX_OK) {
        f->enc = NULL;
        fec_encoder_failed(a, f);
        return;
    }
    cx_ns dl = f->k <= FEC_INLINE_MAX_BLOCKS || !a->txs->enc_deadline ? UINT64_MAX : a->txs->enc_deadline;
    (void)fec_encoder_drive(a, f, dl);
}

static bool fec_encoder_ready(const tx_fec *f)
{
    if (f->pq) return f->k < 2 || (f->enc3 && wh3_encoder_ready(f->enc3));
    return f->enc && cx_wh_encoder_ready(f->enc);
}

static bool fec_encoder_building(const tx_fec *f)
{
    if (f->pq) return f->enc3 && !wh3_encoder_ready(f->enc3);
    return f->enc && !cx_wh_encoder_ready(f->enc);
}

static void pf_drop(tx_sq *s)
{
    if (s->pf_enc) cx_wh_encoder_free(s->pf_enc);
    s->pf_enc = NULL;
    s->pf_m = NULL;
}

/* Write symbol `id` of f at p (cap bytes). 0 when it does not fit or the
 * encoder is not available. */
static size_t fec_write(tx_fec *f, uint32_t id, uint8_t *p, size_t cap)
{
    uint32_t h = fec_hdr(f), n = fec_block_len(f, id);
    if (cap < (size_t)h + n) return 0;
    if (id < f->k) {
        memcpy(p + h, fec_src(f) + (size_t)id * f->bb, n);
    } else if (f->pq && f->k == 1) {
        /* repetition code (Rust fec_pq.rs Encoder, k == 1): the unit
         * zero-padded to S */
        memcpy(p + h, fec_src(f), f->len);
        memset(p + h + f->len, 0, n - f->len);
    } else if (f->pq) {
        if (!fec_encoder_ready(f)) return 0;
        if (wh3_encode(f->enc3, id, p + h, n) != n) return 0;
    } else {
        if (!fec_encoder_ready(f)) return 0;
        if (cx_wh_encode(f->enc, id, p + h, n) != n) return 0;
    }
    tx_msg *m = f->m;
    if (f->pq) {
        /* Rust write_fragment, PQ (stp.rs:6172; fec_pq.rs layout) */
        p[0] = f->seg ? STP_K_SEG : STP_K_SYM;
        cx_wr16(p + 1, (uint16_t)(h - 3 + n));
        cx_wr64(p + 3, f->id);
        cx_wr32(p + 11, id);
        if (f->seg) {
            p[15] = (uint8_t)pqf_symbol_code(f->bb);
            cx_wr64(p + 16, m->root_id);
            cx_wr32(p + 24, m->len);
            p[28] = (uint8_t)(f->off / PQF_UNIT_CAP);
        } else {
            cx_wr32(p + 15, f->len);
            p[19] = (uint8_t)pqf_symbol_code(f->bb);
        }
        return (size_t)h + n;
    }
    p[0] = f->seg ? STP_K_SEG : STP_K_SYM;
    cx_wr16(p + 1, (uint16_t)(h - 3 + n));
    cx_wr64(p + 3, f->id);
    cx_wr32(p + 11, id);
    cx_wr32(p + 15, f->len);
    cx_wr16(p + 19, (uint16_t)f->bb);
    if (f->seg) {
        cx_wr64(p + 21, m->root_id);
        cx_wr32(p + 29, m->len);
        cx_wr32(p + 33, f->off);
    }
    return (size_t)h + n;
}

/* ------------------------------------------------------------ items */

/* Packet records: items inline, spilling to the heap (a packet can carry
 * many small whole frames). */
static void pkt_clear(tx_pkt *p)
{
    if (p->cap && p->it != p->in) free(p->it);
    memset(p, 0, sizeof *p);
}

static tx_item *pkt_push(tx_pkt *p)
{
    if (!p->cap) { p->it = p->in; p->cap = TX_PKT_INLINE; }
    if (p->n == p->cap) {
        uint16_t nc = p->cap * 2;
        tx_item *ni = malloc(sizeof *ni * nc);
        if (!ni) return NULL;
        memcpy(ni, p->it, sizeof *ni * p->n);
        if (p->it != p->in) free(p->it);
        p->it = ni;
        p->cap = nc;
    }
    tx_item *it = &p->it[p->n++];
    memset(it, 0, sizeof *it);
    return it;
}

/* Add a frame to the packet record; merge consecutive ordinals of one
 * slot. false when out of memory. */
static bool item_fec(struct stp_tx *t, tx_pkt *p, int i, uint32_t ord)
{
    if (p->n) {
        tx_item *l = &p->it[p->n - 1];
        if (l->type == TX_I_FEC && l->fec == i && l->gen == t->f[i].gen && l->epoch == t->f[i].epoch && l->first + l->count == ord) {
            l->count++;
            return true;
        }
    }
    tx_item *it = pkt_push(p);
    if (!it) return false;
    it->type = TX_I_FEC;
    it->fec = i;
    it->gen = t->f[i].gen;
    it->epoch = t->f[i].epoch;
    it->first = ord;
    it->count = 1;
    t->f[i].inflight++;
    return true;
}

/* m NULL: a startup-retention resend, tagged with pid alone. pid tags the
 * frame for the retained message (Rust tag_symbol(package, ord)). */
static bool item_msg(tx_pkt *p, tx_msg *m, uint32_t bytes, uint64_t pid, uint32_t ord)
{
    if (p->n >= 0xffff) return false;
    tx_item *it = pkt_push(p);
    if (!it) return false;
    it->type = TX_I_MSG;
    it->m = m;
    it->bytes = bytes;
    it->pid = pid;
    it->ord = ord;
    if (m) {
        m->refs++;
        m->pend++;
    }
    return true;
}

/* ------------------------------------------------- unit sizing (Rust) */

#define TX_ADAPTIVE_PREFIX_CAP   (FEC_MIN_BLOCK_BYTES * FEC_INLINE_MAX_BLOCKS)
#define TX_EXPOSURE_MIN_CAP      (2 * FEC_ADAPTIVE_MIN_UNIT_LEN)

static uint64_t div_ceil64(uint64_t a, uint64_t b) { return b ? (a + b - 1) / b : 0; }

/* balanced_parts(rem, cap).count */
static uint64_t balanced_count(uint64_t rem, uint64_t cap)
{
    if (rem == 0) return 0;
    uint64_t c = div_ceil64(rem, cap ? cap : 1);
    uint64_t m = rem / FEC_ADAPTIVE_MIN_UNIT_LEN;
    if (c > m) c = m;
    return c ? c : 1;
}

static uint32_t adaptive_unit_len(uint32_t rem, uint32_t cap)
{
    uint64_t c = balanced_count(rem, cap);
    return (uint32_t)div_ceil64(rem, c ? c : 1);
}

static uint32_t segment_width(uint32_t len, uint32_t bb)
{
    uint32_t w = len ? len - 1 : 0;
    if (w < FEC_MIN_BLOCK_BYTES) w = FEC_MIN_BLOCK_BYTES;
    return bb < w ? bb : w;
}

static uint32_t seg_w(uint32_t payload)
{
    uint32_t w = payload > FEC_SEGMENT_FEC_HEADER ? payload - FEC_SEGMENT_FEC_HEADER : 0;
    return w < FEC_MIN_BLOCK_BYTES ? FEC_MIN_BLOCK_BYTES : w;
}

static uint64_t exposure_k0(uint64_t w)
{
    uint64_t k = div_ceil64(TX_EXPOSURE_MIN_CAP, w ? w : 1);
    return k < 2 ? 2 : k;
}

/* tu_unresolved / startup geometry guard, mapped onto C's path-size
 * search: unresolved until the first answer (a lost first 1204 trial's
 * resend included, pmtu.c) and while a candidate is outstanding; the guard
 * holds until the first answer. */
static bool tu_unresolved(const stp_assoc *a)
{
    const struct stp_tx *t = a->txs;
    return tx_pmtu_assessment_unresolved(a) || t->pm.cand_out;
}

/* Rust startup_geometry_guard (Recovery::geometry_guard_active), pmtu.c. */
static bool geometry_guard(const stp_assoc *a) { return tx_pmtu_guard(a); }

static uint32_t geometry_unit_cap(const stp_assoc *a, uint32_t payload, uint32_t cap)
{
    if (!geometry_guard(a)) return cap;
    uint32_t g = 8 * seg_w(payload);
    return cap < g ? cap : g;
}

static uint32_t unit_cap_floor(const stp_assoc *a, uint32_t payload)
{
    uint32_t cap;
    if (!tu_unresolved(a)) cap = FEC_SEGMENT_BYTES;
    else {
        uint32_t w = seg_w(payload);
        cap = (uint32_t)(exposure_k0(w) * w);   /* exposure-sized: budget base is active */
    }
    return geometry_unit_cap(a, payload, cap);
}

/* The controller's rate in Rust's unit (packets per second x 1e6). */
static uint64_t tx_rate_upps(const stp_assoc *a) { return tx_cc_rate_upps(a); }

static bool exposure_fits(uint64_t k, const fec_admission *risk, uint32_t total, uint64_t budget)
{
    uint32_t u;
    if (k > UINT32_MAX || !fec_adaptive_unit_packet_upper((uint32_t)k, risk, total, &u)) return false;
    return (uint64_t)u <= budget;
}

static uint32_t adaptive_unit_cap(stp_assoc *a, const tx_sq *s, uint32_t payload, uint32_t total)
{
    struct stp_tx *t = a->txs;
    uint64_t nq = t->exp_q ? t->exp_q : 1;      /* Rust ExposureSnapshot.queues */
    if (!tu_unresolved(a)) return unit_cap_floor(a, payload);
    uint64_t w = seg_w(payload);
    uint64_t k0 = exposure_k0(w);
    uint64_t kmax = TX_ADAPTIVE_PREFIX_CAP / w;
    if (kmax < k0) kmax = k0;
    uint64_t b0;
    if (a->has_rtt && a->srtt > 0) {
        b0 = u128_lo(u128_div64(u128_add64(u128_mul(tx_rate_upps(a), (uint64_t)a->srtt), 999999999999999ull),
                                1000000000000000ull));
        b0 = b0 / nq + (b0 % nq != 0);          /* ceil(R*T / (1e15 * Q)) */
    } else {
        uint64_t e = fec_span_unresolved(&t->ad.span);
        b0 = e / nq + (e % nq != 0);
    }
    uint32_t u0;
    if (!s->have_root || !fec_adaptive_unit_packet_upper((uint32_t)k0, &s->root.risk, total, &u0))
        return geometry_unit_cap(a, payload, (uint32_t)(k0 * w));
    uint64_t budget = b0 > u0 ? b0 : u0;
    uint64_t lo = k0, hi = kmax;
    while (lo < hi) {
        uint64_t mid = lo + (hi - lo + 1) / 2;
        if (exposure_fits(mid, &s->root.risk, total, budget)) lo = mid; else hi = mid - 1;
    }
    return geometry_unit_cap(a, payload, (uint32_t)(lo * w));
}

static bool may_segment(const stp_assoc *a, uint32_t len, uint32_t payload)
{
    return len >= 2 * FEC_ADAPTIVE_MIN_UNIT_LEN && len > unit_cap_floor(a, payload);
}

/* Rust ensure_budget_root: a new root when none is open, admitted for
 * root_packets data packets (0: not known yet, fec_start admits again). */
static void ensure_root(stp_assoc *a, tx_sq *s, uint64_t root_packets)
{
    struct stp_tx *t = a->txs;
    if (s->have_root) return;
    s->root_seq++;
    memset(&s->root, 0, sizeof s->root);
    s->root.risk = fec_risk_admission(&t->risk, root_packets, cx_now());
    s->root.draw = fec_draw(s->root_seq);
    s->have_root = true;
}

/* ------------------------------------------------- planning (Rust) */

/* refresh_plan, budget mode, selector 2: the repair demand is the
 * proactive base plus every loss so far plus the tail. */
static void fec_refresh(tx_fec *f)
{
    uint64_t r = (uint64_t)f->prior_losses + f->tail_added + f->group_lost + f->base_b;
    if (r > (uint64_t)(f->n - f->k)) {
        uint64_t n = (uint64_t)f->k + r;
        f->n = n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
    }
}

/* target_tail_complete: once per root, after the last source symbol of
 * the root's last unit. */
static void fec_tail_complete(stp_assoc *a, tx_fec *f, cx_ns now)
{
    struct stp_tx *t = a->txs;
    tx_sq *s = &t->sq[f->q];
    if (f->seg && f->off + f->len != f->m->len) return;
    if (!s->have_root || s->root.tail_applied) return;
    s->root.tail_applied = true;
    uint64_t K = s->root.source_symbols;
    fec_tail tl;
    if (K > UINT32_MAX) return;
    if (f->pq) {
        /* PQ tail (Rust target_tail_complete, pq): at the unit's symbol */
        uint32_t sym = f->k ? (f->len + f->k - 1) / f->k : f->len;
        if (!fec_pq_tail_plan(&t->risk, (uint32_t)K, f->n > f->next_id ? f->n - f->next_id : 0, 2,
                              s->root.draw, sym, now, &tl))
            return;
    } else if (!fec_tail_plan(&t->risk, (uint32_t)K, f->n > f->next_id ? f->n - f->next_id : 0, 2,
                       s->root.draw, s->root.risk.p_base, now, &tl))
        return;
    if (!tl.added) return;
    uint32_t old = f->n;
    uint64_t n = (uint64_t)f->n + tl.added;
    f->n = n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
    f->tail_added += f->n - old;
    if (f->pq) fec_trace_tail(&t->risk, f->n - old);
}

static void rescue_mark(struct stp_tx *t, tx_fec *f)
{
    if (f->state == TXF_RETAINED && !f->ready && f->next_id < f->n) {
        f->ready = true;
        f->ready_order = ++t->ready_seq;
        t->sq[f->q].rescue_ready++;
    }
}

/* The rescue turn ends: the unit paused for it resumes. */
static void rescue_end(tx_sq *s)
{
    s->rescue = -1;
    if (s->suspended >= 0) { s->active = s->suspended; s->suspended = -1; }
}

/* A symbol of f, the unit being rescued, was lost; fec_refresh already
 * planned its replacement. f gives up its turn and rejoins the ready order
 * behind every other ready unit, so a unit whose symbols keep being lost (a
 * receiver refusing it for room, n growing with each loss) cannot starve
 * ready units whose decoders hold that room. With no other unit ready it
 * continues. No wire change (Eight 649ca133 stp_send_finalize). */
static void rescue_yield(struct stp_tx *t, tx_fec *f)
{
    tx_sq *s = &t->sq[f->q];
    uint32_t others = s->rescue_ready - (f->ready ? 1u : 0u);
    if (!others || f->next_id >= f->n) { rescue_mark(t, f); return; }
    rescue_end(s);
    if (!f->ready) { f->ready = true; s->rescue_ready++; }
    f->ready_order = ++t->ready_seq;
}

/* ------------------------------------------------- P4 bookkeeping */

static cx_ns p4_hold(const stp_assoc *a, cx_ns now)
{
    cx_ns srtt = a->has_rtt ? a->srtt : CX_MS(500);
    cx_ns h = stp_loss_timeout(a, now) + 2 * srtt + CX_MS(10);
    return h > TX_P4_MIN_HOLD ? h : TX_P4_MIN_HOLD;
}

static bool p4_cap_may_forget(const stp_assoc *a, const tx_fec *f)
{
    return fec_delivered_enough(f) || (f->finalized >= f->next_id && (a->outage || f->next_id >= f->n));
}

/* Rust p4_detach: startup retention keeps the unit past rule (b) (its root
 * is no longer the newest on the queue); from here it is forgotten when
 * delivered, when resolved with no repair due, or at the cap from its
 * latest accepted send. */
static void p4_detach(struct stp_tx *t, tx_fec *f)
{
    if (f->detached) return;
    f->detached = true;
    f->expires = f->last_commit + t->p4_hold;
}

/* Rust p4_settle: a sealed root with no unit left (startup units kept past
 * it do not count) is fully forgotten. */
static void p4_settle(struct stp_tx *t, tx_sq *s)
{
    if (!s->p4_sealed) return;
    uint32_t q = (uint32_t)(s - t->sq);
    for (int i = 0; i < t->fcap; i++)
        if (t->f[i].state == TXF_RETAINED && t->f[i].q == q && !t->f[i].detached) return;
    s->p4_sealed = false;
}

/* Retained units of queue s are forgotten when a newer message arrives on
 * it (rule (b); Rust: each queue's own submit). Startup retention keeps its
 * units past it, detached. */
static void p4_forget_sealed(stp_assoc *a, tx_sq *s)
{
    struct stp_tx *t = a->txs;
    if (!s->p4_sealed) return;
    uint32_t q = (uint32_t)(s - t->sq);
    for (int i = 0; i < t->fcap; i++) {
        tx_fec *f = &t->f[i];
        if (f->state != TXF_RETAINED || f->q != q) continue;
        if (f->sr) p4_detach(t, f);
        else fec_forget(a, i);
    }
    s->p4_sealed = false;
}

/* Rust queue_idle: nothing framing and nothing waiting on the queue. */
static bool queue_idle(const tx_sq *s)
{
    return !s->cur && !s->whead[0] && !s->whead[1];
}

static void p4_forget_expired(stp_assoc *a, tx_sq *s, cx_ns now);

/* Rust p4_seal_retained: the root sealed with units unresolved keeps them,
 * within the retention quota, for late loss top-up. Each unit's expiry is
 * fixed here from its latest accepted send; one already past it goes now. */
static void p4_seal_retained(stp_assoc *a, tx_sq *s, cx_ns now)
{
    struct stp_tx *t = a->txs;
    s->p4_sealed = true;
    uint32_t q = (uint32_t)(s - t->sq);
    for (int i = 0; i < t->fcap; i++) {
        tx_fec *f = &t->f[i];
        if (f->state != TXF_RETAINED || f->q != q) continue;
        f->expires = f->last_commit + t->p4_hold;
        if (fec_delivered_enough(f)) { fec_forget(a, i); continue; }       /* Delivered */
        if (f->sr) continue;                                    /* its own lease */
        if (!f->lease && rq_acquire(t, s, f->len)) f->lease = f->len;
        if (!f->lease) fec_forget(a, i);                        /* Quota */
    }
    p4_forget_expired(a, s, now);
}

static void p4_finish_if_idle(stp_assoc *a, tx_sq *s, cx_ns now)
{
    struct stp_tx *t = a->txs;
    if (!s->p4_open || s->active >= 0 || s->suspended >= 0 || s->rescue >= 0 ||
        (s->cur && s->cur->seg) || (s->rescue_ready && !s->p4_closing))
        return;
    s->p4_open = false;
    s->p4_closing = false;
    s->p4_tail_done = false;
    s->have_root = false;
    if (queue_idle(s)) { p4_seal_retained(a, s, now); return; }
    /* Rule (b): a newer message is on the queue. Startup retention keeps
     * its units past it (detached). */
    uint32_t q = (uint32_t)(s - t->sq);
    for (int i = 0; i < t->fcap; i++) {
        tx_fec *f = &t->f[i];
        if (f->state != TXF_RETAINED || f->q != q) continue;
        if (f->sr) p4_detach(t, f);
        else fec_forget(a, i);
    }
}

/* ------------------------------------------------- startup retention
 *
 * Rust SendQueues startup_*: during congestion-control startup, until the
 * first congestion event, every message is retained until delivered, its
 * losses topped up (PROTOCOL.md "Startup retention"). Retained units and
 * plain messages hold leases of the queue's retention quota; a start that
 * finds none waits (the queue is app-limited), and stalls adding up to a
 * second end retention for the connection. */

#define TX_SR_STALL_LIMIT   CX_MS(1000)
#define TX_SR_ID_WINDOW     768u
#define TX_SR_TOPUP_ROUNDS  8u
#define TX_SR_PLAIN_RESENDS 8u
#define TX_SR_SWEEP         (CX_MS(250) / 8)

/* Rust startup_retain_default: on unless STP_STARTUP_RETAIN=0. */
static bool stp_startup_retain_default(void)
{
    static int v = -1;                                      /* benign race: same value */
    if (v < 0) {
        const char *e = getenv("STP_STARTUP_RETAIN");
        v = !(e && strcmp(e, "0") == 0);
    }
    return v != 0;
}

/* Rust IdWindow::open: identities put on the wire since the oldest
 * retained unit with no acknowledged symbol stay under TX_SR_ID_WINDOW. */
static bool win_open(const struct stp_tx *t)
{
    if (t->win_lifted || !t->win_unseen) return true;
    uint64_t oldest = UINT64_MAX;
    for (int i = 0; i < t->fcap; i++)
        if (t->f[i].state != TXF_FREE && t->f[i].win && t->f[i].win_ord < oldest) oldest = t->f[i].win_ord;
    return oldest == UINT64_MAX || t->win_started - oldest < TX_SR_ID_WINDOW;
}

static uint64_t win_start(struct stp_tx *t) { return t->win_started++; }

static void win_seen(struct stp_tx *t, tx_fec *f)
{
    if (f->win) { f->win = false; t->win_unseen--; }
}

/* Rust startup_retaining (q.startup_retain = enabled && !over). */
static bool sr_retaining(const struct stp_tx *t) { return t->sr_retain; }

static void sr_drop_pending(tx_sq *s)
{
    if (s->sr_has_pending) { rq_release(s, s->sr_pending); s->sr_has_pending = false; s->sr_pending = 0; }
}

static void sr_stall(tx_sq *s, bool window, uint32_t bytes)
{
    s->blk_on = true;
    s->blk_window = window;
    s->blk_id = false;
    s->blk_bytes = bytes;
    s->sr_stalled = true;
}

/* Rust PackageAllocator.live: message identities alive at once, at most
 * TX_IDS_LIVE_MAX, the receiver's identity window. A lease is held by every
 * FEC unit (its own id), by a segmented message's root while it still
 * starts units or a unit of it is alive, and by a plain message until it is
 * framed. A start that finds them all taken waits. */
#define TX_IDS_LIVE_MAX 1024u

static uint32_t ids_live(struct stp_tx *t)
{
    uint32_t n = 0, e = ++t->live_epoch;
    for (int i = 0; i < t->fcap; i++) {
        tx_fec *f = &t->f[i];
        if (f->state == TXF_FREE) continue;
        n++;
        if (f->seg && f->m && f->m->live_mark != e) { f->m->live_mark = e; n++; }
    }
    for (uint32_t q = 0; q < t->nq; q++) {
        tx_msg *m = t->sq[q].cur;
        if (!m) continue;
        if (m->seg) { if (m->live_mark != e) { m->live_mark = e; n++; } }
        else if (m->partial) n++;
    }
    return n;
}

static bool ids_full(struct stp_tx *t) { return ids_live(t) >= TX_IDS_LIVE_MAX; }

/* Rust retention_full: no identity free while startup-retained units hold some. */
static bool ids_retention_full(struct stp_tx *t)
{
    if (!ids_full(t)) return false;
    for (int i = 0; i < t->fcap; i++)
        if (t->f[i].state != TXF_FREE && t->f[i].sr) return true;
    return false;
}

/* Rust allocate failing at a start: the quota lease taken is dropped; with
 * retained units holding the identities the start is a stall. */
static bool ids_refuse(struct stp_tx *t, tx_sq *s)
{
    if (!ids_full(t)) return false;
    sr_drop_pending(s);
    if (ids_retention_full(t)) { sr_stall(s, false, 0); s->blk_id = true; }
    return true;
}

/* Rust startup_admit: a start that puts a new identity on the wire waits
 * while the id window is closed; while retaining, one the quota could
 * hold waits for room (acquire: takes its lease now, sr_pending). */
static bool sr_admit(struct stp_tx *t, tx_sq *s, uint64_t len, bool wire, bool acquire)
{
    sr_drop_pending(s);
    if (wire && !win_open(t)) { sr_stall(s, true, 0); return false; }
    if (sr_retaining(t) && rq_fits(t, len)) {
        if (!acquire) {
            if (!rq_has_room(t, s, len)) { sr_stall(s, false, (uint32_t)len); return false; }
        } else if (rq_acquire(t, s, len)) {
            s->sr_has_pending = true;
            s->sr_pending = (uint32_t)len;
        } else if (len) {
            sr_stall(s, false, (uint32_t)len);
            return false;
        }
    }
    return true;
}

/* Rust startup_blocked: the start recorded still has no room. */
static bool sr_blocked(const struct stp_tx *t, const tx_sq *s)
{
    if (!s->blk_on) return false;
    return (s->blk_bytes && !rq_has_room(t, s, s->blk_bytes)) || (s->blk_window && !win_open(t))
        || (s->blk_id && ids_retention_full((struct stp_tx *)t));
}

/* Rust startup_hold: the FEC unit starting now keeps the lease taken at
 * admission (or takes one) and enters the id window. */
static void sr_hold(struct stp_tx *t, tx_sq *s, tx_fec *f)
{
    bool retaining = sr_retaining(t);
    uint32_t lease = 0;
    bool have = false;
    if (s->sr_has_pending) { have = true; lease = s->sr_pending; s->sr_has_pending = false; s->sr_pending = 0; }
    else if (retaining && rq_acquire(t, s, f->len)) { have = true; lease = f->len; }
    uint64_t ord = win_start(t);
    s->blk_on = false;
    f->sr = false;
    f->detached = false;
    f->topups = 0;
    f->win = false;
    if (!have) { s->sr_unretained += retaining; return; }
    f->sr = true;
    f->sr_bytes = lease;
    f->win = true;
    f->win_ord = ord;
    t->win_unseen++;
    s->sr_fec_units++;
}

/* Rust FecSendSlot::startup_topup: a startup-retained unit short of its
 * receipts with nothing left to wait for and no repair planned gets its
 * deficit planned (at most TX_SR_TOPUP_ROUNDS rounds). */
static bool sr_topup(struct stp_tx *t, tx_fec *f)
{
    if (!f->sr || f->next_id < f->n || f->finalized < f->next_id || f->topups >= TX_SR_TOPUP_ROUNDS ||
        f->enc_failed)
        return false;
    uint32_t deficit = 0;
    if (f->src_delivered < f->k && f->k + 2 > f->delivered) deficit = f->k + 2 - f->delivered;
    if (!deficit) return false;
    uint64_t n = (uint64_t)f->next_id + deficit;
    f->n = n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
    f->topups++;
    t->sq[f->q].sr_topups++;
    return true;
}

/* ---- retained plain (single-datagram) messages, Rust RetainedPlain */

static tx_plain *pl_find(struct stp_tx *t, uint64_t pid)
{
    uint32_t lo = 0, hi = t->npl;                           /* pids increase along pl */
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        if (t->pl[mid].pid < pid) lo = mid + 1; else hi = mid;
    }
    return pid && lo < t->npl && t->pl[lo].pid == pid && !t->pl[lo].dead ? &t->pl[lo] : NULL;
}

static tx_plain *pl_new(struct stp_tx *t)
{
    if (t->npl == t->plcap) {
        /* compact removed entries first */
        uint32_t w = 0;
        for (uint32_t i = 0; i < t->npl; i++) if (!t->pl[i].dead) t->pl[w++] = t->pl[i];
        t->npl = w;
        if (t->npl == t->plcap) {
            uint32_t nc = t->plcap ? t->plcap * 2 : 16;
            tx_plain *np = realloc(t->pl, nc * sizeof *np);
            if (!np) return NULL;
            t->pl = np;
            t->plcap = nc;
        }
    }
    tx_plain *p = &t->pl[t->npl++];
    memset(p, 0, sizeof *p);
    p->pid = ++t->pl_next;
    p->expires = STP_NEVER;
    t->pl_live++;
    return p;
}

/* Rust plain_release: the message leaves retention, delivered or not. */
static void pl_release(stp_assoc *a, tx_plain *p, bool delivered)
{
    struct stp_tx *t = a->txs;
    tx_sq *s = &t->sq[p->q];
    s->sr_released += !delivered;
    rq_release(s, p->len);
    if (p->queued) s->nplain_resend--;
    tx_msg *m = p->m;
    free(p->data);
    p->data = NULL;
    p->dead = true;
    t->pl_live--;
    if (m) {
        if (delivered) m->acked += p->len; else m->failed = true;
        m->refs--;
        m->pend--;
        msg_check(a, m);
    }
}

/* Rust plain_acked: a receipt (late too) for a tag of p. */
static void pl_acked(stp_assoc *a, uint64_t pid, uint32_t ord)
{
    tx_plain *p = pl_find(a->txs, pid);
    if (!p) return;
    if (ord == 0) { pl_release(a, p, true); return; }
    if (ord <= 32) p->acked |= 1u << (ord - 1);
    uint32_t all = p->frags >= 32 ? UINT32_MAX : (1u << p->frags) - 1;
    if (p->sent && (p->acked & all) == all) pl_release(a, p, true);
}

/* Rust plain_finalized: a datagram carrying a tag of p resolved. A loss
 * queues one whole resend (after TX_SR_PLAIN_RESENDS, the message goes). */
static void pl_finalized(stp_assoc *a, uint64_t pid, bool lost)
{
    struct stp_tx *t = a->txs;
    tx_plain *p = pl_find(t, pid);
    if (!p) return;
    if (p->outstanding) p->outstanding--;
    if (!lost || p->queued) return;
    if (p->resends >= TX_SR_PLAIN_RESENDS) { pl_release(a, p, false); return; }
    p->queued = true;
    p->qorder = ++t->pl_qorder;
    if (p->sent) t->sq[p->q].nplain_resend++;
}

/* Rust RetainedPlain::cap_may_forget */
static bool pl_cap_may_forget(const tx_plain *p, bool outage)
{
    return p->sent && p->outstanding == 0 && (outage || !p->queued);
}

/* The first send of the retained message in cur completed (Rust
 * reclaim_finished_partial moves its plaintext in). */
static void pl_first_sent(struct stp_tx *t, tx_msg *m)
{
    tx_plain *p = pl_find(t, m->pl_pid);
    if (!p || p->sent) return;
    p->sent = true;
    if (p->queued) t->sq[p->q].nplain_resend++;
}

/* The earliest queued resend of queue q. */
static tx_plain *pl_resend_head(struct stp_tx *t, uint32_t q)
{
    if (!t->sq[q].nplain_resend) return NULL;
    tx_plain *best = NULL;
    for (uint32_t i = 0; i < t->npl; i++) {
        tx_plain *p = &t->pl[i];
        if (!p->dead && p->q == q && p->queued && p->sent && (!best || p->qorder < best->qorder)) best = p;
    }
    return best;
}

/* ---- the forget cap */

/* Rust p4_forget_expired, for queue s: sealed units, and the units and
 * plain messages startup retention keeps (swept every TX_SR_SWEEP), go at
 * their cap once nothing is left to wait for. */
static void p4_forget_expired(stp_assoc *a, tx_sq *s, cx_ns now)
{
    struct stp_tx *t = a->txs;
    uint32_t q = (uint32_t)(s - t->sq);
    bool kept = s->rescue >= 0 || s->nretained;
    bool plain_kept = false;
    for (uint32_t i = 0; i < t->npl && !plain_kept; i++) plain_kept = !t->pl[i].dead && t->pl[i].q == q;
    kept |= plain_kept;
    bool sweep = kept && now >= s->sweep_at;
    if (!kept) s->wake_at = STP_NEVER;
    if (!s->p4_sealed && !sweep) return;
    if (a->last_peer && now - a->last_peer >= TX_P4_GATE_SILENCE) return;
    cx_ns floor = t->p4_resume + t->p4_hold;
    cx_ns hold = t->p4_hold;
    bool sealed = s->p4_sealed;
    for (int i = 0; i < t->fcap; i++) {
        tx_fec *f = &t->f[i];
        if (f->state != TXF_RETAINED || f->q != q || !(sealed || f->detached)) continue;
        cx_ns due = f->expires;
        if (floor > due) due = floor;
        if (f->last_commit + hold > due) due = f->last_commit + hold;
        if (now >= due && p4_cap_may_forget(a, f)) fec_forget(a, i);   /* Cap */
    }
    if (sweep) {
        for (uint32_t i = 0; i < t->npl; i++) {
            tx_plain *p = &t->pl[i];
            if (p->dead || p->q != q) continue;
            cx_ns due = p->expires;
            if (floor > due) due = floor;
            if (p->last_commit + hold > due) due = p->last_commit + hold;
            if (now >= due && pl_cap_may_forget(p, a->outage)) pl_release(a, p, false);
            if (!stp_alive(a) || a->txs != t) return;
        }
        s->sweep_at = now + TX_SR_SWEEP;
        cx_ns earliest = STP_NEVER;
        for (int i = 0; i < t->fcap; i++) {
            tx_fec *f = &t->f[i];
            if (f->state != TXF_RETAINED || f->q != q || !f->detached) continue;
            cx_ns d = f->expires > f->last_commit + hold ? f->expires : f->last_commit + hold;
            if (d < earliest) earliest = d;
        }
        for (uint32_t i = 0; i < t->npl; i++) {
            tx_plain *p = &t->pl[i];
            if (p->dead || p->q != q) continue;
            cx_ns d = p->expires > p->last_commit + hold ? p->expires : p->last_commit + hold;
            if (d < earliest) earliest = d;
        }
        s->wake_at = earliest == STP_NEVER ? STP_NEVER : (earliest > s->sweep_at ? earliest : s->sweep_at);
    }
    p4_settle(t, s);
}

/* The active unit sent everything planned: retain it for rescue, or let
 * it go (Rust retain_fec). P4 retained units take their quota lease at the
 * seal; startup-retained ones hold theirs from the start. */
static void fec_finish_active(stp_assoc *a, tx_sq *s)
{
    struct stp_tx *t = a->txs;
    int i = s->active;
    tx_fec *f = &t->f[i];
    s->active = -1;
    if (f->enc_failed) { fec_forget(a, i); return; }
    if (!(s->p4_open || s->p4_sealed)) {
        if (!f->sr) { fec_forget(a, i); return; }      /* its root is gone: only startup retention keeps it */
        p4_detach(t, f);
    }
    bool kept = s->p4_sealed || f->detached;
    sr_topup(t, f);
    if ((f->next_id >= f->n && f->finalized >= f->next_id) || (kept && fec_delivered_enough(f))) {
        fec_forget(a, i);
        return;
    }
    f->state = TXF_RETAINED;
    s->nretained++;
    rescue_mark(t, f);
}

/* Rust reclaim_finished_partial + p4_finish_if_idle, for queue s. */
static void reclaim(stp_assoc *a, tx_sq *s)
{
    struct stp_tx *t = a->txs;
    tx_msg *c = s->cur;
    if (c && c->partial && c->sent_off >= c->len && (c->len || c->framed)) {
        s->cur = NULL;
        c->all_admitted = true;
        if (c->pl_pid) pl_first_sent(t, c);
        q_release(a, t, c);
        msg_check(a, c);
        if (!stp_alive(a) || a->txs != t) return;
    }
    if (s->rescue >= 0) {
        tx_fec *f = &t->f[s->rescue];
        if (f->state != TXF_RETAINED || f->next_id >= f->n) {
            rescue_end(s);
        }
    }
    if (s->active >= 0 && s->rescue < 0) {
        tx_fec *f = &t->f[s->active];
        if (f->next_id >= f->n || f->state != TXF_ACTIVE) fec_finish_active(a, s);
    }
    if (s->cur && s->cur->seg && s->cur->all_admitted && s->active < 0) { s->cur = NULL; pf_drop(s); }
    p4_finish_if_idle(a, s, t->p4_now);
}

/* ------------------------------------------------- unit admission */

static const uint8_t *msg_bytes(const tx_msg *m) { return m->data ? m->data : m->stage; }

/* Streamed: read the next extent into the stage; never blocks. */
static bool stage_fill(tx_msg *m, uint32_t need)
{
    if (!m->stage) {
        if (!(m->stage = malloc(need ? need : 1))) return false;
        m->stage_len = need;
        m->stage_n = 0;
    }
    while (m->stage_n < m->stage_len) {
        uint32_t left = m->stage_len - m->stage_n;
        int64_t r = m->src.read(m->src.ctx, (uint64_t)m->admitted + m->stage_n, m->stage + m->stage_n, left);
        if (r < 0 || (uint64_t)r > left) { m->src_failed = true; return false; }
        if (r == 0) return false;
        m->stage_n += (uint32_t)r;
    }
    return true;
}

/* Lay out slot f for an extent at block bytes bb (fresh symbols). */
static void fec_layout(stp_assoc *a, tx_fec *f, uint32_t bb)
{
    f->bb = bb;
    f->k = f->len ? (f->len + bb - 1) / bb : 1;
    f->next_id = 0;
    f->n = f->k;
    if (f->enc) cx_wh_encoder_free(f->enc);
    f->enc = NULL;
    f->enc_failed = false;
    struct stp_tx *t = a->txs;
    tx_sq *s = &t->sq[f->q];
    if (f->seg && s->pf_enc) {                  /* Rust start_segment: the prefetch */
        if (s->pf_m == f->m && s->pf_off == f->off && s->pf_len == f->len && s->pf_bb == bb) {
            f->enc = s->pf_enc;
            s->pf_enc = NULL;
            t->st_pf_hits++;
        }
        pf_drop(s);
    }
    if (!f->enc) fec_encoder_start(a, f);       /* the encoder starts with the unit */
}

/* Rust start_fec_group: a new unit of m over [off, off+len). */
static bool fec_start(stp_assoc *a, tx_msg *m, uint32_t off, uint32_t len, uint32_t bb, bool seg, cx_ns now)
{
    struct stp_tx *t = a->txs;
    tx_sq *s = &t->sq[m->queue];
    p4_forget_sealed(a, s);
    int i = fec_alloc(t);
    if (i < 0) return false;
    tx_fec *f = &t->f[i];
    f->m = m;
    f->q = m->queue;
    f->seg = seg;
    f->off = off;
    f->len = len;
    f->pq = a->pq;
    f->id = new_id(t);
    if (m->streamed) { f->buf = m->stage; m->stage = NULL; m->live_bytes += len; }
    fec_layout(a, f, bb);
    /* Rust start_fec_group: the root is admitted for its data packets */
    uint64_t root_packets = ((uint64_t)f->k * m->len + (len ? len : 1) - 1) / (len ? len : 1);
    if (!s->have_root) {
        ensure_root(a, s, root_packets);
    } else if (s->root.source_symbols == 0) {
        /* opened before the first unit's k was known (start_send's cap) */
        s->root.risk = fec_risk_admission(&t->risk, root_packets, cx_now());
    }
    if (f->pq) {
        /* PQ (Rust start_fec_group): a unit longer than one planning slice
         * plans slice by slice and settles at its last source; else the
         * whole unit at the root's admission (no per-segment re-sample) */
        f->pq_slice = fec_pq_slice_open(&t->risk, f->k, len, root_packets, cx_now(), &f->sl);
        fec_plan pl;
        if (!f->pq_slice) {
            if (fec_pq_plan_at_unit_admission(f->k, 2, s->root.draw, &s->root.risk, off, len, m->len, &pl))
                f->base_b = pl.proactive;
            fec_trace_proactive(&t->risk, f->base_b);
        }
    } else {
    /* IK: each later segment re-samples the admission (not stored) */
    fec_admission risk = s->root.risk;
    if (off > 0) risk = fec_risk_admission(&t->risk, root_packets, cx_now());
    fec_plan pl;
    if (fec_plan_at_unit_admission(f->k, 2, s->root.draw, &risk, off, len, m->len, &pl))
        f->base_b = pl.proactive;
    }
    f->n = f->k + f->base_b;
    s->root.source_symbols += f->k;
    f->first_seq = a->next_ctr[STP_DATA];
    f->started = now;
    f->expires = STP_NEVER;
    sr_hold(t, s, f);                           /* Rust start_fec: startup_hold */
    m->refs++;
    m->pend++;
    m->admitted = off + len;
    if (m->admitted >= m->len) {
        m->all_admitted = true;
        q_release(a, t, m);
    }
    s->active = i;
    s->p4_open = true;
    return true;
}

/* Rust start_segment: the next unit of the segmented message s->cur. */
static bool start_segment(stp_assoc *a, tx_sq *s, uint32_t payload, cx_ns now)
{
    tx_msg *m = s->cur;
    if (a->pq) {
        /* Rust segment_geometry, PQ: 32 MiB units; S for a full unit, kept
         * by the last one (K = 1 there is the repetition code) */
        uint32_t rest = m->len - m->admitted;
        uint32_t plen = rest < PQF_UNIT_CAP ? rest : PQF_UNIT_CAP;
        uint32_t S = (uint32_t)pqf_symbol_bytes(PQF_UNIT_CAP, payload, PQF_SEG_HDR);
        if (!S) return false;
        if (m->streamed) {
            if (m->stage && m->stage_len != plen) plen = m->stage_len;
            if (m->live_bytes && m->live_bytes + plen > TX_SRC_LIVE_MAX) return false;
            if (!stage_fill(m, plen)) return false;
        }
        m->seg_payload = payload;
        if (!sr_admit(a->txs, s, plen, true, true)) return false;
        if (ids_refuse(a->txs, s)) return false;
        return fec_start(a, m, m->admitted, plen, S, true, now);
    }
    uint32_t cap = adaptive_unit_cap(a, s, payload, m->len);
    uint32_t len = adaptive_unit_len(m->len - m->admitted, cap);
    if (m->streamed) {
        if (m->stage && m->stage_len != len) {
            /* the staged extent was sized earlier: keep it */
            len = m->stage_len;
        }
        if (m->live_bytes && m->live_bytes + len > TX_SRC_LIVE_MAX) return false;
        if (!stage_fill(m, len)) return false;
    }
    uint32_t pw = payload > FEC_SEGMENT_FEC_HEADER ? payload - FEC_SEGMENT_FEC_HEADER : 0;
    m->seg_payload = payload;
    if (!sr_admit(a->txs, s, len, true, true)) return false;
    if (ids_refuse(a->txs, s)) return false;
    return fec_start(a, m, m->admitted, len, segment_width(len, pw), true, now);
}

/* Startup retention of the single-datagram message m starting now (Rust
 * start_message, plain branch): it keeps the lease taken at admission. */
static void sr_plain_start(struct stp_tx *t, tx_sq *s, tx_msg *m)
{
    bool retaining = sr_retaining(t);
    m->pl_pid = 0;
    if (s->sr_has_pending) {
        uint32_t lease = s->sr_pending;
        s->sr_has_pending = false;
        s->sr_pending = 0;
        tx_plain *p = pl_new(t);
        uint8_t *d = p ? malloc(m->len ? m->len : 1) : NULL;
        if (!p || !d) {
            if (p) { p->dead = true; t->pl_live--; }
            rq_release(s, lease);
            s->sr_unretained += retaining;
        } else {
            memcpy(d, msg_bytes(m), m->len);
            p->data = d;
            p->len = m->len;
            p->q = m->queue;
            p->m = m;
            m->refs++;
            m->pend++;
            m->pl_pid = p->pid;
            m->pl_frags = 0;
            s->sr_plain++;
        }
    } else {
        s->sr_unretained += retaining;
    }
    s->blk_on = false;
}

/* Rust pq_startup_geometry_hold (PROTOCOL.md "PQ FEC", "Startup geometry
 * hold"): while the startup geometry guard is active, a pqIK3 message whose
 * first unit would have K > 8 at the current S does not start. A PQ unit
 * keeps its S for its whole life (up to 32 MiB), so a unit cut at the
 * 448-byte startup TU would go as two-piece S = 768 trains throughout. The
 * guard ends on the startup trials' own outcomes (pmtu.c), which bounds the
 * wait; the message then starts at the TU in force. */
static bool pq_geometry_hold(const stp_assoc *a, uint64_t len, uint32_t payload)
{
    if (!a->pq || !geometry_guard(a)) return false;
    size_t unit = len < PQF_UNIT_CAP ? (size_t)len : PQF_UNIT_CAP;
    size_t S = pqf_symbol_bytes(unit, payload, len > PQF_UNIT_CAP ? PQF_SEG_HDR : PQF_HDR);
    return S && (unit + S - 1) / S > 8;
}

/* Rust start_message, on m's queue. */
static bool start_message(stp_assoc *a, tx_msg *m, uint32_t payload, cx_ns now)
{
    struct stp_tx *t = a->txs;
    tx_sq *s = &t->sq[m->queue];
    /* held: m stays at the head with everything behind it, and is not
     * unsent data (sq_unsent, data_work) while the guard lasts */
    if (pq_geometry_hold(a, m->len, payload)) {
        s->pq_held = true;
        return false;
    }
    s->pq_held = false;
    if (m->len <= payload - FEC_WHOLE_HEADER) {          /* whole / plain */
        if (!sr_admit(t, s, m->len, false, true)) return false;
        if (ids_refuse(t, s)) return false;
        if (m->streamed && !stage_fill(m, m->len)) return false;
        m->partial = true;
        m->sent_off = 0;
        q_release(a, t, m);
        s->cur = m;
        sr_plain_start(t, s, m);
        return true;
    }
    if (a->pq) {
        /* Rust start_message / may_segment / fec_block_bytes, PQ: segments
         * past 32 MiB; a message that fits one symbol (or has no S) goes
         * as plain fragments */
        bool pseg = m->len > PQF_UNIT_CAP && pqf_symbol_bytes(PQF_UNIT_CAP, payload, PQF_SEG_HDR);
        if (!sr_admit(t, s, m->len, true, !pseg)) return false;
        if (ids_refuse(t, s)) return false;
        if (pseg) {
            sr_drop_pending(s);
            ensure_root(a, s, 0);
            m->seg = true;
            m->root_id = new_id(t);
            (void)win_start(t);
            s->cur = m;
            (void)start_segment(a, s, payload, now);    /* false: staged later */
            return true;
        }
        uint32_t S = (uint32_t)pqf_symbol_bytes(m->len, payload, PQF_HDR);
        if (!S) {
            if (m->streamed && !stage_fill(m, m->len)) return false;
            sr_drop_pending(s);
            s->blk_on = false;
            m->partial = true;
            m->sent_off = 0;
            q_release(a, t, m);
            s->cur = m;
            return true;
        }
        if (m->streamed && !stage_fill(m, m->len)) return false;
        return fec_start(a, m, 0, m->len, S, false, now);
    }
    bool mseg = may_segment(a, m->len, payload);
    if (!sr_admit(t, s, m->len, true, !mseg)) return false;
    if (ids_refuse(t, s)) return false;
    if (mseg) {
        ensure_root(a, s, 0);
        uint32_t cap = adaptive_unit_cap(a, s, payload, m->len);
        if (m->len > cap) {
            sr_drop_pending(s);
            m->seg = true;
            m->root_id = new_id(t);
            (void)win_start(t);
            s->cur = m;
            if (!start_segment(a, s, payload, now)) return true;   /* staged later */
            return true;
        }
    }
    if (m->streamed && !stage_fill(m, m->len)) return false;
    uint32_t bb = payload - FEC_SYMBOL_HEADER;
    if (bb > 0x3fff) bb = 0x3fff;
    return fec_start(a, m, 0, m->len, bb, false, now);
}

/* The message queue s starts next: copied messages first, then streamed
 * ones, each in FIFO order (5.8.3). A streamed message whose source failed
 * waits for the pump to settle it. */
static tx_msg *q_cand(const tx_sq *s)
{
    if (s->whead[0]) return s->whead[0];
    for (tx_msg *m = s->whead[1]; m; m = m->wnext)
        if (!m->src_failed) return m;
    return NULL;
}

/* Restart slot i under a fresh id for a smaller payload (TU shrank). */
static void fec_restart(stp_assoc *a, int i, uint32_t payload)
{
    struct stp_tx *t = a->txs;
    tx_fec *f = &t->f[i];
    f->prior_losses += f->group_lost;
    f->group_lost = f->lost = f->finalized = 0;
    f->delivered = f->src_delivered = 0;
    if (f->dbits) memset(f->dbits, 0, f->dcap / 8);
    f->epoch++;
    f->id = new_id(t);
    uint32_t bb;
    if (f->pq) {
        /* Rust next_fragment, PQ restart: the unit keeps its extent, only S
         * changes (a segment: S of a full unit) */
        bb = (uint32_t)pqf_symbol_bytes(f->seg ? PQF_UNIT_CAP : f->len, payload, f->seg ? PQF_SEG_HDR : PQF_HDR);
        if (!bb) bb = f->bb;        /* unreachable for payload >= 153 (TU 175) */
    } else if (f->seg) bb = segment_width(f->len, payload > FEC_SEGMENT_FEC_HEADER ? payload - FEC_SEGMENT_FEC_HEADER : 0);
    else { bb = payload - FEC_SYMBOL_HEADER; if (bb > 0x3fff) bb = 0x3fff; }
    fec_layout(a, f, bb);
    f->pq_slice = false;
    f->n = f->k;
    f->first_seq = a->next_ctr[STP_DATA];
    fec_refresh(f);
    t->st_restarts++;
}

/* Rust prefetch_next_segment: the next segment of the segmented message
 * queue s is sending, at the geometry start_segment would choose now, built
 * ahead so a segment boundary does not wait for an encode. In-memory
 * messages only: a streamed source is read when its segment starts. */
static void prefetch_service(stp_assoc *a, tx_sq *s, cx_ns deadline)
{
    const tx_msg *m = s->cur;
    if (!m || !m->seg || m->streamed || m->all_admitted || !m->data || a->pq) { pf_drop(s); return; }
    if (s->pf_enc && s->pf_m != m) pf_drop(s);
    if (s->pf_enc && cx_wh_encoder_ready(s->pf_enc)) return;
    if (cx_now() >= deadline) return;           /* the slice is spent */
    if (!s->pf_enc) {
        uint32_t payload = m->seg_payload;
        if (payload <= FEC_SEGMENT_FEC_HEADER) return;
        uint32_t cap = adaptive_unit_cap(a, s, payload, m->len);
        uint32_t len = adaptive_unit_len(m->len - m->admitted, cap);
        uint32_t bb = segment_width(len, payload - FEC_SEGMENT_FEC_HEADER);
        if (cx_wh_encoder_begin(m->data + m->admitted, len, (uint16_t)bb, &s->pf_enc) != CX_OK) {
            s->pf_enc = NULL;
            return;
        }
        s->pf_m = m;
        s->pf_off = m->admitted;
        s->pf_len = len;
        s->pf_bb = bb;
    }
    if (cx_wh_encoder_step(s->pf_enc, deadline) < 0) pf_drop(s);   /* start_segment starts afresh */
}

/* Rust has_unsent_data, for one queue. */
/* Rust startup_blocked, or pq_geometry_held while the guard lasts: the
 * queue's new data is held back and does not count as unsent. */
static bool sq_held(const struct stp_tx *t, const tx_sq *s)
{
    return sr_blocked(t, s) || (s->pq_held && t->pm.guard != TX_GUARD_DONE);
}

static bool sq_unsent(const struct stp_tx *t, const tx_sq *s)
{
    /* Rust has_unsent_data: startup retention with no room holds new
     * messages back; they are not unsent data until room frees */
    bool blk = sq_held(t, s);
    if ((s->whead[0] || s->whead[1]) && !blk) return true;
    if (s->rescue_ready || s->nplain_resend) return true;
    if (s->cur && ((s->cur->seg && !blk) || (!s->cur->seg && s->cur->sent_off < s->cur->len))) return true;
    if (s->active >= 0 && t->f[s->active].next_id < t->f[s->active].n) return true;
    if (s->rescue >= 0 && t->f[s->rescue].next_id < t->f[s->rescue].n) return true;
    return s->suspended >= 0 && t->f[s->suspended].next_id < t->f[s->suspended].n;
}

/* Rust fec_encode_service, once per send tick, queue by queue under one
 * slice: the queue's active unit's encoder, then its next segment's, then
 * its suspended or retained units still building. What is left of the slice
 * stays in enc_deadline for units started later in this tick
 * (fec_encoder_start). The slice starts at the current time (as Rust's
 * Instant::now() there: the pass's clock may be well behind after the
 * receive work), and the clock is read again only around actual encoder
 * steps (as Rust's EncodeBudget::take), never per idle slot: on an HPET
 * clocksource each read is a ~1.4 us syscall. The exposure snapshot (Rust
 * set_exposure: the queues with unsent data) is taken first. */
static void fec_encode_service(stp_assoc *a)
{
    struct stp_tx *t = a->txs;
    uint32_t nq = 0;
    for (uint32_t q = 0; q < t->nq; q++) nq += sq_unsent(t, &t->sq[q]);
    t->exp_q = nq ? nq : 1;
    cx_ns dl = cx_now() + FEC_ENCODE_SLICE_NS;
    t->enc_deadline = dl;
    bool built = false;
    for (uint32_t q = 0; q < t->nq; q++) {
        tx_sq *s = &t->sq[q];
        bool active_settled = true;
        if (s->active >= 0 && fec_encoder_building(&t->f[s->active])) {
            active_settled = fec_encoder_drive(a, &t->f[s->active], dl);
            built |= active_settled;
        }
        if (active_settled) prefetch_service(a, s, dl);
        for (int i = 0; i < t->fcap; i++) {
            tx_fec *f = &t->f[i];
            if (i == s->active || f->state == TXF_FREE || f->q != q || !fec_encoder_building(f)) continue;
            if (cx_now() >= dl) break;
            built |= fec_encoder_drive(a, f, dl);
        }
    }
    if (built) t->stuck = false;                /* a repair may go out now */
}

/* ------------------------------------------------- packet filling */

typedef struct fill_ctx {
    tx_pkt *pkt;
    bool whole;                 /* a whole frame went in */
    bool fec;                   /* an FEC frame went in */
    bool no_chop;               /* duplication on: do not chop wholes */
    uint64_t fecq;              /* queues whose FEC frames went in */
    uint8_t train;              /* PQ: the first piece of a train of this many went in */
    uint32_t dcap;              /* the datagram's payload: its first frame's queue TU */
} fill_ctx;

/* Queue q's oldest rescue-ready retained unit (Rust rescue_ready FIFO). */
static int ready_rescue(const struct stp_tx *t, uint32_t q)
{
    int best = -1;
    for (int i = 0; i < t->fcap; i++) {
        const tx_fec *f = &t->f[i];
        if (f->state == TXF_RETAINED && f->ready && f->q == q &&
            (best < 0 || f->ready_order < t->f[best].ready_order))
            best = i;
    }
    return best;
}

static void p4_refresh_tail(struct stp_tx *t, tx_sq *s)
{
    if (!s->p4_open || s->p4_tail_done || (s->cur && s->cur->seg) || s->rescue >= 0) return;
    if (s->active < 0) return;
    const tx_fec *a = &t->f[s->active];
    if (!(a->next_id >= a->k || (a->next_id + 1 == a->k && a->n == a->k))) return;
    s->p4_tail_done = true;
    uint32_t q = (uint32_t)(s - t->sq);
    for (int i = 0; i < t->fcap; i++) {
        tx_fec *f = &t->f[i];
        if (f->state != TXF_RETAINED || f->q != q) continue;
        fec_refresh(f);
        rescue_mark(t, f);
    }
}

/* Rust encoder_ready: the next symbol needs no encoder, or it settled. */
static bool fec_next_ready(const tx_fec *f)
{
    return f->next_id < f->k || f->next_id >= f->n || !fec_encoder_building(f);
}

/* Rust UnreliableSendBuffer::can_emit. */
static bool can_emit(stp_assoc *a, tx_sq *s)
{
    struct stp_tx *t = a->txs;
    reclaim(a, s);
    if (!stp_alive(a) || a->txs != t) return false;
    if (s->cur && s->cur->partial) return true;
    if (s->rescue < 0 && s->rescue_ready) {
        int r = ready_rescue(t, (uint32_t)(s - t->sq));
        if (r >= 0) return fec_next_ready(&t->f[r]);
    }
    int si = s->rescue >= 0 ? s->rescue : s->active;
    if (si >= 0) return fec_next_ready(&t->f[si]);
    return sq_unsent(t, s);
}

/* Rust fill_tier: may queue s put a frame at this point of the packet?
 * The first frame (tier 0) is anyone's; after it only a plain message that
 * fits (whole: 1, a fragment that finishes it or its next packet: 3), never
 * an FEC unit, segment or rescue. -1: no. */
static int fill_tier(stp_assoc *a, tx_sq *s, uint32_t payload, uint32_t space, bool first, bool no_chop)
{
    reclaim(a, s);
    if (!stp_alive(a)) return -1;
    if (first) return 0;
    bool partial = s->cur && s->cur->partial;
    if (!partial) {
        /* Rust plain_resend_due: a startup-retention resend goes first */
        const tx_plain *r = pl_resend_head(a->txs, (uint32_t)(s - a->txs->sq));
        if (r) {
            uint64_t need = (uint64_t)r->len + FEC_WHOLE_HEADER;
            return need > payload || need <= space ? 1 : -1;
        }
    }
    if (!partial && (s->active >= 0 || s->rescue >= 0 || (s->cur && s->cur->seg) || s->rescue_ready)) return -1;
    uint32_t len, off;
    if (partial) { len = s->cur->len; off = s->cur->sent_off; }
    else {
        const tx_msg *m = q_cand(s);
        if (!m) return -1;
        len = m->len;
        off = 0;
    }
    if (payload < FEC_WHOLE_HEADER || len > payload - FEC_WHOLE_HEADER) return -1;
    if (off == 0 && len + FEC_WHOLE_HEADER <= space) return 1;
    if (off == 0 && (no_chop || !win_open(a->txs))) return -1;
    if (space <= FEC_PLAIN_HEADER) return -1;
    uint32_t prefix = space - FEC_PLAIN_HEADER;
    if (off > 0) return len - off <= prefix ? 3 : -1;
    uint32_t rest = len - (prefix < len ? prefix : len);
    return rest <= (payload > FEC_PLAIN_HEADER ? payload - FEC_PLAIN_HEADER : 0) ? 3 : -1;
}

/* One frame of queue s into p (space bytes free of payload). 0: nothing
 * more from s. */
static size_t next_fragment(stp_assoc *a, tx_sq *s, uint8_t *p, uint32_t space, uint32_t payload, fill_ctx *c, cx_ns now)
{
    struct stp_tx *t = a->txs;
    uint32_t q = (uint32_t)(s - t->sq);
    reclaim(a, s);
    if (!stp_alive(a) || a->txs != t) return 0;
    if (a->pq) fec_adaptive_set_pieces(&t->ad, pqf_pieces_per_symbol(payload));   /* loss per symbol */
    bool partial = s->cur && s->cur->partial;
    /* Rust plain_resend_pick: a retained single-datagram message declared
     * lost is resent whole, unchanged, ahead of repairs and new messages */
    while (!partial && s->nplain_resend) {
        tx_plain *r = pl_resend_head(t, q);
        if (!r) break;
        uint32_t need = r->len + FEC_WHOLE_HEADER;
        if (need <= payload && need > space) return 0;          /* first in the next datagram */
        r->queued = false;
        s->nplain_resend--;
        if (need > payload) {                                   /* the TU shrank below it */
            pl_release(a, r, false);
            if (!stp_alive(a) || a->txs != t) return 0;
            continue;
        }
        if (c->pkt->n >= 0xffff) { r->queued = true; s->nplain_resend++; return 0; }
        size_t w = stp_put_whole(p, space, r->data, r->len);
        if (!w || !item_msg(c->pkt, NULL, r->len, r->pid, 0)) { r->queued = true; s->nplain_resend++; return 0; }
        r->resends++;
        r->outstanding++;
        s->sr_resends++;
        c->whole = true;
        return w;
    }
    if (!partial && s->rescue < 0 && s->rescue_ready) {
        int r = ready_rescue(t, q);
        if (r >= 0) {
            t->f[r].ready = false;
            s->rescue_ready--;
            s->suspended = s->active;
            s->active = -1;
            s->rescue = r;
        }
    }
    if (!partial && s->active < 0 && s->rescue < 0) {
        if (s->cur && s->cur->seg) {
            if (!start_segment(a, s, payload, now)) return 0;
        } else {
            tx_msg *m = q_cand(s);
            if (!m || !start_message(a, m, payload, now)) return 0;
            wait_pop(t, m);
            if (s->cur && s->cur->seg && s->active < 0) return 0;
        }
        partial = s->cur && s->cur->partial;
    }
    int si = s->rescue >= 0 ? s->rescue : (partial ? -1 : s->active);
    if (si >= 0) {
        tx_fec *f = &t->f[si];
        if (s->rescue < 0) p4_refresh_tail(t, s);
        if (s->rescue < 0 && f->next_id >= f->k && (f->next_id == f->k || f->next_id + 1 >= f->n))
            fec_refresh(f);
        if (f->next_id >= f->n) return 0;
        uint32_t need = fec_hdr(f) + fec_block_len(f, f->next_id);
        /* PQ: a symbol wider than the datagram goes as a piece train when
         * it is the datagram's first frame (Rust next_fragment) */
        bool train = need > space && f->pq && space == payload && pqf_piece_train(f->bb, payload, fec_hdr(f));
        if (need > space && !train) {
            if (space < payload) return 0;
            if (s->rescue >= 0) return 0;
            if (!ids_full(t)) fec_restart(a, si, payload); /* the TU shrank (Rust: waits for an id) */
            return 0;
        }
        if (f->next_id >= f->k && !fec_encoder_ready(f)) {
            /* still building: no repair until it is (Rust encoder_initialized) */
            if (!fec_encoder_building(f)) f->n = f->next_id;   /* failed: no repairs possible */
            return 0;
        }
        if (c->pkt->n >= 0xffff) return 0;
        size_t w;
        if (train) {
            /* Rust fill_packet_with_dup: the whole frame, split; its first
             * piece is the datagram's only frame, the rest follow in the
             * next datagrams (send_one) */
            if (t->train.on) return 0;
            size_t fl = fec_write(f, f->next_id, t->train.frame, sizeof t->train.frame);
            size_t hdr = 0, b = 0, len0 = 0, pn = 0;
            if (fl) pn = pqf_split(t->train.frame, fl, payload, p, &w, &hdr, &b, &len0);
            if (fl && pn < 2) return 0;
            if (fl) {
                t->train.n = (uint8_t)pn;
                t->train.hdr = (uint16_t)hdr;
                t->train.b = (uint16_t)b;
                t->train.len0 = (uint16_t)len0;
            } else {
                w = 0;
            }
        } else {
            w = fec_write(f, f->next_id, p, space);
        }
        if (!w && f->pq && f->next_id >= f->k) {
            f->n = f->next_id;          /* Rust: a repair that cannot be encoded ends the repairs */
            return 0;
        }
        if (!w || !item_fec(t, c->pkt, si, f->next_id)) return 0;
        if (train) c->train = t->train.n;
        c->fec = true;
        c->fecq |= 1ull << q;
        if (f->next_id >= f->k) {
            t->st_repairs++;
            if (f->next_id == f->k && f->started) {
                uint64_t d = (uint64_t)(now - f->started);
                t->st_ttfr_n++;
                t->st_ttfr_sum += d;
                if (d > t->st_ttfr_max) t->st_ttfr_max = d;
                f->started = 0;
            }
        }
        f->next_id++;
        if (f->pq_slice && f->next_id <= f->k) {
            /* PQ slice planning (Rust stp.rs:5300): advance per source,
             * settle at the last one */
            fec_pq_slice_advance(&f->sl, &t->risk, f->next_id, f->k, f->len, f->off, now);
            if (f->next_id == f->k) {
                fec_plan pl;
                f->base_b = fec_pq_slice_settle(&f->sl, f->k, 2, s->have_root ? s->root.draw : 0, f->off, f->len,
                                                f->m->len, &pl) ? pl.proactive : 0;
                fec_trace_proactive(&t->risk, f->base_b);
                f->pq_slice = false;
            }
        }
        if (f->next_id == f->k && s->rescue < 0) {
            fec_refresh(f);
            fec_tail_complete(a, f, now);
        }
        if (s->p4_open && f->next_id >= f->n && !(s->cur && s->cur->seg && !s->cur->all_admitted) &&
            s->suspended < 0 && s->rescue_ready == 0)
            s->p4_closing = true;
        return w;
    }
    if (!partial) return 0;
    tx_msg *m = s->cur;
    bool whole = m->sent_off == 0 && m->len + FEC_WHOLE_HEADER <= space;
    if (!whole && m->sent_off == 0 && (c->no_chop || !win_open(t))) return 0;
    uint32_t hdr = whole ? FEC_WHOLE_HEADER : FEC_PLAIN_HEADER;
    if (space <= hdr && m->len) return 0;
    if (space < hdr) return 0;
    if (c->pkt->n >= 0xffff) return 0;
    uint32_t n = m->len - m->sent_off;
    if (n > space - hdr) n = space - hdr;
    const uint8_t *src = msg_bytes(m);
    size_t w;
    if (whole) w = stp_put_whole(p, space, src, n);
    else {
        if (m->sent_off == 0) { m->plain_id = new_id(t); (void)win_start(t); }
        w = stp_put_frag(p, space, m->sent_off + n == m->len, m->plain_id, m->sent_off, src + m->sent_off, n);
    }
    /* Rust: a retained message's frames are tagged, whole 0, fragment i as i + 1 */
    tx_plain *pr = m->pl_pid ? pl_find(t, m->pl_pid) : NULL;
    uint32_t ord = 0;
    if (pr && !whole) ord = ++m->pl_frags;
    if (!w || !item_msg(c->pkt, m, n, pr ? pr->pid : 0, ord)) return 0;
    if (pr) {
        pr->outstanding++;
        pr->frags = m->pl_frags;
    }
    m->sent_off += n;
    m->framed = true;
    if (whole) c->whole = true;
    return w;
}

static bool data_work(const stp_assoc *a);
bool stp_tx_has_data(const stp_assoc *a) { return a->txs && data_work(a); }
/* Rust needs_active_retry: sending (not in outage, data unsent or in
 * flight) or ACK feedback pending -- the receive-moderation hold cap */
bool stp_tx_active(const stp_assoc *a)
{
    if (!a->txs || a->state != STP_A_CONNECTED) return false;
    if (!a->outage && (data_work(a) || a->txs->cc.s.packets_in_flight > 0)) return true;
    return stp_ack_deadline(a) != STP_NEVER;
}

static bool data_work(const stp_assoc *a)
{
    const struct stp_tx *t = a->txs;
    if (t->dup_pending || t->train.on) return true;
    bool any_blk = false;
    for (uint32_t q = 0; q < t->nq; q++) any_blk |= sq_held(t, &t->sq[q]);
    if (t->nwait && !any_blk) return true;
    for (uint32_t q = 0; q < t->nq; q++) {
        const tx_sq *s = &t->sq[q];
        bool blk = any_blk && sq_held(t, s);
        if ((s->whead[0] || s->whead[1]) && !blk) return true;
        if (s->cur && !(s->cur->seg && blk)) return true;
        if (s->rescue_ready || s->rescue >= 0 || s->suspended >= 0 || s->nplain_resend) return true;
        if (s->active >= 0 && t->f[s->active].next_id < t->f[s->active].n) return true;
    }
    return false;
}

/* Rust startup_work: repairs or resends of startup-retained messages are
 * due on queue s; they go before new messages of every queue. */
static bool sq_startup_work(const struct stp_tx *t, const tx_sq *s)
{
    if (s->nplain_resend) return true;
    if (s->rescue >= 0 && t->f[s->rescue].sr) return true;
    if (!s->rescue_ready) return false;
    uint32_t q = (uint32_t)(s - t->sq);
    for (int i = 0; i < t->fcap; i++) {
        const tx_fec *f = &t->f[i];
        if (f->state == TXF_RETAINED && f->ready && f->q == q && f->sr && f->next_id < f->n) return true;
    }
    return false;
}

static void sq_clock(struct stp_tx *t)
{
    uint64_t min = UINT64_MAX;
    for (uint32_t q = 0; q < t->nq; q++)
        if (t->sq[q].on && t->sq[q].sched < min) min = t->sq[q].sched;
    if (min != UINT64_MAX && min > t->qclock) t->qclock = min;
}

/* Rust SendQueues::fill_packet_with_dup: the queues are separate senders
 * interleaved frame by frame. Each frame goes to the queue with the least
 * (debt, fill tier, scheduled bytes), ties round-robin from the queue after
 * the last one served; a queue more than a packet ahead of the service
 * clock is in debt once the packet has a frame. A queue that was idle
 * catches up to the service clock instead of banking credit. Returns the
 * payload bytes used; with one queue this is the plain frame loop. */
/* Rust holds_unit: an FEC unit of this queue still has symbols to send
 * at the TU it was admitted at (an open send slot not sealing, a unit
 * paused for a rescue, a retained unit ready for rescue). */
static bool sq_holds_unit(const struct stp_tx *t, const tx_sq *s)
{
    if (s->rescue >= 0 && t->f[s->rescue].next_id < t->f[s->rescue].n) return true;
    if (s->active >= 0 && t->f[s->active].next_id < t->f[s->active].n && !s->p4_closing) return true;
    return s->suspended >= 0 || s->rescue_ready != 0;
}

/* Rust queue_payload (PROTOCOL.md "Queue TU"): the queue's TU at the
 * current TU cur. It rises to cur only when no unit holds it, and drops
 * to cur at once. */
static uint16_t sq_tu(const struct stp_tx *t, tx_sq *s, uint16_t cur)
{
    if (s->qtu == 0 || s->qtu > cur || (s->qtu < cur && !sq_holds_unit(t, s))) s->qtu = cur;
    return s->qtu;
}

/* cap is the current TU's payload; c->dcap returns the datagram's, the
 * queue TU of its first frame: later frames come only from queues with
 * an equal queue TU. */
static uint32_t fill_packet(stp_assoc *a, uint8_t *p, uint32_t cap, fill_ctx *c, cx_ns now)
{
    struct stp_tx *t = a->txs;
    uint32_t nq = t->nq;
    for (uint32_t q = 0; q < nq; q++) {
        tx_sq *s = &t->sq[q];
        bool on = can_emit(a, s);
        if (!stp_alive(a) || a->txs != t) return 0;
        if (!s->on && s->sched < t->qclock) s->sched = t->qclock;
        s->on = on;
    }
    sq_clock(t);
    if (t->qclock > (1ull << 60)) {
        for (uint32_t q = 0; q < nq; q++) t->sq[q].sched = t->sq[q].sched > t->qclock ? t->sq[q].sched - t->qclock : 0;
        t->qclock = 0;
    }
    uint64_t blocked = 0;
    uint32_t used = 0;
    bool first = true;
    uint32_t dcap = cap;
    c->dcap = cap;
    while (used + FEC_WHOLE_HEADER <= dcap) {
        int best = -1;
        bool bidle = true;
        bool bdebt = true;
        int btier = 0x100;
        uint64_t bsched = UINT64_MAX;
        for (uint32_t step = 0; step < nq; step++) {
            uint32_t i = (t->qnext + step) % nq;
            tx_sq *s = &t->sq[i];
            if (!s->on || (blocked >> i & 1)) continue;
            uint32_t qcap = pt_cap(sq_tu(t, s, (uint16_t)(cap + STP_OVERHEAD)));
            if (!first && qcap != dcap) continue;
            int tier = fill_tier(a, s, qcap, qcap - used, first, c->no_chop);
            if (!stp_alive(a) || a->txs != t) return 0;
            if (tier < 0) continue;
            bool debt = !first && s->sched > t->qclock + cap;
            bool idle = !sq_startup_work(t, s);                 /* Rust: (!startup_work, debt, tier, bytes) */
            if (idle < bidle ||
                (idle == bidle &&
                 (debt < bdebt || (debt == bdebt && (tier < btier || (tier == btier && s->sched < bsched)))))) {
                best = (int)i;
                bidle = idle;
                bdebt = debt;
                btier = tier;
                bsched = s->sched;
            }
        }
        if (best < 0) break;
        tx_sq *s = &t->sq[best];
        if (first) dcap = pt_cap(sq_tu(t, s, (uint16_t)(cap + STP_OVERHEAD)));   /* Rust: queue_payload again */
        size_t w = next_fragment(a, s, p + used, dcap - used, dcap, c, now);
        if (!stp_alive(a) || a->txs != t) return 0;
        if (!w) {
            blocked |= 1ull << best;
            if (used == 0 || !can_emit(a, s)) s->on = false;
            if (!stp_alive(a) || a->txs != t) return 0;
        } else {
            first = false;
            c->dcap = dcap;
            t->qnext = ((uint32_t)best + 1) % nq;
            s->sched += w;
            used += (uint32_t)w;
            s->on = can_emit(a, s);
            if (!stp_alive(a) || a->txs != t) return 0;
            if (c->train) break;                    /* a first piece: the datagram's only frame */
        }
        sq_clock(t);
    }
    return used;
}

/* Rust p4_tag_committed: the socket accepted a datagram carrying these
 * tags; only this moves the forget cap of a sealed or startup-kept unit,
 * and of a retained plain message, to now plus the cap of this moment. */
static void p4_committed(struct stp_tx *t, const tx_pkt *p, uint64_t fecq, cx_ns now)
{
    for (uint32_t q = 0; q < t->nq; q++) {
        if (!(fecq >> q & 1)) continue;
        tx_sq *s = &t->sq[q];
        if (now > s->p4_last_commit) s->p4_last_commit = now;
    }
    for (int i = 0; i < p->n; i++) {
        const tx_item *it = &p->it[i];
        if (it->type == TX_I_MSG && it->pid) {
            tx_plain *r = pl_find(t, it->pid);
            if (!r) continue;
            if (now > r->last_commit) r->last_commit = now;
            r->expires = r->last_commit + t->p4_hold;
        } else if (it->type == TX_I_FEC && it->fec >= 0 && it->fec < t->fcap) {
            tx_fec *f = &t->f[it->fec];
            if (f->state == TXF_FREE || f->gen != it->gen) continue;
            if (now > f->last_commit) f->last_commit = now;
            if (t->sq[f->q].p4_sealed || f->detached) f->expires = f->last_commit + t->p4_hold;
        }
    }
}

static tx_pkt *record(stp_assoc *a, uint64_t nonce, uint16_t tu, cx_ns now)
{
    tx_pkt *rec = tx_peek(a->txs, nonce);
    rec->nonce = nonce;
    rec->t = now;
    rec->size = tu;
    rec->charge = (uint32_t)tu + TX_NET_EXTRA;
    rec->kind = TX_P_APP;
    return rec;
}

/* Release the items of a packet that will never resolve (overwritten
 * ring slot or teardown). */
static void items_abandon(stp_assoc *a, tx_pkt *p);
static void items_settle(stp_assoc *a, tx_pkt *p, bool acked);

/* The first piece's record of a piece packet p (itself or the train's
 * first), NULL when it is gone from the ring. */
static tx_pkt *piece_first(struct stp_tx *t, tx_pkt *p)
{
    if (p->pc_n) return p;
    tx_pkt *f = tx_peek(t, p->pc_first);
    return f && f->nonce == p->pc_first && f->pc_n ? f : NULL;
}

/* Rust piece_resolved: count pieces resolved (lost when lost); when all
 * are, the symbol's items settle: delivered only if every piece was
 * acknowledged (Rust piece_acked), else lost. */
static void piece_resolved(stp_assoc *a, tx_pkt *f, uint32_t count, bool lost)
{
    uint32_t r = f->pc_resolved + count;
    f->pc_resolved = (uint8_t)(r > f->pc_n ? f->pc_n : r);
    if (lost) f->pc_lost = true;
    if (f->pc_resolved >= f->pc_n) items_settle(a, f, f->pc_acked >= f->pc_n && !f->pc_lost);
}

/* Rust abandon_piece_train: the rest of the train cannot go (TU shrank,
 * gap too long): the symbol is lost. */
static void train_abandon(stp_assoc *a)
{
    struct stp_tx *t = a->txs;
    t->train.on = false;
    t->st_piece_trains_abandoned++;
    tx_pkt *f = tx_peek(t, t->train.first);
    if (f && f->nonce == t->train.first && f->pc_n) piece_resolved(a, f, (uint32_t)(t->train.n - t->train.next), true);
}

/* Rust fill_piece: the next piece of the train in flight, the datagram's
 * only frame, padded. 1: sent; 0: abandoned, fill normally; -1: stop. */
static int send_piece(stp_assoc *a, tx_pkt *rec, uint8_t *p, uint16_t cur, uint64_t nonce, cx_ns now)
{
    struct stp_tx *t = a->txs;
    size_t st, len;
    pqf_piece_range(t->train.n, t->train.len0, t->train.b, t->train.next, &st, &len);
    int kind = pqf_continuation_kind(nonce - t->train.prev);
    /* every piece goes at the first's TU; a TU below it ends the train */
    uint16_t tu = t->train.tu;
    uint32_t cap = pt_cap(tu);
    if (kind < 0 || tu > cur || 1 + len > cap) {
        train_abandon(a);
        return stp_alive(a) && a->txs == t ? 0 : -1;
    }
    p[0] = (uint8_t)kind;
    memcpy(p + 1, t->train.frame + t->train.hdr + st, len);
    memset(p + 1 + len, STP_K_PAD, cap - 1 - len);
    if (stp_send_data(a, p, cap, tu, STP_ROLE_APP, rec, 1, now) != CX_OK) return -1;
    if (!stp_alive(a) || a->txs != t) return -1;
    record(a, nonce, tu, now);
    if (tu < cur) t->st_qtu_below++;
    rec->pc_cont = true;
    rec->pc_first = t->train.first;
    rec->bg = fec_rand_background(&t->risk, a->outage, now);
    fec_adaptive_on_data_sent(&t->ad, nonce);
    t->train.prev = nonce;
    if (++t->train.next >= t->train.n) t->train.on = false;
    t->st_pkts++;
    tx_cc_sent(a, rec, now);
    return 1;
}

/* Rust plan_target_copy: the whole-duplicate copy of a datagram of
 * payload dcap, padded to it; the copy keeps that size (PROTOCOL.md
 * "Queue TU"). */
static void dup_plan(struct stp_tx *t, const uint8_t *p, uint32_t used, uint32_t dcap)
{
    memcpy(t->dup_buf, p, used);
    memset(t->dup_buf + used, STP_K_PAD, dcap - used);
    t->dup_len = dcap;
}

/* The pending copy's payload length when it can go as nonce at a current
 * payload of cap, else 0 (dropped). */
static uint32_t dup_take(struct stp_tx *t, uint32_t cap, uint64_t nonce)
{
    if (!t->dup_pending) return 0;
    t->dup_pending = false;
    return t->dup_len <= cap && t->dup_of + 1 == nonce ? t->dup_len : 0;
}

/* Build and send one packet. Returns false when nothing more can go. */
static bool send_one(stp_assoc *a, cx_ns now)
{
    struct stp_tx *t = a->txs;
    uint16_t tu = stp_tx_tu(a);
    uint32_t cap = pt_cap(tu);
    uint8_t *p = a->s->tbuf;
    uint64_t nonce = a->next_ctr[STP_DATA];
    /* commit the record pages of this nonce first (Rust lazily paged
     * packets_waiting_ack): no memory, no send */
    tx_pkt *rec = tx_make(a, nonce);
    if (!rec || !stp_sent_make(a, nonce)) return false;
    items_abandon(a, rec);
    if (!stp_alive(a) || a->txs != t) return false;
    pkt_clear(rec);
    if (t->dup_pending) {                                   /* the copy, next sequence */
        uint32_t dl = dup_take(t, cap, nonce);
        if (dl) {                                           /* at its original's size */
            uint16_t dtu = (uint16_t)(dl + STP_OVERHEAD);
            memcpy(p, t->dup_buf, dl);
            p[0] = (uint8_t)((p[0] & 0x0f) | 0x20);
            if (stp_send_data(a, p, dl, dtu, STP_ROLE_APP, rec, 1, now) != CX_OK) return false;
            if (!stp_alive(a) || a->txs != t) return false;
            record(a, nonce, dtu, now);
            if (dtu < tu) t->st_qtu_below++;
            rec->dup = true;
            rec->partner = t->dup_of;
            rec->bg = fec_rand_background(&t->risk, a->outage, now);
            tx_pkt *o = tx_peek(t, t->dup_of);
            if (o && o->nonce == t->dup_of) o->partner = nonce;
            fec_adaptive_on_data_sent(&t->ad, nonce);
            t->st_pkts++;
            t->st_dups++;
            tx_cc_sent(a, rec, now);
            return true;
        }
    }
    if (t->train.on) {
        int r = send_piece(a, rec, p, tu, nonce, now);
        if (r) return r > 0;
    }
    fill_ctx c = { .pkt = rec };
    c.no_chop = fec_duplicate_now(&t->risk, now);
    uint32_t used = fill_packet(a, p, cap, &c, now);
    if (!stp_alive(a) || a->txs != t) return false;
    if (used == 0) { pkt_clear(rec); return false; }
    if (c.no_chop && c.whole) p[0] |= 0x10;
    bool dup = c.no_chop && c.whole;
    uint16_t dtu = (uint16_t)(c.dcap + STP_OVERHEAD);      /* the queue TU of its first frame */
    if (dup) dup_plan(t, p, used, c.dcap);                  /* plaintext copy, padded */
    if (stp_send_data(a, p, used, dtu, STP_ROLE_APP, rec, 1, now) != CX_OK) {
        if (stp_alive(a) && a->txs == t) {
            rec->nonce = UINT64_MAX;
            items_abandon(a, rec);                      /* never sent: lost */
            if (a->txs == t) pkt_clear(rec);
        }
        return false;
    }
    if (!stp_alive(a) || a->txs != t) return false;
    record(a, nonce, dtu, now);
    if (dtu < tu) t->st_qtu_below++;
    rec->bg = fec_rand_background(&t->risk, a->outage, now);
    fec_adaptive_on_data_sent(&t->ad, nonce);
    t->p4_now = now > t->p4_now ? now : t->p4_now;
    p4_committed(t, rec, c.fecq, now);
    if (c.train) {                                          /* a train starts */
        rec->pc_n = c.train;
        t->train.on = true;
        t->train.tu = dtu;
        t->train.next = 1;
        t->train.first = t->train.prev = nonce;
        t->st_piece_trains++;
    }
    if (dup) {                                              /* the copy goes next */
        t->dup_pending = true;
        t->dup_of = nonce;
    }
    t->st_pkts++;
    tx_cc_sent(a, rec, now);
    return true;
}

/* ------------------------------------------------- resolution */

/* FEC ordinals [first, first+count) of an item: acknowledged or lost. */
static void item_fec_resolve(stp_assoc *a, const tx_item *it, bool acked, uint64_t seq)
{
    struct stp_tx *t = a->txs;
    if (it->fec < 0 || it->fec >= t->fcap) return;
    tx_fec *f = &t->f[it->fec];
    if (f->state == TXF_FREE || f->gen != it->gen) return;
    if (f->inflight) f->inflight--;
    if (f->epoch == it->epoch) {
        if (seq >= f->first_seq) f->finalized += it->count;
        if (acked) {
            for (uint32_t o = it->first; o < it->first + it->count; o++) {
                fec_mark_delivered(a, f, o);
                if (!a->txs || a->txs != t) return;
            }
            win_seen(t, f);
        } else {
            f->lost += it->count;
            f->group_lost += it->count;
            t->st_lost += it->count;
            if (f->state == TXF_ACTIVE || f->state == TXF_RETAINED) {
                fec_refresh(f);
                if (t->sq[f->q].rescue == it->fec && f->state == TXF_RETAINED) rescue_yield(t, f);
                else rescue_mark(t, f);
            }
        }
    }
    /* Rust fec_finalize_tags: a startup-retained unit short of its receipts
     * with nothing left in flight is topped up */
    if ((f->state == TXF_ACTIVE || f->state == TXF_RETAINED) && f->epoch == it->epoch && sr_topup(t, f) &&
        f->state == TXF_RETAINED)
        rescue_mark(t, f);
    /* Rust p4_tag_acked: kept past the root (sealed or detached) and delivered */
    if (acked && f->state == TXF_RETAINED && (t->sq[f->q].p4_sealed || f->detached) && fec_delivered_enough(f)) {
        fec_forget(a, it->fec);                             /* Rust: Delivered */
        if (f->state == TXF_GONE && f->inflight == 0) {
            fec_settle(a, f, f->delivered >= f->k);
            fec_release(a, it->fec);
        }
        return;
    }
    if (f->state == TXF_RETAINED && !f->ready && t->sq[f->q].rescue != it->fec && f->finalized >= f->next_id &&
        f->next_id >= f->n) {
        fec_forget(a, it->fec);                             /* Rust: Finalized */
        return;
    }
    if (f->state == TXF_GONE && f->inflight == 0) {
        fec_settle(a, f, f->delivered >= f->k);
        fec_release(a, it->fec);
    }
}

static void item_resolve(stp_assoc *a, const tx_item *it, bool acked, uint64_t seq)
{
    if (it->type == TX_I_FEC) { item_fec_resolve(a, it, acked, seq); return; }
    if (it->type != TX_I_MSG) return;
    struct stp_tx *t = a->txs;
    if (it->pid) {
        /* startup retention: the message's verdict waits for its release */
        if (acked) pl_acked(a, it->pid, it->ord);
        if (!stp_alive(a) || a->txs != t) return;
        pl_finalized(a, it->pid, !acked);
        if (!stp_alive(a) || a->txs != t) return;
    }
    tx_msg *m = it->m;
    if (!m) return;
    if (!it->pid) {
        if (acked) m->acked += it->bytes; else m->failed = true;
    }
    m->refs--;
    m->pend--;
    msg_check(a, m);
}

/* A receipt for a datagram already declared lost (Rust p4_tag_acked: each
 * symbol counts once, whether the receipt is for the original, its copy, or
 * a datagram declared lost). */
static void items_late_ack(stp_assoc *a, tx_pkt *p)
{
    struct stp_tx *t = a->txs;
    for (int i = 0; i < p->n && a->txs == t; i++) {
        const tx_item *it = &p->it[i];
        if (it->type == TX_I_MSG) {
            if (it->pid) pl_acked(a, it->pid, it->ord);
            continue;
        }
        if (it->type != TX_I_FEC || it->fec < 0 || it->fec >= t->fcap) continue;
        tx_fec *f = &t->f[it->fec];
        if (f->state == TXF_FREE || f->gen != it->gen || f->epoch != it->epoch) continue;
        for (uint32_t o = it->first; o < it->first + it->count; o++) {
            fec_mark_delivered(a, f, o);
            if (!a->txs || a->txs != t) return;
        }
        win_seen(t, f);
        if (f->state == TXF_RETAINED && (t->sq[f->q].p4_sealed || f->detached) && fec_delivered_enough(f)) {
            fec_forget(a, it->fec);
            if (f->state == TXF_GONE && f->inflight == 0) {
                fec_settle(a, f, f->delivered >= f->k);
                fec_release(a, it->fec);
            }
        }
    }
}

/* Settle a packet's items (once). */
static void items_settle(stp_assoc *a, tx_pkt *p, bool acked)
{
    struct stp_tx *t = a->txs;
    if (p->items_settled) {
        if (acked && p->items_lost && !p->late_acked) {
            p->late_acked = true;
            items_late_ack(a, p);
        }
        return;
    }
    p->items_settled = true;
    p->items_lost = !acked;
    for (int i = 0; i < p->n && a->txs == t; i++) item_resolve(a, &p->it[i], acked, p->nonce);
}

static void items_abandon(stp_assoc *a, tx_pkt *p)
{
    if (p->nonce == 0 && p->n == 0) return;
    if (!p->items_settled && p->n) items_settle(a, p, false);
}

/* Resolution of an original packet, joining its duplicate: acknowledged
 * when either copy is, lost when both are. */
static void pkt_items(stp_assoc *a, tx_pkt *p, bool acked)
{
    struct stp_tx *t = a->txs;
    if (p->pc_n || p->pc_cont) {                            /* a piece (never duplicated) */
        tx_pkt *f = piece_first(t, p);
        if (!f) return;
        if (acked) {
            if (f->pc_acked < f->pc_n) f->pc_acked++;
            if (p->lost) {                                  /* late: already counted resolved */
                if (f->pc_resolved >= f->pc_n) items_settle(a, f, f->pc_acked >= f->pc_n && !f->pc_lost);
                return;
            }
        }
        piece_resolved(a, f, 1, !acked);
        return;
    }
    if (p->dup) {                                           /* a copy: settle its original */
        tx_pkt *o = tx_peek(t, p->partner);
        if (!o || o->nonce != p->partner || o->partner != p->nonce) return;
        if (acked) items_settle(a, o, true);
        else if (o->lost) items_settle(a, o, false);
        return;
    }
    if (acked) { items_settle(a, p, true); return; }
    if (p->partner) {
        tx_pkt *c = tx_peek(t, p->partner);
        if (c && c->nonce == p->partner && !c->done && !c->lost) return;   /* the copy may still arrive */
        if (c && c->nonce == p->partner && c->done) { items_settle(a, p, true); return; }
    } else if (t->dup_pending && t->dup_of == p->nonce) {
        return;                                             /* its copy is not sent yet */
    }
    items_settle(a, p, false);
}

void stp_tx_resolved(stp_assoc *a, void *tx_first, uint32_t tx_n, bool acked, cx_ns now)
{
    (void)tx_n;
    struct stp_tx *t = a->txs;
    tx_pkt *p = tx_first;
    if (!t || !p || p->done) return;
    t->stuck = false;
    tx_cc_outage(a, a->outage, now);
    if (acked) {
        bool was_lost = p->lost;
        p->done = true;
        if (p->kind == TX_P_UPWARD) { tx_pmtu_resolved(a, p, true, now); return; }
        if (!was_lost) {
            fec_rand_resolved(&t->risk, p->bg, false);
            fec_adaptive_on_sequence_finalized(&t->ad, p->nonce, false, now);
        }
        tx_cc_on_ack(a, p, was_lost, now);
        tx_pmtu_data_acked(a, p, now);
        pkt_items(a, p, true);
    } else {
        if (p->lost) return;
        p->lost = true;
        if (p->kind == TX_P_UPWARD) { tx_pmtu_resolved(a, p, false, now); return; }
        fec_rand_resolved(&t->risk, p->bg, true);
        fec_adaptive_on_sequence_finalized(&t->ad, p->nonce, true, now);
        tx_cc_on_loss(a, p, now);
        pkt_items(a, p, false);
    }
}

/* ------------------------------------------------- P4 forget cap */

/* Rust SendQueues::startup_service, once per send tick. startup: the
 * connection has not taken its first congestion event. New messages are
 * retained while that holds and stalls have not added up to the limit. */
static void startup_service(struct stp_tx *t, cx_ns now, bool startup)
{
    if (!startup) t->sr_over = true;
    bool stalled = false;
    for (uint32_t q = 0; q < t->nq && !stalled; q++) stalled = sr_blocked(t, &t->sq[q]);
    if (stalled && t->sr_stall_mark) t->sr_stall_ns += now > t->sr_stall_mark ? now - t->sr_stall_mark : 0;
    t->sr_stall_mark = stalled ? (now ? now : 1) : 0;
    if (t->sr_stall_ns >= TX_SR_STALL_LIMIT && !t->sr_timed_out) {
        /* held back for the whole limit: retention stops for new messages,
         * the id window stops holding identities back */
        t->sr_timed_out = true;
        t->sr_over = true;
        t->win_lifted = true;
    }
    t->sr_retain = t->sr_enabled && !t->sr_over;
    uint64_t held = 0;
    for (uint32_t q = 0; q < t->nq; q++) held += t->sq[q].rq_bytes;
    if (held > t->sr_peak) t->sr_peak = held;
}

static cx_ns startup_stall_deadline(const struct stp_tx *t)
{
    if (!t->sr_stall_mark || t->sr_timed_out) return STP_NEVER;
    return t->sr_stall_mark + (TX_SR_STALL_LIMIT - t->sr_stall_ns);
}

static void p4_service(stp_assoc *a, cx_ns now)
{
    struct stp_tx *t = a->txs;
    t->p4_hold = p4_hold(a, now);
    if (now > t->p4_now) t->p4_now = now;
    for (uint32_t q = 0; q < t->nq; q++) {
        p4_forget_expired(a, &t->sq[q], now);
        if (!stp_alive(a) || a->txs != t) return;
    }
}

/* Rust p4_forget_deadline, all queues, and the stall limit. */
static cx_ns p4_deadline(const stp_assoc *a)
{
    const struct stp_tx *t = a->txs;
    cx_ns silent = a->last_peer ? a->last_peer + TX_P4_GATE_SILENCE : STP_NEVER;
    cx_ns d = startup_stall_deadline(t);
    for (uint32_t q = 0; q < t->nq; q++) {
        const tx_sq *s = &t->sq[q];
        cx_ns startup = s->wake_at >= silent ? STP_NEVER : s->wake_at;
        if (startup < d) d = startup;
        if (!s->p4_sealed) continue;
        cx_ns m = STP_NEVER;
        for (int i = 0; i < t->fcap; i++) {
            const tx_fec *f = &t->f[i];
            if (f->state != TXF_RETAINED || f->q != q || !p4_cap_may_forget(a, f)) continue;
            cx_ns due = f->expires > f->last_commit + t->p4_hold ? f->expires : f->last_commit + t->p4_hold;
            if (due < m) m = due;
        }
        if (m == STP_NEVER) continue;
        if (t->p4_resume + t->p4_hold > m) m = t->p4_resume + t->p4_hold;
        if (m >= silent) continue;
        if (m < d) d = m;
    }
    return d;
}

/* ------------------------------------------------------------ seam */

cx_err stp_tx_init(stp_assoc *a)
{
    struct stp_tx *t = calloc(1, sizeof *t);
    if (!t) return CX_E_NOMEM;
    t->ring = calloc(STP_SENT_PAGES, sizeof *t->ring);
    if (!t->ring) { free(t); return CX_E_NOMEM; }
    t->nq = a->s->nq ? a->s->nq : 1;
    t->sq = calloc(t->nq, sizeof *t->sq);
    if (!t->sq) { free(t->ring); free(t); return CX_E_NOMEM; }
    for (uint32_t q = 0; q < t->nq; q++) {
        t->sq[q].active = t->sq[q].suspended = t->sq[q].rescue = -1;
        t->sq[q].wake_at = STP_NEVER;
    }
    t->sr_enabled = stp_startup_retain_default();
    t->rq_byte_limit = TX_FEC_RETAIN_SOURCE_BYTES / t->nq;   /* Rust RetentionQuota::new, per queue */
    t->rq_slot_limit = TX_FEC_RETAIN_SLOTS / t->nq;
    t->exp_q = 1;
    t->ffree = -1;
    t->next_id = 1;
    cx_ns now = cx_now();
    fec_adaptive_init(&t->ad, &tx_fec_cfg, now);
    a->txs = t;
    tx_pmtu_init(a);
    tx_cc_init(a, now);
    t->p4_hold = TX_P4_MIN_HOLD;
    return CX_OK;
}

void stp_tx_free(stp_assoc *a, bool notify)
{
    struct stp_tx *t = a->txs;
    if (!t) return;
    a->txs = NULL;
    for (uint32_t i = 0; i < t->npl; i++) {                 /* startup-retained messages */
        tx_plain *p = &t->pl[i];
        if (p->dead) continue;
        free(p->data);
        tx_msg *m = p->m;
        if (!m) continue;
        m->refs--;
        m->pend--;
        bool listed = false;
        for (tx_msg *h = t->head; h && !listed; h = h->next) listed = h == m;
        if (!listed && m->refs == 0) msg_free(m);           /* else freed below */
    }
    free(t->pl);
    for (uint32_t q = 0; q < t->nq; q++) pf_drop(&t->sq[q]);
    for (tx_msg *m = t->head; m; m = m->next) q_release(a, t, m);
    for (tx_msg *m = t->head, *nx; m; m = nx) {
        nx = m->next;
        if (notify && !m->cancelled && !a->link->closed) sent_event(a, m->handle, false);
    }
    /* every message is reachable from the FIFO or from a slot / item;
     * one that nothing references (never framed) is freed here */
    for (tx_msg *m = t->head, *nx; m; m = nx) {
        nx = m->next;
        m->prev = m->next = NULL;
        if (m->refs == 0) msg_free(m);
        else m->finished = true;
    }
    for (int i = 0; i < t->fcap; i++) {
        tx_fec *f = &t->f[i];
        if (f->state == TXF_FREE) continue;
        fec_drop_data(f);
        free(f->dbits);
        if (f->m) { f->m->refs--; if (!f->m->finished) f->m->finished = true; }
    }
    for (uint32_t i = 0; i < STP_SENT_RING; i++) {
        if (!t->ring[i / STP_SENT_PG]) { i += STP_SENT_PG - 1; continue; }
        tx_pkt *p = &t->ring[i / STP_SENT_PG][i % STP_SENT_PG];
        if (p->items_settled) continue;
        for (int j = 0; j < p->n; j++)
            if (p->it[j].type == TX_I_MSG && p->it[j].m) p->it[j].m->refs--;
    }
    /* free messages now unreferenced: walk slots and ring again */
    for (int i = 0; i < t->fcap; i++)
        if (t->f[i].state != TXF_FREE && t->f[i].m && t->f[i].m->refs == 0) {
            tx_msg *m = t->f[i].m;
            for (int j = i; j < t->fcap; j++) if (t->f[j].m == m) t->f[j].m = NULL;
            msg_free(m);
        }
    for (uint32_t i = 0; i < STP_SENT_RING; i++) {
        if (!t->ring[i / STP_SENT_PG]) { i += STP_SENT_PG - 1; continue; }
        tx_pkt *p = &t->ring[i / STP_SENT_PG][i % STP_SENT_PG];
        if (p->items_settled) continue;
        for (int j = 0; j < p->n; j++) {
            tx_msg *m = p->it[j].type == TX_I_MSG ? p->it[j].m : NULL;
            if (!m || m->refs) continue;
            for (uint32_t q = i; q < STP_SENT_RING; q++) {
                if (!t->ring[q / STP_SENT_PG]) { q += STP_SENT_PG - 1; continue; }
                tx_pkt *o = &t->ring[q / STP_SENT_PG][q % STP_SENT_PG];
                for (int r = 0; r < o->n; r++)
                    if (o->it[r].type == TX_I_MSG && o->it[r].m == m) o->it[r].type = 0;
            }
            msg_free(m);
        }
    }
    for (uint32_t g = 0; g < STP_SENT_PAGES; g++) {
        if (!t->ring[g]) continue;
        for (uint32_t i = 0; i < STP_SENT_PG; i++)
            if (t->ring[g][i].cap && t->ring[g][i].it != t->ring[g][i].in) free(t->ring[g][i].it);
        free(t->ring[g]);
    }
    free(t->f);
    free(t->ring);
    free(t->sq);
    free(t);
}

static tx_msg *msg_append(struct stp_tx *t, uint64_t handle)
{
    tx_msg *m = calloc(1, sizeof *m);
    if (!m) return NULL;
    m->handle = handle;
    m->prev = t->tail;
    if (t->tail) t->tail->next = m; else t->head = m;
    t->tail = m;
    t->stuck = false;
    return m;
}

/* Queue limits (cx_stp_config.queue_bytes_default, send_global_bytes,
 * max_queued_messages): a high-water mark, so one message may overshoot. */
static bool q_full(const stp_assoc *a, uint32_t queue, bool copied)
{
    const cx_stp *s = a->s;
    if (s->q_msgs >= s->q_max_msgs) return true;
    return copied && (a->txs->qbytes[queue] > s->q_limit[queue] || s->q_bytes > s->q_global);
}

static void q_hold(stp_assoc *a, tx_msg *m, uint32_t queue, uint32_t bytes)
{
    struct stp_tx *t = a->txs;
    m->queue = queue;
    m->qcounted = true;
    m->qheld = bytes;
    t->qbytes[queue] += bytes;
    t->queued += bytes;
    t->qmsgs++;
    a->s->q_bytes += bytes;
    a->s->q_msgs++;
}

cx_err stp_tx_enqueue(stp_assoc *a, uint32_t queue, const uint8_t *msg, size_t n, uint64_t handle)
{
    struct stp_tx *t = a->txs;
    if (!t) return CX_E_CLOSED;
    if (n > ((size_t)1 << 30)) return CX_E_LIMIT;      /* 3.8.5 (c) */
    if (queue >= a->s->nq) return CX_E_ARG;
    if (q_full(a, queue, true)) return CX_E_AGAIN;
    uint8_t *d = malloc(n ? n : 1);
    if (!d) return CX_E_NOMEM;
    if (n) memcpy(d, msg, n);
    tx_msg *m = msg_append(t, handle);
    if (!m) { free(d); return CX_E_NOMEM; }
    m->data = d;
    m->len = (uint32_t)n;
    q_hold(a, m, queue, (uint32_t)n);
    wait_push(t, m);
    p4_forget_sealed(a, &t->sq[queue]);                 /* Rust submit: Newer (this queue) */
    return CX_OK;
}

cx_err stp_tx_enqueue_src(stp_assoc *a, uint32_t queue, uint64_t len, const cx_stp_source *src,
                          uint64_t handle)
{
    struct stp_tx *t = a->txs;
    if (!t) return CX_E_CLOSED;
    if (len > ((uint64_t)1 << 30)) return CX_E_LIMIT;  /* 3.8.5 (c) */
    if (queue >= a->s->nq) return CX_E_ARG;
    if (q_full(a, queue, false)) return CX_E_AGAIN;
    tx_msg *m = msg_append(t, handle);
    if (!m) return CX_E_NOMEM;
    m->streamed = true;
    m->src = *src;
    m->len = (uint32_t)len;
    q_hold(a, m, queue, 0);
    wait_push(t, m);
    p4_forget_sealed(a, &t->sq[queue]);
    return CX_OK;
}

/* Cancel: no SENT; units stop (accounting continues until their packets
 * resolve). */
static void msg_cancel(stp_assoc *a, tx_msg *m)
{
    struct stp_tx *t = a->txs;
    if (m->finished) return;
    m->cancelled = true;
    q_release(a, t, m);
    tx_sq *s = &t->sq[m->queue];
    wait_pop(t, m);
    if (m->partial && s->cur == m && m->sent_off == 0) {
        m->sent_off = m->len;                           /* nothing framed yet */
    }
    if (s->cur == m) { s->cur = NULL; pf_drop(s); }
    m->all_admitted = true;
    for (int i = 0; i < t->fcap; i++)
        if (t->f[i].m == m && (t->f[i].state == TXF_ACTIVE || t->f[i].state == TXF_RETAINED)) fec_forget(a, i);
    if (!stp_alive(a) || a->txs != t) return;
    msg_check(a, m);
    if (!m->finished) {                                  /* items still in flight */
        m->finished = true;
        msg_unlink(t, m);
        if (m->refs == 0) msg_free(m);
    }
}

void stp_tx_cancel(stp_assoc *a, uint64_t handle)
{
    struct stp_tx *t = a->txs;
    if (!t) return;
    for (tx_msg *m = t->head; m; m = m->next)
        if (m->handle == handle) { msg_cancel(a, m); return; }
}

bool stp_tx_progress(const stp_assoc *a, uint64_t handle, uint64_t *acked, uint64_t *len)
{
    const struct stp_tx *t = a->txs;
    if (!t) return false;
    for (const tx_msg *m = t->head; m; m = m->next)
        if (m->handle == handle) {
            if (acked) *acked = m->acked < m->len ? m->acked : m->len;
            if (len) *len = m->len;
            return true;
        }
    return false;
}

uint16_t stp_tx_tu(const stp_assoc *a)
{
    const struct stp_tx *t = a->txs;
    uint16_t tu = t ? t->pm.tu : CX_STP_TU_MIN_SEND;
    uint16_t c = tx_pmtu_ceiling(a);
    return tu < c ? tu : c;
}

/* Packets a fresh message of n bytes takes at the current TU: one whole
 * frame, else K FEC source symbols (kind 4 at payload - 21; segments at
 * payload - 37), before any repair. */
uint32_t stp_tx_msg_packets(const stp_assoc *a, size_t n)
{
    uint32_t pt = pt_cap(stp_tx_tu(a));
    if (n + FEC_WHOLE_HEADER <= pt) return 1;
    if (a->pq) {                    /* K symbols of S, each pieces datagrams */
        uint32_t S = (uint32_t)pqf_symbol_bytes(n > PQF_UNIT_CAP ? PQF_UNIT_CAP : n, pt, n > PQF_UNIT_CAP ? PQF_SEG_HDR : PQF_HDR);
        if (!S) return (uint32_t)((n + pt - 1) / pt);   /* plain fragments */
        uint64_t kp = (n + S - 1) / S * pqf_pieces_per_symbol(pt);
        return kp > UINT32_MAX ? UINT32_MAX : (uint32_t)kp;
    }
    uint64_t w = n > FEC_SEGMENT_BYTES ? seg_w(pt) : (pt - FEC_SYMBOL_HEADER > 0x3fff ? 0x3fff : pt - FEC_SYMBOL_HEADER);
    uint64_t k = (n + w - 1) / w;
    return k > UINT32_MAX ? UINT32_MAX : (uint32_t)k;
}

static bool flight_open(const stp_assoc *a)
{
    uint64_t next = a->next_ctr[STP_DATA];
    return next - a->sent_lo < STP_SENT_RING - TX_RING_MARGIN;   /* Rust: < CAPACITY - 1 */
}

bool stp_tx_has_work(const stp_assoc *a)
{
    const struct stp_tx *t = a->txs;
    /* Rust generic_probe_idle: not idle while the startup geometry guard
     * lasts (a held PQ message is not data work) */
    return t && (data_work(a) || t->pm.cand_out || tx_pmtu_guard(a));
}

void stp_tx_pump(stp_assoc *a, cx_ns now)
{
    struct stp_tx *t = a->txs;
    if (!t || a->state != STP_A_CONNECTED) return;
    tx_cc_outage(a, a->outage, now);
    if (a->outage) { t->was_outage = true; return; }
    if (t->was_outage) { t->was_outage = false; t->p4_resume = now; }
    if (t->in_pump) return;
    for (tx_msg *m = t->head, *nx; m; m = nx) {        /* abandoned sources */
        nx = m->next;
        if (!m->src_failed || m->partial || m->seg) continue;
        if (m->all_admitted) continue;
        m->failed = true;
        m->all_admitted = true;
        wait_pop(t, m);
        q_release(a, t, m);
        msg_check(a, m);
        if (!stp_alive(a) || a->txs != t) return;
        nx = t->head;
    }
    startup_service(t, now, cc_startup_active(&t->cc.s));
    p4_service(a, now);
    if (!stp_alive(a) || a->txs != t) return;
    /* live.c runs after us and is about to enter outage (3.16.2): do not
     * slip a packet in at that instant (see stp_live_outage_delay). */
    if (a->outstanding && now - a->outstanding_since >= stp_live_outage_delay(a)) return;
    t->in_pump = true;
    tx_pmtu_service(a, now);
    if (!stp_alive(a) || a->txs != t) return;
    fec_adaptive_tick(&t->ad, now);
    fec_encode_service(a);
    if (!stp_alive(a) || a->txs != t) return;
    bool work = data_work(a);
    tx_cc_tick(a, now);
    while (work && flight_open(a) && tx_cc_may_send(a)) {
        if (!send_one(a, now)) {
            /* nothing could be framed: never spin on the pacing deadline;
             * the next resolution, ACK or enqueue looks again */
            if (stp_alive(a) && a->txs == t) t->stuck = true;
            break;
        }
        work = data_work(a);
    }
    if (!stp_alive(a) || a->txs != t) return;
    tx_cc_pass_end(a, data_work(a), now);
    t->in_pump = false;
    /* pacing-limited: no spin; stp_tx_deadline wakes the pump when a batch
     * of credit has accrued (tx_cc_when, Rust 0554cbe) */
}

cx_ns stp_tx_deadline(const stp_assoc *a)
{
    const struct stp_tx *t = a->txs;
    if (!t || a->state != STP_A_CONNECTED) return STP_NEVER;
    cx_ns d = tx_pmtu_deadline(a);
    cx_ns p4 = p4_deadline(a);
    if (p4 < d) d = p4;
    for (const tx_msg *m = t->head; m; m = m->next)
        if (m->src_failed && !m->all_admitted) return 0;
    /* pooled and refused by the gate with data waiting: the next pass
     * (Rust stp.rs ~11561 gate_held) */
    if (t->cc.gate && t->cc.gate->has_budget && t->cc.s.gate.refused && data_work(a)) return 0;
    /* an encoder still building continues in the next tick's slice */
    bool building = false;
    for (uint32_t q = 0; q < t->nq && !building; q++)
        building = t->sq[q].pf_enc && !cx_wh_encoder_ready(t->sq[q].pf_enc);
    for (int i = 0; i < t->fcap && !building; i++)
        building = t->f[i].state != TXF_FREE && fec_encoder_building(&t->f[i]);
    if (building) {
        cx_ns b = cx_now() + FEC_BUILD_RETRY_NS;
        if (b < d) d = b;
    }
    if (!t->stuck && data_work(a) && flight_open(a)) {
        cx_ns p = tx_cc_when(a, cx_now());
        if (p < d) d = p;
    }
    return d;
}

void stp_tx_ack_done(stp_assoc *a, cx_ns rtt, bool ce, uint64_t sample, uint64_t sample_sent, cx_ns now)
{
    struct stp_tx *t = a->txs;
    if (!t) return;
    tx_cc_outage(a, a->outage, now);
    tx_cc_ack_done(a, rtt, ce, sample, sample_sent, now);
    tx_pmtu_ack_done(a, now);
}

/* Record an upward probe sent by pmtu.c (it calls stp_send_data itself). */
void tx_note_upward(stp_assoc *a, uint64_t nonce, uint16_t size, cx_ns now)
{
    struct stp_tx *t = a->txs;
    tx_pkt *rec = tx_make(a, nonce);
    if (!rec) return;
    items_abandon(a, rec);
    if (a->txs != t) return;
    pkt_clear(rec);
    rec->nonce = nonce;
    rec->t = now;
    rec->size = size;
    rec->charge = (uint32_t)size + TX_NET_EXTRA;
    rec->kind = TX_P_UPWARD;
}

void *tx_ring_slot(stp_assoc *a, uint64_t nonce)
{
    return tx_make(a, nonce);
}

tx_pkt *tx_make(stp_assoc *a, uint64_t n)
{
    tx_pkt **pg = &a->txs->ring[(n % STP_SENT_RING) / STP_SENT_PG];
    if (!*pg) *pg = calloc(STP_SENT_PG, sizeof **pg);
    return *pg ? &(*pg)[n % STP_SENT_PG] : NULL;
}

/* Release the record pages covering nonces [from, lo) (page aligned): what
 * their records still hold goes as on a ring overwrite. */
void tx_ring_trim(stp_assoc *a, uint64_t from, uint64_t lo)
{
    struct stp_tx *t = a->txs;
    for (uint64_t b = from; b < lo; b += STP_SENT_PG) {
        tx_pkt **pg = &t->ring[(b % STP_SENT_RING) / STP_SENT_PG];
        if (!*pg) continue;
        for (uint32_t i = 0; i < STP_SENT_PG; i++) {
            tx_pkt *p = &(*pg)[i];
            items_abandon(a, p);
            if (a->txs != t) return;
            if (p->cap && p->it != p->in) free(p->it);
        }
        free(*pg);
        *pg = NULL;
    }
}

/* The TU changed. A shrink restarts the active unit when its symbols no
 * longer fit (Rust next_fragment does this lazily: need > payload). */
void tx_tu_changed(stp_assoc *a, uint16_t old_tu, cx_ns now)
{
    (void)now;
    uint16_t tu = stp_tx_tu(a);
    tx_cc_tu_change(a, old_tu, tu, now);
}

/* ------------------------------------------------------------ debug dump */
#include <stdio.h>
/* Test-tool diagnostics (not in cx_stp.h): one association's send state. */
void stp_tx_stats(const stp_assoc *a, cx_stp_stats *out)
{
    const struct stp_tx *t = a->txs;
    if (!t) return;
    out->fec_repairs_sent = t->st_repairs;
    out->cc_rate_upps = t->cc.s.cc_rate_upps;
    out->queued_messages = t->qmsgs;
    out->queued_bytes = t->queued;
    out->pq_piece_trains = t->st_piece_trains;
    out->pq_piece_trains_abandoned = t->st_piece_trains_abandoned;
    /* Rust startup_retain_info: the connection's queues summed */
    memset(&out->startup_retain, 0, sizeof out->startup_retain);
    out->startup_retain.timed_out = t->sr_timed_out;
    out->startup_retain.stall_ns = t->sr_stall_ns;
    out->startup_retain.peak_bytes = t->sr_peak;
    for (uint32_t q = 0; q < t->nq; q++) {
        const tx_sq *s = &t->sq[q];
        out->startup_retain.stalled |= s->sr_stalled;
        out->startup_retain.fec_units += s->sr_fec_units;
        out->startup_retain.plain_messages += s->sr_plain;
        out->startup_retain.topup_rounds += s->sr_topups;
        out->startup_retain.plain_resends += s->sr_resends;
        out->startup_retain.released_unconfirmed += s->sr_released;
        out->startup_retain.unretained += s->sr_unretained;
    }
}

void stp_tx_debug_dump(const stp_assoc *a, cx_ns now)
{
    const struct stp_tx *t = a ? a->txs : NULL;
    if (!t) { fprintf(stderr, "txdump: no tx\n"); return; }
    const tx_cc *c = &t->cc;
    fprintf(stderr, "txdump: outage=%d has_rtt=%d srtt=%lld sent_lo=%llu data_sent=%llu app_pending=%u data_pending=%u\n",
            a->outage, a->has_rtt, (long long)a->srtt, (unsigned long long)a->sent_lo,
            (unsigned long long)a->data_sent, a->app_pending, a->data_pending);
    fprintf(stderr, "txdump: cc rate=%llu allowed=%llu allowance=%llu mode=%c inflight=%llu may_send=%d when=%lld\n",
            (unsigned long long)c->rate, (unsigned long long)c->allowed, (unsigned long long)c->allowance, c->mode,
            (unsigned long long)c->s.packets_in_flight, tx_cc_may_send((stp_assoc *)a), (long long)(tx_cc_when((stp_assoc *)a, now) - now));
    fprintf(stderr, "txdump: queued=%zu cur=%p active=%d suspended=%d rescue=%d nretained=%u rescue_ready=%u stuck=%d "
            "p4 open=%d sealed=%d closing=%d dup=%d data_work=%d deadline=%lld losst=%lld\n",
            t->queued, (void *)t->sq[0].cur, t->sq[0].active, t->sq[0].suspended, t->sq[0].rescue, t->sq[0].nretained,
            t->sq[0].rescue_ready, t->stuck, t->sq[0].p4_open, t->sq[0].p4_sealed, t->sq[0].p4_closing, t->dup_pending, data_work(a),
            (long long)(stp_tx_deadline(a) - now), (long long)stp_loss_timeout(a, now));
    for (const tx_msg *m = t->head; m; m = m->next)
        fprintf(stderr, "txdump: msg h=%llu len=%u admitted=%u all=%d seg=%d partial=%d sent_off=%u refs=%u pend=%u failed=%d "
                "acked=%u finished=%d\n", (unsigned long long)m->handle, m->len, m->admitted, m->all_admitted, m->seg,
                m->partial, m->sent_off, m->refs, m->pend, m->failed, m->acked, m->finished);
    for (int i = 0; i < t->fcap; i++) {
        const tx_fec *f = &t->f[i];
        if (!f->state) continue;
        fprintf(stderr, "txdump: fec[%d] st=%u seg=%d ready=%d settled=%d k=%u n=%u next_id=%u lost=%u fin=%u "
                "delivered=%u src_del=%u inflight=%u tail=%u\n", i, f->state, f->seg, f->ready, f->settled, f->k, f->n,
                f->next_id, f->lost, f->finalized, f->delivered, f->src_delivered, f->inflight, f->tail_added);
    }
    uint64_t pend = 0;
    for (uint64_t n = a->sent_lo; n < a->sent_lo + STP_SENT_RING; n++) {
        const tx_pkt *p = tx_peek(t, n);
        if (p && p->nonce == n && !p->lost && !p->done && pend++ < 8)
            fprintf(stderr, "txdump: unresolved nonce=%llu age=%lld kind=%u n=%u\n", (unsigned long long)n,
                    (long long)(now - p->t), p->kind, p->n);
    }
    fprintf(stderr, "txdump: inflight records=%llu\n", (unsigned long long)pend);
    fprintf(stderr, "txdump: repairs=%llu ttfr n=%llu mean_us=%.0f max_us=%.0f pf_hits=%llu\n",
            (unsigned long long)t->st_repairs, (unsigned long long)t->st_ttfr_n,
            t->st_ttfr_n ? (double)t->st_ttfr_sum / (double)t->st_ttfr_n / 1e3 : 0.0, (double)t->st_ttfr_max / 1e3,
            (unsigned long long)t->st_pf_hits);
}
