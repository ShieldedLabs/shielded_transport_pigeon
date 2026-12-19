/*
 * ack.c -- ACK packets (spec 3.12): receive-side receipt history and
 * scheduling, ACK snapshot construction; send-side ACK validation, receipt
 * effects, RTT samples, CE baseline and the retained sent history with the
 * ordinary loss timeout of 3.13.1.
 */
#include <stdlib.h>
#include <string.h>
#include "stp_tx.h"


static cx_ns clampns(cx_ns v, cx_ns lo, cx_ns hi) { return v < lo ? lo : v > hi ? hi : v; }

void stp_ack_init(stp_assoc *a)
{
    memset(&a->ack, 0, sizeof a->ack);
    a->ack.mean_gap = CX_MS(1);
    a->ack.due = STP_NEVER;
}

/* ============================================================ receiver */

static int page_find(const stp_ackrx *r, uint64_t pg)
{
    for (int i = 0; i < r->npages; i++) {
        int j = (r->head + i) % STP_PAGE_SLOTS;
        if (r->page[j] == pg) return j;
    }
    return -1;
}

static void page_mark(stp_ackrx *r, uint64_t pg)
{
    int j = page_find(r, pg);
    if (j >= 0) { r->reps[j] = 3; r->fresh[j] = 1; return; }
    if (r->npages == STP_PAGE_SLOTS) {          /* evict the oldest slot */
        r->head = (r->head + 1) % STP_PAGE_SLOTS;
        r->npages--;
    }
    j = (r->head + r->npages) % STP_PAGE_SLOTS;
    r->page[j] = pg;
    r->reps[j] = 3;
    r->fresh[j] = 1;
    r->npages++;
}

/* The ACK reporting rule (Rust wire.rs AckReceiver::policy): every n
 * packets, at most t microseconds later. */
static cx_ns ack_delay(const stp_assoc *a, size_t wire, uint64_t rtt_us, uint32_t *every_out)
{
    const stp_ackrx *r = &a->ack;
    uint64_t gap = r->mean_gap ? r->mean_gap : 1;
    uint64_t pps = 1000000000ull / gap;
    uint64_t budget = (174u * 50u + wire - 1) / (wire ? wire : 1);
    uint64_t minimum = budget < 8 ? 8 : budget > 64 ? 64 : budget;
    uint64_t every = (pps + 999) / 1000;
    every = every < minimum ? minimum : every > 64 ? 64 : every;
    uint64_t budget_us = every * gap / 1000;
    uint64_t d = clampns(rtt_us / 8, 1000, 10000);
    if (budget_us > d) d = budget_us;
    if (d > 10000) d = 10000;
    *every_out = (uint32_t)every;
    return d * 1000;
}

/* The RTT the ACK timing uses: Rust stats.rtt_us, the windowed RTT_mean in
 * 100 us units, 0 until the first sample (so t starts at 1 ms, not 10). */
static uint64_t ack_rtt_us(const stp_assoc *a)
{
    if (!a->txs) return 0;
    uint16_t m = a->txs->cc.s.rtt_mean;
    return m == UINT16_MAX ? 0 : (uint64_t)m * 100;
}

void stp_ack_record(stp_assoc *a, uint64_t nonce, size_t udp_len, bool ce,
                    cx_ns now)
{
    stp_ackrx *r = &a->ack;
    bool first = !r->any_receipt;
    uint64_t old_top = r->rcpt.top;
    stp_hist_commit(&r->rcpt, nonce);
    if (ce) r->cum_ce++;
    r->has_sample = true;
    r->sample_seq = nonce;
    r->sample_t = now;
    r->sample_size = (uint16_t)udp_len;
    if (r->last_arrival) {
        cx_ns iv = clampns(now - r->last_arrival, 1000, CX_MS(100));
        r->mean_gap = (7 * r->mean_gap + iv) / 8;
    }
    r->last_arrival = now ? now : 1;
    page_mark(r, nonce / STP_PAGE);
    r->any_receipt = true;
    uint64_t rtt_us = ack_rtt_us(a);
    uint32_t every;
    cx_ns d = ack_delay(a, udp_len, rtt_us, &every);
    r->pending++;
    /* Rust wire.rs AckReceiver::receive_with_rtt: the oldest missing
     * sequence above the first gap seen, and since when it is missing. */
    uint64_t top = r->rcpt.top;
    if (!first && nonce > old_top + 1 && !r->has_gap) {
        r->has_gap = true;
        r->gap_seq = old_top + 1;
        r->gap_since = now;
    }
    if (r->has_gap) {
        uint64_t g = r->gap_seq;
        uint64_t floor = top >= STP_HIST - 1 ? top - (STP_HIST - 1) : 0;
        if (g < floor) g = floor;
        while (g <= top && stp_hist_get(&r->rcpt, g)) g++;
        r->has_gap = g <= top;
        r->gap_seq = g;
    }
    cx_ns due = first || r->pending >= (every ? every : 1) ? now : now + d;
    /* CE marks and sequence gaps have their own earlier deadlines: CE at
     * once, a gap after the reorder allowance max(rtt/16, 1 ms) or at once
     * when 16 later packets arrived, never sooner after the last ACK than
     * max(reorder, min(n * mean gap, t)). */
    cx_ns reorder = rtt_us * 1000 / 16;
    if (reorder < CX_MS(1)) reorder = CX_MS(1);
    if (ce || r->has_gap) {
        cx_ns matured;
        if (ce || top - r->gap_seq >= 16) matured = now;
        else {
            matured = r->gap_since + reorder;
            if (matured < now) matured = now;
        }
        cx_ns nd = (cx_ns)every * r->mean_gap;
        cx_ns guard = nd < d ? nd : d;
        if (guard < reorder) guard = reorder;
        cx_ns earliest = matured;
        if (r->has_last_ack && r->last_ack + guard > earliest) earliest = r->last_ack + guard;
        if (earliest < due) due = earliest;
    }
    if (due < r->due) r->due = due;
}

/* The page's receipt bits for positions in [floor, top], a word at a
 * time: STP_PAGE and STP_HIST are multiples of 64, so each 64 positions
 * are one history word (equal to stp_hist_get per position). */
static void ack_bitmap(const stp_hist *h, uint64_t base, uint64_t floor, uint8_t *out)
{
    for (uint32_t k = 0; k < STP_PAGE / 64; k++) {
        uint64_t w0 = base + 64 * (uint64_t)k, w = 0;
        if (h->has && w0 <= h->top && w0 + 63 >= floor) {
            w = h->bits[(w0 % STP_HIST) / 64];
            if (w0 < floor) w &= ~0ull << (floor - w0);
            if (h->top - w0 < 63) w &= ~0ull >> (63 - (h->top - w0));
        }
        cx_wr64(out + 8 * k, w);
    }
}

/* Build the 152-byte snapshot from the next scheduled page. */
static bool ack_build(stp_assoc *a, uint8_t *pt, cx_ns now)
{
    stp_ackrx *r = &a->ack;
    if (!r->has_sample) return false;
    uint64_t floor = r->rcpt.top >= STP_HIST - 1 ? r->rcpt.top - (STP_HIST - 1) : 0;
    int j = -1;
    while (r->npages > 0) {
        j = r->head;
        if (r->page[j] * STP_PAGE + STP_PAGE - 1 >= floor) break;
        r->head = (r->head + 1) % STP_PAGE_SLOTS;   /* outside history */
        r->npages--;
        j = -1;
    }
    memset(pt, 0, STP_ACK_PT);
    uint64_t base;
    if (j >= 0) {
        base = r->page[j] * STP_PAGE;
        ack_bitmap(&r->rcpt, base, floor, pt + 32);
        r->fresh[j] = 0;
        if (--r->reps[j] == 0) {
            r->head = (r->head + 1) % STP_PAGE_SLOTS;
            r->npages--;
        } else if (r->npages > 1) {               /* round robin */
            uint64_t pg = r->page[j];
            uint8_t rp = r->reps[j];
            r->head = (r->head + 1) % STP_PAGE_SLOTS;
            int t = (r->head + r->npages - 1) % STP_PAGE_SLOTS;
            r->page[t] = pg;
            r->reps[t] = rp;
            r->fresh[t] = 0;
        }
    } else {
        base = r->sample_seq / STP_PAGE * STP_PAGE;   /* sample only */
    }
    cx_ns age = now > r->sample_t ? (now - r->sample_t) / 1000 : 0;
    cx_wr64(pt + 0, base);
    cx_wr64(pt + 8, r->sample_seq);
    cx_wr64(pt + 16, r->cum_ce);
    cx_wr32(pt + 24, age > 0xFFFFFFFFull ? 0xFFFFFFFFu : (uint32_t)age);
    pt[28] = 1;
    pt[29] = 0;
    cx_wr16(pt + 30, r->sample_size);
    return true;
}

void stp_ack_service(stp_assoc *a, cx_ns now)
{
    stp_ackrx *r = &a->ack;
    if (a->state != STP_A_CONNECTED || r->due == STP_NEVER || now < r->due)
        return;
    uint8_t pt[STP_ACK_PT];
    r->due = STP_NEVER;
    r->pending = 0;
    if (!ack_build(a, pt, now)) return;
    r->last_ack = now;                  /* Rust AckReceiver::sent: each attempt */
    r->has_last_ack = true;
    uint64_t n;
    /* PROTOCOL.md "ECN": while the application receive ring is full the
     * ACK goes out IP CE (Rust stp.rs ~13490, tclass_byte(Af21, true));
     * DSCP is not set (0 here). */
    a->tx_tc = a->link && a->link->app_full ? 0x03 : 0;
    cx_err se = stp_seal_send(a, STP_ACKS, pt, STP_ACK_PT, now, &n);
    a->tx_tc = 0;
    if (se != CX_OK) return;
    if (r->npages > 0) r->due = now + CX_MS(10);  /* residual feedback */
    /* One page goes per ACK, round-robin. A page with receipts that no ACK
     * has carried goes at once: else, while an old page still repeats, the
     * newest page is reported only every other ACK and its packets wait two
     * ACK delays (20 ms with timer-driven ACKs at TU 175), past the sender's
     * loss timeout (about SRTT + 1 ms): spurious losses that cut the rate. */
    for (int i = 0; i < r->npages; i++)
        if (r->fresh[(r->head + i) % STP_PAGE_SLOTS]) { r->due = now; break; }
}

cx_ns stp_ack_deadline(const stp_assoc *a)
{
    return a->state == STP_A_CONNECTED ? a->ack.due : STP_NEVER;
}

/* =========================================================== sender side */

static stp_sent *sent_get(stp_assoc *a, uint64_t nonce)
{
    if (nonce >= a->next_ctr[STP_DATA]) return NULL;
    stp_sent *se = stp_sent_peek(a, nonce);
    return se && se->state != STP_S_FREE && se->nonce == nonce ? se : NULL;
}

static void sent_lose(stp_assoc *a, stp_sent *se, cx_ns now)
{
    se->state = STP_S_LOST;
    a->lost++;
    if (a->data_pending) a->data_pending--;
    if (!a->data_pending) a->outstanding = false;   /* 3.16.2: loss resolves */
    if (se->role == STP_ROLE_APP && a->app_pending) a->app_pending--;
    if (se->role == STP_ROLE_PROBE) stp_live_probe_lost(a, se->nonce);
    if (se->tx_n) stp_tx_resolved(a, se->tx_first, se->tx_n, false, now);
}

void stp_sent_record(stp_assoc *a, uint64_t nonce, size_t udp_len, int role,
                     void *tx_first, uint32_t tx_n, cx_ns now)
{
    stp_sent *se = stp_sent_make(a, nonce);
    if (!se) return;                    /* out of memory: untracked */
    if (se->state == STP_S_PENDING) sent_lose(a, se, now);  /* ring full */
    se->nonce = nonce;
    se->t = now;
    se->size = (uint16_t)udp_len;
    se->role = (uint8_t)role;
    se->state = STP_S_PENDING;
    se->tx_first = tx_first;
    se->tx_n = tx_n;
    if (role == STP_ROLE_APP) a->app_pending++;
    a->data_pending++;
    if (nonce >= STP_SENT_RING && a->sent_lo < nonce - STP_SENT_RING + 1)
        a->sent_lo = nonce - STP_SENT_RING + 1;
}

static void receipt(stp_assoc *a, uint64_t pos, cx_ns now, bool *sample_new,
                    uint64_t sample)
{
    stp_sent *se = sent_get(a, pos);
    if (!se || se->state == STP_S_ACKED) return;
    int was = se->state;
    se->state = STP_S_ACKED;
    if (pos == sample) *sample_new = true;
    if (was == STP_S_PENDING && a->data_pending) a->data_pending--;
    a->last_progress = now;
    a->link->progress = now;
    if (was == STP_S_PENDING && se->role == STP_ROLE_APP && a->app_pending)
        a->app_pending--;
    /* late receipts after a loss verdict still acknowledge the content */
    if (se->tx_n) stp_tx_resolved(a, se->tx_first, se->tx_n, true, now);
    stp_live_progress(a, pos, now);
}

bool stp_ack_input(stp_assoc *a, const uint8_t *pt, bool ecn_marked, cx_ns now)
{
    uint64_t base = cx_rd64(pt), sample = cx_rd64(pt + 8), ce = cx_rd64(pt + 16);
    uint32_t delay_us = cx_rd32(pt + 24);
    uint16_t size = cx_rd16(pt + 30);
    const uint8_t *bm = pt + 32;
    uint64_t next = a->next_ctr[STP_DATA];

    /* 3.12.2 (b)-(e) */
    if (pt[28] != 1 || pt[29] != 0 || size == 0) return false;
    if (base > STP_NONCE_MAX || sample > STP_NONCE_MAX || sample >= next)
        return false;
    /* every marked position inside the space and sent: checking the
     * highest marked one covers them all */
    uint64_t highest = sample;
    for (uint32_t k = STP_PAGE / 8; k-- > 0;) {
        if (!bm[k]) continue;
        uint32_t i = k * 8 + 31 - (uint32_t)__builtin_clz(bm[k]);
        if (STP_NONCE_MAX - base < i) return false;     /* outside space */
        if (base + i >= next) return false;
        if (base + i > highest) highest = base + i;
        break;
    }
    stp_sent *ss = sent_get(a, sample);
    if (ss && ss->size != size) {                   /* 3.12.2 (e) */
        /* The peer reports a different size for a datagram we sent. The
         * whole ACK MUST be rejected; persistent mismatch starves the
         * sender of feedback, so make it visible. */
        if (a->ack_size_rejects++ % 1024 == 0)
            CX_WARN("stp", "link %u: ACK rejected: sample %llu size %u, sent %u (%u so far)",
                    a->link->id, (unsigned long long)sample, (unsigned)size,
                    (unsigned)ss->size, a->ack_size_rejects);
        return false;
    }

    /* effects: activity, key confirmation, CE, receipts, RTT */
    a->last_peer = now;
    stp_txkey_receipt(&a->tx, highest, next);
    /* Rust wire::update_ce_count_bounded: a CE count above the last one and
     * not above what was sent is new CE feedback (a congestion signal) */
    bool ce_feedback = ce > a->ce_seen && ce <= a->data_sent;
    if (ce_feedback) a->ce_seen = ce;

    cx_ns sent_t = ss ? ss->t : 0;
    bool sample_new = false;
    for (uint32_t k = 0; k < STP_PAGE / 8; k++)
        for (uint32_t m = bm[k]; m && stp_alive(a); m &= m - 1)
            receipt(a, base + k * 8 + (uint32_t)__builtin_ctz(m), now, &sample_new, sample);
    if (stp_alive(a)) receipt(a, sample, now, &sample_new, sample);

    cx_ns rtt = 0;
    if (sample_new && now >= sent_t) {
        cx_ns raw = now - sent_t, d = (cx_ns)delay_us * 1000;
        if (d < raw) {
            cx_ns c = raw - d;
            if (c < 100000) c = 100000;
            if (!a->has_rtt) {
                a->has_rtt = true;
                a->srtt = c;
                a->rttvar = c / 2;
            } else {
                cx_ns dev = c > a->srtt ? c - a->srtt : a->srtt - c;
                a->rttvar = (3 * a->rttvar + dev) / 4;
                a->srtt = (7 * a->srtt + c) / 8;
            }
            rtt = c;
        }
    }
    if (stp_alive(a)) stp_tx_ack_done(a, rtt, ce_feedback || ecn_marked, sample, (uint64_t)sent_t, now);
    return true;
}

/* ---------------------------------------------------- 3.13.1 loss timer */

cx_ns stp_loss_timeout(const stp_assoc *a, cx_ns now)
{
    cx_ns cc = stp_tx_loss_timeout(a, now);     /* Rust's loss timer */
    if (cc) return cc;
    if (!a->has_rtt) return CX_SEC(1);
    cx_ns t1 = 2 * a->srtt + CX_MS(10);
    cx_ns v4 = 4 * a->rttvar < 1000000 ? 1000000 : 4 * a->rttvar;
    cx_ns t2 = a->srtt + v4;
    cx_ns age = now > a->last_progress ? now - a->last_progress : 0;
    cx_ns t3 = 2 * age < CX_SEC(1) ? 2 * age : CX_SEC(1);
    cx_ns t = t1 > t2 ? t1 : t2;
    return t > t3 ? t : t3;
}

void stp_sent_service(stp_assoc *a, cx_ns now)
{
    cx_ns to = stp_loss_timeout(a, now);
    uint64_t next = a->next_ctr[STP_DATA];
    while (a->sent_lo < next && stp_alive(a)) {
        stp_sent *se = sent_get(a, a->sent_lo);
        if (se && se->state == STP_S_PENDING) {
            if (se->t + to > now) break;
            sent_lose(a, se, now);
        }
        a->sent_lo++;
    }
    /* release the pages wholly STP_SENT_KEEP behind the lowest pending nonce */
    uint64_t keep = a->sent_lo > STP_SENT_KEEP ? a->sent_lo - STP_SENT_KEEP : 0;
    if (keep >= a->sent_trim + STP_SENT_PG) {
        uint64_t lo = keep / STP_SENT_PG * STP_SENT_PG;
        uint64_t from = a->sent_trim / STP_SENT_PG * STP_SENT_PG;
        if (lo - from > STP_SENT_RING) from = lo - STP_SENT_RING;
        if (a->txs) tx_ring_trim(a, from, lo);
        for (uint64_t b = from; b < lo; b += STP_SENT_PG) {
            stp_sent **pg = &a->sent[(b % STP_SENT_RING) / STP_SENT_PG];
            free(*pg);
            *pg = NULL;
        }
        a->sent_trim = lo;
    }
}

stp_sent *stp_sent_make(stp_assoc *a, uint64_t n)
{
    if (!a->sent) return NULL;
    stp_sent **pg = &a->sent[(n % STP_SENT_RING) / STP_SENT_PG];
    if (!*pg) *pg = calloc(STP_SENT_PG, sizeof **pg);
    return *pg ? &(*pg)[n % STP_SENT_PG] : NULL;
}

void stp_sent_free(stp_assoc *a)
{
    if (!a->sent) return;
    for (uint32_t i = 0; i < STP_SENT_PAGES; i++) free(a->sent[i]);
    free(a->sent);
    a->sent = NULL;
}

/* Earliest time at which a packet sent at t can time out, given that the
 * age term min(2A,1s) grows with time since the last progress. */
static cx_ns loss_deadline(const stp_assoc *a, cx_ns t)
{
    cx_ns cc = stp_tx_loss_timeout(a, cx_now());
    if (cc) return t + cc;
    if (!a->has_rtt) return t + CX_SEC(1);
    cx_ns v4 = 4 * a->rttvar < 1000000 ? 1000000 : 4 * a->rttvar;
    cx_ns t12 = 2 * a->srtt + CX_MS(10);
    if (a->srtt + v4 > t12) t12 = a->srtt + v4;
    if (a->last_progress > t && t12 <= 2 * (a->last_progress - t))
        return t + t12;
    return t + (t12 > CX_SEC(1) ? t12 : CX_SEC(1));
}

cx_ns stp_sent_deadline(const stp_assoc *a)
{
    uint64_t next = a->next_ctr[STP_DATA];
    for (uint64_t n = a->sent_lo; n < next; n++) {
        const stp_sent *se = stp_sent_peek(a, n);
        if (se && se->state == STP_S_PENDING && se->nonce == n)
            return loss_deadline(a, se->t);
    }
    return STP_NEVER;
}

bool stp_app_outstanding(const stp_assoc *a)
{
    return a->app_pending > 0;
}
