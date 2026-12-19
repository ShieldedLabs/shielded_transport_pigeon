/*
 * pmtu.c -- WP-STP-SEND path-size discovery (3.14).
 *
 * Upward search: one all-padding candidate outstanding at a time, sent
 * outside DATA pacing (its bytes become maintenance debt, pace.c). The
 * first candidate is 1204, resent once at once if that first attempt is
 * lost (the loss sets no bound and counts no failure), a 1204 success
 * (first or resend) permits 1452 promptly, then the
 * rungs 1472, 2048, 4096, 8192, 9216, all restricted by the local ceiling
 * (cfg.tu_ceiling, and 1232 = CX_I4T6_MAX_PAYLOAD over the bridge). A lost
 * candidate is a failed upper bound for 30 s; while upper-current > 8 the
 * midpoint is tried no sooner than 500 ms after the previous upward send.
 * A settled boundary is rechecked after min(30 s, max(5 s, B) *
 * 2^min(boundary failures, 3)); without a live bound, coarse retry waits
 * max(500 ms, min(30 s, f*f*250 ms)). A success is proof only when its
 * first positive receipt is at most B + 1 s old.
 *
 * Generic probes (live.c, alternating 175 and the current TU) are found
 * in the core's sent ring and kept in a 256-entry ledger. Their exact
 * first positive receipts train a separate raw RTT estimator giving
 * B = min(30 s, max(1 s, S+4V, 2S+10 ms)) (1 s while unknown).
 *
 * Downshift, checked after every ACK: TU > 175; at least B since the last
 * larger ordinary DATA or exact-current-TU generic progress; at least two
 * unconfirmed exact-current-TU generic probes aged in [B, B+2 s]; at least
 * two acknowledged 175 generic probes sent at most B+1 s ago; all counted
 * probes sent after that last larger progress. The TU then drops to 175,
 * the old TU becomes the failed upper bound, discovery at or above it is
 * held for 10 s and the failure count resets; send.c lays out units that
 * no longer fit again.
 */
#include "stp_tx.h"

#define TU_FIRST     1204
#define TU_PROMPT    1452
#define BRIDGE_MAX   1232               /* CX_I4T6_MAX_PAYLOAD */

static const uint16_t rungs[] = { 1452, 1472, 2048, 4096, 8192, 9216 };

void tx_pmtu_init(stp_assoc *a)
{
    tx_pmtu *p = &a->txs->pm;
    p->tu = CX_STP_TU_MIN_SEND;
    p->guard = TX_GUARD_FIRST;          /* until the startup trials settle */
    p->scan = a->next_ctr[STP_DATA];
}

/* pqIK3 (Rust new_connected_with_startup, PQ_HANDSHAKE_TU): the connection
 * uses PQ FEC frames, and starts at the 448-byte handshake datagram size,
 * which this endpoint's sending direction already carried. 175 stays the
 * floor for probes, failed probes and recovery. */
void stp_tx_set_pq(stp_assoc *a)
{
    a->pq = true;
    if (a->txs && a->txs->pm.tu == CX_STP_TU_MIN_SEND) a->txs->pm.tu = STP_PQ_HANDSHAKE_TU;
}

uint16_t tx_pmtu_ceiling(const stp_assoc *a)
{
    uint32_t c = a->s->cfg.tu_ceiling ? a->s->cfg.tu_ceiling : STP_UDP_MAX;
    if (c > STP_UDP_MAX) c = STP_UDP_MAX;
    if (a->via_br && c > BRIDGE_MAX) c = BRIDGE_MAX;
    if (c < CX_STP_TU_MIN_SEND) c = CX_STP_TU_MIN_SEND;
    return (uint16_t)c;
}

cx_ns tx_pmtu_bound(const stp_assoc *a)
{
    const tx_pmtu *p = &a->txs->pm;
    if (!p->g_has) return CX_SEC(1);
    cx_ns b = p->g_s + 4 * p->g_v;
    cx_ns b2 = 2 * p->g_s + CX_MS(10);
    if (b2 > b) b = b2;
    if (b < CX_SEC(1)) b = CX_SEC(1);
    if (b > CX_SEC(30)) b = CX_SEC(30);
    return b;
}

static cx_ns mincx(cx_ns x, cx_ns y) { return x < y ? x : y; }

static bool upper_live(const tx_pmtu *p, cx_ns now)
{
    return p->upper && now < p->upper_until;
}

/* The next upward candidate and the earliest time it may go; false when
 * there is none. */
static bool choose(const stp_assoc *a, cx_ns now, uint16_t *size, cx_ns *at)
{
    const tx_pmtu *p = &a->txs->pm;
    uint16_t cur = stp_tx_tu(a), ceil = tx_pmtu_ceiling(a);
    if (p->cand_out || cur >= ceil) return false;
    uint16_t c = 0;
    cx_ns t = p->last_up + CX_MS(500);
    if (!p->init_done) {
        c = TU_FIRST < ceil ? TU_FIRST : ceil;
        t = now;
    } else if (p->retry == TX_RETRY_PENDING && cur < TU_FIRST) {
        /* Rust Startup::Retry: the lost first trial's one resend, due at
         * the last upward send (no 500 ms floor); the hold still applies. */
        c = TU_FIRST < ceil ? TU_FIRST : ceil;
        t = p->last_up;
    } else if (p->prompt) {
        c = TU_PROMPT < ceil ? TU_PROMPT : ceil;
        t = now;
    } else if (upper_live(p, now) && p->upper > cur) {
        if (p->upper - cur > 8) {
            c = (uint16_t)(cur + (p->upper - cur) / 2);
        } else {
            c = p->upper;
            t = p->bcheck_at;
        }
    } else {
        for (unsigned i = 0; i < sizeof rungs / sizeof rungs[0]; i++)
            if (rungs[i] > cur) { c = rungs[i]; break; }
        if (!c || c > ceil) c = ceil;
        cx_ns f = (cx_ns)p->fails * p->fails * CX_MS(250);
        if (f > CX_SEC(30)) f = CX_SEC(30);
        if (f < CX_MS(500)) f = CX_MS(500);
        t = p->last_up + f;
    }
    if (c <= cur) return false;
    if (now < p->hold_until && c >= p->hold_at) t = t > p->hold_until ? t : p->hold_until;
    *size = c;
    *at = t;
    return true;
}

/* ------------------------------------------- startup geometry guard */

/* Rust Recovery::geometry_guard_active: FIRST until the 1204 trial (TU_FIRST
 * capped by the ceiling) resolves; PROMPT after it promoted the TU to 1204,
 * until the 1452 trial goes (SECOND) and resolves. Anything else ends it,
 * and it never comes back. Entering an outage ends it (live.c). */
bool tx_pmtu_guard(const stp_assoc *a)
{
    return a->txs->pm.guard != TX_GUARD_DONE;
}

/* Rust startup_cancel (outage entry, an effective shrink, TU at the
 * ceiling): the guard ends and a pending or outstanding resend of the first
 * trial is dropped; nothing re-arms them. */
void tx_pmtu_startup_cancel(stp_assoc *a)
{
    tx_pmtu *p = &a->txs->pm;
    p->guard = TX_GUARD_DONE;
    p->retry = TX_RETRY_NONE;
}

/* Rust assessment_unresolved, part of send.c tu_unresolved: the first trial
 * not yet sent, or lost with its resend pending or out. */
bool tx_pmtu_assessment_unresolved(const stp_assoc *a)
{
    const tx_pmtu *p = &a->txs->pm;
    return !p->init_done || p->retry == TX_RETRY_PENDING || p->retry == TX_RETRY_ISSUED;
}

/* Rust refresh_startup, before each send tick: the guard ends once the TU
 * reached the ceiling, or when the prompt 1452 trial is not the plan due now
 * (no new clock waits for it). */
void tx_pmtu_guard_refresh(stp_assoc *a, cx_ns now)
{
    tx_pmtu *p = &a->txs->pm;
    uint16_t cur = stp_tx_tu(a), ceil = tx_pmtu_ceiling(a);
    if (cur >= ceil) p->retry = TX_RETRY_NONE;
    if (p->guard == TX_GUARD_DONE) return;
    uint16_t c;
    cx_ns at;
    if (cur >= ceil
        || (p->guard == TX_GUARD_PROMPT
            && !(choose(a, now, &c, &at) && cur == TU_FIRST
                 && c == (TU_PROMPT < ceil ? TU_PROMPT : ceil) && at <= now)))
        p->guard = TX_GUARD_DONE;
}

static void guard_issued(stp_assoc *a, uint16_t c)
{
    tx_pmtu *p = &a->txs->pm;
    uint16_t ceil = tx_pmtu_ceiling(a);
    if (p->guard == TX_GUARD_FIRST && c == (TU_FIRST < ceil ? TU_FIRST : ceil)) return;
    if (p->guard == TX_GUARD_PROMPT && c == (TU_PROMPT < ceil ? TU_PROMPT : ceil))
        p->guard = TX_GUARD_SECOND;
    else
        p->guard = TX_GUARD_DONE;
}

static void guard_finished(stp_assoc *a, uint16_t c, bool promoted)
{
    tx_pmtu *p = &a->txs->pm;
    if (p->guard == TX_GUARD_FIRST && promoted && c == TU_FIRST && tx_pmtu_ceiling(a) > TU_FIRST)
        p->guard = TX_GUARD_PROMPT;
    else
        p->guard = TX_GUARD_DONE;
}

cx_ns tx_pmtu_deadline(const stp_assoc *a)
{
    uint16_t c;
    cx_ns at;
    cx_ns now = a->txs->pc.last;
    if (!choose(a, now, &c, &at)) return STP_NEVER;
    return at;
}

/* -------------------------------------------------- generic probe ledger */

static void ledger_scan(stp_assoc *a)
{
    tx_pmtu *p = &a->txs->pm;
    uint64_t next = a->next_ctr[STP_DATA];
    if (!a->sent) return;
    if (next - p->scan > STP_SENT_RING) p->scan = next - STP_SENT_RING;
    for (; p->scan < next; p->scan++) {
        const stp_sent *se = &a->sent[p->scan % STP_SENT_RING];
        if (se->nonce != p->scan || se->state == STP_S_FREE || se->role != STP_ROLE_PROBE)
            continue;
        if (p->gl_n == TX_GEN_LEDGER) { p->gl_head = (p->gl_head + 1) % TX_GEN_LEDGER; p->gl_n--; }
        tx_gen *g = &p->gl[(p->gl_head + p->gl_n) % TX_GEN_LEDGER];
        g->nonce = se->nonce;
        g->t = se->t;
        g->size = se->size;
        g->st = 0;
        p->gl_n++;
    }
}

static void g_train(tx_pmtu *p, cx_ns s)
{
    if (s < 100000) s = 100000;
    if (!p->g_has) {
        p->g_has = true;
        p->g_s = s;
        p->g_v = s / 2;
        return;
    }
    cx_ns dev = s > p->g_s ? s - p->g_s : p->g_s - s;
    p->g_v = (3 * p->g_v + dev) / 4;
    p->g_s = (7 * p->g_s + s) / 8;
}

static void shrink(stp_assoc *a, cx_ns now)
{
    tx_pmtu *p = &a->txs->pm;
    uint16_t old = p->tu;
    CX_INFO("stp", "link %u: path size %u -> %u (downshift)", a->link->id,
            (unsigned)old, (unsigned)CX_STP_TU_MIN_SEND);
    p->tu = CX_STP_TU_MIN_SEND;
    p->upper = old;
    p->upper_until = now + CX_SEC(30);
    p->hold_at = old;
    p->hold_until = now + CX_SEC(10);
    p->fails = p->bfails = 0;
    p->bcheck_at = 0;
    p->cand_out = false;                /* an older candidate proves nothing now */
    p->cand_nonce = UINT64_MAX;
    p->prompt = false;
    tx_pmtu_startup_cancel(a);          /* the startup trials are over */
    p->shrinks++;
    p->big_progress = now;
    tx_tu_changed(a, old, now);
}

void tx_pmtu_ack_done(stp_assoc *a, cx_ns now)
{
    tx_pmtu *p = &a->txs->pm;
    ledger_scan(a);
    uint16_t tu = p->tu;
    for (uint32_t i = 0; i < p->gl_n; i++) {
        tx_gen *g = &p->gl[(p->gl_head + i) % TX_GEN_LEDGER];
        if (g->st == 1 || g->st == 3) continue;
        const stp_sent *se = &a->sent[g->nonce % STP_SENT_RING];
        if (se->nonce != g->nonce) { g->st = 3; continue; }
        if (se->state == STP_S_ACKED) {
            g->st = 1;
            if (now >= g->t) g_train(p, now - g->t);
            if (g->size == tu && tu > CX_STP_TU_MIN_SEND) p->big_progress = now;
        } else if (se->state == STP_S_LOST) {
            g->st = 2;
        }
    }
    if (tu <= CX_STP_TU_MIN_SEND) return;
    cx_ns b = tx_pmtu_bound(a);
    if (now - p->big_progress < b) return;
    int big = 0, small = 0;
    for (uint32_t i = 0; i < p->gl_n; i++) {
        const tx_gen *g = &p->gl[(p->gl_head + i) % TX_GEN_LEDGER];
        if (g->t <= p->big_progress || now < g->t) continue;
        cx_ns age = now - g->t;
        if (g->size == tu && (g->st == 0 || g->st == 2) && age >= b && age <= b + CX_SEC(2))
            big++;
        if (g->size == CX_STP_TU_MIN_SEND && g->st == 1 && age <= b + CX_SEC(1))
            small++;
    }
    if (big >= 2 && small >= 2) shrink(a, now);
}

void tx_pmtu_data_acked(stp_assoc *a, const tx_pkt *pk, cx_ns now)
{
    if (pk->size > CX_STP_TU_MIN_SEND) a->txs->pm.big_progress = now;
}

/* ------------------------------------------------------------ upward */

static void arm_recheck(stp_assoc *a, cx_ns now)
{
    tx_pmtu *p = &a->txs->pm;
    uint16_t cur = stp_tx_tu(a);
    if (!upper_live(p, now) || p->upper <= cur || p->upper - cur > 8) return;
    cx_ns b = tx_pmtu_bound(a);
    cx_ns base = b > CX_SEC(5) ? b : CX_SEC(5);
    uint32_t sh = p->bfails < 3 ? p->bfails : 3;
    p->bcheck_at = now + mincx(CX_SEC(30), base << sh);
    if (p->upper_until < p->bcheck_at + CX_SEC(1)) p->upper_until = p->bcheck_at + CX_SEC(1);
}

/* The upward candidate c chosen by choose() went out as nonce. */
static void upward_issued(stp_assoc *a, uint64_t nonce, uint16_t c, cx_ns now)
{
    tx_pmtu *p = &a->txs->pm;
    uint16_t ceil = tx_pmtu_ceiling(a), first = TU_FIRST < ceil ? TU_FIRST : ceil;
    guard_issued(a, c);
    /* Rust upward_issued: Candidate -> Issued, Retry -> RetryIssued, else Done */
    if (!p->init_done) p->retry = c == first ? TX_RETRY_FIRST : TX_RETRY_NONE;
    else p->retry = p->retry == TX_RETRY_PENDING && c == first ? TX_RETRY_ISSUED : TX_RETRY_NONE;
    if (!p->init_done) p->init_done = true;
    else if (p->prompt) p->prompt = false;
    p->cand_out = true;
    p->cand_nonce = nonce;
    p->cand_size = c;
    p->last_up = now;
}

void tx_pmtu_service(stp_assoc *a, cx_ns now)
{
    struct stp_tx *t = a->txs;
    tx_pmtu *p = &t->pm;
    ledger_scan(a);
    if (p->upper && now >= p->upper_until) p->upper = 0;
    tx_pmtu_guard_refresh(a, now);
    uint16_t c;
    cx_ns at;
    if (!choose(a, now, &c, &at) || at > now) return;
    uint64_t nonce = a->next_ctr[STP_DATA];
    void *slot = tx_ring_slot(a, nonce);
    if (stp_send_data(a, a->s->tbuf, 0, c, STP_ROLE_UPWARD, slot, 1, now) != CX_OK)
        return;
    if (!stp_alive(a) || a->txs != t) return;
    tx_note_upward(a, nonce, c, now);
    upward_issued(a, nonce, c, now);
    /* 3.16: an outstanding upward probe prevents idle backoff. Its loss
     * leaves data outstanding, so generic probes must resume at the
     * active cadence (live.c PROBE_ACTIVE) to show progress before the
     * outage delay (3.16.2: min(10 s, max(2 s, 2*S, S+4*V)),
     * stp_live_outage_delay) could fire on an idle association. */
    a->idle_stage = 0;
    if (a->probe_next > now + CX_MS(250)) a->probe_next = now + CX_MS(250);
}

void tx_pmtu_resolved(stp_assoc *a, const tx_pkt *pk, bool acked, cx_ns now)
{
    tx_pmtu *p = &a->txs->pm;
    if (!p->cand_out || pk->nonce != p->cand_nonce) return;
    p->cand_out = false;
    uint16_t c = pk->size;
    bool recheck = p->upper && c == p->upper;
    uint8_t retry = p->retry;
    p->retry = TX_RETRY_NONE;           /* any outcome ends Issued / RetryIssued */
    uint16_t ceil = tx_pmtu_ceiling(a);
    if (!acked && retry == TX_RETRY_FIRST && c == (TU_FIRST < ceil ? TU_FIRST : ceil)
        && c > stp_tx_tu(a)) {
        /* Rust upward_lost: the first trial's declared loss is weak evidence.
         * No failed-size bound, no failure counted, the guard stays FIRST;
         * the one resend is due at once (choose). */
        p->retry = TX_RETRY_PENDING;
        tx_pmtu_guard_refresh(a, now);
        return;
    }
    if (acked) {
        if (now - pk->t > tx_pmtu_bound(a) + CX_SEC(1)) {        /* no proof */
            guard_finished(a, c, false);
            return;
        }
        uint16_t old = p->tu;
        guard_finished(a, c, c > p->tu && !a->outage);
        if (c > p->tu) p->tu = c;
        p->fails = 0;
        if (c == TU_FIRST || (c < TU_FIRST && c == tx_pmtu_ceiling(a)))
            p->prompt = !p->shrinks;
        if (p->upper && c >= p->upper) { p->upper = 0; p->bfails = 0; }
        p->big_progress = now;
        if (p->tu != old) {
            CX_INFO("stp", "link %u: path size %u -> %u", a->link->id,
                    (unsigned)old, (unsigned)p->tu);
            tx_tu_changed(a, old, now);
        }
    } else {
        p->fails++;
        if (recheck) p->bfails++;
        if (!upper_live(p, now) || c < p->upper) p->upper = c;
        p->upper_until = now + CX_SEC(30);
        guard_finished(a, c, false);
    }
    tx_pmtu_guard_refresh(a, now);
    arm_recheck(a, now);
}
