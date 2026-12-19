/*
 * reasm.c -- receive assembly seam (stp_rx_*): identity table with slots and
 * watermark (3.8.6), memory accounting, plain fragment reassembly (3.8.3).
 * Coded symbols are in coded.c, copy admission in dup.c.
 */
#include <stdlib.h>
#include <string.h>
#include "rx.h"

/* ------------------------------------------------------------- table */

cx_err stp_rx_init(stp_assoc *a)
{
    stp_rx *r = calloc(1, sizeof *r);
    if (!r) return CX_E_NOMEM;
    uint32_t cap = a->s->cfg.receiver_slots ? a->s->cfg.receiver_slots : STP_SLOTS_DEFAULT;
    if (cap > 65536) cap = 65536;
    r->slots = calloc(cap, sizeof *r->slots);
    r->order = calloc(cap, sizeof *r->order);
    r->freel = calloc(cap, sizeof *r->freel);
    r->donemap = calloc(RX_DONE_SPAN / 64, sizeof *r->donemap);
    if (!r->slots || !r->order || !r->freel || !r->donemap) {
        free(r->slots);
        free(r->order);
        free(r->freel);
        free(r->donemap);
        free(r);
        return CX_E_NOMEM;
    }
    r->capacity = cap;
    for (uint32_t i = 0; i < cap; i++) r->freel[i] = cap - 1 - i;   /* slot 0 first */
    r->nfree = cap;
    r->grace = RX_GRACE_MIN;
    int side = a->link->srv ? 1 : 0;
    r->max = a->s->rmax[side];
    if (r->max > RX_ROOT_MAX) r->max = RX_ROOT_MAX;
    r->cur = a->s->rmax_def[side];      /* never inherited from an earlier association */
    if (r->cur > r->max) r->cur = r->max;
    /* One message at the maximum plus working room for concurrent units
     * and decoders. */
    r->limit = (size_t)r->max + 64u * 1048576u;
    a->rxs = r;
    return CX_OK;
}

void rx_clear(stp_rx *r, rx_slot *s)
{
    free(s->buf);
    free(s->iv);
    free(s->srcbits);
    free(s->ext);
    if (s->dec) cx_wh_decoder_free(s->dec);
    if (s->dec3) wh3_decoder_free(s->dec3);
    r->used -= s->charge;
    uint64_t id = s->id;
    uint8_t role = s->role;
    memset(s, 0, sizeof *s);
    s->id = id;
    s->role = role;
}

void stp_rx_free(stp_assoc *a)
{
    stp_rx *r = a->rxs;
    if (!r) return;
    for (uint32_t i = 0; i < r->count; i++) rx_clear(r, &r->slots[r->order[i]]);
    free(r->slots);
    free(r->order);
    free(r->freel);
    free(r->donemap);
    free(r->pieces);
    free(r->piece_frame);
    free(r);
    a->rxs = NULL;
}

bool rx_charge(stp_rx *r, rx_slot *s, size_t n)
{
    if (n > r->limit - r->used) return false;
    r->used += n;
    s->charge += n;
    return true;
}

void rx_uncharge(stp_rx *r, rx_slot *s, size_t n)
{
    if (n > s->charge) n = s->charge;
    s->charge -= n;
    r->used -= n;
}

static uint32_t lower(const stp_rx *r, uint64_t id)
{
    uint32_t lo = 0, hi = r->count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (r->slots[r->order[mid]].id < id) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

rx_slot *rx_find(stp_rx *r, uint64_t id)
{
    uint32_t at = lower(r, id);
    if (at < r->count && r->slots[r->order[at]].id == id) return &r->slots[r->order[at]];
    return NULL;
}

/* Done map: bit id mod RX_DONE_SPAN, meaningful for W <= id < W+span. */
static bool dbit(const stp_rx *r, uint64_t id)
{
    uint32_t b = (uint32_t)(id % RX_DONE_SPAN);
    return (r->donemap[b >> 6] >> (b & 63)) & 1;
}

static void dset(stp_rx *r, uint64_t id, bool on)
{
    uint32_t b = (uint32_t)(id % RX_DONE_SPAN);
    if (on) r->donemap[b >> 6] |= 1ull << (b & 63);
    else r->donemap[b >> 6] &= ~(1ull << (b & 63));
}

bool rx_done(const stp_rx *r, uint64_t id)
{
    if (id < r->floor) return true;
    return id - r->floor < RX_DONE_SPAN && dbit(r, id);
}

cx_ns rx_grace(const stp_assoc *a)
{
    cx_ns g = 4 * a->srtt;
    return g < RX_GRACE_MIN ? RX_GRACE_MIN : g;
}

/* Passing done identities needs no time: done at W clears and moves on. */
static void pass_done(stp_rx *r)
{
    while (dbit(r, r->floor)) {
        dset(r, r->floor, false);
        r->floor++;
    }
}

static void ref_prune(stp_rx *r)
{
    for (uint32_t i = 0; i < r->nref;)
        if (r->ref[i].id < r->floor) r->ref[i] = r->ref[--r->nref];
        else i++;
}

/* An identity at or above W was seen (admitted or refused). */
static void seen(stp_rx *r, uint64_t id, cx_ns now)
{
    if (r->seen_any && id <= r->seen_max) return;
    r->seen_any = true;
    r->seen_max = id;
    uint32_t k = 0;                     /* rises at or below W time no gap */
    while (k < r->nhw && r->hw[k].id <= r->floor) k++;
    if (k) {
        memmove(r->hw, r->hw + k, (r->nhw - k) * sizeof *r->hw);
        r->nhw -= k;
    }
    if (r->nhw == RX_HW_MAX) {
        /* Full: merge the rise whose time is closest to its successor's
         * into it. Its gaps then time from the later rise: never earlier.
         * Entry 0 times the gap at W and is never merged; on a tie the
         * newest pair merges, so evenly spaced rises do not keep pushing
         * the same old gaps later. */
        uint32_t m = 1;
        cx_ns best = INT64_MAX;
        for (uint32_t i = 1; i < r->nhw; i++) {
            cx_ns next = i + 1 < r->nhw ? r->hw[i + 1].t : now;
            if (next - r->hw[i].t <= best) { best = next - r->hw[i].t; m = i; }
        }
        memmove(r->hw + m, r->hw + m + 1, (r->nhw - m - 1) * sizeof *r->hw);
        r->nhw--;
    }
    r->hw[r->nhw++] = (rx_ref){ id, now };
}

static void over_expire(stp_rx *r, cx_ns now)
{
    /* Drop every aged epoch, not only leading ones: an epoch's t is the
     * latest refusal time pushed out into it, which need not rise along
     * over[]. Order (oldest first) is kept for the merge in over_add. An
     * aged epoch delays nothing, so dropping it never shortens a wait. */
    uint32_t k = 0;
    for (uint32_t i = 0; i < r->nover; i++)
        if (now - r->over[i].t <= r->grace) r->over[k++] = r->over[i];
    r->nover = k;
}

/* A refusal time that ref[] cannot keep. It joins the current epoch: lo
 * the lowest identity, t the latest time pushed out in it. A new epoch
 * starts grace/2 after the last; when over[] is full the two oldest merge
 * (lo the lower, t the later: never earlier), and neither is refreshed. */
static void over_add(stp_rx *r, rx_ref out, cx_ns now)
{
    over_expire(r, now);
    rx_over *c = r->nover ? &r->over[r->nover - 1] : NULL;
    if (!c || now - c->start >= r->grace / 2) {
        if (r->nover == RX_OVER_MAX) {
            rx_over *o = r->over;
            if (o[1].lo > o[0].lo) o[1].lo = o[0].lo;
            if (o[1].t < o[0].t) o[1].t = o[0].t;
            memmove(o, o + 1, (r->nover - 1) * sizeof *o);
            r->nover--;
        }
        c = &r->over[r->nover++];
        *c = (rx_over){ out.id, now, out.t };
        return;
    }
    if (out.id < c->lo) c->lo = out.id;
    if (out.t > c->t) c->t = out.t;
}

static void ref_forget(stp_rx *r, uint64_t id)
{
    for (uint32_t i = 0; i < r->nref; i++)
        if (r->ref[i].id == id) { r->ref[i] = r->ref[--r->nref]; return; }
}

void rx_refuse(stp_rx *r, uint64_t id, cx_ns now)
{
    r->n_refused++;
    if (id < r->floor || id == UINT64_MAX) return;
    seen(r, id, now);
    ref_prune(r);
    for (uint32_t i = 0; i < r->nref; i++)
        if (r->ref[i].id == id) { r->ref[i].t = now; return; }
    rx_ref add = { id, now };
    if (r->nref == RX_REF_MAX) {
        /* Full: entries older than the grace delay nothing; drop them. */
        for (uint32_t i = 0; i < r->nref;)
            if (now - r->ref[i].t > r->grace) r->ref[i] = r->ref[--r->nref];
            else i++;
    }
    if (r->nref == RX_REF_MAX) {
        /* Still full: push out the highest identity (perhaps the new one),
         * so the lowest gaps, the one at W included, keep exact times. */
        uint32_t o = 0;
        for (uint32_t i = 1; i < r->nref; i++)
            if (r->ref[i].id > r->ref[o].id) o = i;
        rx_ref out = add;
        if (r->ref[o].id > id) {
            out = r->ref[o];
            r->ref[o] = add;
        }
        over_add(r, out, now);
        return;
    }
    r->ref[r->nref++] = add;
}

/* Advance W over done identities, and over gaps whose time has run out:
 * max(4*RTT, 2 s) since both a higher identity was seen and the gap's own
 * last refused packet. Never past a live identity. A run of gaps without
 * their own refusal time passes in one step.
 *
 * Every approximation only lengthens a wait; each is bounded:
 * - rises (hw[]): merges happen only while the gap is above W (entry 0,
 *   the one timing the gap at W, never merges), so a merged time is no
 *   later than W's arrival at the gap.
 * - epochs (over[]): an epoch applies to gap g only if an identity h <= g
 *   was pushed out into it, and its time is at most its start + grace/2
 *   (a later push-out opens a new epoch). If h == g, that is g's own
 *   refusal: g waits at most its last refusal + grace/2 + grace. If h < g,
 *   h was refused while W <= h, and W passed h no sooner than a grace
 *   later; so g waits at most grace/2 after W reaches it. Refusals above
 *   g open epochs whose lo is above g; they never apply to g, so no churn
 *   keeps a gap below them waiting. At a steady grace at most four epochs
 *   are unexpired, so merging (RX_OVER_MAX) only follows a rise in RTT;
 *   it refreshes nothing and ends once the older epochs age out.
 * So W leaves a gap g by max(exact time, last refusal + grace/2, arrival
 * at g) + grace. */
static void advance(stp_assoc *a, cx_ns now)
{
    stp_rx *r = a->rxs;
    r->grace = rx_grace(a);
    over_expire(r, now);
    for (;;) {
        pass_done(r);
        uint64_t g = r->floor;
        uint64_t live = r->count ? r->slots[r->order[0]].id : UINT64_MAX;
        if (live == g || !r->seen_any || r->seen_max <= g) return;
        uint32_t h = 0;                             /* first rise above g; one exists */
        while (r->hw[h].id <= g) h++;
        cx_ns t = r->hw[h].t;
        uint64_t next = r->hw[h].id < live ? r->hw[h].id : live;   /* gaps up to it share t */
        for (uint32_t i = 0; i < r->nover; i++) {
            if (r->over[i].lo <= g) {
                if (r->over[i].t > t) t = r->over[i].t;
            } else if (r->over[i].lo < next) {
                next = r->over[i].lo;               /* gaps from there on take that epoch too */
            }
        }
        uint32_t mine = RX_REF_MAX;
        for (uint32_t i = 0; i < r->nref; i++) {
            if (r->ref[i].id == g) {
                mine = i;
                if (r->ref[i].t > t) t = r->ref[i].t;
            } else if (r->ref[i].id > g && r->ref[i].id < next) {
                next = r->ref[i].id;
            }
        }
        if (now - t <= r->grace) return;
        if (mine < RX_REF_MAX) r->ref[mine] = r->ref[--r->nref];
        /* the next done identity above g, within the map */
        uint64_t end = next - g < RX_DONE_SPAN ? next : g + RX_DONE_SPAN;
        for (uint64_t id = g + 1; id < end;) {
            uint32_t b = (uint32_t)(id % RX_DONE_SPAN);
            uint64_t w = r->donemap[b >> 6] >> (b & 63);
            if (w) {
                uint64_t hit = id + (uint64_t)__builtin_ctzll(w);
                if (hit < end) next = hit;
                break;
            }
            id += 64 - (b & 63);
        }
        r->floor = next;                            /* every identity in (g, next) is a gap like g */
        ref_prune(r);
    }
}

static bool idle(const stp_assoc *a, const rx_slot *s, cx_ns now)
{
    return now - s->last > rx_grace(a);
}

static void slot_free(stp_rx *r, rx_slot *s)
{
    uint32_t idx = (uint32_t)(s - r->slots), at = lower(r, s->id);
    rx_clear(r, s);
    memmove(&r->order[at], &r->order[at + 1], (r->count - 1 - at) * sizeof *r->order);
    r->count--;
    memset(s, 0, sizeof *s);
    r->freel[r->nfree++] = idx;
}

void rx_finish(stp_rx *r, rx_slot *s)
{
    dset(r, s->id, true);               /* live identities lie in [W, W+span) */
    slot_free(r, s);
    pass_done(r);
}

/* Retire a live slot (done). A root goes with its open segmented units:
 * they decode into its buffer, which goes. Rust resets the root
 * (ReassemblySlot::new(), stp.rs:7373, 7332) or drops it from the index
 * (stp.rs:665-671); later blocks of its units are receipted but never
 * deliver, here receipted as stale -- the same on the wire. Other slot
 * pointers stay valid, but order[] may shift below any index. */
static void retire(stp_rx *r, rx_slot *s)
{
    if (s->role != RX_ROOT) {
        rx_finish(r, s);
        return;
    }
    uint64_t root = s->id;
    rx_finish(r, s);
    for (uint32_t i = r->count; i-- > 0;) {        /* finishing removes entry i only */
        rx_slot *u = &r->slots[r->order[i]];
        if (u->role == RX_UNIT && u->kind == STP_K_SEG && u->root_id == root) rx_finish(r, u);
    }
}

/* Table pressure, as Rust 87a5023 ReceiveIndex::admit_at (stp.rs:627-680):
 * the least recently active slot idle for more than the grace retires, of
 * any role -- segmented roots and units included. */
bool rx_make_room(stp_assoc *a, const rx_slot *keep, cx_ns now)
{
    stp_rx *r = a->rxs;
    rx_slot *pick = NULL;
    for (uint32_t i = 0; i < r->count; i++) {
        rx_slot *c = &r->slots[r->order[i]];
        if (c != keep && idle(a, c, now) && (!pick || c->last < pick->last)) pick = c;
    }
    if (!pick) return false;
    r->n_room++;
    retire(r, pick);
    return true;
}

/* Rust 87a5023 stp.rs:7337-7378 retire_idle_for_room. Every live slot is
 * incomplete, so every role is eligible, roots and segmented units too. The
 * oldest unit and the oldest assembly (plain or root) are found apart; the
 * unit wins a tie (stp.rs:7367). A unit is done (stp.rs:7368-7370). A root is
 * done with its open units: they decode into its buffer, which goes; Rust
 * resets the root (stp.rs:7373) and later blocks of its units are receipted
 * but never deliver, here receipted as stale -- the same on the wire. */
bool rx_retire_for_room(stp_assoc *a, const rx_slot *keep, cx_ns now)
{
    stp_rx *r = a->rxs;
    cx_ns g = rx_grace(a);
    rx_slot *unit = NULL, *whole = NULL;
    for (uint32_t i = 0; i < r->count; i++) {
        rx_slot *c = &r->slots[r->order[i]];
        if (c == keep || now - c->last <= g) continue;
        rx_slot **p = c->role == RX_UNIT ? &unit : &whole;
        if (!*p || c->last < (*p)->last) *p = c;
    }
    rx_slot *pick = unit && (!whole || unit->last <= whole->last) ? unit : whole;
    if (!pick) return false;
    r->n_room++;
    retire(r, pick);
    return true;
}

void rx_drop(stp_rx *r, rx_slot *s, cx_ns now)
{
    uint64_t id = s->id;
    slot_free(r, s);
    rx_refuse(r, id, now);
}

rx_slot *rx_admit(stp_assoc *a, uint64_t id, uint8_t role, cx_ns now, bool *stale)
{
    stp_rx *r = a->rxs;
    *stale = false;
    rx_slot *s = rx_find(r, id);
    if (s) return s;
    if (id == UINT64_MAX) { r->n_refused++; return NULL; }   /* reserved */
    if (rx_done(r, id)) { *stale = true; r->n_stale++; return NULL; }
    seen(r, id, now);
    advance(a, now);
    if (rx_done(r, id)) { *stale = true; r->n_stale++; return NULL; }   /* an expired gap */
    /* Beyond the done map: retire an idle assembly holding W, else refuse. */
    while (id - r->floor >= RX_DONE_SPAN) {
        rx_slot *low = r->count ? &r->slots[r->order[0]] : NULL;
        if (!low || low->id != r->floor || !idle(a, low, now)) { rx_refuse(r, id, now); return NULL; }
        retire(r, low);
        advance(a, now);
        if (rx_done(r, id)) { *stale = true; r->n_stale++; return NULL; }   /* W passed it */
    }
    /* Pressure: the least recently active idle slot retires (done), a
     * root with its units; its later packets are stale. W moves only over done
     * ids, never past id. */
    if (!r->nfree && !rx_make_room(a, NULL, now)) { rx_refuse(r, id, now); return NULL; }
    ref_forget(r, id);                  /* live now: its refusal time no longer matters */
    uint32_t idx = r->freel[--r->nfree], at = lower(r, id);
    s = &r->slots[idx];
    memset(s, 0, sizeof *s);
    s->id = id;
    s->role = role;
    s->last = now;
    memmove(&r->order[at + 1], &r->order[at], (r->count - at) * sizeof *r->order);
    r->order[at] = idx;
    r->count++;
    return s;
}

stp_rx_result rx_fatal(stp_assoc *a, const char *what, uint64_t v)
{
    CX_WARN("stp", "link %u gen %u: over-limit %s %llu: closing association",
            a->link->id, a->gen, what, (unsigned long long)v);
    stp_retire(a, CX_STP_EV_DISCONNECTED, CX_STP_R_PROTOCOL);
    return STP_RX_STOP;
}

/* ------------------------------------------------------------- plain */

/* Compare [lo,hi) with existing coverage; false on differing bytes. */
static bool overlaps_equal(const rx_slot *s, uint32_t lo, uint32_t hi, const uint8_t *p)
{
    for (uint32_t i = 0; i < s->niv; i++) {
        const rx_iv *v = &s->iv[i];
        if (v->lo >= hi) break;
        if (v->hi <= lo) continue;
        uint32_t a = v->lo > lo ? v->lo : lo, b = v->hi < hi ? v->hi : hi;
        if (memcmp(s->buf + a, p + (a - lo), b - a) != 0) return false;
    }
    return true;
}

/* Merge [lo,hi) into the sorted disjoint interval list; updates covered.
 * The list is walked for every fragment, so it is bounded: a fragment that
 * would be range RX_IV_MAX+1 is refused (false, as for memory) and comes
 * back after the ranges it lies between have grown together. A 2 MiB
 * message in 175-byte packets (138-byte fragments) with every other one
 * lost holds 7599. */
static bool cover(rx_slot *s, uint32_t lo, uint32_t hi)
{
    uint32_t i = 0;
    while (i < s->niv && s->iv[i].hi < lo) i++;
    uint32_t j = i;
    uint32_t nlo = lo, nhi = hi, gone = 0;
    while (j < s->niv && s->iv[j].lo <= hi) {
        if (s->iv[j].lo < nlo) nlo = s->iv[j].lo;
        if (s->iv[j].hi > nhi) nhi = s->iv[j].hi;
        gone += s->iv[j].hi - s->iv[j].lo;
        j++;
    }
    if (j == i) {                       /* insert at i */
        if (s->niv == RX_IV_MAX) return false;
        if (s->niv == s->ivcap) {
            uint32_t nc = s->ivcap ? s->ivcap * 2 : 8;
            rx_iv *n = realloc(s->iv, nc * sizeof *n);
            if (!n) return false;
            s->iv = n;
            s->ivcap = nc;
        }
        memmove(&s->iv[i + 1], &s->iv[i], (s->niv - i) * sizeof *s->iv);
        s->niv++;
    } else if (j > i + 1) {
        memmove(&s->iv[i + 1], &s->iv[j], (s->niv - j) * sizeof *s->iv);
        s->niv -= j - i - 1;
    }
    s->iv[i].lo = nlo;
    s->iv[i].hi = nhi;
    s->covered += (nhi - nlo) - gone;
    return true;
}

/* Differing bytes: the assembly is dropped and the packet withheld, as a
 * refusal, so the sender's resend starts it afresh. */
static stp_rx_result conflict(stp_rx *r, rx_slot *s, cx_ns now)
{
    r->n_conflict++;
    rx_drop(r, s, now);
    return STP_RX_WITHHOLD;
}

stp_rx_result stp_rx_fragment(stp_assoc *a, bool final, uint64_t id,
                              uint32_t off, const uint8_t *p, size_t n, cx_ns now)
{
    stp_rx *r = a->rxs;
    r->grace = rx_grace(a);                /* for refusals of this packet */
    uint64_t end = (uint64_t)off + n;
    if (end > UINT32_MAX) return rx_fatal(a, "plain extent (u32 overflow)", end);
    /* Judged by the identity's admission snapshot, else the current maximum
     * (Brevis stp_rx_admission_maximum). A completed identity's resend is
     * stale before any size check, so lowering the maximum never turns a
     * retransmission of a delivered message into a fatal close. */
    rx_slot *prior = rx_find(r, id);
    if (!prior && id != UINT64_MAX && rx_done(r, id)) { r->n_stale++; return STP_RX_OK; }
    uint64_t adm = rx_adm(r, prior);
    if (end > adm) return rx_fatal(a, "plain extent", end);
    if (end > RX_PLAIN_MAX) {                            /* fails admission */
        if (rx_find(r, id)) return STP_RX_WITHHOLD;
        /* A stale identity is acknowledged, not refused (3.8.6): the same
         * checks as rx_admit, before the refusal. */
        if (id != UINT64_MAX && !rx_done(r, id)) {
            seen(r, id, now);
            advance(a, now);
        }
        if (rx_done(r, id)) { r->n_stale++; return STP_RX_OK; }
        rx_refuse(r, id, now);
        return STP_RX_WITHHOLD;
    }

    bool stale;
    rx_slot *s = rx_admit(a, id, RX_PLAIN, now, &stale);
    if (!s) return stale ? STP_RX_OK : STP_RX_WITHHOLD;
    if (s->role != RX_PLAIN) return STP_RX_OK;           /* role rebinding */
    uint32_t lo = off, hi = (uint32_t)end;

    if (final) {
        if (s->has_total && s->total != hi) return conflict(r, s, now);
        if (!s->has_total && s->niv && s->iv[s->niv - 1].hi > hi) return conflict(r, s, now);
    } else if (s->has_total && hi > s->total) {
        return conflict(r, s, now);
    }
    if (hi > s->cap) {
        uint32_t nc;
        if (final || s->has_total) {
            nc = final ? hi : s->total;          /* exact once the total is known */
        } else {
            nc = s->cap ? s->cap : 4096;
            while (nc < hi) nc = nc > RX_PLAIN_MAX / 2 ? RX_PLAIN_MAX : nc * 2;
        }
        if (!rx_charge(r, s, nc - s->cap)) {
            /* the budget refused; a plain refusal retires nothing (Rust
             * stp.rs:10257/10082 retire only for a unit or root) */
            if (!s->cap) rx_drop(r, s, now);
            return STP_RX_WITHHOLD;
        }
        uint8_t *nb = realloc(s->buf, nc ? nc : 1);
        if (!nb) {
            rx_uncharge(r, s, nc - s->cap);
            if (!s->cap) rx_drop(r, s, now);
            return STP_RX_WITHHOLD;
        }
        s->buf = nb;
        s->cap = nc;
    }
    if (n) {
        if (!overlaps_equal(s, lo, hi, p)) return conflict(r, s, now);
        memcpy(s->buf + lo, p, n);
        if (!cover(s, lo, hi)) return STP_RX_WITHHOLD;
    }
    if (final) { s->has_total = true; s->total = hi; }
    if (!s->adm) s->adm = adm;          /* the first accepted fragment snapshots it */
    s->last = r->last_data = now;
    if (s->has_total && s->covered == s->total) {
        uint8_t *m = s->buf;
        uint32_t len = s->total;
        if (!m) m = malloc(1);
        s->buf = NULL;
        rx_finish(r, s);
        if (!m) return STP_RX_WITHHOLD;
        if (!stp_deliver(a, m, len)) return STP_RX_STOP;
    }
    return STP_RX_OK;
}

/* Inbound messages still assembling, for progress displays: bytes held of
 * them and their totals (a plain message without its final fragment counts
 * what it holds as both), only those active since `since`. A unit's repair
 * symbols are not counted; its share jumps when it decodes. key (may be
 * NULL) identifies the set of counted messages: a fold of their message
 * IDs, 0 for none. O(slots). */
static uint64_t rx_id_mix(uint64_t x)
{
    x += 0x9e3779b97f4a7c15ull;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
    return x ^ (x >> 31);
}

void stp_rx_progress(const stp_assoc *a, cx_ns since, uint64_t *got, uint64_t *total, uint64_t *key)
{
    const stp_rx *r = a->rxs;
    uint64_t g = 0, t = 0, k = 0;
    for (uint32_t i = 0; r && i < r->count; i++) {
        const rx_slot *s = &r->slots[r->order[i]];
        if (s->last < since) continue;
        if (s->role == RX_PLAIN) {
            g += s->covered;
            t += s->has_total ? s->total : s->covered;
            k ^= rx_id_mix(s->id);
        } else if (s->role == RX_ROOT) {
            g += s->covered;                 /* decoded extents */
            t += s->root_total;
            k ^= rx_id_mix(s->id);
        } else if (s->role == RX_UNIT && s->kind) {
            uint64_t b = (uint64_t)s->nsrc * s->W;
            if (b > s->M) b = s->M;
            g += b;                          /* a kind 6 unit adds to its root's share */
            if (s->kind == STP_K_SYM) { t += s->M; k ^= rx_id_mix(s->id); }
        }
    }
    *got = g < t ? g : t;
    *total = t;
    if (key) *key = k;
}

cx_ns stp_rx_last_data(const stp_assoc *a) { return a->rxs ? a->rxs->last_data : 0; }

/* The 120 s backstop (STP v7, PROTOCOL L754-763; spec 3.8.6 outage
 * maintenance grace; Rust 87a5023 stp.rs:10604-10635): silence alone retires
 * an incomplete slot of any role -- plain, kind 4 unit, segmented unit or
 * root (with its open units) -- only after STP_RX_BACKSTOP. Before that it
 * retires only when room is needed (rx_make_room, rx_retire_for_room). */
void stp_rx_service(stp_assoc *a, cx_ns now)
{
    stp_rx *r = a->rxs;
    if (!r) return;
    for (uint32_t i = r->count; i-- > 0;) {
        rx_slot *s = &r->slots[r->order[i]];
        if (now - s->last >= STP_RX_BACKSTOP) {
            r->n_backstop++;
            retire(r, s);               /* a root's units may sit below i */
            i = r->count;
        }
    }
    stp_rx_decode_service(a);
}

cx_ns stp_rx_deadline(const stp_assoc *a)
{
    const stp_rx *r = a->rxs;
    if (r && stp_rx_decode_pending(a)) return 0;  /* deferred decode: the next pass */
    cx_ns d = STP_NEVER;
    for (uint32_t i = 0; r && i < r->count; i++) {
        const rx_slot *s = &r->slots[r->order[i]];
        if (s->last + STP_RX_BACKSTOP < d) d = s->last + STP_RX_BACKSTOP;
    }
    return d;
}
