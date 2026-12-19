/*
 * coded.c -- coded symbols (3.8.4-3.8.5, appendix W): kind 4 units, kind 6
 * units of segmented roots, kind 5 ignored.
 *
 * Systematic fast path: source blocks are copied straight to their final
 * place (the unit buffer, or the root buffer at unit_off) and tracked in a
 * bitmap; a unit whose K sources all arrive completes without a solver.
 * The Wirehair decoder is created only when the first repair block arrives
 * for an incomplete unit; it is then fed the sources already received and
 * every later block. On DONE it recovers M bytes into the same place.
 * W.10 exhaustion fails the unit: it retires (done), its later symbols
 * are ignored, and a restart under a fresh unit ID (kind 6: the identical
 * extent) can still complete the message. A unit or root whose setup is
 * refused (memory, table) holds no slot: its resend starts afresh.
 */
#include <stdlib.h>
#include <string.h>
#include "rx.h"

static size_t src_len(const rx_slot *u, uint32_t b)
{
    return b + 1 < u->K ? u->W : u->M - (size_t)(u->K - 1) * u->W;
}

static uint8_t *unit_out(stp_rx *r, rx_slot *u)
{
    if (u->kind == STP_K_SYM) return u->buf;
    rx_slot *root = rx_find(r, u->root_id);
    if (!root || root->role != RX_ROOT || !root->buf) return NULL;
    return root->buf + u->off;
}

/* Ledger: index of the first extent with off >= o. */
static uint32_t ext_lower(const rx_slot *root, uint32_t o)
{
    uint32_t lo = 0, hi = root->nex;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (root->ext[mid].off < o) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static rx_ext *ext_find(rx_slot *root, uint32_t off, uint32_t len)
{
    uint32_t i = ext_lower(root, off);
    if (i < root->nex && root->ext[i].off == off && root->ext[i].len == len) return &root->ext[i];
    return NULL;
}

/* Admit a new extent [off,off+len): 1 added, 0 overlaps another, -1 memory. */
static int ext_add(stp_rx *r, rx_slot *root, uint32_t off, uint32_t len)
{
    uint32_t i = ext_lower(root, off);
    uint64_t end = (uint64_t)off + len;
    if (i < root->nex && root->ext[i].off < end) return 0;
    if (i > 0 && (uint64_t)root->ext[i - 1].off + root->ext[i - 1].len > off) return 0;
    if (root->nex == root->extcap) {
        uint32_t nc = root->extcap ? root->extcap * 2 : 16;
        if (!rx_charge(r, root, (size_t)(nc - root->extcap) * sizeof(rx_ext))) return -1;
        rx_ext *n = realloc(root->ext, nc * sizeof *n);
        if (!n) { rx_uncharge(r, root, (size_t)(nc - root->extcap) * sizeof(rx_ext)); return -1; }
        root->ext = n;
        root->extcap = nc;
    }
    memmove(&root->ext[i + 1], &root->ext[i], (root->nex - i) * sizeof *root->ext);
    root->ext[i] = (rx_ext){ off, len, false };
    root->nex++;
    return 1;
}

static void unit_finish(stp_rx *r, rx_slot *u)
{
    if (u->kind == STP_K_SYM) u->buf = NULL;   /* handed to the caller */
    rx_finish(r, u);
}

/* Root completed: deliver, and close any units still open on it. */
static stp_rx_result root_complete(stp_assoc *a, rx_slot *root)
{
    stp_rx *r = a->rxs;
    uint8_t *m = root->buf;
    uint32_t len = root->root_total;
    uint64_t rid = root->id;
    root->buf = NULL;
    rx_finish(r, root);
    for (uint32_t i = r->count; i-- > 0;) {        /* finishing removes entry i only */
        rx_slot *s = &r->slots[r->order[i]];
        if (s->role == RX_UNIT && s->kind == STP_K_SEG && s->root_id == rid)
            unit_finish(r, s);
    }
    if (!stp_deliver(a, m, len)) return STP_RX_STOP;
    return STP_RX_OK;
}

static stp_rx_result unit_complete(stp_assoc *a, rx_slot *u)
{
    stp_rx *r = a->rxs;
    if (u->kind == STP_K_SYM) {
        uint8_t *m = u->buf;
        uint32_t len = u->M;
        unit_finish(r, u);
        if (!stp_deliver(a, m, len)) return STP_RX_STOP;
        return STP_RX_OK;
    }
    rx_slot *root = rx_find(r, u->root_id);         /* stays valid across unit_finish */
    uint32_t off = u->off, len = u->M;
    unit_finish(r, u);
    if (!root || root->role != RX_ROOT) return STP_RX_OK;
    rx_ext *e = ext_find(root, off, len);
    if (!e || e->done) return STP_RX_OK;
    e->done = true;
    root->covered += len;
    if (root->covered == root->root_total) return root_complete(a, root);
    return STP_RX_OK;
}

/* Kind 6 root lookup/creation. NULL with *res set when the symbol stops
 * here (stale, done, refused, invalid, fatal). A live root always holds its
 * buffer: a refused setup removes the root (rx_drop). */
static rx_slot *root_get(stp_assoc *a, const stp_symbol *y, cx_ns now, stp_rx_result *res)
{
    stp_rx *r = a->rxs;
    bool stale;
    *res = STP_RX_OK;
    rx_slot *root = rx_find(r, y->root_id);
    if (root) {
        if (root->role != RX_ROOT || root->root_total != y->root_len) return NULL;
        root->last = now;
        return root;
    }
    if (rx_done(r, y->root_id)) { r->n_stale++; return NULL; }   /* completed or stale */
    if (y->root_len > r->cur) { *res = rx_fatal(a, "segmented root", y->root_len); return NULL; }
    root = rx_admit(a, y->root_id, RX_ROOT, now, &stale);
    if (!root) { *res = stale ? STP_RX_OK : STP_RX_WITHHOLD; return NULL; }
    /* A refused root is not admission (3.10.2): it holds no slot and stays a refused gap, so a resend is admitted. */
    if (!rx_charge(r, root, y->root_len)) {
        rx_retire_for_room(a, root, now);       /* v7 (Rust stp.rs:10082): the next packet finds room */
        rx_drop(r, root, now);
        *res = STP_RX_WITHHOLD;
        return NULL;
    }
    root->buf = malloc(y->root_len);
    if (!root->buf) { rx_uncharge(r, root, y->root_len); rx_drop(r, root, now); *res = STP_RX_WITHHOLD; return NULL; }
    root->root_total = y->root_len;
    root->adm = r->cur;
    return root;
}

stp_rx_result stp_rx_symbol(stp_assoc *a, const stp_symbol *y, cx_ns now)
{
    stp_rx *r = a->rxs;
    r->grace = rx_grace(a);             /* for refusals of this packet */
    if (y->kind == STP_K_FSYM) return STP_RX_OK;          /* reserved, ignored */
    uint32_t M = y->unit_len, Wd = y->block_bytes, K;
    if (y->pq) {
        /* pqIK3 (Rust wire_fec_layout_pq, valid_fec_symbol, FecSegment::
         * valid_pq): S valid (frame.c), unit 1..32 MiB, K <= 60000; K = 1
         * (the repetition code) only for a message's last unit. */
        K = (uint32_t)pqf_block_count(M, Wd);
        if (!K) return STP_RX_OK;
        if (K == 1 && (y->kind != STP_K_SEG || (uint64_t)y->unit_off + M != y->root_len)) return STP_RX_OK;
        if (y->len != pqf_block_len(M, Wd, y->block_id)) return STP_RX_OK;
        if (y->kind == STP_K_SEG) {
            if (y->unit_id == y->root_id || y->root_len > PQF_MAX_TOTAL || y->root_len <= PQF_UNIT_CAP)
                return STP_RX_OK;
            if (y->unit_off % PQF_UNIT_CAP || y->unit_off >= y->root_len) return STP_RX_OK;
            uint32_t rest = y->root_len - y->unit_off;
            if (M != (rest < PQF_UNIT_CAP ? rest : PQF_UNIT_CAP)) return STP_RX_OK;
        } else {
            rx_slot *prior = rx_find(r, y->unit_id);
            if (!prior && rx_done(r, y->unit_id)) { r->n_stale++; return STP_RX_OK; }
            if (M > rx_adm(r, prior)) return rx_fatal(a, "coded unit", M);
        }
    } else {
        /* (a)-(e) of 3.8.4: invalid symbols are ignored */
        if (M > RX_UNIT_MAX || Wd < RX_W_MIN || M <= Wd) return STP_RX_OK;
        K = (M + Wd - 1) / Wd;
        if (K < 2 || K > RX_K_MAX) return STP_RX_OK;
        size_t want = y->block_id + 1 < K ? Wd : y->block_id + 1 == K ? M - (size_t)(K - 1) * Wd : Wd;
        if (y->len != want) return STP_RX_OK;
        if (y->kind == STP_K_SEG) {
            /* 3.8.5 (a)-(d) */
            if (y->unit_id == y->root_id || M < RX_SEG_MIN || M >= y->root_len) return STP_RX_OK;
            if (y->root_len > RX_ROOT_MAX) return STP_RX_OK;
            if (y->unit_off > y->root_len || M > y->root_len - y->unit_off) return STP_RX_OK;
        } else {
            rx_slot *prior = rx_find(r, y->unit_id);           /* see stp_rx_fragment */
            if (!prior && rx_done(r, y->unit_id)) { r->n_stale++; return STP_RX_OK; }
            if (M > rx_adm(r, prior)) return rx_fatal(a, "coded unit", M);   /* (f) */
        }
    }

    rx_slot *u = rx_find(r, y->unit_id);
    rx_slot *root = NULL;
    stp_rx_result res;
    if (u) {
        /* role rebinding and immutable layout conflicts are ignored */
        if (u->role != RX_UNIT || u->kind != y->kind || u->M != M || u->W != Wd || u->pq != y->pq) return STP_RX_OK;
        if (u->kind == STP_K_SEG &&
            (u->root_id != y->root_id || u->root_total != y->root_len || u->off != y->unit_off))
            return STP_RX_OK;
        if (u->kind == STP_K_SEG) {
            root = root_get(a, y, now, &res);
            if (!root) {
                if (res == STP_RX_OK) unit_finish(r, u);       /* root done/gone */
                return res;
            }
            rx_ext *e = ext_find(root, u->off, M);
            if (!e || e->done) { unit_finish(r, u); return STP_RX_OK; }
        }
    } else {
        bool stale;
        if (y->kind == STP_K_SEG) {
            if (rx_done(r, y->unit_id)) { r->n_stale++; return STP_RX_OK; }
            root = root_get(a, y, now, &res);
            if (!root) return res;
            rx_ext *e = ext_find(root, y->unit_off, M);
            if (e && e->done) return STP_RX_OK;            /* extent already recovered */
            if (!e) {
                /* (e): only an identical extent may be restarted */
                uint32_t i = ext_lower(root, y->unit_off);
                uint64_t end = (uint64_t)y->unit_off + M;
                if ((i < root->nex && root->ext[i].off < end) ||
                    (i > 0 && (uint64_t)root->ext[i - 1].off + root->ext[i - 1].len > y->unit_off)) {
                    if (!rx_done(r, y->unit_id)) rx_refuse(r, y->unit_id, now);
                    return STP_RX_WITHHOLD;
                }
            }
        }
        u = rx_admit(a, y->unit_id, RX_UNIT, now, &stale);
        if (!u) return stale ? STP_RX_OK : STP_RX_WITHHOLD;
        if (y->kind == STP_K_SEG) {
            root = rx_find(r, y->root_id);              /* active just now: not retired by rx_admit */
            if (!root || root->role != RX_ROOT) { rx_drop(r, u, now); return STP_RX_WITHHOLD; }
            if (!ext_find(root, y->unit_off, M)) {
                int e = ext_add(r, root, y->unit_off, M);
                if (e <= 0) {
                    rx_retire_for_room(a, u, now);  /* root refused (Rust stp.rs:10082) */
                    rx_drop(r, u, now);
                    return STP_RX_WITHHOLD;
                }
            }
        }
        size_t bits = ((size_t)K + 63) / 64 * 8;
        size_t need = bits + (y->kind == STP_K_SYM ? M : 0);
        if (!rx_charge(r, u, need)) {
            rx_retire_for_room(a, u, now);      /* v7 (Rust stp.rs:10257): the next packet finds room */
            rx_drop(r, u, now);
            return STP_RX_WITHHOLD;
        }
        u->srcbits = calloc(1, bits);
        if (y->kind == STP_K_SYM) u->buf = malloc(M);
        if (!u->srcbits || (y->kind == STP_K_SYM && !u->buf)) {
            rx_drop(r, u, now);
            return STP_RX_WITHHOLD;
        }
        u->kind = y->kind;                              /* the layout binds once its memory is held */
        u->pq = y->pq;
        u->M = M;
        u->W = (uint16_t)Wd;
        u->K = K;
        u->root_id = y->root_id;
        u->root_total = y->root_len;
        u->off = y->unit_off;
        u->adm = y->kind == STP_K_SEG ? root->adm : r->cur;
    }
    u->last = r->last_data = now;
    uint8_t *out = unit_out(r, u);
    if (!out) return STP_RX_OK;
    if (u->dec3 && wh3_decoder_out(u->dec3) != out) goto exhausted;    /* the solver reads out in place */

    uint32_t b = y->block_id;
    if (u->pq && K == 1 && b >= 1) {
        /* repetition code: a repair id carries the unit zero-padded to S
         * (Rust fec_pq.rs Decoder::add, k == 1) */
        for (size_t i = M; i < y->len; i++)
            if (y->data[i]) return STP_RX_OK;
        memcpy(out, y->data, M);
        u->srcbits[0] |= 1;
        u->nsrc = 1;
        r->n_decoded++;
        return unit_complete(a, u);
    }
    if (b < K) {
        uint64_t bit = 1ull << (b & 63);
        if (u->srcbits[b >> 6] & bit) return STP_RX_OK;    /* duplicate */
        memcpy(out + (size_t)b * Wd, y->data, y->len);
        u->srcbits[b >> 6] |= bit;
        u->nsrc++;
        if (u->nsrc == K) {
            r->n_systematic++;
            return unit_complete(a, u);
        }
        if (u->pq ? !u->dec3 : !u->dec) return STP_RX_OK;
        if (u->pq) {
            wh3_result r3 = wh3_decode(u->dec3, b, y->data, y->len);
            if (r3 == WH3_DONE) goto recover3;
            if (r3 == WH3_EXHAUSTED) goto exhausted;
            return STP_RX_OK;
        }
    } else if (u->pq) {
        if (!u->dec3) {
            /* first repair: Wirehair V3 decoder over the sources so far */
            size_t est = wh3_decoder_bound(M, Wd);
            if (!rx_charge(r, u, est)) {
                rx_retire_for_room(a, u, now);
                return STP_RX_WITHHOLD;
            }
            if (wh3_decoder_new(M, Wd, out, &u->dec3) != CX_OK) {
                u->dec3 = NULL;
                rx_uncharge(r, u, est);
                return STP_RX_WITHHOLD;
            }
            wh3_decoder_set_deferred(u->dec3, true);   /* solve on stp_rx_decode_service */
            for (uint32_t w = 0; w < (K + 63) / 64; w++) {
                uint64_t m = u->srcbits[w];
                while (m) {
                    uint32_t sb = w * 64 + (uint32_t)__builtin_ctzll(m);
                    m &= m - 1;
                    if (wh3_decode(u->dec3, sb, out + (size_t)sb * Wd, src_len(u, sb)) == WH3_EXHAUSTED)
                        goto exhausted;
                }
            }
        }
        wh3_result r3 = wh3_decode(u->dec3, b, y->data, y->len);
        if (r3 == WH3_EXHAUSTED) goto exhausted;
        if (r3 != WH3_DONE) return STP_RX_OK;
    recover3:
        if (wh3_recover(u->dec3, out) != CX_OK) goto exhausted;
        r->n_decoded++;
        return unit_complete(a, u);
    } else if (!u->dec) {
        /* first repair: build the decoder from the sources so far. Charge
         * all it can hold (its own source copy, a repair pool of up to K+32
         * blocks and the solved blocks: about 3*K*W), not one unit copy. */
        size_t est = cx_wh_decoder_bound(M, (uint16_t)Wd);
        if (!rx_charge(r, u, est)) {
            rx_retire_for_room(a, u, now);      /* v7 (Rust stp.rs:10257): decoder refused by the budget */
            return STP_RX_WITHHOLD;
        }
        if (cx_wh_decoder_new(M, (uint16_t)Wd, &u->dec) != CX_OK) {
            u->dec = NULL;
            rx_uncharge(r, u, est);
            return STP_RX_WITHHOLD;
        }
        for (uint32_t w = 0; w < (K + 63) / 64; w++) {
            uint64_t m = u->srcbits[w];
            while (m) {
                uint32_t sb = w * 64 + (uint32_t)__builtin_ctzll(m);
                m &= m - 1;
                cx_wh_result rr = cx_wh_decode(u->dec, sb, out + (size_t)sb * Wd, src_len(u, sb));
                if (rr == CX_WH_EXHAUSTED) goto exhausted;
            }
        }
    }
    cx_wh_result rr = cx_wh_decode(u->dec, b, y->data, y->len);
    if (rr == CX_WH_DONE) {
        if (cx_wh_recover(u->dec, out) != CX_OK) goto exhausted;
        r->n_decoded++;
        return unit_complete(a, u);
    }
    if (rr == CX_WH_EXHAUSTED) goto exhausted;
    return STP_RX_OK;                                     /* NEED_MORE, or ERROR: block ignored */

exhausted:
    CX_WARN("stp", "link %u: coded unit %llu exhausted (W.10); unit failed",
            a->link->id, (unsigned long long)u->id);
    rx_finish(r, u);                                      /* frees decoder, bitmap, kind 4 buffer */
    return STP_RX_OK;
}

/* Rust FecRecvSlot::decode_service under FEC_DECODE_SLICE_NS: PQ decoders
 * are deferred (wh3_decoder_set_deferred), so a large unit's replay and
 * solve run here in bounded steps, not inside one received packet. A unit
 * solved here completes as on its last block. */
#define FEC_DECODE_SLICE_NS 250000

bool stp_rx_decode_pending(const stp_assoc *a)
{
    const stp_rx *r = a->rxs;
    for (uint32_t i = 0; r && i < r->count; i++) {
        const rx_slot *u = &r->slots[r->order[i]];
        if (u->role == RX_UNIT && u->dec3 && wh3_decoder_pending(u->dec3)) return true;
    }
    return false;
}

void stp_rx_decode_service(stp_assoc *a)
{
    stp_rx *r = a->rxs;
    if (!r || !stp_rx_decode_pending(a)) return;
    cx_ns dl = cx_now() + FEC_DECODE_SLICE_NS;
    for (uint32_t i = r->count; i-- > 0;) {
        if (!stp_alive(a) || a->rxs != r) return;
        if (i >= r->count) continue;            /* a completion removed entries */
        rx_slot *u = &r->slots[r->order[i]];
        if (u->role != RX_UNIT || !u->dec3 || !wh3_decoder_pending(u->dec3)) continue;
        wh3_result r3 = wh3_decoder_run(u->dec3, dl);
        if (r3 == WH3_DONE) {
            uint8_t *out = unit_out(r, u);
            if (!out || wh3_recover(u->dec3, out) != CX_OK) {
                rx_finish(r, u);
                continue;
            }
            r->n_decoded++;
            if (unit_complete(a, u) == STP_RX_STOP) return;
        } else if (r3 == WH3_EXHAUSTED) {
            CX_WARN("stp", "link %u: coded unit %llu exhausted (W.10); unit failed",
                    a->link->id, (unsigned long long)u->id);
            rx_finish(r, u);
        }
        if (cx_now() >= dl) return;
    }
}
