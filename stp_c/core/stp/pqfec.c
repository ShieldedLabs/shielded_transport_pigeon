/*
 * pqfec.c -- pqIK3 FEC wire rules and piece trains (stp_pqfec.h).
 * Rust b0547a2 fec_pq.rs 37-135 (sizes), 591-858 (pieces), stp.rs
 * 2471-2492 (pq_symbol_bytes, pq_piece_train, pq_pieces_per_symbol).
 */
#include "stp_pqfec.h"
#include <string.h>

static size_t min_z(size_t a, size_t b) { return a < b ? a : b; }
static size_t div_ceil(size_t a, size_t b) { return (a + b - 1) / b; }
static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

bool pqf_valid_symbol(size_t s)
{
    return s % PQF_SYMBOL_ALIGN == 0 && s >= PQF_MIN_SYMBOL && s <= PQF_MAX_SYMBOL;
}

int pqf_symbol_code(size_t s)
{
    return pqf_valid_symbol(s) ? (int)(s / PQF_SYMBOL_ALIGN - 1) : -1;
}

size_t pqf_symbol_from_code(uint8_t code)
{
    size_t s = ((size_t)code + 1) * PQF_SYMBOL_ALIGN;
    return pqf_valid_symbol(s) ? s : 0;
}

size_t pqf_symbol_for_room(size_t room)
{
    size_t s = room / PQF_SYMBOL_ALIGN * PQF_SYMBOL_ALIGN;
    return s < PQF_MIN_SYMBOL ? PQF_MIN_SYMBOL : s > PQF_MAX_SYMBOL ? PQF_MAX_SYMBOL : s;
}

size_t pqf_block_count(size_t len, size_t s)
{
    if (!pqf_valid_symbol(s) || len == 0 || len > PQF_UNIT_CAP) return 0;
    size_t k = div_ceil(len, s);
    return k <= PQF_MAX_K ? k : 0;
}

size_t pqf_block_len(size_t len, size_t s, uint32_t id)
{
    size_t k = div_ceil(len, s);
    if ((size_t)id + 1 < k || (size_t)id >= k) return s;
    return len - (k - 1) * s;
}

bool pqf_unit_extent(uint64_t total, uint64_t index, uint64_t *off, uint64_t *len)
{
    if (index > UINT64_MAX / PQF_UNIT_CAP) return false;
    uint64_t o = index * PQF_UNIT_CAP;
    if (o >= total) return false;
    *off = o;
    *len = total - o < PQF_UNIT_CAP ? total - o : PQF_UNIT_CAP;
    return true;
}

bool pqf_piece_plan(size_t b, size_t first_room, size_t cont_room, size_t *n, size_t *len0)
{
    first_room = min_z(first_room, PQF_MAX_PIECE_BYTES);
    cont_room = min_z(cont_room, PQF_MAX_PIECE_BYTES);
    if (first_room == 0 || cont_room == 0) return false;
    if (b <= first_room) {
        *n = 1;
        *len0 = b;
        return true;
    }
    size_t k = 1 + div_ceil(b - first_room, cont_room);
    if (k > PQF_MAX_PIECES) return false;
    *n = k;
    *len0 = first_room;
    return true;
}

void pqf_piece_range(size_t n, size_t len0, size_t b, size_t j, size_t *start, size_t *len)
{
    if (j == 0) {
        *start = 0;
        *len = len0;
        return;
    }
    size_t m = n - 1, base = (b - len0) / m, extra = (b - len0) % m;
    size_t k = j - 1, small = m - extra;
    if (k < small) {
        *start = len0 + k * base;
        *len = base;
    } else {
        *start = len0 + small * base + (k - small) * (base + 1);
        *len = base + 1;
    }
}

bool pqf_symbol_for_payload(size_t payload, size_t header, size_t *s, size_t *n)
{
    if (payload < header) return false;
    size_t room = payload - header;
    if (room >= PQF_MIN_SYMBOL) {
        *s = pqf_symbol_for_room(room);
        *n = 1;
        return true;
    }
    if (payload < 1) return false;
    size_t first = min_z(room, PQF_MAX_PIECE_BYTES), cont = min_z(payload - 1, PQF_MAX_PIECE_BYTES);
    if (first == 0 || cont == 0) return false;
    size_t k = 1 + div_ceil(PQF_MIN_SYMBOL - first, cont);
    if (k > PQF_MAX_PIECES) return false;
    *s = (first + (k - 1) * cont) / PQF_SYMBOL_ALIGN * PQF_SYMBOL_ALIGN;
    *n = k;
    return true;
}

size_t pqf_symbol_bytes(size_t unit_len, size_t payload, size_t header)
{
    size_t s, n;
    if (!pqf_symbol_for_payload(payload, header, &s, &n)) return 0;
    if (unit_len <= s) return 0;
    return pqf_block_count(unit_len, s) ? s : 0;
}

bool pqf_piece_train(size_t s, size_t payload, size_t header)
{
    size_t n, len0;
    size_t first = payload > header ? payload - header : 0;
    size_t cont = payload > 1 ? payload - 1 : 0;
    return payload < header + s && s <= PQF_MAX_PIECED_SYMBOL
        && pqf_piece_plan(s, first, cont, &n, &len0) && n >= 2;
}

size_t pqf_pieces_per_symbol(size_t payload)
{
    size_t s, n;
    return pqf_symbol_for_payload(payload, PQF_SEG_HDR, &s, &n) ? n : 1;
}

uint8_t pqf_first_piece_kind(uint8_t base, size_t n)
{
    return (uint8_t)(((n + 1) << 4) | base);
}

int pqf_continuation_kind(uint64_t gap)
{
    return gap >= 1 && gap <= PQF_PIECE_MAX_GAP ? (int)(PQF_PIECE_CONT_KIND | gap) : -1;
}

int pqf_piece_kind(uint8_t kind, uint8_t *base, size_t *n, uint64_t *gap)
{
    unsigned hi = kind >> 4, lo = kind & 0x0f;
    if (hi == PQF_PIECE_CONT_KIND >> 4 && lo != 0) {
        *gap = lo;
        return 2;
    }
    if (hi < 1) return 0;
    size_t k = hi - 1;
    if (k < 2 || k > PQF_MAX_PIECES || (lo != 4 && lo != 6)) return 0;
    *base = (uint8_t)lo;
    *n = k;
    return 1;
}

/* header_block: (header bytes, B) of a PQ symbol frame of base 4/6; pieces
 * only for S <= MAX_PIECED_SYMBOL. */
static bool header_block(uint8_t base, const uint8_t *f, size_t len, size_t *hdr, size_t *b)
{
    if (len < 15) return false;
    uint32_t id = rd32(f + 11);
    size_t h, unit_len;
    uint8_t code;
    if (base == 4) {
        if (len < 20) return false;
        h = PQF_HDR;
        unit_len = rd32(f + 15);
        code = f[19];
    } else {
        if (len < 29) return false;
        uint64_t off, ul;
        if (!pqf_unit_extent(rd32(f + 24), f[28], &off, &ul)) return false;
        h = PQF_SEG_HDR;
        unit_len = (size_t)ul;
        code = f[15];
    }
    size_t s = pqf_symbol_from_code(code);
    if (!s || s > PQF_MAX_PIECED_SYMBOL) return false;
    if (!pqf_block_count(unit_len, s)) return false;
    *hdr = h;
    *b = pqf_block_len(unit_len, s, id);
    return true;
}

size_t pqf_split(const uint8_t *frame, size_t frame_len, size_t payload,
                 uint8_t *first, size_t *first_len, size_t *hdr, size_t *b, size_t *len0)
{
    if (frame_len <= payload) return 0;
    size_t h, bb, n, l0;
    if (!header_block(frame[0], frame, frame_len, &h, &bb)) return 0;
    if (frame_len != h + bb || payload < h || payload < 1) return 0;
    if (!pqf_piece_plan(bb, payload - h, payload - 1, &n, &l0) || n < 2) return 0;
    memcpy(first, frame, h + l0);
    first[0] = pqf_first_piece_kind(frame[0], n);
    size_t l = h - 3 + l0;
    first[1] = (uint8_t)l;
    first[2] = (uint8_t)(l >> 8);
    *first_len = h + l0;
    *hdr = h;
    *b = bb;
    *len0 = l0;
    return n;
}

/* ---- PieceAssembler ---- */

static pqf_held *at(pqf_asm *m, unsigned i) { return &m->slot[m->order[i]]; }

static int find(pqf_asm *m, uint64_t nonce)
{
    for (unsigned i = 0; i < m->count; i++)
        if (at(m, i)->nonce == nonce) return (int)i;
    return -1;
}

static int find_child(pqf_asm *m, uint64_t prev)
{
    for (unsigned i = 0; i < m->count; i++) {
        pqf_held *p = at(m, i);
        if (p->has_prev && p->prev == prev) return (int)i;
    }
    return -1;
}

/* retain: drop order entries i with doom[i] set, keeping order */
static unsigned compact(pqf_asm *m, const bool *doom)
{
    unsigned w = 0, gone = 0;
    for (unsigned i = 0; i < m->count; i++) {
        if (doom[i]) { gone++; continue; }
        m->order[w++] = m->order[i];
    }
    m->count = w;
    return gone;
}

/* A free slot: one not referenced by order[0..count). */
static uint8_t free_slot(pqf_asm *m)
{
    bool used[PQF_PIECE_SLOTS] = { false };
    for (unsigned i = 0; i < m->count; i++) used[m->order[i]] = true;
    for (unsigned i = 0; i < PQF_PIECE_SLOTS; i++)
        if (!used[i]) return (uint8_t)i;
    return 0;                           /* unreachable: count < SLOTS */
}

static bool piece_split_valid(size_t b, size_t n, size_t len0)
{
    return n >= 2 && n <= PQF_MAX_PIECES && len0 >= 1 && len0 <= PQF_MAX_PIECE_BYTES
        && len0 < b && b - len0 >= n - 1 && div_ceil(b - len0, n - 1) <= PQF_MAX_PIECE_BYTES;
}

static void discard_train(pqf_asm *m, unsigned i)
{
    uint64_t doomed[PQF_PIECE_SLOTS + 1];
    size_t nd = 0;
    doomed[nd++] = at(m, i)->nonce;
    bool has = at(m, i)->has_prev;
    uint64_t prev = at(m, i)->prev;
    for (unsigned r = 0; r < PQF_MAX_PIECES && has; r++) {
        int p = find(m, prev);
        if (p < 0) break;
        doomed[nd++] = at(m, (unsigned)p)->nonce;
        has = at(m, (unsigned)p)->has_prev;
        prev = at(m, (unsigned)p)->prev;
    }
    for (unsigned r = 0; r < PQF_MAX_PIECES; r++) {
        uint64_t more[PQF_PIECE_SLOTS];
        size_t nm = 0;
        for (unsigned j = 0; j < m->count; j++) {
            pqf_held *p = at(m, j);
            bool pd = false, sd = false;
            for (size_t d = 0; d < nd; d++) {
                if (p->has_prev && doomed[d] == p->prev) pd = true;
                if (doomed[d] == p->nonce) sd = true;
            }
            if (pd && !sd && nd + nm < PQF_PIECE_SLOTS) more[nm++] = p->nonce;
        }
        if (!nm) break;
        for (size_t d = 0; d < nm; d++) doomed[nd++] = more[d];
    }
    bool doom[PQF_PIECE_SLOTS] = { false };
    for (unsigned j = 0; j < m->count; j++)
        for (size_t d = 0; d < nd; d++)
            if (at(m, j)->nonce == doomed[d]) doom[j] = true;
    compact(m, doom);
}

static int try_complete(pqf_asm *m, uint64_t nonce, uint8_t *out, size_t *out_len)
{
    int cur = find(m, nonce);
    for (unsigned r = 0; r < PQF_MAX_PIECES; r++) {
        if (at(m, (unsigned)cur)->first) break;
        pqf_held *h = at(m, (unsigned)cur);
        int p = h->has_prev ? find(m, h->prev) : -1;
        if (p < 0) return PQF_HELD;
        cur = p;
    }
    pqf_held *f = at(m, (unsigned)cur);
    if (!f->first) return PQF_HELD;
    size_t n = f->n, hdr = f->hdr, b = f->b, len0 = f->len0;
    int chain[PQF_MAX_PIECES];
    size_t nc = 0;
    chain[nc++] = cur;
    while (nc < n) {
        int next = find_child(m, at(m, (unsigned)chain[nc - 1])->nonce);
        if (next < 0) return PQF_HELD;
        chain[nc++] = next;
    }
    memcpy(out, f->bytes, f->len);
    size_t w = f->len;
    out[0] = f->base;
    size_t l = hdr - 3 + b;
    out[1] = (uint8_t)l;
    out[2] = (uint8_t)(l >> 8);
    bool ok = true;
    for (size_t j = 1; j < nc; j++) {
        size_t st, len;
        pqf_piece_range(n, len0, b, j, &st, &len);
        pqf_held *h = at(m, (unsigned)chain[j]);
        if (h->len < len) { ok = false; continue; }
        memcpy(out + w, h->bytes, len);
        w += len;
    }
    bool doom[PQF_PIECE_SLOTS] = { false };
    for (size_t j = 0; j < nc; j++) doom[chain[j]] = true;
    compact(m, doom);
    if (!ok) {
        m->dropped++;
        return PQF_DROPPED;
    }
    *out_len = w;
    return PQF_COMPLETE;
}

int pqf_asm_push(pqf_asm *m, uint64_t nonce, const uint8_t *p, size_t n,
                 uint8_t *out, size_t *out_len)
{
    uint8_t base = 0;
    size_t pn = 0;
    uint64_t gap = 0;
    int kind = n ? pqf_piece_kind(p[0], &base, &pn, &gap) : 0;
    if (!kind) return PQF_NOT_PIECE;
    if (nonce > m->newest) m->newest = nonce;
    uint64_t floor = m->newest > PQF_PIECE_NONCE_WINDOW ? m->newest - PQF_PIECE_NONCE_WINDOW : 0;
    bool doom[PQF_PIECE_SLOTS] = { false };
    for (unsigned i = 0; i < m->count; i++) doom[i] = at(m, i)->nonce < floor;
    m->evicted += compact(m, doom);
    if (nonce < floor || find(m, nonce) >= 0) {
        m->dropped++;
        return PQF_DROPPED;
    }
    pqf_held piece;
    memset(&piece, 0, offsetof(pqf_held, bytes));
    piece.nonce = nonce;
    if (kind == 1) {
        size_t hdr, b;
        if (!header_block(base, p, n, &hdr, &b)) { m->dropped++; return PQF_DROPPED; }
        size_t l = rd16(p + 1);
        size_t len0 = l >= hdr - 3 ? l - (hdr - 3) : 0;
        if (l < hdr - 3 || !piece_split_valid(b, pn, len0) || n < hdr + len0) {
            m->dropped++;
            return PQF_DROPPED;
        }
        piece.first = true;
        piece.base = base;
        piece.n = (uint8_t)pn;
        piece.hdr = (uint16_t)hdr;
        piece.b = (uint16_t)b;
        piece.len0 = (uint16_t)len0;
        piece.len = (uint16_t)(hdr + len0);
    } else {
        if (gap > nonce) { m->dropped++; return PQF_DROPPED; }
        uint64_t prev = nonce - gap;
        int sib = find_child(m, prev);
        if (sib >= 0) {                 /* fork: two continuations, one predecessor */
            discard_train(m, (unsigned)sib);
            m->dropped++;
            return PQF_DROPPED;
        }
        piece.has_prev = true;
        piece.prev = prev;
        size_t end = min_z(n, 1 + PQF_MAX_PIECE_BYTES);
        piece.len = (uint16_t)(end - 1);
    }
    if (m->count >= PQF_PIECE_SLOTS) {
        bool d0[PQF_PIECE_SLOTS] = { true };
        compact(m, d0);
        m->evicted++;
    }
    uint8_t s = free_slot(m);
    pqf_held *h = &m->slot[s];
    memcpy(h, &piece, offsetof(pqf_held, bytes));
    memcpy(h->bytes, kind == 1 ? p : p + 1, piece.len);
    m->order[m->count++] = s;
    return try_complete(m, nonce, out, out_len);
}
