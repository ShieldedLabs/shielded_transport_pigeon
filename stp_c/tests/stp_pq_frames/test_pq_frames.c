/*
 * test_pq_frames.c -- pqIK3 FEC wire rules (core/stp/pqfec.c) and the wh3.h codec,
 * mirroring Rust b0547a2 fec_pq.rs tests symbol_codes, unit_limits,
 * pieces, symbol_for_payload_table, pieces_round_trip_any_order,
 * pieces_with_gaps_and_interleaved_datagrams,
 * pieces_loss_duplicate_missing_first_and_fork,
 * no_pieces_when_the_symbol_fits, plus the stub codec.
 */
#include "stp_pqfec.h"
#include "wh3.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fails++; fprintf(stderr, "%s:%d: CHECK(%s)\n", __FILE__, __LINE__, #c); } } while (0)

#define OVERHEAD 22
static const size_t TUS[] = { 175, 512 };

static void wr32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }

/* symbol_frame_s: a kind-4 PQ symbol frame of a len-byte unit, block id */
static size_t symbol_frame_s(uint8_t *f, size_t len, uint32_t id, size_t s)
{
    size_t b = pqf_block_len(len, s, id);
    f[0] = 4;
    f[1] = (uint8_t)(17 + b);
    f[2] = (uint8_t)((17 + b) >> 8);
    memset(f + 3, 0, 8);
    f[3] = 0xCD;
    f[4] = 0xAB;
    wr32(f + 11, id);
    wr32(f + 15, (uint32_t)len);
    f[19] = (uint8_t)pqf_symbol_code(s);
    for (size_t i = 0; i < b; i++) f[20 + i] = (uint8_t)(i * 7 + id);
    return 20 + b;
}

typedef struct { uint64_t nonce; size_t len; uint8_t d[1500]; } dgram;

/* train: datagrams of a split frame from nonce, gap apart; returns count */
static size_t train(const uint8_t *frame, size_t flen, size_t payload, uint64_t nonce, uint64_t gap, dgram *out)
{
    size_t first_len, hdr, b, len0;
    size_t n = pqf_split(frame, flen, payload, out[0].d, &first_len, &hdr, &b, &len0);
    if (n < 2) return 0;
    out[0].nonce = nonce;
    out[0].len = first_len;
    for (size_t j = 1; j < n; j++) {
        size_t st, len;
        pqf_piece_range(n, len0, b, j, &st, &len);
        out[j].nonce = nonce + gap * j;
        out[j].d[0] = (uint8_t)pqf_continuation_kind(gap);
        memcpy(out[j].d + 1, frame + hdr + st, len);
        memset(out[j].d + 1 + len, 0xff, payload - 1 - len);
        out[j].len = payload;
    }
    return n;
}

static uint8_t outbuf[PQF_SEG_HDR + PQF_MAX_PIECED_SYMBOL];
static size_t outlen;
static int push(pqf_asm *a, uint64_t nonce, const uint8_t *d, size_t n)
{
    return pqf_asm_push(a, nonce, d, n, outbuf, &outlen);
}
static unsigned held(const pqf_asm *a) { return a->count; }

static void symbol_codes(void)
{
    CHECK(pqf_symbol_code(576) == 8);
    CHECK(pqf_symbol_code(16384) == 255);
    CHECK(pqf_symbol_code(1408) == 21);
    size_t bad[] = { 0, 63, 512, 575, 577, 600, 1400, 16448 };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        CHECK(pqf_symbol_code(bad[i]) == -1);
        CHECK(pqf_block_count(4096, bad[i]) == 0);
        wh3_decoder *d;
        static uint8_t o[4096];
        CHECK(wh3_decoder_new(4096, (uint32_t)bad[i], o, &d) != CX_OK);
    }
    for (unsigned c = 0; c < 8; c++) CHECK(pqf_symbol_from_code((uint8_t)c) == 0);
    for (unsigned c = 8; c <= 255; c++) CHECK(pqf_symbol_code(pqf_symbol_from_code((uint8_t)c)) == (int)c);
    CHECK(pqf_symbol_for_room(1430 - 20) == 1408);
    CHECK(pqf_symbol_for_room(100) == PQF_MIN_SYMBOL);
    CHECK(pqf_symbol_for_room(1 << 20) == PQF_MAX_SYMBOL);
}

static void unit_limits(void)
{
    uint64_t off, len;
    CHECK(pqf_block_count(PQF_UNIT_CAP, PQF_MIN_SYMBOL) == 58255);
    CHECK(pqf_block_count(PQF_UNIT_CAP + 1, PQF_MAX_SYMBOL) == 0);
    CHECK(pqf_block_count(0, 1024) == 0);
    CHECK(pqf_block_count(1, 1024) == 1);
    CHECK(pqf_unit_extent(PQF_UNIT_CAP + 1ull, 1, &off, &len) && off == PQF_UNIT_CAP && len == 1);
    CHECK(!pqf_unit_extent(PQF_UNIT_CAP + 1ull, 2, &off, &len));
    CHECK(pqf_unit_extent(PQF_MAX_TOTAL, 31, &off, &len) && off == 31ull * PQF_UNIT_CAP && len == PQF_UNIT_CAP);
    CHECK(!pqf_unit_extent(PQF_MAX_TOTAL, 32, &off, &len));
    CHECK(!pqf_unit_extent(PQF_MAX_TOTAL, 255, &off, &len));
    /* block lengths: last source short, repairs S, K = 1 block 0 the unit */
    CHECK(pqf_block_len(5000, 576, 8) == 5000 - 8 * 576);
    CHECK(pqf_block_len(5000, 576, 7) == 576);
    CHECK(pqf_block_len(5000, 576, 9) == 576);
    CHECK(pqf_block_len(1000, 1152, 0) == 1000);
    CHECK(pqf_block_len(1000, 1152, 1) == 1152);
}

static void pieces(void)
{
    size_t n, len0, st, len;
    CHECK(pqf_piece_plan(576, 1000, 1000, &n, &len0) && n == 1 && len0 == 576);
    CHECK(pqf_piece_plan(896, 470, 489, &n, &len0) && n == 2 && len0 == 470);
    CHECK(pqf_piece_plan(576, 124, 152, &n, &len0) && n == 4 && len0 == 124);
    size_t at = 0;
    for (size_t j = 0; j < n; j++) {
        pqf_piece_range(n, len0, 576, j, &st, &len);
        CHECK(st == at);
        CHECK(len <= (j == 0 ? 124u : 152u));
        at += len;
    }
    CHECK(at == 576);
    pqf_piece_range(4, 124, 576, 1, &st, &len);
    CHECK(st == 124 && len == 150);
    pqf_piece_range(4, 124, 576, 3, &st, &len);
    CHECK(st == 124 + 150 + 151 && len == 151);
    CHECK(!pqf_piece_plan(576, 10, 10, &n, &len0));
    CHECK(pqf_piece_plan(1152, 1000, 1000, &n, &len0) && n == 2 && len0 == PQF_MAX_PIECE_BYTES);
}

static void row(size_t tu, size_t hdr, size_t *rn, size_t *rs)
{
    size_t payload = tu - OVERHEAD, s, n;
    if (!pqf_symbol_for_payload(payload, hdr, &s, &n)) { CHECK(0); return; }
    size_t first = payload - hdr < PQF_MAX_PIECE_BYTES ? payload - hdr : PQF_MAX_PIECE_BYTES;
    size_t cont = payload - 1 < PQF_MAX_PIECE_BYTES ? payload - 1 : PQF_MAX_PIECE_BYTES;
    *rn = n;
    *rs = s;
    if (n == 1) {
        CHECK(s + hdr <= payload && (s == PQF_MAX_SYMBOL || s + PQF_SYMBOL_ALIGN + hdr > payload));
        return;
    }
    size_t cap = first + (n - 1) * cont;
    CHECK(PQF_MIN_SYMBOL <= cap && PQF_MIN_SYMBOL > first + (n - 2) * cont);
    CHECK(s % PQF_SYMBOL_ALIGN == 0 && s <= cap && s + PQF_SYMBOL_ALIGN > cap);
    CHECK(s <= PQF_MAX_PIECED_SYMBOL && n <= PQF_MAX_PIECES);
    size_t pn, l0, st, last;
    CHECK(pqf_piece_plan(s, first, cont, &pn, &l0) && pn == n && l0 == first);
    pqf_piece_range(n, first, s, n - 1, &st, &last);
    CHECK(last <= cont);
    CHECK(n * payload - (hdr + (n - 1) + s) < PQF_SYMBOL_ALIGN);
    CHECK(pqf_piece_train(s, payload, hdr));
}

static void symbol_for_payload_table(void)
{
    size_t n, s;
    for (size_t h = 0; h < 2; h++)
        for (size_t tu = 175; tu <= 700; tu++) row(tu, h ? PQF_SEG_HDR : PQF_HDR, &n, &s);
    row(175, PQF_HDR, &n, &s); CHECK(n == 4 && s == 576);
    row(175, PQF_SEG_HDR, &n, &s); CHECK(n == 4 && s == 576);
    row(300, PQF_HDR, &n, &s); CHECK(n == 3 && s == 768);
    row(448, PQF_HDR, &n, &s); CHECK(n == 2 && s == 768);
    row(448, PQF_SEG_HDR, &n, &s); CHECK(n == 2 && s == 768);
    row(512, PQF_HDR, &n, &s); CHECK(n == 2 && s == 896);
    row(512, PQF_SEG_HDR, &n, &s); CHECK(n == 2 && s == 896);
    row(600, PQF_HDR, &n, &s); CHECK(n == 2 && s == 1088);
    row(617, PQF_HDR, &n, &s); CHECK(n == 2 && s == PQF_MAX_PIECED_SYMBOL);
    row(618, PQF_HDR, &n, &s); CHECK(n == 1 && s == PQF_MIN_SYMBOL);
    row(626, PQF_SEG_HDR, &n, &s); CHECK(n == 2 && s == PQF_MAX_PIECED_SYMBOL);
    row(627, PQF_SEG_HDR, &n, &s); CHECK(n == 1 && s == PQF_MIN_SYMBOL);
    row(1280, PQF_HDR, &n, &s); CHECK(s == 1216);
    /* pq_symbol_bytes / pq_pieces_per_symbol */
    CHECK(pqf_symbol_bytes(1000, 1280 - OVERHEAD, PQF_HDR) == 0);        /* fits one symbol: plain */
    CHECK(pqf_symbol_bytes(5000, 1280 - OVERHEAD, PQF_HDR) == 1216);
    CHECK(pqf_symbol_bytes(5000, 10, PQF_HDR) == 0);
    CHECK(pqf_pieces_per_symbol(448 - OVERHEAD) == 2);
    CHECK(pqf_pieces_per_symbol(1280 - OVERHEAD) == 1);
    CHECK(pqf_pieces_per_symbol(5) == 1);
}

static void round_trip_any_order(void)
{
    static uint8_t frame[PQF_SEG_HDR + PQF_MAX_SYMBOL];
    static dgram t[PQF_MAX_PIECES], u[PQF_MAX_PIECES];
    for (size_t ti = 0; ti < 2; ti++) {
        size_t payload = TUS[ti] - OVERHEAD, s, n;
        CHECK(pqf_symbol_for_payload(payload, PQF_HDR, &s, &n));
        uint32_t ids[] = { 3, 8 };
        for (size_t ii = 0; ii < 2; ii++) {
            size_t fl = symbol_frame_s(frame, 5000, ids[ii], s);
            if (fl <= payload) {
                uint8_t tmp[1500];
                size_t a, b, c, d;
                CHECK(pqf_split(frame, fl, payload, tmp, &a, &b, &c, &d) == 0);
                continue;
            }
            size_t tn = train(frame, fl, payload, 1000, 1, t);
            size_t b = fl - 20;
            CHECK(tn == 1 + (b - (payload - 20) + payload - 2) / (payload - 1));
            for (size_t k = 0; k < tn; k++) CHECK(t[k].len <= payload);
            if (ids[ii] == 3) {
                CHECK(tn == n);
                CHECK(t[0].len == payload);
                CHECK(n * payload - (fl + n - 1) < PQF_SYMBOL_ALIGN);
            }
            for (int order = 0; order < 3; order++) {
                for (size_t k = 0; k < tn; k++) {
                    size_t from = order == 1 ? tn - 1 - k : order == 2 ? (k + 1) % tn : k;
                    u[k] = t[from];
                }
                pqf_asm *a = calloc(1, sizeof *a);
                bool got = false;
                for (size_t k = 0; k < tn; k++) {
                    int r = push(a, u[k].nonce, u[k].d, u[k].len);
                    if (r == PQF_COMPLETE) {
                        CHECK(k == tn - 1);
                        got = outlen == fl && memcmp(outbuf, frame, fl) == 0;
                    } else {
                        CHECK(r == PQF_HELD && k < tn - 1);
                    }
                }
                CHECK(got);
                CHECK(held(a) == 0);
                free(a);
            }
        }
    }
}

static void gaps_and_interleaved(void)
{
    static uint8_t frame[2000];
    static dgram t[PQF_MAX_PIECES];
    size_t fl = symbol_frame_s(frame, 5000, 2, PQF_MIN_SYMBOL);
    pqf_asm *a = calloc(1, sizeof *a);
    size_t n = train(frame, fl, 175 - OVERHEAD, 50, PQF_PIECE_MAX_GAP, t);
    CHECK(n >= 2);
    const uint8_t not_piece[3] = { 1, 0, 0 };
    for (size_t k = 0; k < n; k++) {
        CHECK(push(a, t[k].nonce - 1, not_piece, 3) == PQF_NOT_PIECE);
        int r = push(a, t[k].nonce, t[k].d, t[k].len);
        CHECK((r == PQF_COMPLETE) == (k == n - 1));
    }
    CHECK(pqf_continuation_kind(PQF_PIECE_MAX_GAP + 1) == -1);
    CHECK(pqf_continuation_kind(0) == -1);
    free(a);
}

static void loss_duplicate_missing_first_and_fork(void)
{
    static uint8_t frame[2000];
    static dgram t[PQF_MAX_PIECES], t2[PQF_MAX_PIECES];
    for (size_t ti = 0; ti < 2; ti++) {
        size_t payload = TUS[ti] - OVERHEAD, s, sn;
        CHECK(pqf_symbol_for_payload(payload, PQF_HDR, &s, &sn));
        size_t fl = symbol_frame_s(frame, 5000, 1, s);
        size_t n = train(frame, fl, payload, 100, 1, t);
        CHECK(n >= 2);
        for (size_t lost = 0; lost < n; lost++) {
            pqf_asm *a = calloc(1, sizeof *a);
            for (size_t k = 0; k < n; k++)
                if (k != lost) CHECK(push(a, t[k].nonce, t[k].d, t[k].len) != PQF_COMPLETE);
            CHECK(held(a) < n);
            free(a);
        }
        pqf_asm *a = calloc(1, sizeof *a);
        CHECK(push(a, t[0].nonce, t[0].d, t[0].len) == PQF_HELD);
        CHECK(push(a, t[0].nonce, t[0].d, t[0].len) == PQF_DROPPED);
        int last = PQF_HELD;
        for (size_t k = 1; k < n; k++) last = push(a, t[k].nonce, t[k].d, t[k].len);
        CHECK(last == PQF_COMPLETE && outlen == fl && memcmp(outbuf, frame, fl) == 0);
        memset(a, 0, sizeof *a);
        push(a, t[0].nonce, t[0].d, t[0].len);
        CHECK(push(a, t[1].nonce, t[1].d, t[1].len) == (n == 2 ? PQF_COMPLETE : PQF_HELD));
        if (n > 2) {
            dgram fork = t[1];
            fork.d[0] = (uint8_t)pqf_continuation_kind(2);
            CHECK(push(a, t[1].nonce + 1, fork.d, fork.len) == PQF_DROPPED);
            CHECK(held(a) == 0);
            for (size_t k = 2; k < n; k++) CHECK(push(a, t[k].nonce, t[k].d, t[k].len) != PQF_COMPLETE);
        }
        /* missing first piece: bounded, oldest evicted */
        memset(a, 0, sizeof *a);
        for (uint64_t round = 0; round < PQF_PIECE_SLOTS + 10; round++) {
            size_t m = train(frame, fl, payload, 10000 + round * 20, 1, t2);
            for (size_t k = 1; k < m; k++) CHECK(push(a, t2[k].nonce, t2[k].d, t2[k].len) != PQF_COMPLETE);
            CHECK(held(a) <= PQF_PIECE_SLOTS);
        }
        CHECK(a->evicted > 0);
        /* too old: more than PIECE_NONCE_WINDOW behind the newest */
        memset(a, 0, sizeof *a);
        CHECK(push(a, 5000, t[1].d, t[1].len) == PQF_HELD);
        CHECK(push(a, 5000 - PQF_PIECE_NONCE_WINDOW - 1, t[0].d, t[0].len) == PQF_DROPPED);
        CHECK(push(a, 5000 + PQF_PIECE_NONCE_WINDOW + 1, t[1].d, t[1].len) == PQF_HELD);
        CHECK(held(a) == 1 && a->evicted == 1);
        /* malformed first pieces */
        memset(a, 0, sizeof *a);
        size_t b = fl - 20;
        size_t ls[] = { t[0].len - 2, 16, 17, 17 + b, 17 + b - (n - 1) + 1 };
        for (size_t i = 0; i < 5; i++) {
            dgram bad = t[0];
            bad.d[1] = (uint8_t)ls[i];
            bad.d[2] = (uint8_t)(ls[i] >> 8);
            CHECK(push(a, 1, bad.d, bad.len) == PQF_DROPPED);
        }
        dgram bad = t[0];
        bad.d[19] = (uint8_t)pqf_symbol_code(1216);
        CHECK(push(a, 2, bad.d, bad.len) == PQF_DROPPED);
        CHECK(held(a) == 0);
        free(a);
        uint8_t base;
        size_t pn;
        uint64_t gap;
        CHECK(pqf_piece_kind(0x24, &base, &pn, &gap) == 0);
        CHECK(pqf_piece_kind(0xA4, &base, &pn, &gap) == 0);
        CHECK(pqf_piece_kind(0x34, &base, &pn, &gap) == 1 && base == 4 && pn == 2);
        CHECK(pqf_piece_kind(0x96, &base, &pn, &gap) == 1 && base == 6 && pn == 8);
        CHECK(pqf_piece_kind(0xC0, &base, &pn, &gap) == 0);
        CHECK(pqf_piece_kind(0xFF, &base, &pn, &gap) == 0);
        CHECK(pqf_piece_kind(0xC5, &base, &pn, &gap) == 2 && gap == 5);
    }
}

/* 64-held limit with first pieces too, and a kind-6 (segment) train */
static void held_limit_and_segment(void)
{
    static uint8_t frame[2000];
    static dgram t[PQF_MAX_PIECES];
    pqf_asm *a = calloc(1, sizeof *a);
    size_t payload = 175 - OVERHEAD;
    size_t fl = symbol_frame_s(frame, 5000, 1, PQF_MIN_SYMBOL);
    for (uint64_t i = 0; i < 100; i++) {
        size_t n = train(frame, fl, payload, 1 + i * 10, 1, t);
        CHECK(push(a, t[0].nonce, t[0].d, t[0].len) == PQF_HELD);
        (void)n;
    }
    CHECK(held(a) == PQF_PIECE_SLOTS && a->evicted == 100 - PQF_PIECE_SLOTS);
    /* the oldest firsts are gone: their continuations never complete */
    size_t n = train(frame, fl, payload, 1, 1, t);
    for (size_t k = 1; k < n; k++) CHECK(push(a, t[k].nonce, t[k].d, t[k].len) != PQF_COMPLETE);
    /* the newest first still completes */
    n = train(frame, fl, payload, 1 + 99 * 10, 1, t);
    int r = PQF_HELD;
    for (size_t k = 1; k < n; k++) r = push(a, t[k].nonce, t[k].d, t[k].len);
    CHECK(r == PQF_COMPLETE);
    free(a);

    /* kind 6: unit 1 of a 32 MiB + 3000 message, 576-byte symbols */
    uint8_t f6[29 + 576];
    f6[0] = 6;
    f6[1] = (uint8_t)(26 + 576);
    f6[2] = (uint8_t)((26 + 576) >> 8);
    memset(f6 + 3, 0x11, 8);
    wr32(f6 + 11, 2);
    f6[15] = (uint8_t)pqf_symbol_code(576);
    memset(f6 + 16, 0x22, 8);
    wr32(f6 + 24, PQF_UNIT_CAP + 3000);
    f6[28] = 1;
    for (size_t i = 0; i < 576; i++) f6[29 + i] = (uint8_t)(i * 3);
    a = calloc(1, sizeof *a);
    n = train(f6, sizeof f6, 448 - OVERHEAD, 7, 3, t);
    CHECK(n == 2 && t[0].d[0] == 0x36 && t[1].d[0] == 0xC3);
    r = PQF_HELD;
    for (size_t k = n; k-- > 0;) r = push(a, t[k].nonce, t[k].d, t[k].len);
    CHECK(r == PQF_COMPLETE && outlen == sizeof f6 && memcmp(outbuf, f6, sizeof f6) == 0);
    /* unit index past the message: not a valid first piece */
    f6[28] = 2;
    CHECK(train(f6, sizeof f6, 448 - OVERHEAD, 7, 1, t) == 0);
    free(a);
}

static void no_pieces_when_the_symbol_fits(void)
{
    static uint8_t frame[2000], tmp[2000];
    size_t a, b, c, d;
    CHECK(pqf_symbol_for_room(1280 - OVERHEAD - 20) == 1216);
    size_t fl = symbol_frame_s(frame, 5000, 1, PQF_MIN_SYMBOL);
    CHECK(pqf_split(frame, fl, 1280 - OVERHEAD, tmp, &a, &b, &c, &d) == 0);
    CHECK(pqf_split(frame, fl, 618 - OVERHEAD, tmp, &a, &b, &c, &d) == 0);
    CHECK(pqf_split(frame, fl, 617 - OVERHEAD, tmp, &a, &b, &c, &d) == 2);
}

/* The Wirehair V3 codec behind wh3.h: systematic ids, a duplicate check,
 * loss repaired from repair ids (inline and deferred decode). */
static void codec(void)
{
    static uint8_t unit[300000], blk[16384], out[300000];
    for (size_t i = 0; i < sizeof unit; i++) unit[i] = (uint8_t)(i * 13 + 1 + (i >> 9));
    CHECK(wh3_has_repairs());
    uint32_t lens[] = { 5000, 300000 };
    for (int deferred = 0; deferred < 2; deferred++)
    for (size_t li = 0; li < 2; li++) {
        uint32_t len = lens[li], s = 576, k = (uint32_t)pqf_block_count(len, s);
        wh3_encoder *e;
        CHECK(wh3_encoder_begin(unit, len, s, &e) == CX_OK);
        CHECK(wh3_encoder_step(e, UINT64_MAX) == 1 && wh3_encoder_ready(e));
        wh3_decoder *d;
        CHECK(wh3_decoder_bound(len, s) > 0);
        memset(out, 0, sizeof out);
        CHECK(wh3_decoder_new(len, s, out, &d) == CX_OK);
        wh3_decoder_set_deferred(d, deferred);
        wh3_result r = WH3_NEED_MORE;
        uint32_t lost = 0;
        for (uint32_t id = 0; r != WH3_DONE && id < k + 400; id++) {
            if (id < k && id % 5 == 1) {          /* 20% of the sources lost */
                lost++;
                continue;
            }
            size_t n = wh3_encode(e, id, blk, sizeof blk);
            CHECK(n == pqf_block_len(len, s, id));
            CHECK(wh3_decode(d, id, blk, n + 1) == WH3_ERROR);
            r = wh3_decode(d, id, blk, n);
            CHECK(r == WH3_NEED_MORE || r == WH3_DONE);
            if (id == 0 && r == WH3_NEED_MORE) {
                blk[0] ^= 1;                       /* conflicting duplicate */
                CHECK(wh3_decode(d, 0, blk, n) == WH3_ERROR);
            }
            while (r == WH3_NEED_MORE && wh3_decoder_pending(d)) r = wh3_decoder_run(d, cx_now() + CX_MS(1));
        }
        CHECK(lost > 0 && r == WH3_DONE);
        CHECK(wh3_recover(d, out) == CX_OK && memcmp(out, unit, len) == 0);
        CHECK(!wh3_decoder_pending(d));
        wh3_decoder_free(d);
        wh3_encoder_free(e);
    }
    wh3_encoder *e;
    CHECK(wh3_encoder_begin(unit, 500, 576, &e) != CX_OK || (wh3_encoder_free(e), 0));   /* K = 1 */
}

int main(void)
{
    symbol_codes();
    unit_limits();
    pieces();
    symbol_for_payload_table();
    round_trip_any_order();
    gaps_and_interleaved();
    loss_duplicate_missing_first_and_fork();
    held_limit_and_segment();
    no_pieces_when_the_symbol_fits();
    codec();
    if (fails) {
        fprintf(stderr, "stp_pq_frames: %d FAILED\n", fails);
        return 1;
    }
    printf("stp_pq_frames: all passed\n");
    return 0;
}
