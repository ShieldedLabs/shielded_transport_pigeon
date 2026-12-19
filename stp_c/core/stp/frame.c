/*
 * frame.c -- data frame stream (spec 3.8, 3.9): envelope parsing, whole
 * messages, dispatch of plain fragments and coded symbols to the receive
 * assembly seam, adjacent-copy flags with the canonical nonce history, and
 * frame writers for the sender.
 */
#include <stdlib.h>
#include <string.h>
#include "stp_internal.h"
#include "rx.h"


static uint64_t receive_max(const stp_assoc *a)
{
    return a->rxs->cur;                 /* the association's current admission maximum */
}

bool stp_frames(stp_assoc *a, uint64_t nonce, const uint8_t *pt, size_t n,
                cx_ns now, bool *withhold, bool *app)
{
    size_t off = 0;
    stp_dup dup;
    if (!stp_dup_begin(a, nonce, pt, n, &dup)) { *withhold = true; return true; }
    /* pqIK3 pieces (Rust stp.rs:12302-12327): a piece datagram is held
     * until its train completes; then the reassembled symbol frame is the
     * payload. The assembler's state is one receive-budget reservation;
     * refused, the datagram is erased (not acknowledged). */
    if (a->pq && n) {
        uint8_t pb;
        size_t pn;
        uint64_t pg;
        if (pqf_piece_kind(pt[0], &pb, &pn, &pg)) {
            *app = true;
            stp_rx *r = a->rxs;
            if (!r->pieces_reserved) {
                if (PQF_PIECE_STATE_BYTES <= r->limit - r->used) {
                    if (!r->pieces) r->pieces = calloc(1, sizeof *r->pieces);
                    if (!r->piece_frame) r->piece_frame = malloc(PQF_SEG_HDR + PQF_MAX_PIECED_SYMBOL);
                    if (r->pieces && r->piece_frame) {
                        r->used += PQF_PIECE_STATE_BYTES;
                        r->pieces_reserved = true;
                    }
                }
            }
            if (!r->pieces_reserved) {
                *withhold = true;
                stp_dup_end(&dup);
                return true;
            }
            size_t wl = 0;
            if (pqf_asm_push(r->pieces, nonce, pt, n, r->piece_frame, &wl) != PQF_COMPLETE) {
                stp_dup_end(&dup);
                return true;
            }
            r->n_piece_complete++;
            pt = r->piece_frame;
            n = wl;
        }
    }

    while (off < n) {
        uint8_t k = pt[off];
        if (k == STP_K_PAD) break;              /* tail is padding */
        if (n - off < 3) break;                 /* incomplete envelope */
        size_t L = cx_rd16(pt + off + 1);
        if (L > n - off - 3) break;             /* extent past plaintext */
        const uint8_t *body = pt + off + 3;
        uint8_t base = stp_frame_base(k);       /* 3.9.1 flags: dup.c */

        stp_rx_result r = STP_RX_OK;
        bool stop = false;
        switch (base) {
        case STP_K_WHOLE: {
            *app = true;
            if (dup.skip) break;
            if (L > receive_max(a)) { *withhold = true; stop = true; break; }
            uint8_t *m = stp_dup_take(&dup, body, L);
            if (!m) { *withhold = true; stop = true; break; }
            if (!stp_deliver(a, m, L)) { stp_dup_end(&dup); return false; }
            break;
        }
        case STP_K_FRAG:
        case STP_K_FINAL:
            if (L < 12) { stop = true; break; }
            *app = true;
            r = stp_rx_fragment(a, base == STP_K_FINAL, cx_rd64(body),
                                cx_rd32(body + 8), body + 12, L - 12, now);
            break;
        case STP_K_SYM:
        case STP_K_FSYM:
        case STP_K_SEG: {
            if (a->pq) {
                /* read_frame_pq (Rust stp.rs:312-363): kinds 4 and 6 in the
                 * PQ layout, S by code; kind 5, a bad code or a unit index
                 * past the message: unknown, skipped. */
                if (base == STP_K_FSYM) break;
                size_t meta = base == STP_K_SEG ? 26 : 17;
                if (L < meta) { stop = true; break; }
                stp_symbol sym;
                memset(&sym, 0, sizeof sym);
                sym.kind = base;
                sym.pq = true;
                sym.unit_id = cx_rd64(body);
                sym.block_id = cx_rd32(body + 8);
                size_t s;
                if (base == STP_K_SYM) {
                    s = pqf_symbol_from_code(body[16]);
                    sym.unit_len = cx_rd32(body + 12);
                } else {
                    uint64_t uo, ul;
                    s = pqf_symbol_from_code(body[12]);
                    sym.root_id = cx_rd64(body + 13);
                    sym.root_len = cx_rd32(body + 21);
                    if (!pqf_unit_extent(sym.root_len, body[25], &uo, &ul)) break;
                    sym.unit_off = (uint32_t)uo;
                    sym.unit_len = (uint32_t)ul;
                }
                if (!s) break;
                sym.block_bytes = (uint16_t)s;
                sym.data = body + meta;
                sym.len = L - meta;
                *app = true;
                r = stp_rx_symbol(a, &sym, now);
                break;
            }
            size_t meta = base == STP_K_SEG ? 34 : 18;
            if (L < meta) { stop = true; break; }
            stp_symbol sym;
            memset(&sym, 0, sizeof sym);
            sym.kind = base;
            sym.unit_id = cx_rd64(body);
            sym.block_id = cx_rd32(body + 8);
            sym.unit_len = cx_rd32(body + 12);
            sym.block_bytes = cx_rd16(body + 16);
            if (base == STP_K_SEG) {
                sym.root_id = cx_rd64(body + 18);
                sym.root_len = cx_rd32(body + 26);
                sym.unit_off = cx_rd32(body + 30);
            }
            sym.data = body + meta;
            sym.len = L - meta;
            *app = true;
            r = stp_rx_symbol(a, &sym, now);
            break;
        }
        default:
            break;                              /* unknown: skip 3+L */
        }
        if (!stp_alive(a)) { stp_dup_end(&dup); return false; }
        if (r == STP_RX_WITHHOLD || r == STP_RX_STOP_WITHHOLD) *withhold = true;
        if (stop || r == STP_RX_STOP || r == STP_RX_STOP_WITHHOLD) break;
        off += 3 + L;
    }
    stp_dup_end(&dup);
   
    return true;
}

size_t stp_put_whole(uint8_t *p, size_t cap, const uint8_t *m, size_t n)
{
    if (n > 65535 || cap < 3 || n > cap - 3) return 0;
    p[0] = STP_K_WHOLE;
    cx_wr16(p + 1, (uint16_t)n);
    if (n) memcpy(p + 3, m, n);
    return 3 + n;
}

size_t stp_put_frag(uint8_t *p, size_t cap, bool final, uint64_t id,
                    uint32_t off, const uint8_t *d, size_t n)
{
    if (n > 65535 - 12 || cap < 15 || n > cap - 15) return 0;
    p[0] = final ? STP_K_FINAL : STP_K_FRAG;
    cx_wr16(p + 1, (uint16_t)(12 + n));
    cx_wr64(p + 3, id);
    cx_wr32(p + 11, off);
    if (n) memcpy(p + 15, d, n);
    return 15 + n;
}
