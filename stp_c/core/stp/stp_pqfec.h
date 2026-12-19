/*
 * stp_pqfec.h -- pqIK3 FEC wire rules (Rust b0547a2 fec_pq.rs 20-135,
 * 591-858; stp.rs read_frame_pq, wire_fec_layout_pq; PROTOCOL.md "PQ FEC").
 * Pure functions and the receiver's piece assembler; no association state.
 * The codec itself sits behind wh3.h. Noise IK never calls anything here.
 *
 * Symbol frames on a pqIK3 connection:
 *   kind 4: [4][L][id u64][block u32][unit_len u32][code u8][data]   (20 B)
 *   kind 6: [6][L][id u64][block u32][code u8][root u64][total u32]
 *           [unit_index u8][data]                                     (29 B)
 * S = (code + 1) * 64 in 576..16384; a unit is at most 32 MiB and 60000
 * symbols; unit i of a segmented message covers [i * 32 MiB, +min(32 MiB,
 * rest)). Kind 5 (segment finish) does not exist on PQ: it is skipped.
 */
#ifndef STP_PQFEC_H
#define STP_PQFEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PQF_UNIT_CAP        (32u << 20)
#define PQF_MIN_SYMBOL      576u
#define PQF_MAX_SYMBOL      16384u
#define PQF_SYMBOL_ALIGN    64u
#define PQF_MAX_K           60000u
#define PQF_MAX_TOTAL       (1u << 30)          /* MAX_MESSAGE_SIZE_UPPER_LIMIT */
#define PQF_HDR             20u                 /* STP_PQ_FEC_HEADER_SIZE */
#define PQF_SEG_HDR         29u                 /* STP_PQ_SEGMENT_FEC_HEADER_SIZE */
#define PQF_WHOLE_HDR       3u                  /* kind + L */

#define PQF_MAX_PIECED_SYMBOL 1152u
#define PQF_MAX_PIECES      8u
#define PQF_PIECE_SLOTS     64u
#define PQF_PIECE_MAX_GAP   15u
#define PQF_PIECE_CONT_KIND 0xC0u
#define PQF_PIECE_NONCE_WINDOW 1024u
#define PQF_MAX_PIECE_BYTES (PQF_MIN_SYMBOL + PQF_SEG_HDR - 1)          /* 604 */
#define PQF_PIECE_STATE_BYTES (PQF_PIECE_SLOTS * (PQF_MIN_SYMBOL + 128)) /* 45056 */

bool     pqf_valid_symbol(size_t s);
int      pqf_symbol_code(size_t s);                 /* -1: invalid S */
size_t   pqf_symbol_from_code(uint8_t code);        /* 0: invalid */
size_t   pqf_symbol_for_room(size_t room);
size_t   pqf_block_count(size_t len, size_t s);     /* 0: invalid unit */
/* Bytes of block id of a len-byte unit (K = block_count): S for every id
 * but K - 1, which holds the remainder (repair ids: S). */
size_t   pqf_block_len(size_t len, size_t s, uint32_t id);
bool     pqf_unit_extent(uint64_t total, uint64_t index, uint64_t *off, uint64_t *len);

/* (S, n) for a payload-byte datagram and header; false: none. */
bool     pqf_symbol_for_payload(size_t payload, size_t header, size_t *s, size_t *n);
/* pq_symbol_bytes: S of a len-byte unit, 0 when none or the unit fits one
 * symbol (len <= S: plain fragments). */
size_t   pqf_symbol_bytes(size_t unit_len, size_t payload, size_t header);
/* pq_piece_train: the S-byte symbol's frame goes out as a piece train. */
bool     pqf_piece_train(size_t s, size_t payload, size_t header);
/* pq_pieces_per_symbol */
size_t   pqf_pieces_per_symbol(size_t payload);

bool     pqf_piece_plan(size_t b, size_t first_room, size_t cont_room,
                        size_t *n, size_t *len0);
void     pqf_piece_range(size_t n, size_t len0, size_t b, size_t j,
                         size_t *start, size_t *len);
uint8_t  pqf_first_piece_kind(uint8_t base, size_t n);
int      pqf_continuation_kind(uint64_t gap);       /* -1: gap not in 1..15 */
/* 0: not a piece kind; 1: first (base, n); 2: continuation (gap). */
int      pqf_piece_kind(uint8_t kind, uint8_t *base, size_t *n, uint64_t *gap);

/* Split a complete PQ symbol frame (frame_len bytes, nothing after it) for
 * payload-byte datagrams. Returns n >= 2 pieces, 0 when it fits one
 * datagram or cannot be split. first gets hdr + len0 bytes (kind and L
 * rewritten; caller buffer of at least frame_len), *first_len its length;
 * piece j >= 1 is frame + hdr + start_j, len_j (pqf_piece_range). */
size_t   pqf_split(const uint8_t *frame, size_t frame_len, size_t payload,
                   uint8_t *first, size_t *first_len,
                   size_t *hdr, size_t *b, size_t *len0);

/* ---- receiver: piece assembler (PieceAssembler) ---- */
typedef struct {
    uint64_t nonce;
    uint64_t prev;          /* has_prev: the predecessor's nonce */
    bool has_prev;
    bool first;             /* a first piece: base, n, hdr, b, len0 */
    uint8_t base;
    uint8_t n;
    uint16_t hdr, b, len0;
    uint16_t len;           /* bytes held */
    uint8_t bytes[PQF_MAX_PIECE_BYTES + PQF_SEG_HDR];
} pqf_held;

typedef struct {
    pqf_held slot[PQF_PIECE_SLOTS];
    uint8_t order[PQF_PIECE_SLOTS];     /* held slots, oldest first */
    unsigned count;
    uint64_t newest;
    uint64_t dropped, evicted;
} pqf_asm;

enum { PQF_NOT_PIECE, PQF_HELD, PQF_COMPLETE, PQF_DROPPED };

/* Feed one authenticated datagram payload. On PQF_COMPLETE the reassembled
 * symbol frame ([4 or 6][L][header][B bytes]) is in out (cap at least
 * PQF_SEG_HDR + PQF_MAX_PIECED_SYMBOL), *out_len its length. */
int pqf_asm_push(pqf_asm *m, uint64_t nonce, const uint8_t *p, size_t n,
                 uint8_t *out, size_t *out_len);

#endif
