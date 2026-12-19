/*
 * rx.h -- private structures of the STP receive assembly (WP-STP-RECV):
 * reasm.c (identity table, plain fragments), coded.c (kind 4 units, kind 6
 * units and segmented roots), dup.c (intentional-copy admission).
 *
 * Identity table (3.8.6). One namespace per direction holds plain IDs,
 * coded unit IDs and segmented root IDs. Slots hold LIVE (incomplete)
 * assemblies only and are found by binary search over an index sorted by
 * ID; completion or retirement frees the slot (a free list keeps the other
 * slot pointers stable) and sets the identity's bit in the done map, one
 * bit per identity from the watermark W to W+65535. Below W is stale.
 * W passes a done identity at once, and a gap (neither done nor live) only
 * after max(4*RTT, 2 s) since both a higher identity was seen and the
 * gap's last refused packet, so a refused message that is resent never
 * turns stale. W never passes a live identity. A new identity at or above
 * W+65536 is refused until W advances. When room is needed (table
 * pressure, or a receive-budget refusal of a new unit, root or decoder) the
 * least recently active slot idle for more than max(4*RTT, 2 s) retires
 * (done); silence alone retires a slot only after the 120 s backstop
 * (stp_rx_service; STP v7). As in Rust 87a5023, segmented roots and units
 * are retired like any other slot; a root goes with its open units.
 * A refused identity holds no slot.
 */
#ifndef STP_RX_H
#define STP_RX_H

#include "stp_internal.h"
#include "cx_wirehair.h"
#include "stp_pqfec.h"
#include "wh3.h"

#define RX_PLAIN_MAX  2097152u           /* 3.8.3 plain reassembly bound */
#define RX_IV_MAX     8192u              /* disjoint ranges held per plain message */
#define RX_UNIT_MAX   2097152u           /* 3.8.4 (a) */
#define RX_ROOT_MAX   1073741824u        /* 3.8.5 (c) */
/* From the accepted minimum TU 175: plaintext 153, kind 6 header 37. */
#define RX_W_MIN      116u               /* 153 - 37 */
#define RX_K_MAX      18079u             /* ceil(RX_UNIT_MAX / RX_W_MIN) */
#define RX_SEG_MIN    117u               /* RX_W_MIN + 1 */
#define RX_GRACE_MIN  CX_SEC(2)
#define STP_RX_BACKSTOP CX_SEC(120)     /* v7 idle backstop (3.8.6 outage grace) */
#define RX_DONE_SPAN  65536u             /* done map: identities W..W+65535 */
#define RX_REF_MAX    32u                /* refused gaps timed individually */
#define RX_HW_MAX     8u                 /* rises of the highest seen identity kept */
#define RX_OVER_MAX   4u                 /* epochs of pushed-out refusals */

enum { RX_FREE = 0, RX_PLAIN = 1, RX_ROOT = 2, RX_UNIT = 3 };

typedef struct rx_iv { uint32_t lo, hi; } rx_iv;            /* [lo,hi) */
typedef struct rx_ext { uint32_t off, len; bool done; } rx_ext;

typedef struct rx_slot {
    uint64_t id;
    uint8_t role;
    cx_ns last;                         /* last admitted activity */
    size_t charge;                      /* bytes accounted to rx->used */
    uint8_t *buf;                       /* plain/kind 4/root bytes */
    /* plain */
    uint32_t cap, total, covered;
    bool has_total;
    rx_iv *iv;
    uint32_t niv, ivcap;
    /* unit (kind 4 or 6) */
    uint8_t kind;
    uint32_t M, K;
    uint16_t W;
    uint64_t root_id;
    uint32_t root_total, off;
    uint64_t *srcbits;
    uint32_t nsrc;
    cx_wh_decoder *dec;
    bool pq;                            /* PQ unit: W is S, repairs via dec3 */
    wh3_decoder *dec3;
    /* root: extent ledger sorted by off; covered counts done extents */
    rx_ext *ext;
    uint32_t nex, extcap;
    /* Admission maximum in force when the identity first held data (0 =
     * not yet): later packets of this identity are judged by it, so a
     * runtime change never touches a message already in flight. */
    uint64_t adm;
} rx_slot;

typedef struct rx_ref { uint64_t id; cx_ns t; } rx_ref;     /* refused gap, last refusal; or a rise */
/* Refusals pushed out of ref[] during one epoch (grace/2): the lowest such
 * identity and the latest such time. It applies to gaps >= lo. */
typedef struct rx_over { uint64_t lo; cx_ns start, t; } rx_over;

typedef struct stp_rx {
    rx_slot *slots;
    uint32_t *order;                    /* live slot indices sorted by id */
    uint32_t *freel;                    /* free slot indices (stack) */
    uint32_t count, capacity, nfree;
    uint64_t floor;                     /* watermark W */
    uint64_t *donemap;                  /* RX_DONE_SPAN bits, indexed by id mod span */
    uint64_t seen_max;                  /* highest identity seen at or above W */
    bool seen_any;
    /* Rises of seen_max, by id: a gap g first had a higher identity seen at
     * the time of the first rise above g (later when entries were merged). */
    rx_ref hw[RX_HW_MAX];
    uint32_t nhw;
    /* ref[] keeps the lowest identities refused within the grace, with
     * exact times. When full, the highest is pushed out into the current
     * epoch of over[]; an epoch is never refreshed once the next begins,
     * so each ages out one grace after its last push-out. */
    rx_ref ref[RX_REF_MAX];
    uint32_t nref;
    rx_over over[RX_OVER_MAX];          /* oldest first */
    uint32_t nover;
    cx_ns grace;                        /* max(4*RTT, 2 s) as of the current packet */
    size_t used, limit;                 /* receive memory accounting */
    uint64_t max;                       /* receive ceiling: sizes the budget, bounds cur */
    uint64_t cur;                       /* admission maximum of new identities (runtime) */
    cx_ns last_data;                    /* last data symbol/fragment admitted (progress displays) */
    /* counters for tests */
    uint64_t n_stale, n_refused, n_conflict, n_decoded, n_systematic;
    uint64_t n_room, n_backstop;         /* retired for room / by the 120 s backstop */
    /* pqIK3 piece trains (Rust pq_pieces): the assembler, its one
     * PIECE_STATE_BYTES reservation of the receive budget. */
    pqf_asm *pieces;
    uint8_t *piece_frame;               /* a completed train's frame */
    bool pieces_reserved;
    uint64_t n_piece_complete;
} stp_rx;

rx_slot *rx_find(stp_rx *r, uint64_t id);   /* live slot or NULL */
/* The maximum a packet of identity s (NULL = no live slot) is judged by. */
static inline uint64_t rx_adm(const stp_rx *r, const rx_slot *s) { return s && s->adm ? s->adm : r->cur; }
/* Completed or retired (done map), or below the watermark: stale. */
bool rx_done(const stp_rx *r, uint64_t id);
/* Find or allocate the slot of id. *stale set when id is done or below
 * the watermark (ignore, receipt). NULL and !*stale: refused (recorded). */
rx_slot *rx_admit(stp_assoc *a, uint64_t id, uint8_t role, cx_ns now, bool *stale);
bool rx_charge(stp_rx *r, rx_slot *s, size_t n);
void rx_uncharge(stp_rx *r, rx_slot *s, size_t n);
void rx_clear(stp_rx *r, rx_slot *s);    /* free payload, keep identity and slot */
/* Free the slot of a completed or retired identity and mark it done. The
 * caller detaches payload it hands on first. Other slot pointers stay valid. */
void rx_finish(stp_rx *r, rx_slot *s);
/* Free the slot of an identity whose admission was refused (memory,
 * conflict): not done, its gap time restarts, a resend starts afresh. */
void rx_drop(stp_rx *r, rx_slot *s, cx_ns now);
void rx_refuse(stp_rx *r, uint64_t id, cx_ns now);  /* a refused packet of a slotless identity */
cx_ns rx_grace(const stp_assoc *a);                  /* max(4*RTT, 2 s) */
/* Room is needed on table pressure: retire the least recently
 * active slot (any role) idle for more than rx_grace, other than
 * `keep` (may be NULL). True when one retired. The refused packet is still
 * dropped; the next one finds the room (STP v7, PROTOCOL L754-763). */
bool rx_make_room(stp_assoc *a, const rx_slot *keep, cx_ns now);
/* This association's receive budget refused a new unit, a unit's decoder or
 * a root: retire the least recently active incomplete slot idle for more
 * than rx_grace, other than `keep` -- roots and segmented units included, a
 * unit before an assembly on a tie; a root goes with its open units. True
 * when one retired (Rust 87a5023 stp.rs:7337-7378 retire_idle_for_room). */
bool rx_retire_for_room(stp_assoc *a, const rx_slot *keep, cx_ns now);
/* Close the association locally for an over-limit extent (3.10.2). */
stp_rx_result rx_fatal(stp_assoc *a, const char *what, uint64_t v);

#endif
