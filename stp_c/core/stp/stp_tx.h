/*
 * stp_tx.h -- private to the WP-STP-SEND files (send.c, cc.c, pace.c,
 * pmtu.c). The rest of the core sees only the stp_tx_* seam in
 * stp_internal.h.
 *
 * send.c   message queue, unit layout (whole / plain fragments / kind 6
 *          segmented systematic symbols), packing, per-symbol reliability
 *          (a lost symbol is sent again under a fresh nonce until it is
 *          acknowledged), SENT events.
 * cc.c     rate controller (3.13.2-3.13.3 startup, delivery-rate normal
 *          control), delivery rounds.
 * pace.c   byte credit, maintenance debt, four-packet startup allowance
 *          (3.13.5).
 * pmtu.c   path-size search, generic-probe RTT estimator and downshift
 *          (3.14).
 */
#ifndef STP_TX_H
#define STP_TX_H

#include "stp_internal.h"

#define TX_PLAIN_MAX    2097152u        /* 3.8.3 plain reassembly bound */
#define TX_SRC_LIVE_MAX ((uint32_t)16 << 20) /* streamed: bytes held by live units */
#define TX_SEG_MIN      117u            /* 3.8.5 (b): TX_W_MIN + 1 */
#define TX_W_MIN        116u            /* 3.11 coded width minimum: 175 - 22 - 37 */
#define TX_K_MAX        18079u          /* 3.11 source symbols per unit: ceil(2 MiB / 116) */
#define TX_NET_EXTRA    48              /* 3.13.5 network-byte overhead */
#define TX_RING_MARGIN  64              /* sent-ring slots left to liveness */
#define TX_GEN_LEDGER   256             /* generic probe ledger (3.14) */

/* -------------------------------------------------------------- send.c */

#include "stp_fec.h"
#include "wirehair_internal.h"
#include "stp_pqfec.h"
#include "wh3.h"

/* Rust main 87a5023 UnreliableSendBuffer: one active FEC unit at a time,
 * whole/plain messages sent once (optionally duplicated), FEC units topped
 * up with repair symbols as losses are learned, finished units retained
 * for rescue until the P4 forget cap. */

typedef struct tx_msg tx_msg;

/* Budget root (Rust TargetBudgetRoot): shared by the units of one FEC
 * message; risk frozen at its start. */
typedef struct tx_root {
    fec_admission risk;
    uint64_t draw;
    uint64_t source_symbols;            /* K over every unit so far */
    bool tail_applied;
} tx_root;

enum { TXF_FREE = 0, TXF_ACTIVE, TXF_RETAINED, TXF_GONE };

typedef struct tx_fec {
    uint32_t gen;
    uint8_t state;                      /* TXF_* */
    bool seg;                           /* kind 6 (else kind 4) */
    bool ready;                         /* retained with repairs to send */
    bool settled;                       /* verdict given to the message */
    tx_msg *m;
    uint64_t id;                        /* package id */
    uint32_t off, len;                  /* extent within the message */
    uint32_t bb, k, n, next_id;
    uint8_t *buf;                       /* streamed: the extent's bytes */
    cx_wh_encoder *enc;
    bool enc_failed;
    /* pqIK3 unit (Rust FecSendSlot.pq): bb is S, kind 4/6 PQ headers,
     * repairs by Wirehair V3 (K = 1: the repetition code, no encoder);
     * slice planning while pq_slice (fec_pq_slice_*). */
    bool pq;
    wh3_encoder *enc3;
    bool pq_slice;
    fec_pq_slice sl;
    uint64_t first_seq;
    cx_ns started;                      /* unit start (time-to-first-repair stats) */
    uint32_t lost, finalized, group_lost, base_b, prior_losses, tail_added;
    uint32_t delivered, src_delivered;
    uint8_t *dbits;                     /* delivered ordinals, dcap bits */
    uint32_t dcap;
    uint32_t inflight;                  /* unresolved packet items */
    uint32_t epoch;                     /* layout restarts (TU shrink) */
    uint64_t ready_order;               /* rescue FIFO order */
    uint32_t q;                         /* owning logical send queue */
    int next;                           /* free list */
    /* Startup retention (Rust FecSendSlot.startup, StartupRetain): kept
     * until delivered, charged sr_bytes of its queue's retention quota from
     * its start; detached: kept past rule (b), forgotten at its own cap. */
    bool sr, detached;
    bool win;                           /* holds an id window entry (no symbol acked yet) */
    uint8_t topups;
    uint32_t sr_bytes;
    uint32_t lease;                     /* P4 retention quota charge (bytes), 0 none */
    uint64_t win_ord;                   /* the entry's start ordinal */
    cx_ns last_commit, expires;         /* Rust p4_last_commit_ns, p4_expires_ns */
} tx_fec;

/* One frame of a sent packet. */
enum { TX_I_MSG = 1, TX_I_FEC };
typedef struct tx_item {
    uint8_t type;
    int fec;                            /* TX_I_FEC: slot index */
    uint32_t gen, epoch;
    tx_msg *m;                          /* TX_I_MSG */
    uint32_t first, count;              /* FEC ordinals */
    uint32_t bytes;                     /* TX_I_MSG: message bytes carried */
    uint64_t pid;                       /* TX_I_MSG: retained plain message (tx_plain.pid), 0 none */
    uint32_t ord;                       /* TX_I_MSG: its tag ordinal, 0 a whole frame, i+1 fragment i */
} tx_item;

/* A single-datagram message startup retention keeps (Rust RetainedPlain):
 * resent unchanged, whole, when a datagram of it is lost, until all its
 * fragments are acknowledged. */
typedef struct tx_plain {
    uint64_t pid;                       /* local key, increasing along stp_tx.pl */
    bool dead;                          /* released; its slot goes at the next compaction */
    tx_msg *m;                          /* holds a ref and a pend of m */
    uint32_t q;
    bool sent;                          /* its first send is complete */
    bool queued;                        /* a resend waits */
    uint8_t frags;                      /* fragments of its first send */
    uint8_t resends;
    uint32_t acked;                     /* fragment bitmask */
    uint32_t outstanding;
    uint64_t qorder;                    /* resend FIFO order */
    cx_ns last_commit, expires;
    uint8_t *data;                      /* a copy of the message, resent unchanged */
    uint32_t len;
} tx_plain;

enum { TX_P_APP = 1, TX_P_UPWARD };
#define TX_PKT_INLINE 4                 /* frames tracked inline per packet */

typedef struct tx_pkt {
    uint64_t nonce;
    cx_ns t;
    uint32_t charge;                    /* network bytes (udp + 48) */
    uint16_t size;                      /* udp bytes */
    uint8_t kind;                       /* TX_P_* */
    uint16_t n, cap;                    /* items; cap 0: it unset */
    bool lost;                          /* resolved as lost */
    bool done;                          /* acknowledged */
    bool dup;                           /* half of a duplicate pair */
    bool items_settled;                 /* items already accounted */
    bool items_lost, late_acked;        /* settled as lost; a late receipt counted */
    bool bg;                            /* rand background packet */
    uint64_t partner;                   /* the other copy's nonce */
    /* pqIK3 piece train (Rust piece_trains / piece_conts): the first
     * piece's record holds the train's ledger and the symbol's items,
     * settled once every piece resolved; a continuation names its first. */
    uint8_t pc_n, pc_acked, pc_resolved;
    bool pc_lost, pc_cont;
    uint64_t pc_first;
    tx_item *it;                        /* in[] or heap beyond TX_PKT_INLINE */
    tx_item in[TX_PKT_INLINE];
} tx_pkt;

struct tx_msg {
    tx_msg *prev, *next;
    uint64_t handle;
    uint8_t *data;
    uint32_t len;
    bool streamed;
    cx_stp_source src;
    uint8_t *stage;                     /* streamed: the next extent */
    uint32_t stage_len, stage_n;
    bool src_failed;
    uint32_t admitted;                  /* bytes handed to units / partial */
    bool all_admitted;
    bool seg;                           /* segmented (kind 6) */
    uint64_t root_id;                   /* kind 6 root id */
    uint32_t live_mark;                 /* ids_live: root counted this pass */
    bool partial;                       /* whole/plain partial send */
    uint64_t pl_pid;                    /* startup retention of this single-datagram message (tx_plain), 0 none */
    uint8_t pl_frags;                   /* fragments of its first send */
    uint64_t plain_id;
    uint32_t sent_off;                  /* partial: bytes framed */
    bool framed;                        /* partial: a frame was written (empty message) */
    uint32_t seg_payload;               /* segmented: payload of the last segment start */
    uint32_t refs;                      /* structural: live slots + unresolved items */
    uint32_t pend;                      /* unsettled units + unresolved items */
    bool cancelled;
    bool failed;                        /* some part undelivered */
    uint32_t acked;                     /* progress bytes */
    uint32_t live_bytes;                /* streamed bytes held by live units */
    bool finished;                      /* SENT emitted */
    uint32_t queue;                     /* logical send queue */
    bool qcounted;                      /* held in the queue limits (q_release) */
    uint32_t qheld;                     /* copied bytes counted there */
    tx_msg *wprev, *wnext;              /* the queue's waiting list (not started) */
    bool waiting;
};

/* ---------------------------------------------------------------- cc.c */

/* Glue between the association and Rust's congestion controller (the
 * cc_*.c port of src/congestion.rs and stp.rs's connection CC fields):
 * Rust's send tick (rate, allowed flight, pacing grant), its ACK
 * processing and its loss walk, driven from send.c and ack.c. */
#include "stp_cc.h"

typedef struct tx_cc {
    cc_state s;
    /* RateLimits seam: a pool window (pool.c) or the server pump sets the
     * outbound limit for this association; UINT64_MAX = none. */
    uint64_t max_pps;
    uint64_t rate;                      /* upps in force this pass */
    uint64_t allowed;                   /* allowed flight, packets */
    uint64_t allowance;                 /* paced packets granted this pass */
    char mode;
    uint64_t target_min_rtt;
    /* outage */
    bool outage;
    cx_ns outage_since;
    uint64_t pre_anchor, resume_rate;
    bool pre_startup_done;
    /* one ACK's accumulation */
    uint64_t a_new, a_new_lat, a_sh, a_sh_lat, a_bytes, a_lat;
    uint64_t a_old_sent, a_old_seq;   /* oldest newly acked data packet (0: none) */
    bool a_progress;
    uint64_t rtt_acc, rtt_count;
    /* control sends (ACKs, probes) seen from the association counters */
    uint64_t seen_bytes_out, seen_data_sent, own_bytes, own_pkts;
    /* pool-window view counters (Rust stats.packets_sent/acked/lost, bytes_sent) */
    uint64_t pw_sent_pkts, pw_sent_bytes, pw_acked_pkts, pw_lost_pkts;
    /* V7-6 pool seam: set by a multi-association pump before stp_tx_pump
     * (tx_cc_pool_pass), cleared by default. gate == NULL: not gated. */
    cc_pool_gate *gate;
    bool has_floor;
    uint64_t floor_pps;                 /* pw_floor_pps while gated */
    bool took, refused, data_refused;   /* this pass (Rust gate_took/...) */
    /* pump-wide outgoing total (server; NULL: no cap) and this tick's
     * out_held / out_want for out_hold_set (Rust stp.rs ~11221) */
    const cc_out_total *out_total;
    bool out_held;
    uint64_t out_want;
} tx_cc;

void     tx_cc_init(stp_assoc *a, cx_ns now);
void     tx_cc_tick(stp_assoc *a, cx_ns now);           /* rate, flight, grant */
bool     tx_cc_may_send(stp_assoc *a);
void     tx_cc_sent(stp_assoc *a, const tx_pkt *p, cx_ns now);
void     tx_cc_pass_end(stp_assoc *a, bool has_data, cx_ns now);
cx_ns    tx_cc_when(const stp_assoc *a, cx_ns now);
void     tx_cc_on_ack(stp_assoc *a, const tx_pkt *p, bool was_lost, cx_ns now);
void     tx_cc_on_loss(stp_assoc *a, const tx_pkt *p, cx_ns now);
void     tx_cc_ack_done(stp_assoc *a, cx_ns rtt, bool ce, uint64_t sample, uint64_t sample_sent, cx_ns now);
void     tx_cc_outage(stp_assoc *a, bool outage, cx_ns now);
void     tx_cc_tu_change(stp_assoc *a, uint16_t old_tu, uint16_t new_tu, cx_ns now);
uint64_t tx_cc_rate_upps(const stp_assoc *a);
/* V7-6 pool seam (pool_window.h). A pump over several associations:
 *   per pass: fill one pw_view per association with stp_tx_pool_view,
 *   pw_pass -> budget; set gate->has_budget/budget; cc_gate_pass_start;
 *   then for each association tx_cc_pool_pass(a, gate, floor) before
 *   stp_tx_pump; on the pooled->lone edge call tx_cc_pool_handoff on the
 *   survivor with pw_handoff_pps. A lone association passes gate=NULL. */
struct pw_view;
void     stp_tx_pool_view(const stp_assoc *a, uint64_t key, struct pw_view *v);
void     tx_cc_pool_pass(stp_assoc *a, cc_pool_gate *gate, bool has_floor, uint64_t floor_pps);
void     tx_cc_pool_handoff(stp_assoc *a, uint64_t e_pps, cx_ns now);
/* RateLimits out_per_connection for this association (0 = none). */
void     tx_cc_set_max_pps(stp_assoc *a, uint64_t max_pps);
bool     tx_cc_data_active(const stp_assoc *a);
bool     stp_tx_has_data(const stp_assoc *a);       /* unsent data waiting */
bool     stp_tx_active(const stp_assoc *a);         /* Rust needs_active_retry */
double   tx_cc_rate(const stp_assoc *a);                 /* network bytes/s */

typedef struct tx_pace {
    cx_ns last;                         /* last pass */
} tx_pace;

/* -------------------------------------------------------------- pmtu.c */

typedef struct tx_gen {
    uint64_t nonce;
    cx_ns t;
    uint16_t size;
    uint8_t st;                         /* 0 pending, 1 acked, 2 lost, 3 gone */
} tx_gen;

typedef struct tx_pmtu {
    uint16_t tu, ceiling;
    bool cand_out;                      /* one upward candidate outstanding */
    uint64_t cand_nonce;
    uint16_t cand_size;
    cx_ns last_up;                      /* last upward send */
    uint16_t upper;                     /* failed upper bound, 0 none */
    cx_ns upper_until;
    uint32_t fails, bfails;
    cx_ns bcheck_at;                    /* settled boundary recheck */
    cx_ns hold_until;                   /* post-shrink hold at/above upper */
    uint16_t hold_at;
    bool init_done;                     /* 1204 tried */
    bool prompt;                        /* 1204 succeeded: 1452 promptly */
    uint8_t retry;                      /* first 1204 trial's one resend, TX_RETRY_* */
    uint8_t guard;                      /* startup geometry guard, TX_GUARD_* */
    /* generic probe RTT (3.14) */
    bool g_has;
    cx_ns g_s, g_v;
    tx_gen gl[TX_GEN_LEDGER];
    uint32_t gl_head, gl_n;
    uint64_t scan;                      /* next nonce to scan for probes */
    cx_ns big_progress;                 /* last larger DATA / exact-TU probe receipt */
    uint32_t shrinks;
} tx_pmtu;

void     tx_pmtu_init(stp_assoc *a);
#define  STP_PQ_HANDSHAKE_TU 448
uint16_t tx_pmtu_ceiling(const stp_assoc *a);
cx_ns    tx_pmtu_bound(const stp_assoc *a);           /* B */
void     tx_pmtu_service(stp_assoc *a, cx_ns now);     /* maybe send upward */
/* The one-shot startup geometry guard (Rust GeometryGuard): active from the
 * connection until the 1204 trial fails or is moot, or, after its success,
 * until the prompt 1452 trial resolves or is not due at once. */
enum { TX_GUARD_FIRST, TX_GUARD_PROMPT, TX_GUARD_SECOND, TX_GUARD_DONE };
/* The first 1204 trial's one prompt resend (Rust Startup Issued -> Retry ->
 * RetryIssued): FIRST while that first trial is out, PENDING after its loss
 * (no failed-size bound, no failure counted; due at once), ISSUED while the
 * resend is out. Candidate and Prompt are pm.init_done / pm.prompt. */
enum { TX_RETRY_NONE, TX_RETRY_FIRST, TX_RETRY_PENDING, TX_RETRY_ISSUED };
void     tx_pmtu_startup_cancel(stp_assoc *a);        /* Rust startup_cancel */
bool     tx_pmtu_assessment_unresolved(const stp_assoc *a);
void     tx_pmtu_guard_refresh(stp_assoc *a, cx_ns now);
bool     tx_pmtu_guard(const stp_assoc *a);
cx_ns    tx_pmtu_deadline(const stp_assoc *a);
void     tx_pmtu_resolved(stp_assoc *a, const tx_pkt *p, bool acked, cx_ns now);
void     tx_pmtu_data_acked(stp_assoc *a, const tx_pkt *p, cx_ns now);
void     tx_pmtu_ack_done(stp_assoc *a, cx_ns now);
/* send.c: the TU changed; lay out units again where they no longer fit */
void     tx_tu_changed(stp_assoc *a, uint16_t old_tu, cx_ns now);
/* send.c: per-nonce record of an upward probe (fill after sending) */
void     tx_note_upward(stp_assoc *a, uint64_t nonce, uint16_t size, cx_ns now);
void    *tx_ring_slot(stp_assoc *a, uint64_t nonce);
/* tx records share the sent records' paging (stp_internal.h STP_SENT_*):
 * tx_peek is NULL for an uncommitted page, tx_make commits it (NULL when
 * out of memory), tx_ring_trim releases the pages wholly below lo. */
tx_pkt  *tx_make(stp_assoc *a, uint64_t n);
void     tx_ring_trim(stp_assoc *a, uint64_t from, uint64_t lo);
/* network bytes of one full packet (3.13.5) */
static inline double tx_slot(const stp_assoc *a) { return (double)stp_tx_tu(a) + TX_NET_EXTRA; }

/* ------------------------------------------------------- the whole tx */

/* One logical send queue (Rust SendQueues: each queue is a whole
 * UnreliableSendBuffer): its own message being framed, active / suspended /
 * rescued unit, retained units, budget root, P4 state and segment prefetch.
 * The queues share the FEC slots (tx_fec.q names the owner), package ids,
 * the risk state, the packet ring and the controller; the packet filler
 * picks a queue for every frame (byte-fair, Rust fill_packet_with_dup). */
typedef struct tx_sq {
    tx_msg *whead[2], *wtail[2];        /* waiting messages: [0] copied, [1] streamed */
    tx_msg *cur;                        /* message being framed */
    int active;                         /* active FEC slot, -1 none */
    int suspended;                      /* slot paused for a rescue, -1 */
    int rescue;                         /* retained slot being rescued, -1 */
    uint32_t nretained, rescue_ready;
    bool have_root;
    uint64_t root_seq;
    tx_root root;
    /* P4 (Rust p4_*) */
    bool p4_open, p4_sealed, p4_closing, p4_tail_done;
    cx_ns p4_expires, p4_last_commit;
    /* V7-2 next segment's encoder, built ahead (Rust prefetch_next_segment) */
    cx_wh_encoder *pf_enc;
    const tx_msg *pf_m;
    uint32_t pf_off, pf_len, pf_bb;
    /* scheduler (Rust scheduled_bytes / queue_active) */
    uint64_t sched;
    bool on;
    /* retention quota (Rust RetentionQuota): P4 retained units and startup
     * retention share 64 MiB and 4096 units split over the queues */
    uint64_t rq_bytes;
    uint32_t rq_slots;
    /* startup retention (Rust startup_pending / startup_block) */
    uint32_t sr_pending;                /* lease taken at admission, bytes; 0 none */
    bool sr_has_pending;
    bool blk_on, blk_window, blk_id;    /* a start waits for room */
    bool pq_held;                       /* head held by the PQ startup geometry hold */
    uint32_t blk_bytes;
    uint32_t nplain_resend;             /* retained plain messages with a resend queued */
    cx_ns sweep_at, wake_at;            /* Rust startup_sweep_ns, startup_wake_ns */
    /* diagnostics (Rust StartupRetainInfo, per queue) */
    bool sr_stalled;
    uint64_t sr_fec_units, sr_plain, sr_topups, sr_resends, sr_released, sr_unretained;
    /* Queue TU (PROTOCOL.md "Queue TU"; Rust SendQueue.queue_payload_len):
     * the TU its application-data datagrams are padded to, 0 = not yet set */
    uint16_t qtu;
} tx_sq;

struct stp_tx {
    tx_msg *head, *tail;                /* unfinished messages, FIFO */
    size_t queued;                      /* copied bytes not yet admitted */
    /* logical send queues (cx_stp_config.send_queues): copied bytes not yet
     * admitted per queue, and the per-queue senders */
    uint64_t qbytes[CX_STP_MAX_QUEUES];
    tx_sq *sq;
    uint32_t nq;
    uint32_t live_epoch;                /* ids_live pass counter */
    uint64_t qclock;                    /* Rust service_clock */
    uint32_t qnext;                     /* Rust next_queue */
    uint32_t nwait;                     /* messages on the waiting lists */
    uint32_t exp_q;                     /* exposure snapshot: queues with unsent data */
    uint32_t qmsgs;                     /* messages not yet admitted */
    uint64_t next_id;                   /* package ids */
    uint64_t ready_seq;
    tx_fec *f;
    int fcap, ffree;
    cx_ns p4_hold, p4_resume;
    cx_ns p4_now;                       /* the latest pump or send time (Rust p4_now_ns) */
    bool was_outage;
    /* startup retention (Rust SendQueues startup_*, IdWindow) */
    bool sr_enabled, sr_over, sr_timed_out, sr_retain;
    uint64_t rq_byte_limit;             /* each queue's retention quota */
    uint32_t rq_slot_limit;
    cx_ns sr_stall_ns, sr_stall_mark;
    uint64_t sr_peak;
    uint64_t win_started;               /* identities put on the wire */
    bool win_lifted;
    uint32_t win_unseen;                /* retained units holding an entry */
    tx_plain *pl;                       /* retained plain messages, pid increasing */
    uint32_t npl, plcap, pl_live;
    uint64_t pl_next, pl_qorder;
    /* target duplication */
    bool dup_pending;
    uint8_t dup_buf[CX_STP_TU_MAX];
    size_t dup_len;
    uint64_t dup_of;
    fec_risk risk;
    fec_adaptive ad;
    bool stuck;
    /* V7-2 early encode: this tick's encode slice ends at enc_deadline
     * (Rust FEC_ENCODE_SLICE_NS); tx_sq.pf_* is the next segment's encoder,
     * built ahead (Rust prefetch_next_segment) and taken over by
     * start_segment when its geometry matches. */
    cx_ns enc_deadline;
    uint64_t st_pf_hits;
    tx_pkt **ring;                      /* STP_SENT_PAGES pages, by nonce */
    tx_cc cc;
    tx_pace pc;
    tx_pmtu pm;
    bool in_pump;
    uint64_t st_pkts, st_repairs, st_lost, st_restarts, st_forgot, st_dups;
    /* pqIK3: the piece train in flight (Rust SendQueues::train): the whole
     * symbol frame, piece `next` goes in the next datagram */
    struct {
        bool on;
        uint8_t n, next;
        uint16_t hdr, b, len0;
        uint16_t tu;            /* every piece's datagram: the first's TU */
        uint64_t first, prev;
        uint8_t frame[PQF_SEG_HDR + PQF_MAX_PIECED_SYMBOL];
    } train;
    uint64_t st_piece_trains, st_piece_trains_abandoned;
    uint64_t st_qtu_below;      /* data datagrams below the current TU (Rust queue_tu_below_current_datagrams) */
    uint64_t st_ttfr_n, st_ttfr_sum, st_ttfr_max;   /* unit start -> its first repair, ns */
};

static inline tx_pkt *tx_peek(const struct stp_tx *t, uint64_t n)
{
    tx_pkt *pg = t->ring[(n % STP_SENT_RING) / STP_SENT_PG];
    return pg ? &pg[n % STP_SENT_PG] : NULL;
}

#endif /* STP_TX_H */
