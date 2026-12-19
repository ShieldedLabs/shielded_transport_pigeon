/*
 * stp_internal.h -- private structures of the STP transport (spec §3).
 *
 * Owned by WP-STP-CORE. The core (assoc, handshake, packet, epoch, frame,
 * ack, live, roam) implements association lifecycle, the Noise handshake,
 * packet protection, key epochs, replay, frame parsing, ACKs, liveness and
 * roaming. Two seams are left for later packages:
 *
 *   WP-STP-RECV  the stp_rx_* functions below (receive assembly: plain
 *                fragments, coded units, segmented roots). rx_min.c is the
 *                core's minimal implementation (plain fragments only, coded
 *                symbols ignored); RECV replaces that file.
 *   WP-STP-SEND  the stp_tx_* functions below (message queue, packing,
 *                congestion, pacing, PMTU/TU, repair). tx_min.c is the
 *                core's minimal implementation (FIFO, plain whole/fragment
 *                framing, fixed flight window, TU 512); SEND replaces it.
 *
 * The core keeps the per-packet sent history (ack.c) because ACK validation
 * (3.12.2 e), key confirmation (3.7.2), RTT and outage (3.16) all need it;
 * the tx seam is told when each packet it filled is acknowledged or lost.
 */
#ifndef STP_INTERNAL_H
#define STP_INTERNAL_H

#include "cx_stp.h"
#include "cx_crypto.h"
#include "cx_platform.h"
#include "cx_j4t6.h"
#include "cx_pq3.h"
#include "stp_pq.h"
#include <pthread.h>
#include <stdatomic.h>
#include "stp_cc.h"

#define STP_HDR         6
#define STP_KEY_CACHE   4
#define STP_TAG         16
#define STP_OVERHEAD    22               /* header + tag (3.5.2) */
#define STP_ACK_PT      152              /* ACK plaintext (3.12.1) */
#define STP_ACK_UDP     174
#define STP_MIN_DATA_PT (CX_STP_TU_MIN_ACCEPT - STP_OVERHEAD)   /* 153, 3.5.3 */
#define STP_UDP_MAX     9216
#define STP_NONCE_MAX   0x7FFFFFFFFFFFFFFEull
#define STP_ACK_BIT     0x8000000000000000ull
#define STP_LOW_MASK    0x7FFFFFFFull
#define STP_HIST        262144u          /* replay/receipt/canonical window */
#define STP_PAGE        960u             /* ACK bitmap positions */
#define STP_PAGE_SLOTS  276
/* Sent-packet records, by data nonce modulo STP_SENT_RING (Rust
 * PACKETS_WAITING_ACK_CAPACITY, stp.rs:9015-9016): pages of STP_SENT_PG
 * records committed on first use and released once STP_SENT_KEEP nonces
 * behind the lowest pending one (stp_sent_trim). */
#define STP_SENT_RING   262144u          /* power of 2 */
#define STP_SENT_PG     1024u            /* records per page */
#define STP_SENT_PAGES  (STP_SENT_RING / STP_SENT_PG)
#define STP_SENT_KEEP   8192u            /* resolved records kept for late receipts */
#define STP_LEDGER      32               /* outage/generic probe ledger */
#define STP_EPOCH_MAX   0xFFFFFFFFu
#define STP_REKEY_AGE   CX_SEC(600)
#define STP_PREV_KEEP   CX_SEC(10)
#define STP_HS_EXPIRE   CX_SEC(30)
#define STP_RESTART_DL  CX_SEC(30)
#define STP_IDLE_CLOSE  CX_SEC(120)
#define STP_OUTAGE_REDIAL CX_SEC(10)       /* silence before an outage redial (3.17.4) */
#define STP_REDIAL_AFTER_READY CX_SEC(2)   /* only after send_ready: the probe goes first */
#define STP_SRC_PERIOD  CX_SEC(1)
#define STP_NEVER       UINT64_MAX
/* Pacing slots closer than this are spun to, not slept to: a ppoll wake
 * lands ~65 us late at Linux's default 50 us timer slack (~25 us at 1 ns
 * slack on an HPET clocksource), which would cost a 4-packet pacing credit
 * most of each wait at high rates. Only while data waits with cwnd open. */
#define STP_SPIN_NS     50000
#define STP_NETWATCH_POLL_NS 1000000   /* Rust NETWORK_WATCH_POLL_NS */
#define STP_RECEIVE_MAX_DEFAULT 134744220u  /* cfg.receive_max == 0 */
#define STP_SLOTS_DEFAULT 1024u

enum { STP_DATA = 0, STP_ACKS = 1 };    /* nonce spaces */

typedef struct stp_opt { uint64_t v; bool has; } stp_opt;

/* ------------------------------------------------------------ packet.c */

/* Replay-style history of STP_HIST positions (3.6.2, 3.9.2). */
typedef struct stp_hist {
    uint64_t top;                       /* highest committed position */
    bool has;
    uint64_t bits[STP_HIST / 64];
} stp_hist;

/* Counter reconstruction of 3.6.1. anchor: H without the ACK bit, or 0. */
uint64_t stp_reconstruct(const stp_opt *h, uint32_t low31);
/* 0 fresh, 1 duplicate, 2 too old (permanently stale). */
int  stp_hist_check(const stp_hist *h, uint64_t pos);
void stp_hist_commit(stp_hist *h, uint64_t pos);
bool stp_hist_get(const stp_hist *h, uint64_t pos);

/* ------------------------------------------------------------- epoch.c */

typedef struct stp_txkey {
    uint8_t key[32];
    uint32_t e;
    bool used;                          /* any packet sealed with key */
    cx_ns first_use;
    bool has_first_data;
    uint64_t first_data;                /* first data nonce of epoch e */
    bool confirmed;                     /* epoch 0 starts confirmed */
} stp_txkey;

typedef struct stp_rxbounds { stp_opt L, Cmin, F, P; } stp_rxbounds;

typedef struct stp_rxkey {
    uint8_t cur[32], prev[32], next[32];
    bool has_prev;
    cx_ns prev_expiry;
    uint32_t e;
    stp_rxbounds sp[2];
} stp_rxkey;

void stp_txkey_init(stp_txkey *k, const uint8_t key[32]);
/* Before sealing at `now`: rotate when due (3.7.2). CX_E_CLOSED when the
 * epoch counter is exhausted and an update is required. */
cx_err stp_txkey_prepare(stp_txkey *k, cx_ns now);
void stp_txkey_sealed(stp_txkey *k, int space, uint64_t ctr, cx_ns now);
/* A valid ACK's highest positive receipt; next_data = next data nonce. */
void stp_txkey_receipt(stp_txkey *k, uint64_t highest, uint64_t next_data);

void stp_rxkey_init(stp_rxkey *k, const uint8_t key[32]);
void stp_rxkey_expire(stp_rxkey *k, cx_ns now);
/* 3.7.3 candidate keys. pkt = whole UDP payload (len >= 22); pt receives
 * len-22 bytes. Returns 0 on authentication, -1 otherwise. */
int stp_rxkey_open(stp_rxkey *k, int space, uint64_t ctr, uint64_t nonce,
                   bool phase, const uint8_t *pkt, size_t len, uint8_t *pt,
                   cx_ns now);

/* --------------------------------------------------------------- ack.c */

/* Receive side: positive receipt history and ACK scheduling (3.12.4). */
typedef struct stp_ackrx {
    stp_hist rcpt;
    uint64_t page[STP_PAGE_SLOTS];
    uint8_t reps[STP_PAGE_SLOTS];
    uint8_t fresh[STP_PAGE_SLOTS];   /* receipts no ACK has carried yet */
    int npages, head;
    bool has_sample;
    uint64_t sample_seq;
    cx_ns sample_t;
    uint16_t sample_size;
    uint64_t cum_ce;
    cx_ns mean_gap, last_arrival;
    bool any_receipt;
    uint32_t pending;
    cx_ns due;                          /* STP_NEVER = nothing scheduled */
    bool has_gap;                       /* gap_seq: oldest missing, since gap_since */
    uint64_t gap_seq;
    cx_ns gap_since;
    bool has_last_ack;                  /* last_ack: the last ACK send attempt */
    cx_ns last_ack;
} stp_ackrx;

/* Send side: one retained record per committed data nonce (3.13.1). */
enum { STP_ROLE_APP = 1, STP_ROLE_PROBE, STP_ROLE_KEEPALIVE, STP_ROLE_OUTAGE,
       STP_ROLE_UPWARD };                    /* 3.14 upward path-size probe */
enum { STP_S_FREE = 0, STP_S_PENDING, STP_S_ACKED, STP_S_LOST };
typedef struct stp_sent {
    uint64_t nonce;
    cx_ns t;
    uint16_t size;                      /* exact UDP payload bytes */
    uint8_t role, state;
    void *tx_first;                     /* tx seam: first message carried */
    uint32_t tx_n;                      /* messages carried (contiguous) */
} stp_sent;

/* ---------------------------------------------------- association state */

typedef struct stp_link stp_link;
typedef struct stp_assoc stp_assoc;

enum { STP_A_HELLO = 1, STP_A_CONNECTED, STP_A_DEAD };

typedef struct stp_ledger_ent { uint64_t nonce; cx_ns t; bool pending; } stp_ledger_ent;

struct stp_assoc {
    stp_link *link;
    cx_stp *s;
    stp_assoc *znext;                   /* zombie list */
    int state;
    uint32_t gen;

    /* transport binding */
    cx_udp *udp;                        /* NULL with a test pipe or relay */
    bool via_relay;                     /* carried by the J4T6 relay (relay.c) */
    bool relay_wait;                    /* relayed: hello not sent until BOUND */
    uint16_t relay_port;                /* inner UDP port of this association */

    /* handshake (handshake.c) */
    cx_noise_hs hs;
    uint8_t hello[CX_NOISE_HELLO_BYTES];
    uint8_t offer[CX_PQ_OFFER_BYTES];   /* Noise IK uses the first CX_NOISE_OFFER_BYTES */
    cx_ns hs_next;
    int hs_sent;
    cx_ns hs_first;                     /* first ClientHello of this attempt (stp_hs_begin) */
    cx_ns hs_rtt;                       /* H: first ClientHello -> ServerHello (3.16.2); 0 unknown */
    uint16_t local_prefix, peer_prefix;
    uint8_t hash[64];

    /* protection (packet.c, epoch.c) */
    stp_txkey tx;
    stp_rxkey rx;
    uint64_t next_ctr[2];
    stp_hist replay[2];
    stp_hist canon;                     /* 3.9.2 canonical identities */

    /* feedback (ack.c) */
    stp_ackrx ack;
    stp_sent **sent;                    /* STP_SENT_PAGES page pointers */
    uint64_t sent_lo;                   /* lowest data nonce maybe pending */
    uint64_t sent_trim;                 /* pages below this nonce released */
    bool has_rtt;
    cx_ns srtt, rttvar;
    uint64_t ce_seen;
    uint8_t tx_tc;                      /* traffic class of the datagram being sent (0: socket's) */
    uint64_t data_sent;                 /* data-class packets committed */
    uint32_t app_pending;               /* pending STP_ROLE_APP packets */
    uint32_t ack_size_rejects;          /* ACKs rejected by 3.12.2 (e) */
    uint32_t data_pending;              /* pending data packets, any role */

    /* liveness (live.c) */
    bool confirm_due;                   /* 3.4.4 initiator confirmation */
    cx_ns last_progress, last_peer, last_data_send;
    bool outstanding;                   /* unreceipted data since progress */
    cx_ns outstanding_since;
    int idle_stage;
    bool alt_big;                       /* small/current-TU alternator */
    cx_ns probe_next, last_generic;
    bool outage;
    bool outage_told;                   /* last outage state given to the app */
    int outage_step;
    cx_ns outage_next, proof_age;
    cx_ns outage_at;                    /* when the outage began */
    cx_ns redial_at;                    /* earliest outage redial (3.17.4) */
    bool redial_done;                   /* this outage has had its redial */
    bool hs_refused;                    /* last HELLO send refused by the platform */
    cx_ns cand_origin;                  /* a redial attempt: its start (30 s deadline) */
    bool proof_rtt;                     /* proof_age reflects a measured RTT */
    bool xmit_refused;                  /* the last packet's local transmit failed */
    bool outage_refused;                /* the last outage probe never left (send_ready re-attempts) */
    stp_ledger_ent ledger[STP_LEDGER];
    int ledger_n;

    /* seams */
    struct stp_tx *txs;
    uint64_t out_max_pps;                /* RateLimits out_per_connection (0 = none) */
    cc_receive_cap in_cap;              /* RateLimits in_per_connection meter */
    struct stp_rx *rxs;

    /* stats */
    uint64_t bytes_in, bytes_out, lost;
    uint16_t tu_in;
    uint64_t st_acks_in, st_rx, st_rx_ce, st_rx_app_ce, st_rx_cap_ce, st_send_drops;

    /* responder (server.c) */
    uint64_t magic2;                    /* negotiated application protocol */
    bool pq;                            /* pqIK3 connection: PQ FEC frames and pieces (stp_pqfec.h) */
    uint8_t peer_e[32];                 /* ClientHello ephemeral, or BLAKE3(pqIK3 message 1): duplicate detection */
    struct stp_pq_cli *pqc;             /* pqIK3 initiator handshake (pq_client.c), until connected */
    struct stp_pq_cli *pqm;             /* pqIK3 initiator, connected: self-migration (peer keys, attempt) */
    cx_ns pqm_due;                      /* next migration attempt starts */
    cx_ns pqm_deadline;                 /* the attempt in flight is dropped (STP_NEVER: none) */
    cx_ns pqm_start;                    /* its start (H of the new association) */
    bool migrated;                      /* born of a self-migration: the old one ends REPLACED */
    struct stp_pq_srv *pqs;             /* pqIK3 responder flight (server.c), until confirmed */
    bool srv_hs;                        /* responder awaiting the initiator's first packet */
    bool srv_told;                      /* CONNECTED was emitted for this association */
};

struct stp_link {
    cx_stp *s;
    cx_link_id id;
    cx_endpoint ep;
    uint8_t s_sec[32], s_pub[32];       /* pqIK3: s_pub = our identity id, s_sec unused */
    cx_pq_identity *pqid;               /* pqIK3 initiator link: our identity (owned) */
    uint32_t gen;                       /* generation of `a` */
    stp_assoc *a;                       /* current association or NULL */
    cx_ns origin;                       /* logical connect creation (3.4.5) */
    bool restarting;                    /* roaming restart pending (3.17.1) */
    cx_ns restart_deadline;
    stp_assoc *cand;                    /* outage redial attempt beside `a` (3.17.4) */
    bool closed;                        /* freed at the next sweep */
    bool app_full;
    cx_ns progress;                     /* cx_stp_last_progress */
    cx_stp_reason fail_pending;         /* CONNECT_FAILED to emit at poll */
    cx_ns retry_next;                   /* restart without a socket */
    bool src_has;                       /* source of `a`'s route at its start (3.17.1) */
    cx_ip src;
    stp_link *next;

    /* responder peer (server.c); srv == NULL on an initiator link */
    struct stp_srv *srv;
    cx_ip peer_ip;                      /* the initiator's address and port */
    uint16_t peer_port;
    uint16_t peer_prefix;               /* its key prefix (packet header bytes 0-1) */
    uint8_t peer_static[32];
    stp_link *hnext;                    /* address hash chain */
    stp_link *mnext;                    /* marked list */
    stp_link *inext;                    /* id hash chain */
    bool dead;                          /* on the free list */
    bool marked;
    bool spin;                          /* its last service asked to spin (s->spin) */
    uint32_t hidx;                      /* deadline heap index + 1; 0 = not queued */
    uint32_t pidx;                      /* server pool member index + 1; 0 = not one */
    uint64_t pool_acked_prev;           /* its view's acked_bytes at the last pass */
    cx_ns dl;                           /* cached deadline (heap key) */
    cx_ns last_hello_work;              /* last replacement admitted (250 ms gate) */
};

#define STP_LISTEN_SLOTS 64u

/* Receive moderation (rxmod.c, Rust RxModeration); rtt/prev_rtt UINT64_MAX: none */
typedef struct {
    uint64_t epoch_start, count, gap, last_rx, rtt, prev_rtt;
    uint8_t busy;
} stp_rxmod;
void stp_rxmod_init(stp_rxmod *m);
void stp_rxmod_path(stp_rxmod *m, uint64_t min_rtt_ns);
void stp_rxmod_drained(stp_rxmod *m, uint64_t now, uint64_t packets);
uint64_t stp_rxmod_hold_ns(stp_rxmod *m, uint64_t now, uint64_t cap);

struct cx_stp {
    cx_stp_config cfg;
    cx_stp_event_fn fn;
    void *ctx;
    stp_link *links;
    cx_link_id next_id;
    bool use_pipe;
    cx_stp_test_pipe pipe;
    cx_ns src_next;                     /* next periodic path check */
    struct cx_netwatch *nw;             /* OS network-change watcher, NULL = none */
    bool src_period_off;                /* watcher open, no periodic check */
    bool src_period_dflt;               /* cfg.src_period was 0 */
    bool net_pending;                   /* a network event awaits its debounced check */
    cx_ns net_first, net_last;          /* first and last pending event */
    uint64_t src_fail_seen;             /* cx_udp_source_failures at the last check */
    stp_assoc *zombies;                 /* retired, freed at sweep */
    cx_j4t6 *relay;                     /* shared J4T6 relay client (relay.c) */
    uint64_t relay_epoch;               /* its address epoch seen last */
    uint64_t next_handle;
    int depth;                          /* active entry points (sweep at 0) */
    /* Pump progress (Rust stp.rs pump `should_sleep = false`): bumped for
     * every datagram read, handshake served and data/repair packet sent.
     * cx_stp_poll compares it across its pass; `again` = that pass made
     * progress, so the embedder polls again at once (cx_stp_next_deadline 0). */
    uint64_t work;
    /* Rust 2eda6c0: the network watcher is read at most once per
     * STP_NETWATCH_POLL_NS (each read is a syscall; its events settle over
     * far longer) */
    cx_ns next_watch_poll;
    /* Receive moderation: rx_round datagrams read this pass; rx_hold_cap
     * the shortest pacing quantum of the active connections served this
     * pass; rx_hold_until: the wait after this pass ignores the datagram
     * sockets until then (0: no hold; cx_stp_pollfds, cx_stp_next_deadline) */
    stp_rxmod rxm;
    uint64_t rx_round, rx_hold_cap;
    cx_ns rx_hold_until;
    bool again;
    bool spin;      /* a pump pass ends pacing-limited with the next slot
                       within STP_SPIN_NS: also poll again at once */
    uint8_t rbuf[STP_UDP_MAX + 64];
    uint8_t pbuf[STP_UDP_MAX];
    uint8_t obuf[STP_UDP_MAX];
    uint8_t tbuf[STP_UDP_MAX];          /* outgoing plaintext builder */

    uint64_t alpn[CX_PQ_OFFER_IDS];     /* application protocols, preference order (Noise IK: <= 32) */
    uint32_t alpn_n;
    /* Initiator static public keys, derived once per identity (Rust
     * noise::StaticKey per identity, d32ae85); round-robin replacement. */
    struct { bool has; uint8_t sec[32], pub[32]; } keyc[STP_KEY_CACHE];
    uint32_t keyc_next;
    struct stp_srv *srv;                /* responder endpoint (server.c) or NULL */
    /* Receive maximum per side, [0] initiated links, [1] accepted peers:
     * the ceiling and the initial admission maximum of every new
     * association (fresh, restart, replacement). */
    uint64_t rmax[2], rmax_def[2];
    /* App->pump control ring (cx_stp_try_receive_max, cx_stp_try_listen) and
     * its waker. ctl_mu orders admission: ctl_seq counts the records pushed
     * so far, so record i (0-based) is the i-th one the pump pops. */
    struct cx_chan *ctl;
    struct cx_waker *ctl_wk;
    pthread_mutex_t ctl_mu;
    uint64_t ctl_seq;                   /* [ctl_mu] records admitted so far */
    uint64_t ctl_popped;                /* [pump] records popped so far */
    /* Listen table (Rust 07e470c ListenTable, LISTEN_SLOTS = 64). App side
     * [ctl_mu]: the claimed slots and their identities. lstop[slot] is the
     * ctl_seq at the slot's last cx_stp_stop_listen: a Listen record or an
     * installed entry with a smaller sequence number is void. Pump side: the
     * installed entries. */
    struct { bool used, pq; uint8_t sec[32], pub[32]; uint8_t seed[CX_PQ_SEED_BYTES]; } lslot[STP_LISTEN_SLOTS];
    _Atomic uint64_t lstop[STP_LISTEN_SLOTS];
    struct stp_listen { bool has; uint64_t seq; uint16_t prefix; uint8_t sec[32], pub[32];
                        cx_pq_identity *pq; /* pqIK3 identity (pub = its id), owned */ }
        lis[STP_LISTEN_SLOTS];
    /* pqIK3 peer key cache (pq_client.c, PROTOCOL.md §4.3): id -> blob. */
    struct stp_pq_cache *pqcache;

    /* Endpoint counters (cx_stp_counters), written by the pump. */
    struct {
        _Atomic uint64_t sent, received, send_dropped_unknown, send_dropped_oversized,
            send_dropped_invalid_queue, send_head_blocked, network_events, network_checks,
            network_teardowns, hello_queued, hello_duplicates, hello_backlog_full;
    } ctr;
    /* Pump loop stats (cx_stp_network_stats). */
    cx_ns loop_last;
    _Atomic uint64_t loop_iter, loop_gap_max, loop_gap1, loop_gap10, loop_gap100;
    /* Logical send queues (cx_stp_config.send_queues): limits and the copied
     * bytes / messages not yet admitted over every link. */
    uint32_t nq;
    uint64_t q_limit[CX_STP_MAX_QUEUES];
    uint64_t q_global;
    uint32_t q_max_msgs;
    uint64_t q_bytes;
    uint32_t q_msgs;
    /* Rate limits (cx_stp_set_rate_limits); 0 = none. */
    _Atomic uint64_t rl_out_conn, rl_out_total, rl_in_conn, rl_in_total;
    cc_out_total out_total;             /* shared out_total level (stp_rate_pass) */
    cc_out_conn *oconns;
    uint32_t oconns_cap;
    cc_receive_cap in_total;            /* in_total meter */
};

/* The pump's live listen entry of slot i, or NULL (stopped or none). */
static inline const struct stp_listen *stp_listen_live(cx_stp *s, uint32_t i)
{
    const struct stp_listen *e = &s->lis[i];
    if (!e->has || e->seq < atomic_load_explicit(&s->lstop[i], memory_order_seq_cst)) return NULL;
    return e;
}

/* ------------------------------------------------------------ assoc.c */

cx_ns  stp_now(void);
void   stp_emit(cx_stp *s, cx_stp_event *ev);
/* Deliver one complete message (malloc'd, ownership passes). Returns
 * false when the association died during the callback. */
bool   stp_deliver(stp_assoc *a, uint8_t *msg, size_t n);
/* Retire the current association of a link with an event (if `ev_kind`
 * nonzero). Queued messages are released (SENT delivered=false) first. */
void   stp_retire(stp_assoc *a, cx_stp_event_kind ev_kind, cx_stp_reason why);
cx_err stp_assoc_start(stp_link *l, cx_ns now);   /* new handshake */
cx_err stp_assoc_start_cand(stp_link *l, cx_ns now);  /* redial attempt beside l->a */
/* Raw datagram out (socket or pipe). */
cx_err stp_xmit(stp_assoc *a, const uint8_t *p, size_t n);
/* ecn: the datagram's IP ECN bits (3 = CE; 0 when unknown). */
void   stp_input(stp_assoc *a, const uint8_t *p, size_t n, uint8_t ecn, cx_ns now);
void   stp_service(stp_assoc *a, cx_ns now);
cx_ns  stp_assoc_deadline(const stp_assoc *a);
/* The record slot of nonce n, NULL when its page is not committed (peek)
 * or cannot be (make). */
static inline stp_sent *stp_sent_peek(const stp_assoc *a, uint64_t n)
{
    if (!a->sent) return NULL;
    stp_sent *pg = a->sent[(n % STP_SENT_RING) / STP_SENT_PG];
    return pg ? &pg[n % STP_SENT_PG] : NULL;
}
stp_sent *stp_sent_make(stp_assoc *a, uint64_t n);
void stp_sent_free(stp_assoc *a);

static inline bool stp_alive(const stp_assoc *a) {
    return a->state != STP_A_DEAD && !a->link->closed;
}

/* -------------------------------------------------------- handshake.c */

cx_err stp_hs_begin(stp_assoc *a, cx_ns now);
/* 62-byte reply with ff ff ff ff marker: true if consumed. */
bool   stp_hs_reply(stp_assoc *a, const uint8_t *p, size_t n, cx_ns now);
void   stp_hs_service(stp_assoc *a, cx_ns now);
cx_ns  stp_hs_deadline(const stp_assoc *a);
void   stp_hs_connected(stp_assoc *a, cx_ns now);
bool   stp_offer_has(const uint8_t *offer, int slots, uint64_t id);
/* pqIK3 initiator (pq_client.c), called from the stp_hs_* functions. */
cx_err stp_pq_hs_begin(stp_assoc *a, cx_ns now);
void   stp_pq_hs_send(stp_assoc *a, cx_ns now);
cx_ns  stp_pq_hs_deadline(const stp_assoc *a);
bool   stp_pq_reply(stp_assoc *a, const uint8_t *p, size_t n, cx_ns now);
void   stp_pq_cli_free(stp_assoc *a);
void   stp_pq_mig_service(stp_assoc *a, cx_ns now);
void   stp_pq_mig_free(stp_assoc *a);
cx_ns  stp_pq_mig_deadline(const stp_assoc *a);
bool   stp_pq_mig_reply(stp_assoc *a, const uint8_t *p, size_t n, cx_ns now);
stp_assoc *stp_assoc_successor(stp_assoc *old);
const cx_pq_peer *stp_pq_cache_get(cx_stp *s, const uint8_t id[CX_PQ_ID_BYTES]);
void   stp_pq_cache_put(cx_stp *s, const cx_pq_peer *peer);
void   stp_pq_cache_free(cx_stp *s);
/* pqIK3 responder (server.c). */
void   stp_pq_srv_free(stp_assoc *a);
/* Offer blocks (3.2.3) of 1 + 8 * slots bytes: slots = CX_NOISE_OFFER_IDS
 * (32, 257 B) for Noise IK, CX_PQ_OFFER_IDS (64, 513 B) for pqIK3. */
void   stp_offer_build(uint8_t *offer, int slots, const uint64_t *ids, int n);
/* Parse an offer block: count 1..slots, distinct nonzero ids, zero
 * padding. Returns the count, or -1 when malformed. ids holds slots. */
int    stp_offer_parse(const uint8_t *offer, int slots, uint64_t *ids);

/* ----------------------------------------------------------- server.c */

/* Responder hooks. stp_srv_* are no-ops without cx_stp_listen. */
void   stp_srv_confirm(stp_assoc *a, cx_ns now);      /* first authenticated initiator packet */
void   stp_srv_hs_service(stp_assoc *a, cx_ns now);   /* ServerHello retries and expiry */
cx_ns  stp_srv_hs_deadline(const stp_assoc *a);
void   stp_srv_peer_gone(stp_link *l);                /* main association retired */
cx_err stp_srv_xmit(stp_assoc *a, const uint8_t *p, size_t n);
void   stp_srv_mark(stp_link *l);                     /* deadline needs a refresh */
stp_link *stp_srv_find(const cx_stp *s, cx_link_id id);
cx_link_id stp_link_id_new(cx_stp *s);          /* assoc.c: nonzero, not held by any link */
void   stp_srv_poll(cx_stp *s, cx_ns now);
cx_ns  stp_srv_deadline(const cx_stp *s);
size_t stp_srv_pollfds(cx_stp *s, struct pollfd *fds, size_t cap);
void   stp_srv_sweep(cx_stp *s);                      /* free closed peers (depth 0) */
void   stp_srv_close_all(cx_stp *s);                 /* destroy: zombify every peer */
void   stp_srv_destroy(cx_stp *s);                   /* destroy: after the zombie sweep */
void   stp_srv_zombify(stp_assoc *a);                /* bookkeeping before a peer's assoc dies */
void   stp_assoc_free(stp_assoc *a);
void   stp_zombify(stp_assoc *a);
void   stp_srv_send_ready(cx_stp *s, cx_ns now);

/* ----------------------------------------------------------- packet.c */

/* Seal plaintext pt[0..ptlen) in `space`, transmit. Returns the full
 * nonce through *nonce. CX_E_CLOSED: nonce/epoch exhaustion (assoc closed). */
cx_err stp_seal_send(stp_assoc *a, int space, const uint8_t *pt, size_t ptlen,
                     cx_ns now, uint64_t *nonce);
/* Send one data-class packet of exactly `udp_len` UDP bytes: pt[0..used)
 * followed by ff padding. role/tx_first/tx_n go to the sent history. */
cx_err stp_send_data(stp_assoc *a, uint8_t *pt, size_t used, size_t udp_len,
                     int role, void *tx_first, uint32_t tx_n, cx_ns now);

/* ------------------------------------------------------------ frame.c */

#define STP_K_WHOLE  1
#define STP_K_FRAG   2
#define STP_K_FINAL  3
#define STP_K_SYM    4
#define STP_K_FSYM   5
#define STP_K_SEG    6
#define STP_K_PAD    0xff

/* Process an admitted data plaintext (3.8). *withhold set when the
 * packet's receipt must be withheld; *app set when a recognized
 * application frame was seen. Returns false if the association died. */
bool stp_frames(stp_assoc *a, uint64_t nonce, const uint8_t *pt, size_t n,
                cx_ns now, bool *withhold, bool *app);
size_t stp_put_whole(uint8_t *p, size_t cap, const uint8_t *m, size_t n);
size_t stp_put_frag(uint8_t *p, size_t cap, bool final, uint64_t id,
                    uint32_t off, const uint8_t *d, size_t n);

/* -------------------------------------------------------------- ack.c */

void   stp_ack_init(stp_assoc *a);
/* Record a unique admitted data-class packet's receipt and schedule. */
void   stp_ack_record(stp_assoc *a, uint64_t nonce, size_t udp_len, bool ce,
                      cx_ns now);
void   stp_ack_service(stp_assoc *a, cx_ns now);
cx_ns  stp_ack_deadline(const stp_assoc *a);
/* Peer ACK plaintext: validation (3.12.2) and effects. Returns false if
 * the ACK was rejected. */
bool   stp_ack_input(stp_assoc *a, const uint8_t *pt, bool ecn_marked, cx_ns now);
void   stp_sent_record(stp_assoc *a, uint64_t nonce, size_t udp_len, int role,
                       void *tx_first, uint32_t tx_n, cx_ns now);
void   stp_sent_service(stp_assoc *a, cx_ns now);   /* loss timeouts */
cx_ns  stp_sent_deadline(const stp_assoc *a);
cx_ns  stp_loss_timeout(const stp_assoc *a, cx_ns now);
cx_ns  stp_tx_loss_timeout(const stp_assoc *a, cx_ns now);   /* send.c/cc.c; 0: none */
bool   stp_app_outstanding(const stp_assoc *a);

/* ------------------------------------------------------------- live.c */

void   stp_live_connected(stp_assoc *a, cx_ns now);
void   stp_live_data_sent(stp_assoc *a, int role, uint64_t nonce, cx_ns now);
void   stp_live_app_activity(stp_assoc *a, cx_ns now);
void   stp_live_progress(stp_assoc *a, uint64_t nonce, cx_ns now);
void   stp_live_probe_lost(stp_assoc *a, uint64_t nonce);
void   stp_live_send_ready(stp_assoc *a, cx_ns now);
void   stp_live_service(stp_assoc *a, cx_ns now);
cx_ns  stp_live_deadline(const stp_assoc *a);
cx_ns  stp_live_outage_delay(const stp_assoc *a);   /* 3.16.2 outage delay */
bool   stp_live_redial_due(const stp_assoc *a, cx_ns now);

/* -------------------------------------------------------------- dup.c */

/* Intentional adjacent copies (3.9.1). stp_dup_begin reads the first frame
 * byte: for a flagged packet with a fresh canonical identity it reserves
 * (copies) every whole frame before committing the identity; false means
 * the reservation was refused: withhold the receipt, identity stays fresh.
 * stp_dup_take returns the message buffer for the next whole frame (NULL:
 * memory). stp_dup_end frees reservations not taken. */
typedef struct stp_dup {
    bool skip;                          /* wholes of this packet suppressed */
    uint8_t **res;
    size_t nres, next;
    uint8_t *inl[8];
} stp_dup;
uint8_t  stp_frame_base(uint8_t k);     /* strips a recognized flag nibble */
bool     stp_dup_begin(stp_assoc *a, uint64_t nonce, const uint8_t *pt, size_t n, stp_dup *d);
uint8_t *stp_dup_take(stp_dup *d, const uint8_t *body, size_t L);
void     stp_dup_end(stp_dup *d);

/* ------------------------------------------------------------ relay.c */

/* J4T6 policy: true when this link's association goes through the relay
 * (mode always, or auto with no global IPv6 route; global unicast peers only). */
bool   stp_relay_wanted(const cx_stp *s, const stp_link *l);
cx_err stp_relay_open(cx_stp *s, cx_ns now);             /* on demand; shared */
/* Bind a fresh association to the relay (opened on demand) with its own
 * inner port; the handshake starts once the relay is BOUND. */
cx_err stp_relay_attach(stp_assoc *a, cx_ns now);
void   stp_relay_release(stp_assoc *a);                  /* unbinds its inner port */
cx_err stp_relay_send(stp_assoc *a, const uint8_t *p, size_t n);
/* Service the relay, deliver queued datagrams, start waiting handshakes,
 * restart connected associations when the relay address changes. */
void   stp_relay_poll(cx_stp *s, cx_ns now);
void   stp_relay_wait_service(stp_assoc *a, cx_ns now);  /* relay_wait expiry */
cx_ns  stp_relay_deadline(const cx_stp *s);
int    stp_relay_fd(const cx_stp *s);                    /* -1 = none */
void   stp_relay_sweep(cx_stp *s);                       /* close when unused */
uint16_t stp_srv_relay_port(const cx_stp *s);            /* server.c: 0 = native socket */

/* ------------------------------------------------------------- roam.c */

void   stp_roam_service(cx_stp *s, cx_ns now);
void   stp_roam_baseline(stp_link *l);                   /* at association start */
cx_ns  stp_roam_deadline(const cx_stp *s);
void   stp_roam_redial(stp_link *l, cx_ns now);
void   stp_roam_redial_cancel(stp_link *l);
void   stp_roam_redial_refused(stp_link *l);
void   stp_roam_redial_expired(stp_link *l, cx_ns now);
void   stp_roam_redial_won(stp_link *l);
/* STP v7 netwatch path verdict (PROTOCOL / netwatch.rs check_path), pure.
 * local: the association's pinned source; tab/n the address table (tab_ok
 * false: unreadable); route: CX_OK with route_src, CX_E_NOTFOUND unreachable,
 * any other value unknown. */
enum { STP_PATH_INTACT = 0, STP_PATH_GONE, STP_PATH_UNUSABLE, STP_PATH_MOVED, STP_PATH_UNREACHABLE };
int    stp_roam_check_path(const cx_ip *local, const cx_ip *peer, const cx_local_addr *tab,
                           size_t n, bool tab_ok, cx_err route, const cx_ip *route_src);
#define STP_NET_QUIET   CX_SEC(1)          /* v7 debounce: 1 s after the last event */
#define STP_NET_CAP     CX_SEC(3)          /* ... at most 3 s after the first */

/* ================================================== WP-STP-RECV seam ====
 * Receive assembly. All functions run on the net thread inside
 * stp_frames(). Results: */
typedef enum {
    STP_RX_OK = 0,          /* consumed (possibly ignored)                 */
    STP_RX_WITHHOLD,        /* resource refusal: withhold packet receipt  */
    STP_RX_STOP,            /* stop parsing this packet (still receipted) */
    STP_RX_STOP_WITHHOLD,   /* stop parsing and withhold the receipt      */
} stp_rx_result;

/* Parsed kind 4/5/6 metadata (3.8.4-3.8.5). seg fields valid for kind 6. */
typedef struct stp_symbol {
    uint8_t kind;
    uint64_t unit_id;
    uint32_t block_id;
    uint32_t unit_len;
    uint16_t block_bytes;
    uint64_t root_id;                   /* kind 6 */
    uint32_t root_len, unit_off;        /* kind 6 */
    bool pq;                            /* pqIK3 layout: block_bytes is S (stp_pqfec.h) */
    const uint8_t *data;
    size_t len;
} stp_symbol;

cx_err stp_rx_init(stp_assoc *a);
void   stp_rx_free(stp_assoc *a);
stp_rx_result stp_rx_fragment(stp_assoc *a, bool final, uint64_t id,
                              uint32_t off, const uint8_t *p, size_t n,
                              cx_ns now);
stp_rx_result stp_rx_symbol(stp_assoc *a, const stp_symbol *sym, cx_ns now);
void   stp_rx_service(stp_assoc *a, cx_ns now);
cx_ns  stp_rx_deadline(const stp_assoc *a);
void   stp_rx_decode_service(stp_assoc *a);           /* deferred PQ decode, one slice */
bool   stp_rx_decode_pending(const stp_assoc *a);

/* ================================================== WP-STP-SEND seam ====
 * Message queue, packing, congestion, pacing and TU. */
cx_err stp_tx_init(stp_assoc *a);
void   stp_tx_set_pq(stp_assoc *a);                /* pqIK3: a->pq, TU 448 (pmtu.c) */
/* Release everything; queued/in-flight messages get SENT(delivered=false)
 * when `notify`. */
void   stp_tx_free(stp_assoc *a, bool notify);
/* Copy and queue a message. CX_E_AGAIN above the high-water mark. */
cx_err stp_tx_enqueue(stp_assoc *a, uint32_t queue, const uint8_t *m, size_t n, uint64_t handle);
cx_err stp_tx_enqueue_src(stp_assoc *a, uint32_t queue, uint64_t len, const cx_stp_source *src,
                          uint64_t handle);
void   stp_tx_stats(const stp_assoc *a, cx_stp_stats *out);
uint32_t stp_rate_links(cx_stp *s, uint32_t base);                /* assoc.c */
void   stp_tx_cancel(stp_assoc *a, uint64_t handle);
void   stp_rx_progress(const stp_assoc *a, cx_ns since, uint64_t *got, uint64_t *total, uint64_t *key);
cx_ns  stp_rx_last_data(const stp_assoc *a);
bool   stp_tx_progress(const stp_assoc *a, uint64_t handle, uint64_t *acked, uint64_t *len);
/* Send what the window/pacing allows now (application data only). */
void   stp_tx_pump(stp_assoc *a, cx_ns now);
/* A data packet recorded with tx_first/tx_n (any role) resolved: lost
 * once, acknowledged once -- also after it was declared lost (late). */
void   stp_tx_resolved(stp_assoc *a, void *tx_first, uint32_t tx_n,
                       bool acked, cx_ns now);
/* After every accepted peer ACK (receipts and RTT already applied); rtt
 * is this ACK's corrected RTT sample, 0 when it carried none. */
void   stp_tx_ack_done(stp_assoc *a, cx_ns rtt, bool ce, uint64_t sample, uint64_t sample_sent, cx_ns now);
bool   stp_tx_has_work(const stp_assoc *a);         /* unsent bytes */
uint16_t stp_tx_tu(const stp_assoc *a);             /* current TU */
uint32_t stp_tx_msg_packets(const stp_assoc *a, size_t n);  /* DATA packets of an n-byte message */
cx_ns  stp_tx_deadline(const stp_assoc *a);

#endif /* STP_INTERNAL_H */
