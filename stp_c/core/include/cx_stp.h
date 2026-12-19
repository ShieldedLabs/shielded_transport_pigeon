/* cx_stp.h — STP transport, initiator side (spec ch. 3, L1264-L3642).
 * Package: WP-STP-CORE (handshake, packets, epochs, frames, ACK, liveness,
 * roaming), WP-STP-RECV (fragments, coded units with cx_wirehair, dup
 * flags), WP-STP-SEND (sender, pacing, path size). All [net].
 *
 * Uses cx_crypto.h (PACKAGE ALREADY IN PROGRESS: cx_noise_ik_initiator_*,
 * cx_aead_seal/open, cx_x25519, cx_blake2b_512, cx_random, cx_wipe) and
 * cx_platform.h sockets, cx_j4t6.h relay.
 *
 * Model: one cx_stp per process, owned by the net thread. It holds any number
 * of links. A "link" is the client's handle for (local key pair, server
 * endpoint): it survives roaming — when the local source address changes the
 * old association is retired (DISCONNECTED reason NETWORK_CHANGED) and a fresh
 * handshake is started automatically to the same peer (L3255-L3286); success
 * yields CONNECTED again with generation+1. The session layer above resumes
 * on that. Every event carries the generation; sends name the generation they
 * were made for and are refused (CX_E_CLOSED) on a different one
 * (L3410-L3414).
 *
 * Sender and receiver follow the Rust reference (stp_rust) and PROTOCOL.md:
 * coded units with risk-planned repair, the Rust congestion controller and
 * pacing, TU discovery, outage and migration. stp_c/PARITY.md records the
 * parity state and the deliberate differences.
 */
#ifndef CX_STP_H
#define CX_STP_H

#include "cx_base.h"
#include "cx_addr.h"
#include "cx_platform.h"

struct pollfd;   /* <poll.h>; only pointers are used here */

/* Handshakes: Noise IK (magic1 0xA91AACA6F0F9) and pqIK3 only. There is no
 * plaintext mode: the former developer plaintext selector 0x1F34A6AE39AB is
 * reserved, and a ClientHello carrying it is dropped silently (no state, no
 * response) like any unknown selector. */
#define CX_STP_MAGIC2_CURSUS 0xD6647F915C394A7Cull
/* Minimum TU: the ACK datagram (174) + 1. The smallest data datagram
 * accepted, and the sender's start TU, downshift floor and small generic
 * probe (stage 2 of the 175 minimum TU). */
#define CX_STP_TU_MIN_ACCEPT 175
#define CX_STP_TU_MIN_SEND 175
#define CX_STP_TU_MAX 9216
#define CX_STP_CLIENTHELLO_LEN 359
#define CX_STP_SERVERHELLO_LEN 62
#define CX_STP_HANDSHAKE_HASH_LEN 64

typedef struct cx_stp cx_stp;
typedef uint32_t cx_link_id;                 /* 0 = none */

typedef enum cx_stp_reason {
    CX_STP_R_NONE = 0,
    CX_STP_R_LOCAL_CLOSE = 1,      /* cx_stp_close */
    CX_STP_R_TIMEOUT = 2,          /* 120 s without progress (L3237) */
    CX_STP_R_NETWORK_CHANGED = 3,  /* source address changed; a reconnect follows (resumable) */
    CX_STP_R_REPLACED = 4,         /* peer restarted the association with our key (resumable, L4171) */
    CX_STP_R_PROTOCOL = 5,         /* local fatal: over-limit extent, nonce exhaustion */
    CX_STP_R_HANDSHAKE_TIMEOUT = 6,/* no ServerHello within 30 s (ConnectFailed) */
    CX_STP_R_NO_ROUTE = 7,         /* no socket/route and no relay (ConnectFailed) */
    CX_STP_R_RELAY_FAILED = 8,     /* J4T6 relay unusable, or no BOUND within 30 s (ConnectFailed) */
    CX_STP_R_RECONNECT_FAILED = 9, /* roaming restart missed its 30 s deadline */
    CX_STP_R_INVALID_ADDRESS = 10, /* the server key is our own public key (self-connect; ConnectFailed) */
    CX_STP_R_KEY_FETCH_FAILED = 11,/* pqIK3: the responder's key blob could not be fetched or verified (ConnectFailed) */
} cx_stp_reason;

/* A reason is "resumable" for the session layer iff NETWORK_CHANGED or
 * REPLACED and a CONNECTED for the same link follows. */

typedef enum cx_stp_event_kind {
    CX_STP_EV_CONNECTED = 1,
    CX_STP_EV_MESSAGE = 2,
    CX_STP_EV_DISCONNECTED = 3,
    CX_STP_EV_CONNECT_FAILED = 4,
    CX_STP_EV_SENT = 5,            /* a message handed to cx_stp_send left the transport's custody:
                                      all its bytes were sent and acknowledged, or were dropped
                                      because the generation ended. Lets the session layer apply
                                      "do not retransmit while transport still holds a copy" (L4025). */
    CX_STP_EV_OUTAGE = 6,          /* 3.16.2: no progress for 2 s with data outstanding; the
                                      association waits for the path and sends no data */
    CX_STP_EV_RECOVERED = 7,       /* the outage is over (a probe was acknowledged) */
    CX_STP_EV_RECEIVE_MAX = 8,     /* completion of cx_stp_try_receive_max: token, rmax_status */
} cx_stp_event_kind;

/* Outcome of a cx_stp_try_receive_max control (Brevis completion reasons). */
typedef enum cx_stp_rmax_status {
    CX_STP_RMAX_APPLIED = 0,       /* the association now admits new messages up to receive_max */
    CX_STP_RMAX_UNKNOWN = 1,       /* no connected association on the link */
    CX_STP_RMAX_STALE = 2,         /* the link's association is not the one named (restarted,
                                      reconnected or replaced since); nothing changed */
    CX_STP_RMAX_INVALID = 3,       /* bytes is 0 or above the ceiling (receive_max) */
} cx_stp_rmax_status;

typedef struct cx_stp_event {
    cx_stp_event_kind kind;
    cx_link_id link;
    uint32_t generation;           /* increments on every new association of the link */
    cx_stp_reason reason;          /* DISCONNECTED / CONNECT_FAILED */
    uint8_t handshake_hash[64];    /* CONNECTED: the final Noise h (L1556) */
    uint8_t *msg;                  /* MESSAGE: owned by the receiver of the event (free()) */
    size_t msg_len;
    uint64_t send_handle;          /* SENT: the handle cx_stp_send returned */
    bool delivered;                /* SENT: true = acknowledged, false = dropped */
    uint64_t magic2;               /* CONNECTED: the negotiated application protocol */
    uint64_t token;                /* RECEIVE_MAX: the caller's token */
    cx_stp_rmax_status rmax_status;/* RECEIVE_MAX */
    size_t receive_max;            /* RECEIVE_MAX, APPLIED: the new admission maximum */
} cx_stp_event;

/* Called synchronously on the net thread from inside cx_stp_poll; the
 * callee may call cx_stp_send / cx_stp_close but not cx_stp_destroy. */
typedef void (*cx_stp_event_fn)(void *ctx, cx_stp_event *ev);

typedef struct cx_stp_config {
    /* Receive limits, per association (Brevis context maximum /
     * receive_maximum). receive_max is the ceiling: it sizes the receive
     * budget and bounds every runtime change. receive_max_default is the
     * admission maximum each new association (fresh connect, roaming restart,
     * reconnect, server replacement) starts with; 0 = receive_max, larger
     * than receive_max = CX_E_ARG. A message above an association's current
     * maximum is refused: a single-packet one is withheld (not acknowledged,
     * the parse stops), a fragmented or coded one closes the association
     * (as Rust main and Brevis do). See cx_stp_try_receive_max. */
    size_t receive_max;            /* bytes; ≥ announced HELLO receive_max (cx_session) and ≥ 1,052,261 */
    uint32_t receiver_slots;       /* identity slots per direction, default 1024 (L2152) */
    uint16_t tu_ceiling;           /* local ceiling ≤ 9216; 0 = 9216 */
    /* J4T6 relay (cx_j4t6.h) for peers with a global IPv6 address
     * (2000::/3; never loopback, ULA, link-local or IPv4 peers): 0 off,
     * 1 auto (default: when cx_route_source finds no route to the peer or
     * only a non-global source), 2 always. Over the relay the TU ceiling is
     * 1232. j4t6 NULL = the published relays, a fresh token per relay open;
     * pass a config for an own relay list, a pinned relay or a persistent
     * token (the config is copied when the relay opens). */
    int j4t6_mode;
    const struct cx_j4t6_config *j4t6;
    cx_ns src_period;              /* source-address poll (3.17); 0 = default (1 s on
                                    * Android/iOS; see netwatch below). A platform that
                                    * calls cx_stp_network_changed may poll less often. */
    int netwatch;                  /* OS network-change watcher (cx_netwatch.h): 0 = auto
                                    * (Linux, macOS, Windows: on; Android, iOS: none, the
                                    * app shell calls cx_stp_network_changed), <0 = off.
                                    * With a watcher and src_period 0 there is no periodic
                                    * check (Rust parity); without one on a desktop OS the
                                    * default poll is 5 s (Rust NETWORK_FALLBACK). */
    /* Application protocols (magic2, 3.2.3): 1..64 distinct nonzero ids in
     * preference order, copied at cx_stp_new (more = CX_E_ARG). The initiator
     * offers them in this order: pqIK3 (cx_stp_connect_pq) up to 64, Noise IK
     * at most 32 -- cx_stp_connect with more than 32 fails with CX_E_ARG
     * (never truncated); a responder (cx_stp_server.h) picks the first id the
     * client offers that is in this list. NULL/0 = { CX_STP_MAGIC2_CURSUS }. */
    const uint64_t *alpn;
    uint32_t alpn_n;
    size_t receive_max_default;    /* see receive_max; 0 = receive_max */
    /* Logical send queues per link (Rust SendQueueConfig). A message is sent
     * on queue 0..send_queues-1 (cx_stp_send_q); queues are not on the wire
     * and share one message-id space. As in Rust, each queue is a separate
     * sender (its own message in progress, FEC unit, rescue repairs and
     * retained units) and the queues are interleaved frame by frame: every
     * frame goes to the queue that has been sent the fewest bytes, ties
     * round-robin, so a small message on one queue waits at most a packet or
     * so behind a large one on another. A queue idle for a while does not
     * bank credit. Within a queue copied messages go before streamed ones,
     * each FIFO. 0 = 1, at most CX_STP_MAX_QUEUES. */
    uint32_t send_queues;
    /* High-water mark of one queue of one link: copied bytes not yet admitted
     * to the sender (streamed bytes do not count). cx_stp_send_q refuses with
     * CX_E_AGAIN while the queue holds more. 0 = 4 MiB. queue_bytes[i]
     * (queue_bytes_n entries, a 0 entry = the default) overrides queue i. */
    uint64_t queue_bytes_default;
    const uint64_t *queue_bytes;
    uint32_t queue_bytes_n;
    /* The same over every queue of every link of this cx_stp; 0 = the larger
     * of 64 MiB and four times the largest queue limit. */
    uint64_t send_global_bytes;
    /* Messages queued but not yet admitted (copied and streamed), over every
     * link; at the limit sends are refused with CX_E_AGAIN. 0 = 65536. */
    uint32_t max_queued_messages;
    /* Initial packet-rate limits (see cx_stp_set_rate_limits); all 0 = none. */
    struct cx_stp_rate_limits {
        uint64_t out_per_connection;   /* data packets/s each association may send */
        uint64_t out_total;            /* data packets/s over every association */
        uint64_t in_per_connection;    /* data packets/s each association receives
                                        * before marking them CE */
        uint64_t in_total;             /* the same over every association */
    } rate_limits;
    /* pqIK3 hourly self-migration (PROTOCOL.md "Hourly self-migration"):
     * this long after a pqIK3 association this endpoint initiated was
     * established (or the last attempt started), it handshakes afresh to the
     * same peer from the same socket; on success both sides see
     * DISCONNECTED(REPLACED) for the old generation, then CONNECTED with a new
     * generation and handshake hash on the same link. A failed attempt is
     * silent. 0 = 3600000 ms; timeout 0 = 30000 ms (Rust PqOptions). */
    uint32_t pq_migrate_ms;
    uint32_t pq_migrate_timeout_ms;
} cx_stp_config;

#define CX_STP_MAX_QUEUES 64u
typedef struct cx_stp_rate_limits cx_stp_rate_limits;

cx_err cx_stp_new(const cx_stp_config *cfg, cx_stp_event_fn fn, void *ctx, cx_stp **out);
void   cx_stp_destroy(cx_stp *s);                   /* closes all links silently */

/* Starts a link: handshake to ep from the local identity from_secret (the
 * X25519 static secret, 32 bytes, copied; the link wipes it on close). The
 * identity is required (NULL is a programmer error: asserted); cx_stp_new
 * takes none, each link names its own. Every later association of the link
 * (NETWORK_CHANGED restart, REPLACED) reuses this identity. A server key
 * equal to the identity's public key is refused: CONNECT_FAILED with
 * INVALID_ADDRESS, nothing sent. Returns at once; the result comes as
 * CONNECTED or CONNECT_FAILED. The ClientHello is built once and resent
 * byte-identical (≈10 ms, then > 2.5 s apart; expiry 30 s, L1691).
 * from_secret need not be a listening identity. */
cx_err cx_stp_connect(cx_stp *s, const cx_endpoint *ep, const uint8_t from_secret[32], cx_link_id *out);

/* [any thread] Listening identities (Rust 07e470c LockfreeEndpoint::
 * try_listen / stop_listen). cx_stp_new takes no identity; the responder
 * socket (cx_stp_listen, cx_stp_server.h) answers new incoming handshakes
 * only for identities admitted here. Several identities may listen at once
 * (at most 64).
 *
 * cx_stp_try_listen asks the pump, through the app->pump control ring, to
 * accept new incoming handshakes addressed to the identity whose X25519
 * static secret is `secret` (32 bytes, copied; wiped when stopped or at
 * cx_stp_destroy). It applies at the pump's next cx_stp_poll, in ring order.
 * Listening again with an identity that already listens reuses its slot.
 * false = not admitted (NULL, an unusable key, the 64-slot table full, or
 * the ring could not grow); nothing changed and the caller may retry.
 *
 * cx_stp_stop_listen cannot fail and takes effect at once: from the moment
 * it returns no new incoming handshake is answered for that public key, and
 * every cx_stp_try_listen for it admitted before the call is void even if
 * the pump has not applied it yet (try, try, stop ends not listening; stop,
 * try listens again). Established associations and links opened with
 * cx_stp_connect keep running, but every incoming hello (new peer,
 * replacement, simultaneous initiation) is answered only by an identity
 * listening when it is processed: after the stop the peer can no longer
 * replace or re-key an association held under that key (its replacement
 * hellos are dropped as not_listening / bad_hello; the old association
 * carries on). A simultaneous initiation toward a key that is not listening
 * resolves only when the listening side holds the larger key (the tie-break
 * makes the larger key the responder; otherwise nobody answers and both
 * attempts fail at the connect timeout). Peer-to-peer applications where both
 * sides may dial should connect from a key they are listening with.
 * Unknown keys are ignored. */
bool   cx_stp_try_listen(cx_stp *s, const uint8_t secret[32]);
void   cx_stp_stop_listen(cx_stp *s, const uint8_t public_key[32]);

/* pqIK3, the post-quantum handshake (PROTOCOL.md "PQ hello"; cx_pq3.h).
 * A pqIK3 identity is a 128-byte seed (x25519 32 || ML-KEM d||z 64 || HQC
 * 32; cx_pq_identity_from_seed gives its blob and 32-byte id). Its "public
 * key" everywhere in this API -- cx_endpoint.key, CONNECTED peer keys,
 * cx_stp_stop_listen, cx_stp_peer_info -- is the id.
 *
 * cx_stp_connect_pq: as cx_stp_connect, from the identity `seed` (copied,
 * expanded once per link, wiped on close) to the responder whose id is
 * ep->key. Without its blob in the key cache the first attempt fetches it
 * (KeyFetch, one request; CONNECT_FAILED with KEY_FETCH_FAILED when no
 * valid blob arrives within ~1.4 s). ep->key equal to our own id:
 * INVALID_ADDRESS. The ClientHello is 30 fragments of 448 bytes in three
 * paced copies, restarted 1 s after each third copy, within the 30 s
 * connect expiry. Not implemented: the hourly self-migration (PARITY.md).
 *
 * cx_stp_try_listen_pq: as cx_stp_try_listen for a pqIK3 identity (seed
 * copied; the pump expands it when it installs the slot); it answers pqIK3
 * ClientHellos and KeyFetch requests for its id. Stop with
 * cx_stp_stop_listen(id). Shares the 64-slot table with X25519 identities.
 *
 * cx_stp_pq_add_peer: [pump thread] put a responder's blob (3457 bytes,
 * validated) into the key cache (out of band, §4.3), so a connect skips the
 * KeyFetch; id_out (may be NULL) receives its id. CX_E_ARG on a bad blob. */
cx_err cx_stp_connect_pq(cx_stp *s, const cx_endpoint *ep, const uint8_t seed[128], cx_link_id *out);
bool   cx_stp_try_listen_pq(cx_stp *s, const uint8_t seed[128]);
cx_err cx_stp_pq_add_peer(cx_stp *s, const uint8_t *blob, size_t len, uint8_t id_out[32]);
/* Local close: stop sending, retire keys, wipe; no event is emitted. */
void   cx_stp_close(cx_stp *s, cx_link_id link);
/* cx_stp_close, but only while the link's current association is the one
 * whose CONNECTED event carried handshake_hash: a command decided for
 * association A never closes a later association B of the same link or
 * server peer. CX_E_CLOSED (nothing done) otherwise. */
cx_err cx_stp_close_exact(cx_stp *s, cx_link_id link, const uint8_t handshake_hash[64]);

/* [any thread] Runtime admission maximum of one association, a control on
 * the app->pump ring (Brevis stp_endpoint_try_receive_maximum). The
 * association is named by link and the handshake_hash of its CONNECTED
 * event (initiated link or accepted server peer alike). CX_OK = admitted to
 * the ring; the pump applies controls in ring order inside cx_stp_poll and
 * reports each with one CX_STP_EV_RECEIVE_MAX carrying token and
 * rmax_status. APPLIED: messages whose first packet arrives later are judged
 * by bytes (1..receive_max); a message that already holds data keeps the
 * maximum it was admitted under, so raising or lowering never breaks one in
 * flight, and a resend of a completed message stays an acknowledged
 * duplicate. The change lives only as long as that association: every new
 * association starts from receive_max_default. Not applied: UNKNOWN (no
 * connected association), STALE (a different association is current now),
 * INVALID. cx_stp_destroy cancels unapplied controls without events; do not
 * call this concurrently with or after cx_stp_destroy. The ring's waker is
 * among cx_stp_pollfds. */
cx_err cx_stp_try_receive_max(cx_stp *s, cx_link_id link, const uint8_t handshake_hash[64],
                              size_t bytes, uint64_t token);

/* Queues one application message (copied) on queue 0. generation must be
 * the link's current one. *handle (optional) identifies it in the later
 * SENT event. CX_E_AGAIN: the queue is above its high-water mark (see
 * cx_stp_config.queue_bytes_default, send_global_bytes,
 * max_queued_messages); retry after a SENT event. CX_E_CLOSED: generation
 * is not current / link gone. CX_E_LIMIT: > 1 GiB. Counted in
 * cx_stp_counters (sent, send_head_blocked, send_dropped_*). */
cx_err cx_stp_send(cx_stp *s, cx_link_id link, uint32_t generation, const uint8_t *msg, size_t n, uint64_t *handle);
/* cx_stp_send on logical queue `queue`; CX_E_ARG for queue >= send_queues. */
cx_err cx_stp_send_q(cx_stp *s, cx_link_id link, uint32_t generation, uint32_t queue,
                     const uint8_t *msg, size_t n, uint64_t *handle);

/* A streamed message: STP reads its bytes as it lays them out instead of
 * holding a copy. Bytes are read in order (each read starts where the last
 * one ended) into extents of at most 2 MiB, and an extent is kept only
 * until every symbol of it is acknowledged; at most 16 MiB of a streamed
 * message is held (plus a 2 MiB staging buffer), whatever its length.
 * Streamed messages never delay copied ones: those are admitted and sent
 * first (5.8.3, L5409-L5410), and streamed bytes do not count toward the
 * 4 MiB high-water mark. [net] */
typedef struct cx_stp_source {
    /* Must not block. Copies up to n bytes at offset off into buf and
     * returns how many (0 = none ready yet: STP looks again on its next
     * service, so the owner should keep the net loop waking while it
     * waits), or < 0 to abandon the message: SENT(delivered=false). A
     * message is complete at the receiver only once its last byte has been
     * read, so a source can withhold that byte to keep a copy incomplete. */
    int64_t (*read)(void *ctx, uint64_t off, uint8_t *buf, size_t n);
    /* STP needs no more bytes (delivered, dropped, cancelled or the link
     * closed); called exactly once, before the SENT event if any. May be
     * NULL. */
    void (*release)(void *ctx);
    void *ctx;
} cx_stp_source;

/* Like cx_stp_send for a streamed message of len bytes. On error, release
 * is not called. Streamed messages count toward max_queued_messages only. */
cx_err cx_stp_send_source(cx_stp *s, cx_link_id link, uint32_t generation, uint64_t len,
                          const cx_stp_source *src, uint64_t *handle);
cx_err cx_stp_send_source_q(cx_stp *s, cx_link_id link, uint32_t generation, uint32_t queue,
                            uint64_t len, const cx_stp_source *src, uint64_t *handle);

/* Stops sending message `handle` (unsent and unacknowledged symbols are
 * forgotten; the receiver's partial copy expires). No SENT event follows;
 * a streamed message's release runs. Unknown handles are ignored. */
void   cx_stp_cancel(cx_stp *s, cx_link_id link, uint64_t handle);

/* Bytes of message `handle` acknowledged so far, for progress displays.
 * false if the message is no longer in the transport's custody. */
bool   cx_stp_send_progress(const cx_stp *s, cx_link_id link, uint64_t handle,
                            uint64_t *acked, uint64_t *len);

/* Application FIFO back-pressure for CE accounting (L2331): set while the
 * session layer's undelivered inbound bytes exceed its threshold. */
void   cx_stp_set_app_full(cx_stp *s, cx_link_id link, bool full);

/* Delivery progress clock for the upload rule (L5460-L5504): the last time
 * any of the link's sent bytes were newly acknowledged. 0 = never. */
cx_ns  cx_stp_last_progress(const cx_stp *s, cx_link_id link);

/* The current association's RTT estimate, for the session's small-input
 * retransmission interval (4.4.5): the raw SRTT S of 3.13.1 once there is
 * an RTT sample, else the handshake RTT H (3.16.2), else 0 (unknown). */
cx_ns  cx_stp_rtt(const cx_stp *s, cx_link_id link);

/* DATA packets an n-byte message takes when laid out alone at the current
 * association's TU (one whole frame, else plain fragments; 3.8). 0 when
 * there is no association. */
uint32_t cx_stp_msg_packets(const cx_stp *s, cx_link_id link, size_t n);

/* Inbound messages still assembling, for progress displays: bytes held of
 * those active at or after `since` and their totals (got <= total). key
 * (may be NULL) identifies which messages were counted: a fold of their
 * message IDs within the current association, 0 when none; equal keys mean
 * the same messages. Returns the last time a data symbol or fragment was
 * admitted (0 = never); the slot scan runs only when that is >= since, so
 * polling it is cheap. */
cx_ns  cx_stp_recv_progress(const cx_stp *s, cx_link_id link, cx_ns since, uint64_t *got, uint64_t *total, uint64_t *key);

/* Event loop integration. The net thread's loop:
 *   n = cx_stp_pollfds(s, fds, cap); poll(fds + its own waker, timeout from
 *   cx_stp_next_deadline); cx_stp_poll(s, fds, n, now);
 * cx_stp_poll reads every readable socket (batched), runs all timers due at
 * `now`, sends what pacing allows, and emits events.
 *
 * Active sending (Rust stp.rs pump loop, `should_sleep = false`):
 * cx_stp_poll returns true when its pass made progress -- it read a
 * datagram (>= 6 bytes), served a queued handshake, or sent a data or
 * repair packet. Then the loop must run again at once: poll the fds with a
 * zero timeout (do not sleep) and call cx_stp_poll again. Until the next
 * cx_stp_poll, cx_stp_next_deadline returns 0 ("due now"), so a loop whose
 * timeout comes from it honours the signal without reading the return.
 * A pass that made no progress -- nothing arrived and nothing was sendable
 * (the next pacing slot further off, cwnd full waiting for ACKs, idle) --
 * returns false, and the loop sleeps until cx_stp_next_deadline (timer,
 * controls, or for a pacing-limited peer when a batch of pacing credit has
 * accrued, at least 250 us away: Rust 0554cbe) or a socket/waker wakes it.
 * So the pump busy-polls only while it moves packets; idle costs nothing.
 * Receive moderation (Rust b85a745): while a steady stream arrives, the
 * pollfds after a pass watch the datagram sockets with events 0 and the
 * deadline is the end of a short hold (250 us .. 1 ms), so the next pass
 * drains a batch; call cx_stp_pollfds after every cx_stp_poll. */
size_t cx_stp_pollfds(cx_stp *s, struct pollfd *fds, size_t cap);
bool   cx_stp_poll(cx_stp *s, const struct pollfd *fds, size_t n, cx_ns now);
cx_ns  cx_stp_next_deadline(const cx_stp *s);       /* absolute; 0 = now; UINT64_MAX = none */

/* Network events (STP v7 netwatch). A new default network (Android:
 * ConnectivityManager.NetworkCallback with another Network; iOS:
 * NWPathMonitor) or changed addresses → net thread. Both are debounced: the
 * path check runs 1 s after the last event, at most 3 s after the first.
 * It tears down (Disconnected(NETWORK_CHANGED), then restart) only the
 * links whose path broke: their pinned source address is gone or its
 * interface is down, the route to the server now leaves through another
 * interface, or the server is unreachable. A new address beside a held
 * one (e.g. a fresh temporary IPv6 address) leaves the link intact. A send
 * refused with EADDRNOTAVAIL (pinned source gone) checks at once. */
void   cx_stp_network_changed(cx_stp *s);
void   cx_stp_addresses_changed(cx_stp *s);

/* The platform can send again (Android: app foreground, network no longer
 * blocked for it). An outage probe the platform refused is re-attempted
 * now (3.16.2 "when locally able to send"); nothing else changes. */
void   cx_stp_send_ready(cx_stp *s, cx_ns now);

/* Per-association protocol stats (the subset of Rust ConnectionStats this
 * core tracks, same names). [pump thread] */
typedef struct cx_stp_stats {
    uint32_t tu_out, tu_in;
    uint32_t srtt_us, rttvar_us;
    uint64_t bytes_in, bytes_out, packets_lost;
    uint32_t epoch_out, epoch_in;
    bool via_j4t6;
    uint64_t seq_numbers_used;          /* data-space counters consumed */
    uint64_t packets_sent;              /* data-class packets committed */
    uint64_t ack_packets_sent;
    uint64_t ack_packets_received;      /* ACKs accepted */
    uint64_t fec_repairs_sent;
    uint64_t rx_packets;                /* authenticated non-ACK packets */
    uint64_t rx_ce_marks;               /* received with ECN CE (from the network) */
    uint64_t rx_app_overload_ce_marks;  /* CE added for cx_stp_set_app_full */
    uint64_t rx_rate_cap_ce_marks;      /* CE added by in_per_connection / in_total */
    uint64_t local_send_drops;          /* datagrams the local stack refused */
    uint64_t cc_rate_upps;              /* congestion-controller rate in force */
    uint64_t out_max_pps;               /* out_per_connection in force, 0 = none */
    uint32_t queued_messages;           /* not yet admitted, all queues */
    uint64_t queued_bytes;              /* copied bytes not yet admitted */
    uint64_t pq_piece_trains;           /* pqIK3 symbols sent as piece trains */
    uint64_t pq_piece_trains_abandoned; /* trains whose rest could not go */
    /* Startup retention diagnostics (Rust ConnectionStats.startup_retain,
     * StartupRetainInfo): during congestion-control startup every message is
     * kept until delivered. stalled: a start ever waited for retention room
     * (sticky); timed_out: stalls reached the 1 s limit and retention ended;
     * stall_ns: time spent waiting; fec_units / plain_messages: units and
     * single-datagram messages retained; topup_rounds: loss top-ups planned;
     * plain_resends: whole resends sent; released_unconfirmed: let go
     * before delivered; unretained: started while retaining but without
     * room; peak_bytes: most quota bytes held at once. */
    struct {
        bool stalled, timed_out;
        uint64_t stall_ns, fec_units, plain_messages, topup_rounds, plain_resends;
        uint64_t released_unconfirmed, unretained, peak_bytes;
    } startup_retain;
} cx_stp_stats;
cx_err cx_stp_get_stats(const cx_stp *s, cx_link_id link, cx_stp_stats *out);

/* Endpoint counters (Rust lockfree Stats). Readable from any thread while
 * the cx_stp lives; each field is individually consistent. sent: messages
 * accepted by cx_stp_send*; received: messages delivered (MESSAGE events);
 * send_head_blocked: sends refused with CX_E_AGAIN; send_dropped_unknown:
 * sends to a gone link / stale generation; send_dropped_oversized: > 1 GiB;
 * send_dropped_invalid_queue: queue >= send_queues. receive_dropped_full and
 * inbound_refused_full stay 0: delivery is a synchronous callback with no
 * core-side receive queue (back-pressure is cx_stp_set_app_full). hello_*:
 * responder hello backlog (cx_stp_server.h). network_events: OS
 * network-change notifications (cx_stp_network_changed / the watcher);
 * network_checks: path checks run; network_teardowns: associations
 * restarted by those checks. */
typedef struct cx_stp_counters {
    uint64_t sent, received;
    uint64_t send_dropped_unknown, send_dropped_oversized, send_dropped_invalid_queue;
    uint64_t receive_dropped_full, inbound_refused_full;
    uint64_t hello_queued, hello_duplicates, hello_backlog_full;
    uint64_t send_head_blocked;
    uint64_t network_events, network_checks, network_teardowns;
} cx_stp_counters;
void   cx_stp_get_counters(const cx_stp *s, cx_stp_counters *out);

/* Pump loop stats (Rust NetworkThreadStats), measured between consecutive
 * cx_stp_poll calls. kernel_rx_drops is not measured (has_kernel_rx_drops
 * false). [any thread] */
typedef struct cx_stp_network_stats {
    bool has_kernel_rx_drops;
    uint64_t kernel_rx_drops;
    uint64_t loop_iterations;           /* cx_stp_poll passes */
    uint64_t max_loop_gap_ns;           /* longest gap between passes */
    uint64_t loop_gaps_over_1ms, loop_gaps_over_10ms, loop_gaps_over_100ms;
    uint64_t recv_queue_dropped_messages;   /* always 0 (no receive queue) */
} cx_stp_network_stats;
void   cx_stp_get_network_stats(const cx_stp *s, cx_stp_network_stats *out);

/* Replaces the packet-rate limits at runtime (Rust RateLimits; 0 = none).
 * out_per_connection caps each association's data packet rate (the
 * congestion controller never exceeds it); out_total is shared max-min fair
 * over every association, initiated links and server peers alike. in_*
 * meter authenticated non-ACK packets per association and in total; a packet
 * over either is CE-marked in this side's feedback, so a compliant sender
 * slows down (nothing is dropped). Takes effect at the next cx_stp_poll pass.
 * cx_stp_server_rate_limits sets the out_* pair. [any thread] */
void   cx_stp_set_rate_limits(cx_stp *s, const cx_stp_rate_limits *rl);
void   cx_stp_get_rate_limits(const cx_stp *s, cx_stp_rate_limits *out);

/* ---- test seams (host only) ----
 * Lets tests run a cx_stp against an in-process responder (cx_crypto's
 * Noise responder) over a lossy simulated datagram pipe with a virtual clock
 * (cx_set_clock). */
typedef struct cx_stp_test_pipe {
    cx_err (*send)(void *ctx, cx_link_id link, const uint8_t *p, size_t n);
    void *ctx;
    /* Optional: the local source address toward peer (stands in for
     * cx_route_source in roaming tests). NULL = no source observation. */
    cx_err (*source)(void *ctx, const cx_ip *peer, uint16_t port, cx_ip *src);
    /* Optional: the address table (stands in for cx_local_addrs). NULL =
     * no table: a changed source then counts as a moved interface. */
    cx_err (*addrs)(void *ctx, cx_local_addr *out, size_t cap, size_t *n);
} cx_stp_test_pipe;
void cx_stp_test_use_pipe(cx_stp *s, const cx_stp_test_pipe *pipe);
void cx_stp_test_deliver(cx_stp *s, cx_link_id link, const uint8_t *p, size_t n, cx_ns now);

#endif
