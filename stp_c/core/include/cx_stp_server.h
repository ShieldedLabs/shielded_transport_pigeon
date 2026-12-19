/*
 * cx_stp_server.h -- the responder side of a cx_stp: listen on one UDP
 * socket, accept Noise IK initiations and run many associations, one per
 * initiator (address, port, key prefix).
 *
 * A listening cx_stp is the same object as a connecting one: the event
 * callback, cx_stp_poll / cx_stp_pollfds / cx_stp_next_deadline and the
 * per-link calls of cx_stp.h (cx_stp_send, cx_stp_send_source,
 * cx_stp_cancel, cx_stp_send_progress, cx_stp_set_app_full,
 * cx_stp_get_stats, cx_stp_rtt, cx_stp_close, ...) all work on an accepted
 * peer's link id. The socket (cx_stp_listen) carries no identity: a
 * ClientHello (new peer, replacement or simultaneous initiation) is answered
 * only with the cx_stp_try_listen identities live at the moment it is
 * processed (SPEC.md strict responder rule) and is dropped otherwise
 * (not_listening or bad_hello); after cx_stp_stop_listen a connected peer
 * keeps its association but its replacement handshakes are refused.
 * An accepted peer appears with CX_STP_EV_CONNECTED once
 * the initiator's first packet under the new keys authenticates (initiator
 * confirmation); before that it is invisible. Its link ends with
 * CX_STP_EV_DISCONNECTED (idle timeout, protocol error) and the id is not
 * reused. A new handshake from a connected initiator (same address, port and
 * key) replaces the association once confirmed: DISCONNECTED(REPLACED) for
 * the old generation, then CONNECTED with the next generation of the same
 * link. Peers never redial.
 *
 * Limits (as Rust stp.rs / Brevis transport_stp): max_peers associations;
 * a bounded initiation backlog (1024 by default) whose handshakes run after
 * the pass's data, sliced as in Rust hello_backlog.rs: each handshake takes
 * two slices (read the hello; accept it and write the ServerHello), and a
 * pass runs slices for as long as the rest of the pass took since the last
 * slice (0.25-2 ms), or only one slice in four passes while the receive
 * batch comes back full, so data never waits behind queued handshakes; a
 * byte-identical ClientHello already queued, being read or answered is
 * dropped; replacement work is limited to 32 concurrent, 64 per second, one
 * per peer per 250 ms, and a replacement candidate lives 15 s, a new peer's
 * pending handshake 30 s.
 */
#ifndef CX_STP_SERVER_H
#define CX_STP_SERVER_H

#include "cx_stp.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cx_stp_listen_config {
    const cx_ip *bind;                  /* NULL = any (dual-stack ::) */
    uint16_t port;                      /* 0 = the OS picks; cx_stp_listen_port */
    uint32_t max_peers;                 /* 0 = 1024 */
    uint32_t backlog;                   /* queued initiations, 0 = 1024, max 4096 */
    uint32_t handshake_budget;          /* also at most this many handshakes per pass
                                         * (and pqIK3 hellos per pass); 0 = time
                                         * quantum only (pqIK3: 16) */
    /* Accepted peers' receive limits, with the cx_stp_config.receive_max /
     * receive_max_default meaning: the ceiling, and the admission maximum
     * every new peer association (first accept and each replacement) starts
     * with. receive_max 0 = the cx_stp_config's. receive_max_default 0 = the
     * cx_stp_config's receive_max_default when that is set, else this
     * ceiling. A default above the ceiling is CX_E_ARG. Change one peer's at
     * run time with cx_stp_try_receive_max (its link and handshake hash). */
    size_t receive_max;
    size_t receive_max_default;
    /* Rust RateLimits for the server's outgoing data, packets per second, 0 =
     * none: out_total caps the pump's sum (fair-shared), out_per_connection
     * each association. Change at run time with cx_stp_server_rate_limits. */
    uint64_t out_total_pps;
    uint64_t out_per_connection_pps;
    /* Listen through the J4T6 relay (cx_j4t6.h; cx_stp_config.j4t6) instead
     * of a native UDP socket: `port` is the inner UDP port on the relay
     * address (0 = a free one, cx_stp_listen_port), `bind` is ignored, and
     * cx_stp_relay_address gives the address once BOUND. For a stable
     * address pass a j4t6 config with pin and a persistent token. */
    bool relay;
} cx_stp_listen_config;

/* Open the responder's UDP socket (a setup step). It takes no identity:
 * nothing is accepted until cx_stp_try_listen (cx_stp.h) admits one, and
 * the listening identities may change at any time afterwards. One socket per
 * cx_stp. CX_E_STATE when already open, CX_E_IO when the socket cannot be
 * bound. */
cx_err   cx_stp_listen(cx_stp *s, const cx_stp_listen_config *cfg);
void     cx_stp_server_rate_limits(cx_stp *s, uint64_t out_total_pps, uint64_t out_per_connection_pps);
/* The bound port (the OS's choice when cfg->port was 0); 0 = no socket. */
uint16_t cx_stp_listen_port(const cx_stp *s);
/* A relay listener's J4T6 address (cx_stp_listen_config.relay): true once
 * the relay has BOUND it. Also true for a client whose associations use the
 * relay. [net] */
bool cx_stp_relay_address(const cx_stp *s, cx_ip *address);

typedef struct cx_stp_peer {
    cx_ip ip;
    uint16_t port;
    uint8_t key[32];                    /* the initiator's authenticated static key */
    uint64_t magic2;                    /* negotiated application protocol */
} cx_stp_peer;

/* An accepted link's initiator. CX_E_NOTFOUND for other links. */
cx_err   cx_stp_peer_info(const cx_stp *s, cx_link_id link, cx_stp_peer *out);

typedef struct cx_stp_server_stats {
    uint32_t peers;                     /* live peer links (pending included) */
    uint32_t pending;                   /* handshakes awaiting confirmation */
    uint32_t backlog;                   /* queued initiations now */
    uint64_t accepted;                  /* CONNECTED emitted for a new peer */
    uint64_t replaced;                  /* replacements promoted */
    uint64_t handshakes;                /* ServerHellos built */
    uint64_t duplicate_hello;           /* byte-identical ClientHello dropped */
    uint64_t backlog_full;              /* ClientHello dropped: backlog full */
    uint64_t peers_full;                /* ClientHello dropped: max_peers */
    uint64_t bad_hello;                 /* undecryptable / malformed offer / no common protocol */
    uint64_t not_listening;             /* ClientHello dropped: no identity listens; with some
                                           identity live, an unanswerable hello is bad_hello */
    uint64_t replace_refused;           /* replacement not admitted (limits) */
    uint64_t unknown;                   /* datagrams matching no peer */
    uint64_t passes, idle_ticks;        /* pump passes; slow-lane deadline roundings */
    /* pqIK3 (also counted above where they apply: handshakes,
     * duplicate_hello, backlog_full, bad_hello, not_listening) */
    uint64_t pq_handshakes;             /* pqIK3 ServerHellos built */
    uint64_t pq_bad_hello;              /* complete pqIK3 ClientHello not readable / no common protocol */
    uint64_t pq_bad_fragment;           /* malformed ClientHello fragment / KeyFetch request */
    uint64_t pq_reasm_full;             /* fragment dropped: reassembly table at its byte cap */
    uint64_t pq_flight_restarts;        /* ServerHello flight restarted by a fresh ClientHello copy */
    uint64_t pq_keyfetch_answered;      /* KeyFetch responses started */
    uint64_t pq_keyfetch_refused;       /* KeyFetch requests over a rate limit / flight cap */
} cx_stp_server_stats;

void     cx_stp_server_stats_get(const cx_stp *s, cx_stp_server_stats *out);

#ifdef __cplusplus
}
#endif
#endif
