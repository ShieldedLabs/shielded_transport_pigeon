/* cx_j4t6.h -- J4T6: IPv6 UDP carried inside UDP through a relay, for hosts
 * without native IPv6. NOT part of the Cursus spec. Protocol (revision 1):
 * lingua_brevis cōdex_infra/j4t6_protocol.txt; the Eight networking library
 * (the_browser src/net/j4t6.8) is the other client. Single owner [net].
 *
 * Wire format (integers big-endian):
 *  client -> relay: 22 04 38 06 | token[16] | then one of
 *     a whole IPv6 packet (first byte 0x6X): UDP from the token's address
 *     00 | id u32   BIND  (25 bytes): learn/renew the token's address
 *     02 | id u32   PING  (25 bytes, any token): the relay answers PONG
 *  relay -> client: 22 06 38 04 | then one of
 *     a whole IPv6 packet: UDP to the token's address
 *     00 | id | address[16]  BOUND    (25 bytes)
 *     01 | id | reason u8    REFUSED  (10 bytes): 01 RESERVED (take a new
 *                            token), 02 FULL (use another relay), 03 LOOP
 *     02 | id                PONG     (9 bytes)
 * A token has exactly one address per relay (a keyed hash: no allocation,
 * lease or claim). The relay remembers the last source of a valid client
 * packet ("last valid sender wins") and forgets it 300 s after the last one.
 * Packets carry IPv6 + UDP only: 40-byte header without extension headers,
 * next header 17, payload length n-40, valid UDP checksum (never 0); at most
 * 1280 bytes, so a UDP payload of at most 1232.
 *
 * Client behaviour (as the Eight client):
 *  - Relay choice: PING every configured relay; the first PONG (lowest round
 *    trip) is bound. Two 1 s PING rounds without a PONG: bind the first.
 *  - BIND retries after 1, 2, 4, 8... s, capped at 30 s. Unanswered for 7 s
 *    (30 s for a keepalive), or REFUSED FULL/LOOP: fail over to the next
 *    relay. REFUSED RESERVED: a fresh random token on the same relay. With
 *    `pin` there is one relay and no failover: BIND keeps retrying there.
 *  - Keepalive: while any inner port is bound, a BIND goes out 20-30 s
 *    (random jitter) after the previous BIND, data or not (it is also the
 *    relay's liveness check).
 *  - Inbound: one bounded FIFO per bound inner UDP port (queue_packets
 *    datagrams, default 1024 = a full STP receive window); packets for an
 *    unbound port are dropped on arrival, a full queue drops only its own
 *    new packets. Packets not from the relay in use, not addressed to our
 *    address or with a bad checksum are dropped.
 *  - The outer socket is one dual-stack UDP socket; relays may be IPv4
 *    (v4-mapped cx_ip) or IPv6.
 *
 * Policy inside cx_stp (cx_stp_config.j4t6_mode): see cx_stp.h. The token
 * is fresh and random per cx_j4t6 unless the caller passes one: a server
 * needing a stable address keeps it with cx_j4t6_token_load (vault-wrapped)
 * and pins one relay (each relay gives a token a different address).
 */
#ifndef CX_J4T6_H
#define CX_J4T6_H

#include "cx_base.h"
#include "cx_platform.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CX_J4T6_MAX_PACKET   1280u     /* IPv6 header + UDP header + payload */
#define CX_J4T6_MAX_PAYLOAD  1232u     /* UDP payload */
#define CX_J4T6_MAX_RELAYS   8u
#define CX_J4T6_MAX_PORTS    64u       /* bound inner ports at once */
#define CX_J4T6_QUEUE_DEFAULT 1024u    /* datagrams per inner port */
#define CX_J4T6_QUEUE_MAX    65536u

typedef struct cx_j4t6_relay {
    cx_ip ip;                          /* IPv4 as ::ffff:a.b.c.d, or IPv6 */
    uint16_t port;
} cx_j4t6_relay;

typedef struct cx_j4t6_config {
    const cx_j4t6_relay *relays;       /* NULL / nrelays 0 = cx_j4t6_published */
    size_t nrelays;                    /* at most CX_J4T6_MAX_RELAYS */
    bool pin;                          /* use relays[0] only (needs exactly one
                                        * relay, or the first published one): no
                                        * PING choice, no failover */
    bool have_token;                   /* else 16 fresh random bytes */
    uint8_t token[16];                 /* not all zero */
    uint32_t queue_packets;            /* per inner port; 0 = CX_J4T6_QUEUE_DEFAULT */
} cx_j4t6_config;

/* The published relays (j4t6_protocol.txt, 2026-12-19), IPv4:
 * infra-hel2 5.222.88.36:27311, infra-hil2 5.78.196.253:24619. Their IPv6
 * endpoints are [2a01:4f9:c012:91d7::1]:27311 and [2a01:4ff:1f0:a2df::1]:24619
 * (the same relays: one token has the same address over either). */
#define CX_J4T6_PUBLISHED 2u
extern const cx_j4t6_relay cx_j4t6_published[CX_J4T6_PUBLISHED];

typedef enum cx_j4t6_state {
    CX_J4T6_PINGING = 1,               /* choosing a relay */
    CX_J4T6_BINDING = 2,               /* waiting for BOUND */
    CX_J4T6_BOUND = 3,                 /* address known; data flows */
} cx_j4t6_state;

/* The last relay problem (cx_j4t6_reason). The client never gives up by
 * itself: a caller that waits for BOUND keeps its own timeout. */
typedef enum cx_j4t6_reason {
    CX_J4T6_OK = 0,
    CX_J4T6_TIMEOUT = 1,               /* no answer from the relay */
    CX_J4T6_RESERVED = 2,              /* REFUSED RESERVED (a new token was taken) */
    CX_J4T6_FULL = 3,                  /* REFUSED FULL */
    CX_J4T6_LOOP = 4,                  /* REFUSED LOOP */
    CX_J4T6_ADDRESS = 5,               /* BOUND to an address that is not 2000::/3 */
    CX_J4T6_IO = 6,                    /* the outer socket failed a send */
} cx_j4t6_reason;

typedef struct cx_j4t6_stats {
    uint64_t binds;                    /* BOUND answers accepted */
    uint64_t failovers;                /* relay changes */
    uint64_t new_tokens;               /* tokens replaced after RESERVED */
    uint64_t address_changes;          /* BOUND gave a different address */
    uint64_t rx_data, tx_data;         /* DATA packets queued / sent */
    uint64_t dropped_unbound;          /* DATA for an inner port nobody bound */
    uint64_t dropped_full;             /* DATA dropped: that port's queue full */
    uint64_t dropped_bad;              /* malformed, misaddressed, bad checksum, wrong source */
    uint64_t io_errors;                /* outer sends/receives that failed */
} cx_j4t6_stats;

typedef struct cx_j4t6 cx_j4t6;

/* Opens the outer socket and starts choosing a relay. CX_E_ARG for a bad
 * config (more than CX_J4T6_MAX_RELAYS, a zero port or address, pin with
 * several relays, an all-zero token), CX_E_IO when no socket opens,
 * CX_E_CRYPTO when no randomness. */
cx_err cx_j4t6_open(const cx_j4t6_config *cfg, cx_ns now, cx_j4t6 **out);
void   cx_j4t6_close(cx_j4t6 *c);                    /* wipes the token; NULL ok */
int    cx_j4t6_fd(const cx_j4t6 *c);                 /* the outer socket, for poll() */
/* Reads up to `budget` (0 = 4096) datagrams from the outer socket into the
 * port queues and sends at most one due control packet. Call when the fd is
 * readable and at cx_j4t6_next_deadline; `now` is monotonic ns. */
void   cx_j4t6_service(cx_j4t6 *c, cx_ns now, uint32_t budget);
cx_ns  cx_j4t6_next_deadline(const cx_j4t6 *c);
/* True while serving the last service's datagram budget left the socket
 * possibly non-empty (call service again before polling). */
bool   cx_j4t6_more(const cx_j4t6 *c);
cx_j4t6_state  cx_j4t6_state_get(const cx_j4t6 *c);
/* True when bound; *address (may be NULL) gets the token's IPv6 address. */
bool   cx_j4t6_address(const cx_j4t6 *c, cx_ip *address);
/* The relay in use (the one bound or being bound). */
void   cx_j4t6_relay_get(const cx_j4t6 *c, cx_j4t6_relay *out);
/* The last relay problem and the relay it came from (may be NULL). */
cx_j4t6_reason cx_j4t6_reason_get(const cx_j4t6 *c, cx_j4t6_relay *relay);
const char *cx_j4t6_reason_name(cx_j4t6_reason r);
/* Counts every address change (a failover, a new token, a relay re-key):
 * a user of the old address must start over. */
uint64_t cx_j4t6_epoch(const cx_j4t6 *c);
void   cx_j4t6_stats_get(const cx_j4t6 *c, cx_j4t6_stats *out);

/* --- plain UDP over the relay. A bound inner port works before the relay
 * answers (sends are CX_E_AGAIN until BOUND). */
/* Binds inner UDP port `port` (0 = a free ephemeral one, 49152-65535) and
 * gives it a queue. CX_E_STATE when taken, CX_E_LIMIT when
 * CX_J4T6_MAX_PORTS are bound, CX_E_NOMEM. */
cx_err cx_j4t6_bind(cx_j4t6 *c, uint16_t port, uint16_t *out);
/* Unbinds: its queued datagrams are discarded, later arrivals dropped. */
void   cx_j4t6_unbind(cx_j4t6 *c, uint16_t port);
/* One datagram from inner port sport to [dst]:dport (dst global unicast
 * 2000::/3), with IPv6 traffic class tc. CX_E_AGAIN while not bound,
 * CX_E_TOO_LARGE above CX_J4T6_MAX_PAYLOAD, CX_E_ARG for an unbound sport,
 * a zero port or a non-global dst, CX_E_IO when the outer send fails. */
cx_err cx_j4t6_send_to(cx_j4t6 *c, uint16_t sport, const cx_ip *dst, uint16_t dport,
                       const uint8_t *p, size_t n, uint8_t tc);
/* Pops the oldest datagram queued for inner port `port`. CX_E_AGAIN when
 * none, CX_E_ARG for an unbound port, CX_E_TOO_LARGE (datagram dropped)
 * when cap is smaller. src, sport, tc may be NULL. */
cx_err cx_j4t6_recv_from(cx_j4t6 *c, uint16_t port, uint8_t *buf, size_t cap, size_t *n,
                         cx_ip *src, uint16_t *sport, uint8_t *tc);
/* Datagrams queued for an inner port (0 when unbound). */
size_t cx_j4t6_queued(const cx_j4t6 *c, uint16_t port);

/* --- persistent token. Reads the vault-wrapped token stored in app file
 * `rel` (cx_file_read_all), or makes a fresh random one, wraps it with the
 * platform vault (cx_platform_get()->vault) and stores it (atomic write).
 * CX_E_STATE without a vault or data directory, CX_E_UNSUPPORTED on Windows
 * (no vault in this library there: pass cx_j4t6_config.token instead). */
cx_err cx_j4t6_token_load(const char *rel, uint8_t token[16]);

/* --- packet helpers (exposed for tests and other transports). */
/* BIND (kind 0) or PING (kind 2) into out[25]. */
size_t cx_j4t6_build_control(uint8_t *out, const uint8_t token[16], uint8_t kind, uint32_t id);
/* A DATA packet into out (cap >= 68 + n): magic, token, IPv6, UDP, payload.
 * Returns its length, 0 when an argument is out of range. */
size_t cx_j4t6_build_data(uint8_t *out, size_t cap, const uint8_t token[16], const cx_ip *src,
                          const cx_ip *dst, uint16_t sport, uint16_t dport,
                          const uint8_t *p, size_t n, uint8_t tc);
/* Validates an inbound IPv6 packet (n bytes after the relay magic) as UDP to
 * `address` with a correct checksum. Returns its destination port, 0 when
 * invalid. */
uint16_t cx_j4t6_parse_data(const uint8_t *ip6, size_t n, const cx_ip *address);
/* The UDP checksum over the IPv6 packet at ip6 whose UDP part is ulen bytes
 * (a received packet with its checksum field filled gives 0). */
uint16_t cx_j4t6_checksum(const uint8_t *ip6, size_t ulen);
/* Feeds one relay packet as if it had arrived from relay:port (tests). */
void   cx_j4t6_ingest(cx_j4t6 *c, const uint8_t *p, size_t n, const cx_ip *from, uint16_t port, cx_ns now);

#ifdef __cplusplus
}
#endif
#endif
