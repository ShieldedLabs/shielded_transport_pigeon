/* cx_i4t6.h — I4T6: IPv6 UDP carried over IPv4 UDP through a broker, for
 * networks without IPv6. NOT part of the Cursus spec; both existing browsers
 * implement it (reference: cōdex/fulcra/unix_i4t6.lbc and the_browser
 * src/net/i4t6.8 — read them, do not copy). Every public Cursus server today
 * is IPv6-only, so a phone on an IPv4-only Wi-Fi needs this to work at all.
 * Package: WP-I4T6. Single owner [net].
 *
 * Wire format (all integers BIG-endian here, unlike Cursus):
 *  control request  (client→broker): 1e 04 38 06 | token[16] | ...
 *     allocate: byte[20]=1, u32 id at [21..25)                      (25 bytes)
 *     renew   : byte[20]=0, u32 id at [21..25), address[16] at [25..41) (41)
 *  reply (broker→client): 1e 06 38 04 | kind u8 at [4]
 *     kind 0 status : u32 id at [5], status u8 at [9]; total 10 bytes;
 *                     0 OK, 1 BUSY, 2 OUTSIDE, 3 FULL, other REJECTED
 *     kind 1 address: u32 id at [5], address[16] at [9]; total 25; the
 *                     address MUST be global unicast 2000::/3
 *     other kind    : a carried IPv6 packet follows from [4]
 *  data out: 1e 04 38 06 | token[16] | IPv6 header (40: version 6, traffic
 *     class, flow 0, payload length, next header 17, hop limit 64, src =
 *     leased address, dst) | UDP header (src port = inner port, dst port,
 *     length, checksum over the IPv6 pseudo header; 0 → 0xffff) | payload
 *     (≤ 1232 bytes)
 *  data in: 1e 06 38 04 | IPv6 packet: accept only version 6, next header
 *     17, no extension headers, payload length = n-40, dst = leased address,
 *     src global, dst port = inner port, UDP length = n-40, nonzero ports,
 *     valid checksum; ≤ 1280 bytes.
 * Timers: allocation timeout 15 s; control retry backoff 1 s doubling to
 * 8 s while not ready, 3 s while renewing; lease 60 s counted from the first
 * send of the successful request; renew at 20 s; id = random | 1, +1 per
 * renewal (never 0). Default broker 2.28.126.59:4586.
 * Token: 16 random bytes generated once per install, stored wrapped by the
 * vault together with the last leased address ("claim") in file
 * "i4t6/lease" so the same IPv6 is reclaimed after restart; an expired or
 * rejected claim falls back to a fresh allocation once.
 *
 * Policy (net thread, cx_stp.c): for a peer with a global IPv6 host, if
 * cx_route_source() fails (no IPv6 route) or gives no global source (only a
 * ULA or link-local address), open the association through the bridge
 * instead of a native socket. Never for loopback/ULA/link-local or
 * IPv4 peers. Over the bridge the STP TU ceiling is 1232 (+ overhead fits
 * 1280). Settings: off / auto (default) / always (diagnostic).
 */
#ifndef CX_I4T6_H
#define CX_I4T6_H

#include "cx_base.h"
#include "cx_platform.h"

#define CX_I4T6_MAX_PAYLOAD 1232
#define CX_I4T6_DEFAULT_BROKER_V4 { 2, 28, 126, 59 }
#define CX_I4T6_DEFAULT_PORT 4586

typedef enum cx_i4t6_state { CX_I4T6_IDLE, CX_I4T6_ALLOCATING, CX_I4T6_READY, CX_I4T6_FAILED } cx_i4t6_state;

typedef struct cx_i4t6 cx_i4t6;

typedef struct cx_i4t6_config {
    uint8_t broker[4];
    uint16_t broker_port;
    uint8_t token[16];
    bool have_claim;
    uint8_t claim[16];
} cx_i4t6_config;

cx_err cx_i4t6_open(const cx_i4t6_config *cfg, cx_ns now, cx_i4t6 **out);
int    cx_i4t6_fd(const cx_i4t6 *b);                 /* the IPv4 socket, for poll() */
/* Receives and processes up to 256 datagrams, sends at most one control
 * message. Call when fd readable or at next_deadline. */
void   cx_i4t6_service(cx_i4t6 *b, cx_ns now);
cx_ns  cx_i4t6_next_deadline(const cx_i4t6 *b);        /* 0 = none */
/* why (FAILED only; may be NULL): CX_E_TIMEOUT allocation/claim unanswered
 * for 15 s, CX_E_CLOSED lease expired, CX_E_REJECT broker refused (status
 * in cx_i4t6_broker_status), CX_E_MALFORMED allocated address not 2000::/3,
 * CX_E_ARG service called with a clock that went backwards. */
cx_i4t6_state cx_i4t6_state_get(const cx_i4t6 *b, cx_err *why);
/* Broker status byte of the refusal that failed the bridge: 1 BUSY,
 * 2 OUTSIDE, 3 FULL, other REJECTED; 0 when the failure was not a refusal.
 * A refused CLAIM is not a failure: it falls back to one fresh allocation. */
#define CX_I4T6_ST_OK 0
#define CX_I4T6_ST_BUSY 1
#define CX_I4T6_ST_OUTSIDE 2
#define CX_I4T6_ST_FULL 3
uint8_t cx_i4t6_broker_status(const cx_i4t6 *b);
/* Inbound datagrams dropped (malformed, wrong address/checksum, queue full). */
uint64_t cx_i4t6_dropped(const cx_i4t6 *b);
const uint8_t *cx_i4t6_address(const cx_i4t6 *b);     /* leased address when READY */
/* Each STP association using the bridge gets its own inner UDP port so
 * datagrams are demultiplexed by destination port. */
cx_err cx_i4t6_send(cx_i4t6 *b, uint16_t inner_src_port, const cx_ip *dst, uint16_t dst_port,
                    const uint8_t *p, size_t n);
/* Pops one received datagram for inner port `port`; CX_E_AGAIN if none;
 * CX_E_TOO_LARGE (datagram discarded) if cap is smaller than it. */
cx_err cx_i4t6_recv(cx_i4t6 *b, uint16_t port, uint8_t *buf, size_t cap, size_t *n,
                    cx_ip *src, uint16_t *src_port);
void   cx_i4t6_close(cx_i4t6 *b);                       /* wipes token copy */

#endif
