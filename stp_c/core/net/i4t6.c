/* i4t6.c — the I4T6 bridge: IPv6 UDP datagrams carried inside IPv4 UDP
 * through a broker (wire format and timers: cx_i4t6.h). Single owner, net
 * thread. Written from the header; the reference implementations
 * (cōdex/fulcra/unix_i4t6.lbc, the_browser src/net/i4t6.8) were read only to
 * settle details the header leaves open (see the WP-I4T6 report). */
#include "cx_i4t6.h"
#include "cx_crypto.h"

#include <stdlib.h>
#include <string.h>

#define I4_LEASE      CX_SEC(60)
#define I4_RENEW      CX_SEC(20)
#define I4_TIMEOUT    CX_SEC(15)
#define I4_RETRY0     CX_SEC(1)
#define I4_RETRY_MAX  CX_SEC(8)
#define I4_RETRY_RENEW CX_SEC(3)
#define I4_MAX_PACKET 1280          /* IPv6 packet we send or accept */
#define I4_RX_CAP     9217          /* cx_udp_recv contract: oversize detectable */
#define I4_BUDGET     256           /* datagrams per service call */
#define I4_QUEUE      256           /* received datagrams held for cx_i4t6_recv */

static const uint8_t out_magic[4] = { 0x1e, 0x04, 0x38, 0x06 };
static const uint8_t in_magic[4]  = { 0x1e, 0x06, 0x38, 0x04 };

typedef struct i4_slot {
    uint16_t dport;                 /* 0 = consumed (tombstone) */
    uint16_t sport;
    uint16_t len;
    uint8_t src[16];
    uint8_t data[CX_I4T6_MAX_PAYLOAD];
} i4_slot;

struct cx_i4t6 {
    cx_udp *udp;
    uint8_t token[16];
    uint8_t addr[16];               /* claimed or leased address */
    cx_err why;                     /* CX_OK until FAILED */
    uint8_t status;                 /* broker refusal byte that failed us */
    bool ready;                     /* lease valid (until deadline) */
    bool allocating;                /* the pending request is ALLOCATE */
    bool fallback_used;             /* a refused claim fell back once */
    bool pending;                   /* a control request awaits its reply */
    bool sent;                      /* the pending request went out at least once */
    bool started;                   /* any control sent since open */
    uint32_t id;
    cx_ns now;                      /* latest service clock */
    cx_ns first_sent;               /* first send of the pending request */
    cx_ns retry, backoff;
    cx_ns renew;                    /* READY: when to start renewing */
    cx_ns deadline;                 /* request timeout until READY, then lease expiry */
    uint64_t dropped;
    uint32_t head, count;           /* ring incl. tombstones */
    i4_slot q[I4_QUEUE];
    uint8_t rx[I4_RX_CAP];
};

static inline uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline void wbe16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wbe32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline bool global6(const uint8_t *a) { return (a[0] & 0xe0) == 0x20; }

/* One's-complement sum of big-endian 16-bit words (odd tail padded with 0). */
static uint64_t sum16(const uint8_t *p, size_t n, uint64_t s) {
    size_t i = 0;
    for (; i + 8 <= n; i += 8)
        s += (uint64_t)be16(p + i) + be16(p + i + 2) + be16(p + i + 4) + be16(p + i + 6);
    for (; i + 2 <= n; i += 2) s += be16(p + i);
    if (i < n) s += (uint64_t)p[i] << 8;
    return s;
}
static uint16_t fold(uint64_t s) {
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)s;
}
/* UDP checksum over the IPv6 pseudo header for the packet at ip6 whose UDP
 * part (header + payload) is ulen bytes. Returns the complemented sum: the
 * value to store (with the field zeroed), or 0 when verifying a valid one. */
static uint16_t udp6_check(const uint8_t *ip6, size_t ulen) {
    uint64_t s = sum16(ip6 + 8, 32, (uint64_t)ulen + 17);
    s = sum16(ip6 + 40, ulen, s);
    return (uint16_t)~fold(s);
}

static void q_clear(cx_i4t6 *b) {
    b->head = 0;
    b->count = 0;
}

static void fail(cx_i4t6 *b, cx_err why, uint8_t status) {
    if (b->why) return;
    b->why = why;
    b->status = status;
    b->ready = false;
    b->pending = false;
    q_clear(b);
    CX_WARN("i4t6", "bridge failed: %s (broker status %u)", cx_err_name(why), status);
}

/* Starts a new control request (new id unless it is the very first). */
static void start_request(cx_i4t6 *b, bool allocating, cx_ns now, cx_ns backoff) {
    b->allocating = allocating;
    b->pending = true;
    b->sent = false;
    b->retry = now;
    b->backoff = backoff;
}

static void next_id(cx_i4t6 *b) {
    b->id += 1;
    if (b->id == 0) b->id = 1;
}

cx_err cx_i4t6_open(const cx_i4t6_config *cfg, cx_ns now, cx_i4t6 **out) {
    if (!cfg || !out || cfg->broker_port == 0 || cfg->broker[0] == 0 || cfg->broker[0] >= 224)
        return CX_E_ARG;
    cx_i4t6 *b = calloc(1, sizeof *b);
    if (!b) return CX_E_NOMEM;
    uint8_t idb[4];
    if (cx_random(idb, sizeof idb) != 0) { free(b); return CX_E_CRYPTO; }
    b->id = be32(idb) | 1;
    cx_ip broker = { { 0 } };
    broker.a[10] = 0xff; broker.a[11] = 0xff;
    memcpy(broker.a + 12, cfg->broker, 4);
    cx_err e = cx_udp_open(&broker, cfg->broker_port, &b->udp);
    if (e) { free(b); return e; }
    memcpy(b->token, cfg->token, 16);
    /* An unusable saved claim is ignored: allocate a fresh address. */
    bool claim = cfg->have_claim && global6(cfg->claim);
    if (claim) memcpy(b->addr, cfg->claim, 16);
    start_request(b, !claim, now, I4_RETRY0);
    b->now = now;
    b->deadline = cx_later(now, I4_TIMEOUT);
    *out = b;
    return CX_OK;
}

int cx_i4t6_fd(const cx_i4t6 *b) { return cx_udp_fd(b->udp); }

static void send_control(cx_i4t6 *b, cx_ns now) {
    uint8_t m[41];
    size_t n = b->allocating ? 25 : 41;
    memcpy(m, out_magic, 4);
    memcpy(m + 4, b->token, 16);
    m[20] = b->allocating ? 1 : 0;
    wbe32(m + 21, b->id);
    if (!b->allocating) memcpy(m + 25, b->addr, 16);
    cx_err e = cx_udp_send(b->udp, m, n);
    cx_wipe(m + 4, 16);
    /* A refused or failed send is retried on the normal schedule; the
     * request deadline bounds it. */
    if (e == CX_OK && !b->sent) {
        b->sent = true;
        b->started = true;
        b->first_sent = now;
    }
    b->retry = cx_later(now, b->backoff);
    if (!b->ready) {
        b->backoff *= 2;
        if (b->backoff > I4_RETRY_MAX) b->backoff = I4_RETRY_MAX;
    }
}

/* A control reply (kind 0 status / kind 1 address), length already exact. */
static void on_control(cx_i4t6 *b, const uint8_t *p, size_t n, cx_ns now) {
    if (!b->pending || !b->sent || be32(p + 5) != b->id) return;   /* stale or foreign */
    if (p[4] == 0) {
        uint8_t st = p[9];
        if (st != CX_I4T6_ST_OK) {
            if (!b->ready && !b->allocating && !b->fallback_used) {
                /* Saved claim refused (expired, taken, ...): one fresh allocation. */
                b->fallback_used = true;
                next_id(b);
                memset(b->addr, 0, 16);
                start_request(b, true, now, I4_RETRY0);
                b->deadline = cx_later(now, I4_TIMEOUT);
                return;
            }
            fail(b, CX_E_REJECT, st);
            return;
        }
        if (b->allocating) return;          /* ALLOCATE needs an address reply */
    } else {
        (void)n;
        if (b->allocating) {
            if (!global6(p + 9)) { fail(b, CX_E_MALFORMED, 0); return; }
            memcpy(b->addr, p + 9, 16);
        } else if (memcmp(p + 9, b->addr, 16) != 0) {
            return;                         /* a claim/renew answered with another address */
        }
    }
    cx_ns expires = cx_later(b->first_sent, I4_LEASE);
    if (now >= expires) { fail(b, CX_E_CLOSED, 0); return; }
    b->ready = true;
    b->pending = false;
    b->allocating = false;
    b->deadline = expires;
    b->renew = cx_later(b->first_sent, I4_RENEW);
}

/* A carried IPv6 packet (after the 4 magic bytes), n bytes. */
static void on_data(cx_i4t6 *b, const uint8_t *p, size_t n) {
    if (!b->ready || n < 48 || n > I4_MAX_PACKET) goto drop;
    size_t ulen = n - 40;
    if ((p[0] >> 4) != 6 || p[6] != 17 || p[7] == 0 || be16(p + 4) != ulen) goto drop;
    if (memcmp(p + 24, b->addr, 16) != 0 || !global6(p + 8)) goto drop;
    uint16_t sport = be16(p + 40), dport = be16(p + 42);
    if (sport == 0 || dport == 0 || be16(p + 44) != ulen || be16(p + 46) == 0) goto drop;
    if (udp6_check(p, ulen) != 0) goto drop;
    if (b->count == I4_QUEUE) {
        /* Full: drop the oldest so an unread port cannot starve the others. */
        b->dropped++;
        do { b->head = (b->head + 1) % I4_QUEUE; b->count--; }
        while (b->count && b->q[b->head].dport == 0);
    }
    i4_slot *s = &b->q[(b->head + b->count) % I4_QUEUE];
    s->dport = dport;
    s->sport = sport;
    s->len = (uint16_t)(ulen - 8);
    memcpy(s->src, p + 8, 16);
    memcpy(s->data, p + 48, ulen - 8);
    b->count++;
    return;
drop:
    b->dropped++;
}

static void ingest(cx_i4t6 *b, const uint8_t *p, size_t n, cx_ns now) {
    if (n < 5 || memcmp(p, in_magic, 4) != 0) { b->dropped++; return; }
    uint8_t kind = p[4];
    if (kind == 0 || kind == 1) {
        if (n != (kind == 0 ? 10u : 25u)) { b->dropped++; return; }
        on_control(b, p, n, now);
        return;
    }
    on_data(b, p + 4, n - 4);
}

void cx_i4t6_service(cx_i4t6 *b, cx_ns now) {
    if (b->why) return;
    if (now < b->now) { fail(b, CX_E_ARG, 0); return; }
    b->now = now;
    if (now >= b->deadline) { fail(b, b->ready ? CX_E_CLOSED : CX_E_TIMEOUT, 0); return; }
    for (int i = 0; i < I4_BUDGET; i++) {
        size_t n = 0;
        cx_err e = cx_udp_recv(b->udp, b->rx, sizeof b->rx, &n);
        if (e) break;           /* AGAIN, or a transient ICMP error on the socket */
        if (n > I4_RX_CAP - 1) { b->dropped++; continue; }
        ingest(b, b->rx, n, now);
        if (b->why) return;
    }
    if (b->ready && !b->pending && now >= b->renew) {
        next_id(b);
        start_request(b, false, now, I4_RETRY_RENEW);
    }
    if (b->pending && now >= b->retry) send_control(b, now);
}

cx_ns cx_i4t6_next_deadline(const cx_i4t6 *b) {
    if (b->why) return 0;
    cx_ns due = b->deadline;
    cx_ns t = b->pending ? b->retry : b->renew;
    return t < due ? t : due;
}

cx_i4t6_state cx_i4t6_state_get(const cx_i4t6 *b, cx_err *why) {
    if (b->why) {
        if (why) *why = b->why;
        return CX_I4T6_FAILED;
    }
    if (b->ready) return CX_I4T6_READY;
    return b->started ? CX_I4T6_ALLOCATING : CX_I4T6_IDLE;
}

uint8_t cx_i4t6_broker_status(const cx_i4t6 *b) { return b->status; }
uint64_t cx_i4t6_dropped(const cx_i4t6 *b) { return b->dropped; }

const uint8_t *cx_i4t6_address(const cx_i4t6 *b) { return b->ready ? b->addr : NULL; }

cx_err cx_i4t6_send(cx_i4t6 *b, uint16_t inner_src_port, const cx_ip *dst, uint16_t dst_port,
                    const uint8_t *p, size_t n) {
    if (b->why) return CX_E_CLOSED;
    if (!dst || inner_src_port == 0 || dst_port == 0 || !global6(dst->a) || (n && !p))
        return CX_E_ARG;
    if (n > CX_I4T6_MAX_PAYLOAD) return CX_E_TOO_LARGE;
    if (!b->ready) return CX_E_AGAIN;
    if (b->now >= b->deadline) return CX_E_CLOSED;   /* expiry noticed at next service */
    uint8_t pkt[20 + I4_MAX_PACKET];
    uint8_t *ip = pkt + 20;
    uint16_t ulen = (uint16_t)(n + 8);
    memcpy(pkt, out_magic, 4);
    memcpy(pkt + 4, b->token, 16);
    ip[0] = 0x60; ip[1] = 0; ip[2] = 0; ip[3] = 0;
    wbe16(ip + 4, ulen);
    ip[6] = 17;
    ip[7] = 64;
    memcpy(ip + 8, b->addr, 16);
    memcpy(ip + 24, dst->a, 16);
    wbe16(ip + 40, inner_src_port);
    wbe16(ip + 42, dst_port);
    wbe16(ip + 44, ulen);
    ip[46] = 0; ip[47] = 0;
    if (n) memcpy(ip + 48, p, n);
    uint16_t c = udp6_check(ip, ulen);
    wbe16(ip + 46, c ? c : 0xffff);
    cx_err e = cx_udp_send(b->udp, pkt, 20 + 40 + (size_t)ulen);
    cx_wipe(pkt + 4, 16);
    return e;
}

cx_err cx_i4t6_recv(cx_i4t6 *b, uint16_t port, uint8_t *buf, size_t cap, size_t *n,
                    cx_ip *src, uint16_t *src_port) {
    if (b->why) return CX_E_CLOSED;
    for (uint32_t i = 0; i < b->count; i++) {
        i4_slot *s = &b->q[(b->head + i) % I4_QUEUE];
        if (s->dport != port || port == 0) continue;
        s->dport = 0;
        while (b->count && b->q[b->head].dport == 0) {
            b->head = (b->head + 1) % I4_QUEUE;
            b->count--;
        }
        if (s->len > cap) return CX_E_TOO_LARGE;
        if (s->len) memcpy(buf, s->data, s->len);
        *n = s->len;
        if (src) memcpy(src->a, s->src, 16);
        if (src_port) *src_port = s->sport;
        return CX_OK;
    }
    return CX_E_AGAIN;
}

void cx_i4t6_close(cx_i4t6 *b) {
    if (!b) return;
    if (b->udp) cx_udp_close(b->udp);
    cx_wipe(b->token, sizeof b->token);
    free(b);
}
