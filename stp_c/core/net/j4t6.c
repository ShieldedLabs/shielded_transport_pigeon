/* j4t6.c -- the J4T6 relay client: IPv6 UDP datagrams carried inside UDP
 * through a relay (wire format, timers and behaviour: cx_j4t6.h; protocol:
 * lingua_brevis cōdex_infra/j4t6_protocol.txt). Single owner, net thread.
 * The Eight client (the_browser src/net/j4t6.8) was read to keep the two
 * clients' timers and relay choice alike. */
#include "cx_j4t6.h"
#include "cx_crypto.h"

#include <stdlib.h>
#include <string.h>

#define J_PING_WAIT      CX_SEC(1)     /* one PING round */
#define J_PING_ROUNDS    2
#define J_BIND_FIRST     CX_SEC(1)     /* BIND retry: 1, 2, 4, 8 ... s */
#define J_BIND_CAP       CX_SEC(30)
#define J_FAILOVER       CX_SEC(7)     /* unanswered BIND: next relay */
#define J_KEEP_FAILOVER  CX_SEC(30)    /* unanswered keepalive: next relay */
#define J_KEEPALIVE      CX_SEC(20)    /* + 0-10 s jitter */
#define J_KEEP_JITTER_MS 10000u

static const uint8_t MAGIC_C[4] = {0x22, 0x04, 0x38, 0x06};
static const uint8_t MAGIC_R[4] = {0x22, 0x06, 0x38, 0x04};

#define V4(a, b, c, d) {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d}}
const cx_j4t6_relay cx_j4t6_published[CX_J4T6_PUBLISHED] = {
    {V4(5, 222, 88, 36), 27311},       /* infra-hel2 */
    {V4(5, 78, 196, 253), 24619},      /* infra-hil2 */
};

typedef struct jq_entry {
    cx_ip src;
    uint16_t sport, len;
    uint8_t tc;
    uint8_t data[CX_J4T6_MAX_PAYLOAD];
} jq_entry;

typedef struct jport {
    uint16_t port;                     /* 0 = free slot */
    uint32_t head, count;
    jq_entry *q;                       /* qcap entries */
} jport;

struct cx_j4t6 {
    cx_udp *u;
    cx_j4t6_relay relays[CX_J4T6_MAX_RELAYS];
    size_t nrelays;
    bool pin;
    uint8_t token[16];
    uint32_t qcap;

    cx_j4t6_state state;
    size_t cur;                        /* relay in use (BINDING/BOUND) */
    /* PINGING */
    int ping_round;
    cx_ns ping_deadline;
    uint32_t ping_id;                  /* this round's id (the same for every relay) */
    /* BIND */
    bool bind_wait;                    /* a BIND is unanswered */
    bool bind_keep;                    /* ... and it is a keepalive */
    cx_ns bind_since;                  /* first unanswered BIND of this run */
    cx_ns bind_next;                   /* next (re)send */
    cx_ns bind_backoff;
    uint32_t bind_id_lo, bind_id;      /* ids sent in this run */
    size_t tried;                      /* relays failed over since the last BOUND */
    /* BOUND */
    bool bound;
    cx_ip addr;
    uint64_t epoch;
    cx_ns last_tx;                     /* last packet to the relay */
    cx_ns keep_next;

    cx_j4t6_reason reason;
    cx_j4t6_relay reason_relay;
    bool more;
    uint32_t next_id;
    cx_j4t6_stats st;
    jport ports[CX_J4T6_MAX_PORTS];
    uint8_t pkt[CX_J4T6_MAX_PACKET + 64];
};

/* ------------------------------------------------------------ helpers */

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static bool global6(const cx_ip *ip) { return (ip->a[0] & 0xe0) == 0x20; }

static bool same_relay(const cx_j4t6_relay *r, const cx_ip *ip, uint16_t port)
{
    return r->port == port && memcmp(r->ip.a, ip->a, 16) == 0;
}

static uint32_t rnd32(void)
{
    uint8_t b[4] = {0};
    (void)cx_random(b, 4);
    return get32(b);
}

uint16_t cx_j4t6_checksum(const uint8_t *ip6, size_t ulen)
{
    uint64_t s = 0;
    for (int i = 8; i < 40; i += 2) s += (uint32_t)ip6[i] << 8 | ip6[i + 1];   /* src, dst */
    s += (uint32_t)(ulen >> 16) + (uint32_t)(ulen & 0xffff) + 17;
    const uint8_t *u = ip6 + 40;
    size_t i = 0;
    for (; i + 1 < ulen; i += 2) s += (uint32_t)u[i] << 8 | u[i + 1];
    if (i < ulen) s += (uint32_t)u[i] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)~s;
}

size_t cx_j4t6_build_control(uint8_t *out, const uint8_t token[16], uint8_t kind, uint32_t id)
{
    memcpy(out, MAGIC_C, 4);
    memcpy(out + 4, token, 16);
    out[20] = kind;
    put32(out + 21, id);
    return 25;
}

size_t cx_j4t6_build_data(uint8_t *out, size_t cap, const uint8_t token[16], const cx_ip *src,
                          const cx_ip *dst, uint16_t sport, uint16_t dport,
                          const uint8_t *p, size_t n, uint8_t tc)
{
    if (n > CX_J4T6_MAX_PAYLOAD || cap < 68 + n || !sport || !dport) return 0;
    memcpy(out, MAGIC_C, 4);
    memcpy(out + 4, token, 16);
    uint8_t *ip = out + 20;
    size_t ulen = 8 + n;
    ip[0] = (uint8_t)(0x60 | tc >> 4);
    ip[1] = (uint8_t)(tc << 4);
    ip[2] = ip[3] = 0;                                  /* flow label 0 */
    ip[4] = (uint8_t)(ulen >> 8);
    ip[5] = (uint8_t)ulen;
    ip[6] = 17;
    ip[7] = 64;
    memcpy(ip + 8, src->a, 16);
    memcpy(ip + 24, dst->a, 16);
    uint8_t *u = ip + 40;
    u[0] = (uint8_t)(sport >> 8); u[1] = (uint8_t)sport;
    u[2] = (uint8_t)(dport >> 8); u[3] = (uint8_t)dport;
    u[4] = (uint8_t)(ulen >> 8);  u[5] = (uint8_t)ulen;
    u[6] = u[7] = 0;
    if (n) memcpy(u + 8, p, n);
    uint16_t c = cx_j4t6_checksum(ip, ulen);
    if (!c) c = 0xffff;
    u[6] = (uint8_t)(c >> 8);
    u[7] = (uint8_t)c;
    return 20 + 40 + ulen;
}

uint16_t cx_j4t6_parse_data(const uint8_t *ip, size_t n, const cx_ip *address)
{
    if (n < 48 || n > CX_J4T6_MAX_PACKET || (ip[0] >> 4) != 6 || ip[6] != 17) return 0;
    size_t plen = (size_t)ip[4] << 8 | ip[5];
    if (plen != n - 40) return 0;
    if (address && memcmp(ip + 24, address->a, 16) != 0) return 0;
    const uint8_t *u = ip + 40;
    size_t ulen = (size_t)u[4] << 8 | u[5];
    uint16_t dport = (uint16_t)(u[2] << 8 | u[3]);
    if (ulen != plen || !dport || !(u[0] | u[1])) return 0;
    if (!(u[6] | u[7])) return 0;                       /* IPv6 forbids a zero checksum */
    if (cx_j4t6_checksum(ip, ulen) != 0) return 0;
    return dport;
}

const char *cx_j4t6_reason_name(cx_j4t6_reason r)
{
    switch (r) {
    case CX_J4T6_OK: return "ok";
    case CX_J4T6_TIMEOUT: return "timeout";
    case CX_J4T6_RESERVED: return "reserved";
    case CX_J4T6_FULL: return "full";
    case CX_J4T6_LOOP: return "loop";
    case CX_J4T6_ADDRESS: return "address";
    case CX_J4T6_IO: return "io";
    }
    return "?";
}

/* -------------------------------------------------------------- sending */

static cx_err send_relay(cx_j4t6 *c, size_t i, const uint8_t *p, size_t n, cx_ns now)
{
    const cx_j4t6_relay *r = &c->relays[i];
    cx_err e = c->u ? cx_udp_send_from(c->u, p, n, &r->ip, r->port, NULL, 0) : CX_E_CLOSED;
    if (e == CX_OK) {
        if (i == c->cur) c->last_tx = now;
    } else if (e != CX_E_AGAIN) {
        c->st.io_errors++;
    }
    return e;
}

static void note(cx_j4t6 *c, cx_j4t6_reason r, size_t relay)
{
    c->reason = r;
    c->reason_relay = c->relays[relay];
}

static void keep_schedule(cx_j4t6 *c)
{
    c->keep_next = c->last_tx + J_KEEPALIVE + CX_MS(rnd32() % J_KEEP_JITTER_MS);
}

static void send_bind(cx_j4t6 *c, cx_ns now)
{
    uint8_t b[25];
    c->bind_id = c->next_id++;
    if (!c->bind_wait) {
        c->bind_wait = true;
        c->bind_since = now;
        c->bind_id_lo = c->bind_id;
    }
    cx_j4t6_build_control(b, c->token, 0, c->bind_id);
    if (send_relay(c, c->cur, b, sizeof b, now) != CX_OK && c->reason == CX_J4T6_OK)
        note(c, CX_J4T6_IO, c->cur);
    c->bind_next = now + c->bind_backoff;
    c->bind_backoff = c->bind_backoff * 2 > J_BIND_CAP ? J_BIND_CAP : c->bind_backoff * 2;
    if (c->bound) keep_schedule(c);
}

/* Start binding relay i: an immediate BIND (or after a backoff once every
 * relay failed since the last BOUND, so FULL relays are not hammered). */
static void bind_start(cx_j4t6 *c, size_t i, cx_ns now)
{
    cx_ns wait = c->tried >= c->nrelays ? c->bind_backoff : 0;
    if (c->tried >= c->nrelays) c->tried = 0;
    if (i != c->cur || c->state == CX_J4T6_PINGING) c->bind_backoff = J_BIND_FIRST;
    c->cur = i;
    c->state = c->bound ? CX_J4T6_BOUND : CX_J4T6_BINDING;
    c->bind_wait = false;
    c->bind_keep = false;
    c->bind_next = now + wait;
    if (!wait) send_bind(c, now);
}

static void unbind_addr(cx_j4t6 *c)
{
    c->bound = false;
    c->state = CX_J4T6_BINDING;
}

static void failover(cx_j4t6 *c, cx_ns now)
{
    if (c->pin || c->nrelays < 2) {             /* stay: BIND keeps retrying */
        c->bind_wait = false;
        c->bind_next = now + c->bind_backoff;
        return;
    }
    c->st.failovers++;
    c->tried++;
    unbind_addr(c);
    bind_start(c, (c->cur + 1) % c->nrelays, now);
    CX_INFO("j4t6", "relay failover (%s)", cx_j4t6_reason_name(c->reason));
}

static void new_token(cx_j4t6 *c, cx_ns now)
{
    if (cx_random(c->token, 16) != 0) {
        note(c, CX_J4T6_IO, c->cur);
        return;
    }
    c->st.new_tokens++;
    unbind_addr(c);
    c->bind_wait = false;
    c->bind_backoff = J_BIND_FIRST;
    send_bind(c, now);
}

static void ping_round(cx_j4t6 *c, cx_ns now)
{
    uint8_t b[25];
    c->ping_id = c->next_id++;
    cx_j4t6_build_control(b, c->token, 2, c->ping_id);
    for (size_t i = 0; i < c->nrelays; i++) (void)send_relay(c, i, b, sizeof b, now);
    c->ping_deadline = now + J_PING_WAIT;
    c->ping_round++;
}

/* ------------------------------------------------------------ open/close */

cx_err cx_j4t6_open(const cx_j4t6_config *cfg, cx_ns now, cx_j4t6 **out)
{
    if (!out) return CX_E_ARG;
    *out = NULL;
    cx_j4t6_config d;
    memset(&d, 0, sizeof d);
    if (!cfg) cfg = &d;
    const cx_j4t6_relay *rl = cfg->relays;
    size_t nr = cfg->nrelays;
    if (!rl || !nr) {
        rl = cx_j4t6_published;
        nr = cfg->pin ? 1 : CX_J4T6_PUBLISHED;
    }
    if (nr > CX_J4T6_MAX_RELAYS || (cfg->pin && nr != 1)) return CX_E_ARG;
    if (cfg->queue_packets > CX_J4T6_QUEUE_MAX) return CX_E_ARG;
    static const uint8_t zero[16];
    for (size_t i = 0; i < nr; i++)
        if (!rl[i].port || !memcmp(rl[i].ip.a, zero, 16)) return CX_E_ARG;
    if (cfg->have_token && !memcmp(cfg->token, zero, 16)) return CX_E_ARG;
    cx_j4t6 *c = calloc(1, sizeof *c);
    if (!c) return CX_E_NOMEM;
    memcpy(c->relays, rl, nr * sizeof *rl);
    c->nrelays = nr;
    c->pin = cfg->pin;
    c->qcap = cfg->queue_packets ? cfg->queue_packets : CX_J4T6_QUEUE_DEFAULT;
    if (cfg->have_token) memcpy(c->token, cfg->token, 16);
    else if (cx_random(c->token, 16) != 0) {
        free(c);
        return CX_E_CRYPTO;
    }
    cx_err e = cx_udp_bind(0, &c->u);
    if (e != CX_OK) {
        cx_wipe(c, sizeof *c);
        free(c);
        return e;
    }
    c->next_id = rnd32();
    c->bind_backoff = J_BIND_FIRST;
    c->last_tx = now;
    if (nr == 1) {
        bind_start(c, 0, now);
    } else {
        c->state = CX_J4T6_PINGING;
        ping_round(c, now);
    }
    *out = c;
    return CX_OK;
}

void cx_j4t6_close(cx_j4t6 *c)
{
    if (!c) return;
    if (c->u) cx_udp_close(c->u);
    for (size_t i = 0; i < CX_J4T6_MAX_PORTS; i++) free(c->ports[i].q);
    cx_wipe(c, sizeof *c);
    free(c);
}

int cx_j4t6_fd(const cx_j4t6 *c) { return c && c->u ? cx_udp_fd(c->u) : -1; }
cx_j4t6_state cx_j4t6_state_get(const cx_j4t6 *c) { return c->state; }
bool cx_j4t6_more(const cx_j4t6 *c) { return c->more; }
uint64_t cx_j4t6_epoch(const cx_j4t6 *c) { return c->epoch; }
void cx_j4t6_stats_get(const cx_j4t6 *c, cx_j4t6_stats *out) { *out = c->st; }
void cx_j4t6_relay_get(const cx_j4t6 *c, cx_j4t6_relay *out) { *out = c->relays[c->cur]; }

bool cx_j4t6_address(const cx_j4t6 *c, cx_ip *address)
{
    if (!c->bound) return false;
    if (address) *address = c->addr;
    return true;
}

cx_j4t6_reason cx_j4t6_reason_get(const cx_j4t6 *c, cx_j4t6_relay *relay)
{
    if (relay) *relay = c->reason_relay;
    return c->reason;
}

/* ---------------------------------------------------------------- ports */

static jport *port_find(const cx_j4t6 *c, uint16_t port)
{
    if (!port) return NULL;
    for (size_t i = 0; i < CX_J4T6_MAX_PORTS; i++)
        if (c->ports[i].port == port) return (jport *)&c->ports[i];
    return NULL;
}

static size_t nports(const cx_j4t6 *c)
{
    size_t k = 0;
    for (size_t i = 0; i < CX_J4T6_MAX_PORTS; i++) k += c->ports[i].port != 0;
    return k;
}

cx_err cx_j4t6_bind(cx_j4t6 *c, uint16_t port, uint16_t *out)
{
    if (port && port_find(c, port)) return CX_E_STATE;
    jport *slot = NULL;
    for (size_t i = 0; i < CX_J4T6_MAX_PORTS && !slot; i++)
        if (!c->ports[i].port) slot = &c->ports[i];
    if (!slot) return CX_E_LIMIT;
    for (int i = 0; i < 256 && !port; i++) {
        uint16_t p = (uint16_t)(49152 + rnd32() % 16384);
        if (!port_find(c, p)) port = p;
    }
    if (!port) return CX_E_LIMIT;
    slot->q = malloc((size_t)c->qcap * sizeof *slot->q);
    if (!slot->q) return CX_E_NOMEM;
    bool first = nports(c) == 0;
    slot->port = port;
    slot->head = slot->count = 0;
    if (out) *out = port;
    /* keepalive starts with the first user: renew now if it is overdue */
    if (first && c->bound) {
        cx_ns now = cx_now();
        if (now >= c->last_tx + J_KEEPALIVE) c->keep_next = now;
        else keep_schedule(c);
    }
    return CX_OK;
}

void cx_j4t6_unbind(cx_j4t6 *c, uint16_t port)
{
    jport *p = port_find(c, port);
    if (!p) return;
    free(p->q);
    memset(p, 0, sizeof *p);
}

size_t cx_j4t6_queued(const cx_j4t6 *c, uint16_t port)
{
    const jport *p = port_find(c, port);
    return p ? p->count : 0;
}

static void flush_queues(cx_j4t6 *c)
{
    for (size_t i = 0; i < CX_J4T6_MAX_PORTS; i++) c->ports[i].head = c->ports[i].count = 0;
}

cx_err cx_j4t6_send_to(cx_j4t6 *c, uint16_t sport, const cx_ip *dst, uint16_t dport,
                       const uint8_t *p, size_t n, uint8_t tc)
{
    if (!port_find(c, sport) || !dport || !dst || !global6(dst)) return CX_E_ARG;
    if (n > CX_J4T6_MAX_PAYLOAD) return CX_E_TOO_LARGE;
    if (!c->bound) return CX_E_AGAIN;
    size_t k = cx_j4t6_build_data(c->pkt, sizeof c->pkt, c->token, &c->addr, dst, sport, dport,
                                  p, n, tc);
    if (!k) return CX_E_ARG;
    cx_err e = send_relay(c, c->cur, c->pkt, k, cx_now());
    if (e == CX_OK) c->st.tx_data++;
    return e;
}

cx_err cx_j4t6_recv_from(cx_j4t6 *c, uint16_t port, uint8_t *buf, size_t cap, size_t *n,
                         cx_ip *src, uint16_t *sport, uint8_t *tc)
{
    jport *p = port_find(c, port);
    if (!p) return CX_E_ARG;
    if (!p->count) return CX_E_AGAIN;
    jq_entry *q = &p->q[p->head];
    p->head = (p->head + 1) % c->qcap;
    p->count--;
    if (q->len > cap) return CX_E_TOO_LARGE;
    memcpy(buf, q->data, q->len);
    if (n) *n = q->len;
    if (src) *src = q->src;
    if (sport) *sport = q->sport;
    if (tc) *tc = q->tc;
    return CX_OK;
}

/* -------------------------------------------------------------- inbound */

static void on_data(cx_j4t6 *c, const uint8_t *ip, size_t n)
{
    uint16_t dport = c->bound ? cx_j4t6_parse_data(ip, n, &c->addr) : 0;
    if (!dport) {
        c->st.dropped_bad++;
        return;
    }
    jport *p = port_find(c, dport);
    if (!p) {
        c->st.dropped_unbound++;
        return;
    }
    if (p->count >= c->qcap) {
        c->st.dropped_full++;
        return;
    }
    jq_entry *q = &p->q[(p->head + p->count) % c->qcap];
    memcpy(q->src.a, ip + 8, 16);
    q->sport = (uint16_t)(ip[40] << 8 | ip[41]);
    q->tc = (uint8_t)((ip[0] & 0x0f) << 4 | ip[1] >> 4);
    q->len = (uint16_t)(n - 48);
    memcpy(q->data, ip + 48, q->len);
    p->count++;
    c->st.rx_data++;
}

static void on_bound(cx_j4t6 *c, const uint8_t *addr, cx_ns now)
{
    cx_ip a;
    memcpy(a.a, addr, 16);
    if (!global6(&a)) {
        note(c, CX_J4T6_ADDRESS, c->cur);
        failover(c, now);
        return;
    }
    if (!c->bound || memcmp(c->addr.a, a.a, 16) != 0) {
        if (c->epoch) c->st.address_changes++;
        c->epoch++;
        flush_queues(c);
        CX_INFO("j4t6", "bound %02x%02x:%02x%02x:%02x%02x:%02x%02x::/64 via relay %zu",
                a.a[0], a.a[1], a.a[2], a.a[3], a.a[4], a.a[5], a.a[6], a.a[7], c->cur);
    }
    c->addr = a;
    c->bound = true;
    c->state = CX_J4T6_BOUND;
    c->bind_wait = false;
    c->bind_keep = false;
    c->bind_backoff = J_BIND_FIRST;
    c->tried = 0;
    c->reason = CX_J4T6_OK;
    c->st.binds++;
    keep_schedule(c);
    (void)now;
}

static bool bind_id_ok(const cx_j4t6 *c, uint32_t id)
{
    return c->bind_wait && id - c->bind_id_lo <= c->bind_id - c->bind_id_lo;
}

void cx_j4t6_ingest(cx_j4t6 *c, const uint8_t *p, size_t n, const cx_ip *from, uint16_t port, cx_ns now)
{
    if (n < 9 || memcmp(p, MAGIC_R, 4) != 0) {
        c->st.dropped_bad++;
        return;
    }
    if (c->state == CX_J4T6_PINGING) {
        if (n == 9 && p[4] == 2 && get32(p + 5) == c->ping_id) {
            for (size_t i = 0; i < c->nrelays; i++)
                if (same_relay(&c->relays[i], from, port)) {
                    bind_start(c, i, now);              /* the first PONG: lowest RTT */
                    return;
                }
        }
        c->st.dropped_bad++;
        return;
    }
    if (n == 9 && p[4] == 2) return;            /* a late PONG (any relay): ignored */
    if (!same_relay(&c->relays[c->cur], from, port)) {
        c->st.dropped_bad++;
        return;
    }
    const uint8_t *b = p + 4;
    size_t k = n - 4;
    if ((b[0] >> 4) == 6) {
        on_data(c, b, k);
    } else if (b[0] == 0 && k == 21 && bind_id_ok(c, get32(b + 1))) {
        on_bound(c, b + 5, now);
    } else if (b[0] == 1 && k == 6 && bind_id_ok(c, get32(b + 1))) {
        switch (b[5]) {
        case 1:
            note(c, CX_J4T6_RESERVED, c->cur);
            new_token(c, now);
            break;
        case 2:
            note(c, CX_J4T6_FULL, c->cur);
            failover(c, now);
            break;
        case 3:
            note(c, CX_J4T6_LOOP, c->cur);
            failover(c, now);
            break;
        default:
            c->st.dropped_bad++;
        }
    } else if (!(b[0] == 0 && k == 21) && !(b[0] == 1 && k == 6)) {
        c->st.dropped_bad++;                    /* (an answer to an old BIND is ignored) */
    }
}

/* -------------------------------------------------------------- service */

static void timers(cx_j4t6 *c, cx_ns now)
{
    if (c->state == CX_J4T6_PINGING) {
        if (now < c->ping_deadline) return;
        if (c->ping_round < J_PING_ROUNDS) {
            ping_round(c, now);
            return;
        }
        note(c, CX_J4T6_TIMEOUT, 0);
        bind_start(c, 0, now);                          /* no PONG: the first relay */
        return;
    }
    if (c->bind_wait) {
        cx_ns limit = c->bind_keep ? J_KEEP_FAILOVER : J_FAILOVER;
        if (now >= c->bind_since + limit && !c->pin && c->nrelays > 1) {
            note(c, CX_J4T6_TIMEOUT, c->cur);
            failover(c, now);
            return;
        }
        if (now >= c->bind_next) {
            if (now >= c->bind_since + J_FAILOVER) note(c, CX_J4T6_TIMEOUT, c->cur);
            send_bind(c, now);
        }
        return;
    }
    if (!c->bound) {
        if (now >= c->bind_next) send_bind(c, now);
        return;
    }
    if (nports(c) && now >= c->keep_next) {
        c->bind_backoff = J_BIND_FIRST;
        send_bind(c, now);
        c->bind_keep = true;
    }
}

void cx_j4t6_service(cx_j4t6 *c, cx_ns now, uint32_t budget)
{
    if (!budget) budget = 4096;
    c->more = false;
    uint8_t *buf = c->pkt;
    uint32_t i = 0;
    for (; i < budget; i++) {
        size_t n = 0;
        cx_udp_meta m;
        cx_err e = cx_udp_recv_from(c->u, buf, sizeof c->pkt, &n, &m);
        if (e == CX_E_AGAIN) break;
        if (e != CX_OK) {
            if (e != CX_E_TOO_LARGE) {
                c->st.io_errors++;
                break;
            }
            c->st.dropped_bad++;
            continue;
        }
        cx_j4t6_ingest(c, buf, n, &m.peer, m.peer_port, now);
    }
    if (i == budget) c->more = true;
    timers(c, now);
}

cx_ns cx_j4t6_next_deadline(const cx_j4t6 *c)
{
    if (c->state == CX_J4T6_PINGING) return c->ping_deadline;
    if (c->bind_wait) {
        cx_ns d = c->bind_next;
        cx_ns f = c->bind_since + (c->bind_keep ? J_KEEP_FAILOVER : J_FAILOVER);
        if (!c->pin && c->nrelays > 1 && f < d) d = f;
        return d;
    }
    if (!c->bound) return c->bind_next;
    return nports(c) ? c->keep_next : (cx_ns)UINT64_MAX;
}

/* ------------------------------------------------------ persistent token */

#if defined(_WIN32)
cx_err cx_j4t6_token_load(const char *rel, uint8_t token[16])
{
    (void)rel;
    (void)token;
    return CX_E_UNSUPPORTED;
}
#else
cx_err cx_j4t6_token_load(const char *rel, uint8_t token[16])
{
    const cx_platform_vault *v = &cx_platform_get()->vault;
    if (!v->wrap || !v->unwrap) return CX_E_STATE;
    cx_buf b = {0};
    cx_err e = cx_file_read_all(rel, 4096, &b);
    if (e == CX_OK) {
        size_t n = 0;
        e = v->unwrap(v->self, b.p, b.n, token, 16, &n);
        cx_buf_free(&b);
        static const uint8_t zero[16];
        if (e == CX_OK && n == 16 && memcmp(token, zero, 16) != 0) return CX_OK;
        cx_wipe(token, 16);
        return e == CX_OK ? CX_E_MALFORMED : e;
    }
    if (e != CX_E_NOTFOUND) return e;
    if (cx_random(token, 16) != 0) return CX_E_CRYPTO;
    e = v->wrap(v->self, token, 16, &b);
    if (e == CX_OK) e = cx_file_write_atomic(rel, b.p, b.n, false);
    cx_buf_free(&b);
    if (e != CX_OK) cx_wipe(token, 16);
    return e;
}
#endif
