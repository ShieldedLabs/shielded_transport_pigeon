/*
 * rxmod.c -- receive moderation (Rust b85a745, 4e1fed8 stp.rs RxModeration).
 *
 * A steady inbound stream spaced by a bottleneck arrives one datagram at a
 * time. While datagrams have arrived steadily for a while (two 1 ms epochs
 * in a row, each with a mean gap of at most 500 us), the pump's wait ignores
 * the datagram sockets for a hold of 32 mean gaps and the next pass drains
 * the batch queued in the kernel. The hold is clamped to [250 us, the active
 * connections' pacing quantum (<= 1 ms)] and to an eighth of the smallest
 * min RTT of the connections served in this and the previous epoch; a hold
 * that would have to be shorter than 250 us is skipped, not shortened.
 * Sparse traffic and bursts shorter than two epochs are not held. ACK
 * timers and other deadlines still end a hold (cx_stp_next_deadline).
 */
#include <string.h>
#include "stp_internal.h"
#include "stp_cc.h"

#define RX_MOD_EPOCH_NS 1000000ull
#define RX_MOD_BUSY_EPOCHS 2
#define RX_MOD_BATCH 32ull
#define RX_MOD_MIN_NS CC_PACE_MIN_WAIT_NS
#define RX_MOD_MAX_NS CC_PACE_QUANTUM_NS
#define RX_MOD_RTT_DIV 8ull
#define RX_MOD_STEADY_GAP_NS 500000ull

void stp_rxmod_init(stp_rxmod *m)
{
    memset(m, 0, sizeof *m);
    m->rtt = m->prev_rtt = UINT64_MAX;
}

/* A connection with this min RTT (UINT64_MAX: none measured) is served. */
void stp_rxmod_path(stp_rxmod *m, uint64_t min_rtt_ns)
{
    if (min_rtt_ns < m->rtt) m->rtt = min_rtt_ns;
}

static void roll(stp_rxmod *m, uint64_t now)
{
    uint64_t span = now > m->epoch_start ? now - m->epoch_start : 0;
    if (span < RX_MOD_EPOCH_NS) return;
    m->prev_rtt = m->rtt;
    m->rtt = UINT64_MAX;
    /* an epoch not followed at once by the next one breaks the run */
    bool steady = span < 2 * RX_MOD_EPOCH_NS && m->count > 0;
    m->gap = steady ? span / m->count : UINT64_MAX;
    if (steady && m->gap <= RX_MOD_STEADY_GAP_NS) { if (m->busy < UINT8_MAX) m->busy++; }
    else m->busy = 0;
    m->count = 0;
    m->epoch_start = now;
}

/* A pass read `packets` datagrams. */
void stp_rxmod_drained(stp_rxmod *m, uint64_t now, uint64_t packets)
{
    if (packets == 0) return;
    roll(m, now);
    m->count += packets;
    m->last_rx = now;
}

/* How long the next wait may ignore the datagram sockets; 0 = not at all.
 * cap: the shortest pacing quantum of the active connections. */
uint64_t stp_rxmod_hold_ns(stp_rxmod *m, uint64_t now, uint64_t cap)
{
    roll(m, now);
    if (m->busy < RX_MOD_BUSY_EPOCHS || (now > m->last_rx ? now - m->last_rx : 0) >= RX_MOD_STEADY_GAP_NS)
        return 0;
    uint64_t rtt = m->rtt < m->prev_rtt ? m->rtt : m->prev_rtt;
    if (cap > RX_MOD_MAX_NS) cap = RX_MOD_MAX_NS;
    if (rtt / RX_MOD_RTT_DIV < cap) cap = rtt / RX_MOD_RTT_DIV;
    if (cap < RX_MOD_MIN_NS) return 0;
    uint64_t h = m->gap > UINT64_MAX / RX_MOD_BATCH ? UINT64_MAX : m->gap * RX_MOD_BATCH;
    return h < RX_MOD_MIN_NS ? RX_MOD_MIN_NS : h > cap ? cap : h;
}
