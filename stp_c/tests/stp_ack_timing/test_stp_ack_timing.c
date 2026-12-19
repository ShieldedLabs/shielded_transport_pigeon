/* ACK deadlines (Rust src/wire.rs AckReceiver::receive_with_rtt and
 * PROTOCOL.md "ACK timing"):
 *  - before the first RTT sample the RTT is 0, so t = max(1 ms, n x mean gap)
 *    and not the 10 ms of a 100 ms fallback; after it, t = RTT_mean / 8;
 *  - a CE-marked receipt is due at once, but never sooner after the last ACK
 *    than max(reorder, min(n x mean gap, t)), reorder = max(RTT/16, 1 ms);
 *  - a sequence gap is due reorder after it opened, at once when 16 later
 *    packets arrived (n >= 8 is usually sooner), not early when it fills.
 * The sealed send is wrapped (-Wl,--wrap=stp_seal_send) to count ACKs. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "stp_tx.h"

static int sent;

cx_err __wrap_stp_seal_send(stp_assoc *a, int space, const uint8_t *pt, size_t ptlen,
                            cx_ns now, uint64_t *n)
{
    (void)a; (void)space; (void)pt; (void)ptlen; (void)now;
    sent++; *n = 0;
    return CX_OK;
}

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); \
    printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static stp_assoc assoc;
static struct stp_tx *tx;

/* A fresh receiver; rtt_mean in 100 us units, UINT16_MAX = no sample yet. */
static stp_assoc *fresh(uint16_t rtt_mean)
{
    stp_assoc *a = &assoc;
    memset(a, 0, sizeof *a);
    stp_ack_init(a);
    a->state = STP_A_CONNECTED;
    tx->cc.s.rtt_mean = rtt_mean;
    a->txs = tx;
    return a;
}

/* Packets first..last (inclusive) every gap from t, ACKing whenever due. */
static cx_ns feed(stp_assoc *a, uint64_t first, uint64_t last, cx_ns t, cx_ns gap)
{
    for (uint64_t s = first; s <= last; s++, t += gap) {
        cx_ns due = stp_ack_deadline(a);
        if (due <= t) stp_ack_service(a, due);
        stp_ack_record(a, s, 1204, false, t);
    }
    return t - gap;
}

/* An ACK at now. The residual feedback repeat (Rust feedback_deadline, a
 * separate timer there) is cleared: these checks are of receive deadlines. */
static void ack_now(stp_assoc *a, cx_ns now)
{
    int before = sent;
    a->ack.due = now;
    stp_ack_service(a, now);
    CHECK(sent == before + 1, "an ACK was sent");
    a->ack.due = STP_NEVER;
}

int main(void)
{
    tx = calloc(1, sizeof *tx);
    if (!tx) return 1;
    const cx_ns T0 = 1000000000;

    /* The first receipt is due at once. */
    {
        stp_assoc *a = fresh(UINT16_MAX);
        stp_ack_record(a, 0, 1204, false, T0);
        CHECK(stp_ack_deadline(a) == T0, "first receipt due now");
    }
    /* No RTT sample yet: 100 us apart, t is about n x mean gap (~1 ms). */
    {
        stp_assoc *a = fresh(UINT16_MAX);
        cx_ns t = feed(a, 0, 59, T0, 100000);
        ack_now(a, t);
        t += 100000;
        stp_ack_record(a, 60, 1204, false, t);
        cx_ns d = stp_ack_deadline(a) - t;
        CHECK(d > 0 && d <= CX_MS(2), "ACK delay before the first RTT %llu ns", (unsigned long long)d);
    }
    /* RTT_mean 20 ms: t = 2.5 ms. */
    {
        stp_assoc *a = fresh(200);
        cx_ns t = feed(a, 0, 59, T0, 100000);
        ack_now(a, t);
        t += 100000;
        stp_ack_record(a, 60, 1204, false, t);
        cx_ns d = stp_ack_deadline(a) - t;
        CHECK(d == (cx_ns)2500000, "ACK delay at RTT 20 ms %llu ns", (unsigned long long)d);
    }
    /* At 2 ms per packet t is 10 ms (n x gap capped); CE comes early. */
    {
        stp_assoc *a = fresh(UINT16_MAX);
        cx_ns t = feed(a, 0, 40, T0, CX_MS(2));
        ack_now(a, t);
        cx_ns last = t;
        t += CX_MS(2);
        stp_ack_record(a, 41, 1204, false, t);
        CHECK(stp_ack_deadline(a) - t == CX_MS(10), "plain delay 10 ms, got %llu",
              (unsigned long long)(stp_ack_deadline(a) - t));
        t += CX_MS(9);                         /* past the guard (10 ms) */
        stp_ack_record(a, 42, 1204, true, t);
        CHECK(stp_ack_deadline(a) == t, "CE due at once (%llu late)",
              (unsigned long long)(stp_ack_deadline(a) - t));
        CHECK(a->ack.cum_ce == 1, "CE counted");
        /* CE right after an ACK waits for the guard: max(1 ms, min(n x gap, t)). */
        ack_now(a, t);
        last = t;
        t += 100000;
        stp_ack_record(a, 43, 1204, true, t);
        CHECK(stp_ack_deadline(a) == last + CX_MS(10), "CE guard after the last ACK, due +%llu",
              (unsigned long long)(stp_ack_deadline(a) - last));
    }
    /* A sequence gap is due reorder (1 ms before an RTT) after it opened. */
    {
        stp_assoc *a = fresh(UINT16_MAX);
        cx_ns t = feed(a, 0, 40, T0, CX_MS(2));
        ack_now(a, t);
        t += CX_MS(20);                        /* past the guard */
        stp_ack_record(a, 42, 1204, false, t); /* 41 missing */
        CHECK(stp_ack_deadline(a) == t + CX_MS(1), "gap due after reorder, +%llu",
              (unsigned long long)(stp_ack_deadline(a) - t));
        CHECK(a->ack.has_gap && a->ack.gap_seq == 41, "gap at 41");
        stp_ack_record(a, 41, 1204, false, t + 100000);   /* filled in time */
        CHECK(!a->ack.has_gap, "gap filled");
    }
    /* RTT 40 ms: reorder 2.5 ms; 16 packets past the hole are due at once. */
    {
        stp_assoc *a = fresh(400);
        cx_ns t = feed(a, 0, 40, T0, CX_MS(2));
        ack_now(a, t);
        t += CX_MS(20);
        cx_ns opened = t;
        stp_ack_record(a, 42, 1204, false, t);
        CHECK(stp_ack_deadline(a) == opened + (cx_ns)2500000, "gap reorder RTT/16, +%llu",
              (unsigned long long)(stp_ack_deadline(a) - opened));
        uint64_t s = 43;
        for (; s < 57; s++) stp_ack_record(a, s, 1204, false, t += 10000);
        stp_ack_record(a, s, 1204, false, t += 10000);
        CHECK(stp_ack_deadline(a) <= t, "16 past the hole: due");
    }
    /* A gap left by an earlier, still-open hole keeps its first time. */
    {
        stp_assoc *a = fresh(UINT16_MAX);
        cx_ns t = feed(a, 0, 40, T0, CX_MS(2));
        ack_now(a, t);
        t += CX_MS(20);
        stp_ack_record(a, 42, 1204, false, t);
        stp_ack_record(a, 44, 1204, false, t + 200000);   /* 41, 43 missing */
        stp_ack_record(a, 41, 1204, false, t + 400000);   /* oldest now 43 */
        CHECK(a->ack.has_gap && a->ack.gap_seq == 43, "gap moves to 43");
        CHECK(stp_ack_deadline(a) == t + CX_MS(1), "deadline from the first gap time");
    }
    free(tx);
    if (fails) return 1;
    printf("ok stp_ack_timing\n");
    return 0;
}
