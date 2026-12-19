/* Receive moderation (Rust b85a745, 4e1fed8 stp.rs RxModeration). */
#include <stdio.h>
#include <string.h>
#include "stp_internal.h"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

/* datagrams every gap ns from t for n ns, one pass each, path min RTT rtt */
static uint64_t feed(stp_rxmod *m, uint64_t t, uint64_t n, uint64_t gap, uint64_t rtt)
{
    for (uint64_t e = t + n; t < e; t += gap) { stp_rxmod_path(m, rtt); stp_rxmod_drained(m, t, 1); }
    return t;
}

int main(void)
{
    const uint64_t MS = 1000000ull, US = 1000ull;
    stp_rxmod m;
    /* steady 20 us gaps on a 50 ms path: two busy epochs, then hold 32 gaps */
    stp_rxmod_init(&m);
    uint64_t t = feed(&m, 10 * MS, 4 * MS, 20 * US, 50 * MS);
    CHECK(stp_rxmod_hold_ns(&m, t, UINT64_MAX) == 640 * US);
    CHECK(stp_rxmod_hold_ns(&m, t, 500 * US) == 500 * US);        /* the active quantum caps it */
    CHECK(stp_rxmod_hold_ns(&m, t, 200 * US) == 0);               /* a cap under 250 us: no hold */
    /* sparse traffic (1 ms gaps) is not held */
    stp_rxmod_init(&m);
    t = feed(&m, 10 * MS, 10 * MS, 1 * MS, 50 * MS);
    CHECK(stp_rxmod_hold_ns(&m, t, UINT64_MAX) == 0);
    /* a short burst (< two epochs) is not held */
    stp_rxmod_init(&m);
    t = feed(&m, 10 * MS, 1 * MS, 20 * US, 50 * MS);
    CHECK(stp_rxmod_hold_ns(&m, t, UINT64_MAX) == 0);
    /* very dense: clamped to the 1 ms maximum; 1 us gaps: 32 us -> the 250 us minimum */
    stp_rxmod_init(&m);
    t = feed(&m, 10 * MS, 4 * MS, 100 * US, 50 * MS);
    CHECK(stp_rxmod_hold_ns(&m, t, UINT64_MAX) == 1 * MS);
    stp_rxmod_init(&m);
    t = feed(&m, 10 * MS, 4 * MS, 1 * US, 50 * MS);
    CHECK(stp_rxmod_hold_ns(&m, t, UINT64_MAX) == 250 * US);
    /* 4e1fed8: at most min RTT / 8; a LAN path (1 ms RTT) is never held */
    stp_rxmod_init(&m);
    t = feed(&m, 10 * MS, 4 * MS, 20 * US, 4 * MS);
    CHECK(stp_rxmod_hold_ns(&m, t, UINT64_MAX) == 500 * US);
    stp_rxmod_init(&m);
    t = feed(&m, 10 * MS, 4 * MS, 20 * US, 1 * MS);
    CHECK(stp_rxmod_hold_ns(&m, t, UINT64_MAX) == 0);
    /* the stream stops: 500 us after the last datagram no hold */
    stp_rxmod_init(&m);
    t = feed(&m, 10 * MS, 4 * MS, 20 * US, 50 * MS);
    CHECK(stp_rxmod_hold_ns(&m, t + 500 * US, UINT64_MAX) == 0);
    printf("stp_rxmod: %d checks, %d failures\n", checks, fails);
    return fails != 0;
}
