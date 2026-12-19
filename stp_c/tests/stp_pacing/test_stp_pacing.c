/* Batched pacing (Rust 0554cbe startup::BytePacing batch/cap/grant/
 * batch_wait_ns, pace_quantum_ns) and the gate-refused idle grant. */
#include <stdio.h>
#include <string.h>
#include "stp_cc.h"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)

int main(void)
{
    const uint64_t MS = 1000000ull, TU = 1200;
    const uint64_t charge = cc_network_charge(TU) * 1000000;
    /* quantum: an eighth of the base RTT within [250 us, 1 ms]; unknown: 1 ms */
    CHECK(cc_pace_quantum_ns(0) == 1000000);
    CHECK(cc_pace_quantum_ns(4 * MS) == 500000);
    CHECK(cc_pace_quantum_ns(1 * MS) == 250000);
    CHECK(cc_pace_quantum_ns(100 * MS) == 1000000);
    /* batch: a quantum at the rate, at least a packet, at most 64 KiB */
    const uint64_t r10k = 10000 * 1000000ull;
    CHECK(cc_pacing_batch(r10k, TU, MS) == 10 * charge);
    CHECK(cc_pacing_batch(100 * 1000000ull, TU, MS) == charge);
    CHECK(cc_pacing_batch(1000000 * 1000000ull, TU, MS) == 64ull * 1024 * 1000000);
    /* cap: a batch plus 1 ms of wake slack, never below four packets */
    CHECK(cc_pacing_cap(r10k, TU, MS) == 20 * charge);
    CHECK(cc_pacing_cap(r10k, TU, 250000) == 12 * charge + charge / 2);
    CHECK(cc_pacing_cap(100 * 1000000ull, TU, MS) == 4 * charge);
    /* grant: backlogged credit fills to the cap, idle (app-limited or
     * refused at the pool gate) to one packet */
    cc_pacing p;
    memset(&p, 0, sizeof p);
    p.last_ns = MS;
    CHECK(cc_pacing_grant(&p, r10k, TU, 1000 * MS, false, MS) == 20);
    CHECK(p.credit == 20 * charge);
    memset(&p, 0, sizeof p);
    p.last_ns = MS;
    CHECK(cc_pacing_grant(&p, r10k, TU, 1000 * MS, true, MS) == 1);
    CHECK(p.credit == charge);
    /* batch wait: time until a batch accrues; debt takes half while it lasts */
    memset(&p, 0, sizeof p);
    CHECK(cc_pacing_batch_wait_ns(&p, r10k, TU, MS) == MS + 1);
    p.debt = 100 * charge;
    CHECK(cc_pacing_batch_wait_ns(&p, r10k, TU, MS) == 2 * MS + 1);
    p.debt = 0;
    p.credit = 10 * charge;
    CHECK(cc_pacing_batch_wait_ns(&p, r10k, TU, MS) == 0);
    p.credit = 5 * charge;
    CHECK(cc_pacing_batch_wait_ns(&p, r10k, TU, MS) == MS / 2 + 1);
    printf("stp_pacing: %d checks, %d failures\n", checks, fails);
    return fails != 0;
}
