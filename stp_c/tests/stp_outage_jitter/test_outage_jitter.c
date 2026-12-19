/* Host test: outage probe gaps jittered to [3/4, 5/4) of the ladder step
 * (Rust stp_rust a3d8208, OutageState::probe_sent), with Rust's splitmix64.
 * The exact 250 ms * 2^k / 3.9 s ladder is a multiple of 50 ms, so against
 * periodic 50 ms burst loss every probe after one that hit a burst hit one
 * too. White box: it includes live.c.
 */
#include "../../core/stp/live.c"
#include <stdio.h>

static int fails, checks;
#define CHECK(c, ...)                                                   \
    do {                                                                \
        checks++;                                                       \
        if (!(c)) {                                                     \
            fails++;                                                    \
            printf("FAIL %s:%d: ", __func__, __LINE__);                 \
            printf(__VA_ARGS__);                                        \
            printf("\n");                                               \
        }                                                               \
    } while (0)

int main(void)
{
    /* the same function as Rust's splitmix64 */
    CHECK(splitmix64(0) == 0xe220a8397b1dcdafull, "splitmix64(0)");
    CHECK(splitmix64(1000000007) == 0x01166638885f5f0eull, "splitmix64(1000000007)");

    /* every gap in [3/4, 5/4) of its step, equal to Rust's formula */
    for (int st = 0; st < 5; st++) {
        cx_ns step = outage_ladder[st];
        for (uint64_t i = 0; i < 2000; i++) {
            cx_ns now = CX_SEC(5) + i * 7919 * 13000u;
            cx_ns g = outage_gap(step, now);
            CHECK(g >= step - step / 4 && g < step + step / 4, "gap %llu of step %llu",
                  (unsigned long long)g, (unsigned long long)step);
            CHECK(g == step - step / 4 + splitmix64(now) % (step / 2), "formula");
        }
    }
    CHECK(outage_gap(1, 123) == 1, "a step too short to halve");

    /* no phase lock: start a probe ladder inside a 4 ms burst window of a
     * 50 ms schedule; the old ladder keeps every probe there, the jittered
     * one leaves it */
    cx_ns t_old = CX_SEC(10), t_new = CX_SEC(10);
    int old_in = 0, new_in = 0, n = 12;
    for (int k = 0; k < n; k++) {
        int st = k < 4 ? k : 4;
        old_in += (t_old % CX_MS(50)) < CX_MS(4);
        new_in += (t_new % CX_MS(50)) < CX_MS(4);
        t_old += outage_ladder[st];
        t_new += outage_gap(outage_ladder[st], t_new);
    }
    CHECK(old_in == n, "the fixed ladder stays in the burst (%d of %d)", old_in, n);
    CHECK(new_in < n / 2, "the jittered ladder leaves it (%d of %d in)", new_in, n);

    printf("stp_outage_jitter: %d checks, %d failures\n", checks, fails);
    return fails != 0;
}
