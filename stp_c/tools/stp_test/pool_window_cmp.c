/* pool_window_cmp: replays the same pseudo-random scenario as the Rust
 * harness (Rust pool_window.rs + the same xorshift driver) and prints one
 * line per pass; the outputs must be identical. */
#include "pool_window.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

static uint64_t rs;
static uint64_t rn(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static void opt(bool has, uint64_t v) { if (has) printf("Some(%" PRIu64 ")", v); else printf("None"); }

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    rs = strtoull(argv[1], NULL, 10);
    pw_window w; pw_init(&w, 1530);
    size_t nc = 1 + (size_t)(rn() % 5);
    uint64_t st[5][8] = {{0}};
    uint64_t now = 1000000000ull, acked_total = 0, refusals = 0;
    for (int step = 0; step < 3000; step++) {
        now += 1000000 + rn() % 20000000;
        pw_view views[5];
        for (size_t i = 0; i < nc; i++) {
            uint64_t *s = st[i];
            uint64_t sent = rn() % 30; s[2] += sent; s[3] += sent * (200 + rn() % 1330);
            uint64_t ack = rn() % 4 == 0 ? 0 : rn() % 30; s[0] += ack; acked_total += ack * 1500;
            if (rn() % 7 == 0) s[1] += rn() % 4;
            if (ack > 0) s[4] = now;
            s[5] = rn() % 100; s[6] = 1000000 + rn() % 300000000; s[7] = 1000000 + rn() % 100000000;
            bool active = rn() % 5 != 0;
            uint64_t srtt = rn() % 9 == 0 ? 0 : s[6];
            views[i] = (pw_view){ .key = i * 7 + 3, .active = active, .base_ns = s[7], .srtt_ns = srtt,
                .acked_bytes = s[0] * 1500, .lost = s[1], .last_ack_ns = s[4], .sent_bytes = s[3], .sent_pkts = s[2],
                .inflight_pkts = s[5], .acked_pkts = s[0] };
        }
        if (rn() % 3 == 0) refusals++;
        int64_t b;
        bool g = pw_pass(&w, now, views, nc, acked_total, refusals, &b);
        printf("%d ", step);
        if (g) printf("Some(%" PRId64 ")", b); else printf("None");
        printf(" ");
        uint64_t f; bool hf = pw_floor_pps(&w, &f); opt(hf, f); printf(" ");
        bool hh = pw_handoff_pps(&w, &f); opt(hh, f); printf("\n");
    }
    pw_free(&w);
    return 0;
}
