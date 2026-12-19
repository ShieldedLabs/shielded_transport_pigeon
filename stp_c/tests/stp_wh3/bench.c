/*
 * bench.c -- wh3.h encode / decode times at S = 1216 (run.sh BENCH=1):
 * encoder build (begin + step to ready), emitting K sources and 10%
 * repairs, and a decode with 5% of the sources lost (deferred, run to the
 * end), best of 5.
 */
#include "wh3.h"
#include "stp_pqfec.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    const uint32_t S = 1216, ks[] = { 256, 4096, 22000 };
    uint8_t blk[16384];
    for (size_t t = 0; t < 3; t++) {
        uint32_t len = ks[t] * S - 100, k = (uint32_t)pqf_block_count(len, S);
        uint8_t *unit = malloc(len), *out = malloc(len);
        for (uint32_t i = 0; i < len; i++) unit[i] = (uint8_t)(i * 2654435761u >> 13);
        double best_b = 1e18, best_e = 1e18, best_d = 1e18;
        for (int rep = 0; rep < 5; rep++) {
            cx_ns t0 = cx_now();
            wh3_encoder *e;
            if (wh3_encoder_begin(unit, len, S, &e) != CX_OK || wh3_encoder_step(e, UINT64_MAX) != 1) return 1;
            cx_ns t1 = cx_now();
            uint32_t nrep = k / 10 + 24;
            for (uint32_t id = 0; id < k + nrep; id++)
                if (!wh3_encode(e, id, blk, sizeof blk)) return 2;
            cx_ns t2 = cx_now();
            wh3_decoder *d;
            if (wh3_decoder_new(len, S, out, &d) != CX_OK) return 3;
            wh3_decoder_set_deferred(d, true);
            wh3_result r = WH3_NEED_MORE;
            cx_ns t3 = cx_now();
            for (uint32_t id = 0; r != WH3_DONE && id < k + nrep; id++) {
                if (id < k && id % 20 == 7) continue;
                size_t n = wh3_encode(e, id, blk, sizeof blk);
                r = wh3_decode(d, id, blk, n);
                while (r == WH3_NEED_MORE && wh3_decoder_pending(d)) r = wh3_decoder_run(d, UINT64_MAX);
            }
            cx_ns t4 = cx_now();
            if (r != WH3_DONE || wh3_recover(d, out) != CX_OK || memcmp(out, unit, len)) return 4;
            wh3_decoder_free(d);
            wh3_encoder_free(e);
            double b = (t1 - t0) / 1e6, en = (t2 - t1) / 1e6, de = (t4 - t3) / 1e6;
            if (b < best_b) best_b = b;
            if (en < best_e) best_e = en;
            if (de < best_d) best_d = de;
        }
        uint64_t h, m;
        wh3_plan_cache_stats(&h, &m);
        printf("K=%5u S=%u: encoder build %.3f ms, emit K+%u %.3f ms, decode (5%% loss, incl. re-emitting) %.3f ms  [plan cache %llu/%llu]\n",
               k, S, best_b, k / 10 + 24, best_e, best_d, (unsigned long long)h, (unsigned long long)m);
        free(unit);
        free(out);
    }
    return 0;
}
