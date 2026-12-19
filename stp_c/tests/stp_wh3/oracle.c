/*
 * oracle.c -- Wirehair V3 C codec against the Rust codec: prints the same
 * lines as gen_oracle.rs (encoder repair hashes, decode results with loss,
 * deferred in-place decodes with and without an encoder plan and their
 * steps(1) counts, EncoderJob / EncoderPlanJob step counts). run.sh diffs
 * the output against oracle_ref.txt. Optional argument: max K.
 */
#include "wh3_codec.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t fnv(const uint8_t *b, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) {
        h ^= b[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

static uint64_t xs(uint64_t *s)
{
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    return *s;
}

#define CHECK(x)                                                                         \
    do {                                                                                 \
        wh3c_err e_ = (x);                                                               \
        if (e_) {                                                                        \
            fprintf(stderr, "%s:%d: %s -> %s\n", __FILE__, __LINE__, #x, wh3c_err_name(e_)); \
            exit(1);                                                                     \
        }                                                                                \
    } while (0)

static void run_case(int pq, uint32_t k, uint32_t s, uint32_t seed, uint64_t loss)
{
    uint64_t len = (uint64_t)k * s - s / 3;
    wh3c_desc desc;
    if (pq) CHECK(wh3c_desc_new_pq(len, s, &desc));
    else CHECK(wh3c_desc_new(len, s, seed, &desc));
    char tag[96];
    snprintf(tag, sizeof tag, "%s %u %u %u %" PRIu64, pq ? "pq" : "std", k, s, seed, loss);
    uint64_t st = (uint64_t)k * 1000 + s + seed;
    uint8_t *msg = malloc(len);
    for (uint64_t i = 0; i < len; i++) msg[i] = (uint8_t)xs(&st);
    wh3c_encoder *enc;
    CHECK(wh3c_encoder_new(&desc, msg, len, &enc));
    uint8_t *buf = malloc(s);
    size_t n;
    uint64_t h = 0xcbf29ce484222325ull;
    uint32_t nrep = k < 64 ? k : 64;
    for (uint32_t id = k; id < k + nrep; id++) {
        CHECK(wh3c_encoder_emit_packet_into(enc, id, buf, s, &n));
        h ^= fnv(buf, n);
        h *= 0x100000001b3ull;
    }
    CHECK(wh3c_encoder_emit_packet_into(enc, 4000000000u, buf, s, &n));
    printf("E %s rep=%016" PRIx64 " big=%016" PRIx64 "\n", tag, h, fnv(buf, n));
    uint64_t rng = 0x9E3779B97F4A7C15ull ^ (uint64_t)k << 7 ^ loss;
    uint8_t *lost = malloc(k);
    for (uint32_t i = 0; i < k; i++) lost[i] = xs(&rng) % 100 < loss;
    uint8_t *out = calloc(1, len);
    {
        wh3c_decoder *dec;
        CHECK(wh3c_decoder_new(&desc, 64, &dec));
        size_t used = 0;
        uint32_t id = 0;
        int ok = 0;
        while (used < k + 60) {
            if (id >= k || !lost[id]) {
                CHECK(wh3c_encoder_emit_packet_into(enc, id, buf, s, &n));
                used++;
                wh3c_status r;
                CHECK(wh3c_decoder_push_packet(dec, id, buf, n, &r));
                if (r == WH3C_DECODED) {
                    ok = 1;
                    break;
                }
            }
            id++;
        }
        memset(out, 0, len);
        if (ok) CHECK(wh3c_decoder_recover_into(dec, out, len));
        printf("D1 %s ok=%d used=%zu eq=%d\n", tag, ok, used, memcmp(out, msg, len) == 0);
        wh3c_decoder_free(dec);
    }
    for (int mode = 0; mode < 2; mode++) {
        if (mode == 0 && !(pq && k >= 65 && k <= 256)) continue;
        wh3c_plan *plan = NULL;
        if (mode == 0) {
            wh3c_desc pd;
            CHECK(wh3c_desc_new_pq((uint64_t)k * 576, 576, &pd));
            CHECK(wh3c_plan_new(&pd, &plan));
        }
        wh3c_decoder *dec;
        CHECK(wh3c_decoder_new_deferred(&desc, 24, &dec));
        memset(out, 0, len);
        uint64_t steps = 0;
        int ok = 0;
        uint32_t id = 0;
        size_t pushed = 0;
        while (pushed < k + 24) {
            if (id >= k || !lost[id]) {
                CHECK(wh3c_encoder_emit_packet_into(enc, id, buf, s, &n));
                pushed++;
                wh3c_status r;
                if (id < k) {
                    memcpy(out + (size_t)id * s, buf, n);
                    CHECK(wh3c_decoder_push_in_place(dec, id, &r));
                } else {
                    CHECK(wh3c_decoder_push_packet_deferred(dec, id, buf, n, &r));
                }
            }
            id++;
            for (;;) {
                bool pend = plan ? wh3c_decoder_solve_pending_with_plan(dec) : wh3c_decoder_solve_pending(dec);
                if (!pend) break;
                wh3c_budget b = wh3c_budget_steps(1);
                wh3c_status r;
                if (plan) CHECK(wh3c_decoder_run_solve_in_place_with_plan(dec, plan, out, len, &b, &r));
                else CHECK(wh3c_decoder_run_solve_in_place(dec, out, len, &b, &r));
                steps++;
                if (r == WH3C_DECODED) {
                    ok = 1;
                    break;
                }
            }
            if (ok) break;
        }
        printf("D%d %s ok=%d pushed=%zu steps=%" PRIu64 " eq=%d\n", 2 + mode, tag, ok, pushed, steps,
               memcmp(out, msg, len) == 0);
        wh3c_decoder_free(dec);
        wh3c_plan_unref(plan);
    }
    {
        wh3c_encoder_job *job;
        CHECK(wh3c_encoder_job_new(&desc, msg, len, &job));
        uint64_t steps = 0;
        for (;;) {
            wh3c_budget b = wh3c_budget_steps(1);
            steps++;
            if (wh3c_encoder_job_run(job, &b) != WH3C_JOB_PENDING) break;
        }
        wh3c_encoder *e2 = wh3c_encoder_job_into_encoder(job);
        if (!e2) {
            fprintf(stderr, "job failed\n");
            exit(1);
        }
        h = 0xcbf29ce484222325ull;
        for (uint32_t id = k; id < k + nrep; id++) {
            CHECK(wh3c_encoder_emit_packet_into(e2, id, buf, s, &n));
            h ^= fnv(buf, n);
            h *= 0x100000001b3ull;
        }
        printf("J %s steps=%" PRIu64 " rep=%016" PRIx64 "\n", tag, steps, h);
        wh3c_encoder_free(e2);
    }
    {
        wh3c_plan_job *pj;
        CHECK(wh3c_plan_job_new(&desc, &pj));
        uint64_t steps = 0;
        wh3c_plan *p;
        wh3c_err e;
        for (;;) {
            steps++;
            if (wh3c_plan_job_step(pj, &p, &e)) break;
        }
        CHECK(e);
        printf("P %s steps=%" PRIu64 " sym=%d\n", tag, steps, wh3c_plan_is_symbolic(p));
        wh3c_plan_unref(p);
        wh3c_plan_job_free(pj);
    }
    fflush(stdout);
    wh3c_encoder_free(enc);
    free(out);
    free(lost);
    free(buf);
    free(msg);
}

int main(int argc, char **argv)
{
    uint32_t maxk = argc > 1 ? (uint32_t)strtoul(argv[1], NULL, 10) : 60000;
    static const uint32_t ks[] = { 2, 3, 9, 17, 32, 48, 64, 65, 100, 200, 256, 300, 1000, 2500, 4096, 22000 };
    static const uint32_t ss[2][2] = { { 64, 7 }, { 1216, 0 } };
    static const uint64_t losses[] = { 0, 3, 20 };
    for (size_t i = 0; i < sizeof ks / sizeof ks[0]; i++) {
        uint32_t k = ks[i];
        if (k > maxk) break;
        for (int j = 0; j < 2; j++) {
            uint32_t s = ss[j][0], seed = ss[j][1];
            if (k > 4096 && s == 64) continue;
            for (int l = 0; l < 3; l++) {
                run_case(0, k, s, seed + (uint32_t)losses[l], losses[l]);
                run_case(1, k, s, 0, losses[l]);
            }
        }
    }
    return 0;
}
