/* stp_pq_plan_test.c -- the C PQ repair planner (fec_plan.c) against the
 * Rust fec.rs tests of b0547a2: plan_pq_tests (ln_det, pq_reserve vs the
 * full sum), smallrisk_tests (curve, resolve, monotone/blend, tail at a
 * 100 MiB root), fec_pq symbol_loss; plus the send-path API (slices, trace,
 * set_pieces) and a K = 60000 timing. */
#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "stp_fec.h"

#define PPS 1000000ull
#define SRTT 50000000ull
#define NOW 1000000000ull

static int fails;
#define CHECK(c, ...)                                                       \
    do {                                                                    \
        if (!(c)) {                                                         \
            fails++;                                                        \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);            \
            fprintf(stderr, __VA_ARGS__);                                   \
            fprintf(stderr, "\n");                                          \
        }                                                                   \
    } while (0)

static void state(fec_risk *st, uint64_t rate_pps, uint64_t anchor_pps, bool app, uint64_t ar, uint64_t aa)
{
    memset(st, 0, sizeof *st);
    fec_app_send a;
    if (app) {
        a.recent = ar * PPS;
        a.allowed = aa * PPS;
        double w = (double)fec_pq_app_window_ns(SRTT) / 1e9;
        for (int k = 0; k < 17; k++) a.tail[k] = (double)ar * w * (double)k / 16.;
    }
    fec_risk_rate(st, rate_pps * PPS, anchor_pps * PPS, 'C', SRTT, app ? &a : NULL, NOW);
}

static fec_admission adm(double p)
{
    fec_admission a;
    memset(&a, 0, sizeof a);
    a.p_eff = p;
    return a;
}

static void test_ln_det(void)
{
    const double xs[] = {1e-300, 1e-20, 2e-6, 0.002, 0.3, 0.5, 0.7071, 1., 1.5, 2., 10., 1e10, 5e-324, 2.2e-308};
    for (size_t i = 0; i < sizeof xs / sizeof xs[0]; i++) {
        double a = fec_ln_det(xs[i]), b = log(xs[i]);
        CHECK(fabs(a - b) <= 1e-12 * fmax(fabs(b), 1.), "ln_det(%g) %.17g vs %.17g", xs[i], a, b);
    }
}

/* full-sum reference: the IK search with every delivery term (k <= 32000) */
static fec_plan full_sum(uint32_t k, double p, double eps)
{
    fec_plan pl;
    memset(&pl, 0, sizeof pl);
    bool ok = fec_plan_with_policy_max(k, 2, 0, true, p, true, eps, FEC_PQ_MAX_PLAN_K, false, &pl);
    CHECK(ok, "full sum k=%u", k);
    return pl;
}

static void test_reserve_matches_full_sum(void)
{
    const double ps[] = {0.001, 0.005, 0.03, 0.1}, epses[] = {0.002, 2e-4, 2e-7, 1e-12};
    for (uint32_t k = 1; k <= 64; k++)
        for (int pi = 0; pi < 4; pi++)
            for (int ei = 0; ei < 4; ei++) {
                fec_plan f = full_sum(k, ps[pi], epses[ei]);
                uint32_t hi;
                double dl, dh;
                CHECK(fec_pq_reserve(k, ps[pi], epses[ei], FEC_PQ_MAX_PLAN_K, &hi, &dl, &dh), "reserve k=%u", k);
                uint32_t d = hi > f.upper ? hi - f.upper : f.upper - hi;
                CHECK(d <= 1, "k %u p %g eps %g: %u vs %u", k, ps[pi], epses[ei], hi, f.upper);
            }
    /* pq_diff rows: upper differs in at most 1/20 of cases by at most 1; w within 1e-6 */
    const uint32_t ks[] = {2, 3, 8, 64, 230, 1834, 9000, 25000};
    for (int pi = 0; pi < 4; pi++) {
        unsigned cases = 0, udiff = 0, maxd = 0;
        double maxw = 0;
        for (int ki = 0; ki < 8; ki++)
            for (int ei = 0; ei < 3; ei++) {
                fec_plan n, o = full_sum(ks[ki], ps[pi], epses[ei]);
                CHECK(fec_plan_with_policy_max(ks[ki], 2, 0, true, ps[pi], true, epses[ei], FEC_PQ_MAX_PLAN_K, true, &n),
                      "pq plan k=%u", ks[ki]);
                cases++;
                if (n.upper != o.upper) {
                    udiff++;
                    unsigned d = n.upper > o.upper ? n.upper - o.upper : o.upper - n.upper;
                    if (d > maxd) maxd = d;
                }
                if (n.mix_threshold != o.mix_threshold && fabs(n.upper_probability - o.upper_probability) > maxw)
                    maxw = fabs(n.upper_probability - o.upper_probability);
            }
        CHECK(maxd <= 1 && udiff * 20 <= cases, "p %g: %u/%u upper diffs, max %u", ps[pi], udiff, cases, maxd);
        CHECK(maxw < 1e-6, "p %g: max dw %g", ps[pi], maxw);
    }
}

static void test_curve_resolve(void)
{
    CHECK(fec_pq_curve(3, 0.01, 0, 4000) == 0., "curve below 512/p");
    CHECK(fec_pq_curve(37, 0.01, 0, 51200) == 0., "curve at 512/p");
    CHECK(fabs(fec_pq_curve(73, 0.01, 0, 102400) - 0.365) < 1e-12, "curve 0.365");
    CHECK(fabs(fec_pq_curve(73, 0.1, 0, 102400) - 0.1 * (102400. - 5120.) * 73. / 102400.) < 1e-9, "curve p=0.1");
    uint64_t u = 32ull << 20;
    CHECK(fabs(fec_pq_curve(3667, 0.01, u, u) - 36.67) < 1e-9, "second unit");
    CHECK(fec_pq_resolve(73, 0.365, 0).proactive == 1, "resolve low draw");
    CHECK(fec_pq_resolve(73, 0.365, UINT64_MAX).proactive == 0, "resolve high draw");
    fec_plan r = fec_pq_resolve(73, 2.0, 5);
    CHECK(r.k == 73 && r.proactive == 2 && r.lower == 2 && r.upper == 2 && r.upper_probability == 1. &&
              r.mix_threshold == UINT64_MAX && r.mix_draw == 5,
          "resolve integral");
}

static void test_monotone_and_blends(void)
{
    const double ps[] = {0.01, 0.02, 0.05, 0.1, 0.2, 0.3};
    static uint32_t ks[600];
    int n = 0;
    for (uint32_t k = 2; k <= 60; k++) ks[n++] = k;
    for (uint32_t k = 61; k <= 3000; k += 7) ks[n++] = k;
    ks[n++] = 5000;
    ks[n++] = 25000;
    ks[n++] = 60000;
    static double prev_p[600];
    memset(prev_p, 0, sizeof prev_p);
    for (int pi = 0; pi < 6; pi++) {
        double p = ps[pi], prev_k = 0;
        for (int i = 0; i < n; i++) {
            uint32_t k = ks[i], len = k * 1408u;
            fec_admission a = adm(p);
            fec_plan pl;
            if (!fec_pq_plan_at_unit_admission(k, 2, 3, &a, 0, len, len, &pl)) {
                CHECK(false, "plan k=%u", k);
                continue;
            }
            double e = fec_plan_mean(&pl), c = fec_pq_curve(k, p, 0, len);
            CHECK(e >= c - 1e-9 && e + 1e-9 >= prev_k && e + 1e-9 >= prev_p[i], "k=%u p=%g e=%g", k, p, e);
            CHECK(pl.upper - pl.lower <= 1, "k=%u span", k);
            if (k >= FEC_PQ_BLEND_HI) {
                fec_plan eps;
                CHECK(fec_plan_with_policy_max(k, 2, 3, true, p, true, 0.002, FEC_PQ_MAX_PLAN_K, true, &eps), "eps k=%u", k);
                CHECK(fabs(e - fmax(fec_plan_mean(&eps), c)) < 1e-6, "blend k=%u p=%g", k, p);
            }
            prev_k = e;
            prev_p[i] = e;
        }
    }
    fec_plan pl;
    fec_admission a = adm(0.1);
    CHECK(!fec_pq_plan_at_unit_admission(60001, 2, 3, &a, 0, 60001u * 1408u, 60001u * 1408u, &pl), "K > 60000");
    CHECK(fec_pq_blend(200, 1., 9.) == 1. && fec_pq_blend(1000, 1., 9.) == 9., "blend ends");
}

static void test_tail(void)
{
    fec_risk st;
    state(&st, 12000, 10000, false, 0, 0);
    fec_risk_rtt(&st, 50000000, 50000000, NOW);
    fec_tail t;
    CHECK(fec_pq_tail_plan(&st, 74473, 0, 2, 7, 1408, NOW, &t), "100 MiB tail refused");
    CHECK(t.k > 0 && t.added > 0, "tail k %u added %u", t.k, t.added);
    fec_tail t2;
    CHECK(fec_pq_tail_plan(&st, 74473, t.added, 2, 7, 1408, NOW, &t2) && t2.added == 0, "remaining covers it");
}

static void test_symbol_loss(void)
{
    CHECK(fec_symbol_loss(0.03, 1) == 0.03 && fec_symbol_loss_ppm(30000, 1) == 30000, "n=1");
    CHECK(fabs(fec_symbol_loss(0.1, 2) - 0.19) < 1e-12 && fec_symbol_loss_ppm(100000, 2) == 190000, "n=2");
    CHECK(fec_symbol_loss_ppm(1000000, 5) == 1000000 && fec_symbol_loss_ppm(0, 5) == 0, "ends");
    fec_adaptive ad;
    memset(&ad, 0, sizeof ad);
    ad.pieces = 1;
    ad.tracker.mean = 0.05;
    ad.p = 0.05;
    double p1 = ad.p;
    CHECK(ad.pieces == 1, "pieces init");
    fec_adaptive_set_pieces(&ad, 0);
    CHECK(ad.pieces == 1 && ad.p == p1, "set_pieces(0) is 1");
    fec_adaptive_set_pieces(&ad, 4);
    CHECK(ad.p == fec_symbol_loss(ad.tracker.mean, 4) && ad.p > p1, "4 pieces %g vs %g", ad.p, p1);
}

static void test_slices_and_trace(void)
{
    fec_risk st;
    memset(&st, 0, sizeof st);
    CHECK(fec_pq_slice_symbols(&st, 1408) == (uint32_t)((FEC_PQ_SLICE_MAX_BYTES + 1407) / 1408), "unknown -> 1 MiB");
    state(&st, 12000, 10000, false, 0, 0); /* 12k pkt/s x 50 ms = 600 symbols */
    CHECK(fec_pq_slice_symbols(&st, 1408) == 600, "rtt slice %u", fec_pq_slice_symbols(&st, 1408));
    CHECK(fec_pq_slice_symbols(&st, 65536) == 16, "1 MiB cap");
    CHECK(fec_pq_slice_symbols(&st, 1) == 65536, "64 KiB floor");
    /* constant p: the summed slice curves are the curve of the whole unit */
    uint32_t k = 5000, len = 5000u * 1408u, off = 4096, total = 100u << 20;
    fec_pq_slice sl;
    CHECK(fec_pq_slice_open(&st, k, len, total / 1408, NOW, &sl), "slice opens");
    CHECK(sl.end == 600, "first slice end %u", sl.end);
    int closes = 0;
    for (uint32_t id = 1; id <= k; id++) {
        uint32_t end = sl.end;
        fec_pq_slice_advance(&sl, &st, id, k, len, off, NOW);
        closes += id == end || id == k;
    }
    CHECK(closes == 9, "closes %d", closes);
    double whole = fec_pq_curve(k, sl.a.p_eff, off, len);
    CHECK(fabs(sl.e - whole) < 1e-9 * whole, "slices %.12g vs whole %.12g", sl.e, whole);
    fec_plan sp, up;
    CHECK(fec_pq_slice_settle(&sl, k, 2, 11, off, len, total, &sp), "settle");
    CHECK(fec_pq_plan_at_unit_admission(k, 2, 11, &sl.a, off, len, total, &up), "unit");
    CHECK(fabs(fec_plan_mean(&sp) - fec_plan_mean(&up)) < 1e-6, "slice plan %g vs unit %g", fec_plan_mean(&sp),
          fec_plan_mean(&up));
    /* a short unit is planned whole */
    CHECK(!fec_pq_slice_open(&st, 100, 140800, 100, NOW, &sl), "short unit: no slices");
    /* trace: slow roots are app-limited roots sent at <= half the anchor */
    fec_risk s2;
    state(&s2, 1500, 10000, true, 1500, 40000);
    fec_admission a = fec_risk_admission(&s2, 3, NOW);
    CHECK(a.slow, "1500 of 10000 is slow");
    fec_trace_root(&s2, &a, NOW);
    fec_trace_proactive(&s2, 3);
    fec_trace_tail(&s2, 2);
    state(&st, 12000, 10000, false, 0, 0);
    fec_admission b = fec_risk_admission(&st, 3, NOW);
    CHECK(!b.slow, "backlogged is not slow");
    CHECK(s2.trace.roots == 1 && s2.trace.slow_roots == 1 && s2.trace.last_proactive == 3 && s2.trace.tail_sum == 2 &&
              s2.trace.last_p_eff_ppm == (uint64_t)llround(a.p_eff * 1e6),
          "trace %llu %llu", (unsigned long long)s2.trace.roots, (unsigned long long)s2.trace.slow_roots);
    fec_trace_root(&s2, &b, NOW);
    CHECK(s2.trace.roots == 2 && s2.trace.slow_roots == 1 && s2.trace.last_proactive == 0, "second root");
}

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void bench(void)
{
    const uint32_t total = 100u << 20;
    const double ps[] = {0.001, 0.005, 0.03, 0.1};
    const uint32_t ks[][2] = {{230, 300000}, {1834, 2600000}, {25000, 32u << 20}, {60000, 32u << 20}};
    for (int pi = 0; pi < 4; pi++)
        for (int ki = 0; ki < 4; ki++) {
            fec_admission a = adm(ps[pi]);
            int reps = 20;
            uint64_t x = 0;
            double t = now_s();
            for (int i = 0; i < reps; i++) {
                fec_plan pl;
                if (fec_pq_plan_at_unit_admission(ks[ki][0], 2, (uint64_t)i, &a, 0, ks[ki][1], total, &pl))
                    x += pl.proactive;
            }
            printf("  p %g K %u: %.1f us/plan (%llu)\n", ps[pi], ks[ki][0], (now_s() - t) / reps * 1e6,
                   (unsigned long long)x);
        }
}

int main(int argc, char **argv)
{
    test_ln_det();
    test_reserve_matches_full_sum();
    test_curve_resolve();
    test_monotone_and_blends();
    test_tail();
    test_symbol_loss();
    test_slices_and_trace();
    if (argc > 1 && !strcmp(argv[1], "bench")) bench();
    if (fails) {
        printf("stp_pq_plan: %d FAILED\n", fails);
        return 1;
    }
    printf("stp_pq_plan: ok\n");
    return 0;
}
