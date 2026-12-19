/* test_stp_fec_risk.c -- Rust ik-risk (3b0b945) fec.rs risk_ratchet_tests and
 * smallrisk_tests, ported to the C design-loss risk model in fec_plan.c (IK
 * planner), plus the stp.rs RiskSendRate meter. */
#include <math.h>
#include <stdio.h>
#include <string.h>
#include "stp_fec.h"

static int fails, checks;
#define CHECK(c, ...)                                                                                                  \
    do {                                                                                                               \
        checks++;                                                                                                      \
        if (!(c)) {                                                                                                    \
            fails++;                                                                                                   \
            printf("FAIL %s:%d: %s: ", __func__, __LINE__, #c);                                                       \
            printf(__VA_ARGS__);                                                                                       \
            printf("\n");                                                                                              \
        }                                                                                                              \
    } while (0)

/* ------------------------------------------------ risk_ratchet_tests */

#define RTT 1000000ull
#define T0 1000000000ull

static uint64_t at(fec_ratchet *r, uint64_t k, uint64_t rate, bool limited)
{
    fec_ratchet_sample(r, T0 + k * RTT, RTT, rate, limited, RTT);
    return r->level;
}

static fec_ratchet started(void)
{
    fec_ratchet r;
    memset(&r, 0, sizeof r);
    fec_ratchet_start(&r, T0);
    return r;
}

static void fec_ratchet_rises_only_after_sustain_and_quiet(void)
{
    fec_ratchet r = started();
    for (uint64_t k = 1; k < FEC_N_QUIET; k++) {
        uint64_t l = at(&r, k, k % 2 == 0 ? 100 : 120, false);
        CHECK(l == 0, "k=%llu level=%llu", (unsigned long long)k, (unsigned long long)l);
    }
    CHECK(at(&r, FEC_N_QUIET, 120, false) == 100, "L is the window minimum");
    for (uint64_t k = FEC_N_QUIET + 1; k < FEC_N_QUIET + FEC_N_SUSTAIN; k++) {
        uint64_t l = at(&r, k, 200, false);
        CHECK(l >= 100 && l <= 120, "k=%llu level=%llu", (unsigned long long)k, (unsigned long long)l);
    }
    CHECK(at(&r, FEC_N_QUIET + FEC_N_SUSTAIN, 200, false) == 200, "rise");
    CHECK(at(&r, FEC_N_QUIET + FEC_N_SUSTAIN + 1, 50, false) == 200, "upward only");
}

static void fec_ratchet_dip_restarts_window(void)
{
    fec_ratchet r = started();
    for (uint64_t k = 1; k <= FEC_N_QUIET; k++) at(&r, k, 100, false);
    CHECK(r.level == 100, "level=%llu", (unsigned long long)r.level);
    uint64_t dip = FEC_N_QUIET + 11;
    for (uint64_t k = FEC_N_QUIET + 1; k < dip + FEC_N_SUSTAIN; k++) {
        uint64_t l = at(&r, k, k == dip ? 150 : 200, false);
        CHECK(l <= 150, "k=%llu level=%llu", (unsigned long long)k, (unsigned long long)l);
    }
    CHECK(at(&r, dip + FEC_N_SUSTAIN, 200, false) == 200, "rise after the dip ages out");
}

static void fec_ratchet_app_limited_restarts_window(void)
{
    fec_ratchet r = started();
    for (uint64_t k = 1; k <= FEC_N_QUIET; k++) at(&r, k, 100, false);
    uint64_t limited = FEC_N_QUIET + 11;
    for (uint64_t k = FEC_N_QUIET + 1; k < limited + FEC_N_SUSTAIN; k++) {
        uint64_t l = at(&r, k, 200, k == limited);
        CHECK(l == 100, "k=%llu level=%llu", (unsigned long long)k, (unsigned long long)l);
    }
    CHECK(at(&r, limited + FEC_N_SUSTAIN, 200, false) == 200, "rise");
}

static void fec_ratchet_congestion_event_resets(void)
{
    fec_ratchet r = started();
    for (uint64_t k = 1; k <= FEC_N_QUIET; k++) at(&r, k, 300, false);
    CHECK(r.level == 300, "level=%llu", (unsigned long long)r.level);
    uint64_t event = FEC_N_QUIET + 5;
    fec_ratchet_congestion(&r, T0 + event * RTT, 50);
    CHECK(r.level == 50, "falls to the new cc anchor");
    for (uint64_t k = event + 1; k < event + FEC_N_QUIET; k++) {
        uint64_t l = at(&r, k, 300, false);
        CHECK(l == 50, "k=%llu level=%llu", (unsigned long long)k, (unsigned long long)l);
    }
    CHECK(at(&r, event + FEC_N_QUIET, 300, false) == 300, "rise after quiet");
}

static void fec_ratchet_fine_samples_merge_conservatively(void)
{
    fec_ratchet r = started();
    uint64_t step = RTT / 10, level = 0;
    for (uint64_t i = 1; i <= FEC_N_QUIET * 10; i++) {
        uint64_t rate = i == FEC_N_QUIET * 10 - 100 ? 70 : 100;
        fec_ratchet_sample(&r, T0 + i * step, step, rate, false, RTT);
        level = r.level;
    }
    CHECK(level == 70, "level=%llu", (unsigned long long)level);
}

/* ------------------------------------------------ smallrisk_tests */

#define PPS 1000000ull
#define SRTT 50000000ull
#define NOW 5000000000ull

static void steady(uint64_t pps, uint64_t srtt, double out[17])
{
    double w = (double)fec_pq_app_window_ns(srtt) / 1e9;
    for (int k = 0; k <= 16; k++) out[k] = (double)pps * w * (double)k / 16.0;
}

static void rate_app(fec_risk *st, uint64_t rate_pps, uint64_t anchor_pps, const uint64_t *app)
{
    fec_app_send a;
    if (app) {
        a.recent = app[0] * PPS;
        a.allowed = app[1] * PPS;
        steady(app[0], SRTT, a.tail);
    }
    fec_risk_rate(st, rate_pps * PPS, anchor_pps * PPS, 'C', SRTT, app ? &a : NULL, NOW);
}

static fec_risk state(uint64_t rate_pps, uint64_t anchor_pps, const uint64_t *app)
{
    fec_risk st;
    memset(&st, 0, sizeof st);
    rate_app(&st, rate_pps, anchor_pps, app);
    return st;
}

static bool near(uint64_t got, double want_pps) { return fabs((double)got / (double)PPS - want_pps) < 1.0; }

static void smallrisk_root_send_rate(void)
{
    double t[17];
    steady(1500, SRTT, t);
    uint64_t r = fec_root_send_rate(t, 40000 * PPS, 3, SRTT);
    CHECK(near(r, (1500. * 0.099925 + 3.) / 0.1), "%llu", (unsigned long long)r);
    steady(0, 400000, t);
    CHECK(near(fec_root_send_rate(t, 137000 * PPS, 47, 400000), 940.), "loopback");
    double tail[17];
    for (int k = 0; k <= 16; k++) tail[k] = (double)k * 50. / 16. >= 43. ? 47. : 0.;
    CHECK(near(fec_root_send_rate(tail, 2400 * PPS, 47, 20000000), 940.), "periodic roots");
    steady(0, SRTT, t);
    CHECK(fec_root_send_rate(t, 40000 * PPS, 72000, SRTT) == 40000 * PPS, "allowed pace");
    steady(5000, SRTT, t);
    CHECK(fec_root_send_rate(t, 8600 * PPS, 720, 1000000) == 8600 * PPS, "allowed cap");
    steady(0, SRTT, t);
    CHECK(fec_root_send_rate(t, 0, 3, SRTT) == 0, "zero allowed");
}

static void smallrisk_app_evidence(void)
{
    const uint64_t app[2] = {1500, 40000};
    fec_risk st = state(1500, 600, app);
    CHECK(fabs(fec_pq_p(&st) - FEC_PHI_PQ) < 1e-9, "p=%g", fec_pq_p(&st));
    for (int i = 0; i < 10; i++) fec_risk_delivery(&st, 1500 * PPS, SRTT, true, NOW);
    CHECK(fec_app_evidence_level(&st.evidence) == 1500 * PPS, "evidence %llu",
          (unsigned long long)fec_app_evidence_level(&st.evidence));
    CHECK(fabs(fec_pq_p(&st) - FEC_P_FLOOR_PQ) < 1e-12, "p=%g", fec_pq_p(&st));
    const uint64_t ns[3] = {3, 15, 47};
    for (int i = 0; i < 3; i++) {
        fec_admission a = fec_risk_admission(&st, ns[i], NOW);
        CHECK(a.p_eff == FEC_P_FLOOR_PQ, "n=%llu p=%g", (unsigned long long)ns[i], a.p_eff);
    }
    const uint64_t idle_app[2] = {0, 40000};
    fec_risk idle = state(0, 600, idle_app);
    for (int i = 0; i < 10; i++) fec_risk_delivery(&idle, 1500 * PPS, SRTT, true, NOW);
    const uint64_t big[2] = {720, 72000};
    for (int i = 0; i < 2; i++) {
        fec_admission a = fec_risk_admission(&idle, big[i], NOW);
        CHECK(a.p_eff == FEC_PHI_PQ, "n=%llu p=%g", (unsigned long long)big[i], a.p_eff);
    }
    /* backlogged: the evidence does not apply */
    rate_app(&st, 1500, 600, NULL);
    CHECK(fabs(fec_pq_p(&st) - (1.0 - 600.0 / 1500.0 > FEC_PHI_PQ ? FEC_PHI_PQ : 1.0 - 600.0 / 1500.0)) < 1e-12,
          "backlogged anchor is the controller's: p=%g", fec_pq_p(&st));
    /* an accepted congestion event clears it */
    rate_app(&st, 1500, 600, app);
    fec_risk_event(&st, 600 * PPS, NOW);
    CHECK(fec_app_evidence_level(&st.evidence) == 0 && st.ratchet.level == 600 * PPS, "event clears");
    CHECK(fabs(fec_pq_p(&st) - FEC_PHI_PQ) < 1e-12, "p=%g", fec_pq_p(&st));
}

static void smallrisk_app_evidence_windows(void)
{
    fec_app_evidence e;
    memset(&e, 0, sizeof e);
    fec_app_evidence_sample(&e, 1000000000, 50000000, 100, SRTT);
    CHECK(fec_app_evidence_level(&e) == 0, "short sample");
    fec_app_evidence_sample(&e, 1050000000, 50000000, 300, SRTT);
    CHECK(fec_app_evidence_level(&e) == 200, "merge %llu", (unsigned long long)fec_app_evidence_level(&e));
    fec_app_evidence_sample(&e, 1200000000, 100000000, 50, SRTT);
    CHECK(fec_app_evidence_level(&e) == 200, "lower later window");
    fec_app_evidence_sample(&e, 2100000000, 0, 0, SRTT);
    CHECK(fec_app_evidence_level(&e) == 200, "one hold");
    fec_app_evidence_sample(&e, 3100000000, 0, 0, SRTT);
    CHECK(fec_app_evidence_level(&e) == 0, "two holds");
    /* rescale with the anchor (through fec_risk_rescale) */
    fec_risk st;
    memset(&st, 0, sizeof st);
    st.evidence = e;
    fec_app_evidence_sample(&st.evidence, 3200000000, 100000000, 400, SRTT);
    fec_risk_rescale(&st, 1, 2);
    CHECK(fec_app_evidence_level(&st.evidence) == 200, "rescale %llu",
          (unsigned long long)fec_app_evidence_level(&st.evidence));
}

static void smallrisk_pq_p_rate(void)
{
    const uint64_t rates[8] = {7000, 10000, 10200, 10500, 11000, 11500, 12500, 20000};
    const double want[8] = {0.01, 0.01, 0.02 / 1.02, 0.05 / 1.05, 0.1 / 1.1, 0.015 / 0.115, 0.15, 0.15};
    for (int i = 0; i < 8; i++) {
        fec_risk st = state(rates[i], 10000, NULL);
        double p = fec_pq_p(&st);
        CHECK(fabs(p - fmax(want[i], 0.01)) < 1e-9, "rate=%llu p=%g", (unsigned long long)rates[i], p);
    }
    fec_risk st;
    memset(&st, 0, sizeof st);
    fec_risk_rate(&st, 10000 * PPS, 0, 'S', SRTT, NULL, NOW);
    CHECK(fec_pq_p(&st) == FEC_PHI_PQ, "startup: the cap");
    memset(&st, 0, sizeof st);
    fec_risk_rate(&st, 10000 * PPS, 10000 * PPS, 'C', SRTT, NULL, NOW);
    CHECK(fec_pq_p(&st) == FEC_P_FLOOR_PQ, "IK at the anchor: the floor");
}

static void smallrisk_pq_p_queue(void)
{
    fec_risk st;
    memset(&st, 0, sizeof st);
    fec_risk_rtt(&st, 60000000, 50000000, NOW);
    fec_risk_congestion(&st, 10000 * PPS, 50000000, 0., 0, false, NOW);
    fec_risk_rtt(&st, 57500000, 50000000, NOW);
    fec_risk_rate(&st, 10000 * PPS, 10000 * PPS, 'C', SRTT, NULL, NOW);
    double p = fec_pq_p(&st);
    CHECK(fabs(p - 0.075) < 1e-9, "p=%g", p);
}

static void smallrisk_app_limited_and_bursts(void)
{
    const uint64_t app[2] = {1500, 40000};
    fec_risk st = state(1500, 10000, app);
    fec_admission a = fec_risk_admission(&st, 3, NOW);
    CHECK(a.p_eff == FEC_P_FLOOR_PQ && a.risk == 0.0, "p=%g risk=%g", a.p_eff, a.risk);
    const uint64_t idle_app[2] = {0, 40000};
    st = state(0, 10000, idle_app);
    a = fec_risk_admission(&st, 72000, NOW);
    CHECK(a.p_eff == FEC_PHI_PQ, "p=%g", a.p_eff);
    const uint64_t ns[2] = {3, 1000};
    for (int i = 0; i < 2; i++) {
        st = state(11500, 10000, NULL);
        a = fec_risk_admission(&st, ns[i], NOW);
        CHECK(fabs(a.p_eff - 0.15 / 1.15) < 1e-9, "p=%g", a.p_eff);
    }
}

/* ------------------------------------------------ IK decisions (ik-risk) */

static void ik_dup_trigger_and_latch(void)
{
    /* p >= 10% duplicates and latches; the latch holds until 10 SRTT
     * without a congestion event */
    fec_risk st = state(12000, 10000, NULL); /* p = 1/6, capped at 15% */
    CHECK(fec_duplicate_now(&st, NOW), "p=15%% duplicates");
    rate_app(&st, 10000, 10000, NULL);       /* p = 1% */
    CHECK(fec_duplicate_now(&st, NOW + 9 * SRTT), "latched");
    CHECK(!fec_duplicate_now(&st, NOW + 10 * SRTT), "latch expires");
    st = state(10900, 10000, NULL); /* p = 0.9/10.9 < 10% */
    CHECK(!fec_duplicate_now(&st, NOW), "below 10%%");
}

static void ik_rand_off(void)
{
    fec_risk st = state(10000, 10000, NULL);
    CHECK(!fec_rand_background(&st, false, NOW + 100 * SRTT), "design: no RAND background");
}

static void ik_tail_at_current_p(void)
{
    /* the tail plans at the current design loss, not the root's base */
    fec_risk lo = state(10000, 10000, NULL), hi = state(20000, 10000, NULL);
    fec_tail tl, th;
    bool ol = fec_tail_plan(&lo, 64, 64, 2, 7, FEC_P_FLOOR_PQ, NOW, &tl);
    bool oh = fec_tail_plan(&hi, 64, 64, 2, 7, FEC_P_FLOOR_PQ, NOW, &th);
    CHECK(ol && oh, "planned");
    CHECK(ol && oh && tl.risk == 0.0 && th.risk == 1.0 && th.added >= tl.added, "risk %g %g added %u %u", tl.risk,
          th.risk, tl.added, th.added);
}

/* ------------------------------------------------ stp.rs RiskSendRate */

static void risk_send_rate_meter(void)
{
    fec_risk_send m;
    memset(&m, 0, sizeof m);
    uint64_t srtt = 40000000, f = fec_risk_feedback_ns(srtt), out = 0;
    CHECK(f == srtt + CC_ACK_MAX_DELAY_NS, "F = SRTT + ACK max delay");
    uint64_t t = NOW;
    /* 1000 pkt/s backlogged for one window: no rate until two windows close? one is enough */
    for (int i = 0; i < 200; i++, t += 1000000) fec_risk_send_sent(&m, t, srtt, false);
    CHECK(fec_risk_send_rate(&m, t, &out), "rate after a closed window");
    CHECK(out >= 990 * PPS && out <= 1010 * PPS, "rate %llu", (unsigned long long)out);
    /* a slower window: the min of the last two */
    for (int i = 0; i < 50; i++, t += 2000000) fec_risk_send_sent(&m, t, srtt, false);
    CHECK(fec_risk_send_rate(&m, t, &out) && out <= 510 * PPS, "min of two %llu", (unsigned long long)out);
    /* stale after 2F */
    CHECK(!fec_risk_send_rate(&m, t + 3 * f, &out), "stale after 2F");
    /* limited: no rate until a clean window closes */
    fec_risk_send_sent(&m, t, srtt, true);
    CHECK(!fec_risk_send_rate(&m, t, &out), "limited");
    double tail[17];
    fec_risk_send_tail(&m, t, tail);
    CHECK(tail[0] == 1.0 && tail[16] > tail[8] && tail[8] > tail[0], "tail %g %g", tail[0], tail[16]); /* tail[0]: the bucket at now */
    CHECK(fec_risk_send_recent(&m, t) > 0, "recent");
}

int main(void)
{
    fec_ratchet_rises_only_after_sustain_and_quiet();
    fec_ratchet_dip_restarts_window();
    fec_ratchet_app_limited_restarts_window();
    fec_ratchet_congestion_event_resets();
    fec_ratchet_fine_samples_merge_conservatively();
    smallrisk_root_send_rate();
    smallrisk_app_evidence();
    smallrisk_app_evidence_windows();
    smallrisk_pq_p_rate();
    smallrisk_pq_p_queue();
    smallrisk_app_limited_and_bursts();
    ik_dup_trigger_and_latch();
    ik_rand_off();
    ik_tail_at_current_p();
    risk_send_rate_meter();
    printf("stp_fec_risk: %d checks, %d failures\n", checks, fails);
    return fails != 0;
}
