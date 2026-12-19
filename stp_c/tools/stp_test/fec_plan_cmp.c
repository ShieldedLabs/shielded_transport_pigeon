/* fec_plan_cmp.c -- prints the same table as /tmp/csend_rs plan_cmp.rs
 * (Rust fec_adapt / target_validation) from the C port in fec_plan.c. */
#include <stdio.h>
#include <string.h>
#include "stp_fec.h"

static void pr_plan(const char *tag, const char *ps, uint32_t k, bool ok, const fec_plan *p)
{
    if (ok) printf("%s %s %u Ok((%u, %u, %u, %llu))\n", tag, ps, k, p->proactive, p->lower, p->upper,
                   (unsigned long long)p->mix_threshold);
    else printf("%s %s %u Err\n", tag, ps, k);
}

static uint64_t bits(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }

int main(void)
{
    uint64_t seeds[] = {0, 1, 2, 77, 1ull << 40, UINT64_MAX};
    for (int i = 0; i < 6; i++) printf("draw %llu %llu\n", (unsigned long long)seeds[i], (unsigned long long)fec_draw(seeds[i]));
    const double ps[] = {0.001, 0.002, 0.0057, 0.01, 0.03, 0.05, 0.1, 0.3};
    const char *pss[] = {"0.001", "0.002", "0.0057", "0.01", "0.03", "0.05", "0.1", "0.3"};
    uint32_t ks[307];
    int nk = 0;
    for (uint32_t k = 1; k <= 300; k++) ks[nk++] = k;
    uint32_t extra[] = {500, 1000, 2000, 5000, 9000, 18079, 32000};
    for (int i = 0; i < 7; i++) ks[nk++] = extra[i];
    for (int pi = 0; pi < 8; pi++) {
        fec_admission a;
        memset(&a, 0, sizeof a);
        a.p_eff = ps[pi];
        for (int ki = 0; ki < nk; ki++) {
            uint32_t k = ks[ki];
            fec_plan pl;
            bool ok = fec_plan_at_admission(k, 2, fec_draw(k), &a, &pl);
            pr_plan("adm", pss[pi], k, ok, &pl);
            uint32_t total = 3000000, off = k * 7, len = k * 116 < total - off ? k * 116 : total - off;
            ok = fec_plan_at_unit_admission(k, 2, fec_draw(99), &a, off, len, total, &pl);
            pr_plan("unit", pss[pi], k, ok, &pl);
            uint32_t up;
            if (fec_adaptive_unit_packet_upper(k, &a, 2000000, &up)) printf("upper %s %u Ok(%u)\n", pss[pi], k, up);
            else printf("upper %s %u Err\n", pss[pi], k);
        }
    }
    uint32_t kts[] = {40000, 100000, 1000000};
    for (int i = 0; i < 3; i++) {
        fec_plan pl;
        if (fec_plan_with_max(kts[i], 2, 12345, true, 0.01, true, 0.002, 9000000, &pl))
            printf("max %u Ok((%u, %u, %u))\n", kts[i], pl.proactive, pl.lower, pl.upper);
        else printf("max %u Err\n", kts[i]);
    }
    uint64_t qk[] = {1, 5, 50, 128, 129, 1000, 100000};
    for (int i = 0; i < 7; i++)
        for (int pi = 0; pi < 8; pi++)
            printf("q %llu %s %llu %llu %llu %llu\n", (unsigned long long)qk[i], pss[pi],
                   (unsigned long long)fec_iid_count_quantile(qk[i], ps[pi], 0.002),
                   (unsigned long long)fec_min_repair_blocks(qk[i], ps[pi], fec_z_for_eps(0.01), 0.01),
                   (unsigned long long)fec_formula_repair_blocks(qk[i], ps[pi], 2.3),
                   (unsigned long long)fec_mean_repairs(qk[i], ps[pi]));
    static fec_adaptive a;
    fec_config cfg = FEC_SHIP_INIT;
    fec_adaptive_init(&a, &cfg, 1000);
    uint64_t x = 88172645463325252ull, now = 1000;
    for (uint64_t seq = 0; seq < 200000; seq++) {
        fec_adaptive_on_data_sent(&a, seq);
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        bool lost = x % 1000 < (seq % 20000 < 3000 ? 80u : 7u);
        now += 37000;
        fec_adaptive_on_sequence_finalized(&a, seq, lost, now);
        if (seq % 1000 == 0) fec_adaptive_tick(&a, now);
        if (seq % 9973 == 0) {
            fec_adaptive_set_base_context(&a, now, 50000000000ull + seq * 1000, seq % 2 == 0, 300000000);
            uint64_t kgs[] = {0, 3, 40, 300, 5000};
            for (int i = 0; i < 5; i++) {
                uint64_t kg = kgs[i];
                bool o1, o2, o3, o4;
                uint64_t r1 = fec_budget_tail_for_codecs(&a, kg, 2, 1, 0, 30, 1, 100, kg > 1 ? kg : 1, &o1);
                uint64_t r2 = fec_budget_tail_repairs(&a, kg, 1, 3, 2, 10, 0.001, 50, &o2);
                uint64_t r3 = fec_base_initial_repairs(&a, kg, 0.001, &o3);
                uint64_t r4 = fec_base_tail_repairs(&a, kg, 0, 0, 0, 5, 0.01, &o4);
                printf("cost %llu %llu (%llu, %s) (%llu, %s) (%llu, %s) (%llu, %s)\n", (unsigned long long)seq,
                       (unsigned long long)kg, (unsigned long long)r1, o1 ? "true" : "false", (unsigned long long)r2,
                       o2 ? "true" : "false", (unsigned long long)r3, o3 ? "true" : "false", (unsigned long long)r4,
                       o4 ? "true" : "false");
            }
            printf("p %llu %llx\n", (unsigned long long)seq, (unsigned long long)bits(a.p));
        }
    }
    fec_risk st;
    memset(&st, 0, sizeof st);
    uint64_t cases[4][3] = {{1000000000ull, 2000000000ull, 20000000}, {5000000000ull, 5000000000ull, 50000000},
                            {90000000000ull, 100000000000ull, 1000000}, {1, 0, 0}};
    uint64_t t = 1;
    for (int c = 0; c < 4; c++) {
        uint64_t rate = cases[c][0], anchor = cases[c][1], rtt = cases[c][2];
        fec_risk_rate(&st, rate, anchor, 'P', rtt, NULL, t);
        fec_risk_rtt(&st, rtt + 5000000, rtt, t);
        fec_admission ad = fec_risk_admission(&st, 100, t);
        printf("risk %llu %llx %llx %s\n", (unsigned long long)rate, (unsigned long long)bits(ad.risk),
               (unsigned long long)bits(ad.p_eff), fec_duplicate_now(&st, t) ? "true" : "false");
        uint32_t tk[] = {1, 10, 100, 1000, 100000}, rems[] = {0, 1, 5};
        for (int i = 0; i < 5; i++)
            for (int j = 0; j < 3; j++)
                for (int b = 0; b < 2; b++) {
                    fec_tail tp;
                    bool ok = fec_tail_plan(&st, tk[i], rems[j], 2, fec_draw(tk[i]), b ? 0.004 : 0.0, t, &tp);
                    if (ok) printf("%s %llu %u %u Ok((%llu, %u, %u))\n", b ? "tailb" : "tail", (unsigned long long)rate,
                                   tk[i], rems[j], (unsigned long long)bits(tp.risk), tp.k, tp.added);
                    else printf("%s %llu %u %u Err\n", b ? "tailb" : "tail", (unsigned long long)rate, tk[i], rems[j]);
                }
    }
    return 0;
}
