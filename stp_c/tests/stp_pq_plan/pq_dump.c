/* pq_dump.c -- prints the PQ planning grid of rust_pq_dump.rs (the Rust
 * target_validation pq_dump test, b0547a2) from the C port, line for line.
 * Floats are printed as IEEE bit patterns: the comparison is exact. */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "stp_fec.h"

#define PPS 1000000ull
#define SRTT 50000000ull
#define NOW 1000000000ull

static const char *b(double x)
{
    static char buf[8][24];
    static int i;
    uint64_t u;
    memcpy(&u, &x, 8);
    char *s = buf[i++ & 7];
    snprintf(s, 24, "%016llx", (unsigned long long)u);
    return s;
}

static void pl(bool ok, const fec_plan *p)
{
    if (!ok) {
        printf("Err\n");
        return;
    }
    printf("%u %u %u %u %s %llu %llu\n", p->k, p->proactive, p->lower, p->upper, b(p->upper_probability),
           (unsigned long long)p->mix_threshold, (unsigned long long)p->mix_draw);
}

static const double PS[9] = {0.001, 0.005, 0.01, 0.02, 0.0571, 0.1, 0.1666, 0.2, 0.3};
static const double EPS[4] = {0.002, 2e-4, 2e-7, 1e-12};
static const uint64_t SS[4] = {576, 1408, 9152, 65536};

static int cmpu(const void *a, const void *b_)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b_;
    return x < y ? -1 : x > y;
}

static int ks(uint32_t *out)
{
    int n = 0;
    for (uint32_t k = 1; k <= 64; k++) out[n++] = k;
    double x = 64;
    while (x < 60000.) {
        x *= 1.21;
        uint32_t v = (uint32_t)x;
        out[n++] = v < 60000 ? v : 60000;
    }
    uint32_t extra[] = {200, 201, 230, 999, 1000, 1001, 1834, 25000, 32000, 32001, 58254, 60000, 60001};
    for (size_t i = 0; i < sizeof extra / sizeof extra[0]; i++) out[n++] = extra[i];
    qsort(out, n, 4, cmpu);
    int m = 0;
    for (int i = 0; i < n; i++)
        if (m == 0 || out[m - 1] != out[i]) out[m++] = out[i];
    return m;
}

static void state(fec_risk *st, uint64_t rate_pps, uint64_t anchor_pps, bool app, uint64_t ar, uint64_t aa, uint64_t srtt)
{
    memset(st, 0, sizeof *st);
    fec_app_send a;
    if (app) {
        a.recent = ar * PPS;
        a.allowed = aa * PPS;
        double w = (double)fec_pq_app_window_ns(srtt) / 1e9;
        for (int k = 0; k < 17; k++) a.tail[k] = (double)ar * w * (double)k / 16.;
    }
    fec_risk_rate(st, rate_pps * PPS, anchor_pps * PPS, 'C', srtt, app ? &a : NULL, NOW);
}

int main(void)
{
    const double lnx[] = {1e-300, 1e-20, 2e-6, 0.002, 0.3, 0.5, 0.7071, 1., 1.5, 2., 10., 1e10, 5e-324, 2.2e-308,
                          1.4142135623730951, 1.4142135623730954, 5., 300.};
    for (size_t i = 0; i < sizeof lnx / sizeof lnx[0]; i++) printf("ln %zu %s\n", i, b(fec_ln_det(lnx[i])));
    const double slp[] = {0., -0.1, 0.001, 0.01, 0.1, 0.3, 0.99, 1.0, 1.5, NAN};
    for (int i = 0; i < 10; i++)
        for (size_t n = 0; n <= 9; n++) printf("sl %d %zu %s\n", i, n, b(fec_symbol_loss(slp[i], n)));
    const uint32_t ppms[] = {0, 1, 999, 1000, 10000, 123456, 300000, 999999, 1000000};
    for (int i = 0; i < 9; i++)
        for (size_t n = 0; n <= 8; n++) printf("slp %u %zu %u\n", ppms[i], n, fec_symbol_loss_ppm(ppms[i], n));
    static uint32_t kv[256];
    int nk = ks(kv);
    const uint64_t offs[] = {0, 4096, 1 << 20, 32 << 20};
    for (int ki = 0; ki < nk; ki++)
        for (int pi = 0; pi < 9; pi++)
            for (int si = 0; si < 4; si++)
                for (int oi = 0; oi < 4; oi++) {
                    uint32_t k = kv[ki];
                    uint64_t len = (uint64_t)k * SS[si];
                    printf("cv %u %d %llu %llu %s\n", k, pi, (unsigned long long)SS[si], (unsigned long long)offs[oi],
                           b(fec_pq_curve(k, PS[pi], offs[oi], len)));
                }
    const uint32_t bk[] = {1, 200, 201, 300, 999, 1000, 5000, 60000};
    const double be[] = {0., 0.37, 3.5, 100.}, bm[] = {0., 1.2, 50., 900.};
    for (int i = 0; i < 8; i++)
        for (int ei = 0; ei < 4; ei++)
            for (int mi = 0; mi < 4; mi++) printf("bl %u %d %d %s\n", bk[i], ei, mi, b(fec_pq_blend(bk[i], be[ei], bm[mi])));
    const double re[] = {-1., 0., 0.365, 2.0, 2.5, 17.999999, 1e6};
    const uint64_t rd[] = {0, 5, 1ull << 62, 6733093969148473344ull, UINT64_MAX};
    for (int ei = 0; ei < 7; ei++)
        for (int di = 0; di < 5; di++) {
            printf("rs %d %llu ", ei, (unsigned long long)rd[di]);
            fec_plan p = fec_pq_resolve(73, re[ei], rd[di]);
            pl(true, &p);
        }
    for (int ki = 0; ki < nk; ki++)
        for (int pi = 0; pi < 9; pi++)
            for (int ei = 0; ei < 4; ei++) {
                uint32_t k = kv[ki], h;
                double dl, dh;
                if (fec_pq_reserve(k, PS[pi], EPS[ei], FEC_PQ_MAX_PLAN_K, &h, &dl, &dh))
                    printf("rv %u %d %d %u %s %s\n", k, pi, ei, h, b(dl), b(dh));
                else printf("rv %u %d %d Err\n", k, pi, ei);
                fec_plan p;
                printf("pp %u %d %d ", k, pi, ei);
                pl(fec_plan_with_policy_max(k, 2, fec_draw(k), true, PS[pi], true, EPS[ei], FEC_PQ_MAX_PLAN_K, true, &p),
                   &p);
                printf("pt %u %d %d ", k, pi, ei);
                pl(fec_plan_with_policy_max(k, 1, 7, true, PS[pi], true, EPS[ei], fec_max_tail_plan_k(), true, &p), &p);
            }
    for (int ki = 0; ki < nk; ki++)
        for (int pi = 0; pi < 9; pi++)
            for (int si = 0; si < 4; si++) {
                uint32_t k = kv[ki];
                fec_admission a;
                memset(&a, 0, sizeof a);
                a.p_eff = PS[pi];
                uint64_t l64 = (uint64_t)k * SS[si];
                uint32_t len = l64 > UINT32_MAX ? UINT32_MAX : (uint32_t)l64;
                uint32_t total = 100u << 20;
                uint32_t uo[4][2] = {{0, len}, {0, total}, {4096, total}, {32u << 20, total}};
                for (int i = 0; i < 4; i++) {
                    fec_plan p;
                    printf("ua %u %d %llu %u %u ", k, pi, (unsigned long long)SS[si], uo[i][0], uo[i][1]);
                    pl(fec_pq_plan_at_unit_admission(k, 2, fec_draw(9), &a, uo[i][0], len, uo[i][1], &p), &p);
                    printf("us %u %d %llu %u %u ", k, pi, (unsigned long long)SS[si], uo[i][0], uo[i][1]);
                    pl(fec_pq_plan_at_unit_slices(k, 2, fec_draw(9), &a, 0.73 * (double)k * PS[pi], uo[i][0], len,
                                                  uo[i][1], &p),
                       &p);
                }
            }
    struct {
        uint64_t r, an;
        bool app;
        uint64_t ar, aa, srtt;
    } sts[] = {{12000, 10000, false, 0, 0, SRTT},     {10000, 10000, false, 0, 0, SRTT},
               {20000, 10000, false, 0, 0, SRTT},     {1500, 10000, true, 1500, 40000, SRTT},
               {0, 10000, true, 0, 40000, SRTT},      {4000, 10000, true, 4000, 40000, SRTT},
               {700, 1000, false, 0, 0, 200000000},   {90000, 80000, false, 0, 0, 1000000},
               {0, 0, false, 0, 0, 0},                {12000, 10000, false, 0, 0, 0}};
    for (int si = 0; si < 10; si++) {
        fec_risk st;
        state(&st, sts[si].r, sts[si].an, sts[si].app, sts[si].ar, sts[si].aa, sts[si].srtt);
        const uint64_t roots[] = {3, 1000, 72000};
        for (int i = 0; i < 3; i++) {
            fec_admission a = fec_risk_admission(&st, roots[i], NOW);
            printf("ad %d %llu %s %s %s\n", si, (unsigned long long)roots[i], b(a.risk), b(a.p_eff),
                   a.slow ? "true" : "false");
        }
        const uint64_t syms[] = {1, 576, 1408, 9152, 65536, 1 << 21};
        for (int i = 0; i < 6; i++)
            printf("ss %d %llu %u\n", si, (unsigned long long)syms[i], fec_pq_slice_symbols(&st, syms[i]));
        const uint32_t tk[] = {1, 10, 100, 1000, 74473, 100000}, rems[] = {0, 1, 5}, tsym[] = {0, 1408, 9152};
        for (int i = 0; i < 6; i++)
            for (int j = 0; j < 3; j++)
                for (int m = 0; m < 3; m++) {
                    fec_tail t;
                    if (fec_pq_tail_plan(&st, tk[i], rems[j], 2, fec_draw(tk[i]), tsym[m], NOW, &t))
                        printf("tl %d %u %u %u %s %u %u\n", si, tk[i], rems[j], tsym[m], b(t.risk), t.k, t.added);
                    else printf("tl %d %u %u %u Err\n", si, tk[i], rems[j], tsym[m]);
                }
    }
    /* the stp.rs slice walk through the send-path API */
    struct {
        uint32_t k;
        uint64_t len;
        uint32_t off, total;
        uint64_t r0, r1;
    } sw[] = {{5000, 7040000, 0, 7040000, 12000, 15000},
              {23831, 33554432, 33554432, 104857600, 20000, 9000},
              {60000, 33554432, 0, 104857600, 9000, 30000},
              {800, 1126400, 4096, 2000000, 11000, 11000},
              {100, 140800, 0, 140800, 0, 0}};
    for (int ci = 0; ci < 5; ci++) {
        fec_risk st;
        state(&st, sw[ci].r0, 10000, false, 0, 0, SRTT);
        uint64_t root_packets = (sw[ci].total + 1407ull) / 1408;
        fec_pq_slice sl;
        if (!fec_pq_slice_open(&st, sw[ci].k, sw[ci].len, root_packets, NOW, &sl)) {
            printf("sw %d none\n", ci);
            continue;
        }
        int n = 0;
        for (uint32_t next_id = 1; next_id <= sw[ci].k; next_id++) {
            if (next_id == sw[ci].k / 2) fec_risk_rate(&st, sw[ci].r1 * PPS, 10000 * PPS, 'C', SRTT, NULL, NOW);
            uint32_t end = sl.end;
            fec_pq_slice_advance(&sl, &st, next_id, sw[ci].k, sw[ci].len, sw[ci].off, NOW);
            n += next_id == end || next_id == sw[ci].k;
        }
        fec_plan p;
        bool ok = fec_pq_slice_settle(&sl, sw[ci].k, 2, fec_draw((uint64_t)ci), sw[ci].off, (uint32_t)sw[ci].len,
                                      sw[ci].total, &p);
        printf("sw %d %d %s %s ", ci, n, b(sl.e), b(sl.p_sources));
        pl(ok, &p);
    }
    return 0;
}
