/*
 * cc_curve.c -- pure functions of Rust's congestion controller
 * (shielded_transport_pigeon 87a5023, src/stp.rs and src/congestion.rs),
 * ported one to one so the C sender computes the same rates:
 *
 *   cubic_rate_with_options   the rate curve after a congestion event
 *   regrowth_uppsps           least slope by event class
 *   curve_rtt_ns, curve_k_ns  RTT knots and recovery time of the curve
 *   rtt_reanchor_age          curve age on an RTT change
 *   startup byte_rate/seed    RTT-normalized network-byte startup
 *   byte pacing               credit / debt (congestion.rs BytePacing)
 *   fair_level, ReceiveCap    RateLimits helpers
 *
 * Rates are micro-packets per second (upps) as in Rust.
 */
#include <math.h>
#include <stdlib.h>
#include "stp_cc.h"
#include "stp_u128.h"

uint64_t cc_mul_div(uint64_t a, uint64_t b, uint64_t d)
{
    if (d == 0) d = 1;
    u128 r = u128_div64(u128_mul(a, b), d);
    return u128_lo(u128_div64(r, UINT64_MAX)) ? UINT64_MAX : u128_lo(r);   /* saturate */
}

static uint64_t f2u(double v)
{
    /* Rust `as u64`: saturating, NaN -> 0 */
    if (!(v > 0)) return 0;
    if (v >= 18446744073709551615.0) return UINT64_MAX;
    return (uint64_t)v;
}

double cc_regrowth_uppsps(int cls, double anchor_upps)
{
    double c = anchor_upps * 70.0 / 1000.0;
    if (c > 2000000000.0) c = 2000000000.0;
    return cls == CC_EV_MARKED ? c + 200000000.0 : c;
}

uint64_t cc_cubic_rate(uint64_t t_ns, uint64_t r_max, uint64_t k_ns, int cls, char *mode_out)
{
    const cc_policy *cc = &CC_SHIP;
    char mode;
    uint64_t out;
    if (k_ns == 0) {
        if (mode_out) *mode_out = 'R';
        return r_max < CC_MAX_RATE_UPPS ? r_max : CC_MAX_RATE_UPPS;
    }
    double t = (double)t_ns, r = (double)r_max, k = (double)k_ns;
    double drop = r * (1.0 - cc->beta);
    double rtt_seconds = k / ((double)cc->recovery_rtts * 1e9);
    double floor = cc_regrowth_uppsps(cls, r);
    double ceiling = cc->max_growth_uppsps;
    double min_growth = floor / 1e9 * t;
    double linear_cap_slope = ceiling / 1e9;
    double r_rp = r * cc->rate_rp;
    double r_drop = r_rp - r * cc->beta;
    double rate;
    if (t <= k) {
        double p = 1.0 - t / k;
        rate = r_rp - r_drop * p * p + min_growth;
        if (rate < r * cc->beta) rate = r * cc->beta;
        out = f2u(rate);
        mode = 'R';
    } else {
        double dt = t - k;
        double t_pg = (cc->time_pg - 1.0) * k;
        double t_gs = (cc->time_gs - 1.0) * k;
        double r_pg = r * cc->rate_pg;
        double r_gs = r * cc->rate_gs;
        double p_slope = (r_pg - r_rp) / t_pg;
        if (dt <= t_pg) {
            rate = r_rp + p_slope * dt + min_growth;
            double capped = r_rp + linear_cap_slope * dt + min_growth;
            rate = fmin(rate, capped);
            if (!isfinite(rate)) rate = r;
            out = f2u(rate);
            mode = 'P';
        } else {
            double g_dt = t_gs - t_pg;
            double a = (r_gs - r_pg - p_slope * g_dt) / (g_dt * g_dt);
            if (dt <= t_gs) {
                double u = dt - t_pg;
                rate = r_pg + p_slope * u + a * u * u + min_growth;
                double capped = r + linear_cap_slope * dt + min_growth;
                rate = fmin(rate, capped);
                if (!isfinite(rate)) rate = r;
                out = f2u(rate);
                mode = 'G';
            } else {
                double g_exit_slope = p_slope + 2.0 * a * g_dt;
                double k_s = k * 3.0;
                double s_amplitude = drop * 10.0;
                double u = dt - t_gs;
                double ps = u / k_s;
                double ps2 = ps * ps;
                double ps5 = ps2 * ps2 * ps;
                rate = r_gs + g_exit_slope * u + s_amplitude * ps5 * ps5 + min_growth;
                double capped = r + linear_cap_slope * dt + min_growth;
                double uncapped = rate;
                rate = fmin(rate, capped);
                if (!isfinite(rate)) rate = r;
                mode = uncapped > capped ? 'L' : 'S';
                out = f2u(rate);
            }
        }
    }
    /* finish */
    double absolute = r * cc->beta + (floor + ceiling) / 1e9 * t;
    double relative = r * cc->beta * exp(cc->relative_growth_per_rtt * t / (rtt_seconds * 1e9)) + min_growth;
    uint64_t lim = f2u(fmin(relative, absolute));
    if (out > lim) out = lim;
    if (out > CC_MAX_RATE_UPPS) out = CC_MAX_RATE_UPPS;
    if (mode_out) *mode_out = mode;
    return out;
}
