/*
 * fec_plan.c -- Rust's adaptive FEC planning (shielded_transport_pigeon
 * 87a5023 src/fec.rs, mod fec_adapt and mod target_validation), one to one:
 * the loss estimators, repair-count formulas, P4 risk admission and
 * per-unit plans the sender uses to decide how many repair symbols a unit
 * gets. Floating point follows Rust operation for operation (powi via
 * __builtin_powi) so the integer plans agree.
 */
#include <math.h>
#include <string.h>
#include "stp_fec.h"
#include "stp_u128.h"

static uint64_t f2u(double v)
{
    if (!(v > 0)) return 0;
    if (v >= 18446744073709551615.0) return UINT64_MAX;
    return (uint64_t)v;
}

static double clampd(double v, double lo, double hi)
{
    return v < lo ? lo : v > hi ? hi : v;
}

uint64_t fec_mean_repairs(uint64_t k, double p)
{
    if (k == 0) return 0;
    double pc = clampd(p, 0.0, 0.9);
    uint64_t r = f2u(ceil((double)k * pc / (1.0 - pc)));
    r = r + 2 < r ? UINT64_MAX : r + 2;
    return r < k ? r : k;
}

double fec_z_for_eps(double eps)
{
    eps = clampd(eps, 1e-300, 0.5);
    double t = sqrt(-2.0 * log(eps));
    return t - (2.515517 + 0.802853 * t + 0.010328 * t * t) / (1.0 + 1.432788 * t + 0.189269 * t * t + 0.001308 * t * t * t);
}

uint64_t fec_formula_repair_blocks(uint64_t k, double p, double z)
{
    p = clampd(p, 1e-9, 0.9);
    double s = sqrt(p * (1.0 - p));
    double c = fmax((z * z - 1.0) * (1.0 - 2.0 * p) / 6.0, 0.0);
    double kk = (double)k + c;
    double x = (z * s + sqrt(z * z * s * s + 4.0 * (1.0 - p) * kk)) / (2.0 * (1.0 - p));
    uint64_t n = f2u(ceil(x * x));
    return n > k ? n - k : 0;
}

double fec_binomial_tail(uint64_t n, double p, uint64_t m)
{
    if (m == 0) return 1.0;
    if (m > n) return 0.0;
    double pmf = __builtin_powi(1.0 - p, (int)n);
    double r = p / (1.0 - p);
    double tail = 0.0;
    for (uint64_t j = 0; j <= n; j++) {
        if (j >= m) tail += pmf;
        pmf *= (double)(n - j) / (double)(j + 1) * r;
    }
    return tail;
}

#define EXACT_MAX_K 128

uint64_t fec_min_repair_blocks(uint64_t k, double p, double z, double eps)
{
    if (k > EXACT_MAX_K) return fec_formula_repair_blocks(k, p, z);
    p = clampd(p, 1e-9, 0.9);
    uint64_t n = k, limit = k + fec_formula_repair_blocks(k, p, z);
    while (n < limit && fec_binomial_tail(n, p, n - k + 1) > eps) n++;
    return n - k;
}

uint64_t fec_iid_count_quantile(uint64_t n, double p, double eps)
{
    if (n == 0) return 0;
    p = clampd(p, 1e-9, 0.9);
    eps = clampd(eps, 1e-300, 0.5);
    if (n <= EXACT_MAX_K) {
        uint64_t lo = 0, hi = n;
        while (lo < hi) {
            uint64_t mid = (lo + hi) / 2;
            if (fec_binomial_tail(n, p, mid + 1) <= eps) hi = mid; else lo = mid + 1;
        }
        return lo;
    }
    double z = fec_z_for_eps(eps);
    double np = (double)n * p;
    double q = np + z * sqrt(np * (1.0 - p)) + (z * z - 1.0) * (1.0 - 2.0 * p) / 6.0;
    if (!(q > 0.0)) return 0;
    uint64_t c = f2u(ceil(q));
    return c < n ? c : n;
}

double fec_base_group_eps(size_t codecs)
{
    return FEC_BASE_EPS_ROOT / (double)(codecs ? codecs : 1);
}

uint64_t fec_budget_repair_limit_for_cap(uint64_t k, uint32_t cap_percent)
{
    return u128_muldiv(cap_percent, k, 100);
}

uint64_t fec_repair_blocks(uint64_t k, double p, double z, double eps, uint32_t extra, double max_redundancy)
{
    uint64_t r = fec_min_repair_blocks(k, p, z, eps) + extra;
    uint64_t cap = f2u(ceil((double)k * max_redundancy));
    if (cap < 1) cap = 1;
    return r < 1 ? 1 : r > cap ? cap : r;
}

/* ------------------------------------------------------------ LossTracker */

void fec_loss_tracker_init(fec_loss_tracker *t, const fec_config *cfg, uint64_t now)
{
    t->cfg = *cfg;
    t->st_start_ns = now;
    t->st_finalized = t->st_lost = 0;
    for (int i = 0; i < 16; i++) { t->ring[i][0] = UINT64_MAX; t->ring[i][1] = t->ring[i][2] = 0; }
    t->have_sample = false;
    t->last_sample = 0.0;
    t->cached = cfg->initial_loss;
    t->mean = cfg->initial_loss;
    t->last_refresh_ns = now;
}

static void lt_refresh(fec_loss_tracker *t, uint64_t now)
{
    t->last_refresh_ns = now;
    if (!t->have_sample) return;
    uint64_t n = t->cfg.slots < 1 ? 1 : t->cfg.slots > 16 ? 16 : t->cfg.slots;
    uint64_t idx = now / (t->cfg.slot_ns ? t->cfg.slot_ns : 1);
    uint64_t f = 0, l = 0;
    for (int i = 0; i < 16; i++)
        if (t->ring[i][0] != UINT64_MAX && t->ring[i][0] + n > idx) { f += t->ring[i][1]; l += t->ring[i][2]; }
    t->cached = (double)l / (double)(f ? f : 1);
}

static void lt_sample(fec_loss_tracker *t, uint64_t now, uint64_t finalized, uint64_t lost)
{
    double loss = (double)lost / (double)finalized;
    t->mean = t->have_sample ? t->mean * 0.875 + loss * 0.125 : loss;
    t->have_sample = true;
    t->last_sample = loss;
    uint64_t n = t->cfg.slots < 1 ? 1 : t->cfg.slots > 16 ? 16 : t->cfg.slots;
    uint64_t idx = now / (t->cfg.slot_ns ? t->cfg.slot_ns : 1);
    uint64_t *s = t->ring[idx % n];
    if (s[0] != idx) { s[0] = idx; s[1] = s[2] = 0; }
    s[1] += finalized;
    s[2] += lost;
    lt_refresh(t, now);
}

void fec_loss_tracker_tick(fec_loss_tracker *t, uint64_t now, uint64_t finalized_delta, uint64_t lost_delta)
{
    t->st_finalized += finalized_delta;
    t->st_lost += lost_delta;
    uint64_t elapsed = now > t->st_start_ns ? now - t->st_start_ns : 0;
    uint64_t mp = t->cfg.min_packets;
    if (elapsed >= t->cfg.bucket_ns &&
        (t->st_finalized >= (mp > 1 ? mp : 1) || t->st_lost >= ((mp > 4 ? mp : 4) + 3) / 4)) {
        uint64_t f = t->st_finalized, l = t->st_lost;
        t->st_start_ns = now;
        t->st_finalized = t->st_lost = 0;
        lt_sample(t, now, f, l);
    } else if (now - t->last_refresh_ns >= t->cfg.bucket_ns && now >= t->last_refresh_ns) {
        lt_refresh(t, now);
    }
}

/* ------------------------------------------------------------ SpanLossProfile */

static size_t span_bin(uint32_t losses)
{
    if (losses < 128) return losses;
    unsigned log = 31 - (unsigned)__builtin_clz(losses);
    uint32_t base = 1u << log;
    uint32_t step = base / 16;
    return 128 + (log - 7) * 16 + (losses - base + step - 1) / step;
}

static uint64_t span_upper(size_t bin)
{
    if (bin < 128) return bin;
    uint64_t base = 128ull << ((bin - 128) / 16);
    return base + (uint64_t)((bin - 128) % 16) * (base / 16);
}

void fec_span_init(fec_span *s)
{
    memset(s, 0, sizeof *s);
    s->epochs[0] = s->epochs[1] = UINT64_MAX;
}

uint64_t fec_span_unresolved(const fec_span *s)
{
    return s->sent_total > s->seen ? s->sent_total - s->seen : 0;
}

void fec_span_on_data_sent(fec_span *s, uint64_t seq)
{
    size_t bit = (size_t)(seq % (FEC_SPAN_WORDS * 64));
    s->data_sent[bit / 64] |= 1ull << (bit % 64);
    s->sent_total++;
    uint64_t u = fec_span_unresolved(s);
    if (u > s->pending_peak) s->pending_peak = u;
}

static void span_outcome(fec_span *s, bool lost, uint64_t now, uint64_t window_ns)
{
    uint64_t half = window_ns / 2;
    uint64_t epoch = now / (half ? half : 1);
    unsigned h = (unsigned)(epoch % 2);
    if (s->epochs[h] != epoch) {
        memset(s->hist[h], 0, sizeof s->hist[h]);
        s->epochs[h] = epoch;
    }
    size_t pos = (size_t)s->seen & 65535;
    for (int scale = 0; scale < 16; scale++) {
        size_t n = (size_t)2 << scale;
        size_t old = (pos + 65536 - n) & 65535;
        uint32_t expired = (uint32_t)((s->history[old / 64] >> (old % 64)) & 1);
        s->counts[scale] = s->counts[scale] + (uint32_t)lost - expired;
        size_t stride = n / 16 ? n / 16 : 1;
        if (s->seen + 1 >= n && (s->seen + 1) % stride == 0) {
            size_t bin = span_bin(s->counts[scale]);
            if (s->hist[h][scale][bin] != UINT32_MAX) s->hist[h][scale][bin]++;
        }
    }
    if (lost) s->history[pos / 64] |= 1ull << (pos % 64);
    else s->history[pos / 64] &= ~(1ull << (pos % 64));
    s->seen++;
    s->lost_total += lost;
}

void fec_span_on_sequence_finalized(fec_span *s, uint64_t seq, bool lost, uint64_t now, uint64_t window_ns)
{
    size_t bit = (size_t)(seq % (FEC_SPAN_WORDS * 64));
    if (!(s->data_sent[bit / 64] & (1ull << (bit % 64)))) return;
    s->data_sent[bit / 64] &= ~(1ull << (bit % 64));
    span_outcome(s, lost, now, window_ns);
}

/* tail_losses_latest_details; false = None */
static bool span_tail_latest(const fec_span *s, uint64_t n, double eps, uint64_t latest, uint64_t *out)
{
    uint64_t pieces = (n + 65535) / 65536;
    if (pieces < 1) pieces = 1;
    n = (n + pieces - 1) / pieces;
    if (n < 2) n = 2;
    size_t scale = (size_t)(64 - __builtin_clzll(n - 1));
    scale = scale ? scale - 1 : 0;
    if (scale > 15) scale = 15;
    uint64_t bins[FEC_SPAN_BINS] = {0};
    for (int h = 0; h < 2; h++)
        if (s->epochs[h] != UINT64_MAX && s->epochs[h] + 1 >= latest)
            for (size_t b = 0; b < FEC_SPAN_BINS; b++) bins[b] += s->hist[h][scale][b];
    uint64_t total = 0;
    for (size_t b = 0; b < FEC_SPAN_BINS; b++) total += bins[b];
    if (total == 0) return false;
    uint64_t allowed_tail = f2u(floor((double)total * clampd(eps / (double)pieces, 0.0, 0.5)));
    uint64_t rank = total - allowed_tail, acc = 0;
    for (size_t b = 0; b < FEC_SPAN_BINS; b++) {
        acc += bins[b];
        if (acc >= rank) { *out = span_upper(b) * pieces; return true; }
    }
    return false;
}

bool fec_span_tail_losses_now(const fec_span *s, uint64_t n, double eps, uint64_t now, uint64_t window_ns,
                              uint64_t *out)
{
    uint64_t latest = 0;
    bool any = false;
    for (int h = 0; h < 2; h++)
        if (s->epochs[h] != UINT64_MAX) { if (!any || s->epochs[h] > latest) latest = s->epochs[h]; any = true; }
    if (!any) return false;
    uint64_t half = window_ns / 2;
    uint64_t e = now / (half ? half : 1);
    return span_tail_latest(s, n, eps, latest > e ? latest : e, out);
}

/* ------------------------------------------------------------ FecAdaptiveState */

static uint64_t g_data_generation = 1;

void fec_adaptive_init(fec_adaptive *a, const fec_config *cfg, uint64_t now)
{
    fec_loss_tracker_init(&a->tracker, cfg, now);
    a->last_finalized = a->last_lost = 0;
    a->p = fmax(a->tracker.cached, cfg->min_loss);
    fec_span_init(&a->span);
    a->data_generation = __atomic_fetch_add(&g_data_generation, 1, __ATOMIC_RELAXED);
    a->base_now_ns = now;
    a->has_base_horizon = false;
    a->base_horizon = 0;
    a->pieces = 1;
}

void fec_adaptive_tick(fec_adaptive *a, uint64_t now)
{
    if (now > a->base_now_ns) a->base_now_ns = now;
    uint64_t f = a->span.seen, l = a->span.lost_total;
    fec_loss_tracker_tick(&a->tracker, now, f - a->last_finalized, l - a->last_lost);
    a->last_finalized = f;
    a->last_lost = l;
    a->p = fec_symbol_loss(a->tracker.mean, a->pieces);
}

void fec_adaptive_on_data_sent(fec_adaptive *a, uint64_t seq)
{
    fec_span_on_data_sent(&a->span, seq);
}

void fec_adaptive_on_sequence_finalized(fec_adaptive *a, uint64_t seq, bool lost, uint64_t now)
{
    if (now > a->base_now_ns) a->base_now_ns = now;
    fec_span_on_sequence_finalized(&a->span, seq, lost, now, a->tracker.cfg.window_ns);
}

/* budget_unresolved_span; has_anchor false = None. *fallback = the bool. */
uint64_t fec_budget_unresolved_span(const fec_adaptive *a, bool has_anchor, uint64_t gen, uint64_t anchor, uint64_t own,
                                    bool *fallback)
{
    uint64_t v;
    if (has_anchor && gen == a->data_generation && anchor <= a->span.sent_total) {
        uint64_t m = a->span.seen > anchor ? a->span.seen : anchor;
        v = a->span.sent_total > m ? a->span.sent_total - m : 0;
        *fallback = false;
    } else {
        v = fec_span_unresolved(&a->span);
        *fallback = true;
    }
    if (own > v) v = own;
    return v == UINT64_MAX ? v : v + 1;
}

#define BASE_ITER_LIMIT 64

/* cost_target; false = None */
static bool cost_target(const fec_adaptive *a, uint64_t whole_k, size_t codecs, bool known_multi, double *eps_o,
                        double *p_o, uint64_t *reserve_o)
{
    double p0 = a->p, ml = a->tracker.cfg.min_loss;
    if (!isfinite(p0) || !(p0 >= 0.0 && p0 < 1.0) || !isfinite(ml) || !(ml >= 0.0 && ml < 1.0)) return false;
    double p = fmax(p0, ml);
    if (p == 0.0 || whole_k == 0 || whole_k > UINT32_MAX) return false;
    uint64_t hh = a->has_base_horizon ? a->base_horizon : whole_k;
    double h = (double)(hh ? hh : 1);
    double eps = clampd(p / (1.0 + (double)whole_k / h) / (double)(codecs ? codecs : 1), 1e-12, 0.5);
    double zero = pow(1.0 - p, (double)whole_k);
    double one = (double)whole_k * p * pow(1.0 - p, (double)(whole_k ? whole_k - 1 : 0));
    double multi = clampd(1.0 - zero - one, 0.0, 1.0);
    uint64_t q;
    bool empirical_multi = fec_span_tail_losses_now(&a->span, whole_k, eps * 0.5, a->base_now_ns,
                                                    a->tracker.cfg.window_ns, &q) && q >= 2;
    double rank_risk = 0.02 * (known_multi || empirical_multi ? 1.0 : multi);
    uint64_t reserve = 0;
    while (rank_risk > eps * 0.5 && reserve < 16) { rank_risk *= 0.02; reserve++; }
    *eps_o = eps;
    *p_o = p;
    *reserve_o = reserve;
    return true;
}

static uint64_t cost_fail(uint64_t kg, uint64_t start, uint64_t d, bool *f)
{
    uint64_t known = start > d ? start : d;
    *f = true;
    return kg <= UINT32_MAX && known <= UINT32_MAX - kg ? known : start;
}

static uint64_t cost_tail(const fec_adaptive *a, uint64_t kg, uint64_t whole_k, uint64_t start, uint64_t d, uint64_t rs,
                          uint64_t ug, size_t codecs, uint64_t uc, bool *failed)
{
    *failed = false;
    if (kg == 0) {
        if (start == 0 && d == 0) return 0;
        return cost_fail(kg, start, d, failed);
    }
    double eps, p;
    uint64_t rank;
    if (!cost_target(a, whole_k, codecs, d >= 2, &eps, &p, &rank)) return cost_fail(kg, start, d, failed);
    if (kg > UINT32_MAX) return cost_fail(kg, start, d, failed);
    uint64_t limit = UINT32_MAX - kg;
    if (start > limit) return cost_fail(kg, start, d, failed);
    uint64_t r = start;
    for (int i = 0; i < BASE_ITER_LIMIT; i++) {
        uint64_t e = r > rs ? r - rs : 0;
        if (uc + e < uc) return cost_fail(kg, start, d, failed);
        uint64_t n = uc + e;
        if (n > UINT32_MAX) return cost_fail(kg, start, d, failed);
        uint64_t emp = 0;
        bool has_emp = fec_span_tail_losses_now(&a->span, n, eps * 0.5, a->base_now_ns, a->tracker.cfg.window_ns, &emp);
        uint64_t iid;
        if (p <= 0.9) {
            iid = fec_iid_count_quantile(n, p, eps * 0.5);
        } else if (n <= EXACT_MAX_K) {
            uint64_t lo = 0, hi = n;
            while (lo < hi) {
                uint64_t mid = (lo + hi) / 2;
                if (1.0 - fec_binomial_tail(n, 1.0 - p, n - mid) <= eps * 0.5) hi = mid; else lo = mid + 1;
            }
            iid = lo;
        } else {
            double z = fec_z_for_eps(eps * 0.5);
            double v = ceil((double)n * p + z * sqrt((double)n * p * (1.0 - p)) + fmax((z * z - 1.0) * (1.0 - 2.0 * p) / 6.0, 0.0));
            iid = f2u(fmin(v, (double)n));
        }
        uint64_t selected = (has_emp ? emp : 0);
        if (iid > selected) selected = iid;
        if (selected > n) selected = n;
        if (ug + e < ug) return cost_fail(kg, start, d, failed);
        uint64_t exposure = ug + e;
        uint64_t spec = exposure < selected ? exposure : selected;
        spec = spec + rank < spec ? UINT64_MAX : spec + rank;
        if (d + spec < d) return cost_fail(kg, start, d, failed);
        uint64_t want = d + spec;
        uint64_t next = r > want ? r : want;
        if (next > limit) return cost_fail(kg, start, d, failed);
        if (next == r) return r;
        r = next;
    }
    return cost_fail(kg, start, d, failed);
}

static uint64_t budget_count(const fec_adaptive *a, uint64_t n, double eps_e, double eps_i)
{
    if (n == 0) return 0;
    const fec_config *c = &a->tracker.cfg;
    double prior = a->span.seen < 4096 ? c->initial_loss : c->min_loss;
    uint64_t emp = 0;
    bool has = fec_span_tail_losses_now(&a->span, n, eps_e, a->base_now_ns, c->window_ns, &emp);
    uint64_t iid = fec_iid_count_quantile(n, prior, eps_i);
    uint64_t s = has ? emp : 0;
    if (iid > s) s = iid;
    return s < n ? s : n;
}

static uint64_t budget_tail_impl(const fec_adaptive *a, uint64_t kg, uint64_t start, uint64_t d, uint64_t rs,
                                 uint64_t ug, double eps_e, double eps_i, uint64_t uc, bool *over)
{
    uint64_t r = start < kg ? start : kg;
    for (int i = 0; i < BASE_ITER_LIMIT; i++) {
        uint64_t e = r > rs ? r - rs : 0;
        uint64_t n = cc_sat_add(uc, e);
        uint64_t selected = budget_count(a, n, eps_e, eps_i);
        uint64_t future = cc_sat_add(ug, e);
        if (selected < future) future = selected;
        uint64_t want = cc_sat_add(cc_sat_add(d, 2), future);
        if (r > want) want = r;
        uint64_t next = want < kg ? want : kg;
        if (next == r) { *over = want > kg; return r; }
        r = next;
    }
    *over = true;
    return kg;
}

uint64_t fec_budget_tail_repairs(const fec_adaptive *a, uint64_t kg, uint64_t start, uint64_t d, uint64_t rs,
                                 uint64_t ug, double eps, uint64_t uc, bool *over)
{
    return budget_tail_impl(a, kg, start, d, rs, ug, eps * 10.0, eps, uc, over);
}

uint64_t fec_budget_tail_for_codecs(const fec_adaptive *a, uint64_t kg, uint64_t start, uint64_t d, uint64_t rs,
                                    uint64_t ug, size_t codecs, uint64_t uc, uint64_t whole_k, bool *over)
{
    /* cost_smooth_active() is true */
    return cost_tail(a, kg, whole_k, start, d, rs, ug, codecs, uc, over);
}

void fec_adaptive_set_base_context(fec_adaptive *a, uint64_t now, uint64_t rate_upps, bool has_timeout,
                                   uint64_t timeout_ns)
{
    if (now > a->base_now_ns) a->base_now_ns = now;
    a->has_base_horizon = false;
    if (has_timeout) {
        u128 q = u128_div64(u128_add64(u128_mul(rate_upps, timeout_ns), 999999999999999ull), 1000000000000000ull);
        uint64_t h = u128_lo(u128_div64(q, UINT64_MAX)) ? UINT64_MAX : u128_lo(q);
        if (h > 0) { a->has_base_horizon = true; a->base_horizon = h; }
    }
}

uint64_t fec_base_count_quantile(const fec_adaptive *a, uint64_t n, double eps)
{
    return budget_count(a, n, eps, eps);
}

uint64_t fec_base_initial_repairs(const fec_adaptive *a, uint64_t kg, double eps, bool *over)
{
    uint64_t h = a->has_base_horizon ? (a->base_horizon < kg ? a->base_horizon : kg) : kg;
    uint64_t b = kg < 2 ? kg : 2;
    for (int i = 0; i < BASE_ITER_LIMIT; i++) {
        uint64_t want = cc_sat_add(2, fec_base_count_quantile(a, cc_sat_add(h, b), eps));
        if (b > want) want = b;
        uint64_t next = want < kg ? want : kg;
        if (next == b) { *over = want > kg; return b; }
        b = next;
    }
    *over = true;
    return kg;
}

uint64_t fec_base_tail_repairs(const fec_adaptive *a, uint64_t kg, uint64_t start, uint64_t d, uint64_t rs, uint64_t ug,
                               double eps, bool *over)
{
    return budget_tail_impl(a, kg, start, d, rs, ug, eps, eps, fec_span_unresolved(&a->span), over);
}

/* ------------------------------------------------------------ target_validation: risk */

/* Rust reads its own monotonic clock (risk_now_ns); the C port takes the
 * caller's now, which is the same monotonic clock the sender uses. */

static const fec_risk_config RISK_CONFIG = {4, 0.98, 1.02, 0.5, 0.7, 0.1, true, 0.002, 2, true, 1.0, 10.0};

static double rand_alpha(void)
{
    return -expm1(-0.6931471805599453 / 4000.0);
}
#define RAND_MULT 2.0
#define RAND_MAX_P 0.05

static void update_latch(fec_risk *s, const fec_risk_config *c, uint64_t now);

/* risk_rate: the first call selects the design-loss model. `app`: the
 * sender is not backlogged (Rust AppSend), NULL when backlogged or
 * delay-quieted. */
void fec_risk_rate(fec_risk *s, uint64_t rate, uint64_t anchor, char mode, uint64_t smoothed_rtt_ns,
                   const fec_app_send *app, uint64_t now)
{
    s->design = true;
    s->rate = rate;
    s->has_app = app != NULL;
    if (app) {
        s->app_recent = app->recent;
        s->app_allowed = app->allowed;
        memcpy(s->app_tail, app->tail, sizeof s->app_tail);
    }
    s->anchor = anchor;
    s->mode = mode;
    s->smoothed_rtt_ns = smoothed_rtt_ns;
    fec_ratchet_start(&s->ratchet, now);
    update_latch(s, &RISK_CONFIG, now);
}

void fec_risk_rtt(fec_risk *s, uint64_t sample_ns, uint64_t min_rtt_ns, uint64_t now)
{
    s->latest_rtt_ns = sample_ns;
    s->min_rtt_ns = min_rtt_ns;
    update_latch(s, &RISK_CONFIG, now);
}

void fec_risk_congestion(fec_risk *s, uint64_t anchor, uint64_t rtt_ns, double guard_rtts, uint64_t recovery_rtts,
                         bool queue_signal, uint64_t now)
{
    update_latch(s, &RISK_CONFIG, now);
    s->anchor = anchor;
    s->has_event = true;
    s->event_ns = now;
    if (queue_signal) {
        uint64_t duration = rtt_ns == 0 ? UINT64_MAX
                                        : f2u((double)rtt_ns * fmax(guard_rtts, (double)recovery_rtts));
        uint64_t u = cc_sat_add(now, duration);
        if (u > s->rand_guard_until_ns) s->rand_guard_until_ns = u;
    }
    uint64_t qd = s->latest_rtt_ns > s->min_rtt_ns ? s->latest_rtt_ns - s->min_rtt_ns : 0;
    if (qd != 0) s->qd_ref_ns = qd;
    update_latch(s, &RISK_CONFIG, now);
}

static double ramp(double x, double lo, double hi)
{
    return clampd((x - lo) / (hi - lo), 0.0, 1.0);
}

static double background_risk(const fec_risk *s, const fec_risk_config *c)
{
    bool has_cc = s->anchor != 0, has_q = s->qd_ref_ns != 0;
    double cc = has_cc ? ramp((double)s->rate / (double)s->anchor, c->lo, c->hi) : 0.0;
    double q = has_q ? ramp((double)(s->latest_rtt_ns > s->min_rtt_ns ? s->latest_rtt_ns - s->min_rtt_ns : 0) /
                                (double)s->qd_ref_ns, c->lo2, c->hi2)
                     : 0.0;
    switch (c->src) {
    case 1: return cc;
    case 2: return q;
    case 3: return fmax(cc, q);
    default:
        if (has_cc && has_q) return fmin(cc, q);
        return has_cc ? cc : has_q ? q : 0.0;
    }
}

static bool background_from(const fec_risk *s, const fec_risk_config *c, uint64_t now, bool outage)
{
    return !outage && now > s->rand_guard_until_ns && (!c || background_risk(s, c) == 0.0);
}

bool fec_rand_background(fec_risk *s, bool outage, uint64_t now)
{
    if (s->design) return false; /* no background-loss estimator (constant P_FLOOR_PQ) */
    update_latch(s, &RISK_CONFIG, now);
    return background_from(s, &RISK_CONFIG, now, outage);
}

void fec_rand_resolved(fec_risk *s, bool background, bool lost)
{
    if (!background) return;
    s->bg_packets = cc_sat_add(s->bg_packets, 1);
    s->bg_lost = cc_sat_add(s->bg_lost, lost);
    s->rand_p += rand_alpha() * ((lost ? 1.0 : 0.0) - s->rand_p);
}

static double rand_base(const fec_risk *s, double floor)
{
    return fmin(fmax(RAND_MULT * s->rand_p, floor), RAND_MAX_P);
}

/* ------------------------------------------------------------ target_validation: plans */

static uint64_t adaptive_root_source_upper(uint64_t total)
{
    if (total == 0) return 0;
    uint64_t units = total / FEC_ADAPTIVE_MIN_UNIT_LEN;
    if (units == 0) units = 1;
    return units + (total - units) / FEC_MIN_BLOCK_BYTES;
}

uint32_t fec_max_tail_plan_k(void)
{
    return (uint32_t)adaptive_root_source_upper(FEC_MAX_JUMBOGRAM_LEN);
}

uint64_t fec_draw(uint64_t sequence)
{
    uint64_t z = FEC_MIX_SEED + sequence * 0x9e3779b97f4a7c15ull;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

static uint32_t f2u32(double v)
{
    if (!(v > 0)) return 0;
    if (v >= 4294967295.0) return UINT32_MAX;
    return (uint32_t)v;
}

static double delivery(uint32_t k, uint32_t r, double p)
{
    uint32_t n = k + r;
    uint32_t mode = f2u32(floor((double)(n + 1) * p));
    if (mode > n) mode = n;
    double total = 1.0, good = mode <= r ? 1.0 : 0.0, mass = 1.0;
    for (uint32_t i = mode; i >= 1; i--) {
        mass *= (double)i / (double)(n - i + 1) * (1.0 - p) / p;
        total += mass;
        if (i - 1 <= r) good += mass;
    }
    mass = 1.0;
    for (uint32_t i = mode; i < n; i++) {
        mass *= (double)(n - i) / (double)(i + 1) * p / (1.0 - p);
        total += mass;
        if (i + 1 <= r) good += mass;
    }
    return clampd(good / total, 0.0, 1.0);
}

static double tail_delivery(uint32_t k, uint32_t r, double p)
{
    uint32_t n = k + r;
    uint32_t mode = f2u32(floor((double)(n + 1) * p));
    if (mode > n) mode = n;
    double total = 1.0, good = mode <= r ? 1.0 : 0.0, mass = 1.0;
    uint32_t i = mode;
    while (i > 0) {
        double q = (double)i / (double)(n - i + 1) * (1.0 - p) / p;
        if (q < 1.0 && mass * q / (1.0 - q) <= 2.220446049250313e-16 * 0.25 * total) break;
        mass *= q;
        i--;
        total += mass;
        if (i <= r) good += mass;
    }
    mass = 1.0;
    i = mode;
    while (i < n) {
        double q = (double)(n - i) / (double)(i + 1) * p / (1.0 - p);
        if (q < 1.0 && mass * q / (1.0 - q) <= 2.220446049250313e-16 * 0.25 * total) break;
        mass *= q;
        i++;
        total += mass;
        if (i <= r) good += mass;
    }
    return clampd(good / total, 0.0, 1.0);
}

typedef struct { uint32_t k; double p; bool tail; } cdf_ctx;

static double cdf_at(const cdf_ctx *c, uint32_t r)
{
    return c->tail ? tail_delivery(c->k, r, c->p) : delivery(c->k, r, c->p);
}

static bool reserve_upper(const cdf_ctx *c, double target, uint32_t max_k, uint32_t *out)
{
    uint32_t hi = 0;
    if (!(1.0 - cdf_at(c, 0) <= target)) {
        hi = 1;
        while (!(1.0 - cdf_at(c, hi) <= target)) {
            if (hi > UINT32_MAX / 2 || hi * 2 > max_k) return false;
            hi *= 2;
        }
        uint32_t lo = 0;
        while (lo + 1 < hi) {
            uint32_t mid = (lo + hi) / 2;
            if (1.0 - cdf_at(c, mid) <= target) hi = mid; else lo = mid;
        }
    }
    *out = hi;
    return true;
}

/* policy: tv_override() is always Some(POLICY) */
#define POLICY_BASE 0.001
#define POLICY_H 33.333333333333336
#define POLICY_E 1.0

/* plan_with_policy_max. has_loss/p/has_eps/eps encode Option<(f64, Option<f64>)>.
 * pq above FEC_PQ_FULL_SUM_K: the truncated-sum search (fec_pq_reserve); at
 * and below it, and for IK always, the full-sum bisection. */
bool fec_plan_with_policy_max(uint32_t k, uint32_t selector, uint64_t mix_draw, bool has_loss, double lp,
                              bool has_eps, double leps, uint32_t max_k, bool pq, fec_plan *out)
{
    if (max_k > fec_max_tail_plan_k() || k == 0 || k > max_k || selector < 1 || selector > 2) return false;
    double p = has_loss ? lp : POLICY_BASE;
    if (!isfinite(p) || p <= 0.0 || p >= 1.0) return false;
    double target = has_loss && has_eps ? leps : p / (1.0 + pow((double)k / POLICY_H, POLICY_E));
    if (!isfinite(target) || target <= 0.0 || target > 1.0 || (max_k > FEC_MAX_PLAN_K && target == 1.0)) return false;
    uint32_t hi;
    double dlo, dhi;
    if (pq && k > FEC_PQ_FULL_SUM_K) {
        if (!fec_pq_reserve(k, p, target, max_k, &hi, &dlo, &dhi)) return false;
    } else {
        cdf_ctx c = {k, p, k > FEC_MAX_PLAN_K};
        if (!reserve_upper(&c, target, max_k, &hi)) return false;
        dlo = cdf_at(&c, hi ? hi - 1 : 0);
        dhi = cdf_at(&c, hi);
    }
    uint32_t lo = hi ? hi - 1 : 0;
    double w = dhi > dlo ? clampd((1.0 - target - dlo) / (dhi - dlo), 0.0, 1.0) : 0.0;
    uint64_t threshold = f2u(floor(w * 18446744073709551616.0));
    out->k = k;
    out->proactive = selector == 1 || w == 1.0 || mix_draw < threshold ? hi : lo;
    out->lower = lo;
    out->upper = hi;
    out->upper_probability = w;
    out->mix_threshold = threshold;
    out->mix_draw = mix_draw;
    return true;
}

bool fec_plan_with_max(uint32_t k, uint32_t selector, uint64_t mix_draw, bool has_loss, double lp, bool has_eps,
                       double leps, uint32_t max_k, fec_plan *out)
{
    return fec_plan_with_policy_max(k, selector, mix_draw, has_loss, lp, has_eps, leps, max_k, false, out);
}

static bool plan_with_loss(uint32_t k, uint32_t selector, uint64_t mix_draw, bool has_loss, double p, bool has_eps,
                           double eps, fec_plan *out)
{
    return fec_plan_with_max(k, selector, mix_draw, has_loss, p, has_eps, eps, FEC_MAX_PLAN_K, out);
}

/* plan_with_policy(.., pq = true): max K is a whole PQ unit */
static bool pq_plan_with_loss(uint32_t k, uint32_t selector, uint64_t mix_draw, double p, bool has_eps, double eps,
                              fec_plan *out)
{
    return fec_plan_with_policy_max(k, selector, mix_draw, true, p, has_eps, eps, FEC_PQ_MAX_PLAN_K, true, out);
}

/* ---------------------------------------------- design loss and risk
 * Rust ik-risk (3b0b945) fec.rs target_validation: AppEvidence, RiskRatchet,
 * risk_anchor, pq_p, pq_admission, root_send_rate; stp.rs RiskSendRate. */

/* (x * old / new) as u64, saturating (u128 in Rust) */
static uint64_t sat_mul_div(uint64_t x, uint64_t old, uint64_t new_)
{
    u128 r = u128_div64(u128_mul(x, old), new_);
    return u128_lo(u128_div64(r, UINT64_MAX)) ? UINT64_MAX : u128_lo(r);
}

static uint64_t sat_add64(uint64_t a, uint64_t b) { return a + b < a ? UINT64_MAX : a + b; }
static uint64_t sat_sub64(uint64_t a, uint64_t b) { return a > b ? a - b : 0; }
static uint64_t sat_mul64(uint64_t a, uint64_t b) { return b != 0 && a > UINT64_MAX / b ? UINT64_MAX : a * b; }
static uint64_t max1(uint64_t v) { return v ? v : 1; }

/* pq_app_window_ns: two smoothed RTTs, at least 50 ms */
uint64_t fec_pq_app_window_ns(uint64_t srtt_ns)
{
    uint64_t w = sat_mul64(srtt_ns, 2);
    return w > 50000000ull ? w : 50000000ull;
}

/* stp.rs risk_feedback_ns: the feedback interval F = SRTT + ACK max delay */
uint64_t fec_risk_feedback_ns(uint64_t srtt_ns) { return sat_add64(srtt_ns, CC_ACK_MAX_DELAY_NS); }

uint64_t fec_app_evidence_level(const fec_app_evidence *e) { return e->cur > e->prev ? e->cur : e->prev; }

void fec_app_evidence_sample(fec_app_evidence *e, uint64_t now, uint64_t span_ns, uint64_t rate, uint64_t srtt_ns)
{
    uint64_t hold = sat_mul64(srtt_ns, FEC_N_SUSTAIN);
    if (hold < 1000000000ull) hold = 1000000000ull;
    if (e->period_start_ns == 0) e->period_start_ns = max1(now);
    while (sat_sub64(now, e->period_start_ns) >= hold) {
        e->prev = e->cur;
        e->cur = 0;
        e->period_start_ns = sat_add64(e->period_start_ns, hold);
        if (sat_sub64(now, e->period_start_ns) >= hold) {
            e->prev = 0;
            e->period_start_ns = max1(now);
        }
    }
    if (span_ns == 0) return;
    e->acc_units = u128_add(e->acc_units, u128_mul(rate, span_ns));
    e->acc_span_ns = sat_add64(e->acc_span_ns, span_ns);
    if (e->acc_span_ns >= fec_pq_app_window_ns(srtt_ns)) {
        u128 q = u128_div64(e->acc_units, e->acc_span_ns);
        uint64_t r = u128_lo(u128_div64(q, UINT64_MAX)) ? UINT64_MAX : u128_lo(q);
        if (r > e->cur) e->cur = r;
        e->acc_units = u128_from(0);
        e->acc_span_ns = 0;
    }
}

void fec_app_evidence_clear(fec_app_evidence *e, uint64_t now)
{
    memset(e, 0, sizeof *e);
    e->period_start_ns = max1(now);
}

static void app_evidence_rescale(fec_app_evidence *e, uint64_t old, uint64_t new_)
{
    if (new_ != 0) {
        e->cur = sat_mul_div(e->cur, old, new_);
        e->prev = sat_mul_div(e->prev, old, new_);
    }
    e->acc_units = u128_from(0);
    e->acc_span_ns = 0;
}

void fec_ratchet_start(fec_ratchet *r, uint64_t now)
{
    if (r->quiet_since_ns == 0) r->quiet_since_ns = max1(now);
}

static void ratchet_restart(fec_ratchet *r)
{
    r->has_run = false;
    r->len = 0;
}

void fec_ratchet_congestion(fec_ratchet *r, uint64_t now, uint64_t anchor)
{
    r->level = anchor;
    r->quiet_since_ns = max1(now);
    ratchet_restart(r);
}

void fec_ratchet_rescale(fec_ratchet *r, uint64_t old, uint64_t new_)
{
    if (new_ != 0) r->level = sat_mul_div(r->level, old, new_);
    ratchet_restart(r);
}

bool fec_ratchet_sample(fec_ratchet *r, uint64_t now, uint64_t span_ns, uint64_t rate, bool limited, uint64_t srtt_ns)
{
    if (limited || span_ns == 0 || rate == 0) {
        ratchet_restart(r);
        return false;
    }
    fec_ratchet_start(r, now);
    if (!r->has_run) {
        r->has_run = true;
        r->run_start_ns = sat_sub64(now, span_ns);
    }
    if (r->len == FEC_RATCHET_SAMPLES) {
        /* the two oldest merge: later end, lower rate */
        if (r->sample_rate[0] < r->sample_rate[1]) r->sample_rate[1] = r->sample_rate[0];
        memmove(r->sample_end, r->sample_end + 1, (FEC_RATCHET_SAMPLES - 1) * sizeof r->sample_end[0]);
        memmove(r->sample_rate, r->sample_rate + 1, (FEC_RATCHET_SAMPLES - 1) * sizeof r->sample_rate[0]);
        r->len--;
    }
    r->sample_end[r->len] = now;
    r->sample_rate[r->len] = rate;
    r->len++;
    if (srtt_ns == 0) return false;
    uint64_t cut = sat_sub64(now, sat_mul64(FEC_N_SUSTAIN, srtt_ns));
    uint32_t old = 0;
    while (old < r->len && r->sample_end[old] <= cut) old++;
    if (old > r->len - 1) old = r->len - 1;
    if (old != 0) {
        memmove(r->sample_end, r->sample_end + old, (r->len - old) * sizeof r->sample_end[0]);
        memmove(r->sample_rate, r->sample_rate + old, (r->len - old) * sizeof r->sample_rate[0]);
        r->len -= old;
    }
    if ((r->has_run && r->run_start_ns > cut) || sat_sub64(now, r->quiet_since_ns) < sat_mul64(FEC_N_QUIET, srtt_ns))
        return false;
    uint64_t l = r->sample_rate[0];
    for (uint32_t i = 1; i < r->len; i++)
        if (r->sample_rate[i] < l) l = r->sample_rate[i];
    if (l > r->level) {
        r->level = l;
        return true;
    }
    return false;
}

/* risk_anchor: the design model's anchor carries the ratchet and, not
 * backlogged, the app evidence; never below the controller's anchor. */
static uint64_t risk_anchor(const fec_risk *s)
{
    if (!s->design || s->anchor == 0) return s->anchor;
    uint64_t a = s->anchor;
    if (s->ratchet.level > a) a = s->ratchet.level;
    if (s->has_app) {
        uint64_t e = fec_app_evidence_level(&s->evidence);
        if (e > a) a = e;
    }
    return a;
}

/* pq_p: p = clamp(max(p_rate, p_queue), P_FLOOR_PQ, PHI_PQ) */
double fec_pq_p(const fec_risk *s)
{
    uint64_t anchor = risk_anchor(s);
    double p_rate;
    if (s->anchor == 0 || anchor == 0) p_rate = FEC_PHI_PQ;
    else if (s->rate > anchor) p_rate = 1.0 - (double)anchor / (double)s->rate;
    else p_rate = 0.0;
    uint64_t qd = sat_sub64(s->latest_rtt_ns, s->min_rtt_ns);
    double p_queue = s->qd_ref_ns == 0 ? 0.0 : FEC_PHI_PQ * ramp((double)qd / (double)s->qd_ref_ns, 0.5, 1.0);
    return fmin(fmax(fmax(p_rate, p_queue), FEC_P_FLOOR_PQ), FEC_PHI_PQ);
}

static double pq_risk_of(double p)
{
    return fmin(fmax((p - FEC_P_FLOOR_PQ) / (FEC_PHI_PQ - FEC_P_FLOOR_PQ), 0.0), 1.0);
}

static fec_admission pq_admission(const fec_risk *s)
{
    fec_admission a;
    memset(&a, 0, sizeof a);
    uint64_t anchor = risk_anchor(s);
    double p = fec_pq_p(s);
    a.p_base = FEC_P_FLOOR_PQ;
    a.risk = pq_risk_of(p);
    a.p_eff = p;
    a.rate_over_anchor = anchor == 0 ? 0.0 : (double)s->rate / (double)anchor;
    a.queue_delay_us = (double)sat_sub64(s->latest_rtt_ns, s->min_rtt_ns) / 1000.0;
    a.qd_ref_us = (double)s->qd_ref_ns / 1000.0;
    a.mode = s->mode;
    return a;
}

/* root_send_rate: the rate a root of `packets` data packets is actually
 * sent at by a non-backlogged sender: its own packets spread over
 * H = max(packets / allowed, W) on top of the recent send rate, capped to
 * the allowed rate. */
uint64_t fec_root_send_rate(const double tail[17], uint64_t allowed, uint64_t packets, uint64_t srtt_ns)
{
    const double unit_ns = 1e15;
    if (allowed == 0) return 0;
    double w = (double)fec_pq_app_window_ns(srtt_ns);
    double pace_ns = (double)packets * unit_ns / (double)allowed;
    double h_ns = fmax(fmax(pace_ns, w), 1.0);
    double x = clampd((h_ns - pace_ns) / w * 16.0, 0.0, 16.0);
    double fl = floor(x);
    size_t i = (size_t)fl;
    double f = x - fl;
    double prior = i >= 16 ? tail[16] : tail[i] + f * (tail[i + 1] - tail[i]);
    uint64_t r = f2u((prior + (double)packets) * unit_ns / h_ns);
    return r < allowed ? r : allowed;
}

/* RiskSendRate::sent: one data packet sent; `limited`: application-limited
 * or in outage. */
void fec_risk_send_sent(fec_risk_send *m, uint64_t now, uint64_t srtt_ns, bool limited)
{
    m->srtt_ns = srtt_ns;
    if (m->start_ns == 0) {
        m->start_ns = max1(now);
        m->limited = limited;
    }
    uint64_t span = sat_sub64(now, m->start_ns);
    if (srtt_ns != 0 && span >= fec_risk_feedback_ns(srtt_ns)) {
        uint64_t rate = sat_mul_div(m->packets, 1000000000000000ull, span);
        bool backlogged = !m->limited && !limited;
        m->has_prev = backlogged && m->has_last;
        m->prev = m->has_prev ? m->last_rate : 0;
        m->has_last = backlogged;
        m->last_rate = backlogged ? rate : 0;
        m->last_end = backlogged ? now : 0;
        m->start_ns = max1(now);
        m->packets = 0;
        m->limited = false;
    }
    m->packets++;
    m->limited |= limited;
    uint64_t w = fec_pq_app_window_ns(srtt_ns);
    if (m->hist_len != 0) {
        uint32_t back = (m->hist_head + m->hist_len - 1) % FEC_SEND_HIST;
        if (sat_sub64(now, m->hist_start[back]) < w / 64) {
            if (m->hist_n[back] != UINT32_MAX) m->hist_n[back]++;
            return;
        }
    }
    uint32_t at = (m->hist_head + m->hist_len) % FEC_SEND_HIST;
    m->hist_start[at] = now;
    m->hist_n[at] = 1;
    m->hist_len++;
    while (m->hist_len > 2 && sat_sub64(now, m->hist_start[(m->hist_head + 1) % FEC_SEND_HIST]) >= w) {
        m->hist_head = (m->hist_head + 1) % FEC_SEND_HIST;
        m->hist_len--;
    }
    if (m->hist_len > 256) {
        m->hist_head = (m->hist_head + 1) % FEC_SEND_HIST;
        m->hist_len--;
    }
}

/* RiskSendRate::sent_within: packets sent in (now - span, now], the
 * straddling bucket prorated */
static double send_within(const fec_risk_send *m, uint64_t now, uint64_t span_ns)
{
    uint64_t t0 = sat_sub64(now, span_ns);
    double total = 0.0;
    uint64_t next_start = now;
    for (uint32_t i = m->hist_len; i-- > 0;) {
        uint32_t at = (m->hist_head + i) % FEC_SEND_HIST;
        uint64_t start = m->hist_start[at];
        double n = (double)m->hist_n[at];
        if (start >= t0) {
            total += n;
        } else {
            uint64_t width = max1(sat_sub64(next_start, start));
            uint64_t in = sat_sub64(next_start, t0);
            if (in > width) in = width;
            total += n * ((double)in / (double)width);
            break;
        }
        next_start = start;
    }
    return total;
}

void fec_risk_send_tail(const fec_risk_send *m, uint64_t now, double out[17])
{
    uint64_t w = fec_pq_app_window_ns(m->srtt_ns);
    for (uint64_t k = 0; k <= 16; k++) out[k] = send_within(m, now, w * k / 16);
}

/* RiskSendRate::rate: the backlogged send rate (the lower of the last two
 * backlogged windows) while the last window closed within 2F and the
 * sender has not been limited since. */
bool fec_risk_send_rate(const fec_risk_send *m, uint64_t now, uint64_t *out)
{
    if (!m->has_last) return false;
    uint64_t rate = m->last_rate;
    if (m->has_prev && m->prev < rate) rate = m->prev;
    if (m->limited || sat_sub64(now, m->last_end) > 2 * fec_risk_feedback_ns(max1(m->srtt_ns))) return false;
    *out = rate;
    return true;
}

/* RiskSendRate::recent: packets sent in the last W over W */
uint64_t fec_risk_send_recent(const fec_risk_send *m, uint64_t now)
{
    uint64_t w = fec_pq_app_window_ns(m->srtt_ns);
    return f2u(send_within(m, now, w) * 1e15 / (double)w);
}

/* admission_from */
static fec_admission admission_from(const fec_risk *s, const fec_risk_config *c, double base)
{
    fec_admission a;
    memset(&a, 0, sizeof a);
    a.rate_over_anchor = s->anchor == 0 ? 0.0 : (double)s->rate / (double)s->anchor;
    uint64_t qd = s->latest_rtt_ns > s->min_rtt_ns ? s->latest_rtt_ns - s->min_rtt_ns : 0;
    a.queue_delay_us = (double)qd / 1000.0;
    a.qd_ref_us = (double)s->qd_ref_ns / 1000.0;
    a.mode = s->mode;
    if (c) {
        double raw;
        {
            double ratio = a.rate_over_anchor;
            double cc = s->anchor == 0 ? 1.0 : ramp(ratio, c->lo, c->hi);
            double q = s->qd_ref_ns == 0 ? cc : ramp((double)qd / (double)s->qd_ref_ns, c->lo2, c->hi2);
            raw = c->src == 1 ? cc : c->src == 2 ? q : c->src == 3 ? fmax(cc, q) : fmin(cc, q);
        }
        if (c->step == 1) a.risk = raw >= 1.0 || (c->has_hold && s->has_latch) ? 1.0 : 0.0;
        else a.risk = raw;
        a.p_eff = base + (c->phi - base) * a.risk;
    }
    return a;
}

static double raw_risk(const fec_risk *s, const fec_risk_config *c)
{
    if (s->design) return pq_risk_of(fec_pq_p(s));
    double ratio = s->anchor == 0 ? 0.0 : (double)s->rate / (double)s->anchor;
    double cc = s->anchor == 0 ? 1.0 : ramp(ratio, c->lo, c->hi);
    uint64_t qd = s->latest_rtt_ns > s->min_rtt_ns ? s->latest_rtt_ns - s->min_rtt_ns : 0;
    double q = s->qd_ref_ns == 0 ? cc : ramp((double)qd / (double)s->qd_ref_ns, c->lo2, c->hi2);
    return c->src == 1 ? cc : c->src == 2 ? q : c->src == 3 ? fmax(cc, q) : fmin(cc, q);
}

/* step_hit: the stepped trigger; design loss at or above PQ_DUP_P */
static bool step_hit(const fec_risk *s, const fec_risk_config *c)
{
    if (s->design) return fec_pq_p(s) >= FEC_PQ_DUP_P;
    return raw_risk(s, c) >= 1.0;
}

static void update_latch(fec_risk *s, const fec_risk_config *c, uint64_t now)
{
    if (!c->has_hold) return;
    double h = c->hold_a, m = c->hold_b;
    if (s->has_latch) {
        uint64_t start = s->latch_ns;
        bool has_ev = s->has_event && s->event_ns > start;
        bool expired = s->smoothed_rtt_ns != 0 &&
                       (has_ev ? (double)(now > s->event_ns ? now - s->event_ns : 0) >= h * (double)s->smoothed_rtt_ns
                               : (double)(now > start ? now - start : 0) >= m * (double)s->smoothed_rtt_ns);
        if (expired) s->has_latch = false;
    }
    if (!s->has_latch && step_hit(s, c)) {
        s->has_latch = true;
        s->latch_ns = now;
    }
}

static double decision_risk(const fec_risk *s, const fec_risk_config *c, bool step)
{
    double raw = raw_risk(s, c);
    if (step) return step_hit(s, c) || (c->has_hold && s->has_latch) ? 1.0 : 0.0;
    return raw;
}

bool fec_duplicate_now(fec_risk *s, uint64_t now)
{
    update_latch(s, &RISK_CONFIG, now);
    return decision_risk(s, &RISK_CONFIG, RISK_CONFIG.step != 0) >= 1.0;
}

/* risk_delivery: one ACK-backed delivery-rate sample (rate over span)
 * for the ratchet and the app evidence; `limited`: the window was
 * application-limited, in outage or not data-active. */
void fec_risk_delivery(fec_risk *s, uint64_t rate, uint64_t span_ns, bool limited, uint64_t now)
{
    if (!s->design) return;
    fec_app_evidence_sample(&s->evidence, now, span_ns, rate, s->smoothed_rtt_ns);
    fec_ratchet_sample(&s->ratchet, now, span_ns, rate, limited, s->smoothed_rtt_ns);
    update_latch(s, &RISK_CONFIG, now);
}

/* risk_event: an accepted congestion event at the controller's new anchor */
void fec_risk_event(fec_risk *s, uint64_t anchor, uint64_t now)
{
    if (!s->design) return;
    fec_ratchet_congestion(&s->ratchet, now, anchor);
    fec_app_evidence_clear(&s->evidence, now);
    update_latch(s, &RISK_CONFIG, now);
}

/* risk_rescale: TU change, rates to the new unit */
void fec_risk_rescale(fec_risk *s, uint64_t old_charge, uint64_t new_charge)
{
    fec_ratchet_rescale(&s->ratchet, old_charge, new_charge);
    app_evidence_rescale(&s->evidence, old_charge, new_charge);
}

/* risk_admission (rand_config is Some). Design: not backlogged, the root
 * plans for the rate it is actually sent at (root_send_rate) and its own
 * packets count as slack over the app evidence. */
fec_admission fec_risk_admission(fec_risk *s, uint64_t root_packets, uint64_t now)
{
    double base = POLICY_BASE;
    update_latch(s, &RISK_CONFIG, now);
    if (s->design) {
        fec_risk view = *s;
        bool slow = false;
        if (s->has_app) {
            uint64_t allowed = s->app_allowed;
            view.rate = fec_root_send_rate(s->app_tail, allowed, root_packets, s->smoothed_rtt_ns);
            uint64_t level = fec_app_evidence_level(&s->evidence);
            if (level != 0 && allowed != 0) {
                double w = (double)fec_pq_app_window_ns(s->smoothed_rtt_ns);
                double h = fmax((double)root_packets * 1e15 / (double)allowed, w);
                uint64_t slack = f2u(
                    (double)(root_packets < FEC_PQ_APP_ROOT_SLACK ? root_packets : FEC_PQ_APP_ROOT_SLACK) * 1e15 / h);
                view.evidence.cur = sat_add64(level, slack);
            }
            uint64_t anchor = risk_anchor(s);
            slow = s->anchor != 0 && anchor != 0 && (double)view.rate <= FEC_SLOW_FRACTION * (double)anchor;
        }
        fec_admission a = pq_admission(&view);
        a.slow = slow;
        return a;
    }
    double p_base = rand_base(s, base);
    fec_risk_config c = RISK_CONFIG;
    c.phi = fmax(c.phi, p_base);
    fec_admission a = admission_from(s, &c, p_base);
    a.p_base = p_base;
    s->p_base = p_base;
    return a;
}

/* plan_for_risk with risk_config Some */
static bool plan_for_risk(uint32_t k, uint32_t selector, uint64_t mix_draw, const fec_admission *a,
                          const fec_risk_config *c, fec_plan *out)
{
    return plan_with_loss(k, selector, mix_draw, true, a->p_eff, c->has_eps, c->eps, out);
}

bool fec_plan_at_admission(uint32_t k, uint32_t selector, uint64_t mix_draw, const fec_admission *a, fec_plan *out)
{
    return plan_for_risk(k, selector, mix_draw, a, &RISK_CONFIG, out);
}

static bool validate_unit_extent(uint32_t offset, uint32_t len, uint32_t total)
{
    return !(len == 0 || total == 0 || (uint64_t)offset + len > total);
}

static bool unit_loss(bool has_loss, double lp, bool has_eps, double leps, uint32_t offset, uint32_t len, uint32_t total,
                      double *p_o, double *eps_o)
{
    if (!validate_unit_extent(offset, len, total)) return false;
    double p = has_loss ? lp : POLICY_BASE;
    if (!isfinite(p) || p <= 0.0 || p >= 1.0) return false;
    uint64_t root_k = adaptive_root_source_upper(total);
    double root_eps = has_loss && has_eps ? leps : p / (1.0 + pow((double)root_k / POLICY_H, POLICY_E));
    double eps = root_eps * ((double)len / (double)total);
    if (!isfinite(root_eps) || root_eps <= 0.0 || root_eps > 1.0 || !isfinite(eps) || eps <= 0.0 || eps > 1.0)
        return false;
    *p_o = p;
    *eps_o = eps;
    return true;
}

bool fec_plan_at_unit_admission(uint32_t k, uint32_t selector, uint64_t root_draw, const fec_admission *a,
                                uint32_t unit_offset, uint32_t unit_len, uint32_t root_total, fec_plan *out)
{
    if (!validate_unit_extent(unit_offset, unit_len, root_total)) return false;
    if (unit_len == root_total) return fec_plan_at_admission(k, selector, root_draw, a, out);
    double p, eps;
    if (!unit_loss(true, a->p_eff, RISK_CONFIG.has_eps, RISK_CONFIG.eps, unit_offset, unit_len, root_total, &p, &eps))
        return false;
    uint64_t mix = fec_draw(root_draw ^ (0x554e495400000000ull | (uint64_t)unit_offset));
    return plan_with_loss(k, selector, mix, true, p, true, eps, out);
}

bool fec_adaptive_unit_packet_upper(uint32_t k, const fec_admission *a, uint32_t root_total, uint32_t *out)
{
    if (k == 0 || k > FEC_MAX_PLAN_K) return false;
    double p, eps;
    if (!unit_loss(true, a->p_eff, RISK_CONFIG.has_eps, RISK_CONFIG.eps, 0, FEC_ADAPTIVE_MIN_UNIT_LEN, root_total, &p,
                   &eps))
        return false;
    cdf_ctx c = {k, p, false};
    uint32_t upper;
    if (!reserve_upper(&c, eps, FEC_MAX_PLAN_K, &upper)) return false;
    if (k + upper < k) return false;
    *out = k + upper;
    return true;
}

/* tail_plan (tail_config Some(3.0)) */
bool fec_tail_plan(fec_risk *s, uint32_t k, uint32_t remaining, uint32_t selector, uint64_t mix_draw, double root_base,
                   uint64_t now, fec_tail *out)
{
    const double t = 3.0;
    const fec_risk_config *c = &RISK_CONFIG;
    update_latch(s, c, now);
    uint64_t rtt_ns = s->smoothed_rtt_ns;
    if (k > fec_max_tail_plan_k() || !isfinite(root_base) || !(root_base >= 0.0 && root_base < 1.0)) return false;
    fec_admission a;
    if (s->design) {
        a = pq_admission(s); /* the tail at the current design loss */
    } else if (root_base > 0.0) {
        fec_risk_config c2 = *c;
        c2.phi = fmax(c->phi, root_base);
        a = admission_from(s, &c2, root_base);
    } else {
        a = admission_from(s, c, POLICY_BASE);
    }
    uint32_t kt = f2u32(fmin(ceil(((double)s->rate / 1000000.0) * ((double)rtt_ns / 1e9) * t), (double)k));
    uint64_t tail_draw = fec_draw(mix_draw ^ 0x5441494c5f525356ull);
    uint32_t reserve = 0;
    fec_plan pl;
    if (kt == 0) reserve = 0;
    else if (kt <= FEC_MAX_PLAN_K) {
        if (!plan_for_risk(kt, selector, tail_draw, &a, c, &pl)) return false;
        reserve = pl.proactive;
    } else {
        if (!fec_plan_with_max(kt, selector, tail_draw, true, a.p_eff, c->has_eps, c->eps, fec_max_tail_plan_k(), &pl))
            return false;
        reserve = pl.proactive;
    }
    out->risk = a.risk;
    out->k = kt;
    out->added = reserve > remaining ? reserve - remaining : 0;
    return true;
}

/* ------------------------------------------------------ per-root trace
 * Rust target_validation trace_root, trace_proactive, trace_tail. */
static uint64_t ppm_u64(double x) { return f2u(fmax(round(x * 1e6), 0.0)); }

void fec_trace_root(fec_risk *s, const fec_admission *a, uint64_t now)
{
    update_latch(s, &RISK_CONFIG, now);
    bool dup = decision_risk(s, &RISK_CONFIG, RISK_CONFIG.step != 0) >= 1.0;
    bool quiet = s->rate == 0;
    s->trace.roots++;
    s->trace.last_risk_ppm = ppm_u64(a->risk);
    s->trace.last_ratio_ppm = ppm_u64(a->rate_over_anchor);
    s->trace.last_p_eff_ppm = ppm_u64(a->p_eff);
    s->trace.last_proactive = 0;
    s->trace.last_tail = 0;
    s->trace.last_dup = dup;
    s->trace.risk_sum_ppm += s->trace.last_risk_ppm;
    s->trace.ratio_sum_ppm += s->trace.last_ratio_ppm;
    s->trace.p_eff_sum_ppm += s->trace.last_p_eff_ppm;
    s->trace.dup_roots += dup;
    s->trace.quiet_roots += quiet;
    s->trace.slow_roots += a->slow;
}

void fec_trace_proactive(fec_risk *s, uint64_t proactive)
{
    s->trace.last_proactive += proactive;
    s->trace.proactive_sum += proactive;
}

void fec_trace_tail(fec_risk *s, uint64_t added)
{
    s->trace.last_tail += added;
    s->trace.tail_sum += added;
}

/* ------------------------------------------------------ PQ repair planning
 * Rust fec.rs target_validation (b0547a2) pq_curve, pq_blend, plan_mean,
 * pq_resolve, ln_det, pq_reserve, plan_at_unit_admission(pq), pq_unit_plan,
 * plan_at_unit_slices, tail_from(pq), pq_slice_symbols; fec_pq.rs
 * symbol_loss; stp.rs pq_slice_advance / pq_slice_settle. Float expressions
 * keep Rust's operation order (no FMA: build with -ffp-contract=off where the
 * compiler would contract). */

/* fec_pq::symbol_loss: 1 - (1 - p)^n, exactly p for n <= 1 */
double fec_symbol_loss(double p, size_t n)
{
    if (n <= 1 || !(p > 0.0)) return p;
    return 1.0 - __builtin_powi(1.0 - fmin(p, 1.0), (int)n);
}

uint32_t fec_symbol_loss_ppm(uint32_t ppm, size_t n)
{
    if (n <= 1) return ppm;
    return f2u32(fmin(round(fec_symbol_loss((double)ppm / 1e6, n) * 1e6), 1e6));
}

/* AdaptiveFec::set_pieces */
void fec_adaptive_set_pieces(fec_adaptive *a, size_t pieces)
{
    if (pieces < 1) pieces = 1;
    if (pieces != a->pieces) {
        a->pieces = pieces;
        a->p = fec_symbol_loss(a->tracker.mean, pieces);
    }
}

/* ln_det: natural log from IEEE basic operations only (no libm); x > 0 */
double fec_ln_det(double x)
{
    int e = 0;
    if (x < 2.2250738585072014e-308) {
        x *= 18014398509481984.0; /* 2^54 */
        e -= 54;
    }
    uint64_t bits;
    memcpy(&bits, &x, 8);
    e += (int)((bits >> 52) & 0x7ff) - 1023;
    uint64_t mb = (bits & 0x000fffffffffffffull) | 0x3ff0000000000000ull;
    double m;
    memcpy(&m, &mb, 8);
    if (m > 1.4142135623730951) {
        m *= 0.5;
        e += 1;
    }
    double s = (m - 1.0) / (m + 1.0);
    double s2 = s * s;
    double sum = 0.0;
    static const double ds[9] = {19., 17., 15., 13., 11., 9., 7., 5., 3.};
    for (int i = 0; i < 9; i++) {
        double t = sum + 1.0 / ds[i];
        sum = t * s2;
    }
    double a = 2.0 * s;
    double b = 1.0 + sum;
    double l = a * b;
    double c = (double)e * 0.6931471805599453;
    return l + c;
}

/* pq_curve: E = p x (unit bytes past root offset 512 / p) / S, S = len / k */
double fec_pq_curve(uint32_t k, double p, uint64_t offset, uint64_t len)
{
    if (len == 0) return 0.0;
    double free_ = FEC_PQ_FREE_BYTES_P / p;
    double excess = fmax((double)(offset + len) - fmax((double)offset, free_), 0.0);
    double pe = p * excess;
    double pek = pe * (double)k;
    return pek / (double)len;
}

/* pq_blend: e + w(k) max(0, m - e), w = ln(k / lo) / ln(hi / lo) in [0, 1] */
double fec_pq_blend(uint32_t k, double e, double m)
{
    if (k <= FEC_PQ_BLEND_LO) return e;
    double w = clampd(fec_ln_det((double)k / (double)FEC_PQ_BLEND_LO) /
                          fec_ln_det((double)FEC_PQ_BLEND_HI / (double)FEC_PQ_BLEND_LO),
                      0.0, 1.0);
    double d = w * fmax(m - e, 0.0);
    return e + d;
}

double fec_plan_mean(const fec_plan *plan)
{
    double d = plan->upper_probability * (double)(plan->upper - plan->lower);
    return (double)plan->lower + d;
}

/* pq_resolve: floor(e) + [d / 2^64 < frac(e)] */
fec_plan fec_pq_resolve(uint32_t k, double e, uint64_t d)
{
    e = fmax(e, 0.0);
    fec_plan pl;
    uint32_t lower = f2u32(floor(e));
    double frac = e - floor(e);
    uint64_t threshold = f2u(floor(frac * 18446744073709551616.0));
    uint32_t upper = threshold == 0 ? lower : lower + 1;
    pl.k = k;
    pl.proactive = d < threshold ? upper : lower;
    pl.lower = lower;
    pl.upper = upper;
    pl.upper_probability = upper == lower ? 1.0 : frac;
    pl.mix_threshold = upper == lower ? UINT64_MAX : threshold;
    pl.mix_draw = d;
    return pl;
}

/* pq_reserve: the smallest r with 1 - tail_delivery(k, r, p) <= target, r at
 * most the largest power of two <= max_k; a normal-approximation guess
 * refined by safeguarded secant steps on ln(miss) inside the bracket. */
bool fec_pq_reserve(uint32_t k, double p, double target, uint32_t max_k, uint32_t *hi_o, double *dlo_o,
                    double *dhi_o)
{
    uint32_t mk = max_k ? max_k : 1;
    uint32_t cap = 1u << (31 - __builtin_clz(mk));
    double d0 = tail_delivery(k, 0, p);
    if (1.0 - d0 <= target) {
        *hi_o = 0;
        *dlo_o = *dhi_o = d0;
        return true;
    }
    double lt = fec_ln_det(target);
    double z = sqrt(-2.0 * lt);
    for (int i = 0; i < 2; i++) {
        double v = 2.0 * (-lt - fec_ln_det(fmax(z, 1.0)) - 0.9189385332046727);
        z = v > 0.0 ? sqrt(v) : 0.0;
    }
    double kf = (double)k;
    double rg = kf * p / (1.0 - p);
    for (int i = 0; i < 2; i++) {
        double var = (kf + rg) * p * (1.0 - p);
        double zs = z * sqrt(var);
        double num = kf * p + zs;
        rg = num / (1.0 - p);
    }
    uint32_t cand;
    if (isfinite(rg) && rg < (double)cap) {
        cand = f2u32(ceil(rg));
        if (cand < 1) cand = 1;
    } else {
        cand = cap;
    }
    uint32_t lo = 0;
    double dlo = d0;
    bool has_hi = false;
    uint32_t h = 0;
    double dh = 0.0;
    /* the last two evaluated points with a finite ln(miss) */
    bool has_p[2] = {false, false};
    uint32_t pr[2] = {0, 0};
    double pl[2] = {0.0, 0.0};
    int steps = 0;
    for (;;) {
        double d = tail_delivery(k, cand, p);
        double t = 1.0 - d;
        if (1.0 - d <= target) {
            has_hi = true;
            h = cand;
            dh = d;
        } else {
            if (cand == cap) return false;
            lo = cand;
            dlo = d;
        }
        if (t > 0.0) {
            has_p[0] = has_p[1];
            pr[0] = pr[1];
            pl[0] = pl[1];
            has_p[1] = true;
            pr[1] = cand;
            pl[1] = fec_ln_det(t);
        }
        if (has_hi && h == lo + 1) {
            *hi_o = h;
            *dlo_o = dlo;
            *dhi_o = dh;
            return true;
        }
        steps++;
        uint32_t top = has_hi ? h - 1 : cap;
        bool has_sec = false;
        uint32_t sec = 0;
        if (has_p[0] && has_p[1] && steps <= 8 && pl[1] < pl[0] && pr[0] != pr[1]) {
            double slope = (pl[1] - pl[0]) / ((double)pr[1] - (double)pr[0]);
            double x = (double)pr[1] + (lt - pl[1]) / slope;
            if (isfinite(x)) {
                has_sec = true;
                sec = f2u32(clampd(ceil(x), 0.0, 4294967295.0));
            }
        }
        if (has_sec) cand = sec < lo + 1 ? lo + 1 : sec > top ? top : sec;
        else if (has_hi) cand = lo + (h - lo) / 2;
        else {
            uint32_t dbl = lo > UINT32_MAX / 2 ? UINT32_MAX : lo * 2;
            cand = dbl < lo + 1 ? lo + 1 : dbl > cap ? cap : dbl;
        }
    }
}

static uint64_t unit_draw(uint64_t root_draw, uint32_t unit_offset)
{
    return fec_draw(root_draw ^ 0x464c4f4f525f5251ull ^ (uint64_t)unit_offset);
}

/* plan_at_unit_body(.., pq = true): the epsilon-rule plan of the unit */
static bool pq_unit_body(uint32_t k, uint32_t selector, uint64_t root_draw, const fec_admission *a,
                         uint32_t unit_offset, uint32_t unit_len, uint32_t root_total, fec_plan *out)
{
    if (unit_len == root_total) return pq_plan_with_loss(k, selector, root_draw, a->p_eff, RISK_CONFIG.has_eps,
                                                         RISK_CONFIG.eps, out);
    double p, eps;
    if (!unit_loss(true, a->p_eff, RISK_CONFIG.has_eps, RISK_CONFIG.eps, unit_offset, unit_len, root_total, &p, &eps))
        return false;
    uint64_t mix = fec_draw(root_draw ^ (0x554e495400000000ull | (uint64_t)unit_offset));
    return pq_plan_with_loss(k, selector, mix, p, true, eps, out);
}

static bool pq_unit_plan(uint32_t k, uint32_t selector, uint64_t root_draw, const fec_admission *a, double e,
                         uint32_t unit_offset, uint32_t unit_len, uint32_t root_total, fec_plan *out)
{
    if (k > FEC_PQ_BLEND_LO) {
        fec_plan eps;
        if (!pq_unit_body(k, selector, root_draw, a, unit_offset, unit_len, root_total, &eps)) return false;
        e = fec_pq_blend(k, e, fec_plan_mean(&eps));
    }
    *out = fec_pq_resolve(k, e, unit_draw(root_draw, unit_offset));
    return true;
}

/* plan_at_unit_admission(.., pq = true): the curve at a.p_eff over the unit,
 * blended into the epsilon rule above FEC_PQ_BLEND_LO sources */
bool fec_pq_plan_at_unit_admission(uint32_t k, uint32_t selector, uint64_t root_draw, const fec_admission *a,
                                   uint32_t unit_offset, uint32_t unit_len, uint32_t root_total, fec_plan *out)
{
    if (!validate_unit_extent(unit_offset, unit_len, root_total)) return false;
    if (k == 0 || k > FEC_PQ_MAX_PLAN_K) return false;
    double e = fec_pq_curve(k, a->p_eff, unit_offset, unit_len);
    return pq_unit_plan(k, selector, root_draw, a, e, unit_offset, unit_len, root_total, out);
}

/* plan_at_unit_slices: e is the curve summed over the unit's slices, a->p_eff
 * the source-weighted mean p (for the epsilon rule's mean at large K) */
bool fec_pq_plan_at_unit_slices(uint32_t k, uint32_t selector, uint64_t root_draw, const fec_admission *a, double e,
                                uint32_t unit_offset, uint32_t unit_len, uint32_t root_total, fec_plan *out)
{
    if (!validate_unit_extent(unit_offset, unit_len, root_total)) return false;
    if (k == 0 || k > FEC_PQ_MAX_PLAN_K) return false;
    return pq_unit_plan(k, selector, root_draw, a, e, unit_offset, unit_len, root_total, out);
}

/* tail_plan(.., pq = true) (tail_config Some(3.0)): the same p and curve over
 * the tail's kt symbols at their root offset; the root's unsent repairs
 * (remaining) count against it */
bool fec_pq_tail_plan(fec_risk *s, uint32_t k, uint32_t remaining, uint32_t selector, uint64_t mix_draw,
                      uint32_t sym_bytes, uint64_t now, fec_tail *out)
{
    const double t = 3.0;
    update_latch(s, &RISK_CONFIG, now);
    uint64_t rtt_ns = s->smoothed_rtt_ns;
    if (k > fec_max_tail_plan_k()) return false;
    fec_admission a = pq_admission(s);
    uint32_t kt = f2u32(fmin(ceil(((double)s->rate / 1000000.0) * ((double)rtt_ns / 1e9) * t), (double)k));
    uint64_t tail_draw = fec_draw(mix_draw ^ 0x5441494c5f525356ull);
    uint32_t reserve = 0;
    if (kt != 0) {
        uint64_t sym = sym_bytes ? sym_bytes : 1;
        double e = fec_pq_curve(kt, a.p_eff, (uint64_t)(k - kt) * sym, (uint64_t)kt * sym);
        if (kt > FEC_PQ_BLEND_LO) {
            fec_plan eps;
            if (!fec_plan_with_policy_max(kt, selector, tail_draw, true, a.p_eff, RISK_CONFIG.has_eps, RISK_CONFIG.eps,
                                          fec_max_tail_plan_k(), true, &eps))
                return false;
            e = fec_pq_blend(kt, e, fec_plan_mean(&eps));
        }
        reserve = fec_pq_resolve(kt, e, tail_draw).proactive;
    }
    out->risk = a.risk;
    out->k = kt;
    out->added = reserve > remaining ? reserve - remaining : 0;
    return true;
}

/* pq_slice_symbols: one smoothed RTT at the current rate, within
 * [64 KiB, 1 MiB] (1 MiB while rate or RTT is unknown), at least 1 symbol */
uint32_t fec_pq_slice_symbols(const fec_risk *s, uint64_t symbol_bytes)
{
    uint64_t bytes;
    if (s->rate == 0 || s->smoothed_rtt_ns == 0) {
        bytes = FEC_PQ_SLICE_MAX_BYTES;
    } else {
        double rtt = (double)s->rate * (double)s->smoothed_rtt_ns / 1e15 * (double)symbol_bytes;
        bytes = f2u(rtt);
        if (bytes < FEC_PQ_SLICE_MIN_BYTES) bytes = FEC_PQ_SLICE_MIN_BYTES;
        if (bytes > FEC_PQ_SLICE_MAX_BYTES) bytes = FEC_PQ_SLICE_MAX_BYTES;
    }
    uint64_t sb = symbol_bytes ? symbol_bytes : 1;
    uint64_t n = bytes / sb + (bytes % sb != 0);
    if (n < 1) n = 1;
    return n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
}

/* stp.rs coding start: a PQ unit longer than one planning slice is planned
 * slice by slice. Returns false (and plans the unit whole) otherwise. */
bool fec_pq_slice_open(fec_risk *s, uint32_t k, uint64_t unit_len, uint64_t root_packets, uint64_t now,
                       fec_pq_slice *out)
{
    uint64_t kk = k ? k : 1;
    uint64_t symbol = unit_len / kk + (unit_len % kk != 0);
    uint32_t slice = fec_pq_slice_symbols(s, symbol);
    if (slice >= k) return false;
    out->root_packets = root_packets;
    out->start = 0;
    out->end = slice;
    out->a = fec_risk_admission(s, root_packets, now);
    out->e = 0.0;
    out->p_sources = 0.0;
    return true;
}

/* stp.rs pq_slice_advance: at the end of the open slice (or the unit's last
 * source) add its curve at the p of its start, then open the next slice at
 * the p of now. next_id: the next source id to send. */
void fec_pq_slice_advance(fec_pq_slice *sl, fec_risk *s, uint32_t next_id, uint32_t k, uint64_t unit_len,
                          uint32_t unit_offset, uint64_t now)
{
    if (next_id != sl->end && next_id != k) return;
    double len = (double)unit_len, kf = (double)k;
    uint64_t from = f2u(round((double)sl->start * len / kf));
    uint64_t to = f2u(round((double)next_id * len / kf));
    uint32_t sources = next_id - sl->start;
    sl->e += fec_pq_curve(sources, sl->a.p_eff, (uint64_t)unit_offset + from, to - from);
    sl->p_sources += sl->a.p_eff * (double)sources;
    if (next_id < k) {
        uint64_t symbol = unit_len / k + (unit_len % k != 0);
        uint32_t n = fec_pq_slice_symbols(s, symbol);
        uint32_t end = next_id + n < next_id ? UINT32_MAX : next_id + n;
        sl->start = next_id;
        sl->end = end < k ? end : k;
        sl->a = fec_risk_admission(s, sl->root_packets, now);
    }
}

/* stp.rs pq_slice_settle: at the unit's last source, resolve its repairs
 * from the summed curve, the epsilon rule's mean at the source-weighted p */
bool fec_pq_slice_settle(const fec_pq_slice *sl, uint32_t k, uint32_t selector, uint64_t root_draw,
                         uint32_t unit_offset, uint32_t unit_len, uint32_t root_total, fec_plan *out)
{
    fec_admission a = sl->a;
    a.p_eff = sl->p_sources / (double)(k ? k : 1);
    return fec_pq_plan_at_unit_slices(k, selector, root_draw, &a, sl->e, unit_offset, unit_len, root_total, out);
}
