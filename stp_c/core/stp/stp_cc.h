/*
 * stp_cc.h -- the sender's congestion controller, a one-to-one port of
 * shielded_transport_pigeon 87a5023 (src/congestion.rs and the controller
 * parts of src/stp.rs). Rates are micro-packets per second (upps), times
 * monotonic ns, RTT_mean in 100 us units as in Rust.
 *
 * Pump seams (for a multi-association endpoint, see also stp_pool.h):
 *   cc_out_total   one per pump: the pump-wide outgoing cap (RateLimits
 *                  out_total) with its max-min fair level; update once per
 *                  pump pass with every connected association's share.
 *   cc_pool_gate   one per pump: the pool window's send gate (budget in
 *                  bytes, waiting count); every association's send pass
 *                  asks cc_gate_ready / cc_gate_take with its gate hold.
 * A single client association owns one of each (stp_tx); a server pump
 * owns one of each for all its associations.
 */
#ifndef STP_CC_H
#define STP_CC_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    double beta;
    uint64_t recovery_rtts;
    double rate_rp, rate_pg, rate_gs, time_pg, time_gs;
    double loss_timeout_rtts;
    double event_guard_rtts;
    uint64_t loss_threshold;
    uint64_t initial_rate_upps;
    double max_growth_uppsps;
    double relative_growth_per_rtt;
} cc_policy;

/* ship::CC */
#define CC_SHIP_INIT {0.8, 9, 0.92, 1.02, 2.0, 6.0, 10.0, 2.0, 0.5, 2, 100000000ull, 1e9, 0.015}
static const cc_policy CC_SHIP = CC_SHIP_INIT;

#define CC_MAX_RATE_UPPS 1000000000000ull
#define CC_RATE_FLOOR_UPPS 100000000ull
#define CC_ACK_MAX_DELAY_NS 10000000ull     /* ship::ACK max_delay_us */
#define CC_ACTIVE_RETRY_NS 500000ull
/* Batched pacing (Rust 0554cbe startup::PACE_*): credit for a quantum of
 * time at the pacing rate is released as one batch (one pump wake); the
 * quantum is an eighth of the base RTT within [MIN, QUANTUM]; a batch is at
 * most MAX_BATCH_BYTES network bytes (or one packet); credit beyond a batch
 * plus WAKE_SLACK of rate is forfeited. */
#define CC_PACE_QUANTUM_NS 1000000ull
#define CC_PACE_QUANTUM_MIN_NS 250000ull
#define CC_PACE_MAX_BATCH_BYTES (64ull * 1024)
#define CC_PACE_WAKE_SLACK_NS 1000000ull
/* Rust PACE_MIN_WAIT_NS: shortest timed wait for a pacing-limited peer's batch */
#define CC_PACE_MIN_WAIT_NS CC_PACE_QUANTUM_MIN_NS
#define CC_POOL_PROBE_DEFER_NS 250000000ull
#define CC_DEFAULT_HINT_BPS (125ull * 1024 * 1024) /* DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND */
#define CC_HOLE_NEWER 3
#define CC_HOLE_RANGES 16
#define CC_ACKCAP_BUCKETS 8
#define CC_ACKCAP_RECENT_WINDOWS 4       /* recent windows kept for the loss anchor cap */
#define CC_RTT_SLOTS 16

enum { CC_EV_LOSS = 0, CC_EV_MARKED = 1 };
enum { CC_EVENT_EARLY = 0, CC_EVENT_TIMEOUT = 1, CC_EVENT_CE = 2 };
enum { CC_SOLO = 0, CC_COMPETE = 1 };
enum { CC_PROBE_IDLE = 0, CC_PROBE_DRAINING = 1, CC_PROBE_SAMPLING = 2 };
enum { CC_LS_WORK = 1, CC_LS_LATE_CALL = 4 };   /* Rust LOCAL_SERVICE_* (bit 2 retired) */

static inline uint64_t cc_sat_add(uint64_t a, uint64_t b) { return a + b < a ? UINT64_MAX : a + b; }
static inline uint64_t cc_sat_sub(uint64_t a, uint64_t b) { return a > b ? a - b : 0; }
static inline uint64_t cc_sat_mul(uint64_t a, uint64_t b)
{
    uint64_t r;
    return __builtin_mul_overflow(a, b, &r) ? UINT64_MAX : r;
}
uint64_t cc_mul_div(uint64_t a, uint64_t b, uint64_t d);

typedef struct {
    uint64_t start_ns, packets, latency_ns, oldest_send_ns, previous_packets, previous_coverage_ns, ceiling_upps;
} cc_evidence;

typedef struct {
    cc_evidence fresh, shadow;
    uint64_t last_rate_upps, receipt_not_before_ns, epoch_ns, app_limited_since_ns;
    /* the last cc_growth_samples' closed fresh window as one delivery-rate
     * sample (Rust acknowledged_samples' return); span 0: none */
    uint64_t sample_rate_upps, sample_span_ns;
    /* the last closed fresh window was backlogged: not application-limited,
     * data-active and outside an outage throughout (Rust
     * DeliveryGrowth.backlogged; PROTOCOL.md, "Startup exit") */
    bool backlogged;
} cc_growth;

typedef struct {
    uint64_t startup_packets, last_ns, credit, debt;
} cc_pacing;

typedef struct {
    uint64_t hint, max_pps, rtt_ns, seed_ubps, progress_ns, ack_ns, flight_charge;
    cc_pacing pacing;
} cc_startup;

typedef struct {
    int regime;
    uint64_t last_loss_event_ns;
    double cubic_wmax, cubic_k_s;
    uint64_t cubic_epoch_ns;
} cc_delay_loss_state;

typedef struct {
    uint64_t min_rtt_ns, fresh_ns, floor_rtt_ns, floor_window_min_ns, floor_ns;
    int probe;
    uint64_t probe_pre_rtt_ns, probe_drained_ns, probe_deadline_ns, probe_post_ns, probe_samples, probe_end_ns;
    uint64_t interval_ns, over_since_ns, binding_ns, last_loss_event_ns, ack_pace_ns;
    bool flight_gated;
    uint64_t gate_pass_ns, flight_gated_ns;
    bool busy;
    double busy_frac;
    uint64_t probe_start_ns, probe_cap;
    int regime;
    bool verdict_pending;
    uint64_t verdict_ns, next_probe_ns, compete_interval_ns, high_since_ns, high_gated_ns;
    double cubic_wmax, cubic_k_s;
    uint64_t cubic_epoch_ns, cubic_pass_ns;
    bool resync;
    uint64_t qwin_start_ns, qwin_min_ns, qwin_prev_min_ns, qwin_len_ns;
    bool queue_clamped;
    uint64_t drain_probes, regime_switches;
} cc_delay;

typedef struct {
    uint64_t next_seq, trigger_seq, event_ns, deadline_ns, tu, anchor_upps, age_ns, k_ns;
    int cls;
    uint64_t guard_ns;
    cc_delay_loss_state delay;
} cc_undo_event;

typedef struct {
    uint64_t first_signal_seq, last_signal_seq;
    bool has_event;
    cc_undo_event event;
} cc_undo;

typedef struct {
    /* bucket_active_ns: data-active time the open bucket has run; clock_ns:
     * last clock reading, 0 before the first ACK; running: data-active at it */
    uint64_t bucket_active_ns, bucket_packets, closed, clock_ns;
    uint64_t rates_upps[CC_ACKCAP_BUCKETS];
    /* active_ns: data-active time run in total, the recent window's clock;
     * the open recent window started at active time recent_start_ns and has
     * recent_packets; recent[]: the last closed ones, newest first */
    uint64_t active_ns, recent_start_ns, recent_packets;
    struct { uint64_t rate, end, len; } recent[CC_ACKCAP_RECENT_WINDOWS];
    bool running, recent_open;
} cc_ackcap;

typedef struct {
    uint64_t call, observed_ns, accounted_ns, due_ns, shift_ns;
    bool has_due;
} cc_local_service;

typedef struct {
    uint64_t mark, used_upps[2], want_upps, held_ns, local_shift_ns;
    bool held;
} cc_out_share;

typedef struct {
    uint64_t newest[CC_HOLE_NEWER];
    bool newest_ok[CC_HOLE_NEWER];
    uint64_t cursor, confirmed_before;
    uint64_t pend[CC_HOLE_RANGES][2];
    unsigned ph, pn;
} cc_hole;

typedef struct {
    bool refused, probe_deferred, probe_yielded;
    uint64_t plan_upps;     /* 0 = None */
} cc_gate_hold;

typedef struct {
    int cls;
} cc_regrowth;

#define CC_EVENT_QUEUE_CAP 64
typedef struct {
    uint8_t kind;
    uint64_t seq, sent_ns, feedback_ns;
} cc_event;

/* The controller state of one association (ConnectionStateConnected's
 * congestion fields). */
typedef struct cc_state {
    void *owner;                 /* passed back to the cc_seq_* callbacks */
    uint64_t current_tu;
    uint16_t rtt_mean;           /* 100 us units, UINT16_MAX = unknown */
    uint64_t rtt_sums[CC_RTT_SLOTS], rtt_counts[CC_RTT_SLOTS], rtt_arrival[CC_RTT_SLOTS];
    uint64_t rtt_sample_cursor, rtt_mean_cursor;
    uint64_t rtt_acc_sum, rtt_acc_count;
    uint16_t ack_pace_estimate;  /* 100 us units */
    uint64_t event_time_ns, event_rate_upps;
    bool startup_done, is_app_limited;
    uint64_t app_limit_time_offset;
    uint64_t loss_guard_ns, loss_window_start_ns, loss_count_in_window;
    uint64_t cc_rate_upps;       /* stats.cc_rate_upps: the rate in force */
    uint64_t pace_wake_ns;       /* Rust pace_wake_ns: when a pacing-limited pass expects a batch (0: not pacing-limited) */
    uint64_t packets_in_flight;
    uint64_t last_ack_ns;
    bool in_outage;
    uint64_t ignore_loss_before_seq;
    uint64_t tu_probe_seq;       /* UINT64_MAX = none */
    bool ecn_congestion_received;
    uint64_t ecn_oldest_seq, ecn_oldest_send_time;
    uint64_t lt_srtt_ns, lt_rttvar_ns;
    cc_growth growth;
    cc_startup startup;
    cc_delay delay;
    cc_regrowth regrowth;
    cc_undo undo;
    cc_ackcap ack_cap;
    cc_local_service ls;
    uint64_t ls_paused_ns;
    cc_out_share out_share;
    cc_hole hole;
    cc_gate_hold gate;
    cc_event events[CC_EVENT_QUEUE_CAP];
    unsigned nevents;
    uint64_t events_loss, events_ecn, events_undone;
} cc_state;

/* owner callbacks (per packet sequence number) */
bool cc_seq_waiting(void *owner, uint64_t seq);
bool cc_seq_declared_lost(void *owner, uint64_t seq);
uint64_t cc_seq_sent_ns(void *owner, uint64_t seq);
/* an accepted congestion event at the new anchor (Rust
 * push_accepted_cc_event's risk_event) */
void cc_risk_event(void *owner, uint64_t anchor, uint64_t now);
#define CC_WAIT_CAPACITY 262144ull   /* Rust PACKETS_WAITING_ACK_CAPACITY = STP_SENT_RING */

/* cc_curve.c */
double cc_regrowth_uppsps(int cls, double anchor_upps);
uint64_t cc_cubic_rate(uint64_t t_ns, uint64_t r_max, uint64_t k_ns, int cls, char *mode_out);

/* cc_conn.c */
uint64_t cc_curve_rtt_ns(uint64_t rtt_ns);
uint64_t cc_curve_k_ns(uint16_t rtt_mean);
uint64_t cc_rtt_ns(const cc_state *s);
uint64_t cc_state_rate(const cc_state *s, uint64_t t_ns, uint64_t k_ns, char *mode);
bool cc_rtt_reanchor_age(uint64_t current_t, uint64_t anchor, uint64_t old_k, uint64_t new_k, int cls, uint64_t *out);
void cc_update_rtt(cc_state *s, uint64_t now);
void cc_growth_init(cc_growth *g, uint64_t now, uint64_t floor);
void cc_growth_resume_after_quiet(cc_growth *g, uint64_t now, uint64_t quiet_ns, uint64_t rtt_ns);
bool cc_growth_shadow_latency(const cc_growth *g, uint64_t now, uint64_t sent, uint64_t *lat);
bool cc_growth_receipt_latency(const cc_growth *g, uint64_t now, uint64_t sent, uint64_t *lat);
void cc_growth_samples(cc_growth *g, uint64_t now, uint64_t fresh_n, uint64_t fresh_lat, uint64_t shadow_n,
                       uint64_t shadow_lat, uint64_t rtt_ns, uint64_t floor, uint64_t allowance);
uint64_t cc_growth_ceiling(const cc_growth *g);
uint64_t cc_growth_bound(const cc_growth *g, uint64_t proposed);
uint64_t cc_growth_limit(cc_growth *g, uint64_t proposed);
void cc_loss_timer_observe(cc_state *s, uint64_t latency_ns);
uint64_t cc_loss_timeout_ns(const cc_state *s, uint64_t rtt_ns, uint64_t since_ack_ns);
uint64_t cc_local_rate_limit(uint64_t rate, uint64_t max_pps);
bool cc_apply_loss(cc_state *s, uint64_t send_time, uint64_t now, uint64_t max_pps);
bool cc_count_signal(cc_state *s, uint64_t seq, uint64_t sent, uint64_t now);
bool cc_apply_ecn(cc_state *s, uint64_t now, uint64_t max_pps);
uint64_t cc_bootstrap_ubps(const cc_state *s, uint64_t max_pps);
void cc_hole_acknowledged(cc_state *s, uint64_t seq);
bool cc_observe_ack_hole(cc_state *s, uint64_t now, uint64_t max_pps, uint64_t waiting_tail, uint64_t *cut_seq,
                         uint64_t *cut_sent);
bool cc_take_ecn_signal(cc_state *s);
void cc_update_app_limit(cc_state *s, uint64_t now, bool has_data);
void cc_push_event(cc_state *s, uint8_t kind, uint64_t seq, uint64_t sent, uint64_t now);

/* cc_ctl.c */
void cc_loss_undo_signal(cc_state *s, uint64_t seq);
bool cc_loss_undo_event(const cc_state *s, uint64_t now, cc_undo_event *e);
bool cc_loss_undo_check(cc_state *s, uint64_t now, uint64_t waiting_tail, uint64_t send_seq);
void cc_ack_capacity_acknowledged(cc_ackcap *c, uint64_t now, uint64_t packets);
void cc_ack_capacity_data_active(cc_ackcap *c, uint64_t now, bool active);
bool cc_ack_capacity_upps(const cc_ackcap *c, uint64_t *out);
void cc_ack_capacity_recent_acknowledged(cc_ackcap *c, uint64_t now, uint64_t packets, uint64_t rtt_ns);
bool cc_ack_capacity_loss_cap_upps(const cc_ackcap *c, uint64_t now, uint64_t *out);
void cc_ack_capacity_rescale(cc_ackcap *c, uint64_t old_charge, uint64_t charge);
void cc_reset_local_guard(cc_state *s, uint64_t now);
void cc_retire_local_plan(cc_state *s);
uint64_t cc_guard_time_ns(const cc_state *s);
void cc_anchor_paused(cc_state *s, uint64_t now);
void cc_out_hold_pause(cc_state *s, uint64_t now);
void cc_out_hold_set(cc_state *s, bool held, uint64_t want_upps, uint64_t now);
bool cc_local_service_has_work(bool has_data, bool attempted_fill, size_t payload);
void cc_local_service_obligation(cc_state *s, uint64_t now, uint64_t call, bool eligible, uint64_t wait_ns);
void cc_service_connection(cc_state *s, uint64_t now, uint64_t call, uint64_t entered_ns);

/* cc_startup.c */
uint64_t cc_network_charge(uint64_t tu);
uint64_t cc_startup_seed(uint64_t rtt);
uint64_t cc_startup_byte_rate(uint64_t seed, uint64_t rtt, uint64_t progress, uint64_t hint);
void cc_startup_init(cc_startup *st, uint64_t now, uint64_t hint, uint64_t max_pps);
uint64_t cc_startup_raw_rate(const cc_startup *st, uint64_t progress, uint64_t tu, uint64_t bootstrap);
void cc_startup_delivered(cc_startup *st, uint64_t now, uint64_t bytes, uint64_t tu, uint64_t bootstrap, bool paused);
void cc_pacing_reset(cc_pacing *p, uint64_t now);
uint64_t cc_pace_quantum_ns(uint64_t base_rtt_ns);
uint64_t cc_pace_quantum(const cc_state *s);
uint64_t cc_pacing_batch(uint64_t rate, uint64_t tu, uint64_t quantum_ns);
uint64_t cc_pacing_cap(uint64_t rate, uint64_t tu, uint64_t quantum_ns);
uint64_t cc_pacing_grant(cc_pacing *p, uint64_t rate, uint64_t tu, uint64_t now, bool idle, uint64_t quantum_ns);
uint64_t cc_pacing_batch_wait_ns(const cc_pacing *p, uint64_t rate, uint64_t tu, uint64_t quantum_ns);
bool cc_pacing_ready(const cc_pacing *p, uint64_t tu);
uint64_t cc_pacing_charge(cc_pacing *p, uint64_t tu, uint64_t bytes, bool data);
bool cc_startup_active(const cc_state *s);
uint64_t cc_delivery_allowance(const cc_state *s);
uint64_t cc_startup_rate(const cc_state *s, const uint64_t *progress);
uint64_t cc_startup_backoff_rate(const cc_state *s);
bool cc_data_pacing_ready(const cc_state *s, uint64_t allowed_flight);
void cc_startup_sample(cc_state *s, uint64_t rtt, uint64_t now);
void cc_pool_handoff(cc_state *s, uint64_t now, uint64_t e_pps);
void cc_startup_delivered_conn(cc_state *s, uint64_t now, uint64_t bytes);
void cc_startup_first_congestion(cc_state *s, uint64_t now, uint64_t bootstrap_ubps);
void cc_startup_tu(cc_state *s, uint64_t tu, uint64_t now);

/* cc_delay.c */
uint64_t cc_delay_base_rtt_ns(const cc_delay *d);
void cc_delay_sample(cc_delay *d, uint64_t sample, uint64_t now, bool startup);
void cc_delay_loss_event(cc_delay *d, uint64_t now);
cc_delay_loss_state cc_delay_save_loss_state(const cc_delay *d);
bool cc_delay_undo_loss_event(cc_delay *d, const cc_delay_loss_state *saved, uint64_t event_ns, uint64_t now);
void cc_delay_pass_end(cc_delay *d, bool flight_gated, bool busy);
void cc_delay_rescale(cc_delay *d, uint64_t old_charge, uint64_t charge);
void cc_delay_resume_outage(cc_delay *d, uint64_t now);
void cc_end_startup_at_delivery(cc_state *s, uint64_t now);
void cc_delay_pre_rate(cc_state *s, uint64_t now, uint64_t max_pps);
uint64_t cc_queue_clamp(cc_state *s, uint64_t now, uint64_t rate_upps, uint64_t max_pps);
bool cc_compete_rate(cc_state *s, uint64_t now, uint64_t curve_upps, uint64_t max_pps, uint64_t *out);
bool cc_compete_event(cc_state *s, uint64_t now, uint64_t *out);
bool cc_delay_quiets_risk(const cc_state *s, uint64_t now);
uint64_t cc_allowed_flight(cc_state *s, uint64_t now, uint64_t rate_upps);

/* cc_pool.c: pump-wide pieces */
typedef struct {
    uint64_t out_per_connection; /* pps, 0 = None */
    uint64_t out_total;          /* pps, 0 = None */
    uint64_t in_per_connection;
} cc_rate_limits;

typedef struct {
    bool started;
    uint64_t level, last_ns;
} cc_receive_cap;

typedef struct {
    uint64_t level_upps, next_ns, window_ns;
    bool measured;
} cc_out_total;

typedef struct {
    cc_out_share *share;
    uint64_t seq;
    bool outage;
} cc_out_conn;

typedef struct {
    bool has_budget;
    int64_t budget;              /* bytes; > 0 admits */
    uint64_t refusals;
    uint32_t waiting_last, waiting_now;
} cc_pool_gate;

uint64_t cc_rate_limits_out_with(const cc_rate_limits *l, uint64_t max_pps);
bool cc_receive_cap_admit(cc_receive_cap *c, uint64_t pps, uint64_t now);
uint64_t cc_fair_level(uint64_t total, uint64_t *demands, size_t n);
void cc_out_total_init(cc_out_total *o);
void cc_out_total_update(cc_out_total *o, uint64_t total_pps, uint64_t now, cc_out_conn *conns, size_t n);
void cc_gate_pass_start(cc_pool_gate *g, uint32_t waiting_at_start);
void cc_gate_note_waiting(cc_pool_gate *g);
uint32_t cc_gate_waiting(const cc_pool_gate *g);
uint64_t cc_gate_share(const cc_pool_gate *g, uint64_t total, bool self_waiting);
bool cc_gate_others_waiting(const cc_pool_gate *g, bool self_waiting);
bool cc_gate_ready_now(const cc_pool_gate *g);
bool cc_gate_admit(cc_pool_gate *g, uint64_t bytes);
bool cc_gate_ready(const cc_pool_gate *g, bool gated, bool took, bool *refused);
void cc_gate_take(cc_pool_gate *g, bool gated, uint64_t bytes, bool *took);
bool cc_hold_probe_defers(cc_gate_hold *h, bool gated, bool data_waiting, bool others_waiting, uint64_t now,
                          uint64_t due);
bool cc_hold_tu_probe_defers(bool has_due, uint64_t due, uint64_t now);
void cc_hold_service(cc_gate_hold *h, bool refused, uint64_t *refusals);

/* init */
void cc_state_init(cc_state *s, void *owner, uint64_t now, uint64_t tu, uint64_t max_pps);

#endif
