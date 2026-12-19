/* Host test: the first 1204 startup trial's one prompt resend (PROTOCOL.md
 * "Startup trial and initial unit assessment"), mirroring the Rust unit
 * tests in stp_rust/src/stp.rs: lost_startup_trial_is_resent_and_succeeds,
 * lost_startup_trial_and_resend_end_startup, lost_prompt_trial_is_not_resent,
 * startup_cancel_drops_pending_resend, and the two-loss half of
 * pq_starts_at_handshake_tu_ik_at_minimum.
 *
 * White box: it includes pmtu.c and drives choose() / upward_issued() /
 * tx_pmtu_resolved() directly, as the Rust tests drive prepare_upward_probe
 * and finish_upward_probe; nothing goes on the wire.
 */
#include "../../core/stp/pmtu.c"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails, checks;
#define CHECK(c, ...)                                                   \
    do {                                                                \
        checks++;                                                       \
        if (!(c)) {                                                     \
            fails++;                                                    \
            printf("FAIL %s:%d: ", __func__, __LINE__);                 \
            printf(__VA_ARGS__);                                        \
            printf("\n");                                               \
        }                                                               \
    } while (0)

#define MS(x) CX_MS(x)

typedef struct {
    cx_stp *S;
    stp_link L;
    stp_assoc *a;
    tx_pmtu *p;
    uint64_t nonce;
    tx_pkt pk;                  /* the outstanding upward candidate */
} rig;

static void on_event(void *ctx, cx_stp_event *ev) { (void)ctx; (void)ev; }

static void rig_open(rig *r, bool pq)
{
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    memset(r, 0, sizeof *r);
    if (cx_stp_new(&cfg, on_event, NULL, &r->S) != CX_OK) { printf("cx_stp_new\n"); exit(1); }
    r->L.s = r->S;
    r->L.id = 1;
    r->a = calloc(1, sizeof *r->a);
    r->a->s = r->S;
    r->a->link = &r->L;
    r->a->state = STP_A_CONNECTED;
    r->a->srtt = MS(10);
    if (stp_tx_init(r->a) != CX_OK) { printf("stp_tx_init\n"); exit(1); }
    if (pq) stp_tx_set_pq(r->a);
    r->p = &r->a->txs->pm;
    r->nonce = 100;
}

static void rig_close(rig *r)
{
    stp_tx_free(r->a, false);
    free(r->a);
    cx_stp_destroy(r->S);
}

/* Rust upward_probe_due: the planned candidate's due time, 0 if none. */
static cx_ns due(rig *r, cx_ns now, uint16_t *size)
{
    uint16_t c = 0;
    cx_ns at;
    if (!choose(r->a, now, &c, &at)) return 0;
    if (size) *size = c;
    return at;
}

/* Rust prepare_upward_probe + send: refresh, plan, issue if due. Returns the
 * size sent, 0 when nothing was due. */
static uint16_t issue(rig *r, cx_ns now)
{
    tx_pmtu_guard_refresh(r->a, now);
    uint16_t c;
    cx_ns at;
    if (!choose(r->a, now, &c, &at) || at > now) return 0;
    uint64_t n = r->nonce++;
    upward_issued(r->a, n, c, now);
    memset(&r->pk, 0, sizeof r->pk);
    r->pk.nonce = n;
    r->pk.size = c;
    r->pk.t = now;
    r->pk.kind = TX_P_UPWARD;
    return c;
}

/* Rust finish_upward_probe(success, sent, now). */
static void finish(rig *r, bool acked, cx_ns now)
{
    tx_pmtu_resolved(r->a, &r->pk, acked, now);
}

static bool unresolved(rig *r) { return tx_pmtu_assessment_unresolved(r->a); }
static bool guard(rig *r) { return tx_pmtu_guard(r->a); }

/* An IK connection with its startup trial issued at now. */
static void ik_trial_issued(rig *r, cx_ns now)
{
    rig_open(r, false);
    CHECK(issue(r, now) == TU_FIRST, "first trial is 1204");
    CHECK(r->p->retry == TX_RETRY_FIRST, "Issued");
}

static void lost_startup_trial_is_resent_and_succeeds(void)
{
    cx_ns now = CX_SEC(5);
    rig r;
    ik_trial_issued(&r, now);
    finish(&r, false, now + MS(60));
    CHECK(stp_tx_tu(r.a) == CX_STP_TU_MIN_SEND, "TU stays 175");
    CHECK(r.p->fails == 0, "the first loss is no upward failure (%u)", r.p->fails);
    CHECK(r.p->upper == 0, "no failed-size bound (%u)", r.p->upper);
    CHECK(r.p->retry == TX_RETRY_PENDING, "Retry");
    CHECK(unresolved(&r), "assessment unresolved");
    CHECK(guard(&r) && r.p->guard == TX_GUARD_FIRST, "guard FirstTrial");
    uint16_t c = 0;
    CHECK(due(&r, now + MS(60), &c) == now && c == TU_FIRST, "no send-attempt floor: due %llu size %u",
          (unsigned long long)due(&r, now + MS(60), NULL), c);
    CHECK(issue(&r, now + MS(60)) == TU_FIRST, "the resend is the same size, no bisection");
    CHECK(r.p->retry == TX_RETRY_ISSUED, "RetryIssued");
    CHECK(r.p->guard == TX_GUARD_FIRST, "guard stays FirstTrial");
    CHECK(unresolved(&r), "unresolved while the resend is out");
    finish(&r, true, now + MS(100));
    CHECK(stp_tx_tu(r.a) == TU_FIRST, "promoted to 1204");
    CHECK(r.p->prompt && r.p->retry == TX_RETRY_NONE, "Prompt");
    CHECK(!unresolved(&r), "assessment settled");
    CHECK(guard(&r), "guard kept for the prompt trial");
    CHECK(issue(&r, now + MS(100)) == TU_PROMPT, "prompt second trial at once");
    CHECK(guard(&r) && r.p->guard == TX_GUARD_SECOND, "guard SecondIssued");
    finish(&r, true, now + MS(140));
    CHECK(stp_tx_tu(r.a) == TU_PROMPT, "promoted to 1452");
    CHECK(!guard(&r), "guard over");
    rig_close(&r);
}

static void lost_startup_trial_and_resend_end_startup(void)
{
    cx_ns now = CX_SEC(5);
    rig r;
    ik_trial_issued(&r, now);
    finish(&r, false, now + MS(60));
    CHECK(issue(&r, now + MS(60)) == TU_FIRST, "resend");
    finish(&r, false, now + MS(120));
    CHECK(stp_tx_tu(r.a) == CX_STP_TU_MIN_SEND, "TU stays 175");
    CHECK(r.p->retry == TX_RETRY_NONE && !r.p->prompt, "Done");
    CHECK(!unresolved(&r), "assessment settled");
    CHECK(!guard(&r), "guard over");
    CHECK(r.p->fails == 1, "one upward failure (%u)", r.p->fails);
    CHECK(r.p->upper == TU_FIRST, "failed-size bound 1204 (%u)", r.p->upper);
    uint16_t c = 0;
    cx_ns at = due(&r, now + MS(120), &c);
    CHECK(c == (CX_STP_TU_MIN_SEND + TU_FIRST) / 2 && at == now + MS(560),
          "bisection after the floor: %u at +%lld ms", c, (long long)(at - now) / 1000000);
    CHECK(issue(&r, now + MS(120)) == 0, "no third prompt attempt");
    rig_close(&r);
}

static void lost_prompt_trial_is_not_resent(void)
{
    cx_ns now = CX_SEC(5);
    rig r;
    ik_trial_issued(&r, now);
    finish(&r, false, now + MS(60));
    CHECK(issue(&r, now + MS(60)) == TU_FIRST, "resend");
    finish(&r, true, now + MS(100));
    CHECK(issue(&r, now + MS(100)) == TU_PROMPT, "prompt 1452");
    finish(&r, false, now + MS(160));
    CHECK(stp_tx_tu(r.a) == TU_FIRST, "TU stays 1204");
    CHECK(r.p->retry == TX_RETRY_NONE && !r.p->prompt, "Done");
    CHECK(!guard(&r), "guard over");
    CHECK(r.p->fails == 1, "one upward failure (%u)", r.p->fails);
    CHECK(issue(&r, now + MS(160)) == 0, "ordinary floor applies");
    CHECK(due(&r, now + MS(160), NULL) >= now + MS(600), "due after the floor");
    rig_close(&r);
}

static void startup_cancel_drops_pending_resend(void)
{
    cx_ns now = CX_SEC(5);
    rig r;
    ik_trial_issued(&r, now);
    finish(&r, false, now + MS(60));
    CHECK(r.p->retry == TX_RETRY_PENDING, "Retry");
    tx_pmtu_startup_cancel(r.a);        /* live.c outage entry */
    CHECK(!unresolved(&r), "assessment settled");
    CHECK(!guard(&r), "guard over");
    uint16_t c = 0;
    due(&r, now + MS(60), &c);
    CHECK(c == TU_PROMPT, "ordinary coarse search, no bound recorded (%u)", c);
    rig_close(&r);
}

/* Also cancels: the TU at the ceiling, and a downshift. */
static void startup_ceiling_and_shrink_drop_resend(void)
{
    cx_ns now = CX_SEC(5);
    rig r;
    ik_trial_issued(&r, now);
    finish(&r, false, now + MS(60));
    r.S->cfg.tu_ceiling = CX_STP_TU_MIN_SEND;
    tx_pmtu_guard_refresh(r.a, now + MS(60));
    CHECK(r.p->retry == TX_RETRY_NONE && !guard(&r), "TU at the ceiling cancels");
    CHECK(!unresolved(&r), "assessment settled");
    rig_close(&r);

    ik_trial_issued(&r, now);
    finish(&r, false, now + MS(60));
    r.p->tu = 600;                      /* an effective size, then a downshift */
    shrink(r.a, now + MS(70));
    CHECK(r.p->retry == TX_RETRY_NONE && !guard(&r), "a downshift cancels");
    rig_close(&r);
}

/* A lost trial at or below the current TU, or a positive receipt too old to
 * be proof, gets no resend. */
static void startup_no_resend_otherwise(void)
{
    cx_ns now = CX_SEC(5);
    rig r;
    ik_trial_issued(&r, now);
    finish(&r, true, now + CX_SEC(3));  /* stale: no proof */
    CHECK(r.p->retry == TX_RETRY_NONE && !guard(&r) && !unresolved(&r), "unpromotable receipt: Done");
    rig_close(&r);
}

/* pq_starts_at_handshake_tu_ik_at_minimum: pqIK3 starts at 448; it now
 * takes the trial and its resend lost to settle at the handshake TU. */
static void pq_two_losses_keep_handshake_tu(void)
{
    cx_ns now = CX_SEC(5);
    rig r;
    rig_open(&r, true);
    CHECK(stp_tx_tu(r.a) == STP_PQ_HANDSHAKE_TU, "pq starts at 448");
    CHECK(unresolved(&r), "unresolved");
    CHECK(issue(&r, now) == TU_FIRST, "trial");
    finish(&r, false, now + MS(50));
    CHECK(unresolved(&r), "one lost trial is resent");
    CHECK(issue(&r, now + MS(50)) == TU_FIRST, "the resend is due at once");
    finish(&r, false, now + MS(100));
    CHECK(stp_tx_tu(r.a) == STP_PQ_HANDSHAKE_TU, "a failed probe keeps the handshake TU");
    CHECK(!unresolved(&r), "settled");
    rig_close(&r);

    rig_open(&r, false);
    CHECK(stp_tx_tu(r.a) == CX_STP_TU_MIN_SEND, "IK starts at 175");
    rig_close(&r);
}

int main(void)
{
    lost_startup_trial_is_resent_and_succeeds();
    lost_startup_trial_and_resend_end_startup();
    lost_prompt_trial_is_not_resent();
    startup_cancel_drops_pending_resend();
    startup_ceiling_and_shrink_drop_resend();
    startup_no_resend_otherwise();
    pq_two_losses_keep_handshake_tu();
    printf("stp_tu_retry: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
