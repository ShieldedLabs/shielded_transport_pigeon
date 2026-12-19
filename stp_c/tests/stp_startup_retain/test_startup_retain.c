/* Host test: startup retention (PROTOCOL.md "Seal, then delay the forget"
 * / startup retention), mirroring the Rust unit tests in
 * stp_rust/src/stp.rs (startup_retention_*, a_newer_message_still_forgets_a_unit_outside_startup,
 * single_datagram_messages_are_not_kept_outside_startup), plus the
 * delivered rule for every retained unit (all source symbols acknowledged).
 *
 * White box: it includes send.c and drives next_fragment directly, one
 * frame per datagram, payload 1200, like the Rust tests' emit_while.
 */
#include "../../core/stp/send.c"
#include <stdio.h>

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

static int sent_ok, sent_failed;

static void on_event(void *ctx, cx_stp_event *ev)
{
    (void)ctx;
    if (ev->kind == CX_STP_EV_SENT) {
        if (ev->delivered) sent_ok++; else sent_failed++;
    }
}

/* ---- harness */

typedef struct {
    tx_pkt pkt;
    uint64_t seq;
    int fec;                    /* the unit slot of its frame, -1 a plain frame */
    uint32_t first, count;      /* its symbols */
    uint64_t pid;               /* retained plain tag */
    bool whole;
} dgram;

#define MAXD 4096
static dgram D[MAXD];
static int nd;
static uint64_t SEQ = 1;
static cx_ns NOW = CX_MS(1000);

typedef struct {
    cx_stp *S;
    stp_link L;
    stp_assoc *a;
    struct stp_tx *t;
} rig;

static void rig_open(rig *r, bool retain)
{
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    if (cx_stp_new(&cfg, on_event, NULL, &r->S) != CX_OK) { printf("cx_stp_new\n"); exit(1); }
    memset(&r->L, 0, sizeof r->L);
    r->L.s = r->S;
    r->L.id = 1;
    r->a = calloc(1, sizeof *r->a);
    r->a->s = r->S;
    r->a->link = &r->L;
    r->a->state = STP_A_CONNECTED;
    r->a->srtt = CX_MS(10);
    if (stp_tx_init(r->a) != CX_OK) { printf("stp_tx_init\n"); exit(1); }
    r->t = r->a->txs;
    r->t->sr_retain = retain;                      /* Rust startup_queue: q.startup_retain = true */
    r->t->p4_hold = CX_MS(250);
    r->t->pm.init_done = true;                     /* the TU is resolved: units are not exposure-sized */
    r->t->pm.guard = TX_GUARD_DONE;                /* (the startup geometry guard is over) */
    for (int i = 0; i < nd; i++) pkt_clear(&D[i].pkt);
    nd = 0;
    sent_ok = sent_failed = 0;
}

static void rig_close(rig *r)
{
    /* the datagrams still in flight hold their messages, as the ring would */
    for (int i = 0; i < nd; i++) {
        tx_pkt *p = &D[i].pkt;
        if (!p->items_settled)
            for (int j = 0; j < p->n; j++) {
                tx_msg *m = p->it[j].type == TX_I_MSG ? p->it[j].m : NULL;
                if (!m) continue;
                m->refs--;
                m->pend--;
                bool listed = false;
                for (tx_msg *h = r->t->head; h && !listed; h = h->next) listed = h == m;
                if (!listed && m->refs == 0) msg_free(m);
            }
        pkt_clear(p);
    }
    nd = 0;
    stp_tx_free(r->a, false);
    free(r->a);
    cx_stp_destroy(r->S);
}

static void submit(rig *r, uint32_t len, uint8_t seed)
{
    uint8_t *b = malloc(len);
    for (uint32_t i = 0; i < len; i++) b[i] = (uint8_t)(i * 7 + seed);
    if (stp_tx_enqueue(r->a, 0, b, len, seed) != CX_OK) { printf("enqueue\n"); exit(1); }
    free(b);
}

/* One datagram with one frame; NULL when the queue has nothing to send. */
static dgram *emit(rig *r)
{
    if (nd >= MAXD) { printf("too many datagrams\n"); exit(1); }
    dgram *d = &D[nd];
    memset(d, 0, sizeof *d);
    fill_ctx c;
    memset(&c, 0, sizeof c);
    c.pkt = &d->pkt;
    uint8_t buf[1200];
    tx_sq *s = &r->t->sq[0];
    if (!can_emit(r->a, s)) return NULL;
    size_t w = next_fragment(r->a, s, buf, sizeof buf, sizeof buf, &c, NOW);
    if (!w || !d->pkt.n) { pkt_clear(&d->pkt); return NULL; }
    d->seq = d->pkt.nonce = SEQ++;
    d->fec = -1;
    const tx_item *it = &d->pkt.it[0];
    if (it->type == TX_I_FEC) {
        d->fec = it->fec;
        d->first = it->first;
        d->count = it->count;
    } else {
        d->pid = it->pid;
        d->whole = c.whole;
    }
    p4_committed(r->t, &d->pkt, c.fecq, NOW);
    nd++;
    NOW += CX_MS(1);
    return d;
}

static void resolve(rig *r, dgram *d, bool acked) { items_settle(r->a, &d->pkt, acked); }

static bool kept(rig *r, int slot) { return slot >= 0 && r->t->f[slot].state == TXF_RETAINED; }
static uint64_t quota_used(rig *r) { return r->t->sq[0].rq_bytes; }
static uint32_t plain_live(rig *r) { return r->t->pl_live; }

/* ---- tests */

static void test_resends_a_lost_single_datagram_message_first(void)
{
    rig r;
    rig_open(&r, true);
    for (int i = 0; i < 3; i++) submit(&r, 900, (uint8_t)i);
    dgram *s[3];
    for (int i = 0; i < 3; i++) s[i] = emit(&r);
    CHECK(s[0] && s[1] && s[2] && !emit(&r), "one whole message per datagram");
    CHECK(plain_live(&r) == 3, "3 retained, got %u", plain_live(&r));
    CHECK(quota_used(&r) == 2700, "quota %llu", (unsigned long long)quota_used(&r));
    CHECK(!sq_startup_work(r.t, &r.t->sq[0]), "no work yet");
    resolve(&r, s[1], true);
    resolve(&r, s[0], false);
    CHECK(plain_live(&r) == 2, "B released");
    CHECK(sq_startup_work(r.t, &r.t->sq[0]), "the resend is due");
    CHECK(sq_unsent(r.t, &r.t->sq[0]), "unsent data");
    submit(&r, 900, 3);
    dgram *re = emit(&r);
    CHECK(re && re->pid == s[0]->pid && re->whole, "A is resent whole first");
    CHECK(r.t->sq[0].sr_resends == 1, "plain_resends 1");
    CHECK(!sq_startup_work(r.t, &r.t->sq[0]), "no work after the resend");
    dgram *dd = emit(&r);
    CHECK(dd && dd->pid && dd->pid != s[0]->pid, "the new message follows");
    CHECK(!emit(&r), "nothing more");
    resolve(&r, re, true);
    resolve(&r, s[2], true);
    resolve(&r, dd, true);
    CHECK(plain_live(&r) == 0, "nothing retained");
    CHECK(quota_used(&r) == 0, "quota free");
    CHECK(r.t->sq[0].sr_plain == 4, "plain_messages 4");
    CHECK(r.t->sq[0].sr_released == 0, "released_unconfirmed 0");
    CHECK(sent_ok == 4 && sent_failed == 0, "4 delivered verdicts, got %d/%d", sent_ok, sent_failed);
    rig_close(&r);
}

static void test_drops_a_resend_when_the_lost_datagram_is_acknowledged(void)
{
    rig r;
    rig_open(&r, true);
    submit(&r, 900, 1);
    submit(&r, 900, 2);
    dgram *a0 = emit(&r);
    dgram *a1 = emit(&r);
    CHECK(a0 && a1 && !emit(&r), "two datagrams");
    resolve(&r, a0, false);
    CHECK(sq_startup_work(r.t, &r.t->sq[0]), "resend due");
    resolve(&r, a0, true);                         /* a late receipt (Rust p4_lost_acked) */
    CHECK(!sq_startup_work(r.t, &r.t->sq[0]), "the resend is dropped");
    CHECK(plain_live(&r) == 1, "one left");
    CHECK(!emit(&r), "nothing to send");
    rig_close(&r);
}

static void test_not_kept_outside_startup(void)
{
    rig r;
    rig_open(&r, false);
    submit(&r, 900, 1);
    submit(&r, 900, 2);
    dgram *a0 = emit(&r);
    dgram *a1 = emit(&r);
    CHECK(a0 && a1, "two datagrams");
    CHECK(a0 && !a0->pid && a1 && !a1->pid, "untagged");
    CHECK(plain_live(&r) == 0 && quota_used(&r) == 0, "nothing kept");
    CHECK(!emit(&r), "nothing more");
    rig_close(&r);
}

/* One 64 KiB unit, then a newer one up to its first frame (Rust unit_then_newer). */
static int unit_then_newer(rig *r, bool retain, int *first_d, int *n_first)
{
    rig_open(r, retain);
    submit(r, 64 << 10, 5);
    dgram *d = emit(r);
    if (!d || d->fec < 0) { printf("no unit\n"); exit(1); }
    int slot = d->fec;
    uint64_t gen = r->t->f[slot].gen;
    *first_d = nd - 1;
    while ((d = emit(r)) && d->fec == slot) {}
    nd -= d ? 1 : 0;                                /* not the newer one (none yet) */
    if (d) pkt_clear(&D[nd].pkt);
    submit(r, 64 << 10, 6);
    while ((d = emit(r)) && d->fec == slot && r->t->f[slot].gen == gen) {}
    CHECK(d && d->fec != slot, "the newer message started");
    *n_first = nd - 1 - *first_d;                   /* the first unit's datagrams */
    return slot;
}

static void test_keeps_a_unit_past_a_newer_message_and_repairs_it_first(void)
{
    rig r;
    int fd, n;
    int slot = unit_then_newer(&r, true, &fd, &n);
    tx_fec *f = &r.t->f[slot];
    CHECK(kept(&r, slot) && f->detached, "kept past the newer message, detached");
    CHECK(quota_used(&r) == 2 * (64 << 10), "quota %llu", (unsigned long long)quota_used(&r));
    uint32_t k = f->k;
    /* 5 short of k + 2 receipts; the rest acknowledged (one symbol per datagram) */
    int lost = n + 5 - (int)(k + 2);
    CHECK(lost > 0 && lost < n, "lost %d of %d", lost, n);
    for (int i = 0; i < n; i++) resolve(&r, &D[fd + i], i >= lost);
    CHECK(kept(&r, slot), "kept until its deficit is repaired");
    CHECK(sq_startup_work(r.t, &r.t->sq[0]), "the deficit was planned");
    int reps = 0;
    dgram *d;
    int rstart = nd;
    while ((d = emit(&r)) && d->fec == slot) reps++;
    CHECK(d && d->fec != slot, "the newer message follows");
    CHECK(reps >= 5, "at least the deficit, got %d", reps);
    for (int i = 0; i < reps; i++) {
        CHECK(kept(&r, slot), "short of k + 2 after %d repairs", i);
        resolve(&r, &D[rstart + i], true);
        if (i == 4) break;
    }
    CHECK(!kept(&r, slot), "delivered: forgotten");
    CHECK(quota_used(&r) == (64 << 10), "only the newer unit holds quota, %llu", (unsigned long long)quota_used(&r));
    CHECK(r.t->sq[0].sr_released == 0, "released_unconfirmed 0");
    rig_close(&r);
}

static void test_releases_a_unit_whose_source_symbols_are_all_acknowledged(void)
{
    rig r;
    int fd, n;
    int slot = unit_then_newer(&r, true, &fd, &n);
    uint32_t k = r.t->f[slot].k;
    bool repairs = false;
    for (int i = 0; i < n; i++) repairs |= D[fd + i].first >= k;
    CHECK(repairs, "repairs were sent too");
    for (int i = 0; i < n; i++) {
        dgram *d = &D[fd + i];
        CHECK(d->first + d->count <= k || d->first >= k, "a datagram mixes source and repair");
        resolve(&r, d, d->first < k);
    }
    CHECK(!kept(&r, slot), "delivered: released");
    CHECK(r.t->sq[0].sr_topups == 0, "no top-up");
    CHECK(!sq_startup_work(r.t, &r.t->sq[0]), "nothing planned for it");
    CHECK(quota_used(&r) == (64 << 10), "only the newer unit holds quota");
    rig_close(&r);

    slot = unit_then_newer(&r, true, &fd, &n);
    k = r.t->f[slot].k;
    uint32_t receipts = 0;
    for (int i = 0; i < n; i++) {
        dgram *d = &D[fd + i];
        bool acked = i > 0 && d->first < k;
        if (acked) receipts += d->count;
        resolve(&r, d, acked);
    }
    CHECK(D[fd].first == 0, "the lost datagram carries a source symbol");
    CHECK(receipts < k + 2, "short");
    CHECK(kept(&r, slot), "kept: decodes from repairs");
    CHECK(sq_startup_work(r.t, &r.t->sq[0]), "the deficit was planned");
    int rstart = nd;
    dgram *d;
    while ((d = emit(&r)) && d->fec == slot) {}
    int reps = nd - rstart - 1;
    for (int i = 0; i < reps; i++) {
        CHECK(kept(&r, slot), "short of k + 2 at %u", receipts);
        resolve(&r, &D[rstart + i], true);
        receipts += D[rstart + i].count;
        if (receipts >= k + 2) break;
    }
    CHECK(receipts >= k + 2, "topped up to k + 2");
    CHECK(!kept(&r, slot), "delivered at k + 2: released");
    CHECK(r.t->sq[0].sr_released == 0, "released_unconfirmed 0");
    rig_close(&r);
}

static void test_newer_message_forgets_outside_startup(void)
{
    rig r;
    int fd, n;
    int slot = unit_then_newer(&r, false, &fd, &n);
    CHECK(!kept(&r, slot), "forgotten by the newer message");
    CHECK(quota_used(&r) == 0, "no quota");
    CHECK(r.t->sq[0].sr_fec_units == 0 && r.t->sq[0].sr_released == 0, "no startup info");
    rig_close(&r);
}

static void test_releases_a_unit_under_the_forget_cap(void)
{
    rig r;
    int fd, n;
    int slot = unit_then_newer(&r, true, &fd, &n);
    for (int i = 0; i < n; i++) resolve(&r, &D[fd + i], false);
    CHECK(kept(&r, slot), "kept");
    cx_ns exp = r.t->f[slot].expires;
    CHECK(exp != STP_NEVER, "has an expiry");
    r.a->outage = true;
    r.t->sq[0].sweep_at = 0;
    p4_forget_expired(r.a, &r.t->sq[0], exp + r.t->p4_hold);
    CHECK(!kept(&r, slot), "released at the cap");
    CHECK(r.t->sq[0].sr_released == 1, "released_unconfirmed 1, got %llu", (unsigned long long)r.t->sq[0].sr_released);
    r.a->outage = false;
    rig_close(&r);
}

static void test_stalls_when_the_quota_is_full(void)
{
    rig r;
    rig_open(&r, true);
    r.t->rq_byte_limit = 2000;
    for (int i = 0; i < 3; i++) submit(&r, 900, (uint8_t)i);
    dgram *a0 = emit(&r);
    dgram *a1 = emit(&r);
    CHECK(a0 && a1 && !emit(&r), "the third message waits for room");
    CHECK(r.t->sq[0].sr_stalled, "stalled");
    CHECK(sr_blocked(r.t, &r.t->sq[0]), "blocked");
    CHECK(!sq_unsent(r.t, &r.t->sq[0]) && !data_work(r.a), "a held-back message is not unsent data");
    resolve(&r, a0, true);
    CHECK(!sr_blocked(r.t, &r.t->sq[0]), "room freed");
    CHECK(sq_unsent(r.t, &r.t->sq[0]), "unsent data again");
    CHECK(emit(&r) && !emit(&r), "the third goes");
    CHECK(plain_live(&r) == 2, "two retained");
    CHECK(r.t->sq[0].sr_stalled, "sticky");
    CHECK(r.t->sq[0].sr_unretained == 0, "unretained 0");
    rig_close(&r);
}

static void test_does_not_wait_for_a_message_larger_than_the_quota(void)
{
    rig r;
    rig_open(&r, true);
    r.t->rq_byte_limit = 500;
    submit(&r, 900, 1);
    CHECK(emit(&r) && !emit(&r), "sent");
    CHECK(plain_live(&r) == 0, "not retained");
    CHECK(!r.t->sq[0].sr_stalled, "not stalled");
    CHECK(r.t->sq[0].sr_unretained == 1, "unretained 1");
    rig_close(&r);
}

static void test_on_by_default_and_can_be_turned_off(void)
{
    rig r;
    rig_open(&r, false);
    const char *e = getenv("STP_STARTUP_RETAIN");
    bool opted_out = e && strcmp(e, "0") == 0;
    startup_service(r.t, 1000, true);
    CHECK(r.t->sr_retain == !opted_out, "default");
    r.t->sr_enabled = false;
    startup_service(r.t, 2000, true);
    CHECK(!r.t->sr_retain, "off");
    rig_close(&r);
}

static void test_ends_with_startup_or_the_stall_limit(void)
{
    rig r;
    rig_open(&r, false);
    r.t->sr_enabled = true;
    startup_service(r.t, 1000, true);
    CHECK(r.t->sr_retain, "on");
    startup_service(r.t, 2000, false);
    CHECK(!r.t->sr_retain, "off with startup");
    startup_service(r.t, 3000, true);
    CHECK(!r.t->sr_retain, "never re-armed");
    CHECK(!r.t->sr_timed_out, "not timed out");
    rig_close(&r);

    rig_open(&r, false);
    r.t->sr_enabled = true;
    startup_service(r.t, 1000, true);
    CHECK(startup_stall_deadline(r.t) == STP_NEVER, "no stall");
    CHECK(rq_acquire(r.t, &r.t->sq[0], r.t->rq_byte_limit - (1 << 20)), "lease");
    sr_stall(&r.t->sq[0], false, 20 << 20);
    CHECK(sr_blocked(r.t, &r.t->sq[0]), "blocked");
    startup_service(r.t, 2000, true);
    CHECK(startup_stall_deadline(r.t) == 2000 + TX_SR_STALL_LIMIT, "deadline");
    CHECK(p4_deadline(r.a) == 2000 + TX_SR_STALL_LIMIT, "wakes the send path");
    startup_service(r.t, 2000 + TX_SR_STALL_LIMIT / 2, true);
    CHECK(r.t->sr_retain, "still retaining");
    CHECK(startup_stall_deadline(r.t) == 2000 + TX_SR_STALL_LIMIT, "deadline holds");
    startup_service(r.t, 2000 + TX_SR_STALL_LIMIT, true);
    CHECK(!r.t->sr_retain, "stall limit");
    cx_stp_stats st;
    memset(&st, 0, sizeof st);
    stp_tx_stats(r.a, &st);
    CHECK(st.startup_retain.timed_out && st.startup_retain.stalled, "timed_out, stalled");
    CHECK(st.startup_retain.stall_ns == TX_SR_STALL_LIMIT, "stall_ns %llu", (unsigned long long)st.startup_retain.stall_ns);
    CHECK(st.startup_retain.peak_bytes == r.t->rq_byte_limit - (1 << 20), "peak");
    CHECK(startup_stall_deadline(r.t) == STP_NEVER, "no deadline after");
    CHECK(r.t->win_lifted, "the id window is lifted");
    rq_release(&r.t->sq[0], r.t->rq_byte_limit - (1 << 20));
    rig_close(&r);
}

/* The delivered rule applies to every retained unit: a sealed P4 unit (no
 * startup retention) whose source symbols are all acknowledged goes, with
 * every repair lost. */
static void test_sealed_unit_delivered_by_its_sources(void)
{
    rig r;
    rig_open(&r, false);
    submit(&r, 64 << 10, 9);
    dgram *d = emit(&r);
    int slot = d->fec;
    int fd = nd - 1;
    while ((d = emit(&r))) {}
    int n = nd - fd;
    CHECK(kept(&r, slot) && r.t->sq[0].p4_sealed, "sealed and retained");
    uint32_t k = r.t->f[slot].k;
    for (int i = 0; i < n; i++) resolve(&r, &D[fd + i], D[fd + i].first < k);
    CHECK(!kept(&r, slot), "delivered by its source symbols");
    rig_close(&r);
}

/* The id window: a retained unit with no acknowledged symbol holds new
 * identities to 768 past it. */
static void test_id_window(void)
{
    rig r;
    rig_open(&r, true);
    submit(&r, 64 << 10, 1);
    dgram *d = emit(&r);
    int slot = d->fec;
    CHECK(r.t->f[slot].win && r.t->win_unseen == 1, "holds an entry");
    CHECK(win_open(r.t), "open");
    r.t->win_started += TX_SR_ID_WINDOW;
    CHECK(!win_open(r.t), "closed 768 identities on");
    CHECK(!sr_admit(r.t, &r.t->sq[0], 1000, true, false) && r.t->sq[0].blk_window, "a wire start waits");
    resolve(&r, d, true);
    CHECK(!r.t->f[slot].win && win_open(r.t), "an acknowledged symbol opens it");
    rig_close(&r);
}

/* Rust PackageAllocator: 1024 identities live at most; a start finding
 * none waits, a stall while startup-retained units hold them. */
static void test_live_identity_cap(void)
{
    rig r;
    rig_open(&r, true);
    submit(&r, 64 << 10, 1);
    dgram *d = emit(&r);
    CHECK(d && d->fec >= 0 && r.t->f[d->fec].sr, "a retained unit");
    int fake[TX_IDS_LIVE_MAX];
    int nf = 0;
    while (ids_live(r.t) < TX_IDS_LIVE_MAX) {
        int i = fec_alloc(r.t);
        if (i < 0) break;
        r.t->f[i].state = TXF_RETAINED;                 /* an identity held elsewhere */
        r.t->f[i].m = NULL;
        r.t->f[i].seg = false;
        fake[nf++] = i;
    }
    CHECK(ids_live(r.t) == TX_IDS_LIVE_MAX, "1024 live");
    tx_sq *s = &r.t->sq[0];
    tx_msg *m = s->cur;
    CHECK(ids_refuse(r.t, s) && s->blk_id && sr_blocked(r.t, s), "a start waits, blocked on an id");
    (void)m;
    r.t->f[fake[--nf]].state = TXF_FREE;
    CHECK(!ids_full(r.t) && !sr_blocked(r.t, s), "an identity released: the start proceeds");
    CHECK(!ids_refuse(r.t, s), "not refused");
    for (int j = 0; j < nf; j++) r.t->f[fake[j]].state = TXF_FREE;
    rig_close(&r);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_resends_a_lost_single_datagram_message_first();
    test_drops_a_resend_when_the_lost_datagram_is_acknowledged();
    test_not_kept_outside_startup();
    test_keeps_a_unit_past_a_newer_message_and_repairs_it_first();
    test_releases_a_unit_whose_source_symbols_are_all_acknowledged();
    test_newer_message_forgets_outside_startup();
    test_releases_a_unit_under_the_forget_cap();
    test_stalls_when_the_quota_is_full();
    test_does_not_wait_for_a_message_larger_than_the_quota();
    test_on_by_default_and_can_be_turned_off();
    test_ends_with_startup_or_the_stall_limit();
    test_sealed_unit_delivered_by_its_sources();
    test_id_window();
    test_live_identity_cap();
    printf("%d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
