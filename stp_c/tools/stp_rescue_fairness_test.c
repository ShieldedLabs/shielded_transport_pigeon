/* Host test: rescue fairness (port of Eight vendor/stp8/tests/rescue_fairness.8,
 * the_browser 649ca133). Three retained P4 units of one segmented 1000 B message
 * (334/333/333 bytes, k 3, three repairs planned each) are all ready for rescue.
 * Every symbol of the first is lost (a receiver refusing it for room leaves it
 * unacknowledged); the others' symbols are acknowledged. Each loss raises the
 * first unit's demand (k + base + lost), so its rescue never reaches next_id >= n.
 * Before the fix it kept the rescue turn forever and the other units, whose
 * decoders hold the receiver's room, were never served (picks 40 0 0). Now a
 * loss of the unit being rescued sends it behind the other ready units (34 3 3).
 *
 * White box: it includes send.c, so it is built from every core source but
 * send.c (the build line is below, outside this comment).
 */
// (one shell line:)
// cd stp_c && S="$(ls core/stp/*.c | grep -v /send.c)
//   core/net/j4t6.c core/net/netwatch.c $(ls core/crypto/*.c core/base/*.c)
//   core/platform/posix.c" && gcc -std=c11 -Wall -Wextra
//   -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all
//   -Icore/include -Icore/stp tools/stp_rescue_fairness_test.c $S -lm -pthread
//   -o /tmp/stp_rescue_fairness_test && /tmp/stp_rescue_fairness_test
#include "../core/stp/send.c"
#include <stdio.h>

static int sent_events;

static void on_event(void *ctx, cx_stp_event *ev)
{
    (void)ctx;
    if (ev->kind == CX_STP_EV_SENT) sent_events++;
}

static void check(int ok, const char *why)
{
    if (ok) return;
    printf("FAIL rescue_fairness %s\n", why);
    exit(1);
}

int main(void)
{
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    cx_stp *S;
    check(cx_stp_new(&cfg, on_event, NULL, &S) == CX_OK, "cx_stp_new");
    stp_link L;
    memset(&L, 0, sizeof L);
    L.s = S;
    L.id = 1;
    stp_assoc *a = calloc(1, sizeof *a);
    check(a != NULL, "calloc");
    a->s = S;
    a->link = &L;
    a->state = STP_A_CONNECTED;
    a->srtt = CX_MS(10);
    check(stp_tx_init(a) == CX_OK, "stp_tx_init");
    struct stp_tx *t = a->txs;

    tx_msg *m = msg_append(t, 7);
    check(m && (m->data = malloc(1000)) != NULL, "message");
    for (uint32_t i = 0; i < 1000; i++) m->data[i] = (uint8_t)(i * 131 + 3);
    m->len = 1000;
    m->seg = true;
    m->root_id = new_id(t);
    m->admitted = 1000;
    m->all_admitted = true;

    static const uint32_t lens[3] = { 334, 333, 333 };
    int slot[3];
    uint32_t off = 0;
    for (int u = 0; u < 3; u++) {
        int i = fec_alloc(t);
        check(i >= 0, "fec_alloc");
        slot[u] = i;
        tx_fec *f = &t->f[i];
        f->m = m;
        f->seg = true;
        f->off = off;
        f->len = lens[u];
        f->id = new_id(t);
        fec_layout(a, f, 120);
        check(f->k == 3 && fec_encoder_ready(f), "layout");
        f->base_b = 3;
        f->n = f->k + f->base_b;                /* three repairs planned */
        f->next_id = f->k;                      /* sources sent ...      */
        f->finalized = f->k;                    /* ... and resolved      */
        f->state = TXF_RETAINED;
        t->sq[0].nretained++;
        m->refs++;
        m->pend++;
        off += lens[u];
    }
    t->sq[0].p4_sealed = true;
    t->sq[0].p4_expires = UINT64_MAX;
    for (int u = 0; u < 3; u++) rescue_mark(t, &t->f[slot[u]]);
    check(t->sq[0].rescue_ready == 3, "ready");

    unsigned picks[3] = { 0, 0, 0 };
    cx_ns now = cx_now();
    for (int round = 0; round < 40; round++) {
        uint8_t buf[1200];
        tx_pkt pkt;
        memset(&pkt, 0, sizeof pkt);
        fill_ctx c;
        memset(&c, 0, sizeof c);
        c.pkt = &pkt;
        size_t w = next_fragment(a, &t->sq[0], buf, sizeof buf, sizeof buf, &c, now);
        if (!w) break;
        check(pkt.n == 1 && pkt.it[0].type == TX_I_FEC, "one symbol");
        tx_item it = pkt.it[0];
        int u = it.fec == slot[0] ? 0 : it.fec == slot[1] ? 1 : it.fec == slot[2] ? 2 : -1;
        check(u >= 0, "unit");
        check(it.first >= 3, "a repair symbol");
        picks[u]++;
        /* unit 0 is refused by the receiver (lost); the others are received */
        item_fec_resolve(a, &it, u != 0, it.first);
        pkt_clear(&pkt);
    }
    printf("picks %u %u %u rescue_ready %u\n", picks[0], picks[1], picks[2], t->sq[0].rescue_ready);
    check(picks[1] == 3 && picks[2] == 3, "ready units starved behind a unit that is always lost");
    check(picks[0] == 34, "the lost unit continues once it is the only one ready");
    stp_tx_free(a, false);
    free(a);
    cx_stp_destroy(S);
    printf("ok rescue_fairness\n");
    return 0;
}
