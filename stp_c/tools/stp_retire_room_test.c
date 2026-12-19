/* Host test: STP v7 retire-for-room (Rust 87a5023 stp.rs:7337-7378
 * retire_idle_for_room). When the receive budget refuses a new unit, the
 * least recently active incomplete unit OR segmented root idle for more than
 * max(4*RTT, 2 s) is retired (a unit wins a tie); the refused block is
 * dropped and the next block of the new message is admitted. Cases 5-6:
 * table pressure (Rust admit_at, stp.rs:627-680) and the 120 s backstop
 * (stp.rs:10604-10635) retire segmented roots and units too.
 *
 *   ./build_stp.sh && cc -std=c11 -O2 -Icore/include -Icore/stp \
 *       tools/stp_retire_room_test.c build/stp-linux/libcx_stp.a -lm -pthread \
 *       -o build/tools/stp_retire_room_test && build/tools/stp_retire_room_test
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "stp_internal.h"
#include "rx.h"

#define W     512u
#define UB    16u               /* blocks per segmented unit */
#define ULEN  (UB * W)
#define TOTAL (3u * ULEN)
#define T0    CX_SEC(1)
#define GRACE CX_SEC(2)         /* max(4 * 10 ms, 2 s) */

static int delivered;
static size_t delivered_len;
static uint8_t payload[W];

static void on_event(void *ctx, cx_stp_event *ev)
{
    (void)ctx;
    if (ev->kind != CX_STP_EV_MESSAGE) return;
    delivered++;
    delivered_len = ev->msg_len;
    free(ev->msg);
}

static void check(int ok, int point, stp_assoc *a)
{
    if (ok) return;
    printf("FAIL retire-room point=%d used=%zu limit=%zu\n", point, a->rxs->used, a->rxs->limit);
    exit(1);
}

static cx_stp *S;
static stp_link L;

static stp_assoc *setup(void)
{
    stp_assoc *a = calloc(1, sizeof *a);
    memset(&L, 0, sizeof L);
    L.s = S;
    L.id = 1;
    a->s = S;
    a->link = &L;
    a->state = STP_A_CONNECTED;
    a->srtt = CX_MS(10);
    if (stp_rx_init(a) != CX_OK) exit(2);
    delivered = 0;
    return a;
}

static void teardown(stp_assoc *a)
{
    stp_rx_free(a);
    free(a);
}

/* blocks [from, upto) of kind 4 unit `id` of k source blocks */
static int coded(stp_assoc *a, uint64_t id, uint32_t k, uint32_t from, uint32_t upto, cx_ns now)
{
    int acc = STP_RX_OK;
    for (uint32_t b = from; b < upto; b++) {
        stp_symbol y = { .kind = STP_K_SYM, .unit_id = id, .block_id = b, .unit_len = k * W,
                         .block_bytes = W, .data = payload, .len = W };
        int r = stp_rx_symbol(a, &y, now);
        if (r != STP_RX_OK) acc = r;
    }
    return acc;
}

/* blocks [from, upto) of segmented unit `id` at offset `off` of root `root` */
static int seg(stp_assoc *a, uint64_t root, uint64_t id, uint32_t off, uint32_t from, uint32_t upto, cx_ns now)
{
    int acc = STP_RX_OK;
    for (uint32_t b = from; b < upto; b++) {
        stp_symbol y = { .kind = STP_K_SEG, .unit_id = id, .block_id = b, .unit_len = ULEN,
                         .block_bytes = W, .root_id = root, .root_len = TOTAL, .unit_off = off,
                         .data = payload, .len = W };
        int r = stp_rx_symbol(a, &y, now);
        if (r != STP_RX_OK) acc = r;
    }
    return acc;
}

static size_t charge(stp_assoc *a, uint64_t id)
{
    rx_slot *s = rx_find(a->rxs, id);
    return s ? s->charge : 0;
}

/* A stalled large message: root 100 of three units; unit 101 arrives whole
 * (its bytes sit in the root), units 102 and 103 never come. */
static void stalled_root(stp_assoc *a, cx_ns now)
{
    check(seg(a, 100, 101, 0, 0, UB, now) == STP_RX_OK, 20, a);
    check(charge(a, 100) != 0 && rx_find(a->rxs, 101) == NULL && rx_done(a->rxs, 101) && delivered == 0, 21, a);
}

static void fill_budget(stp_assoc *a) { a->rxs->limit = a->rxs->used + 1024; }

/* 1) the idle stalled root is retired; the new message is accepted */
static void case_idle_root(void)
{
    stp_assoc *a = setup();
    stalled_root(a, T0);
    size_t rootc = charge(a, 100), before = a->rxs->used;
    fill_budget(a);
    cx_ns now = T0 + GRACE + 1;
    check(coded(a, 200, 8, 0, 1, now) == STP_RX_WITHHOLD, 30, a);       /* refused, made room */
    check(rx_find(a->rxs, 100) == NULL && rx_done(a->rxs, 100) && a->rxs->used == before - rootc && a->rxs->n_room == 1, 31, a);
    check(coded(a, 200, 8, 0, 8, now) == STP_RX_OK && delivered == 1 && delivered_len == 8 * W, 32, a);
    /* later blocks of the retired message: receipted, never delivered */
    check(seg(a, 100, 102, ULEN, 0, 1, now) == STP_RX_OK && rx_find(a->rxs, 100) == NULL && rx_find(a->rxs, 102) == NULL, 33, a);
    check(a->rxs->used == 0, 34, a);
    printf("case1 root charge %zu freed; used %zu -> %zu\n", rootc, before, a->rxs->used);
    teardown(a);
}

/* 2) a root idle for no more than grace is kept */
static void case_recent_root(void)
{
    stp_assoc *a = setup();
    stalled_root(a, T0);
    size_t rootc = charge(a, 100), before = a->rxs->used;
    fill_budget(a);
    check(coded(a, 200, 8, 0, 1, T0 + GRACE) == STP_RX_WITHHOLD, 40, a);       /* exactly grace */
    check(coded(a, 200, 8, 1, 2, T0 + CX_MS(1500)) == STP_RX_WITHHOLD, 41, a);
    check(charge(a, 100) == rootc && a->rxs->used == before && a->rxs->n_room == 0, 42, a);
    check(coded(a, 200, 8, 2, 3, T0 + GRACE + 1) == STP_RX_WITHHOLD && rx_find(a->rxs, 100) == NULL, 43, a);
    check(coded(a, 200, 8, 0, 8, T0 + GRACE + 1) == STP_RX_OK && delivered == 1, 44, a);
    teardown(a);
}

/* 3) oldest first: an older stalled kind 4 unit before the newer root */
static void case_older_unit(void)
{
    stp_assoc *a = setup();
    check(coded(a, 40, 8, 0, 4, T0) == STP_RX_OK && charge(a, 40) != 0, 50, a);
    size_t unitc = charge(a, 40);
    stalled_root(a, T0 + CX_MS(500));
    size_t rootc = charge(a, 100), before = a->rxs->used;
    fill_budget(a);
    cx_ns now = T0 + CX_MS(500) + GRACE + 1;
    check(coded(a, 200, 8, 0, 1, now) == STP_RX_WITHHOLD, 51, a);
    check(rx_find(a->rxs, 40) == NULL && charge(a, 100) == rootc && a->rxs->used == before - unitc, 52, a);
    check(coded(a, 200, 8, 0, 8, now) == STP_RX_OK && delivered == 1 && charge(a, 100) == rootc, 53, a);
    teardown(a);
}

/* 4) tie: unit and root last active together; the unit goes (u <= r) */
static void case_tie(void)
{
    stp_assoc *a = setup();
    stalled_root(a, T0);
    check(coded(a, 140, 8, 0, 4, T0) == STP_RX_OK, 60, a);
    size_t rootc = charge(a, 100);
    fill_budget(a);
    check(coded(a, 200, 8, 0, 1, T0 + GRACE + 1) == STP_RX_WITHHOLD, 61, a);
    check(rx_find(a->rxs, 140) == NULL && charge(a, 100) == rootc, 62, a);
    teardown(a);
}

/* A stalled large message with an open unit: root 100, unit 102 got two of
 * its 16 blocks; nothing more arrives. */
static void stalled_root_open_unit(stp_assoc *a, cx_ns now)
{
    check(seg(a, 100, 102, ULEN, 0, 2, now) == STP_RX_OK, 70, a);
    check(charge(a, 100) != 0 && charge(a, 102) != 0 && a->rxs->count == 2, 71, a);
}

/* 5) table pressure retires an idle root and its open unit (Rust admit_at,
 * stp.rs:627-680): two slots, both held by the stalled message */
static void case_table_root(void)
{
    S->cfg.receiver_slots = 2;
    stp_assoc *a = setup();
    S->cfg.receiver_slots = 0;
    stalled_root_open_unit(a, T0);
    check(coded(a, 200, 8, 0, 1, T0 + GRACE) == STP_RX_WITHHOLD && a->rxs->n_room == 0, 80, a);   /* not idle yet */
    check(coded(a, 200, 8, 0, 8, T0 + GRACE + 1) == STP_RX_OK && delivered == 1 && delivered_len == 8 * W, 81, a);
    check(rx_done(a->rxs, 100) && rx_done(a->rxs, 102) && a->rxs->count == 0 && a->rxs->used == 0 && a->rxs->n_room == 1, 82, a);
    check(seg(a, 100, 102, ULEN, 2, 3, T0 + GRACE + 1) == STP_RX_OK && a->rxs->count == 0, 83, a);   /* stale, receipted */
    printf("case5 table pressure: root+unit retired, new message delivered\n");
    teardown(a);
}

/* 6) the 120 s backstop retires a silent root with its open unit (Rust
 * stp.rs:10604-10635) and a silent segmented unit of a live root */
static void case_backstop(void)
{
    stp_assoc *a = setup();
    stalled_root_open_unit(a, T0);
    check(stp_rx_deadline(a) == T0 + STP_RX_BACKSTOP, 90, a);
    stp_rx_service(a, T0 + STP_RX_BACKSTOP - 1);
    check(a->rxs->count == 2 && a->rxs->n_backstop == 0, 91, a);
    stp_rx_service(a, T0 + STP_RX_BACKSTOP);
    check(a->rxs->count == 0 && a->rxs->used == 0 && rx_done(a->rxs, 100) && rx_done(a->rxs, 102) && a->rxs->n_backstop == 2, 92, a);
    check(stp_rx_deadline(a) == STP_NEVER, 93, a);
    printf("case6 backstop: root+unit retired at 120 s\n");
    teardown(a);
}

int main(int argc, char **argv)
{
    int which = argc > 1 ? atoi(argv[1]) : 0;
    for (uint32_t i = 0; i < W; i++) payload[i] = (uint8_t)(i * 131 + 3);
    cx_stp_config cfg;
    memset(&cfg, 0, sizeof cfg);
    if (cx_stp_new(&cfg, on_event, NULL, &S) != CX_OK) return 2;
    if (!which || which == 1) case_idle_root();
    if (!which || which == 2) case_recent_root();
    if (!which || which == 3) case_older_unit();
    if (!which || which == 4) case_tie();
    if (!which || which == 5) case_table_root();
    if (!which || which == 6) case_backstop();
    printf("PASS retire-room\n");
    return 0;
}
