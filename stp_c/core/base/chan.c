/* chan.c — MPSC queue of fixed-size items (cx_base.h).
 *
 * A ring buffer under one mutex, held only for the memcpy (and the rare
 * doubling). notify(ctx) runs outside the lock, only when the push made the
 * queue non-empty: the consumer drains until cx_chan_pop returns false. */
#include "cx_base.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#define CHAN_INITIAL 16u

struct cx_chan {
    pthread_mutex_t mu;
    uint8_t *ring;
    size_t item, cap;            /* cap in items, a power of two */
    size_t head, count;          /* head = index of the oldest item */
    atomic_size_t len;           /* mirror of count for cx_chan_len */
    void (*notify)(void *);
    void *ctx;
};

cx_err cx_chan_new(size_t item_size, void (*notify)(void *), void *ctx, cx_chan **out)
{
    size_t bytes;
    if (item_size == 0 || cx_mul_ovf(item_size, CHAN_INITIAL, &bytes))
        return CX_E_ARG;
    cx_chan *c = calloc(1, sizeof *c);
    if (!c)
        return CX_E_NOMEM;
    c->ring = malloc(bytes);
    if (!c->ring || pthread_mutex_init(&c->mu, NULL) != 0) {
        free(c->ring);
        free(c);
        return CX_E_NOMEM;
    }
    c->item = item_size;
    c->cap = CHAN_INITIAL;
    atomic_init(&c->len, 0);
    c->notify = notify;
    c->ctx = ctx;
    *out = c;
    return CX_OK;
}

/* Called with the lock held and the ring full. */
static cx_err chan_grow(cx_chan *c)
{
    size_t ncap, bytes;
    if (cx_mul_ovf(c->cap, 2, &ncap) || cx_mul_ovf(ncap, c->item, &bytes))
        return CX_E_NOMEM;
    uint8_t *nr = malloc(bytes);
    if (!nr)
        return CX_E_NOMEM;
    /* Unwrap: oldest item first. */
    size_t first = c->cap - c->head;
    memcpy(nr, c->ring + c->head * c->item, first * c->item);
    memcpy(nr + first * c->item, c->ring, c->head * c->item);
    free(c->ring);
    c->ring = nr;
    c->head = 0;
    c->cap = ncap;
    return CX_OK;
}

/* push; *wake (when the push made the queue non-empty) asks the caller to
 * cx_chan_notify once after a batch instead of notifying here */
static cx_err push(cx_chan *c, const void *item, bool *wake)
{
    pthread_mutex_lock(&c->mu);
    if (c->count == c->cap) {
        cx_err e = chan_grow(c);
        if (e) {
            pthread_mutex_unlock(&c->mu);
            return e;
        }
    }
    size_t at = (c->head + c->count) & (c->cap - 1);
    memcpy(c->ring + at * c->item, item, c->item);
    bool was_empty = c->count++ == 0;
    atomic_store_explicit(&c->len, c->count, memory_order_relaxed);
    pthread_mutex_unlock(&c->mu);
    if (was_empty) {
        if (wake) *wake = true;
        else if (c->notify) c->notify(c->ctx);
    }
    return CX_OK;
}

cx_err cx_chan_push(cx_chan *c, const void *item) { return push(c, item, NULL); }
cx_err cx_chan_push_quiet(cx_chan *c, const void *item, bool *wake) { return push(c, item, wake); }
void cx_chan_notify(cx_chan *c) { if (c->notify) c->notify(c->ctx); }

bool cx_chan_pop(cx_chan *c, void *item)
{
    pthread_mutex_lock(&c->mu);
    if (c->count == 0) {
        pthread_mutex_unlock(&c->mu);
        return false;
    }
    memcpy(item, c->ring + c->head * c->item, c->item);
    c->head = (c->head + 1) & (c->cap - 1);
    c->count--;
    atomic_store_explicit(&c->len, c->count, memory_order_relaxed);
    pthread_mutex_unlock(&c->mu);
    return true;
}

size_t cx_chan_len(cx_chan *c)
{
    return atomic_load_explicit(&c->len, memory_order_relaxed);
}

void cx_chan_free(cx_chan *c)
{
    if (!c)
        return;
    pthread_mutex_destroy(&c->mu);
    free(c->ring);
    free(c);
}
