/*
 * pq_wire.c -- pqIK3 framing (see stp_pq.h; Rust src/pq_wire.rs).
 */
#include <string.h>
#include "stp_pq.h"

const cx_ns stp_pq_spacing[3] = {
    (cx_ns)STP_PQ_DGRAM * 8u * 1000000000u / 20000000u,
    (cx_ns)STP_PQ_DGRAM * 8u * 1000000000u / 800000u,
    (cx_ns)STP_PQ_DGRAM * 8u * 1000000000u / 80000u,
};

static void wr48(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 6; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t rd48(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 5; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static bool all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

/* Bytes of the message carried by fragment i (the rest of its slice is zero). */
static size_t carried(size_t len, size_t slice, unsigned i)
{
    size_t off = (size_t)i * slice;
    if (off >= len) return 0;
    return len - off < slice ? len - off : slice;
}

static void put_slice(uint8_t *out, const uint8_t *msg, size_t len, size_t slice, unsigned i)
{
    size_t c = carried(len, slice, i);
    memcpy(out, msg + (size_t)i * slice, c);
    memset(out + c, 0, slice - c);
}

void stp_pq_place(uint8_t *msg, size_t len, size_t slice, unsigned i, const uint8_t *src)
{
    memcpy(msg + (size_t)i * slice, src, carried(len, slice, i));
}

bool stp_pq_is_selector(const uint8_t *p, size_t n)
{
    return n == STP_PQ_DGRAM && memcmp(p + 1, cx_pq_magic1 + 1, 5) == 0;
}

void stp_pq_ch_frag(uint8_t *out, const uint8_t msg1[CX_PQ_MSG1_BYTES],
                    const uint8_t hs_id[STP_PQ_HSID], unsigned i)
{
    wr48(out, CX_PQ_MAGIC1 + 2u * i);
    memcpy(out + 6, hs_id, STP_PQ_HSID);
    put_slice(out + 14, msg1, CX_PQ_MSG1_BYTES, STP_PQ_CH_SLICE, i);
}

static void reply_hdr(uint8_t *out, uint16_t prefix, uint8_t code)
{
    out[0] = (uint8_t)prefix;
    out[1] = (uint8_t)(prefix >> 8);
    out[2] = out[3] = out[4] = 0xff;
    out[5] = code;
}

void stp_pq_sh_frag(uint8_t *out, uint16_t sender_prefix,
                    const uint8_t msg2[CX_PQ_MSG2_BYTES],
                    const uint8_t hs_id[STP_PQ_HSID], unsigned i)
{
    reply_hdr(out, sender_prefix, (uint8_t)i);
    memcpy(out + 6, hs_id, STP_PQ_HSID);
    put_slice(out + 14, msg2, CX_PQ_MSG2_BYTES, STP_PQ_SH_SLICE, i);
}

void stp_pq_kf_req(uint8_t *out, const uint8_t id[CX_PQ_ID_BYTES])
{
    memset(out, 0, STP_PQ_DGRAM);
    wr48(out, STP_PQ_KF_SEL);
    memcpy(out + 6, id, CX_PQ_ID_BYTES);
}

void stp_pq_kf_frag(uint8_t *out, uint16_t sender_prefix,
                    const uint8_t blob[CX_PQ_BLOB_BYTES], unsigned i)
{
    reply_hdr(out, sender_prefix, (uint8_t)(STP_PQ_KF_CODE + i));
    put_slice(out + 6, blob, CX_PQ_BLOB_BYTES, STP_PQ_KF_SLICE, i);
}

int stp_pq_ch_parse(const uint8_t *p, size_t n, const uint8_t **hs_id, const uint8_t **slice)
{
    if (n != STP_PQ_DGRAM) return -1;
    uint64_t sel = rd48(p);
    if (sel < CX_PQ_MAGIC1 || sel >= CX_PQ_MAGIC1 + 2u * STP_PQ_CH_FRAGS || ((sel - CX_PQ_MAGIC1) & 1))
        return -1;
    unsigned i = (unsigned)((sel - CX_PQ_MAGIC1) / 2);
    size_t c = carried(CX_PQ_MSG1_BYTES, STP_PQ_CH_SLICE, i);
    if (!all_zero(p + 14 + c, STP_PQ_CH_SLICE - c)) return -1;
    *hs_id = p + 6;
    *slice = p + 14;
    return (int)i;
}

int stp_pq_kf_req_parse(const uint8_t *p, size_t n, const uint8_t **id)
{
    if (n != STP_PQ_DGRAM || rd48(p) != STP_PQ_KF_SEL) return -1;
    if (!all_zero(p + 6 + CX_PQ_ID_BYTES, STP_PQ_DGRAM - 6 - CX_PQ_ID_BYTES)) return -1;
    *id = p + 6;
    return 0;
}

static bool is_reply(const uint8_t *p, size_t n)
{
    return n == STP_PQ_DGRAM && p[2] == 0xff && p[3] == 0xff && p[4] == 0xff;
}

int stp_pq_sh_parse(const uint8_t *p, size_t n, uint16_t *sender_prefix,
                    const uint8_t **hs_id, const uint8_t **slice)
{
    if (!is_reply(p, n) || p[5] >= STP_PQ_SH_FRAGS) return -1;
    unsigned i = p[5];
    size_t c = carried(CX_PQ_MSG2_BYTES, STP_PQ_SH_SLICE, i);
    if (!all_zero(p + 14 + c, STP_PQ_SH_SLICE - c)) return -1;
    *sender_prefix = cx_rd16(p);
    *hs_id = p + 6;
    *slice = p + 14;
    return (int)i;
}

int stp_pq_kf_parse(const uint8_t *p, size_t n, uint16_t *sender_prefix, const uint8_t **slice)
{
    if (!is_reply(p, n) || p[5] < STP_PQ_KF_CODE || p[5] >= STP_PQ_KF_CODE + STP_PQ_KF_FRAGS)
        return -1;
    unsigned i = p[5] - STP_PQ_KF_CODE;
    size_t c = carried(CX_PQ_BLOB_BYTES, STP_PQ_KF_SLICE, i);
    if (!all_zero(p + 6 + c, STP_PQ_KF_SLICE - c)) return -1;
    *sender_prefix = cx_rd16(p);
    *slice = p + 6;
    return (int)i;
}

/* ---- pacer (pq_wire.rs Pacer) ---- */

void stp_pq_pacer_start(stp_pq_pacer *p, unsigned n, cx_ns now)
{
    p->base = now;
    p->end = 0;
    p->n = (uint16_t)n;
    p->index = 0;
    p->copy = 0;
    p->state = 1;
}

void stp_pq_pacer_stop(stp_pq_pacer *p) { p->state = 0; }
bool stp_pq_pacer_running(const stp_pq_pacer *p) { return p->state == 1; }
bool stp_pq_pacer_finished(const stp_pq_pacer *p) { return p->state == 2; }

cx_ns stp_pq_pacer_due(const stp_pq_pacer *p)
{
    if (p->state != 1) return UINT64_MAX;
    return p->base + (cx_ns)p->index * stp_pq_spacing[p->copy];
}

cx_ns stp_pq_pacer_end(const stp_pq_pacer *p)
{
    if (p->state == 2) return p->end;
    cx_ns t = p->base + (cx_ns)p->n * stp_pq_spacing[p->copy];
    for (unsigned c = p->copy + 1u; c < 3; c++)
        t += STP_PQ_COPY_GAP + (cx_ns)p->n * stp_pq_spacing[c];
    return t;
}

int stp_pq_pacer_next(stp_pq_pacer *p, cx_ns now)
{
    if (p->state != 1) return -1;
    cx_ns sp = stp_pq_spacing[p->copy];
    cx_ns due = p->base + (cx_ns)p->index * sp;
    if (due > now) return -1;
    if (now - due > STP_PQ_MAX_LATE)            /* re-base instead of bursting */
        p->base = now - (cx_ns)p->index * sp;
    int i = p->index++;
    if (p->index == p->n) {
        p->base += (cx_ns)p->n * sp;
        p->copy++;
        if (p->copy < 3) p->base += STP_PQ_COPY_GAP;
        p->index = 0;
        if (p->copy == 3) {
            p->state = 2;
            p->end = p->base;
        }
    }
    return i;
}

/* ---- token bucket (pq_wire.rs TokenBucket, credit in byte-nanoseconds) ---- */

bool stp_pq_bucket_take(stp_pq_bucket *b, uint64_t rate, uint64_t burst,
                        uint64_t need, cx_ns now, bool commit)
{
    const uint64_t sec = 1000000000u;
    uint64_t cap = burst * sec;
    if (now > b->last) {
        uint64_t dt = now - b->last;
        if (dt > 16u * sec) b->tokens = cap;  /* long idle: full (no overflow) */
        else b->tokens = b->tokens + dt * rate > cap ? cap : b->tokens + dt * rate;
        b->last = now;
    }
    if (b->tokens / sec < need) return false;
    if (commit) b->tokens -= need * sec;
    return true;
}
