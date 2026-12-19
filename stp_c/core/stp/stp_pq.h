/*
 * stp_pq.h -- pqIK3 framing (PROTOCOL.md "PQ hello" §3.4-§4, Rust
 * src/pq_wire.rs): ClientHello / ServerHello / KeyFetch fragments of
 * 448-byte datagrams, the three-copy pacer, and the peer key cache.
 * Internal to the STP core; the cryptography is cx_pq3.h.
 */
#ifndef STP_PQ_H
#define STP_PQ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cx_base.h"
#include "cx_pq3.h"

#define STP_PQ_DGRAM       448u
#define STP_PQ_HSID        8u
#define STP_PQ_CH_FRAGS    30u
#define STP_PQ_CH_SLICE    434u
#define STP_PQ_SH_FRAGS    26u
#define STP_PQ_SH_SLICE    434u
#define STP_PQ_KF_FRAGS    8u
#define STP_PQ_KF_SLICE    442u
#define STP_PQ_KF_CODE     0x40u
#define STP_PQ_KF_SEL      (CX_PQ_MAGIC1 + 60u)
#define STP_PQ_ALL_CH      ((1u << STP_PQ_CH_FRAGS) - 1u)
#define STP_PQ_ALL_SH      ((1u << STP_PQ_SH_FRAGS) - 1u)
#define STP_PQ_ALL_KF      ((1u << STP_PQ_KF_FRAGS) - 1u)

/* Timings (pq_wire.rs). */
#define STP_PQ_COPY_GAP      CX_MS(10)
#define STP_PQ_MAX_LATE      CX_MS(10)
#define STP_PQ_CH_RETRY      CX_SEC(1)   /* after copy 3's scheduled end */
#define STP_PQ_KF_FAIL       CX_SEC(1)   /* after the response's copy 3 end */
#define STP_PQ_KF_RESEND     CX_MS(200)  /* KeyFetchRequest again while no fragment came */
#define STP_PQ_REASM_LIFE    CX_SEC(5)
#define STP_PQ_REASM_BYTES   (64u << 20)
#define STP_PQ_ENTRY_OVERHEAD 256u
#define STP_PQ_CACHE_SLOTS   1024u
#define STP_PQ_HS_PER_SEC    256u
#define STP_PQ_KF_IP_RATE    65536u      /* bytes/s and burst, per source IP */
#define STP_PQ_KF_ALL_RATE   (4u << 20)  /* bytes/s and burst, pump-wide */
#define STP_PQ_KF_RESP_BYTES (STP_PQ_KF_FRAGS * STP_PQ_DGRAM * 3u)   /* 10752 */
#define STP_PQ_KF_IPS        65536u
#define STP_PQ_KF_FLIGHTS    4096u

extern const cx_ns stp_pq_spacing[3];   /* 0.1792 ms, 4.48 ms, 44.8 ms */

/* Is this a 448-byte datagram with the PQ selector's constant bytes 1..5
 * (a ClientHello fragment or a KeyFetch request)? */
bool stp_pq_is_selector(const uint8_t *p, size_t n);

/* ---- encoders: out is STP_PQ_DGRAM bytes ---- */
void stp_pq_ch_frag(uint8_t *out, const uint8_t msg1[CX_PQ_MSG1_BYTES],
                    const uint8_t hs_id[STP_PQ_HSID], unsigned i);
void stp_pq_sh_frag(uint8_t *out, uint16_t sender_prefix,
                    const uint8_t msg2[CX_PQ_MSG2_BYTES],
                    const uint8_t hs_id[STP_PQ_HSID], unsigned i);
void stp_pq_kf_req(uint8_t *out, const uint8_t id[CX_PQ_ID_BYTES]);
void stp_pq_kf_frag(uint8_t *out, uint16_t sender_prefix,
                    const uint8_t blob[CX_PQ_BLOB_BYTES], unsigned i);

/* ---- strict decoders: the fragment index, or -1 ---- */
int stp_pq_ch_parse(const uint8_t *p, size_t n, const uint8_t **hs_id,
                    const uint8_t **slice);
int stp_pq_kf_req_parse(const uint8_t *p, size_t n, const uint8_t **id);
int stp_pq_sh_parse(const uint8_t *p, size_t n, uint16_t *sender_prefix,
                    const uint8_t **hs_id, const uint8_t **slice);
int stp_pq_kf_parse(const uint8_t *p, size_t n, uint16_t *sender_prefix,
                    const uint8_t **slice);

/* Copy fragment i's slice into a message of `len` bytes cut in `slice`-byte
 * pieces (the padding beyond len was checked zero by the decoder). */
void stp_pq_place(uint8_t *msg, size_t len, size_t slice, unsigned i,
                  const uint8_t *src);

/* ---- the three-copy pacer ---- */
typedef struct stp_pq_pacer {
    cx_ns base, end;
    uint16_t n, index;
    uint8_t copy;
    uint8_t state;          /* 0 idle/stopped, 1 running, 2 finished */
} stp_pq_pacer;

void  stp_pq_pacer_start(stp_pq_pacer *p, unsigned n, cx_ns now);
void  stp_pq_pacer_stop(stp_pq_pacer *p);
bool  stp_pq_pacer_running(const stp_pq_pacer *p);
bool  stp_pq_pacer_finished(const stp_pq_pacer *p);
/* The index due now (and advance), or -1 when nothing is due yet / done. */
int   stp_pq_pacer_next(stp_pq_pacer *p, cx_ns now);
/* The next due time; STP_NEVER-like UINT64_MAX when not running. */
cx_ns stp_pq_pacer_due(const stp_pq_pacer *p);
/* When copy 3 ends (ended) on the current schedule. */
cx_ns stp_pq_pacer_end(const stp_pq_pacer *p);

/* ---- token bucket (KeyFetch rate limits) ---- */
typedef struct stp_pq_bucket {
    uint64_t tokens;
    cx_ns last;
} stp_pq_bucket;
/* Refill at rate bytes/s up to burst, then take `need` if available. */
bool stp_pq_bucket_take(stp_pq_bucket *b, uint64_t rate, uint64_t burst,
                        uint64_t need, cx_ns now, bool commit);

#endif
