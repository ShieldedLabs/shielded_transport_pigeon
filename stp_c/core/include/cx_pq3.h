/*
 * cx_pq3.h -- pqIK3, the post-quantum STP handshake: cryptography only.
 *
 * `STP_pqIK3_25519+MLKEM768+HQC128_ChaChaPoly_BLAKE3` (PROTOCOL.md "PQ
 * hello", docs/PQ_HANDSHAKE.md §1-§3 of shielded_transport_pigeon): Noise
 * IK's X25519 tokens plus ML-KEM-768 and HQC-128 encapsulations to the
 * initiator's ephemeral and both static keys, on a Noise symmetric state
 * with BLAKE3 as HASH (HASHLEN 32, BLOCKLEN 64, HMAC per RFC 2104).
 *
 *   pre-message:  <- MixHash(id_R)
 *   -> e(x25519, mlkem_ek, hqc_pk), es, skem_L, skem_H, s(blob_I), ss, payload(offer)
 *   <- e(x25519), ee, se, ekem_L, ekem_H, skem_L, skem_H, payload(choice)
 *
 * Fixed-size message bodies in and out; selectors, hs_id, padding and
 * fragmentation belong to the framing layer (cx_pq_wire.h). Bit-exact with
 * the Rust reference (src/pq3.rs) -- tests/pq3_vectors.txt there.
 *
 * Randomness comes from a caller-supplied cx_pq_rng (NULL: cx_random) in the
 * Rust order, so handshakes are reproducible from a fixed byte stream:
 *   initiator: e.x25519 secret (32), e.mlkem seed d||z (64), e.hqc seed (32),
 *              skem_L m (32), skem_H m (16) then salt (16);
 *   responder: re secret (32), ekem_L m (32), ekem_H m (16) and salt (16),
 *              skem_L m (32), skem_H m (16) and salt (16).
 *
 * Secret-bearing structs are wiped by the functions that finish with them;
 * callers wipe what they keep (cx_wipe) when they drop it.
 */
#ifndef CX_PQ3_H
#define CX_PQ3_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CX_PQ_HASH_BYTES        32
#define CX_PQ_SHARED_BYTES      32
#define CX_MLKEM768_PK_BYTES    1184
#define CX_MLKEM768_SK_BYTES    2400
#define CX_MLKEM768_CT_BYTES    1088
#define CX_MLKEM768_SEED_BYTES  64   /* d || z */
#define CX_HQC128_PK_BYTES      2241
#define CX_HQC128_CT_BYTES      4433
#define CX_HQC128_SEED_BYTES    32
#define CX_PQ_BLOB_BYTES        3457 /* x25519_pk || mlkem_ek || hqc_pk */
#define CX_PQ_ID_BYTES          32
#define CX_PQ_SEED_BYTES        128  /* x25519 (32) || mlkem d||z (64) || hqc (32) */
#define CX_PQ_OFFER_IDS         64   /* magic2 offer ID slots (Noise IK: 32) */
#define CX_PQ_OFFER_BYTES       513  /* 1 + 8 * CX_PQ_OFFER_IDS */
#define CX_PQ_CHOICE_BYTES      8
#define CX_PQ_MSG1_BYTES        12980
#define CX_PQ_MSG2_BYTES        11098

/* Message 1 / message 2 body offsets (PROTOCOL.md §3.3). */
#define CX_PQ_M1_E_X25519  0
#define CX_PQ_M1_E_MLKEM   32
#define CX_PQ_M1_E_HQC     (CX_PQ_M1_E_MLKEM + CX_MLKEM768_PK_BYTES)
#define CX_PQ_M1_SKEM_L    (CX_PQ_M1_E_HQC + CX_HQC128_PK_BYTES)
#define CX_PQ_M1_SKEM_H    (CX_PQ_M1_SKEM_L + CX_MLKEM768_CT_BYTES)
#define CX_PQ_M1_BLOB      (CX_PQ_M1_SKEM_H + CX_HQC128_CT_BYTES)
#define CX_PQ_M1_OFFER     (CX_PQ_M1_BLOB + CX_PQ_BLOB_BYTES + 16)
#define CX_PQ_M2_E_X25519  0
#define CX_PQ_M2_EKEM_L    32
#define CX_PQ_M2_EKEM_H    (CX_PQ_M2_EKEM_L + CX_MLKEM768_CT_BYTES)
#define CX_PQ_M2_SKEM_L    (CX_PQ_M2_EKEM_H + CX_HQC128_CT_BYTES)
#define CX_PQ_M2_SKEM_H    (CX_PQ_M2_SKEM_L + CX_MLKEM768_CT_BYTES)
#define CX_PQ_M2_CHOICE    (CX_PQ_M2_SKEM_H + CX_HQC128_CT_BYTES)

/* Errors (negative). */
#define CX_PQ_EINPUT      (-1) /* wrong message or key size              */
#define CX_PQ_EMALFORMED  (-2) /* ML-KEM ek modulus check (FIPS 203 §7.2) */
#define CX_PQ_EDECRYPT    (-3) /* AEAD failure: tampered or wrong keys    */
#define CX_PQ_EIDENTITY   (-4) /* blob does not hash to the expected id   */
#define CX_PQ_ERNG        (-5) /* the randomness source failed            */

/* PQ selector MAGIC1 = 0x50c19a1dbb89, and its six little-endian wire bytes
 * (the Noise prologue and the identity domain). */
#define CX_PQ_MAGIC1 0x50c19a1dbb89ull
extern const uint8_t cx_pq_magic1[6];

/* ---- primitives (core/crypto/cx_blake3.c, cx_mlkem768.c, cx_hqc128.c) -- */

/* BLAKE3 over the concatenation of n parts; derive_context != NULL selects
 * derive_key mode with that context string. 32-byte output. */
void cx_blake3_v(uint8_t out[CX_PQ_HASH_BYTES], const char *derive_context,
                 size_t n, const void *const *parts, const size_t *lens);
void cx_blake3(uint8_t out[CX_PQ_HASH_BYTES], const void *in, size_t n);

/* ML-KEM-768 internal (derandomized) algorithms. 0 or -1. enc fails on an
 * encapsulation key that fails the modulus check. */
int cx_mlkem768_keypair(uint8_t pk[CX_MLKEM768_PK_BYTES],
                        uint8_t sk[CX_MLKEM768_SK_BYTES],
                        const uint8_t coins[CX_MLKEM768_SEED_BYTES]);
int cx_mlkem768_check_pk(const uint8_t pk[CX_MLKEM768_PK_BYTES]);
int cx_mlkem768_enc(uint8_t ct[CX_MLKEM768_CT_BYTES],
                    uint8_t ss[CX_PQ_SHARED_BYTES],
                    const uint8_t pk[CX_MLKEM768_PK_BYTES],
                    const uint8_t m[32]);
int cx_mlkem768_dec(uint8_t ss[CX_PQ_SHARED_BYTES],
                    const uint8_t ct[CX_MLKEM768_CT_BYTES],
                    const uint8_t sk[CX_MLKEM768_SK_BYTES]);

/* HQC-128 (HQC v5.1.0 HQC-1), deterministic: keygen from a 32-byte seed
 * (which is also the decapsulation key), encaps from m (16) and salt (16).
 * Decapsulation rejects implicitly (a wrong ciphertext gives a wrong key). */
void cx_hqc128_keypair(uint8_t pk[CX_HQC128_PK_BYTES],
                       const uint8_t seed[CX_HQC128_SEED_BYTES]);
void cx_hqc128_enc(uint8_t ct[CX_HQC128_CT_BYTES],
                   uint8_t ss[CX_PQ_SHARED_BYTES],
                   const uint8_t pk[CX_HQC128_PK_BYTES],
                   const uint8_t m[16], const uint8_t salt[16]);
void cx_hqc128_dec(uint8_t ss[CX_PQ_SHARED_BYTES],
                   const uint8_t ct[CX_HQC128_CT_BYTES],
                   const uint8_t seed[CX_HQC128_SEED_BYTES]);

/* ---- identities (§2) ---- */

/* Fills out[n] with random bytes; 0 on success. */
typedef int (*cx_pq_rng)(void *ctx, uint8_t *out, size_t n);

/* id = BLAKE3.derive_key("STP PQ3 identity v1", magic1[6] || blob). */
void cx_pq_identity_id(uint8_t id[CX_PQ_ID_BYTES],
                       const uint8_t blob[CX_PQ_BLOB_BYTES]);

/* A peer's validated public keys (the blob) and its id. */
typedef struct {
    uint8_t blob[CX_PQ_BLOB_BYTES];
    uint8_t id[CX_PQ_ID_BYTES];
} cx_pq_peer;

/* Parses and validates a 3457-byte blob: CX_PQ_EINPUT on a wrong length,
 * CX_PQ_EMALFORMED on a bad ML-KEM key. */
int cx_pq_peer_from_blob(cx_pq_peer *peer, const uint8_t *blob, size_t len);
/* As above, and the blob must hash to id (KeyFetch, §4): CX_PQ_EIDENTITY. */
int cx_pq_peer_from_blob_with_id(cx_pq_peer *peer, const uint8_t *blob,
                                 size_t len, const uint8_t id[CX_PQ_ID_BYTES]);

/* A static identity: the seed, the secret keys it expands to, and the
 * public blob and id. About 6 KiB; key material -- cx_wipe when done. */
typedef struct {
    uint8_t seed[CX_PQ_SEED_BYTES];
    uint8_t mlkem_sk[CX_MLKEM768_SK_BYTES];
    cx_pq_peer pub;
} cx_pq_identity;

void cx_pq_identity_from_seed(cx_pq_identity *id,
                              const uint8_t seed[CX_PQ_SEED_BYTES]);
/* A fresh identity from rng (NULL: cx_random); CX_PQ_ERNG on failure. */
int cx_pq_identity_generate(cx_pq_identity *id, cx_pq_rng rng, void *rctx);

/* ---- the handshake (§3) ---- */

typedef struct {
    uint8_t h[CX_PQ_HASH_BYTES];
    uint8_t ck[CX_PQ_HASH_BYTES];
    uint8_t k[32];
    uint64_t n;
} cx_pq_symmetric;

/* A finished handshake: Split()'s keys (before the one REKEY per direction
 * the caller applies, as for Noise IK) and the handshake hash h. */
typedef struct {
    uint8_t i2r[32];
    uint8_t r2i[32];
    uint8_t hash[CX_PQ_HASH_BYTES];
} cx_pq_established;

/* The initiator after writing message 1, waiting for message 2. */
typedef struct {
    cx_pq_symmetric ss;
    const cx_pq_identity *local;      /* must outlive the state */
    uint8_t remote_id[CX_PQ_ID_BYTES];
    uint8_t e_secret[32];
    uint8_t e_mlkem_sk[CX_MLKEM768_SK_BYTES];
    uint8_t e_hqc_seed[CX_HQC128_SEED_BYTES];
} cx_pq_initiator;

/* Writes message 1 (12980 B) to out and fills st. 0 or CX_PQ_ERNG (st and
 * out wiped). */
int cx_pq_initiator_write1(cx_pq_initiator *st, const cx_pq_identity *local,
                           const cx_pq_peer *remote,
                           const uint8_t offer[CX_PQ_OFFER_BYTES],
                           cx_pq_rng rng, void *rctx,
                           uint8_t out[CX_PQ_MSG1_BYTES]);
/* Reads message 2 (exactly 11098 B). st is never modified, so another
 * candidate can be tried after a failure; on success the caller wipes st.
 * 0, CX_PQ_EINPUT or CX_PQ_EDECRYPT. */
int cx_pq_initiator_read2(const cx_pq_initiator *st,
                          const uint8_t *msg, size_t len,
                          cx_pq_established *est,
                          uint8_t choice[CX_PQ_CHOICE_BYTES]);

/* The responder after reading message 1. peer and offer are claims until
 * the first AEAD-valid transport packet (§3.1). */
typedef struct {
    cx_pq_symmetric ss;
    cx_pq_peer peer;
    uint8_t offer[CX_PQ_OFFER_BYTES];
    uint8_t e_x25519[32];
    uint8_t e_mlkem_pk[CX_MLKEM768_PK_BYTES];
    uint8_t e_hqc_pk[CX_HQC128_PK_BYTES];
} cx_pq_responder;

/* Reads message 1 (exactly 12980 B) with the local identity. 0,
 * CX_PQ_EINPUT, CX_PQ_EMALFORMED or CX_PQ_EDECRYPT (st wiped). */
int cx_pq_responder_read1(cx_pq_responder *st, const cx_pq_identity *local,
                          const uint8_t *msg, size_t len);
/* Writes message 2 (11098 B) and finishes; st is wiped. 0 or CX_PQ_ERNG. */
int cx_pq_responder_write2(cx_pq_responder *st,
                           const uint8_t choice[CX_PQ_CHOICE_BYTES],
                           cx_pq_rng rng, void *rctx,
                           uint8_t out[CX_PQ_MSG2_BYTES],
                           cx_pq_established *est);

#ifdef __cplusplus
}
#endif

#endif
