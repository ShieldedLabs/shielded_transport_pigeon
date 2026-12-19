/*
 * cx_pq3.c -- pqIK3 handshake cryptography (see cx_pq3.h).
 *
 * A line-for-line port of the Rust reference src/pq3.rs: the same token
 * order, the same randomness order, the same Noise symmetric state over
 * BLAKE3. Low-order X25519 points are not rejected (as in Rust and Noise
 * IK): the KEM secrets still enter ck.
 */
#include <string.h>

#include "cx_crypto.h"
#include "cx_pq3.h"

const uint8_t cx_pq_magic1[6] = { 0x89, 0xbb, 0x1d, 0x9a, 0xc1, 0x50 };

static const char PROTOCOL_NAME[] =
    "STP_pqIK3_25519+MLKEM768+HQC128_ChaChaPoly_BLAKE3";
static const char IDENTITY_CONTEXT[] = "STP PQ3 identity v1";

enum { BLOCKLEN = 64, TAGLEN = 16 };

static int rng_fill(cx_pq_rng rng, void *rctx, uint8_t *out, size_t n)
{
    int rc = rng ? rng(rctx, out, n) : cx_random(out, n);
    return rc == 0 ? 0 : CX_PQ_ERNG;
}

/* ---- identities ---- */

void cx_pq_identity_id(uint8_t id[CX_PQ_ID_BYTES],
                       const uint8_t blob[CX_PQ_BLOB_BYTES])
{
    const void *parts[2] = { cx_pq_magic1, blob };
    const size_t lens[2] = { sizeof cx_pq_magic1, CX_PQ_BLOB_BYTES };
    cx_blake3_v(id, IDENTITY_CONTEXT, 2, parts, lens);
}

int cx_pq_peer_from_blob(cx_pq_peer *peer, const uint8_t *blob, size_t len)
{
    if (len != CX_PQ_BLOB_BYTES)
        return CX_PQ_EINPUT;
    if (cx_mlkem768_check_pk(blob + 32) != 0)
        return CX_PQ_EMALFORMED;
    if (peer->blob != blob)
        memmove(peer->blob, blob, CX_PQ_BLOB_BYTES);
    cx_pq_identity_id(peer->id, peer->blob);
    return 0;
}

int cx_pq_peer_from_blob_with_id(cx_pq_peer *peer, const uint8_t *blob,
                                 size_t len, const uint8_t id[CX_PQ_ID_BYTES])
{
    uint8_t got[CX_PQ_ID_BYTES];
    if (len != CX_PQ_BLOB_BYTES)
        return CX_PQ_EINPUT;
    cx_pq_identity_id(got, blob);
    if (!cx_equal(got, id, CX_PQ_ID_BYTES))
        return CX_PQ_EIDENTITY;
    return cx_pq_peer_from_blob(peer, blob, len);
}

void cx_pq_identity_from_seed(cx_pq_identity *id,
                              const uint8_t seed[CX_PQ_SEED_BYTES])
{
    if (id->seed != seed)
        memmove(id->seed, seed, CX_PQ_SEED_BYTES);
    cx_x25519_base(id->pub.blob, id->seed);
    (void)cx_mlkem768_keypair(id->pub.blob + 32, id->mlkem_sk, id->seed + 32);
    cx_hqc128_keypair(id->pub.blob + 32 + CX_MLKEM768_PK_BYTES, id->seed + 96);
    cx_pq_identity_id(id->pub.id, id->pub.blob);
}

int cx_pq_identity_generate(cx_pq_identity *id, cx_pq_rng rng, void *rctx)
{
    if (rng_fill(rng, rctx, id->seed, CX_PQ_SEED_BYTES) != 0) {
        cx_wipe(id, sizeof *id);
        return CX_PQ_ERNG;
    }
    cx_pq_identity_from_seed(id, id->seed);
    return 0;
}

/* ---- Noise symmetric state over BLAKE3 ---- */

/* HMAC-BLAKE3(key, a || b) (RFC 2104, B = 64, L = 32). */
static void hmac2(uint8_t out[32], const uint8_t key[32],
                  const void *a, size_t alen, const void *b, size_t blen)
{
    uint8_t ipad[BLOCKLEN], opad[BLOCKLEN], inner[32];
    memset(ipad, 0x36, sizeof ipad);
    memset(opad, 0x5c, sizeof opad);
    for (int i = 0; i < 32; i++) {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    const void *ip[3] = { ipad, a, b };
    const size_t il[3] = { BLOCKLEN, alen, blen };
    cx_blake3_v(inner, NULL, 3, ip, il);
    const void *op[2] = { opad, inner };
    const size_t ol[2] = { BLOCKLEN, 32 };
    cx_blake3_v(out, NULL, 2, op, ol);
    cx_wipe(ipad, sizeof ipad);
    cx_wipe(opad, sizeof opad);
    cx_wipe(inner, sizeof inner);
}

/* HKDF(ck, ikm, 2) (Noise §4.3). */
static void hkdf(uint8_t out1[32], uint8_t out2[32], const uint8_t ck[32],
                 const uint8_t *ikm, size_t ikmlen)
{
    static const uint8_t one = 1, two = 2;
    uint8_t temp[32];
    hmac2(temp, ck, ikm, ikmlen, NULL, 0);
    hmac2(out1, temp, &one, 1, NULL, 0);
    hmac2(out2, temp, out1, 32, &two, 1);
    cx_wipe(temp, sizeof temp);
}

static void mix_hash(cx_pq_symmetric *s, const void *data, size_t n)
{
    const void *parts[2] = { s->h, data };
    const size_t lens[2] = { 32, n };
    cx_blake3_v(s->h, NULL, 2, parts, lens);
}

static void mix_key(cx_pq_symmetric *s, const uint8_t ikm[32])
{
    uint8_t ck[32], k[32];
    hkdf(ck, k, s->ck, ikm, 32);
    memcpy(s->ck, ck, 32);
    memcpy(s->k, k, 32);
    s->n = 0;
    cx_wipe(ck, sizeof ck);
    cx_wipe(k, sizeof k);
}

static void mix_kem(cx_pq_symmetric *s, const uint8_t *ct, size_t ctlen,
                    const uint8_t secret[32])
{
    mix_hash(s, ct, ctlen);
    mix_key(s, secret);
}

static void encrypt_and_hash(cx_pq_symmetric *s, const uint8_t *pt,
                             size_t len, uint8_t *out)
{
    uint8_t nonce[12];
    cx_aead_nonce(nonce, s->n);
    cx_aead_seal(out, s->k, nonce, s->h, 32, pt, len);
    s->n++;
    mix_hash(s, out, len + TAGLEN);
}

static int decrypt_and_hash(cx_pq_symmetric *s, const uint8_t *ct,
                            size_t ctlen, uint8_t *out)
{
    uint8_t nonce[12];
    cx_aead_nonce(nonce, s->n);
    if (cx_aead_open(out, s->k, nonce, s->h, 32, ct, ctlen) != 0) {
        cx_wipe(out, ctlen - TAGLEN);
        return CX_PQ_EDECRYPT;
    }
    s->n++;
    mix_hash(s, ct, ctlen);
    return 0;
}

static void symmetric_init(cx_pq_symmetric *s, const uint8_t id_r[32])
{
    cx_blake3(s->h, PROTOCOL_NAME, sizeof PROTOCOL_NAME - 1);
    memcpy(s->ck, s->h, 32);
    memset(s->k, 0, 32);
    s->n = 0;
    mix_hash(s, cx_pq_magic1, sizeof cx_pq_magic1);
    mix_hash(s, id_r, 32);
}

static void split(const cx_pq_symmetric *s, cx_pq_established *est)
{
    hkdf(est->i2r, est->r2i, s->ck, NULL, 0);
    memcpy(est->hash, s->h, 32);
}

static void dh(uint8_t out[32], const uint8_t secret[32],
               const uint8_t pub[32])
{
    (void)cx_x25519(out, secret, pub); /* all-zero output not rejected */
}

/* ML-KEM then HQC encapsulation to (mlkem_pk, hqc_pk), each mixed. */
static int encaps_pair(cx_pq_symmetric *s, cx_pq_rng rng, void *rctx,
                       const uint8_t *mlkem_pk, const uint8_t *hqc_pk,
                       uint8_t *ct_l, uint8_t *ct_h)
{
    uint8_t r[32], secret[32];
    int rc = rng_fill(rng, rctx, r, 32);
    if (rc == 0) {
        if (cx_mlkem768_enc(ct_l, secret, mlkem_pk, r) != 0)
            rc = CX_PQ_EMALFORMED; /* keys are checked before; not reached */
        else
            mix_kem(s, ct_l, CX_MLKEM768_CT_BYTES, secret);
    }
    if (rc == 0)
        rc = rng_fill(rng, rctx, r, 32); /* m (16) then salt (16) */
    if (rc == 0) {
        cx_hqc128_enc(ct_h, secret, hqc_pk, r, r + 16);
        mix_kem(s, ct_h, CX_HQC128_CT_BYTES, secret);
    }
    cx_wipe(r, sizeof r);
    cx_wipe(secret, sizeof secret);
    return rc;
}

/* ---- initiator ---- */

int cx_pq_initiator_write1(cx_pq_initiator *st, const cx_pq_identity *local,
                           const cx_pq_peer *remote,
                           const uint8_t offer[CX_PQ_OFFER_BYTES],
                           cx_pq_rng rng, void *rctx,
                           uint8_t out[CX_PQ_MSG1_BYTES])
{
    uint8_t seed[CX_MLKEM768_SEED_BYTES], secret[32];
    cx_pq_symmetric *s = &st->ss;
    int rc;

    memset(st, 0, sizeof *st);
    st->local = local;
    memcpy(st->remote_id, remote->id, 32);
    symmetric_init(s, remote->id);

    /* e */
    rc = rng_fill(rng, rctx, st->e_secret, 32);
    if (rc == 0)
        rc = rng_fill(rng, rctx, seed, CX_MLKEM768_SEED_BYTES);
    if (rc == 0)
        rc = rng_fill(rng, rctx, st->e_hqc_seed, CX_HQC128_SEED_BYTES);
    if (rc != 0)
        goto fail;
    cx_x25519_base(out + CX_PQ_M1_E_X25519, st->e_secret);
    (void)cx_mlkem768_keypair(out + CX_PQ_M1_E_MLKEM, st->e_mlkem_sk, seed);
    cx_hqc128_keypair(out + CX_PQ_M1_E_HQC, st->e_hqc_seed);
    mix_hash(s, out + CX_PQ_M1_E_X25519, 32);
    mix_hash(s, out + CX_PQ_M1_E_MLKEM, CX_MLKEM768_PK_BYTES);
    mix_hash(s, out + CX_PQ_M1_E_HQC, CX_HQC128_PK_BYTES);

    /* es */
    dh(secret, st->e_secret, remote->blob);
    mix_key(s, secret);

    /* skem_L, skem_H */
    rc = encaps_pair(s, rng, rctx, remote->blob + 32,
                     remote->blob + 32 + CX_MLKEM768_PK_BYTES,
                     out + CX_PQ_M1_SKEM_L, out + CX_PQ_M1_SKEM_H);
    if (rc != 0)
        goto fail;

    /* s */
    encrypt_and_hash(s, local->pub.blob, CX_PQ_BLOB_BYTES, out + CX_PQ_M1_BLOB);

    /* ss */
    dh(secret, local->seed, remote->blob);
    mix_key(s, secret);

    /* payload */
    encrypt_and_hash(s, offer, CX_PQ_OFFER_BYTES, out + CX_PQ_M1_OFFER);

    cx_wipe(seed, sizeof seed);
    cx_wipe(secret, sizeof secret);
    return 0;

fail:
    cx_wipe(seed, sizeof seed);
    cx_wipe(secret, sizeof secret);
    cx_wipe(st, sizeof *st);
    cx_wipe(out, CX_PQ_MSG1_BYTES);
    return rc;
}

int cx_pq_initiator_read2(const cx_pq_initiator *st,
                          const uint8_t *msg, size_t len,
                          cx_pq_established *est,
                          uint8_t choice[CX_PQ_CHOICE_BYTES])
{
    cx_pq_symmetric s;
    uint8_t secret[32];
    int rc;

    if (len != CX_PQ_MSG2_BYTES)
        return CX_PQ_EINPUT;
    s = st->ss;

    /* e, ee, se */
    const uint8_t *re = msg + CX_PQ_M2_E_X25519;
    mix_hash(&s, re, 32);
    dh(secret, st->e_secret, re);
    mix_key(&s, secret);
    dh(secret, st->local->seed, re);
    mix_key(&s, secret);
    /* ekem_L, ekem_H */
    (void)cx_mlkem768_dec(secret, msg + CX_PQ_M2_EKEM_L, st->e_mlkem_sk);
    mix_kem(&s, msg + CX_PQ_M2_EKEM_L, CX_MLKEM768_CT_BYTES, secret);
    cx_hqc128_dec(secret, msg + CX_PQ_M2_EKEM_H, st->e_hqc_seed);
    mix_kem(&s, msg + CX_PQ_M2_EKEM_H, CX_HQC128_CT_BYTES, secret);
    /* skem_L, skem_H */
    (void)cx_mlkem768_dec(secret, msg + CX_PQ_M2_SKEM_L, st->local->mlkem_sk);
    mix_kem(&s, msg + CX_PQ_M2_SKEM_L, CX_MLKEM768_CT_BYTES, secret);
    cx_hqc128_dec(secret, msg + CX_PQ_M2_SKEM_H, st->local->seed + 96);
    mix_kem(&s, msg + CX_PQ_M2_SKEM_H, CX_HQC128_CT_BYTES, secret);
    /* payload */
    rc = decrypt_and_hash(&s, msg + CX_PQ_M2_CHOICE,
                          CX_PQ_CHOICE_BYTES + TAGLEN, choice);
    if (rc == 0)
        split(&s, est);
    cx_wipe(&s, sizeof s);
    cx_wipe(secret, sizeof secret);
    return rc;
}

/* ---- responder ---- */

int cx_pq_responder_read1(cx_pq_responder *st, const cx_pq_identity *local,
                          const uint8_t *msg, size_t len)
{
    cx_pq_symmetric *s = &st->ss;
    uint8_t secret[32];
    int rc;

    if (len != CX_PQ_MSG1_BYTES)
        return CX_PQ_EINPUT;
    memset(st, 0, sizeof *st);
    symmetric_init(s, local->pub.id);

    /* e */
    memcpy(st->e_x25519, msg + CX_PQ_M1_E_X25519, 32);
    memcpy(st->e_mlkem_pk, msg + CX_PQ_M1_E_MLKEM, CX_MLKEM768_PK_BYTES);
    memcpy(st->e_hqc_pk, msg + CX_PQ_M1_E_HQC, CX_HQC128_PK_BYTES);
    if (cx_mlkem768_check_pk(st->e_mlkem_pk) != 0) {
        rc = CX_PQ_EMALFORMED;
        goto fail;
    }
    mix_hash(s, st->e_x25519, 32);
    mix_hash(s, st->e_mlkem_pk, CX_MLKEM768_PK_BYTES);
    mix_hash(s, st->e_hqc_pk, CX_HQC128_PK_BYTES);
    /* es */
    dh(secret, local->seed, st->e_x25519);
    mix_key(s, secret);
    /* skem_L, skem_H */
    (void)cx_mlkem768_dec(secret, msg + CX_PQ_M1_SKEM_L, local->mlkem_sk);
    mix_kem(s, msg + CX_PQ_M1_SKEM_L, CX_MLKEM768_CT_BYTES, secret);
    cx_hqc128_dec(secret, msg + CX_PQ_M1_SKEM_H, local->seed + 96);
    mix_kem(s, msg + CX_PQ_M1_SKEM_H, CX_HQC128_CT_BYTES, secret);
    /* s */
    rc = decrypt_and_hash(s, msg + CX_PQ_M1_BLOB, CX_PQ_BLOB_BYTES + TAGLEN,
                          st->peer.blob);
    if (rc == 0)
        rc = cx_pq_peer_from_blob(&st->peer, st->peer.blob, CX_PQ_BLOB_BYTES);
    if (rc != 0)
        goto fail;
    /* ss */
    dh(secret, local->seed, st->peer.blob);
    mix_key(s, secret);
    /* payload */
    rc = decrypt_and_hash(s, msg + CX_PQ_M1_OFFER, CX_PQ_OFFER_BYTES + TAGLEN,
                          st->offer);
    if (rc != 0)
        goto fail;
    cx_wipe(secret, sizeof secret);
    return 0;

fail:
    cx_wipe(secret, sizeof secret);
    cx_wipe(st, sizeof *st);
    return rc;
}

int cx_pq_responder_write2(cx_pq_responder *st,
                           const uint8_t choice[CX_PQ_CHOICE_BYTES],
                           cx_pq_rng rng, void *rctx,
                           uint8_t out[CX_PQ_MSG2_BYTES],
                           cx_pq_established *est)
{
    cx_pq_symmetric *s = &st->ss;
    uint8_t re[32], secret[32];
    int rc;

    /* e, ee, se */
    rc = rng_fill(rng, rctx, re, 32);
    if (rc != 0)
        goto done;
    cx_x25519_base(out + CX_PQ_M2_E_X25519, re);
    mix_hash(s, out + CX_PQ_M2_E_X25519, 32);
    dh(secret, re, st->e_x25519);
    mix_key(s, secret);
    dh(secret, re, st->peer.blob);
    mix_key(s, secret);
    cx_wipe(re, sizeof re);
    /* ekem_L, ekem_H */
    rc = encaps_pair(s, rng, rctx, st->e_mlkem_pk, st->e_hqc_pk,
                     out + CX_PQ_M2_EKEM_L, out + CX_PQ_M2_EKEM_H);
    /* skem_L, skem_H */
    if (rc == 0)
        rc = encaps_pair(s, rng, rctx, st->peer.blob + 32,
                         st->peer.blob + 32 + CX_MLKEM768_PK_BYTES,
                         out + CX_PQ_M2_SKEM_L, out + CX_PQ_M2_SKEM_H);
    if (rc != 0)
        goto done;
    /* payload */
    encrypt_and_hash(s, choice, CX_PQ_CHOICE_BYTES, out + CX_PQ_M2_CHOICE);
    split(s, est);

done:
    if (rc != 0)
        cx_wipe(out, CX_PQ_MSG2_BYTES);
    cx_wipe(re, sizeof re);
    cx_wipe(secret, sizeof secret);
    cx_wipe(st, sizeof *st);
    return rc;
}
