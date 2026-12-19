/*
 * pq3_test.c -- pqIK3 cryptography against the Rust reference.
 *
 *   ML-KEM-768  C2SP CCTV accumulated vectors (ml-kem 0.3.8 tests/accumulated.rs)
 *   HQC-128     the hqc-kem fork's kat/xcheck-hqc-1.txt (HQC v5.1.0 reference)
 *   pqIK3       tests/pq3_vectors.txt of shielded_transport_pigeon (copied here)
 *   negatives   tampering, wrong lengths, bad ML-KEM keys, wrong identity
 *   flag day    pq3_pre_offer64_hello.txt (Rust tests/): the pre-64-id 12724 B
 *               message 1 is refused (the offer is now 513 B, message 1 12980 B)
 *
 * usage: pq3_test [dir-with-vector-files] [-long] [-write OUTDIR] [-timing]
 * -write emits the C-generated cross-check vectors (pq_vectors.txt) to OUTDIR.
 */
#define _POSIX_C_SOURCE 200809L /* clock_gettime */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cx_crypto.h"
#include "cx_pq3.h"

/* SHAKE for the KAT streams: the HQC reference's FIPS 202 code, compiled a
 * second time here under its own (unprefixed) names. */
#include "../../core/vendor/hqc/fips202.c"

static int failures;
#define CHECK(c, ...)                                                      \
    do {                                                                   \
        if (!(c)) {                                                        \
            failures++;                                                    \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);           \
            fprintf(stderr, __VA_ARGS__);                                  \
            fprintf(stderr, "\n");                                         \
        }                                                                  \
    } while (0)

static void hexs(char *out, const uint8_t *b, size_t n)
{
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = d[b[i] >> 4];
        out[2 * i + 1] = d[b[i] & 15];
    }
    out[2 * n] = 0;
}

static int unhex(uint8_t *out, size_t max, const char *s, size_t *n)
{
    size_t len = strlen(s);
    if (len % 2 || len / 2 > max)
        return -1;
    for (size_t i = 0; i < len / 2; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return -1;
        out[i] = (uint8_t)v;
    }
    *n = len / 2;
    return 0;
}

/* ---- ML-KEM-768 accumulated (CCTV) ---- */

static void mlkem_accumulated(int count, const char *expect)
{
    shake128incctx rng, acc;
    static uint8_t pk[CX_MLKEM768_PK_BYTES], sk[CX_MLKEM768_SK_BYTES],
        ct[CX_MLKEM768_CT_BYTES];
    uint8_t seed[64], m[32], k[32], k2[32], digest[32];
    char hx[65];

    shake128_inc_init(&rng);
    shake128_inc_finalize(&rng);
    shake128_inc_init(&acc);
    for (int i = 0; i < count; i++) {
        shake128_inc_squeeze(seed, 64, &rng);
        CHECK(cx_mlkem768_keypair(pk, sk, seed) == 0, "keypair");
        shake128_inc_absorb(&acc, pk, sizeof pk);
        shake128_inc_absorb(&acc, sk, sizeof sk);
        shake128_inc_squeeze(m, 32, &rng);
        CHECK(cx_mlkem768_enc(ct, k, pk, m) == 0, "enc");
        CHECK(cx_mlkem768_dec(k2, ct, sk) == 0 && memcmp(k, k2, 32) == 0,
              "mlkem round trip %d", i);
        shake128_inc_absorb(&acc, ct, sizeof ct);
        shake128_inc_absorb(&acc, k, 32);
        shake128_inc_squeeze(ct, sizeof ct, &rng);
        cx_mlkem768_dec(k2, ct, sk);
        shake128_inc_absorb(&acc, k2, 32);
    }
    shake128_inc_finalize(&acc);
    shake128_inc_squeeze(digest, 32, &acc);
    hexs(hx, digest, 32);
    CHECK(strcmp(hx, expect) == 0, "mlkem768 accumulated %d: %s", count, hx);
    printf("mlkem768 accumulated %d: %s\n", count,
           strcmp(hx, expect) == 0 ? "ok" : "MISMATCH");
}

static void mlkem_bad_keys(void)
{
    static uint8_t pk[CX_MLKEM768_PK_BYTES], sk[CX_MLKEM768_SK_BYTES],
        ct[CX_MLKEM768_CT_BYTES];
    uint8_t seed[64] = { 1 }, m[32] = { 2 }, k[32];
    cx_mlkem768_keypair(pk, sk, seed);
    CHECK(cx_mlkem768_check_pk(pk) == 0, "good pk rejected");
    /* first coefficient := 0xfff (>= q) */
    pk[0] = 0xff;
    pk[1] |= 0x0f;
    CHECK(cx_mlkem768_check_pk(pk) != 0, "bad pk accepted");
    CHECK(cx_mlkem768_enc(ct, k, pk, m) != 0, "enc to bad pk");
}

/* ---- HQC-128 xcheck ---- */

static void hqc_xcheck(const char *dir)
{
    char path[1024], line[1024];
    snprintf(path, sizeof path, "%s/xcheck-hqc-1.txt", dir);
    FILE *f = fopen(path, "r");
    CHECK(f != NULL, "open %s", path);
    if (!f)
        return;
    static uint8_t pk[CX_HQC128_PK_BYTES], ct[CX_HQC128_CT_BYTES];
    int lines = 0, bad = 0;
    while (fgets(line, sizeof line, f)) {
        int i;
        char epk[65], ect[65], ess[65], erej[65], hx[65];
        if (sscanf(line, "%d %64s %64s %64s %64s", &i, epk, ect, ess, erej) != 5)
            continue;
        uint8_t in[15], rnd[64], ss[32], ss2[32], rej[32], h[32];
        memcpy(in, "HQC-XCHECK", 10);
        in[10] = 1;
        in[11] = (uint8_t)i;
        in[12] = (uint8_t)(i >> 8);
        in[13] = (uint8_t)(i >> 16);
        in[14] = (uint8_t)(i >> 24);
        shake256(rnd, sizeof rnd, in, sizeof in);
        cx_hqc128_keypair(pk, rnd);
        cx_hqc128_enc(ct, ss, pk, rnd + 32, rnd + 48);
        cx_hqc128_dec(ss2, ct, rnd);
        size_t pos = (97u * (size_t)i + 13u) % CX_HQC128_CT_BYTES;
        ct[pos] ^= 1;
        cx_hqc128_dec(rej, ct, rnd);
        ct[pos] ^= 1;
        int ok = memcmp(ss, ss2, 32) == 0;
        shake256(h, 32, pk, sizeof pk);
        hexs(hx, h, 32);
        ok &= strcmp(hx, epk) == 0;
        shake256(h, 32, ct, sizeof ct);
        hexs(hx, h, 32);
        ok &= strcmp(hx, ect) == 0;
        hexs(hx, ss, 32);
        ok &= strcmp(hx, ess) == 0;
        hexs(hx, rej, 32);
        ok &= strcmp(hx, erej) == 0;
        if (!ok)
            bad++;
        lines++;
    }
    fclose(f);
    CHECK(lines == 256 && bad == 0, "hqc xcheck: %d lines, %d bad", lines, bad);
    printf("hqc128 xcheck: %d/%d ok\n", lines - bad, lines);
}

/* ---- pqIK3 vectors ---- */

struct stream {
    const uint8_t *p;
    size_t left;
};

static int stream_rng(void *ctx, uint8_t *out, size_t n)
{
    struct stream *s = ctx;
    if (n > s->left)
        return -1;
    memcpy(out, s->p, n);
    s->p += n;
    s->left -= n;
    return 0;
}

#define MAXV 13000
struct vec {
    char name[64];
    uint8_t v[MAXV];
    size_t n;
};
static struct vec vecs[32];
static int nvecs;

static const struct vec *get(const char *name)
{
    for (int i = 0; i < nvecs; i++)
        if (strcmp(vecs[i].name, name) == 0)
            return &vecs[i];
    fprintf(stderr, "missing vector %s\n", name);
    exit(1);
}

static int load_vectors(const char *path)
{
    FILE *f = fopen(path, "r");
    static char line[40000];
    if (!f)
        return -1;
    while (fgets(line, sizeof line, f) && nvecs < 32) {
        char *eq = strstr(line, " = ");
        if (line[0] == '#' || !eq)
            continue;
        *eq = 0;
        char *val = eq + 3;
        val[strcspn(val, "\r\n")] = 0;
        snprintf(vecs[nvecs].name, sizeof vecs[nvecs].name, "%.63s", line);
        if (unhex(vecs[nvecs].v, MAXV, val, &vecs[nvecs].n) != 0)
            return -1;
        nvecs++;
    }
    fclose(f);
    return 0;
}

static void transport_check(const uint8_t key[32], const struct vec *want,
                            const char *what)
{
    uint8_t nonce[12], out[15 + 16];
    cx_aead_nonce(nonce, 0);
    cx_aead_seal(out, key, nonce, (const uint8_t *)"ad", 2,
                 (const uint8_t *)"pq3 test vector", 15);
    CHECK(want->n == sizeof out && memcmp(out, want->v, sizeof out) == 0,
          "transport %s", what);
}

static cx_pq_identity ini, res;
static uint8_t msg1[CX_PQ_MSG1_BYTES], msg2[CX_PQ_MSG2_BYTES];
static cx_pq_initiator ist;
static cx_pq_responder rst;

static void pq3_vectors(const char *dir)
{
    char path[1024];
    snprintf(path, sizeof path, "%s/pq3_vectors.txt", dir);
    CHECK(load_vectors(path) == 0, "load %s", path);
    if (!nvecs)
        return;

    cx_pq_identity_from_seed(&ini, get("initiator_seed")->v);
    cx_pq_identity_from_seed(&res, get("responder_seed")->v);
    CHECK(memcmp(ini.pub.blob, get("initiator_blob")->v, CX_PQ_BLOB_BYTES) == 0,
          "initiator blob");
    CHECK(memcmp(res.pub.blob, get("responder_blob")->v, CX_PQ_BLOB_BYTES) == 0,
          "responder blob");
    CHECK(memcmp(ini.pub.id, get("initiator_id")->v, 32) == 0, "initiator id");
    CHECK(memcmp(res.pub.id, get("responder_id")->v, 32) == 0, "responder id");

    cx_pq_peer remote;
    CHECK(cx_pq_peer_from_blob_with_id(&remote, get("responder_blob")->v,
                                       CX_PQ_BLOB_BYTES, get("responder_id")->v) == 0,
          "peer from blob");
    CHECK(get("offer")->n == CX_PQ_OFFER_BYTES, "offer is %zu bytes, want %d (pqIK3 64-id offer)",
          get("offer")->n, CX_PQ_OFFER_BYTES);
    if (get("offer")->n != CX_PQ_OFFER_BYTES)
        return;
    const struct vec *ir = get("initiator_random"), *rr = get("responder_random");
    struct stream is = { ir->v, ir->n }, rs = { rr->v, rr->n };
    CHECK(cx_pq_initiator_write1(&ist, &ini, &remote, get("offer")->v,
                                 stream_rng, &is, msg1) == 0, "write1");
    CHECK(is.left == 0, "initiator randomness left %zu", is.left);
    CHECK(memcmp(msg1, get("message_1")->v, sizeof msg1) == 0, "message_1");

    CHECK(cx_pq_responder_read1(&rst, &res, msg1, sizeof msg1) == 0, "read1");
    CHECK(memcmp(rst.peer.id, ini.pub.id, 32) == 0, "claimed peer id");
    CHECK(memcmp(rst.offer, get("offer")->v, CX_PQ_OFFER_BYTES) == 0, "offer");
    cx_pq_established re, ie;
    CHECK(cx_pq_responder_write2(&rst, get("choice")->v, stream_rng, &rs, msg2,
                                 &re) == 0, "write2");
    CHECK(rs.left == 0, "responder randomness left %zu", rs.left);
    CHECK(memcmp(msg2, get("message_2")->v, sizeof msg2) == 0, "message_2");

    uint8_t choice[8];
    CHECK(cx_pq_initiator_read2(&ist, msg2, sizeof msg2, &ie, choice) == 0, "read2");
    CHECK(memcmp(choice, get("choice")->v, 8) == 0, "choice");
    CHECK(memcmp(&ie, &re, sizeof ie) == 0, "both sides agree");
    CHECK(memcmp(ie.hash, get("handshake_hash")->v, 32) == 0, "handshake hash");
    transport_check(ie.i2r, get("transport_i2r_nonce0_ad_ad"), "i2r");
    transport_check(ie.r2i, get("transport_r2i_nonce0_ad_ad"), "r2i");
    printf("pq3 vectors: %s\n", failures ? "FAILED" : "ok");
}

static void negatives(void)
{
    cx_pq_peer remote;
    cx_pq_established e;
    uint8_t choice[8], offer[CX_PQ_OFFER_BYTES] = { 7 };
    static uint8_t m1[CX_PQ_MSG1_BYTES], m2[CX_PQ_MSG2_BYTES];
    static cx_pq_responder r;
    static cx_pq_initiator st;

    CHECK(cx_pq_peer_from_blob(&remote, res.pub.blob, 100) == CX_PQ_EINPUT, "blob len");
    CHECK(cx_pq_peer_from_blob_with_id(&remote, res.pub.blob, CX_PQ_BLOB_BYTES,
                                       ini.pub.id) == CX_PQ_EIDENTITY, "blob id");
    static uint8_t bad[CX_PQ_BLOB_BYTES];
    memcpy(bad, res.pub.blob, sizeof bad);
    bad[32] = 0xff;
    bad[33] |= 0x0f;
    CHECK(cx_pq_peer_from_blob(&remote, bad, sizeof bad) == CX_PQ_EMALFORMED, "bad blob");
    CHECK(cx_pq_peer_from_blob(&remote, res.pub.blob, CX_PQ_BLOB_BYTES) == 0, "blob");

    CHECK(cx_pq_initiator_write1(&st, &ini, &remote, offer, NULL, NULL, m1) == 0, "w1");
    CHECK(cx_pq_responder_read1(&r, &res, m1, sizeof m1 - 1) == CX_PQ_EINPUT, "m1 len");
    /* tampering anywhere in message 1 fails at an AEAD (or the ek check) */
    static const size_t spots[] = { 0, CX_PQ_M1_E_MLKEM + 5, CX_PQ_M1_E_HQC + 9,
                                    CX_PQ_M1_SKEM_L + 1, CX_PQ_M1_SKEM_H + 77,
                                    CX_PQ_M1_BLOB + 3, CX_PQ_M1_OFFER + 200,
                                    CX_PQ_MSG1_BYTES - 1 };
    for (size_t i = 0; i < sizeof spots / sizeof spots[0]; i++) {
        m1[spots[i]] ^= 0x40;
        int rc = cx_pq_responder_read1(&r, &res, m1, sizeof m1);
        CHECK(rc == CX_PQ_EDECRYPT || rc == CX_PQ_EMALFORMED,
              "tampered m1 @%zu accepted (%d)", spots[i], rc);
        m1[spots[i]] ^= 0x40;
    }
    /* the wrong responder identity cannot read it */
    CHECK(cx_pq_responder_read1(&r, &ini, m1, sizeof m1) == CX_PQ_EDECRYPT, "wrong responder");
    CHECK(cx_pq_responder_read1(&r, &res, m1, sizeof m1) == 0, "r1");
    CHECK(memcmp(r.offer, offer, sizeof offer) == 0, "offer");
    CHECK(cx_pq_responder_write2(&r, (const uint8_t *)"choice!!", NULL, NULL, m2, &e) == 0, "w2");
    CHECK(cx_pq_initiator_read2(&st, m2, sizeof m2 + 1, &e, choice) == CX_PQ_EINPUT, "m2 len");
    static const size_t spots2[] = { 0, CX_PQ_M2_EKEM_L + 4, CX_PQ_M2_EKEM_H + 1000,
                                     CX_PQ_M2_SKEM_L + 9, CX_PQ_M2_SKEM_H + 4000,
                                     CX_PQ_M2_CHOICE + 2, CX_PQ_MSG2_BYTES - 1 };
    for (size_t i = 0; i < sizeof spots2 / sizeof spots2[0]; i++) {
        m2[spots2[i]] ^= 0x01;
        CHECK(cx_pq_initiator_read2(&st, m2, sizeof m2, &e, choice) == CX_PQ_EDECRYPT,
              "tampered m2 @%zu accepted", spots2[i]);
        m2[spots2[i]] ^= 0x01;
    }
    /* the state survives failed candidates */
    CHECK(cx_pq_initiator_read2(&st, m2, sizeof m2, &e, choice) == 0, "r2 after failures");
    CHECK(memcmp(choice, "choice!!", 8) == 0, "choice");
    printf("pq3 negatives: %s\n", failures ? "FAILED" : "ok");
}

/* ---- C-generated cross-check vectors for the Brevis and Eight ports ---- */

/* Flag day: a pre-offer64 (257-byte offer, 12724-byte message 1) ClientHello
 * from the Rust reference must be refused as it is and zero-padded to the
 * new 12980 bytes. Reloads vecs[]: run after the other vector checks. */
static void pre_offer64(const char *dir)
{
    char path[1024];
    snprintf(path, sizeof path, "%s/pq3_pre_offer64_hello.txt", dir);
    nvecs = 0;
    if (load_vectors(path) != 0 || !nvecs) {
        CHECK(0, "cannot load %s", path);
        return;
    }
    const struct vec *seed = get("responder_seed"), *old = get("message_1");
    CHECK(seed->n == 128 && old->n == 12724, "pre-offer64 fixture sizes");
    if (seed->n != 128 || old->n != 12724)
        return;
    cx_pq_identity r;
    cx_pq_identity_from_seed(&r, seed->v);
    static uint8_t m1[CX_PQ_MSG1_BYTES];
    cx_pq_responder st;
    CHECK(cx_pq_responder_read1(&st, &r, old->v, old->n) == CX_PQ_EINPUT, "old 12724 B refused");
    memset(m1, 0, sizeof m1);
    memcpy(m1, old->v, old->n);
    CHECK(cx_pq_responder_read1(&st, &r, m1, sizeof m1) != 0, "old hello padded to 12980 B refused");
    printf("pq3 pre-offer64 hello refused: %s\n", failures ? "FAILED" : "ok");
}

static void put(FILE *f, const char *name, const uint8_t *b, size_t n)
{
    static char hx[2 * 13000 + 1];
    hexs(hx, b, n);
    fprintf(f, "%s = %s\n", name, hx);
}

static void write_vectors(const char *outdir)
{
    char path[1024];
    snprintf(path, sizeof path, "%s/pq_vectors_c.txt", outdir);
    FILE *f = fopen(path, "w");
    CHECK(f != NULL, "create %s", path);
    if (!f)
        return;
    fprintf(f, "# pqIK3 cross-check vectors generated by the C STP core (lingua_brevis\n"
               "# stp_c tests/pq3/pq3_test.c -write), hex.\n"
               "# Every value is a pure function of the listed inputs; the C core passes\n"
               "# the Rust reference's tests/pq3_vectors.txt, the CCTV ML-KEM-768 vectors\n"
               "# and the HQC v5.1.0 xcheck file.\n"
               "# Inputs are SHAKE256(\"pq-c vector \" || label || u8 case) of the needed length.\n"
               "# [mlkem.N] keygen(d||z = seed) -> ek, dk(2400 expanded); encaps(ek, m) -> ct, ss;\n"
               "#           decaps(dk, ct) = ss; decaps(dk, ct with byte (97N+13)%%1088 ^ 1) = ss_reject.\n"
               "# [hqc.N]   keygen(seed32) -> ek; encaps(ek, m16, salt16) -> ct, ss;\n"
               "#           decaps(seed, ct) = ss; decaps with byte (97N+13)%%4433 ^ 1 = ss_reject.\n"
               "# [identity.N] seed128 -> blob, id.\n"
               "# [pq3.N]   full handshake: initiator/responder seeds, offer, choice, the random\n"
               "#           streams each side reads (order as in cx_pq3.h), message_1, message_2,\n"
               "#           handshake_hash, split keys i2r/r2i (before REKEY).\n\n");
    static uint8_t pk[CX_HQC128_PK_BYTES], sk[CX_MLKEM768_SK_BYTES],
        ct[CX_HQC128_CT_BYTES];
    uint8_t in[64], ss[32], ss2[32], rej[32];
    char label[64];
    for (int c = 0; c < 4; c++) {
        uint8_t r[96];
        int n = snprintf((char *)in, sizeof in, "pq-c vector mlkem%c", (char)c);
        shake256(r, sizeof r, in, (size_t)n);
        cx_mlkem768_keypair(pk, sk, r);
        cx_mlkem768_enc(ct, ss, pk, r + 64);
        cx_mlkem768_dec(ss2, ct, sk);
        CHECK(memcmp(ss, ss2, 32) == 0, "mlkem vec");
        size_t pos = (97u * (size_t)c + 13u) % CX_MLKEM768_CT_BYTES;
        ct[pos] ^= 1;
        cx_mlkem768_dec(rej, ct, sk);
        ct[pos] ^= 1;
        fprintf(f, "[mlkem.%d]\n", c);
        put(f, "seed_d_z", r, 64);
        put(f, "m", r + 64, 32);
        put(f, "ek", pk, CX_MLKEM768_PK_BYTES);
        put(f, "dk", sk, CX_MLKEM768_SK_BYTES);
        put(f, "ct", ct, CX_MLKEM768_CT_BYTES);
        put(f, "ss", ss, 32);
        put(f, "ss_reject", rej, 32);
        fprintf(f, "\n");
    }
    for (int c = 0; c < 4; c++) {
        uint8_t r[64];
        int n = snprintf((char *)in, sizeof in, "pq-c vector hqc%c", (char)c);
        shake256(r, sizeof r, in, (size_t)n);
        cx_hqc128_keypair(pk, r);
        cx_hqc128_enc(ct, ss, pk, r + 32, r + 48);
        cx_hqc128_dec(ss2, ct, r);
        CHECK(memcmp(ss, ss2, 32) == 0, "hqc vec");
        size_t pos = (97u * (size_t)c + 13u) % CX_HQC128_CT_BYTES;
        ct[pos] ^= 1;
        cx_hqc128_dec(rej, ct, r);
        ct[pos] ^= 1;
        fprintf(f, "[hqc.%d]\n", c);
        put(f, "seed", r, 32);
        put(f, "m", r + 32, 16);
        put(f, "salt", r + 48, 16);
        put(f, "ek", pk, CX_HQC128_PK_BYTES);
        put(f, "ct", ct, CX_HQC128_CT_BYTES);
        put(f, "ss", ss, 32);
        put(f, "ss_reject", rej, 32);
        fprintf(f, "\n");
    }
    for (int c = 0; c < 3; c++) {
        uint8_t seed[128];
        int n = snprintf((char *)in, sizeof in, "pq-c vector identity%c", (char)c);
        shake256(seed, sizeof seed, in, (size_t)n);
        cx_pq_identity_from_seed(&ini, seed);
        fprintf(f, "[identity.%d]\n", c);
        put(f, "seed", seed, 128);
        put(f, "blob", ini.pub.blob, CX_PQ_BLOB_BYTES);
        put(f, "id", ini.pub.id, 32);
        fprintf(f, "\n");
    }
    for (int c = 0; c < 3; c++) {
        uint8_t iseed[128], rseed[128], offer[CX_PQ_OFFER_BYTES], choice[8],
            irand[192], rrand[160], got[8];
        struct {
            const char *what;
            uint8_t *p;
            size_t n;
        } parts[] = { { "iseed", iseed, 128 }, { "rseed", rseed, 128 },
                      { "offer", offer, sizeof offer }, { "choice", choice, 8 },
                      { "irand", irand, sizeof irand }, { "rrand", rrand, sizeof rrand } };
        for (size_t p = 0; p < sizeof parts / sizeof parts[0]; p++) {
            int n = snprintf(label, sizeof label, "pq-c vector pq3%s%c",
                             parts[p].what, (char)c);
            shake256(parts[p].p, parts[p].n, (const uint8_t *)label, (size_t)n);
        }
        cx_pq_identity_from_seed(&ini, iseed);
        cx_pq_identity_from_seed(&res, rseed);
        struct stream is = { irand, sizeof irand }, rs = { rrand, sizeof rrand };
        cx_pq_established ie, re;
        int ok = cx_pq_initiator_write1(&ist, &ini, &res.pub, offer, stream_rng, &is, msg1) == 0 &&
                 cx_pq_responder_read1(&rst, &res, msg1, sizeof msg1) == 0 &&
                 cx_pq_responder_write2(&rst, choice, stream_rng, &rs, msg2, &re) == 0 &&
                 cx_pq_initiator_read2(&ist, msg2, sizeof msg2, &ie, got) == 0 &&
                 memcmp(&ie, &re, sizeof ie) == 0 && memcmp(got, choice, 8) == 0 &&
                 is.left == 0 && rs.left == 0;
        CHECK(ok, "pq3 vector %d", c);
        fprintf(f, "[pq3.%d]\n", c);
        put(f, "initiator_seed", iseed, 128);
        put(f, "responder_seed", rseed, 128);
        put(f, "initiator_id", ini.pub.id, 32);
        put(f, "responder_id", res.pub.id, 32);
        put(f, "offer", offer, sizeof offer);
        put(f, "choice", choice, 8);
        put(f, "initiator_random", irand, sizeof irand);
        put(f, "responder_random", rrand, sizeof rrand);
        put(f, "message_1", msg1, sizeof msg1);
        put(f, "message_2", msg2, sizeof msg2);
        put(f, "handshake_hash", ie.hash, 32);
        put(f, "split_i2r", ie.i2r, 32);
        put(f, "split_r2i", ie.r2i, 32);
        fprintf(f, "\n");
    }
    fclose(f);
    printf("wrote %s\n", path);
}

/* ---- -timing: the Rust reference's pq3_timing (src/pq3_tests.rs) ---- */

static int xs_rng(void *ctx, uint8_t *out, size_t n)
{
    uint64_t *x = ctx;
    for (size_t i = 0; i < n; i++) {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        out[i] = (uint8_t)(*x >> 24);
    }
    return 0;
}

static double now_s(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static void timing(void)
{
    static cx_pq_identity a, b, g;
    static uint8_t m1[CX_PQ_MSG1_BYTES], m2[CX_PQ_MSG2_BYTES];
    uint8_t sa[128], sb[128], offer[CX_PQ_OFFER_BYTES] = { 1 }, choice[8] = { 2 }, ch[8];
    uint64_t x = 0x1234567;
    xs_rng(&x, sa, 128);
    xs_rng(&x, sb, 128);
    cx_pq_identity_from_seed(&a, sa);
    cx_pq_identity_from_seed(&b, sb);
    enum { ROUNDS = 50 };
    double w1 = 0, r1 = 0, w2 = 0, r2 = 0, t;
    for (int i = 0; i < ROUNDS; i++) {
        static cx_pq_initiator in;
        static cx_pq_responder re;
        cx_pq_established ei, er;
        t = now_s();
        int e1 = cx_pq_initiator_write1(&in, &a, &b.pub, offer, xs_rng, &x, m1);
        w1 += now_s() - t;
        t = now_s();
        int e2 = cx_pq_responder_read1(&re, &b, m1, sizeof m1);
        r1 += now_s() - t;
        t = now_s();
        int e3 = cx_pq_responder_write2(&re, choice, xs_rng, &x, m2, &er);
        w2 += now_s() - t;
        t = now_s();
        int e4 = cx_pq_initiator_read2(&in, m2, sizeof m2, &ei, ch);
        r2 += now_s() - t;
        CHECK(!e1 && !e2 && !e3 && !e4 && memcmp(ei.hash, er.hash, 32) == 0, "timing handshake %d %d %d %d\n", e1, e2, e3, e4);
    }
    t = now_s();
    for (int i = 0; i < ROUNDS; i++) CHECK(cx_pq_identity_generate(&g, xs_rng, &x) == 0, "keygen\n");
    double kg = now_s() - t;
#define US(v) ((v) / ROUNDS * 1e6)
    printf("pq3 per handshake (us): write1 %.0f read1 %.0f write2 %.0f read2 %.0f total %.0f; identity keygen %.0f\n",
           US(w1), US(r1), US(w2), US(r2), US(w1 + r1 + w2 + r2), US(kg));
#undef US
}

int main(int argc, char **argv)
{
    const char *dir = "tests/pq3";
    const char *outdir = NULL;
    int lng = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-long") == 0)
            lng = 1;
        else if (strcmp(argv[i], "-timing") == 0) {
            timing();
            printf("%s (%d failures)\n", failures ? "FAIL" : "PASS", failures);
            return failures ? 1 : 0;
        } else if (strcmp(argv[i], "-write") == 0 && i + 1 < argc)
            outdir = argv[++i];
        else
            dir = argv[i];
    }
    mlkem_accumulated(100, "8d65b902f28edc683cebee2872962fd165a4d197c9e24ec74caa4470270df0b7");
    if (lng)
        mlkem_accumulated(10000, "f959d18d3d1180121433bf0e05f11e7908cf9d03edc150b2b07cb90bef5bc1c1");
    mlkem_bad_keys();
    hqc_xcheck(dir);
    pq3_vectors(dir);
    negatives();
    pre_offer64(dir);
    if (outdir && !failures)
        write_vectors(outdir);
    printf("%s (%d failures)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
