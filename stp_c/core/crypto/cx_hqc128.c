/*
 * cx_hqc128.c -- HQC-128 (HQC v5.1.0, "HQC-1") for pqIK3.
 *
 * A single-compilation-unit build of the vendored HQC v5.1.0 reference
 * implementation (core/vendor/hqc, public domain; see core/vendor/PROVENANCE).
 * Its global names (shake256, vect_add, gf_mul, randombytes, ...) are
 * renamed to cx_hqc_* below so they cannot clash with other code linked
 * into the app. The three cx_hqc128_* wrappers call the reference's
 * deterministic internal functions, as the Rust hqc-kem fork's
 * generate_key_deterministic / encapsulate_deterministic do; randomness
 * comes from the caller. The reference's randomized entry points are
 * compiled but never called; their randombytes always fails.
 */
#define code_decode cx_hqc_code_decode
#define code_encode cx_hqc_code_encode
#define compute_generator_poly cx_hqc_compute_generator_poly
#define encode cx_hqc_encode
#define expand_and_sum cx_hqc_expand_and_sum
#define find_peaks cx_hqc_find_peaks
#define gf_carryless_mul cx_hqc_gf_carryless_mul
#define gf_generate cx_hqc_gf_generate
#define gf_inverse cx_hqc_gf_inverse
#define gf_mul cx_hqc_gf_mul
#define gf_square cx_hqc_gf_square
#define hadamard cx_hqc_hadamard
#define hash_g cx_hqc_hash_g
#define hash_h cx_hqc_hash_h
#define hash_i cx_hqc_hash_i
#define hash_j cx_hqc_hash_j
#define hqc_c_kem_from_string cx_hqc_hqc_c_kem_from_string
#define hqc_c_kem_to_string cx_hqc_hqc_c_kem_to_string
#define hqc_dk_pke_from_string cx_hqc_hqc_dk_pke_from_string
#define hqc_ek_pke_from_string cx_hqc_hqc_ek_pke_from_string
#define hqc_kem_decaps cx_hqc_hqc_kem_decaps
#define hqc_kem_encaps cx_hqc_hqc_kem_encaps
#define hqc_kem_keygen cx_hqc_hqc_kem_keygen
#define hqc_pke_decrypt cx_hqc_hqc_pke_decrypt
#define hqc_pke_encrypt cx_hqc_hqc_pke_encrypt
#define hqc_pke_keygen cx_hqc_hqc_pke_keygen
#define memset_volatile cx_hqc_memset_volatile
#define randombytes cx_hqc_randombytes
#define reed_muller_decode cx_hqc_reed_muller_decode
#define reed_muller_encode cx_hqc_reed_muller_encode
#define reed_solomon_decode cx_hqc_reed_solomon_decode
#define reed_solomon_encode cx_hqc_reed_solomon_encode
#define sha3_256 cx_hqc_sha3_256
#define sha3_256_inc_absorb cx_hqc_sha3_256_inc_absorb
#define sha3_256_inc_finalize cx_hqc_sha3_256_inc_finalize
#define sha3_256_inc_init cx_hqc_sha3_256_inc_init
#define sha3_384 cx_hqc_sha3_384
#define sha3_384_inc_absorb cx_hqc_sha3_384_inc_absorb
#define sha3_384_inc_finalize cx_hqc_sha3_384_inc_finalize
#define sha3_384_inc_init cx_hqc_sha3_384_inc_init
#define sha3_512 cx_hqc_sha3_512
#define sha3_512_inc_absorb cx_hqc_sha3_512_inc_absorb
#define sha3_512_inc_finalize cx_hqc_sha3_512_inc_finalize
#define sha3_512_inc_init cx_hqc_sha3_512_inc_init
#define shake128 cx_hqc_shake128
#define shake128_absorb cx_hqc_shake128_absorb
#define shake128_inc_absorb cx_hqc_shake128_inc_absorb
#define shake128_inc_finalize cx_hqc_shake128_inc_finalize
#define shake128_inc_init cx_hqc_shake128_inc_init
#define shake128_inc_squeeze cx_hqc_shake128_inc_squeeze
#define shake128_squeezeblocks cx_hqc_shake128_squeezeblocks
#define shake256 cx_hqc_shake256
#define shake256_absorb cx_hqc_shake256_absorb
#define shake256_inc_absorb cx_hqc_shake256_inc_absorb
#define shake256_inc_finalize cx_hqc_shake256_inc_finalize
#define shake256_inc_init cx_hqc_shake256_inc_init
#define shake256_inc_squeeze cx_hqc_shake256_inc_squeeze
#define shake256_squeezeblocks cx_hqc_shake256_squeezeblocks
#define vect_add cx_hqc_vect_add
#define vect_compare cx_hqc_vect_compare
#define vect_generate_random_support1 cx_hqc_vect_generate_random_support1
#define vect_generate_random_support2 cx_hqc_vect_generate_random_support2
#define vect_mul cx_hqc_vect_mul
#define vect_print cx_hqc_vect_print
#define vect_sample_fixed_weight1 cx_hqc_vect_sample_fixed_weight1
#define vect_sample_fixed_weight2 cx_hqc_vect_sample_fixed_weight2
#define vect_set_random cx_hqc_vect_set_random
#define vect_truncate cx_hqc_vect_truncate
#define vect_write_support_to_vector cx_hqc_vect_write_support_to_vector
#define xof_get_bytes cx_hqc_xof_get_bytes
#define xof_init cx_hqc_xof_init
#define xof_init_dom_sep cx_hqc_xof_init_dom_sep

#include "../vendor/hqc/fips202.c"
#include "../vendor/hqc/crypto_memset.c"
#include "../vendor/hqc/symmetric.c"
#include "../vendor/hqc/gf.c"
#include "../vendor/hqc/gf2x.c"
#include "../vendor/hqc/vector.c"
#include "../vendor/hqc/parsing.c"
#include "../vendor/hqc/reed_muller.c"
#include "../vendor/hqc/reed_solomon.c"
#include "../vendor/hqc/code.c"
#include "../vendor/hqc/hqc.c"
#include "../vendor/hqc/hqc-kem.c"

#include "cx_pq3.h"

#if PUBLIC_KEY_BYTES_KEM != CX_HQC128_PK_BYTES || CIPHERTEXT_BYTES_KEM != CX_HQC128_CT_BYTES || \
    PARAM_K != 16 || SALT_BYTES != 16 || SEED_BYTES != CX_HQC128_SEED_BYTES
#error "HQC-1 parameters do not match cx_pq3.h"
#endif

int randombytes(uint8_t *out, size_t outlen)
{
    (void)out;
    (void)outlen;
    return -1;
}

void cx_hqc128_keypair(uint8_t pk[CX_HQC128_PK_BYTES],
                       const uint8_t seed[CX_HQC128_SEED_BYTES])
{
    uint8_t dk[SECRET_KEY_BYTES_KEM];
    (void)hqc_kem_keygen_internal(pk, dk, seed);
    memset_zero(dk, sizeof dk);
}

void cx_hqc128_enc(uint8_t ct[CX_HQC128_CT_BYTES],
                   uint8_t ss[CX_PQ_SHARED_BYTES],
                   const uint8_t pk[CX_HQC128_PK_BYTES],
                   const uint8_t m[16], const uint8_t salt[16])
{
    /* hqc_kem_encaps_internal reads m as uint64_t words: hand it an
     * aligned copy (all supported targets are little-endian). */
    uint64_t mbuf[PARAM_K / 8];
    memcpy(mbuf, m, PARAM_K);
    (void)hqc_kem_encaps_internal(ss, ct, pk, (const uint8_t *)mbuf, salt);
    memset_zero(mbuf, sizeof mbuf);
}

void cx_hqc128_dec(uint8_t ss[CX_PQ_SHARED_BYTES],
                   const uint8_t ct[CX_HQC128_CT_BYTES],
                   const uint8_t seed[CX_HQC128_SEED_BYTES])
{
    (void)hqc_kem_decaps_internal(ss, seed, ct);
}
