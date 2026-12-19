/*
 * cx_mlkem768.c -- ML-KEM-768 (FIPS 203) for pqIK3.
 *
 * A single-compilation-unit build of the vendored mlkem-native v1.1.0
 * portable C code (core/vendor/mlkem-native, see core/vendor/PROVENANCE).
 * Every mlkem-native function is static here, so nothing clashes with
 * other code linked into the app; the four cx_mlkem768_* wrappers are the
 * only exported symbols. Randomness is always supplied by the caller
 * (the deterministic FIPS 203 internal algorithms), as in the Rust
 * `ml-kem` crate's from_seed / encapsulate_deterministic.
 */
#define MLK_CONFIG_FILE "../mlkem_native_config.h"
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX cx_mlk
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_NO_SUPERCOP
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

/* With NO_RANDOMIZED_API the randomized prototypes stay declared static
 * (the warning is reported at the end of the unit, so no pop). */
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
#include "../vendor/mlkem-native/mlkem_native.c"

#include "cx_pq3.h"

int cx_mlkem768_keypair(uint8_t pk[CX_MLKEM768_PK_BYTES],
                        uint8_t sk[CX_MLKEM768_SK_BYTES],
                        const uint8_t coins[CX_MLKEM768_SEED_BYTES])
{
    return cx_mlk_keypair_derand(pk, sk, coins) == 0 ? 0 : -1;
}

int cx_mlkem768_check_pk(const uint8_t pk[CX_MLKEM768_PK_BYTES])
{
    return cx_mlk_check_pk(pk) == 0 ? 0 : -1;
}

int cx_mlkem768_enc(uint8_t ct[CX_MLKEM768_CT_BYTES],
                    uint8_t ss[CX_PQ_SHARED_BYTES],
                    const uint8_t pk[CX_MLKEM768_PK_BYTES],
                    const uint8_t m[32])
{
    return cx_mlk_enc_derand(ct, ss, pk, m) == 0 ? 0 : -1;
}

int cx_mlkem768_dec(uint8_t ss[CX_PQ_SHARED_BYTES],
                    const uint8_t ct[CX_MLKEM768_CT_BYTES],
                    const uint8_t sk[CX_MLKEM768_SK_BYTES])
{
    return cx_mlk_dec(ss, ct, sk) == 0 ? 0 : -1;
}
