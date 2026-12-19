/*
 * cx_blake3.c -- BLAKE3 for pqIK3 (identity hashes, the Noise hash).
 *
 * A single-compilation-unit build of the vendored official BLAKE3 C
 * implementation 1.8.9 (core/vendor/blake3, CC0-1.0 / Apache-2.0; see
 * core/vendor/PROVENANCE), portable code only -- the Rust crate is built
 * with its `pure` feature too, and pqIK3 hashes are short. Its global names
 * are renamed to cx_b3_* so they cannot clash with another BLAKE3 linked
 * into the app.
 */
#define BLAKE3_NO_SSE2 1
#define BLAKE3_NO_SSE41 1
#define BLAKE3_NO_AVX2 1
#define BLAKE3_NO_AVX512 1
#define BLAKE3_USE_NEON 0
#define blake3_compress_in_place cx_b3_compress_in_place
#define blake3_compress_in_place_portable cx_b3_compress_in_place_portable
#define blake3_compress_subtree_wide cx_b3_compress_subtree_wide
#define blake3_compress_xof cx_b3_compress_xof
#define blake3_compress_xof_portable cx_b3_compress_xof_portable
#define blake3_hasher_finalize cx_b3_hasher_finalize
#define blake3_hasher_finalize_seek cx_b3_hasher_finalize_seek
#define blake3_hasher_init cx_b3_hasher_init
#define blake3_hasher_init_derive_key cx_b3_hasher_init_derive_key
#define blake3_hasher_init_derive_key_raw cx_b3_hasher_init_derive_key_raw
#define blake3_hasher_init_keyed cx_b3_hasher_init_keyed
#define blake3_hasher_reset cx_b3_hasher_reset
#define blake3_hasher_update cx_b3_hasher_update
#define blake3_hash_many cx_b3_hash_many
#define blake3_hash_many_portable cx_b3_hash_many_portable
#define blake3_simd_degree cx_b3_simd_degree
#define blake3_version cx_b3_version
#define blake3_xof_many cx_b3_xof_many

/* blake3.c: num_cvs is read only by an assert, which some libcs (macOS)
 * compile away without referencing the variable. */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
#include "../vendor/blake3/blake3.c"
#pragma GCC diagnostic pop
#include "../vendor/blake3/blake3_dispatch.c"
#include "../vendor/blake3/blake3_portable.c"

#include "cx_crypto.h"
#include "cx_pq3.h"

void cx_blake3_v(uint8_t out[CX_PQ_HASH_BYTES], const char *derive_context,
                 size_t n, const void *const *parts, const size_t *lens)
{
    blake3_hasher h;
    if (derive_context)
        blake3_hasher_init_derive_key(&h, derive_context);
    else
        blake3_hasher_init(&h);
    for (size_t i = 0; i < n; i++)
        blake3_hasher_update(&h, parts[i], lens[i]);
    blake3_hasher_finalize(&h, out, CX_PQ_HASH_BYTES);
    cx_wipe(&h, sizeof h);
}

void cx_blake3(uint8_t out[CX_PQ_HASH_BYTES], const void *in, size_t n)
{
    cx_blake3_v(out, NULL, 1, &in, &n);
}
