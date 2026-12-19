/*
 * cx_crypto.h -- cryptography for the Cursus Android browser.
 *
 * Written from scratch from RFC 7748 (X25519), RFC 8439 (ChaCha20,
 * Poly1305, AEAD), RFC 7693 (BLAKE2b) and the Cursus web protocol
 * specification sections 2.5 (base64url keys) and 3.2-3.4 (Noise IK
 * handshake of the encrypted STP profile).
 *
 * Conventions for every function here:
 *   - Sizes are in bytes. Fixed-size arguments are documented by the
 *     CX_*_BYTES constants; the caller owns every buffer.
 *   - Functions that can fail return 0 on success and -1 on failure.
 *     A failed decrypt/verify wipes any plaintext output it may have
 *     written, so unauthenticated plaintext is never published.
 *   - Unless stated otherwise, output buffers may not overlap inputs.
 *     ChaCha20 and the AEAD allow out == in exactly (in-place).
 *   - Secret-dependent operations (X25519, ChaCha20, Poly1305, BLAKE2b,
 *     comparisons, base64url decoding) run in constant time: no
 *     secret-dependent branches or table indexes.
 *   - The implementation assumes a 64-bit target whose compiler provides
 *     unsigned __int128 (clang/gcc on arm64-v8a and x86_64). Byte order
 *     is handled with explicit byte loads/stores, so it is endian-neutral.
 *
 * Thread safety: no global state except the random source, which is
 * stateless (getrandom or /dev/urandom per call).
 */
#ifndef CX_CRYPTO_H
#define CX_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------------------------------------------------------------- sizes */

#define CX_X25519_BYTES        32  /* secret, public key, shared result   */
#define CX_CHACHA20_KEY_BYTES  32
#define CX_CHACHA20_NONCE_BYTES 12
#define CX_CHACHA20_BLOCK_BYTES 64
#define CX_POLY1305_KEY_BYTES  32
#define CX_POLY1305_TAG_BYTES  16
#define CX_AEAD_KEY_BYTES      32
#define CX_AEAD_NONCE_BYTES    12
#define CX_AEAD_TAG_BYTES      16
#define CX_BLAKE2B_BYTES       64  /* max (and Cursus) digest length      */
#define CX_BLAKE2B_KEY_BYTES   64  /* max key length of keyed BLAKE2b     */
#define CX_BLAKE2B_BLOCK_BYTES 128
#define CX_HMAC_BYTES          64
#define CX_KEY_TEXT_CHARS      43  /* base64url of a 32-byte key (2.5.3)  */

/* ------------------------------------------------------- random / misc */

/* Fill buf with n cryptographically secure random bytes.
 * Uses getrandom() (Linux; Android API >= 28, or the raw syscall below
 * that) and falls back to /dev/urandom. Returns 0, or -1 if the source
 * failed; on -1 buf is wiped and MUST NOT be used (spec 3.2.1). */
int cx_random(void *buf, size_t n);

/* Overwrite n bytes with zeros in a way the compiler does not remove. */
void cx_wipe(void *buf, size_t n);

/* Constant-time comparison: returns 1 if the n bytes are equal, else 0. */
int cx_equal(const void *a, const void *b, size_t n);

/* Constant-time: returns 1 if all n bytes are zero, else 0. */
int cx_is_zero(const void *buf, size_t n);

/* ------------------------------------------------------------- X25519 */

/* out = X25519(scalar, point) per RFC 7748: the scalar is clamped (low
 * three bits cleared, bit 255 cleared, bit 254 set) and the point's high
 * bit is masked. out is the 32-byte little-endian result. Returns -1 if
 * the result is all zero (spec 3.2.1 requires rejecting it); out is then
 * still written (zeros). out may alias neither input. */
int cx_x25519(uint8_t out[CX_X25519_BYTES],
              const uint8_t scalar[CX_X25519_BYTES],
              const uint8_t point[CX_X25519_BYTES]);

/* pub = X25519(secret, 9). Never fails for a 32-byte secret. */
void cx_x25519_base(uint8_t pub[CX_X25519_BYTES],
                      const uint8_t secret[CX_X25519_BYTES]);

/* Fresh key pair from cx_random. Returns 0, or -1 on entropy failure
 * (both buffers are then wiped). */
int cx_x25519_keypair(uint8_t pub[CX_X25519_BYTES],
                      uint8_t secret[CX_X25519_BYTES]);

/* ----------------------------------------------------------- ChaCha20 */

/* One 64-byte keystream block for (key, 32-bit block counter, nonce). */
void cx_chacha20_block(uint8_t out[CX_CHACHA20_BLOCK_BYTES],
                       const uint8_t key[CX_CHACHA20_KEY_BYTES],
                       uint32_t counter,
                       const uint8_t nonce[CX_CHACHA20_NONCE_BYTES]);

/* out = in XOR keystream starting at block `counter`. out == in allowed.
 * The caller keeps len below (2^32 - counter) * 64. */
void cx_chacha20_xor(uint8_t *out, const uint8_t *in, size_t len,
                     const uint8_t key[CX_CHACHA20_KEY_BYTES],
                     uint32_t counter,
                     const uint8_t nonce[CX_CHACHA20_NONCE_BYTES]);

/* ChaCha20 implementation level in use: 0 scalar, 1 four blocks in 128-bit
 * vectors (NEON / SSE2), 2 eight blocks in AVX2 (x86_64, detected at run
 * time). force >= 0 caps it (tests); -1 only reports. All levels produce
 * identical bytes. Not thread-safe while forcing. */
int cx_chacha_level(int force);
/* 1 when the CPU and OS support AVX2 (x86_64, cpuid + xgetbv; cached). */
int cx_cpu_avx2(void);

/* ----------------------------------------------------------- Poly1305 */

typedef struct {
    uint64_t r[3], h[3], pad[2];
    uint8_t buf[16];
    size_t used;
} cx_poly1305_ctx;

void cx_poly1305_init(cx_poly1305_ctx *c,
                      const uint8_t key[CX_POLY1305_KEY_BYTES]);
void cx_poly1305_update(cx_poly1305_ctx *c, const uint8_t *m, size_t n);
/* Writes the tag and wipes the context. */
void cx_poly1305_final(cx_poly1305_ctx *c,
                       uint8_t tag[CX_POLY1305_TAG_BYTES]);
/* One-shot MAC. The key MUST be used for one message only. */
void cx_poly1305(uint8_t tag[CX_POLY1305_TAG_BYTES],
                 const uint8_t *m, size_t n,
                 const uint8_t key[CX_POLY1305_KEY_BYTES]);

/* ---------------------------------------- ChaCha20-Poly1305 AEAD (IETF) */

/* out = ciphertext (len bytes) || 16-byte tag; out must hold len + 16.
 * out may equal pt (in-place). ad may be NULL when adlen is 0. */
void cx_aead_seal(uint8_t *out,
                     const uint8_t key[CX_AEAD_KEY_BYTES],
                     const uint8_t nonce[CX_AEAD_NONCE_BYTES],
                     const uint8_t *ad, size_t adlen,
                     const uint8_t *pt, size_t len);

/* in = ciphertext || tag, inlen >= 16; out receives inlen - 16 bytes and
 * may equal in. Returns 0 when the tag verifies, else -1; nothing is
 * decrypted before the check, and a separate out buffer is wiped (an
 * in-place buffer keeps the ciphertext). Constant-time tag comparison. */
int cx_aead_open(uint8_t *out,
                    const uint8_t key[CX_AEAD_KEY_BYTES],
                    const uint8_t nonce[CX_AEAD_NONCE_BYTES],
                    const uint8_t *ad, size_t adlen,
                    const uint8_t *in, size_t inlen);

/* Cursus/Noise AEAD nonce (spec 3.3.1): 00 00 00 00 || n as LE u64. */
void cx_aead_nonce(uint8_t nonce[CX_AEAD_NONCE_BYTES], uint64_t n);

/* ------------------------------------------------------------ BLAKE2b */

typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint8_t buf[CX_BLAKE2B_BLOCK_BYTES];
    size_t used;
    size_t outlen;
} cx_blake2b_ctx;

/* outlen 1..64; key may be NULL with keylen 0, else keylen 1..64 (RFC
 * 7693 keyed mode -- NOT what Cursus HMAC uses). Returns 0 or -1 on bad
 * lengths. */
int cx_blake2b_init(cx_blake2b_ctx *c, size_t outlen,
                    const uint8_t *key, size_t keylen);
void cx_blake2b_update(cx_blake2b_ctx *c, const void *in, size_t n);
/* Writes c->outlen bytes and wipes the context. */
void cx_blake2b_final(cx_blake2b_ctx *c, uint8_t *out);
/* One-shot; same length rules as init. */
int cx_blake2b(uint8_t *out, size_t outlen,
               const uint8_t *key, size_t keylen,
               const void *in, size_t n);
/* Cursus H: unkeyed BLAKE2b-512. */
void cx_blake2b_512(uint8_t out[CX_BLAKE2B_BYTES], const void *in, size_t n);

/* ------------------------------------------------- HMAC-BLAKE2b, HKDF */

/* HMAC per spec 3.3.1 over unkeyed BLAKE2b-512 with a 128-byte block. */
typedef struct {
    cx_blake2b_ctx inner, outer;
} cx_hmac_ctx;

void cx_hmac_init(cx_hmac_ctx *c, const uint8_t *key, size_t keylen);
void cx_hmac_update(cx_hmac_ctx *c, const void *m, size_t n);
/* Writes 64 bytes and wipes the context. */
void cx_hmac_final(cx_hmac_ctx *c, uint8_t out[CX_HMAC_BYTES]);
void cx_hmac(uint8_t out[CX_HMAC_BYTES], const uint8_t *key, size_t keylen,
             const void *m, size_t n);

/* Two-output HKDF of spec 3.3.2 with a 64-byte chaining key:
 *   temp = HMAC(ck, input); out1 = HMAC(temp, 01);
 *   out2 = HMAC(temp, out1 || 02).
 * input may be NULL when inlen is 0. out1/out2 may alias ck. */
void cx_hkdf2(uint8_t out1[CX_HMAC_BYTES], uint8_t out2[CX_HMAC_BYTES],
              const uint8_t ck[CX_HMAC_BYTES],
              const uint8_t *input, size_t inlen);

/* ---------------------------------------------------- base64url (2.5.1) */

/* Encoded length of n bytes without padding. */
size_t cx_b64url_len(size_t n);
/* Writes cx_b64url_len(n) characters and a terminating NUL (out must
 * hold cx_b64url_len(n) + 1). Returns the character count. */
size_t cx_b64url_encode(char *out, const uint8_t *in, size_t n);
/* Strict decode: rejects characters outside the alphabet (incl. '='),
 * length % 4 == 1 and nonzero fill bits. Returns the decoded byte count,
 * or -1 (also when it would exceed cap). Constant time in the data. */
long cx_b64url_decode(uint8_t *out, size_t cap, const char *in, size_t len);

/* 32 bytes <-> exactly 43 characters (2.5.3). encode32 writes 43
 * characters and a NUL. decode32 is strict (length, alphabet, zero fill
 * bits) and returns 0 or -1 (key wiped); it accepts the all-zero key. */
void cx_b64url_encode32(char out[CX_KEY_TEXT_CHARS + 1],
                        const uint8_t key[CX_X25519_BYTES]);
int cx_b64url_decode32(uint8_t key[CX_X25519_BYTES],
                       const char *text, size_t len);

/* KEY field of an address (2.5.3): cx_b64url_decode32 plus the rule that
 * a key of 32 zero bytes is invalid. Returns 0 or -1. */
int cx_key_decode(uint8_t key[CX_X25519_BYTES], const char *text, size_t len);

/* ------------------------------------------------ SHA-512 (FIPS 180-4) */

typedef struct {
    uint64_t h[8];
    uint64_t len;          /* total bytes; messages < 2^64 bytes */
    uint8_t buf[128];
    size_t used;
} cx_sha512_ctx;

void cx_sha512_init(cx_sha512_ctx *c);
void cx_sha512_update(cx_sha512_ctx *c, const void *in, size_t n);
/* Writes 64 bytes and wipes the context. */
void cx_sha512_final(cx_sha512_ctx *c, uint8_t out[64]);
void cx_sha512(uint8_t out[64], const void *in, size_t n);

/* -------------------------------------------- Ed25519 (RFC 8032, 5.1) */
/* Used for the HELLO User ID / Auth Key and its proof (spec 4.8.2,
 * 4.8.4; vectors in D.15). The private key is the 32-byte seed. */

#define CX_ED25519_SEED_BYTES 32
#define CX_ED25519_PUB_BYTES  32
#define CX_ED25519_SIG_BYTES  64

/* pub = encoding of [clamp(SHA-512(seed)[0..31])]B. Constant time. */
void cx_ed25519_public(uint8_t pub[32], const uint8_t seed[32]);
/* Fresh seed from cx_random. Returns 0, or -1 with both wiped. */
int cx_ed25519_keypair(uint8_t pub[32], uint8_t seed[32]);
/* sig = R || S over msg. pub must be cx_ed25519_public(seed), or NULL
 * to compute it (slower). Constant time in seed. msg may be NULL with
 * n 0. sig may not overlap msg. */
void cx_ed25519_sign(uint8_t sig[64], const uint8_t seed[32],
                     const uint8_t pub[32], const void *msg, size_t n);
/* RFC 8032 5.1.7 cofactorless verification (S < L required, A and R
 * decoded per 5.1.3). Returns 0 if valid, else -1. */
int cx_ed25519_verify(const uint8_t sig[64], const uint8_t pub[32],
                      const void *msg, size_t n);
/* Returns 0 if pub decodes to a curve point per RFC 8032 5.1.3 (the
 * "Edpu" validity rule of spec 4.8.2; small order points pass), else -1. */
int cx_ed25519_check_public(const uint8_t pub[32]);

/* ------------------------------------------------------- XXH3_64bits */

/* XXH3_64bits(in) with no seed and the default secret (xxHash >= 0.8.0),
 * used for the 4-byte check of the key text form (spec 4.8.3): the
 * check is the low 32 bits, least significant byte first. Not secret-
 * safe and not cryptographic. */
uint64_t cx_xxh3_64(const void *in, size_t n);

/* ------------------------------------ Noise_IK_25519_ChaChaPoly_BLAKE2b */

#define CX_NOISE_MAGIC1_BYTES     6   /* f9 f0 a6 ac 1a a9 */
#define CX_NOISE_OFFER_BYTES      257 /* application offer (3.2.3)       */
#define CX_NOISE_OFFER_IDS        32  /* offer ID slots: 1 + 8*32 = 257   */
#define CX_NOISE_CHOICE_BYTES     8   /* chosen magic2, LE u64           */
#define CX_NOISE_HELLO_BYTES      359 /* encrypted ClientHello (3.4.1)   */
#define CX_NOISE_REPLY_BYTES      62  /* encrypted ServerHello (3.4.2)   */
#define CX_NOISE_HASH_BYTES       64

extern const uint8_t cx_noise_magic1[CX_NOISE_MAGIC1_BYTES];

/* Symmetric state of spec 3.3.2. */
typedef struct {
    uint8_t ck[64];
    uint8_t h[64];
    uint8_t k[32];
    uint64_t n;
} cx_noise_sym;

/* h = ck = protocol name padded to 64 bytes; MixHash(magic1);
 * MixHash(responder static public key). */
void cx_noise_sym_init(cx_noise_sym *s,
                       const uint8_t rs[CX_X25519_BYTES]);
void cx_noise_mix_hash(cx_noise_sym *s, const uint8_t *data, size_t n);
/* MixKey with a 32-byte DH result: ck = out1, k = out2[0..31], n = 0. */
void cx_noise_mix_key(cx_noise_sym *s, const uint8_t dh[CX_X25519_BYTES]);
/* out = AEAD(k, nonce(n), h, pt) || tag (len + 16 bytes); n++;
 * MixHash(out). out may equal pt. */
void cx_noise_encrypt_and_hash(cx_noise_sym *s, uint8_t *out,
                               const uint8_t *pt, size_t len);
/* Decrypts in (inlen >= 16) into out (inlen - 16). On success n++ and
 * MixHash(in) (the ciphertext, never the plaintext); returns 0. On
 * failure the state is unchanged, out is wiped, returns -1.
 * out must not overlap in (in is hashed after decryption). */
int cx_noise_decrypt_and_hash(cx_noise_sym *s, uint8_t *out,
                              const uint8_t *in, size_t inlen);

/* Noise REKEY of spec 3.3.3, in place: k = first 32 bytes of
 * AEAD(k, nonce(2^64-1), empty, 32 zero bytes). */
void cx_noise_rekey(uint8_t k[32]);

/* Result of a completed handshake (Split + REKEY, spec 3.3.3). */
typedef struct {
    uint8_t tx[32];                 /* this side's outgoing key  */
    uint8_t rx[32];                 /* this side's incoming key  */
    uint8_t hash[CX_NOISE_HASH_BYTES]; /* final h, the handshake hash */
    uint8_t remote_static[CX_X25519_BYTES]; /* authenticated peer key */
} cx_noise_keys;

/* Handshake state for one exchange. Holds secrets: call
 * cx_noise_hs_wipe when done. Plain data, may be copied (e.g. to try a
 * reply speculatively); the functions below already work on a copy where
 * the spec requires the saved state to survive a forged reply. */
typedef struct {
    cx_noise_sym sym;
    uint8_t s_sec[32], s_pub[32];   /* local static                 */
    uint8_t e_sec[32], e_pub[32];   /* local ephemeral              */
    uint8_t rs[32];                 /* remote static (known or read) */
    uint8_t re[32];                 /* remote ephemeral             */
    int role;                       /* 1 initiator, 2 responder     */
    int stage;                      /* internal progress            */
} cx_noise_hs;

void cx_noise_hs_wipe(cx_noise_hs *hs);

/* Sender prefix of spec 3.2.4 for a static public key (always even). */
uint16_t cx_noise_prefix(const uint8_t pub[CX_X25519_BYTES]);

/* Initiator: build the 359-byte ClientHello (3.4.1) for responder key
 * rs. e_sec is the 32-byte ephemeral secret to use, or NULL to draw a
 * fresh one from cx_random (production MUST pass NULL; a fixed value is
 * for test vectors only). Returns -1 on: self-connection (s_pub == rs),
 * entropy failure, or a zero DH result; hs is then wiped. The offer is
 * encrypted as given (validation is the caller's job). */
int cx_noise_ik_initiator_hello(cx_noise_hs *hs,
                             uint8_t out[CX_NOISE_HELLO_BYTES],
                             const uint8_t s_sec[32], const uint8_t s_pub[32],
                             const uint8_t rs[32], const uint8_t *e_sec,
                             const uint8_t offer[CX_NOISE_OFFER_BYTES]);

/* Initiator: process a ServerHello. Checks length, the reply header
 * (responder prefix of hs->rs, then ff ff ff ff), DH results and the
 * tag, working on a copy: on any failure returns -1 and hs is
 * untouched, so the saved pending transcript survives (3.4.2). On
 * success writes the decrypted 8-byte choice and the keys; hs is then
 * finished and wiped. The caller checks the choice against its offer. */
int cx_noise_ik_initiator_reply(cx_noise_hs *hs,
                             const uint8_t *in, size_t inlen,
                             uint8_t choice[CX_NOISE_CHOICE_BYTES],
                             cx_noise_keys *keys);

/* Responder: process a ClientHello. Checks length and magic1, decrypts
 * the initiator static key and offer. Returns -1 on any failure (hs
 * wiped, offer wiped). The caller validates the offer and chooses. */
int cx_noise_ik_responder_hello(cx_noise_hs *hs,
                             const uint8_t s_sec[32], const uint8_t s_pub[32],
                             const uint8_t *in, size_t inlen,
                             uint8_t offer[CX_NOISE_OFFER_BYTES]);

/* Responder: build the 62-byte ServerHello with the chosen magic2 and
 * finish (Split + REKEY). e_sec as for the initiator (NULL = random).
 * Returns -1 on entropy failure or zero DH (hs wiped); on success hs is
 * wiped and keys filled (remote_static = the initiator's key). */
int cx_noise_ik_responder_reply(cx_noise_hs *hs,
                             uint8_t out[CX_NOISE_REPLY_BYTES],
                             const uint8_t *e_sec,
                             const uint8_t choice[CX_NOISE_CHOICE_BYTES],
                             cx_noise_keys *keys);

#ifdef __cplusplus
}
#endif
#endif /* CX_CRYPTO_H */
