/*
 * chacha_vectors.c -- ChaCha20 / AEAD at every implementation level
 * (scalar, 4-block 128-bit, 8-block AVX2) against RFC 8439 A.2 and A.5,
 * and against block-by-block cx_chacha20_block for every length 0..2100
 * and counters near the 32-bit wrap. Exit 0 = all identical.
 * build: cc -O2 -Icore/include tools/stp_test/chacha_vectors.c build/stp-linux/libcx_stp.a
 */
#include "cx_crypto.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "rfc8439_vectors.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL " __VA_ARGS__); printf("\n"); } } while (0)

static void ref_xor(uint8_t *out, const uint8_t *in, size_t len, const uint8_t key[32], uint32_t ctr, const uint8_t nonce[12])
{
    uint8_t ks[64];
    for (size_t off = 0; off < len; off += 64, ctr++) {
        cx_chacha20_block(ks, key, ctr, nonce);
        for (size_t i = 0; i < 64 && off + i < len; i++) out[off + i] = in[off + i] ^ ks[i];
    }
}

int main(void)
{
    int top = cx_chacha_level(-1);
    static uint8_t in[2200], out[2200 + 16], ref[2200 + 16], key[32], nonce[12];
    for (int lv = 0; lv <= top; lv++) {
        int got = cx_chacha_level(lv);
        CHECK(got == lv, "level %d -> %d", lv, got);
        const uint8_t *k[3] = { a2_0_key, a2_1_key, a2_2_key }, *n[3] = { a2_0_nonce, a2_1_nonce, a2_2_nonce };
        const uint8_t *p[3] = { a2_0_pt, a2_1_pt, a2_2_pt }, *c[3] = { a2_0_ct, a2_1_ct, a2_2_ct };
        uint32_t ctr[3] = { A2_0_CTR, A2_1_CTR, A2_2_CTR };
        size_t len[3] = { A2_0_LEN, A2_1_LEN, A2_2_LEN };
        for (int v = 0; v < 3; v++) {
            cx_chacha20_xor(out, p[v], len[v], k[v], ctr[v], n[v]);
            CHECK(memcmp(out, c[v], len[v]) == 0, "level %d RFC 8439 A.2 #%d", lv, v + 1);
            memcpy(out, p[v], len[v]);                          /* in place */
            cx_chacha20_xor(out, out, len[v], k[v], ctr[v], n[v]);
            CHECK(memcmp(out, c[v], len[v]) == 0, "level %d RFC 8439 A.2 #%d in place", lv, v + 1);
        }
        cx_aead_seal(out, a5_key, a5_nonce, a5_ad, A5_ADLEN, a5_pt, A5_LEN);
        CHECK(memcmp(out, a5_ct, A5_LEN) == 0 && memcmp(out + A5_LEN, a5_tag, 16) == 0, "level %d RFC 8439 A.5 seal", lv);
        CHECK(cx_aead_open(ref, a5_key, a5_nonce, a5_ad, A5_ADLEN, out, A5_LEN + 16) == 0 &&
              memcmp(ref, a5_pt, A5_LEN) == 0, "level %d RFC 8439 A.5 open", lv);
        srand(7);
        uint32_t ctrs[4] = { 0, 1, 0xfffffff0u, 0xfffffffeu };
        for (size_t l = 0; l <= 2100; l++)
            for (int ci = 0; ci < 4; ci++) {
                for (size_t i = 0; i < l; i++) in[i] = (uint8_t)rand();
                for (int i = 0; i < 32; i++) key[i] = (uint8_t)rand();
                for (int i = 0; i < 12; i++) nonce[i] = (uint8_t)rand();
                memset(out, 0xa5, sizeof out); memset(ref, 0xa5, sizeof ref);
                cx_chacha20_xor(out, in, l, key, ctrs[ci], nonce);
                ref_xor(ref, in, l, key, ctrs[ci], nonce);
                if (memcmp(out, ref, sizeof out) != 0) { CHECK(0, "level %d len %zu ctr %08x", lv, l, ctrs[ci]); break; }
            }
        printf("%-4s chacha level %d: RFC 8439 A.2 #1-3, A.5 AEAD, lengths 0..2100 x 4 counters\n", fails ? "FAIL" : "ok", lv);
    }
    printf("%s (top level %d)\n", fails ? "FAILED" : "ALL OK", top);
    return fails != 0;
}
