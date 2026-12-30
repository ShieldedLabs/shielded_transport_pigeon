/*
 * test_upstream.c -- C port of the WHV3K002 upstream checks of the Rust STP
 * wirehair3 tests (catid/wirehair e771fd92):
 *   tests/wirehair3_vectors.rs: upstream_golden_boundaries,
 *     upstream_byte_exact_packets, upstream_decode_witnesses,
 *     upstream_bad_seed_witnesses;
 *   src/wirehair3/pq_test.rs: pq_matches_patched_upstream (pq_vectors.txt);
 *   src/wirehair3/adv.rs: adversarial_push_results_match_upstream
 *     (adversarial.txt, with the scenario id lists the Rust adv_gen writes).
 * Usage: test_upstream <stp_rust/tests/data/wirehair3> [<adv ids dir>]
 */
#define _POSIX_C_SOURCE 200809L
#include "wh3_codec.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fprintf(stderr, "FAIL: " __VA_ARGS__); fputc('\n', stderr); fails++; } } while (0)

static size_t unhex(const char *s, uint8_t *out)
{
    size_t n = strlen(s) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(s + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
    return n;
}

static uint64_t splitmix(uint64_t *s)
{
    *s += 0x9E3779B97F4A7C15ull;
    uint64_t z = *s;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

static void fill_pattern(uint8_t *m, size_t len, uint64_t seed)
{
    uint64_t s = seed ^ 0x9E3779B97F4A7C15ull;
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t v = splitmix(&s);
        for (int b = 0; b < 8; b++) m[i + b] = (uint8_t)(v >> (8 * b));
    }
    for (; i < len; i++) m[i] = (uint8_t)(((uint64_t)i * 73 + seed) & 0xFF);
}

static uint64_t digest64(const uint8_t *d, size_t n)
{
    uint64_t h = 0x243F6A8885A308D3ull ^ (uint64_t)n;
    for (size_t i = 0; i < n; i++) {
        h ^= d[i];
        h = (h ^ (h >> 30)) * 0xBF58476D1CE4E5B9ull;
    }
    return h ^ (h >> 31);
}

static void xs_msg(uint64_t msgseed, uint8_t *out, size_t len)
{
    uint64_t st = msgseed | 1;
    for (size_t i = 0; i < len; i++) {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        out[i] = (uint8_t)st;
    }
}

static uint64_t fnv(const uint8_t *b, size_t n)
{
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 1099511628211ull;
    return h;
}

static const struct { uint32_t k, seed; uint64_t want; } BOUNDARIES[] = {
    { 2, 0x20261214, 0xb60fb29fa9976c31ull }, { 16, 0x20261206, 0x8a2c75da3985f271ull },
    { 48, 0x20261226, 0x35dcbede87dbb424ull }, { 49, 0x20261227, 0xf530692b371ad456ull },
    { 63, 0x20261229, 0x20a7bbe63aa34a52ull }, { 64, 0x20261256, 0xf47992b1a0d7865eull },
    { 128, 0x20261296, 0xae50bbedd1d84f66ull }, { 129, 0x20261297, 0xa2f8c8fceea8345aull },
    { 256, 0x20261316, 0x5ecc85e989720dd3ull }, { 512, 0x20261016, 0xa7811bbe43752978ull },
    { 513, 0x20261017, 0x794bb15dd226a22aull }, { 1024, 0x20261616, 0x58b0762b57189da7ull },
    { 1025, 0x20261617, 0x5364c21425ceb0c5ull }, { 2048, 0x20261a16, 0x3954ec0948487fe2ull },
    { 4096, 0x20260216, 0x9e51d01e44beb50bull }, { 4097, 0x20260217, 0x7e9a6a3d00f0eb0bull },
    { 16384, 0x20265216, 0xd600d3e0ca0fac91ull }, { 16385, 0x20265217, 0x746db449f94a31ceull },
    { 58368, 0x2026f616, 0xbefab6791cfd95bdull }, { 58369, 0x2026f617, 0x07b6ab54a9346edbull },
    { 60000, 0x2026f876, 0xdc80b2123c5e0fc7ull },
};

static const struct { uint32_t k, s; uint64_t mb; const char *desc; uint32_t id[3]; const char *rep[3]; } BYTE_EXACT[] = {
    { 63, 64, 4032, "57485633010000003230304b33564857c00f0000000000004000000000000000", { 63, 64, 162 },
      { "8764431ee6a61c36f35968ffb1b29e5a71b6161ec314651b737b5e09bce2da1dfa8391c70a548af9ab214ab3e3b74a35901b5025f8750405bbd0f20f30ee6ff7",
        "2481451f18795963c402568a98d0aa0f7f33f728adce70fafc070e94eb065bc938c55f5d05f0c73fb8fca5c2f1fd57edac32d847bb27035376224267082d1602",
        "bccc212569313c069026547cee42fa3da4f7eae1ef4c58e3e07ce3c2704c7daa61911f46c9668913da7754e22d7e3edee70a7d6d54dbf113a823637467fa44fb" } },
    { 64, 64, 4093, "57485633010000003230304b33564857fd0f0000000000004000000000000000", { 64, 65, 163 },
      { "741548b2c5810cae664249d7879713e7188df33e2d1709a1e1f1a99a22064cb751769bcd64048c248d9b5a1afb291092d42cda6b62a391943b20ad9953d968e6",
        "b268bace28fa9652ed33635de29ca1b0302913eb2ba57103597a308998227d005b715682739a63724e4839fc14cf09d89d1c0cc55ac712bc1938d0aa5ffcd3d4",
        "21dca9e5820c47ddce9155497f12be5bb9e6be975a653fbca5ca33474e766697f50530b3b3f05b08ecc5147c8a04c3863d94645549d4c91df3c83ac8f7406c8e" } },
};

static const uint32_t W63[] = { 64, 66, 67, 68, 69, 73, 75, 81, 82, 84, 85, 87, 89, 90, 93, 95, 96, 97, 101, 109, 111, 116, 119, 120, 122, 124, 125, 127, 133, 140, 141, 142, 144, 147, 148, 149, 152, 153, 155, 158, 159, 161, 164, 166, 169, 170, 171, 172, 173, 176, 178, 180, 181, 182, 184, 185, 187, 188, 190, 191, 195, 196, 199, 201 };
static const uint32_t W4[] = { 16141, 26352, 14771, 4, 27882, 5 };
static const uint32_t W16[] = { 2630, 5230, 8539, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 20507, 29 };
static const uint32_t W64[] = { 22441, 86503, 46763, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 97411, 125 };
/* (K, seed, run start, run length) or (K, seed, list) */
static const struct { uint32_t k, seed, a, n; const uint32_t *list; } WITNESSES[] = {
    { 3, 33u, 60721, 4, NULL },
    { 4, 28u, 126926, 5, NULL },
    { 16, 7u, 718631, 17, NULL },
    { 64, 89u, 506952, 65, NULL },
    { 256, 19u, 2716636, 257, NULL },
    { 63, 1, 0, sizeof W63 / 4, W63 },
    { 4, 0, 0, sizeof W4 / 4, W4 },
    { 16, 0, 0, sizeof W16 / 4, W16 },
    { 64, 0, 0, sizeof W64 / 4, W64 },
};

static const struct { uint32_t k, bad, retry; } BAD_SEEDS[] = { { 16, 1241082, 1241083 }, { 64, 966109, 966110 } };

static void boundaries(void)
{
    for (size_t t = 0; t < sizeof BOUNDARIES / sizeof *BOUNDARIES; t++) {
        uint32_t k = BOUNDARIES[t].k;
        size_t len = (size_t)k * 64;
        uint8_t *msg = malloc(len), reps[256];
        fill_pattern(msg, len, 0xF00D0000ull ^ k);
        wh3c_desc d;
        wh3c_encoder *e = NULL;
        CHECK(!wh3c_desc_new(len, 64, BOUNDARIES[t].seed, &d) && !wh3c_encoder_new(&d, msg, len, &e), "boundary K=%u setup", k);
        if (e) {
            uint32_t ids[4] = { k, k + 1, k + 17, UINT32_MAX };
            for (int r = 0; r < 4; r++) {
                size_t n;
                wh3c_encoder_emit_repair_into(e, ids[r], reps + r * 64, 64, &n);
            }
            CHECK(digest64(reps, 256) == BOUNDARIES[t].want, "boundary K=%u digest", k);
            wh3c_encoder_free(e);
        }
        free(msg);
    }
}

static void byte_exact(void)
{
    for (size_t t = 0; t < sizeof BYTE_EXACT / sizeof *BYTE_EXACT; t++) {
        uint32_t k = BYTE_EXACT[t].k, s = BYTE_EXACT[t].s;
        uint64_t mb = BYTE_EXACT[t].mb;
        uint8_t *msg = malloc(mb), ser[32], want[32], buf[64], wr[64];
        for (uint64_t j = 0; j < mb; j++) msg[j] = (uint8_t)((j * 131 + (uint64_t)k * 17 + s) & 0xFF);
        wh3c_desc d;
        wh3c_desc_new(mb, s, 0, &d);
        wh3c_desc_serialize(&d, ser);
        unhex(BYTE_EXACT[t].desc, want);
        CHECK(!memcmp(ser, want, 32), "byte_exact K=%u descriptor", k);
        wh3c_encoder *e;
        if (wh3c_encoder_new(&d, msg, mb, &e)) {
            CHECK(0, "byte_exact K=%u encoder", k);
        } else {
            for (int r = 0; r < 3; r++) {
                size_t n;
                wh3c_encoder_emit_repair_into(e, BYTE_EXACT[t].id[r], buf, sizeof buf, &n);
                size_t wn = unhex(BYTE_EXACT[t].rep[r], wr);
                CHECK(n == wn && !memcmp(buf, wr, n), "byte_exact K=%u repair %u", k, BYTE_EXACT[t].id[r]);
            }
            wh3c_encoder_free(e);
        }
        free(msg);
    }
}

static void witnesses(void)
{
    for (size_t t = 0; t < sizeof WITNESSES / sizeof *WITNESSES; t++) {
        uint32_t k = WITNESSES[t].k, seed = WITNESSES[t].seed, n = WITNESSES[t].n;
        size_t len = (size_t)k * 64;
        uint8_t *msg = malloc(len), *out = malloc(len), buf[64];
        xs_msg((uint64_t)k * 1000003 + 64 * 7 + seed, msg, len);
        wh3c_desc d;
        wh3c_encoder *e = NULL;
        wh3c_decoder *dd = NULL;
        wh3c_desc_new(len, 64, seed, &d);
        if (wh3c_encoder_new(&d, msg, len, &e) || wh3c_decoder_new(&d, 64, &dd)) {
            CHECK(0, "witness K=%u seed=%u setup", k, seed);
        } else {
            int ok = 1;
            for (uint32_t i = 0; i < n && ok; i++) {
                uint32_t id = WITNESSES[t].list ? WITNESSES[t].list[i] : WITNESSES[t].a + i;
                size_t bn;
                wh3c_status st;
                wh3c_encoder_emit_packet_into(e, id, buf, 64, &bn);
                wh3c_err er = wh3c_decoder_push_packet(dd, id, buf, bn, &st);
                wh3c_status want = i + 1 == n ? WH3C_DECODED : WH3C_NEED_MORE;
                if (er || st != want) {
                    CHECK(0, "witness K=%u seed=%u push %u: err %d status %d", k, seed, i, (int)er, (int)st);
                    ok = 0;
                }
            }
            if (ok) CHECK(!wh3c_decoder_recover_into(dd, out, len) && !memcmp(out, msg, len), "witness K=%u seed=%u recover", k, seed);
        }
        wh3c_decoder_free(dd);
        wh3c_encoder_free(e);
        free(msg);
        free(out);
    }
}

static void bad_seeds(void)
{
    for (size_t t = 0; t < sizeof BAD_SEEDS / sizeof *BAD_SEEDS; t++) {
        uint32_t k = BAD_SEEDS[t].k;
        size_t len = (size_t)k * 64;
        uint8_t *msg = malloc(len);
        memset(msg, 0x5A, len);
        wh3c_desc d;
        wh3c_encoder *e = NULL;
        wh3c_desc_new(len, 64, BAD_SEEDS[t].bad, &d);
        CHECK(wh3c_encoder_new(&d, msg, len, &e) == WH3C_E_BAD_SEED, "bad seed K=%u seed %u", k, BAD_SEEDS[t].bad);
        wh3c_encoder_free(e);
        e = NULL;
        wh3c_desc_new(len, 64, BAD_SEEDS[t].retry, &d);
        CHECK(wh3c_encoder_new(&d, msg, len, &e) == WH3C_OK, "retry seed K=%u seed %u", k, BAD_SEEDS[t].retry);
        wh3c_encoder_free(e);
        free(msg);
    }
}

/* pq_vectors.txt: K S len id fnv-hex */
static int pq_vectors(const char *dir)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/pq_vectors.txt", dir);
    FILE *f = fopen(path, "r");
    if (!f) {
        perror(path);
        fails++;
        return 0;
    }
    char line[256];
    int checked = 0;
    uint32_t ck = 0, cs = 0;
    size_t clen = 0;
    uint8_t *msg = NULL, *buf = NULL;
    wh3c_encoder *e = NULL;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        uint32_t k, s, id;
        size_t len;
        uint64_t want;
        if (sscanf(line, "%u %u %zu %u %" SCNx64, &k, &s, &len, &id, &want) != 5) continue;
        if (!e || k != ck || s != cs || len != clen) {
            wh3c_encoder_free(e);
            e = NULL;
            free(msg);
            free(buf);
            msg = malloc(len);
            buf = malloc(s);
            ck = k, cs = s, clen = len;
            xs_msg((uint64_t)k * 1000003 + (uint64_t)s * 7 + WH3C_PQ_SEED, msg, len);
            wh3c_desc d;
            if (wh3c_desc_new_pq(len, s, &d) || d.block_count != k || d.seed != WH3C_PQ_SEED || wh3c_encoder_new(&d, msg, len, &e)) {
                CHECK(0, "pq K=%u S=%u len=%zu setup", k, s, len);
                e = NULL;
                continue;
            }
        }
        if (!e) continue;
        size_t n;
        wh3c_encoder_emit_packet_into(e, id, buf, s, &n);
        CHECK(fnv(buf, n) == want, "pq K=%u S=%u len=%zu id=%u", k, s, len, id);
        checked++;
    }
    wh3c_encoder_free(e);
    free(msg);
    free(buf);
    fclose(f);
    CHECK(checked >= 80, "pq vectors: only %d", checked);
    return checked;
}

static int code_of(wh3c_err e, wh3c_status st)
{
    switch (e) {
    case WH3C_OK: return st == WH3C_DECODED ? 0 : 1;
    case WH3C_E_INVALID_INPUT: return 2;
    case WH3C_E_INVALID_SIZE: return 3;
    case WH3C_E_BUFFER_TOO_SMALL: return 7;
    case WH3C_E_POOL_FULL: return 9;
    case WH3C_E_DUPLICATE_CONFLICT: return 10;
    case WH3C_E_BAD_SEED: return 11;
    case WH3C_E_NOT_READY: return 12;
    default: return 99;
    }
}

/* adversarial.txt: K extra name code*count ...; ids from k{K}_s64_seed7_len{len}_x{extra}_{name}.ids */
static int adversarial(const char *dir, const char *idsdir)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/adversarial.txt", dir);
    FILE *f = fopen(path, "r");
    if (!f) {
        perror(path);
        fails++;
        return 0;
    }
    static char line[1 << 16];
    int checked = 0;
    uint32_t ck = 0, cx = UINT32_MAX;
    uint8_t *msg = NULL;
    wh3c_desc d;
    wh3c_encoder *e = NULL;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        char *sv;
        uint32_t k = (uint32_t)strtoul(strtok_r(line, " \n", &sv), NULL, 10);
        uint32_t extra = (uint32_t)strtoul(strtok_r(NULL, " \n", &sv), NULL, 10);
        char *name = strtok_r(NULL, " \n", &sv);
        uint64_t len = (uint64_t)k * 64 - 5;
        if (!e || k != ck || extra != cx) {
            wh3c_encoder_free(e);
            free(msg);
            e = NULL;
            msg = malloc(len);
            ck = k, cx = extra;
            xs_msg((uint64_t)k * 1000003 + 64 * 7 + 7, msg, len);
            if (wh3c_desc_new(len, 64, 7, &d) || wh3c_encoder_new(&d, msg, len, &e)) {
                CHECK(0, "adv K=%u setup", k);
                e = NULL;
                continue;
            }
        }
        if (!e) continue;
        int *want = NULL;
        size_t nw = 0;
        for (char *t; (t = strtok_r(NULL, " \n", &sv));) {
            int c = atoi(t);
            size_t cnt = strtoul(strchr(t, '*') + 1, NULL, 10);
            want = realloc(want, (nw + cnt) * sizeof *want);
            for (size_t i = 0; i < cnt; i++) want[nw++] = c;
        }
        snprintf(path, sizeof path, "%s/k%u_s64_seed7_len%" PRIu64 "_x%u_%s.ids", idsdir, k, len, extra, name);
        FILE *fi = fopen(path, "r");
        if (!fi) {
            perror(path);
            fails++;
            free(want);
            continue;
        }
        uint32_t *ids = NULL;
        size_t ni = 0;
        unsigned long v;
        while (fscanf(fi, "%lu", &v) == 1) {
            ids = realloc(ids, (ni + 1) * sizeof *ids);
            ids[ni++] = (uint32_t)v;
        }
        fclose(fi);
        CHECK(ni == nw, "adv K=%u x%u %s: %zu ids, %zu results", k, extra, name, ni, nw);
        wh3c_decoder *dd;
        uint8_t buf[64];
        wh3c_decoder_new(&d, extra, &dd);
        for (size_t i = 0; i < ni && ni == nw; i++) {
            size_t n;
            wh3c_status st = WH3C_NEED_MORE;
            wh3c_encoder_emit_packet_into(e, ids[i], buf, 64, &n);
            wh3c_err er = wh3c_decoder_push_packet(dd, ids[i], buf, n, &st);
            int got = code_of(er, st);
            if (got != want[i]) {
                CHECK(0, "adv K=%u x%u %s push #%zu (id %u): %d, upstream %d", k, extra, name, i, ids[i], got, want[i]);
                break;
            }
        }
        wh3c_decoder_free(dd);
        free(ids);
        free(want);
        checked++;
    }
    wh3c_encoder_free(e);
    free(msg);
    fclose(f);
    CHECK(checked >= 60, "adversarial: only %d", checked);
    return checked;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <wirehair3 data dir> [<adv ids dir>]\n", argv[0]);
        return 2;
    }
    boundaries();
    printf("boundaries: %d fail so far\n", fails);
    byte_exact();
    witnesses();
    bad_seeds();
    printf("byte_exact/witnesses/bad_seeds: %d fail so far\n", fails);
    int pq = pq_vectors(argv[1]);
    printf("pq vectors: %d checked, %d fail so far\n", pq, fails);
    if (argc > 2) {
        int adv = adversarial(argv[1], argv[2]);
        printf("adversarial: %d scenarios, %d fail so far\n", adv, fails);
    } else {
        printf("adversarial: skipped (no ids dir)\n");
    }
    printf("%s\n", fails ? "FAIL" : "ok");
    return fails ? 1 : 0;
}
