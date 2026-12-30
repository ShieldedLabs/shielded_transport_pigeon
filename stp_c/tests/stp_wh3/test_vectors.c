/*
 * test_vectors.c -- C port of Rust STP tests/wirehair3_vectors.rs: the
 * Wirehair V3 golden vectors of the C++ reference (catid/wirehair e771fd92,
 * WHV3K002; ../stp_rust/tests/data/wirehair3/golden) and randomized round trips.
 * Usage: test_vectors <golden dir>
 */
#define _POSIX_C_SOURCE 200809L
#include "wh3_codec.h"

#include <dirent.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t fnv1a64(const uint8_t *b, size_t n)
{
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) {
        h ^= b[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

static void message(uint64_t seed, size_t len, uint8_t *out)
{
    uint64_t st = seed | 1;
    for (size_t i = 0; i < len; i++) {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        out[i] = (uint8_t)st;
    }
}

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

typedef struct { uint32_t id; size_t n; int is_fnv; uint64_t h; uint8_t *bytes; } pkt;
typedef struct { char name[64]; size_t used; uint32_t *ids; size_t nids; } dec;

static int fails;

static int check_file(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    static char line[1 << 20];
    uint32_t K = 0, S = 0, seed = 0, final_bytes = 0;
    uint64_t len = 0, msgseed = 0;
    uint8_t descb[64];
    size_t descn = 0;
    pkt *pk = NULL;
    size_t npk = 0;
    dec *dc = NULL;
    size_t ndc = 0;
    while (fgets(line, sizeof line, f)) {
        char *tok = strtok(line, " \n");
        if (!tok) continue;
        if (!strcmp(tok, "K")) K = (uint32_t)strtoul(strtok(NULL, " \n"), NULL, 10);
        else if (!strcmp(tok, "S")) S = (uint32_t)strtoul(strtok(NULL, " \n"), NULL, 10);
        else if (!strcmp(tok, "seed")) seed = (uint32_t)strtoul(strtok(NULL, " \n"), NULL, 10);
        else if (!strcmp(tok, "len")) len = strtoull(strtok(NULL, " \n"), NULL, 10);
        else if (!strcmp(tok, "msg_xorshift")) msgseed = strtoull(strtok(NULL, " \n"), NULL, 10);
        else if (!strcmp(tok, "desc")) descn = unhex(strtok(NULL, " \n"), descb);
        else if (!strcmp(tok, "req")) {
            char *kv;
            while ((kv = strtok(NULL, " \n")))
                if (!strncmp(kv, "final_block_bytes=", 18)) final_bytes = (uint32_t)strtoul(kv + 18, NULL, 10);
        } else if (!strcmp(tok, "pkt")) {
            pk = realloc(pk, (npk + 1) * sizeof *pk);
            pkt *p = &pk[npk++];
            p->id = (uint32_t)strtoul(strtok(NULL, " \n"), NULL, 10);
            p->n = strtoul(strtok(NULL, " \n"), NULL, 10);
            char *pl = strtok(NULL, " \n");
            p->bytes = NULL;
            if (!strncmp(pl, "fnv:", 4)) {
                p->is_fnv = 1;
                p->h = strtoull(pl + 4, NULL, 16);
            } else {
                p->is_fnv = 0;
                p->bytes = malloc(strlen(pl) / 2 + 1);
                unhex(pl, p->bytes);
            }
        } else if (!strcmp(tok, "decode")) {
            dc = realloc(dc, (ndc + 1) * sizeof *dc);
            dec *d = &dc[ndc++];
            snprintf(d->name, sizeof d->name, "%s", strtok(NULL, " \n"));
            d->used = strtoul(strtok(NULL, " \n") + 5, NULL, 10);
            char *ids = strtok(NULL, " \n") + 4;
            d->ids = NULL;
            d->nids = 0;
            for (char *x = strtok(ids, ","); x; x = strtok(NULL, ",")) {
                d->ids = realloc(d->ids, (d->nids + 1) * sizeof(uint32_t));
                d->ids[d->nids++] = (uint32_t)strtoul(x, NULL, 10);
            }
        }
    }
    fclose(f);
    int rc = 1;
    const char *why = NULL;
    char whyb[256];
    if (S % 64 != 0 || K > 60000) {
        rc = 0;
        goto done;
    }
    wh3c_desc desc, d2;
    if (wh3c_desc_new(len, S, seed, &desc)) {
        why = "descriptor";
        goto done;
    }
    uint8_t ser[32];
    wh3c_desc_serialize(&desc, ser);
    if (descn != 32 || memcmp(ser, descb, 32)) {
        why = "descriptor bytes differ";
        goto done;
    }
    if (wh3c_desc_validate(descb, descn, &d2) || memcmp(&d2, &desc, sizeof desc)) {
        why = "descriptor parse differs";
        goto done;
    }
    if (desc.block_count != K || desc.final_block_bytes != final_bytes) {
        why = "K/final mismatch";
        goto done;
    }
    uint8_t *msg = malloc(len), *buf = malloc(S), *out = malloc(len);
    message(msgseed, len, msg);
    wh3c_encoder *enc;
    if (wh3c_encoder_new(&desc, msg, len, &enc)) {
        why = "encoder";
        goto done;
    }
    for (size_t i = 0; i < npk && !why; i++) {
        size_t n;
        if (wh3c_encoder_emit_packet_into(enc, pk[i].id, buf, S, &n)) {
            why = "emit";
            break;
        }
        int ok = n == pk[i].n && (pk[i].is_fnv ? fnv1a64(buf, n) == pk[i].h : !memcmp(buf, pk[i].bytes, n));
        if (!ok) {
            snprintf(whyb, sizeof whyb, "pkt %u bytes differ", pk[i].id);
            why = whyb;
        }
    }
    for (size_t t = 0; t < ndc && !why; t++) {
        wh3c_decoder *dd;
        wh3c_decoder_new(&desc, 0, &dd);
        size_t got = 0;
        for (size_t i = 0; i < dc[t].nids; i++) {
            size_t n;
            wh3c_encoder_emit_packet_into(enc, dc[t].ids[i], buf, S, &n);
            wh3c_status st;
            wh3c_err e = wh3c_decoder_push_packet(dd, dc[t].ids[i], buf, n, &st);
            if (e) {
                snprintf(whyb, sizeof whyb, "%s: push %u: %s", dc[t].name, dc[t].ids[i], wh3c_err_name(e));
                why = whyb;
                break;
            }
            if (st == WH3C_DECODED) {
                got = i + 1;
                break;
            }
        }
        if (!why && got != dc[t].used) {
            snprintf(whyb, sizeof whyb, "%s: decoded after %zu, reference %zu", dc[t].name, got, dc[t].used);
            why = whyb;
        }
        if (!why && (wh3c_decoder_recover_into(dd, out, len) || memcmp(out, msg, len))) {
            snprintf(whyb, sizeof whyb, "%s: recovered message differs", dc[t].name);
            why = whyb;
        }
        wh3c_decoder_free(dd);
    }
    wh3c_encoder_free(enc);
    free(msg);
    free(buf);
    free(out);
done:
    if (why) {
        fprintf(stderr, "FAIL %s: %s\n", path, why);
        fails++;
        rc = -1;
    }
    for (size_t i = 0; i < npk; i++) free(pk[i].bytes);
    free(pk);
    for (size_t i = 0; i < ndc; i++) free(dc[i].ids);
    free(dc);
    return rc;
}

static uint64_t rng_state = 0x9E3779B97F4A7C15ull;
static uint64_t rnext(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}
static uint64_t below(uint64_t n) { return rnext() % n; }

static int cmpstr(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : "golden";
    DIR *dp = opendir(dir);
    if (!dp) {
        perror(dir);
        return 1;
    }
    char *names[4096];
    size_t nn = 0;
    struct dirent *de;
    while ((de = readdir(dp)) && nn < 4096) {
        size_t l = strlen(de->d_name);
        if (l > 4 && !strcmp(de->d_name + l - 4, ".txt")) names[nn++] = strdup(de->d_name);
    }
    closedir(dp);
    qsort(names, nn, sizeof *names, cmpstr);
    int pass = 0, skip = 0;
    for (size_t i = 0; i < nn; i++) {
        char p[4096];
        snprintf(p, sizeof p, "%s/%s", dir, names[i]);
        int r = check_file(p);
        pass += r == 1;
        skip += r == 0;
        free(names[i]);
    }
    printf("golden: %d pass, %d skip, %d fail\n", pass, skip, fails);

    /* random_round_trips */
    int rt_fail = 0;
    for (int c = 0; c < 60; c++) {
        uint64_t k;
        switch (c % 4) {
        case 0: k = 2 + below(15); break;
        case 1: k = 17 + below(240); break;
        case 2: k = 257 + below(1800); break;
        default: k = 2 + below(64); break;
        }
        uint32_t s = 64 * (uint32_t)(1 + below(6));
        uint64_t len = (k - 1) * s + 1 + below(s);
        uint32_t seed = (uint32_t)rnext();
        wh3c_desc desc;
        if (wh3c_desc_new(len, s, seed, &desc) || desc.block_count != k) {
            fprintf(stderr, "case %d: descriptor\n", c);
            rt_fail++;
            continue;
        }
        uint8_t *msg = malloc(len), *buf = malloc(s), *out = malloc(len);
        for (uint64_t i = 0; i < len; i++) msg[i] = (uint8_t)rnext();
        wh3c_encoder *enc;
        wh3c_encoder_new(&desc, msg, len, &enc);
        uint64_t loss = below(60);
        wh3c_decoder *dd;
        wh3c_decoder_new(&desc, 64, &dd);
        uint32_t id = 0;
        size_t pushed = 0;
        int ok = 0;
        for (;;) {
            int lose = id < k && below(100) < loss;
            if (!lose) {
                size_t n;
                wh3c_encoder_emit_packet_into(enc, id, buf, s, &n);
                pushed++;
                wh3c_status st;
                if (wh3c_decoder_push_packet(dd, id, buf, n, &st) == WH3C_OK && st == WH3C_DECODED) {
                    ok = 1;
                    break;
                }
            }
            id++;
            if (pushed >= k + 40) break;
        }
        if (!ok || wh3c_decoder_recover_into(dd, out, len) || memcmp(out, msg, len)) {
            fprintf(stderr, "case %d: K=%" PRIu64 " S=%u %s\n", c, k, s, ok ? "mismatch" : "no decode");
            rt_fail++;
        }
        wh3c_decoder_free(dd);
        wh3c_encoder_free(enc);
        free(msg);
        free(buf);
        free(out);
    }
    printf("random round trips: %d fail\n", rt_fail);
    return fails || rt_fail ? 1 : 0;
}
