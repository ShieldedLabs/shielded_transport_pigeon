/* wh_encode_identity.c — writes the same block set as /tmp/csend_rs (Rust
 * fec::encode) so the two files can be compared byte for byte. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include "wirehair_internal.h"

int main(int argc, char **argv)
{
    int sliced = getenv("WH_SLICED") != NULL;
    unsigned long steps = 0;
    static const uint32_t cases[][2] = {{233,116},{1000,116},{1500,1400},{4096,117},{29696,116},{100000,1452},
        {300000,1300},{2097152,116},{2097152,1463},{65535,40000},{500000,9000}};
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "wb");
    if (!f) return 2;
    for (unsigned ci = 0; ci < sizeof cases / sizeof cases[0]; ci++) {
        uint32_t len = cases[ci][0], bb = cases[ci][1];
        uint8_t *msg = malloc(len), *blk = malloc(bb);
        for (uint32_t i = 0; i < len; i++) msg[i] = (uint8_t)(((uint64_t)i * 2654435761u) >> 13) ^ (uint8_t)ci;
        uint32_t k = (len + bb - 1) / bb;
        cx_wh_encoder *e = NULL;
        if (sliced) {                       /* WH_SLICED=1: one step per call, as the pump drives it */
            if (cx_wh_encoder_begin(msg, len, (uint16_t)bb, &e) != CX_OK) { fprintf(stderr, "enc %u\n", ci); return 1; }
            int r;
            while ((r = cx_wh_encoder_step(e, 0)) == 0) steps++;
            if (r != 1) { fprintf(stderr, "enc %u\n", ci); return 1; }
        } else if (cx_wh_encoder_new(msg, len, (uint16_t)bb, &e) != CX_OK) { fprintf(stderr, "enc %u\n", ci); return 1; }
        uint32_t ids[3 + 64 + 4], n = 0;
        for (uint32_t i = 0; i < k && i < 3; i++) ids[n++] = i;
        for (uint32_t i = 0; i < 64; i++) ids[n++] = k + i;
        ids[n++] = k + 1000; ids[n++] = k + 65535; ids[n++] = 0x00ffffff; ids[n++] = 0xfffffff0u;
        for (uint32_t i = 0; i < n; i++) {
            size_t w = cx_wh_encode(e, ids[i], blk, bb);
            uint32_t w32 = (uint32_t)w;
            fwrite(&w32, 4, 1, f); fwrite(blk, 1, w, f);
        }
        cx_wh_encoder_free(e); free(msg); free(blk);
    }
    fclose(f);
    if (sliced) fprintf(stderr, "sliced: %lu steps\n", steps);
    return 0;
}
