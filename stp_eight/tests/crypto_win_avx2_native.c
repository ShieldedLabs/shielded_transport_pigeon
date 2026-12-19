/* Run the Windows x64 AVX2 ChaCha20 (stp_chacha20_avx2_xor, Microsoft ABI) of a
 * cross-compiled 8 PE natively on an x64 Linux host with AVX2: Unicorn has no
 * AVX2, so crypto_asm_emulate.py cannot. Maps the PE sections at their image
 * addresses, calls the function through the Microsoft ABI with sentinel values in
 * every callee-saved register (rbx rbp rdi rsi r12-r15 xmm6-xmm15), and compares
 * output and counter with a scalar RFC 8439 reference (incl. 2^32 counter wrap).
 *
 *   cc -O1 -o build/tests/win_avx2 stp_eight/tests/crypto_win_avx2_native.c
 *   build/tests/win_avx2 build/tests/crypto_vectors_win.exe
 * The entry is found by its prologue: push rdi; push rsi; four argument moves;
 * sub $0x2c0, rsp.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

static uint32_t rotl(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }
#define QR(a, b, c, d) x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16); x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12); \
                       x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8); x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
static void block(const uint32_t *st, uint8_t *out) {
    uint32_t x[16];
    memcpy(x, st, 64);
    for (int i = 0; i < 10; i++) {
        QR(0, 4, 8, 12) QR(1, 5, 9, 13) QR(2, 6, 10, 14) QR(3, 7, 11, 15)
        QR(0, 5, 10, 15) QR(1, 6, 11, 12) QR(2, 7, 8, 13) QR(3, 4, 9, 14)
    }
    for (int i = 0; i < 16; i++) { uint32_t v = x[i] + st[i]; memcpy(out + 4 * i, &v, 4); }
}

struct ctx {
    uint64_t fn, args[4], in_gp[8], out_gp[8];
    uint8_t in_x[160], out_x[160];
};
/* thunk(ctx): System V entry; loads sentinels into the Microsoft callee-saved
 * registers, calls fn(args) with a 32-byte home area, stores them back. */
extern void thunk(struct ctx *c);
__asm__(
    ".globl thunk\nthunk:\n"
    " push %rbx\n push %rbp\n push %r12\n push %r13\n push %r14\n push %r15\n push %rdi\n"
    " sub $32, %rsp\n"
    " mov %rdi, %rax\n"
    " movdqu 168(%rax), %xmm6\n movdqu 184(%rax), %xmm7\n movdqu 200(%rax), %xmm8\n movdqu 216(%rax), %xmm9\n"
    " movdqu 232(%rax), %xmm10\n movdqu 248(%rax), %xmm11\n movdqu 264(%rax), %xmm12\n movdqu 280(%rax), %xmm13\n"
    " movdqu 296(%rax), %xmm14\n movdqu 312(%rax), %xmm15\n"
    " mov 8(%rax), %rcx\n mov 16(%rax), %rdx\n mov 24(%rax), %r8\n mov 32(%rax), %r9\n"
    " mov 40(%rax), %rbx\n mov 48(%rax), %rbp\n mov 56(%rax), %rdi\n mov 64(%rax), %rsi\n"
    " mov 72(%rax), %r12\n mov 80(%rax), %r13\n mov 88(%rax), %r14\n mov 96(%rax), %r15\n"
    " mov 0(%rax), %rax\n call *%rax\n"
    " add $32, %rsp\n mov 0(%rsp), %rax\n"
    " mov %rbx, 104(%rax)\n mov %rbp, 112(%rax)\n mov %rdi, 120(%rax)\n mov %rsi, 128(%rax)\n"
    " mov %r12, 136(%rax)\n mov %r13, 144(%rax)\n mov %r14, 152(%rax)\n mov %r15, 160(%rax)\n"
    " movdqu %xmm6, 328(%rax)\n movdqu %xmm7, 344(%rax)\n movdqu %xmm8, 360(%rax)\n movdqu %xmm9, 376(%rax)\n"
    " movdqu %xmm10, 392(%rax)\n movdqu %xmm11, 408(%rax)\n movdqu %xmm12, 424(%rax)\n movdqu %xmm13, 440(%rax)\n"
    " movdqu %xmm14, 456(%rax)\n movdqu %xmm15, 472(%rax)\n"
    " pop %rdi\n pop %r15\n pop %r14\n pop %r13\n pop %r12\n pop %rbp\n pop %rbx\n ret\n");

static uint64_t rng = 0x243f6a8885a308d3ull;
static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

static uint8_t *read_file(const char *p, long *n) {
    FILE *f = fopen(p, "rb");
    if (!f) { perror(p); exit(2); }
    fseek(f, 0, SEEK_END); *n = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc(*n);
    if (fread(b, 1, *n, f) != (size_t)*n) exit(2);
    fclose(f);
    return b;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s PE\n", argv[0]); return 2; }
    long n;
    uint8_t *pe = read_file(argv[1], &n);
    uint32_t peoff; memcpy(&peoff, pe + 0x3c, 4);
    uint16_t nsec; memcpy(&nsec, pe + peoff + 6, 2);
    uint16_t optsz; memcpy(&optsz, pe + peoff + 20, 2);
    uint8_t *opt = pe + peoff + 24;
    uint64_t base; memcpy(&base, opt + 24, 8);
    uint32_t imgsize; memcpy(&imgsize, opt + 56, 4);
    uint8_t *img = mmap((void *)base, imgsize, PROT_READ | PROT_WRITE | PROT_EXEC,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (img != (void *)base) { perror("mmap"); return 2; }
    uint8_t *sec = opt + optsz;
    uint64_t text = 0, textsz = 0;
    for (int i = 0; i < nsec; i++, sec += 40) {
        uint32_t vsz, va, rawsz, rawp, ch;
        memcpy(&vsz, sec + 8, 4); memcpy(&va, sec + 12, 4); memcpy(&rawsz, sec + 16, 4);
        memcpy(&rawp, sec + 20, 4); memcpy(&ch, sec + 36, 4);
        memcpy(img + va, pe + rawp, rawsz < vsz ? rawsz : vsz);
        if (ch & 0x20000000) { text = base + va; textsz = vsz; }
    }
    uint64_t fn = 0;
    const uint8_t want[] = {0x57, 0x56};
    for (uint64_t i = 0; i + 32 < textsz; i++) {
        uint8_t *p = (uint8_t *)(text + i);
        if (memcmp(p, want, 2) == 0 && memcmp(p + 14, "\x48\x81\xec\xc0\x02\x00\x00", 7) == 0) {
            if (fn) { fprintf(stderr, "two candidate entries\n"); return 2; }
            fn = text + i;
        }
    }
    if (!fn) { fprintf(stderr, "stp_chacha20_avx2_xor not found\n"); return 2; }
    printf("stp_chacha20_avx2_xor (Microsoft ABI) at 0x%llx\n", (unsigned long long)fn);

    static uint8_t in[2048 + 64], out[2048 + 64], ref[2048];
    int failures = 0;
    for (int it = 0; it < 2000; it++) {
        uint32_t st[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
        for (int i = 4; i < 16; i++) st[i] = (uint32_t)rnd();
        if (it % 3 == 0) st[12] = 0xffffffffu - (uint32_t)(rnd() % 10);
        uint64_t chunks = 1 + rnd() % 4;
        size_t len = 512 * chunks, ioff = rnd() % 16, ooff = rnd() % 16;
        for (size_t i = 0; i < len; i++) in[ioff + i] = (uint8_t)rnd();
        uint32_t rs[16]; memcpy(rs, st, 64);
        for (size_t b = 0; b < len / 64; b++) {
            uint8_t ks[64]; block(rs, ks);
            for (int i = 0; i < 64; i++) ref[64 * b + i] = in[ioff + 64 * b + i] ^ ks[i];
            rs[12]++;
        }
        int inplace = it % 4 == 0;
        uint8_t *dst = inplace ? in + ioff : out + ooff;
        struct ctx c;
        memset(&c, 0, sizeof c);
        c.fn = fn; c.args[0] = (uint64_t)st; c.args[1] = (uint64_t)(in + ioff); c.args[2] = (uint64_t)dst; c.args[3] = chunks;
        for (int i = 0; i < 8; i++) c.in_gp[i] = rnd();
        for (int i = 0; i < 160; i++) c.in_x[i] = (uint8_t)rnd();
        thunk(&c);
        if (memcmp(dst, ref, len) != 0) { printf("FAIL output (iteration %d)\n", it); failures++; }
        if (st[12] != rs[12]) { printf("FAIL counter (iteration %d)\n", it); failures++; }
        if (memcmp(c.in_gp, c.out_gp, sizeof c.in_gp) != 0) { printf("FAIL callee-saved gp clobbered\n"); failures++; }
        if (memcmp(c.in_x, c.out_x, sizeof c.in_x) != 0) { printf("FAIL xmm6-xmm15 clobbered\n"); failures++; }
        if (failures > 5) break;
    }
    /* chunks == 0 must be a no-op */
    {
        uint32_t st[16] = {0}; struct ctx c; memset(&c, 0, sizeof c);
        c.fn = fn; c.args[0] = (uint64_t)st; c.args[1] = (uint64_t)in; c.args[2] = (uint64_t)out; c.args[3] = 0;
        thunk(&c);
        if (st[12] != 0 || memcmp(c.in_x, c.out_x, 160) != 0) { printf("FAIL zero chunks\n"); failures++; }
    }
    printf(failures ? "FAILED\n" : "PASS (2000 calls, 1-4 chunks, unaligned, in-place, counter wrap)\n");
    return failures != 0;
}
