/*
 * cx_util.c -- wipe, constant-time comparison, random source,
 * base64url (spec 2.5.1) and address keys (spec 2.5.3).
 */
#define _GNU_SOURCE 1 /* syscall(), getrandom() declarations under -std=c11 */
#include "cx_internal.h"
#include "cx_crypto.h"

#include <errno.h>
#include <string.h>
#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>     /* BCryptGenRandom (link -lbcrypt) */
#else
#include <fcntl.h>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#if defined(__ANDROID__)
#include <android/api-level.h>
#endif
#if defined(__APPLE__)
#include <stdlib.h> /* arc4random_buf */
#endif

/* ------------------------------------------------------------ wipe */

void cx_wipe(void *buf, size_t n)
{
#if defined(__GNUC__) || defined(__clang__)
    /* memset is vectorised; the asm barrier makes the stores observable,
     * so the compiler cannot drop them as dead (explicit_bzero idiom). */
    memset(buf, 0, n);
    __asm__ __volatile__("" : : "r"(buf) : "memory");
#else
    volatile uint8_t *p = (volatile uint8_t *)buf;
    while (n--) *p++ = 0;
#endif
}

int cx_equal(const void *a, const void *b, size_t n)
{
    const uint8_t *x = a, *y = b;
    uint32_t d = 0;
    for (size_t i = 0; i < n; i++) d |= (uint32_t)(x[i] ^ y[i]);
    return (int)(1 & ((d - 1) >> 8));
}

int cx_is_zero(const void *buf, size_t n)
{
    const uint8_t *x = buf;
    uint32_t d = 0;
    for (size_t i = 0; i < n; i++) d |= x[i];
    return (int)(1 & ((d - 1) >> 8));
}

/* ---------------------------------------------------------- random */

/* Returns bytes filled by one getrandom call, 0 if unavailable, -1 on a
 * real error. */
static long try_getrandom(uint8_t *p, size_t n)
{
#if defined(__linux__) && defined(SYS_getrandom)
    /* The raw syscall works on every Android API level (the libc wrapper
     * only exists from API 28) and on glibc/musl. */
    long r = syscall(SYS_getrandom, p, n, 0);
    if (r >= 0) return r;
    if (errno == ENOSYS || errno == EPERM) return 0; /* old kernel/seccomp */
    if (errno == EINTR) return -2;
    return -1;
#elif defined(__APPLE__)
    /* The kernel-seeded CSPRNG; never fails, works in the iOS sandbox. */
    arc4random_buf(p, n);
    return (long)n;
#elif defined(_WIN32)
    /* The system-preferred CSPRNG (Windows Vista+). */
    if (BCryptGenRandom(NULL, p, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return -1;
    return (long)n;
#else
    (void)p; (void)n;
    return 0;
#endif
}

static int urandom(uint8_t *p, size_t n)
{
#if defined(_WIN32)
    (void)p; (void)n;
    return -1;
#else
    int fd;
    do {
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { close(fd); return -1; }
        p += r;
        n -= (size_t)r;
    }
    close(fd);
    return 0;
#endif
}

int cx_random(void *buf, size_t n)
{
    uint8_t *p = buf;
    size_t left = n;
    while (left > 0) {
        size_t chunk = left > 256 ? 256 : left; /* <=256 never short */
        long r = try_getrandom(p, chunk);
        if (r == -2) continue;
        if (r == 0) {
            if (urandom(p, left) != 0) goto fail;
            return 0;
        }
        if (r < 0) goto fail;
        p += r;
        left -= (size_t)r;
    }
    return 0;
fail:
    cx_wipe(buf, n);
    return -1;
}

/* -------------------------------------------------------- base64url */

/* Constant-time value -> character. */
static char b64_char(uint32_t v)
{
    /* masks are all-ones when the condition holds */
    uint32_t lt26 = 0u - ((v - 26) >> 31);
    uint32_t lt52 = 0u - ((v - 52) >> 31);
    uint32_t lt62 = 0u - ((v - 62) >> 31);
    uint32_t eq62 = 0u - (((v ^ 62) - 1) >> 31);
    uint32_t c = v + 'A';
    c ^= (c ^ (v - 26 + 'a')) & ~lt26 & lt52;
    c ^= (c ^ (v - 52 + '0')) & ~lt52 & lt62;
    c ^= (c ^ (uint32_t)'-') & eq62;
    c ^= (c ^ (uint32_t)'_') & ~lt62 & ~eq62;
    return (char)c;
}

/* Constant-time character -> value, or 0xFFFFFFFF (all bits) if invalid.
 * ge(x, lo) etc. are evaluated on a 32-bit value with no branches. */
static uint32_t b64_val(uint32_t c)
{
#undef IN  /* windows.h */
#define IN(lo, hi) ((0u - (((c - (lo)) >> 31) ^ 1)) & (0u - (((hi) - c) >> 31 ^ 1)))
    uint32_t v = 0xffffffffu;
    v ^= (v ^ (c - 'A')) & IN('A', 'Z');
    v ^= (v ^ (c - 'a' + 26)) & IN('a', 'z');
    v ^= (v ^ (c - '0' + 52)) & IN('0', '9');
    v ^= (v ^ 62u) & IN('-', '-');
    v ^= (v ^ 63u) & IN('_', '_');
#undef IN
    return v;
}

size_t cx_b64url_len(size_t n)
{
    return (n / 3) * 4 + (n % 3 ? n % 3 + 1 : 0);
}

size_t cx_b64url_encode(char *out, const uint8_t *in, size_t n)
{
    size_t o = 0, i = 0;
    for (; i + 3 <= n; i += 3) {
        uint32_t w = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = b64_char(w >> 18);
        out[o++] = b64_char((w >> 12) & 63);
        out[o++] = b64_char((w >> 6) & 63);
        out[o++] = b64_char(w & 63);
    }
    if (n - i == 1) {
        uint32_t w = (uint32_t)in[i] << 16;
        out[o++] = b64_char(w >> 18);
        out[o++] = b64_char((w >> 12) & 63);
    } else if (n - i == 2) {
        uint32_t w = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = b64_char(w >> 18);
        out[o++] = b64_char((w >> 12) & 63);
        out[o++] = b64_char((w >> 6) & 63);
    }
    out[o] = 0;
    return o;
}

long cx_b64url_decode(uint8_t *out, size_t cap, const char *in, size_t len)
{
    if (len % 4 == 1) return -1;
    size_t n = (len / 4) * 3 + (len % 4 ? len % 4 - 1 : 0);
    if (n > cap || n > (size_t)0x7fffffff) return -1;
    uint32_t bad = 0;
    size_t o = 0, i = 0;
    for (; i + 4 <= len; i += 4) {
        uint32_t a = b64_val((uint8_t)in[i]), b = b64_val((uint8_t)in[i + 1]);
        uint32_t c = b64_val((uint8_t)in[i + 2]), d = b64_val((uint8_t)in[i + 3]);
        bad |= (a | b | c | d) >> 8;
        uint32_t w = (a << 18) | (b << 12) | (c << 6) | d;
        out[o++] = (uint8_t)(w >> 16);
        out[o++] = (uint8_t)(w >> 8);
        out[o++] = (uint8_t)w;
    }
    size_t rest = len - i;
    if (rest >= 2) {
        uint32_t a = b64_val((uint8_t)in[i]), b = b64_val((uint8_t)in[i + 1]);
        uint32_t c = rest == 3 ? b64_val((uint8_t)in[i + 2]) : 0;
        bad |= (a | b | c) >> 8;
        uint32_t w = (a << 18) | (b << 12) | (c << 6);
        out[o++] = (uint8_t)(w >> 16);
        if (rest == 3) {
            out[o++] = (uint8_t)(w >> 8);
            bad |= w & 0xff;      /* 2 fill bits must be zero */
        } else {
            bad |= w & 0xffff;    /* 4 fill bits must be zero */
        }
    }
    if (bad) {
        cx_wipe(out, n);
        return -1;
    }
    return (long)n;
}

int cx_b64url_decode32(uint8_t key[32], const char *text, size_t len)
{
    if (len != CX_KEY_TEXT_CHARS) return -1;
    if (cx_b64url_decode(key, 32, text, len) != 32) return -1;
    return 0;
}

int cx_key_decode(uint8_t key[32], const char *text, size_t len)
{
    if (cx_b64url_decode32(key, text, len) != 0) return -1;
    if (cx_is_zero(key, 32)) return -1;
    return 0;
}

void cx_b64url_encode32(char out[CX_KEY_TEXT_CHARS + 1], const uint8_t key[32])
{
    cx_b64url_encode(out, key, 32);
}
