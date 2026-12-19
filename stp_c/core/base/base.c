/* base.c — errors, owned buffers, the bounds-checked reader, UTF-8 and
 * thread roles (cx_base.h). Portable C11: no OS headers. */
#include "cx_base.h"

#include <stdlib.h>
#include <string.h>

/* ---------------------------------------------------------------- errors */

const char *cx_err_name(cx_err e)
{
    switch (e) {
    case CX_OK: return "OK";
    case CX_E_NOMEM: return "NOMEM";
    case CX_E_ARG: return "ARG";
    case CX_E_MALFORMED: return "MALFORMED";
    case CX_E_REJECT: return "REJECT";
    case CX_E_LIMIT: return "LIMIT";
    case CX_E_TOO_LARGE: return "TOO_LARGE";
    case CX_E_AGAIN: return "AGAIN";
    case CX_E_CLOSED: return "CLOSED";
    case CX_E_IO: return "IO";
    case CX_E_CRYPTO: return "CRYPTO";
    case CX_E_NOTFOUND: return "NOTFOUND";
    case CX_E_STATE: return "STATE";
    case CX_E_UNSUPPORTED: return "UNSUPPORTED";
    case CX_E_TIMEOUT: return "TIMEOUT";
    }
    return "UNKNOWN";
}

/* ---------------------------------------------------------------- buffers */

cx_err cx_buf_reserve(cx_buf *b, size_t cap)
{
    if (cap <= b->cap)
        return CX_OK;
    size_t nc = b->cap ? b->cap : 64;
    while (nc < cap) {
        if (nc > SIZE_MAX / 2) { nc = cap; break; }
        nc *= 2;
    }
    uint8_t *np = realloc(b->p, nc);
    if (!np)
        return CX_E_NOMEM;
    b->p = np;
    b->cap = nc;
    return CX_OK;
}

cx_err cx_buf_append(cx_buf *b, const void *p, size_t n)
{
    if (n == 0)
        return CX_OK;
    size_t need;
    if (cx_add_ovf(b->n, n, &need))
        return CX_E_NOMEM;
    cx_err e = cx_buf_reserve(b, need);
    if (e)
        return e;
    memcpy(b->p + b->n, p, n);
    b->n = need;
    return CX_OK;
}

void cx_buf_free(cx_buf *b)
{
    free(b->p);
    b->p = NULL;
    b->n = b->cap = 0;
}

/* A memset the compiler cannot elide (called through a volatile pointer).
 * Local so base does not depend on the crypto module. */
static void *(*volatile wipe_memset)(void *, int, size_t) = memset;

void cx_buf_wipe_free(cx_buf *b)
{
    if (b->p)
        wipe_memset(b->p, 0, b->cap);
    cx_buf_free(b);
}

/* ---------------------------------------------------------------- reader */

static inline const uint8_t *rd_need(cx_reader *r, size_t n)
{
    if (r->bad || n > r->n - r->at) {
        r->bad = true;
        return NULL;
    }
    const uint8_t *p = r->p + r->at;
    r->at += n;
    return p;
}

uint8_t cx_rd_u8(cx_reader *r)
{
    const uint8_t *p = rd_need(r, 1);
    return p ? p[0] : 0;
}

uint16_t cx_rd_u16(cx_reader *r)
{
    const uint8_t *p = rd_need(r, 2);
    return p ? cx_rd16(p) : 0;
}

uint32_t cx_rd_u24(cx_reader *r)
{
    const uint8_t *p = rd_need(r, 3);
    return p ? cx_rd24(p) : 0;
}

uint32_t cx_rd_u32(cx_reader *r)
{
    const uint8_t *p = rd_need(r, 4);
    return p ? cx_rd32(p) : 0;
}

uint64_t cx_rd_u64(cx_reader *r)
{
    const uint8_t *p = rd_need(r, 8);
    return p ? cx_rd64(p) : 0;
}

const uint8_t *cx_rd_take(cx_reader *r, size_t n)
{
    return rd_need(r, n);
}

/* ---------------------------------------------------------------- UTF-8 */

/* Second-byte range per lead byte (spec 6.4.3 L5868-L5882; Unicode table
 * 3-7): the range of the FIRST continuation byte after `lead`; later
 * continuation bytes are always 80..BF. */
static inline bool utf8_second_ok(uint8_t lead, uint8_t b)
{
    switch (lead) {
    case 0xE0: return b >= 0xA0 && b <= 0xBF;
    case 0xED: return b >= 0x80 && b <= 0x9F;
    case 0xF0: return b >= 0x90 && b <= 0xBF;
    case 0xF4: return b >= 0x80 && b <= 0x8F;
    default:   return b >= 0x80 && b <= 0xBF;
    }
}

static inline size_t utf8_len_of_lead(uint8_t c)
{
    if (c < 0x80) return 1;
    if (c < 0xC2) return 0;
    if (c < 0xE0) return 2;
    if (c < 0xF0) return 3;
    if (c < 0xF5) return 4;
    return 0;
}

size_t cx_utf8_next(const uint8_t *p, size_t n, uint32_t *cp, size_t *len_bad)
{
    size_t bad = 1, len;
    uint32_t v;
    if (n == 0)
        goto ill;
    uint8_t c = p[0];
    if (c < 0x80) {
        if (cp) *cp = c;
        return 1;
    }
    len = utf8_len_of_lead(c);
    if (len == 0)
        goto ill;
    if (n < 2 || !utf8_second_ok(c, p[1]))
        goto ill;
    if (len == 2) {
        v = ((uint32_t)(c & 0x1F) << 6) | (p[1] & 0x3F);
        goto ok;
    }
    bad = 2;
    if (n < 3 || (p[2] & 0xC0) != 0x80)
        goto ill;
    if (len == 3) {
        v = ((uint32_t)(c & 0x0F) << 12) | ((uint32_t)(p[1] & 0x3F) << 6) | (p[2] & 0x3F);
        goto ok;
    }
    bad = 3;
    if (n < 4 || (p[3] & 0xC0) != 0x80)
        goto ill;
    v = ((uint32_t)(c & 0x07) << 18) | ((uint32_t)(p[1] & 0x3F) << 12) |
        ((uint32_t)(p[2] & 0x3F) << 6) | (p[3] & 0x3F);
ok:
    if (cp) *cp = v;
    return len;
ill:
    if (cp) *cp = 0xFFFD;
    if (len_bad) *len_bad = n == 0 ? 0 : bad;
    return 0;
}

bool cx_utf8_valid(const uint8_t *p, size_t n)
{
    size_t i = 0;
    while (i < n) {
        /* ASCII fast path: 8 bytes at a time. */
        while (n - i >= 8) {
            uint64_t w;
            memcpy(&w, p + i, 8);
            if (w & 0x8080808080808080ull)
                break;
            i += 8;
        }
        if (i >= n)
            break;
        if (p[i] < 0x80) {
            i++;
            continue;
        }
        size_t l = cx_utf8_next(p + i, n - i, NULL, NULL);
        if (l == 0)
            return false;
        i += l;
    }
    return true;
}

/* ---------------------------------------------------------------- threads */

static _Thread_local cx_thread_role tl_role = CX_THREAD_ANY;

void cx_thread_set_role(cx_thread_role r) { tl_role = r; }
cx_thread_role cx_thread_role_get(void) { return tl_role; }

void cx_assert_thread_fail(cx_thread_role want, const char *file, int line)
{
    static const char *const names[] = { "any", "ui", "net", "doc", "raster", "present" };
    unsigned w = (unsigned)want, h = (unsigned)tl_role;
    cx_log(CX_LOG_ERROR, "base", "%s:%d: wrong thread: want %s, on %s", file, line,
           w < 6 ? names[w] : "?", h < 6 ? names[h] : "?");
    abort();
}
