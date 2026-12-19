/* addr.c — Cursus addresses (spec 2.1-2.9) and links (2.10). WP-ADDR.
 *
 * Parsing follows the steps of 2.2 literally: length and scheme, the first
 * "/" after the scheme ends the endpoint, the endpoint is split at its LAST
 * three ":", then HOST (2.3), PORT (2.4), MAGIC/KEY (2.5), PATH (2.6) and
 * FRAGMENT (2.8). The parsed address keeps only its canonical text (2.7).
 */
#include "cx_addr.h"
#include "cx_crypto.h"

#include <stdlib.h>
#include <string.h>

const uint8_t CX_MAGIC1[6] = { 0xf9, 0xf0, 0xa6, 0xac, 0x1a, 0xa9 };

static const char MAGIC_TEXT[] = "-fCmrBqp";

/* ---------------------------------------------------------------- host (2.3) */

static int hexval(uint8_t c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Colon-hexadecimal only. A Cursus host is IPv6 (2.3): a dotted-decimal tail
 * is not accepted ('.' is not a hex digit), and parse_host rejects any
 * IPv4-mapped result. */
static bool parse_ipv6(const uint8_t *s, size_t n, uint8_t out[16])
{
    if (n < 2 || n > 45) return false;
    uint16_t g[8];
    int ng = 0, dc = -1;
    size_t i = 0;
    if (s[0] == ':') {
        if (s[1] != ':') return false;           /* single leading ':' */
        dc = 0;
        i = 2;
        if (i == n) goto done;                   /* "::" */
    }
    for (;;) {
        /* One token: up to the next ':' or the end. */
        size_t end = i;
        while (end < n && s[end] != ':') end++;
        size_t len = end - i;
        if (len < 1 || len > 4 || ng >= 8) return false;
        unsigned v = 0;
        for (size_t k = i; k < end; k++) {
            int h = hexval(s[k]);
            if (h < 0) return false;
            v = v << 4 | (unsigned)h;
        }
        g[ng++] = (uint16_t)v;
        i = end;
        if (i == n) break;
        i++;                                     /* the ':' */
        if (i < n && s[i] == ':') {
            if (dc >= 0) return false;           /* second "::" */
            dc = ng;
            i++;
            if (i == n) break;                   /* ends with "::" */
        } else if (i == n) {
            return false;                        /* single trailing ':' */
        }
    }
done:
    if (dc < 0) {
        if (ng != 8) return false;
    } else if (ng > 7) {
        return false;                            /* "::" must stand for >= 1 group */
    }
    {
        uint16_t full[8] = { 0 };
        if (dc < 0) {
            memcpy(full, g, sizeof full);
        } else {
            for (int k = 0; k < dc; k++) full[k] = g[k];
            int tail = ng - dc;
            for (int k = 0; k < tail; k++) full[8 - tail + k] = g[dc + k];
        }
        for (int k = 0; k < 8; k++) {
            out[2 * k] = (uint8_t)(full[k] >> 8);
            out[2 * k + 1] = (uint8_t)full[k];
        }
    }
    return true;
}

/* 2.3: the host is IPv6 only. A dotted quad, any dotted-decimal tail and any
 * IPv4-mapped address (::ffff:0:0/96), in any spelling, are invalid. */
static bool parse_host(const uint8_t *s, size_t n, cx_ip *ip)
{
    if (memchr(s, '.', n) != NULL) return false;
    if (!parse_ipv6(s, n, ip->a)) return false;
    return !cx_ip_is_v4mapped(ip);
}

static size_t put_dec(char *p, unsigned v)
{
    char tmp[10];
    size_t k = 0;
    do { tmp[k++] = (char)('0' + v % 10); v /= 10; } while (v);
    for (size_t j = 0; j < k; j++) p[j] = tmp[k - 1 - j];
    return k;
}

/* Canonical host text (2.7). out must hold 40 bytes. Returns the length.
 * parse_host never yields an IPv4-mapped host, which has no Cursus text. */
static size_t write_host(char *out, const cx_ip *ip)
{
    size_t o = 0;
    unsigned g[8];
    for (int k = 0; k < 8; k++) g[k] = (unsigned)ip->a[2 * k] << 8 | ip->a[2 * k + 1];
    int best = -1, best_len = 1;                 /* runs of >= 2 only */
    for (int k = 0; k < 8;) {
        if (g[k]) { k++; continue; }
        int e = k;
        while (e < 8 && g[e] == 0) e++;
        if (e - k > best_len) { best = k; best_len = e - k; }
        k = e;
    }
    static const char hx[] = "0123456789abcdef";
    for (int k = 0; k < 8; k++) {
        if (k == best) {
            out[o++] = ':';
            out[o++] = ':';
            k += best_len - 1;
            continue;
        }
        if (k > 0 && k != best + best_len) out[o++] = ':';
        unsigned v = g[k];
        int shift = 12;
        while (shift > 0 && (v >> shift) == 0) shift -= 4;
        for (; shift >= 0; shift -= 4) out[o++] = hx[(v >> shift) & 15];
    }
    return o;
}

/* ---------------------------------------------------------------- path */

static bool path_ok(const uint8_t *p, size_t n)
{
    if (n < 1 || n > CX_PATH_MAX || p[0] != '/') return false;
    for (size_t i = 0; i < n; i++)
        if (p[i] < 0x20 || p[i] == 0x7f) return false;
    return cx_utf8_valid(p, n);
}

/* ---------------------------------------------------------------- parse */

#define FAIL(msg) do { *why = (msg); return CX_E_MALFORMED; } while (0)

cx_err cx_addr_parse(const uint8_t *text, size_t n, cx_addr *out, const char **why)
{
    const char *dummy;
    if (!why) why = &dummy;
    if (!text && n) FAIL("not an address");
    /* Step 1. */
    if (n < CX_ADDR_MIN) FAIL("address is too short");
    if (n > CX_ADDR_MAX) FAIL("address is too long");
    if (memcmp(text, "cursus:", 7) != 0) FAIL("address does not start with \"cursus:\"");
    /* Step 2. */
    const uint8_t *slash = memchr(text + 7, '/', n - 7);
    if (!slash) FAIL("address has no path");
    const uint8_t *ep = text + 7;
    size_t ep_len = (size_t)(slash - ep);
    /* Step 3: the last three ':' of the endpoint. */
    size_t c[3];
    int found = 0;
    for (size_t i = ep_len; i-- > 0 && found < 3;)
        if (ep[i] == ':') c[found++] = i;
    if (found < 3) FAIL("address is missing a port, magic or key");
    /* c[2] < c[1] < c[0] */
    size_t host_len = c[2];
    const uint8_t *port = ep + c[2] + 1;
    size_t port_len = c[1] - c[2] - 1;
    const uint8_t *magic = ep + c[1] + 1;
    size_t magic_len = c[0] - c[1] - 1;
    const uint8_t *key = ep + c[0] + 1;
    size_t key_len = ep_len - c[0] - 1;
    if (host_len == 0) FAIL("address has no host");
    /* Step 4. */
    cx_endpoint e;
    memset(&e, 0, sizeof e);
    if (!parse_host(ep, host_len, &e.host)) FAIL("invalid host");
    if (port_len < 1 || port_len > 5 || port[0] == '0') FAIL("invalid port");
    unsigned pv = 0;
    for (size_t i = 0; i < port_len; i++) {
        if (port[i] < '0' || port[i] > '9') FAIL("invalid port");
        pv = pv * 10 + (unsigned)(port[i] - '0');
    }
    if (pv > 65535) FAIL("invalid port");
    e.port = (uint16_t)pv;
    if (magic_len != 8) FAIL("invalid magic");
    {
        uint8_t m[6];
        if (cx_b64url_decode(m, sizeof m, (const char *)magic, 8) != 6) FAIL("invalid magic");
        if (memcmp(m, CX_MAGIC1, 6) != 0) FAIL("not a Cursus magic");
    }
    if (key_len != CX_KEY_TEXT_CHARS) FAIL("invalid key");
    if (cx_key_decode(e.key, (const char *)key, key_len) != 0) FAIL("invalid key");
    /* Step 5. */
    const uint8_t *rest = slash;
    size_t rest_len = n - (size_t)(slash - text);
    const uint8_t *hash = memchr(rest, '#', rest_len);
    size_t path_len = hash ? (size_t)(hash - rest) : rest_len;
    if (!path_ok(rest, path_len)) FAIL("invalid path");

    /* Canonical text. */
    char hbuf[40];
    size_t hl = write_host(hbuf, &e.host);
    char pbuf[6];
    size_t pl = put_dec(pbuf, pv);
    size_t origin_len = 7 + hl + 1 + pl + 1 + 8 + 1 + CX_KEY_TEXT_CHARS;
    size_t canon_len = origin_len + rest_len;    /* path + "#" + fragment, verbatim */
    char *cn = malloc(canon_len + 1);
    if (!cn) { *why = "out of memory"; return CX_E_NOMEM; }
    size_t o = 0;
    memcpy(cn, "cursus:", 7); o = 7;
    memcpy(cn + o, hbuf, hl); o += hl;
    cn[o++] = ':';
    memcpy(cn + o, pbuf, pl); o += pl;
    cn[o++] = ':';
    memcpy(cn + o, MAGIC_TEXT, 8); o += 8;
    cn[o++] = ':';
    memcpy(cn + o, key, CX_KEY_TEXT_CHARS); o += CX_KEY_TEXT_CHARS;
    memcpy(cn + o, rest, rest_len); o += rest_len;
    cn[o] = 0;

    out->ep = e;
    out->canon = cn;
    out->canon_len = canon_len;
    out->origin_len = origin_len;
    out->path_off = origin_len;
    out->path_len = path_len;
    out->has_fragment = hash != NULL;
    out->frag_off = hash ? origin_len + path_len + 1 : canon_len;
    out->frag_len = hash ? rest_len - path_len - 1 : 0;
    *why = NULL;
    return CX_OK;
}

#undef FAIL

void cx_addr_free(cx_addr *a)
{
    if (!a) return;
    free(a->canon);
    memset(a, 0, sizeof *a);
}

cx_err cx_addr_clone(const cx_addr *a, cx_addr *out)
{
    char *cn = malloc(a->canon_len + 1);
    if (!cn) return CX_E_NOMEM;
    memcpy(cn, a->canon, a->canon_len + 1);
    *out = *a;
    out->canon = cn;
    return CX_OK;
}

bool cx_addr_same(const cx_addr *a, const cx_addr *b)
{
    return a->canon_len == b->canon_len && memcmp(a->canon, b->canon, a->canon_len) == 0;
}

/* origin text + tail, parsed (so every rule of 2.2, including 8,400 bytes,
 * applies to the result). */
static cx_err join_parse(const char *head, size_t hn, const uint8_t *tail, size_t tn, cx_addr *out)
{
    size_t n;
    if (cx_add_ovf(hn, tn, &n) || n > CX_ADDR_MAX) return CX_E_LIMIT;
    uint8_t *buf = malloc(n ? n : 1);
    if (!buf) return CX_E_NOMEM;
    memcpy(buf, head, hn);
    if (tn) memcpy(buf + hn, tail, tn);
    const char *why;
    cx_err r = cx_addr_parse(buf, n, out, &why);
    free(buf);
    return r;
}

cx_err cx_addr_with_path(const cx_addr *origin, const uint8_t *path_and_frag, size_t n, cx_addr *out)
{
    if (!origin || !origin->canon || (!path_and_frag && n)) return CX_E_ARG;
    if (n == 0 || path_and_frag[0] != '/') return CX_E_MALFORMED;
    return join_parse(origin->canon, origin->origin_len, path_and_frag, n, out);
}

cx_err cx_addr_with_fragment(const cx_addr *a, const uint8_t *frag, size_t n, cx_addr *out)
{
    if (!a || !a->canon || (!frag && n)) return CX_E_ARG;
    size_t base = a->path_off + a->path_len;
    if (!frag) return join_parse(a->canon, base, NULL, 0, out);
    size_t tn;
    if (cx_add_ovf(n, 1, &tn) || tn > CX_ADDR_MAX) return CX_E_LIMIT;
    uint8_t *t = malloc(tn);
    if (!t) return CX_E_NOMEM;
    t[0] = '#';
    if (n) memcpy(t + 1, frag, n);
    cx_err r = join_parse(a->canon, base, t, tn, out);
    free(t);
    return r;
}

/* ---------------------------------------------------------------- links (2.10) */

static bool is_alpha(uint8_t c) { return (uint8_t)((c | 0x20) - 'a') < 26; }
static bool is_digit(uint8_t c) { return (uint8_t)(c - '0') < 10; }

static bool external_ok(const uint8_t *s, size_t n)
{
    if (n < 2 || n > CX_ADDR_MAX || !is_alpha(s[0])) return false;
    size_t i = 1;
    while (i < n && (is_alpha(s[i]) || is_digit(s[i]) || s[i] == '+' || s[i] == '-' || s[i] == '.')) i++;
    if (i >= n || s[i] != ':') return false;
    if (i == 6) {
        static const char cur[] = "cursus";
        bool same = true;
        for (size_t k = 0; k < 6; k++)
            if ((s[k] | 0x20) != (uint8_t)cur[k]) same = false;
        if (same) return false;
    }
    for (size_t k = 0; k < n; k++)
        if (s[k] <= 0x20 || s[k] == 0x7f) return false;
    return cx_utf8_valid(s, n);
}

void cx_link_classify(const uint8_t *s, size_t n, const cx_addr *origin, cx_link *out)
{
    memset(out, 0, sizeof *out);
    out->kind = CX_LINK_INERT;
    out->text = s;
    out->text_len = n;
    if (!s || n == 0) return;
    if (s[0] == '#') {
        size_t m = n - 1;
        if (m >= 1 && m <= CX_FRAGMENT_NAME_MAX && cx_utf8_valid(s + 1, m)) {
            out->kind = CX_LINK_FRAGMENT;
            out->text = s + 1;
            out->text_len = m;
        }
        return;
    }
    if (s[0] == '/') {
        if (n >= 2 && s[1] == '/') return;
        if (!origin || !origin->canon) return;
        if (cx_addr_with_path(origin, s, n, &out->target) == CX_OK) out->kind = CX_LINK_PATH;
        return;
    }
    if (n >= 7 && memcmp(s, "cursus:", 7) == 0) {
        const char *why;
        if (cx_addr_parse(s, n, &out->target, &why) == CX_OK) out->kind = CX_LINK_ADDRESS;
        return;
    }
    if (external_ok(s, n)) out->kind = CX_LINK_EXTERNAL;
}

void cx_link_free(cx_link *l)
{
    if (!l) return;
    if (l->kind == CX_LINK_PATH || l->kind == CX_LINK_ADDRESS) cx_addr_free(&l->target);
    memset(l, 0, sizeof *l);
}
