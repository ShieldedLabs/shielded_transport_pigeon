/* cx_addr.h — Cursus addresses, links, domain bootstrap (spec ch. 2).
 * Pure functions, no allocation except where stated. [any]
 * Package: WP-ADDR. Tests: spec table L1034-L1043, appendix D address cases.
 */
#ifndef CX_ADDR_H
#define CX_ADDR_H

#include "cx_base.h"
#include "cx_platform.h"

#define CX_ADDR_MIN 65
#define CX_ADDR_MAX 8400
#define CX_PATH_MAX 4096
#define CX_FRAGMENT_NAME_MAX 1024
#define CX_DOMAIN_MAX 253

extern const uint8_t CX_MAGIC1[6];     /* f9 f0 a6 ac 1a a9 */

typedef struct cx_endpoint {           /* spec L1076-L1079 */
    cx_ip host;
    uint16_t port;
    uint8_t key[32];                   /* server static X25519 public key */
} cx_endpoint;

static inline bool cx_endpoint_eq(const cx_endpoint *a, const cx_endpoint *b) {
    for (int i = 0; i < 16; i++) if (a->host.a[i] != b->host.a[i]) return false;
    for (int i = 0; i < 32; i++) if (a->key[i] != b->key[i]) return false;
    return a->port == b->port;
}

/* A parsed address. `canon` holds the canonical text (2.6) and the other
 * byte ranges point into it. Owned; free with cx_addr_free. */
typedef struct cx_addr {
    cx_endpoint ep;
    char *canon;                       /* NUL-terminated canonical text, len canon_len */
    size_t canon_len;
    size_t origin_len;                 /* canon[0..origin_len) = origin text (no path) */
    size_t path_off, path_len;         /* path within canon */
    bool has_fragment;                 /* '#' present (fragment may be empty) */
    size_t frag_off, frag_len;         /* fragment bytes after '#' within canon */
} cx_addr;

/* Parses `text` per 2.2 (any accepted spelling). CX_E_MALFORMED with a short
 * static English reason in *why (for the address bar) on failure. */
cx_err cx_addr_parse(const uint8_t *text, size_t n, cx_addr *out, const char **why);
void   cx_addr_free(cx_addr *a);
cx_err cx_addr_clone(const cx_addr *a, cx_addr *out);
/* Same address ⇔ canonical bytes equal (L1047). */
bool   cx_addr_same(const cx_addr *a, const cx_addr *b);
/* New address = a with path/fragment replaced (validated; path must start '/'). */
cx_err cx_addr_with_path(const cx_addr *origin, const uint8_t *path_and_frag, size_t n, cx_addr *out);
/* a with fragment replaced (frag may be NULL = remove '#'). */
cx_err cx_addr_with_fragment(const cx_addr *a, const uint8_t *frag, size_t n, cx_addr *out);

/* Base64url helpers for 32-byte keys are in cx_crypto.h (cx_b64url_*). */

/* ---------------------------------------------------------------- links (2.10) */
typedef enum cx_link_kind {
    CX_LINK_INERT = 0,       /* not a link: nothing happens, no error */
    CX_LINK_FRAGMENT = 1,    /* "#name": jump within the page */
    CX_LINK_PATH = 2,        /* "/..." completed with the document's origin */
    CX_LINK_ADDRESS = 3,     /* complete cursus: address */
    CX_LINK_EXTERNAL = 4,    /* other RFC 3986 scheme; needs confirmation */
} cx_link_kind;

typedef struct cx_link {
    cx_link_kind kind;
    cx_addr target;          /* PATH and ADDRESS: the resolved address (owned) */
    const uint8_t *text;     /* borrowed: the link string (FRAGMENT: name only, without '#') */
    size_t text_len;
} cx_link;

/* Classifies a link string from the document. `origin` is the committed
 * address of the page's server (NULL = the document has no origin: path
 * links inert, L1129). Never fails: invalid links are CX_LINK_INERT. */
void cx_link_classify(const uint8_t *s, size_t n, const cx_addr *origin, cx_link *out);
void cx_link_free(cx_link *l);

/* ---------------------------------------------------------------- domains (2.12) */
/* True if text is a bare domain per L1212-L1222; writes the lower-cased
 * query name "_cursus.<domain>" into out (cap ≥ 8+253+1). */
bool cx_domain_query_name(const uint8_t *text, size_t n, char *out, size_t cap);
/* Builds the DNS query message (TXT, class IN, RD=1, id given). */
cx_err cx_dns_build_txt_query(const char *qname, uint16_t id, uint8_t *out, size_t cap, size_t *len);
/* Parses a raw DNS answer and applies the 2.12 decision (exactly one
 * `cursus:` candidate, valid, non-mapped IPv6 host). On success *out gets the
 * address. On failure *why gets the status-line reason:
 * "no Cursus address published", "more than one Cursus address published",
 * "published address is not valid", "DNS failure". */
cx_err cx_dns_decide(const uint8_t *answer, size_t n, uint16_t id, cx_addr *out, const char **why);

#endif
