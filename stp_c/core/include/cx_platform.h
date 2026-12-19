/* cx_platform.h — the only boundary between the portable core and the OS.
 *
 * Two implementations:
 *   core/platform/posix.c      sockets, threads, files, eventfd: shared by
 *                              Linux host and Android (both are Linux kernels)
 *   core/platform/android.c    the services that need Java (via core/jni):
 *                              DNS TXT, field text rendering, keystore wrap,
 *                              clipboard, file pickers, external links
 *   core/platform/host.c       the same services for the Linux host build:
 *                              DNS TXT over UDP to a configured resolver (or a
 *                              table for tests), box-font text, plaintext
 *                              "keystore" (test only), no-op clipboard.
 * Nothing outside core/platform and core/jni includes an OS header other than
 * <pthread.h> (pthreads are used directly by core; both targets have them).
 *
 * The platform object is a process singleton set once at start:
 * cx_platform_set() [ui, before cx_engine_create]. Service callbacks marked
 * "async" complete by calling the given completion from ANY thread; the
 * completion only enqueues work for the requesting thread (it must not block).
 */
#ifndef CX_PLATFORM_H
#define CX_PLATFORM_H

#include "cx_base.h"

/* ================================================================ UDP sockets
 * posix.c only; used by the net thread. One socket per STP association (a new
 * association gets a new ephemeral port). Non-blocking. */

typedef struct cx_ip {
    uint8_t a[16];          /* IPv6 network order; IPv4 as ::ffff:a.b.c.d */
} cx_ip;
static inline bool cx_ip_is_v4mapped(const cx_ip *ip) {
    for (int i = 0; i < 10; i++) if (ip->a[i]) return false;
    return ip->a[10] == 0xff && ip->a[11] == 0xff;
}

typedef struct cx_udp cx_udp;   /* opaque */

/* Opens a socket of the family of `peer` (v4-mapped → AF_INET, else AF_INET6;
 * never dual-stack fallback, spec L880), connect()s it to peer:port so that
 * getsockname gives the local source address (roaming detection, L3255) and
 * ICMP errors surface. Sets SO_RCVBUF/SO_SNDBUF to 4 MiB (best effort),
 * IPV6_DONTFRAG / IP_MTU_DISCOVER=PROBE (path-size discovery needs DF).
 * [net] */
cx_err cx_udp_open(const cx_ip *peer, uint16_t port, cx_udp **out);
int    cx_udp_fd(const cx_udp *u);                          /* for poll() */
/* Sends one datagram. CX_E_AGAIN when the socket buffer is full (caller keeps
 * it). EMSGSIZE is reported as CX_E_TOO_LARGE (path-size signal). [net] */
cx_err cx_udp_send(cx_udp *u, const uint8_t *p, size_t n);
/* Batch send (sendmmsg on Linux). Returns number sent in *sent. [net] */
cx_err cx_udp_send_batch(cx_udp *u, const uint8_t *const *pkts, const size_t *lens, size_t count, size_t *sent);
/* Receives one datagram into buf (cap ≥ 9217 so oversize is detectable:
 * n > 9216 is dropped by the caller). CX_E_AGAIN when empty. Batched recvmmsg
 * inside: datagrams can sit in u's own buffer while the fd polls empty, so
 * call it until CX_E_AGAIN before polling the fd again. A datagram longer
 * than cap is truncated to cap. ICMP errors (port unreachable) show as
 * CX_E_IO. [net] */
cx_err cx_udp_recv(cx_udp *u, uint8_t *buf, size_t cap, size_t *n);
/* IP ECN (RFC 3168) on an STP socket (Rust native_sockets.rs tclass_byte):
 * from now on datagrams go out ECT(0) (traffic class 0x02) and the ECN bits
 * of received datagrams are reported by cx_udp_recv_ecn. Best effort:
 * false when the host cannot report received ECN (then it reports 0). */
bool   cx_udp_ecn(cx_udp *u);
/* One datagram with traffic class byte tc (DSCP << 2 | ECN), e.g. 0x03 =
 * CE; the socket's own class is restored after it. [net] */
cx_err cx_udp_send_tc(cx_udp *u, const uint8_t *p, size_t n, uint8_t tc);
/* cx_udp_recv, and *ecn = the datagram's ECN bits (0-3; 3 = CE). [net] */
cx_err cx_udp_recv_ecn(cx_udp *u, uint8_t *buf, size_t cap, size_t *n, uint8_t *ecn);
/* Current local source address of the connected socket (getsockname). [net] */
cx_err cx_udp_local(cx_udp *u, cx_ip *ip, uint16_t *port);
void   cx_udp_close(cx_udp *u);

/* Probe: the local source address the OS would use to reach peer (UDP
 * connect without sending). CX_E_IO when there is no route (e.g. IPv6 not
 * available — the I4T6 bridge trigger, see cx_i4t6.h). [net] */
cx_err cx_route_source(const cx_ip *peer, uint16_t port, cx_ip *src);
/* As cx_route_source, but tells "no route" apart: CX_E_NOTFOUND when the
 * probe connect failed with ENETUNREACH/EHOSTUNREACH/EADDRNOTAVAIL (the
 * peer is unreachable now), CX_E_IO for any other failure (unknown). [net] */
cx_err cx_route_lookup(const cx_ip *peer, uint16_t port, cx_ip *src);

/* One address assigned to this device: its interface index and whether it
 * is usable (its interface is up and running). [net] */
typedef struct cx_local_addr {
    cx_ip ip;
    uint32_t ifindex;
    bool usable;
} cx_local_addr;
/* The device's address table (getifaddrs): up to cap entries in out, *n the
 * number filled. CX_E_UNSUPPORTED/CX_E_IO when no table can be read. [net] */
cx_err cx_local_addrs(cx_local_addr *out, size_t cap, size_t *n);
/* Sends that failed because the socket's pinned source address is no longer
 * assigned (EADDRNOTAVAIL), counted process-wide since start. [net] */
uint64_t cx_udp_source_failures(void);

/* ================================================================ wakeup
 * An eventfd the net/doc loops poll; any thread may signal it. */
/* Source pinning on one unconnected socket (V7-8, Rust 7ff1559/482f160),
 * for a server endpoint that serves many associations from one port.
 * cx_udp_bind opens [::]:port dual-stack (IPv4 peers IPv4-mapped; port 0 =
 * ephemeral, cx_udp_local tells it) with arrival-address reporting
 * (IPV6_PKTINFO / IP_PKTINFO). cx_udp_recv_from returns one datagram, its
 * peer and the local address + interface it arrived on (has_local false
 * when the OS did not say); CX_E_AGAIN when empty. cx_udp_send_from sends
 * from src (NULL = the kernel picks): store the arrival's local/ifindex per
 * association and pass them back on every send, so replies leave from the
 * address the peer talks to. A src that has disappeared fails with CX_E_IO
 * and counts in cx_udp_source_failures (as a connected socket's send). The
 * client keeps cx_udp_open (one connected socket per association). */
typedef struct cx_udp_meta {
    cx_ip peer;
    uint16_t peer_port;
    bool has_local;
    cx_ip local;              /* the destination address of the datagram */
    uint32_t ifindex;         /* the interface it arrived on */
} cx_udp_meta;
cx_err cx_udp_bind(uint16_t port, cx_udp **out);
/* Raise a UDP socket's receive and send buffers to 16 MiB as stp_rust does
 * (Linux: SO_*BUFFORCE, then the plain option). Best effort; every UDP
 * socket the library opens gets it. sock: an fd, or a Windows SOCKET. */
void cx_udp_sockbufs(intptr_t sock);
cx_err cx_udp_recv_from(cx_udp *u, uint8_t *buf, size_t cap, size_t *n, cx_udp_meta *m);
cx_err cx_udp_send_from(cx_udp *u, const uint8_t *p, size_t n, const cx_ip *peer, uint16_t port,
                        const cx_ip *src, uint32_t ifindex);

typedef struct cx_waker cx_waker;
cx_err cx_waker_new(cx_waker **out);
int    cx_waker_fd(const cx_waker *w);
void   cx_waker_signal(cx_waker *w);                        /* [any] */
void   cx_waker_drain(cx_waker *w);                         /* [owner] */
void   cx_waker_free(cx_waker *w);

/* ================================================================ services */

/* --- DNS TXT for domain bootstrap (spec 2.12). async.
 * name: the full query name "_cursus.<domain>" (lower case, ASCII).
 * On success `records` is an array of `count` records, each the
 * concatenation of its character-strings (L1240). On failure `err` is
 * CX_E_NOTFOUND (NXDOMAIN / no TXT), CX_E_TIMEOUT, or CX_E_IO, and `why` a
 * short English phrase for the status line. Android: DnsResolver.rawQuery
 * (API 29) with TYPE_TXT and FLAG_NO_CACHE_LOOKUP (no client cache, L1241);
 * the Java side parses nothing — it returns the raw DNS answer and C parses
 * it (core/addr/dnsmsg.c), so the parser is shared with the host. */
typedef void (*cx_dns_done)(void *ctx, cx_err err, const char *why,
                            const uint8_t *answer, size_t answer_len);
typedef uint64_t cx_dns_ticket;                              /* 0 = none */
typedef struct cx_platform_dns {
    /* Sends the query bytes (a complete DNS query message built by C, id 0,
     * RD=1, one question) and calls done with the raw answer message. */
    cx_dns_ticket (*query)(void *self, const uint8_t *query, size_t len, cx_dns_done done, void *ctx);
    void (*cancel)(void *self, cx_dns_ticket t);
    void *self;
} cx_platform_dns;

/* --- Text for page text fields (spec 13.4: the client's own font; the
 * reference uses a 15 px bitmap face — we use the platform's text stack, see
 * ARCHITECTURE.md §Fonts). All lengths in physical pixels.
 * [doc] — synchronous; the Android version calls into Java (JNI, attached
 * thread) and caches by (string, height, colour) on the C side. */
typedef struct cx_text_metrics {
    int32_t ascent, descent;   /* positive, pixels, for font_height */
    int32_t advance;           /* total advance of the run */
} cx_text_metrics;
typedef struct cx_platform_text {
    /* Measures a UTF-8 run (already sanitised: no controls, U+FFFD for
     * ill-formed bytes) drawn at font size `font_height` px (the field look's
     * font_height, L6054). caret_x (optional, n+1 entries indexed by BYTE
     * offset; entries at non-boundary offsets are left untouched) receives
     * the caret x position before each byte offset (grapheme aware: offsets
     * inside a grapheme cluster get the cluster start). */
    cx_err (*measure)(void *self, const uint8_t *utf8, size_t n, int font_height,
                      cx_text_metrics *m, int32_t *caret_x);
    /* Renders the run into a BGRA premultiplied buffer (w×h, stride bytes),
     * baseline at y = baseline, starting at x = 0, coloured with `bgra`
     * (premultiplied solid colour from the field look). Colour glyphs (emoji)
     * keep their own colours. The buffer is pre-cleared to transparent by
     * the caller; the callee draws with source-over. */
    cx_err (*render)(void *self, const uint8_t *utf8, size_t n, int font_height,
                     uint32_t bgra, uint8_t *pixels, int w, int h, int stride, int baseline);
    /* Index of the byte offset nearest to x (for touch-to-caret). */
    size_t (*offset_at)(void *self, const uint8_t *utf8, size_t n, int font_height, int32_t x);
    void *self;
} cx_platform_text;

/* --- Secret storage: wraps/unwraps small secrets (Ed25519 seeds, the I4T6
 * bearer token) with a non-exportable key. Android: AES-256-GCM key in
 * AndroidKeyStore (alias "cursus-identity-wrap-v1", PURPOSE_ENCRYPT|DECRYPT,
 * no user auth by default, StrongBox if available). The wrapped blob is what C
 * stores in files; C never sees the wrapping key. Host test: identity
 * function with a fixed 12-byte prefix, refused unless CX_TEST_INSECURE_KEYS=1.
 * [doc] synchronous (Keystore ops take ~5-50 ms; never called on [net]). */
typedef struct cx_platform_vault {
    cx_err (*wrap)(void *self, const uint8_t *secret, size_t n, cx_buf *out_blob);
    /* out receives the secret; caller must cx_wipe it after use. */
    cx_err (*unwrap)(void *self, const uint8_t *blob, size_t n, uint8_t *out, size_t cap, size_t *out_n);
    void *self;
} cx_platform_vault;

/* --- UI services. All are async requests to the shell; results come back
 * through cx_engine_* calls (cx_engine.h). [doc] calls them; they never block. */
typedef struct cx_platform_ui {
    /* Ask the user to confirm handing an external link to the OS (L1169):
     * the shell shows the WHOLE string; result via cx_engine_external_result. */
    void (*confirm_external)(void *self, uint64_t request, const uint8_t *link, size_t n);
    /* Save dialog for SAVE_FILE (ACTION_CREATE_DOCUMENT); the shell writes the
     * bytes it is given; result via cx_engine_save_result. bytes are copied. */
    void (*save_file)(void *self, uint64_t request, const char *suggested_name,
                      const uint8_t *bytes, size_t n);
    /* Open dialog for UPLOAD_FILE(S) (ACTION_OPEN_DOCUMENT, multiple when
     * `multiple`). Result via cx_engine_upload_pick_handles (cx_engine.h). */
    void (*pick_files)(void *self, uint64_t request, bool multiple);
    /* Clipboard write (user command only, L12985). */
    void (*clipboard_put)(void *self, const uint8_t *utf8, size_t n);
    void *self;
} cx_platform_ui;

/* --- Picked files for UPLOAD_FILE(S) (spec 13.6.5). The open dialog's
 * result names each chosen file by a handle, its name and its size; nothing
 * of the file is read until C asks, so C can compare 20 + name length + size
 * with the receive maximum first and then stream the bytes in pieces (the
 * file is never loaded whole by the shell). Android: the handle owns a file
 * descriptor from ContentResolver.openFileDescriptor(uri, "r").
 * The receiver of a cx_picked_file (cx_engine_upload_pick_handles) owns its
 * handle and MUST close it exactly once, also when the gesture is dropped. */
typedef struct cx_picked_file {
    uint64_t handle;           /* nonzero */
    const char *name;          /* the OS display name, UTF-8 as given (not
                                * sanitised, may exceed 255 bytes); valid only
                                * during the call that passes it: copy it */
    size_t name_len;
    int64_t size;              /* bytes, -1 = unknown (provider did not say) */
    bool seekable;             /* read may go back (pread); else offsets must
                                * only grow: a smaller offset is CX_E_UNSUPPORTED */
} cx_picked_file;
typedef struct cx_platform_pick {
    /* Reads up to cap bytes at byte `offset` of the file into buf; *got = 0
     * means end of file. A gap (offset beyond the bytes read so far) on a
     * non-seekable file is skipped by reading. CX_E_IO on failure, CX_E_ARG
     * for an unknown handle. [doc or any one thread at a time per handle];
     * may block for the provider (a local file: microseconds; a cloud
     * provider: longer). */
    cx_err (*read)(void *self, uint64_t handle, uint64_t offset, uint8_t *buf, size_t cap, size_t *got);
    void (*close)(void *self, uint64_t handle);                  /* [any] */
    void *self;
} cx_platform_pick;

/* --- Private app files (identities, bindings, history is NOT stored on disk
 * except as the user's own tab restore choice: see ARCHITECTURE.md). Paths
 * are relative to the app-private directory (Context.getFilesDir() /
 * $CX_DATA_DIR on host). Atomic write = temp file + fsync + rename. [doc] */
typedef struct cx_platform_files {
    const char *data_dir;      /* absolute, no trailing '/' */
} cx_platform_files;
/* rel: "name" or "dir/name": no leading '/', no empty component, and no
 * component starting with '.' (reserved for temporary files) -> CX_E_ARG.
 * CX_E_STATE when no data_dir is set. Missing parent directories are created
 * by write.
 * read_all: CX_E_NOTFOUND if missing, CX_E_TOO_LARGE if longer than max; the
 *   bytes are appended to *out (an empty *out just receives the buffer).
 * write_atomic: replace=false fails with CX_E_STATE if the file exists
 *   (atomic no-clobber via link()); the file and its directory are fsynced.
 * remove: CX_E_NOTFOUND if missing.
 * list: sorted names of the regular files in rel_dir (NULL or "" = data_dir
 *   itself), without '.'-names; a missing directory gives count 0, CX_OK. */
cx_err cx_file_read_all(const char *rel, size_t max, cx_buf *out);
cx_err cx_file_write_atomic(const char *rel, const uint8_t *p, size_t n, bool replace);
cx_err cx_file_remove(const char *rel);
cx_err cx_file_list(const char *rel_dir, char ***names, size_t *count); /* free with cx_file_list_free */
void   cx_file_list_free(char **names, size_t count);

typedef struct cx_platform {
    cx_platform_dns dns;
    cx_platform_text text;
    cx_platform_vault vault;
    cx_platform_ui ui;
    cx_platform_files files;
    int big_cores;             /* raster worker count hint (Android: 4; host: nproc capped at 8) */
    cx_platform_pick pick;     /* picked upload files; read/close NULL = not available */
} cx_platform;

void cx_platform_set(const cx_platform *p);      /* [ui] once; the struct is copied */
const cx_platform *cx_platform_get(void);        /* [any] */

/* Default implementations for the host build (core/platform/host.c).
 * data_dir NULL means $CX_DATA_DIR. DNS: the resolver set with
 * cx_platform_host_dns_server, else $CX_DNS_SERVER, else the first
 * nameserver of /etc/resolv.conf; any DNS response is passed to `done` as
 * CX_OK with the raw answer (its RCODE is for the C parser to judge); the
 * host `done` runs on a private thread under an internal lock, so it must
 * only enqueue (never call query/cancel); after cancel returns it is never
 * called. Vault: refused (CX_E_UNSUPPORTED) unless CX_TEST_INSECURE_KEYS=1. */
void cx_platform_host_defaults(cx_platform *p, const char *data_dir);
/* Host only: the DNS resolver for later queries, "1.2.3.4", "1.2.3.4:5353",
 * "::1" or "[::1]:5353"; NULL restores the default. CX_E_ARG if unparsable. */
cx_err cx_platform_host_dns_server(const char *server);

#endif
