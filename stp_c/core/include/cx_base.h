/* cx_base.h — shared types, error codes, byte access, arenas, time, logging.
 *
 * Every core header includes this one. C11, no platform headers beyond
 * <stdint.h>, <stddef.h>, <stdbool.h>. Everything here is thread-safe unless a
 * comment says otherwise (the arena is single-owner).
 *
 * Conventions for ALL cx_ headers (implementers: follow them, reviewers: check):
 *  - Prefix cx_ (types cx_foo_t, functions cx_foo_bar, macros CX_FOO).
 *  - Functions that can fail return cx_err (0 = CX_OK). Out-parameters are
 *    written only on CX_OK unless documented.
 *  - "borrowed" pointers: caller keeps ownership, callee must not keep them
 *    past the call. "owned" / "takes": ownership moves; free with the named
 *    function. Every struct with heap storage has a *_free / *_destroy.
 *  - Thread affinity is stated per function as [any], [net], [doc], [ui],
 *    [raster], [present]. See ARCHITECTURE.md §Threads. Debug builds assert it
 *    (cx_assert_thread).
 *  - Wire and document integers are little-endian, unaligned: always use
 *    the cx_rdNN / cx_wrNN helpers below, never pointer casts.
 *  - No function allocates an amount derived from untrusted input before the
 *    spec limit for that quantity has been checked (spec 18.4, L12907).
 */
#ifndef CX_BASE_H
#define CX_BASE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* CX_ENGINE_QUEUED: build the input code that only the iOS shell uses (late
 * touch extrapolation, cx_engine.h cx_engine_frame_late; later the queued
 * input mode, core/engine/OFFMAIN.md). Default: 1 on Apple targets, 0
 * elsewhere; host tests pass -DCX_ENGINE_QUEUED=1. With 0 not one line of
 * that code is compiled, so Android objects are unchanged. Every runtime
 * check of cx_engine_config.late_extrapolate sits inside #if
 * CX_ENGINE_QUEUED. The whole library is built with one value: the only
 * struct whose layout depends on it is gesture.c's private cx_gesture. */
#ifndef CX_ENGINE_QUEUED
#  ifdef __APPLE__
#    define CX_ENGINE_QUEUED 1
#  else
#    define CX_ENGINE_QUEUED 0
#  endif
#endif

/* ---------------------------------------------------------------- errors */

typedef enum cx_err {
    CX_OK = 0,
    CX_E_NOMEM = 1,        /* local allocation failed (a local resource failure, never blamed on the server) */
    CX_E_ARG = 2,          /* caller passed an invalid argument (a bug, asserted in debug) */
    CX_E_MALFORMED = 3,    /* bytes from the peer violate the format: protocol error */
    CX_E_REJECT = 4,       /* a publication is rejected (document/patch validation, see cx_doc_reject_t) */
    CX_E_LIMIT = 5,        /* a spec limit would be exceeded (local change not made) */
    CX_E_TOO_LARGE = 6,    /* exceeds what THIS client accepts (spec 5.2.3 "too large for this client") */
    CX_E_AGAIN = 7,        /* would block / not ready yet; retry later */
    CX_E_CLOSED = 8,       /* object closed / session ended */
    CX_E_IO = 9,           /* OS I/O error (socket, file) */
    CX_E_CRYPTO = 10,      /* authentication failure, bad DH, entropy failure */
    CX_E_NOTFOUND = 11,
    CX_E_STATE = 12,       /* operation not valid in the current state */
    CX_E_UNSUPPORTED = 13,
    CX_E_TIMEOUT = 14,
} cx_err;

const char *cx_err_name(cx_err e);                       /* [any] static string */

/* ---------------------------------------------------------------- bytes */

typedef struct cx_bytes {       /* a borrowed view; never owns */
    const uint8_t *p;
    size_t n;
} cx_bytes;

typedef struct cx_buf {         /* an owned growable buffer */
    uint8_t *p;
    size_t n, cap;
} cx_buf;

cx_err cx_buf_reserve(cx_buf *b, size_t cap);             /* [any] */
cx_err cx_buf_append(cx_buf *b, const void *p, size_t n);  /* [any] */
void   cx_buf_free(cx_buf *b);                            /* [any] frees and zeroes the struct */
void   cx_buf_wipe_free(cx_buf *b);                       /* [any] cx_wipe then free (secrets) */

static inline uint16_t cx_rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint32_t cx_rd24(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16); }
static inline uint32_t cx_rd32(const uint8_t *p) { return cx_rd24(p) | ((uint32_t)p[3] << 24); }
static inline uint64_t cx_rd64(const uint8_t *p) { return (uint64_t)cx_rd32(p) | ((uint64_t)cx_rd32(p + 4) << 32); }
static inline int16_t  cx_rds16(const uint8_t *p) { return (int16_t)cx_rd16(p); }
static inline void cx_wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static inline void cx_wr24(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); }
static inline void cx_wr32(uint8_t *p, uint32_t v) { cx_wr16(p, (uint16_t)v); cx_wr16(p + 2, (uint16_t)(v >> 16)); }
static inline void cx_wr64(uint8_t *p, uint64_t v) { cx_wr32(p, (uint32_t)v); cx_wr32(p + 4, (uint32_t)(v >> 32)); }

/* Bounds-checked sequential reader. Every read past the end sets r->bad and
 * returns 0; check r->bad once at the end. Never reads outside [p, p+n). */
typedef struct cx_reader {
    const uint8_t *p;
    size_t n, at;
    bool bad;
} cx_reader;
static inline cx_reader cx_reader_of(const uint8_t *p, size_t n) { cx_reader r = { p, n, 0, false }; return r; }
uint8_t  cx_rd_u8(cx_reader *r);
uint16_t cx_rd_u16(cx_reader *r);
uint32_t cx_rd_u24(cx_reader *r);
uint32_t cx_rd_u32(cx_reader *r);
uint64_t cx_rd_u64(cx_reader *r);
const uint8_t *cx_rd_take(cx_reader *r, size_t n);        /* NULL and bad on overrun */
static inline size_t cx_rd_left(const cx_reader *r) { return r->bad ? 0 : r->n - r->at; }

/* ---------------------------------------------------------------- UTF-8 */

/* Well-formed UTF-8 per spec 6.4 (L5868-L5882): shortest form, no surrogates,
 * <= U+10FFFF. */
bool cx_utf8_valid(const uint8_t *p, size_t n);           /* [any] */
/* Decodes one code point at p (n bytes left). Returns its length 1..4, or 0
 * for an ill-formed subpart; *len_bad then gets the maximal ill-formed
 * subpart length (for U+FFFD substitution, spec 13.4.1 L10560). */
size_t cx_utf8_next(const uint8_t *p, size_t n, uint32_t *cp, size_t *len_bad);

/* ---------------------------------------------------------------- arena */

/* Bump allocator for per-document data (tables, compiled expressions, layout
 * boxes). Single owner. Allocation is 16-byte aligned. cx_arena_reset keeps
 * the first block for reuse. Large documents use several blocks; no block is
 * larger than max(1 MiB, request). */
typedef struct cx_arena cx_arena;
cx_arena *cx_arena_new(size_t first_block);
void     *cx_arena_alloc(cx_arena *a, size_t n);          /* NULL on NOMEM; never zeroed */
void     *cx_arena_zalloc(cx_arena *a, size_t n);
void      cx_arena_reset(cx_arena *a);
/* hand malloc'd p (n bytes) to the arena: freed by cx_arena_reset/free, and
 * counted by cx_arena_bytes. false on NOMEM (p stays the caller's). */
bool      cx_arena_adopt(cx_arena *a, void *p, size_t n);
size_t    cx_arena_bytes(const cx_arena *a);              /* total reserved */

/* Growable array: make *p hold at least `need` elements of `elem` bytes,
 * doubling *cap from `first`. false on NOMEM or uint32 overflow (*p kept). */
bool      cx_grow(void **p, uint32_t *cap, uint32_t need, size_t elem, uint32_t first);
void      cx_arena_free(cx_arena *a);
/* Recycling a big block (INCREMENTAL.md 18). cx_arena_alloc_in is
 * cx_arena_alloc, counted the same; when the request gets a dedicated block,
 * it is *blk if that has the capacity (then *blk = NULL), else a new one with
 * `extra` bytes of slack capacity; force makes it a dedicated block whatever
 * its size (tests only: the arena then counts differently). cx_arena_free_take is cx_arena_free that
 * keeps and returns the dedicated block allocated as p, n (NULL: none). */
typedef struct cx_arena_blk cx_arena_blk;
void         *cx_arena_alloc_in(cx_arena *a, size_t n, cx_arena_blk **blk, size_t extra, bool force);
cx_arena_blk *cx_arena_free_take(cx_arena *a, const void *p, size_t n);
size_t        cx_arena_blk_cap(const cx_arena_blk *b);
void         *cx_arena_blk_data(cx_arena_blk *b);
void          cx_arena_blk_free(cx_arena_blk *b);
/* b with capacity >= cap and the same contents (realloc); NULL: out of
 * memory, and b is freed */
cx_arena_blk *cx_arena_blk_grow(cx_arena_blk *b, size_t cap);
/* cx_arena_free, offering each adopted block to keep(ctx, p, n) first: true
 * = the block is keep's now, not freed */
void      cx_arena_free_keep(cx_arena *a, bool (*keep)(void *ctx, void *p, size_t n), void *ctx);

/* ---------------------------------------------------------------- time */

/* Monotonic nanoseconds, CLOCK_BOOTTIME on Android and Linux (it keeps
 * counting during device suspend, so an association that slept 10 minutes is
 * seen as silent for 10 minutes and closed by the 120 s rule, L3237).
 * Never wall clock (spec L1294). */
typedef uint64_t cx_ns;
#define CX_MS(x) ((cx_ns)(x) * 1000000ull)
#define CX_SEC(x) ((cx_ns)(x) * 1000000000ull)
cx_ns cx_now(void);                                       /* [any] */
/* Saturating add (never wraps). */
static inline cx_ns cx_later(cx_ns now, cx_ns d) { return now > UINT64_MAX - d ? UINT64_MAX : now + d; }

/* Test hook: the host test build can install a virtual clock so protocol
 * tests run time-accurately without sleeping. NULL restores the real clock. */
void cx_set_clock(cx_ns (*fn)(void *), void *ctx);   /* at most 64 installs per process */

/* ---------------------------------------------------------------- logging */

typedef enum cx_log_level { CX_LOG_DEBUG, CX_LOG_INFO, CX_LOG_WARN, CX_LOG_ERROR } cx_log_level;
/* Goes to logcat (tag "cursus") on Android, stderr on the host. Never log a
 * secret, a TEXT_SECRET value, a private key or a proof. [any] */
void cx_log(cx_log_level lv, const char *module, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 3, 4)))
#endif
    ;
#define CX_DEBUG(m, ...) cx_log(CX_LOG_DEBUG, m, __VA_ARGS__)
#define CX_INFO(m, ...)  cx_log(CX_LOG_INFO, m, __VA_ARGS__)
#define CX_WARN(m, ...)  cx_log(CX_LOG_WARN, m, __VA_ARGS__)
#define CX_ERROR(m, ...) cx_log(CX_LOG_ERROR, m, __VA_ARGS__)

/* ---------------------------------------------------------------- threads */

typedef enum cx_thread_role {
    CX_THREAD_ANY = 0, CX_THREAD_UI = 1, CX_THREAD_NET = 2, CX_THREAD_DOC = 3,
    CX_THREAD_RASTER = 4, CX_THREAD_PRESENT = 5,
} cx_thread_role;
void cx_thread_set_role(cx_thread_role r);                /* called once at thread start */
cx_thread_role cx_thread_role_get(void);
#ifdef NDEBUG
#define cx_assert_thread(r) ((void)0)
#else
void cx_assert_thread_fail(cx_thread_role want, const char *file, int line);
#define cx_assert_thread(r) do { if (cx_thread_role_get() != (r)) cx_assert_thread_fail((r), __FILE__, __LINE__); } while (0)
#endif


/* ---------------------------------------------------------------- channels */

/* Multi-producer single-consumer queue of fixed-size items (memcpy'd), the
 * ONLY way work crosses threads (ARCHITECTURE.md §Threads). push never
 * blocks on the consumer (a mutex held for the memcpy only); after pushing it
 * calls `notify(ctx)` (e.g. cx_waker_signal or ALooper wake) unless the queue
 * was already non-empty. Unbounded (grows by doubling); producers that can
 * flood (network) apply their own back-pressure. */
typedef struct cx_chan cx_chan;
cx_err cx_chan_new(size_t item_size, void (*notify)(void *), void *ctx, cx_chan **out);
cx_err cx_chan_push(cx_chan *c, const void *item);       /* [any] */
cx_err cx_chan_push_quiet(cx_chan *c, const void *item, bool *wake); /* [any] no notify; sets *wake */
void   cx_chan_notify(cx_chan *c);                            /* [any] */
bool   cx_chan_pop(cx_chan *c, void *item);              /* [consumer] false when empty */
size_t cx_chan_len(cx_chan *c);                          /* [any] approximate */
void   cx_chan_free(cx_chan *c);                         /* items are not freed: drain first */

/* Overflow-checked arithmetic used everywhere a size comes from the wire. */
static inline bool cx_add_ovf(size_t a, size_t b, size_t *out) { return __builtin_add_overflow(a, b, out); }
static inline bool cx_mul_ovf(size_t a, size_t b, size_t *out) { return __builtin_mul_overflow(a, b, out); }

#endif
