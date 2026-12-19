/*
 * stp_u128.h -- 128-bit unsigned arithmetic for the Rust ports (u128 in
 * congestion.rs / fec.rs / pool_window.rs). 32-bit targets (armeabi-v7a,
 * x86) have no unsigned __int128, so this is a two-limb fallback with the
 * same results; 64-bit targets use the builtin. Narrowing (u128_lo) keeps
 * the low 64 bits like Rust's `as u64`.
 * STP_U128_PORTABLE forces the fallback (tests).
 */
#ifndef CX_STP_U128_H
#define CX_STP_U128_H

#include <stdint.h>

#if defined(__SIZEOF_INT128__) && !defined(STP_U128_PORTABLE)
typedef unsigned __int128 u128;
static inline u128 u128_from(uint64_t v) { return v; }
static inline u128 u128_mul(uint64_t a, uint64_t b) { return (u128)a * b; }
static inline u128 u128_add(u128 a, u128 b) { return a + b; }
static inline u128 u128_mulx(u128 a, uint64_t b) { return a * b; }   /* mod 2^128 */
static inline u128 u128_add64(u128 a, uint64_t b) { return a + b; }
static inline u128 u128_div64(u128 a, uint64_t d) { return a / d; }
static inline uint64_t u128_lo(u128 a) { return (uint64_t)a; }
static inline int u128_is_zero(u128 a) { return a == 0; }
#else
typedef struct { uint64_t hi, lo; } u128;
static inline u128 u128_from(uint64_t v) { u128 r = { 0, v }; return r; }
static inline u128 u128_mul(uint64_t a, uint64_t b)
{
    uint64_t al = a & 0xffffffffu, ah = a >> 32, bl = b & 0xffffffffu, bh = b >> 32;
    uint64_t ll = al * bl, lh = al * bh, hl = ah * bl, hh = ah * bh;
    uint64_t mid = (ll >> 32) + (lh & 0xffffffffu) + (hl & 0xffffffffu);
    u128 r;
    r.lo = (mid << 32) | (ll & 0xffffffffu);
    r.hi = hh + (lh >> 32) + (hl >> 32) + (mid >> 32);
    return r;
}
static inline u128 u128_add(u128 a, u128 b)
{
    u128 r;
    r.lo = a.lo + b.lo;
    r.hi = a.hi + b.hi + (r.lo < a.lo);
    return r;
}
static inline u128 u128_add64(u128 a, uint64_t b) { return u128_add(a, u128_from(b)); }
static inline u128 u128_mulx(u128 a, uint64_t b)          /* mod 2^128 */
{
    u128 r = u128_mul(a.lo, b);
    r.hi += a.hi * b;
    return r;
}
/* Full 128-bit quotient of a / d (d != 0): shift-subtract on the high part. */
static inline u128 u128_div64(u128 a, uint64_t d)
{
    u128 q;
    if (a.hi == 0) { q.hi = 0; q.lo = a.lo / d; return q; }
    q.hi = a.hi / d;
    uint64_t r = a.hi % d;              /* r < d */
    uint64_t lo = 0;
    for (int i = 63; i >= 0; i--) {
        uint64_t top = r >> 63;         /* r * 2 may exceed 64 bits */
        r = (r << 1) | ((a.lo >> i) & 1);
        if (top || r >= d) { r -= d; lo |= 1ull << i; }
    }
    q.lo = lo;
    return q;
}
static inline uint64_t u128_lo(u128 a) { return a.lo; }
static inline int u128_is_zero(u128 a) { return a.hi == 0 && a.lo == 0; }
#endif

/* (a * b / d) as u64, d != 0 */
static inline uint64_t u128_muldiv(uint64_t a, uint64_t b, uint64_t d) { return u128_lo(u128_div64(u128_mul(a, b), d)); }

#endif
