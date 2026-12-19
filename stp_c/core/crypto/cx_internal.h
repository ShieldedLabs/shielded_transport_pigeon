/*
 * cx_internal.h -- private helpers shared by the core/crypto sources.
 * Not part of the public API.
 */
#ifndef CX_INTERNAL_H
#define CX_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

/* 64-bit targets: native __int128. 32-bit targets (armeabi-v7a, x86) have
 * none; clang's unsigned _BitInt(128) (an extension in C11) compiles the same
 * expressions to 32-bit multiply/add-with-carry sequences, no libcalls. */
#if defined(__SIZEOF_INT128__)
typedef unsigned __int128 cx_u128;
#elif defined(__clang__) && defined(__BITINT_MAXWIDTH__) && __BITINT_MAXWIDTH__ >= 128
__extension__ typedef unsigned _BitInt(128) cx_u128;
#else
#error "cx_crypto needs unsigned __int128 or clang _BitInt(128)"
#endif

/* Byte-wise loads/stores: correct on any byte order, no aliasing UB.
 * Compilers turn them into single loads/stores on little-endian CPUs. */
static inline uint32_t cx_ld32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t cx_ld64(const uint8_t *p)
{
    return (uint64_t)cx_ld32(p) | ((uint64_t)cx_ld32(p + 4) << 32);
}
static inline void cx_st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static inline void cx_st64(uint8_t *p, uint64_t v)
{
    cx_st32(p, (uint32_t)v);
    cx_st32(p + 4, (uint32_t)(v >> 32));
}
static inline uint64_t cx_ld64_be(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static inline void cx_st64_be(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

/* ---- GF(2^255 - 19), five 51-bit limbs (cx_field.c) ----
 * Limbs of a "loose" element stay below 2^54; mul/sq accept such inputs
 * and return limbs below 2^52. */
typedef uint64_t cx_fe[5];

void cx_fe_frombytes(cx_fe h, const uint8_t s[32]); /* masks bit 255 */
void cx_fe_tobytes(uint8_t s[32], const cx_fe h);   /* canonical      */
void cx_fe_0(cx_fe h);
void cx_fe_1(cx_fe h);
void cx_fe_copy(cx_fe h, const cx_fe f);
void cx_fe_add(cx_fe h, const cx_fe f, const cx_fe g);
void cx_fe_sub(cx_fe h, const cx_fe f, const cx_fe g);
void cx_fe_neg(cx_fe h, const cx_fe f);
void cx_fe_mul(cx_fe h, const cx_fe f, const cx_fe g);
void cx_fe_sq(cx_fe h, const cx_fe f);
void cx_fe_mul_small(cx_fe h, const cx_fe f, uint32_t k);
void cx_fe_cswap(cx_fe f, cx_fe g, uint64_t bit);  /* bit is 0 or 1 */
void cx_fe_cmov(cx_fe f, const cx_fe g, uint64_t bit);
void cx_fe_invert(cx_fe out, const cx_fe z);
void cx_fe_pow22523(cx_fe out, const cx_fe z);     /* z^((p-5)/8)    */
int cx_fe_isnegative(const cx_fe f);               /* low bit        */
int cx_fe_iszero(const cx_fe f);                   /* 1 if zero      */

#endif
