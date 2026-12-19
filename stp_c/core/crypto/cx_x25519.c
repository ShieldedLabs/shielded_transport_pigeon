/*
 * cx_x25519.c -- X25519 (RFC 7748, section 5) with a constant-time
 * Montgomery ladder over cx_field.c.
 */
#include "cx_internal.h"
#include "cx_crypto.h"

int cx_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    uint8_t k[32];
    for (int i = 0; i < 32; i++) k[i] = scalar[i];
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    cx_fe x1, x2, z2, x3, z3, a, aa, b, bb, e, c, d, da, cb, t;
    cx_fe_frombytes(x1, point);   /* masks the high bit */
    cx_fe_1(x2);
    cx_fe_0(z2);
    cx_fe_copy(x3, x1);
    cx_fe_1(z3);
    uint64_t swap = 0;
    for (int pos = 254; pos >= 0; pos--) {
        uint64_t bit = (k[pos >> 3] >> (pos & 7)) & 1;
        swap ^= bit;
        cx_fe_cswap(x2, x3, swap);
        cx_fe_cswap(z2, z3, swap);
        swap = bit;
        cx_fe_add(a, x2, z2);
        cx_fe_sq(aa, a);
        cx_fe_sub(b, x2, z2);
        cx_fe_sq(bb, b);
        cx_fe_sub(e, aa, bb);
        cx_fe_add(c, x3, z3);
        cx_fe_sub(d, x3, z3);
        cx_fe_mul(da, d, a);
        cx_fe_mul(cb, c, b);
        cx_fe_add(t, da, cb);
        cx_fe_sq(x3, t);
        cx_fe_sub(t, da, cb);
        cx_fe_sq(t, t);
        cx_fe_mul(z3, x1, t);
        cx_fe_mul(x2, aa, bb);
        cx_fe_mul_small(t, e, 121665);
        cx_fe_add(t, aa, t);
        cx_fe_mul(z2, e, t);
    }
    cx_fe_cswap(x2, x3, swap);
    cx_fe_cswap(z2, z3, swap);
    cx_fe_invert(z2, z2);
    cx_fe_mul(x2, x2, z2);
    cx_fe_tobytes(out, x2);

    cx_wipe(k, sizeof k);
    cx_wipe(x2, sizeof x2); cx_wipe(z2, sizeof z2);
    cx_wipe(x3, sizeof x3); cx_wipe(z3, sizeof z3);
    cx_wipe(a, sizeof a); cx_wipe(b, sizeof b); cx_wipe(e, sizeof e);
    cx_wipe(aa, sizeof aa); cx_wipe(bb, sizeof bb);
    cx_wipe(c, sizeof c); cx_wipe(d, sizeof d);
    cx_wipe(da, sizeof da); cx_wipe(cb, sizeof cb); cx_wipe(t, sizeof t);
    return cx_is_zero(out, 32) ? -1 : 0;
}

void cx_x25519_base(uint8_t pub[32], const uint8_t secret[32])
{
    static const uint8_t nine[32] = { 9 };
    (void)cx_x25519(pub, secret, nine); /* never zero for base point 9 */
}

int cx_x25519_keypair(uint8_t pub[32], uint8_t secret[32])
{
    if (cx_random(secret, 32) != 0) {
        cx_wipe(pub, 32);
        return -1;
    }
    cx_x25519_base(pub, secret);
    return 0;
}
