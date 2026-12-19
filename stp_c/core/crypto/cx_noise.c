/*
 * cx_noise.c -- Noise_IK_25519_ChaChaPoly_BLAKE2b exactly as the Cursus
 * spec 3.3 and 3.4 define it (symmetric state, ClientHello, ServerHello,
 * Split + REKEY).
 */
#include "cx_internal.h"
#include "cx_crypto.h"

const uint8_t cx_noise_magic1[6] = { 0xf9, 0xf0, 0xa6, 0xac, 0x1a, 0xa9 };

static const char protocol_name[] = "Noise_IK_25519_ChaChaPoly_BLAKE2b";

enum { ROLE_INIT = 1, ROLE_RESP = 2 };
enum { ST_NONE = 0, ST_HELLO_SENT = 1, ST_HELLO_READ = 2 };

/* --------------------------------------------------- symmetric state */

void cx_noise_sym_init(cx_noise_sym *s, const uint8_t rs[32])
{
    for (int i = 0; i < 64; i++) s->h[i] = 0;
    for (size_t i = 0; i < sizeof protocol_name - 1; i++)
        s->h[i] = (uint8_t)protocol_name[i];
    for (int i = 0; i < 64; i++) s->ck[i] = s->h[i];
    for (int i = 0; i < 32; i++) s->k[i] = 0;
    s->n = 0;
    cx_noise_mix_hash(s, cx_noise_magic1, 6);  /* prologue */
    cx_noise_mix_hash(s, rs, 32);              /* IK pre-message */
}

void cx_noise_mix_hash(cx_noise_sym *s, const uint8_t *data, size_t n)
{
    cx_blake2b_ctx c;
    cx_blake2b_init(&c, 64, NULL, 0);
    cx_blake2b_update(&c, s->h, 64);
    cx_blake2b_update(&c, data, n);
    cx_blake2b_final(&c, s->h);
}

void cx_noise_mix_key(cx_noise_sym *s, const uint8_t dh[32])
{
    uint8_t o2[64];
    cx_hkdf2(s->ck, o2, s->ck, dh, 32);
    for (int i = 0; i < 32; i++) s->k[i] = o2[i];
    s->n = 0;
    cx_wipe(o2, sizeof o2);
}

void cx_noise_encrypt_and_hash(cx_noise_sym *s, uint8_t *out,
                               const uint8_t *pt, size_t len)
{
    uint8_t nonce[12];
    cx_aead_nonce(nonce, s->n);
    cx_aead_seal(out, s->k, nonce, s->h, 64, pt, len);
    s->n++;
    cx_noise_mix_hash(s, out, len + 16);
}

int cx_noise_decrypt_and_hash(cx_noise_sym *s, uint8_t *out,
                              const uint8_t *in, size_t inlen)
{
    uint8_t nonce[12];
    cx_aead_nonce(nonce, s->n);
    if (cx_aead_open(out, s->k, nonce, s->h, 64, in, inlen) != 0)
        return -1;
    s->n++;
    cx_noise_mix_hash(s, in, inlen);
    return 0;
}

void cx_noise_rekey(uint8_t k[32])
{
    uint8_t nonce[12], zeros[32] = { 0 }, out[48];
    cx_aead_nonce(nonce, UINT64_MAX);
    cx_aead_seal(out, k, nonce, NULL, 0, zeros, 32);
    for (int i = 0; i < 32; i++) k[i] = out[i];
    cx_wipe(out, sizeof out);
}

/* Split (spec 3.3.3) into initiator->responder key k1 and the reverse k2. */
static void split(cx_noise_sym *s, int role, cx_noise_keys *keys)
{
    uint8_t o1[64], o2[64];
    cx_hkdf2(o1, o2, s->ck, NULL, 0);
    cx_noise_rekey(o1);
    cx_noise_rekey(o2);
    for (int i = 0; i < 32; i++) {
        keys->tx[i] = role == ROLE_INIT ? o1[i] : o2[i];
        keys->rx[i] = role == ROLE_INIT ? o2[i] : o1[i];
    }
    for (int i = 0; i < 64; i++) keys->hash[i] = s->h[i];
    cx_wipe(o1, sizeof o1);
    cx_wipe(o2, sizeof o2);
}

/* ----------------------------------------------------------- helpers */

void cx_noise_hs_wipe(cx_noise_hs *hs)
{
    cx_wipe(hs, sizeof *hs);
}

uint16_t cx_noise_prefix(const uint8_t pub[32])
{
    uint32_t low = (uint32_t)pub[0] | ((uint32_t)pub[1] << 8);
    return (uint16_t)((low * 2) & 0xffff);
}

static void copy32(uint8_t *d, const uint8_t *s)
{
    for (int i = 0; i < 32; i++) d[i] = s[i];
}

/* MixKey(X25519(sec, pub)); returns -1 on a zero result. */
static int mix_dh(cx_noise_sym *s, const uint8_t sec[32], const uint8_t pub[32])
{
    uint8_t dh[32];
    int r = cx_x25519(dh, sec, pub);
    cx_noise_mix_key(s, dh);
    cx_wipe(dh, sizeof dh);
    return r;
}

static int ephemeral(cx_noise_hs *hs, const uint8_t *e_sec)
{
    if (e_sec) {
        copy32(hs->e_sec, e_sec);
    } else if (cx_random(hs->e_sec, 32) != 0) {
        return -1;
    }
    cx_x25519_base(hs->e_pub, hs->e_sec);
    return 0;
}

/* -------------------------------------------------------- initiator */

int cx_noise_ik_initiator_hello(cx_noise_hs *hs, uint8_t out[359],
                             const uint8_t s_sec[32], const uint8_t s_pub[32],
                             const uint8_t rs[32], const uint8_t *e_sec,
                             const uint8_t offer[257])
{
    cx_noise_hs_wipe(hs);
    if (cx_equal(s_pub, rs, 32)) goto fail;      /* self-connection */
    hs->role = ROLE_INIT;
    copy32(hs->s_sec, s_sec);
    copy32(hs->s_pub, s_pub);
    copy32(hs->rs, rs);
    if (ephemeral(hs, e_sec) != 0) goto fail;
    cx_noise_sym_init(&hs->sym, rs);

    for (int i = 0; i < 6; i++) out[i] = cx_noise_magic1[i];
    copy32(out + 6, hs->e_pub);
    cx_noise_mix_hash(&hs->sym, hs->e_pub, 32);                  /* e  */
    if (mix_dh(&hs->sym, hs->e_sec, rs) != 0) goto fail;         /* es */
    cx_noise_encrypt_and_hash(&hs->sym, out + 38, s_pub, 32);    /* s  */
    if (mix_dh(&hs->sym, hs->s_sec, rs) != 0) goto fail;         /* ss */
    cx_noise_encrypt_and_hash(&hs->sym, out + 86, offer, 257);
    hs->stage = ST_HELLO_SENT;
    return 0;
fail:
    cx_noise_hs_wipe(hs);
    cx_wipe(out, 359);
    return -1;
}

int cx_noise_ik_initiator_reply(cx_noise_hs *hs, const uint8_t *in, size_t inlen,
                             uint8_t choice[8], cx_noise_keys *keys)
{
    cx_noise_hs t;
    if (hs->role != ROLE_INIT || hs->stage != ST_HELLO_SENT) return -1;
    if (inlen != 62) return -1;
    uint16_t pre = cx_noise_prefix(hs->rs);
    if (in[0] != (uint8_t)pre || in[1] != (uint8_t)(pre >> 8) ||
        in[2] != 0xff || in[3] != 0xff || in[4] != 0xff || in[5] != 0xff)
        return -1;

    t = *hs; /* trial copy: a forged reply must not damage hs */
    int bad = 0;
    copy32(t.re, in + 6);
    cx_noise_mix_hash(&t.sym, t.re, 32);                         /* e  */
    bad |= mix_dh(&t.sym, t.e_sec, t.re);                        /* ee */
    bad |= mix_dh(&t.sym, t.s_sec, t.re);                        /* se */
    if (bad || cx_noise_decrypt_and_hash(&t.sym, choice, in + 38, 24) != 0) {
        cx_wipe(choice, 8);
        cx_noise_hs_wipe(&t);
        return -1;
    }
    split(&t.sym, ROLE_INIT, keys);
    copy32(keys->remote_static, t.rs);
    cx_noise_hs_wipe(&t);
    cx_noise_hs_wipe(hs);
    return 0;
}

/* -------------------------------------------------------- responder */

int cx_noise_ik_responder_hello(cx_noise_hs *hs,
                             const uint8_t s_sec[32], const uint8_t s_pub[32],
                             const uint8_t *in, size_t inlen,
                             uint8_t offer[257])
{
    cx_noise_hs_wipe(hs);
    if (inlen != 359) goto fail;
    for (int i = 0; i < 6; i++)
        if (in[i] != cx_noise_magic1[i]) goto fail;
    hs->role = ROLE_RESP;
    copy32(hs->s_sec, s_sec);
    copy32(hs->s_pub, s_pub);
    cx_noise_sym_init(&hs->sym, s_pub);
    copy32(hs->re, in + 6);
    cx_noise_mix_hash(&hs->sym, hs->re, 32);                     /* e  */
    if (mix_dh(&hs->sym, hs->s_sec, hs->re) != 0) goto fail;     /* es */
    if (cx_noise_decrypt_and_hash(&hs->sym, hs->rs, in + 38, 48) != 0)
        goto fail;                                               /* s  */
    if (mix_dh(&hs->sym, hs->s_sec, hs->rs) != 0) goto fail;     /* ss */
    if (cx_noise_decrypt_and_hash(&hs->sym, offer, in + 86, 273) != 0)
        goto fail;
    hs->stage = ST_HELLO_READ;
    return 0;
fail:
    cx_noise_hs_wipe(hs);
    cx_wipe(offer, 257);
    return -1;
}

int cx_noise_ik_responder_reply(cx_noise_hs *hs, uint8_t out[62],
                             const uint8_t *e_sec, const uint8_t choice[8],
                             cx_noise_keys *keys)
{
    if (hs->role != ROLE_RESP || hs->stage != ST_HELLO_READ) goto fail;
    if (ephemeral(hs, e_sec) != 0) goto fail;
    uint16_t pre = cx_noise_prefix(hs->s_pub);
    out[0] = (uint8_t)pre;
    out[1] = (uint8_t)(pre >> 8);
    out[2] = out[3] = out[4] = out[5] = 0xff;
    copy32(out + 6, hs->e_pub);
    cx_noise_mix_hash(&hs->sym, hs->e_pub, 32);                  /* e  */
    if (mix_dh(&hs->sym, hs->e_sec, hs->re) != 0) goto fail;     /* ee */
    if (mix_dh(&hs->sym, hs->e_sec, hs->rs) != 0) goto fail;     /* se */
    cx_noise_encrypt_and_hash(&hs->sym, out + 38, choice, 8);
    split(&hs->sym, ROLE_RESP, keys);
    copy32(keys->remote_static, hs->rs);
    cx_noise_hs_wipe(hs);
    return 0;
fail:
    cx_noise_hs_wipe(hs);
    cx_wipe(out, 62);
    return -1;
}
