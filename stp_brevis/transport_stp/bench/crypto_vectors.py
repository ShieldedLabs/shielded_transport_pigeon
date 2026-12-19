#!/usr/bin/env python3
"""Checks crypto_vectors output (stdin) against the `cryptography` package."""
import sys
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization

def h(s):
    return b"" if s == "-" else bytes.fromhex(s)

def x25519(sec, pub):
    try:
        k = X25519PrivateKey.from_private_bytes(sec)
        return k.exchange(X25519PublicKey.from_public_bytes(pub))
    except ValueError:  # all-zero result: cryptography refuses it
        return bytes(32)

bad = xs = aes = 0
end = False
for line in sys.stdin:
    f = line.split()
    if not f:
        continue
    if f[0] == "X":
        xs += 1
        sec, pub, o1, o2, st = h(f[1]), h(f[2]), h(f[3]), h(f[4]), f[5]
        want = x25519(sec, pub)
        if o1 != want or o2 != want or st != ("2" if any(want) else "3"):
            bad += 1
            if bad < 20:
                print("X MISMATCH", f[1], f[2], "got", f[3], f[4], st, "want", want.hex())
    elif f[0] == "A":
        aes += 1
        key, nonce, aad, pt, ct, tag, back = (h(x) for x in f[1:8])
        want = ChaCha20Poly1305(key).encrypt(nonce, pt, aad or None)
        if ct + tag != want or back != pt:
            bad += 1
            if bad < 20:
                print("A MISMATCH len", len(pt), "aad", len(aad), "ct_ok", ct == want[:-16], "tag_ok", tag == want[-16:], "back_ok", back == pt)
    elif f[0] == "END":
        end = True
    else:
        bad += 1
        print(line.rstrip()[:200])
print(f"x25519 {xs} aead {aes} bad {bad} end {end}")
sys.exit(0 if bad == 0 and end and xs and aes else 1)
