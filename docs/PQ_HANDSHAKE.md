# Post-quantum STP: KEM triplet, handshake and key discovery (DRAFT)

Status: design draft for review. Nothing here is implemented. Sizes assume the
proposed defaults in §1; items marked **DECISION** need a choice before code.

This fills the "magic1 dispatch boundary" contract in `PROTOCOL.md`: a new
selector whose address material is a **32-byte BLAKE3 identity hash**, not a raw
key, with its own flights, fragmentation and key-resolution rules.

## 1. The KEM triplet

| Family | Scheme | Public key | Ciphertext | Secret (stored as) |
|---|---|---:|---:|---|
| Elliptic curve | X25519 (as DH, i.e. DHKEM) | 32 | 32 | 32-byte scalar |
| Lattice | ML-KEM-768 (FIPS 203) | 1184 | 1088 | 64-byte seed `d‖z` |
| Code | Classic McEliece `mceliece460896f` | 524160 | 156 | 32-byte seed (expanded 13608 B kept in RAM) |

Security goal: the session is confidential and authenticated if **any one** of
the three families holds (for the responder-static part; see §3.4 for the
ephemeral and initiator parts).

Why Classic McEliece rather than HQC for the code-based slot: McEliece has the
longest cryptanalytic record of any PQ family and **tiny ciphertexts** (156 B),
so ClientHello stays small; its cost is a huge public key — exactly what a
hash-in-the-address + fetch-and-cache design absorbs. HQC (NIST's 2025
code-based pick) has small keys (2.2–7.2 KB) but 4.4–14.4 KB ciphertexts that
would land in every handshake.

**DECISION 1 — parameter sets.**
- McEliece: `348864f` (cat 1, 261 KB key, 96 B ct), **`460896f` (cat 3, 512 KB,
  156 B) — proposed**, `6688128f` (cat 5, 1 MB, 208 B).
- ML-KEM: **768 — proposed** (matches X25519MLKEM768 / X-Wing deployment), or
  1024 (CNSA 2.0; +480 B per key, +480 B per ct).

Candidate crates (pure Rust, matching STP's no-C stance; not yet evaluated):
`ml-kem` 0.3.x (RustCrypto) or `libcrux-ml-kem` (formally verified),
`classic-mceliece-rust` 3.x. X25519 stays on `curve25519-dalek`.

## 2. Identity and address

```
head      = x25519_pk[32] ‖ mlkem_ek[1184] ‖ mce_root[32]            (1248 B)
P_i       = BLAKE3(mce_pk[1024·i .. min(1024·(i+1), len)])          i = 0..511
mce_root  = BLAKE3.derive_key("STP PQ3 McEliece piece list v1", P_0 ‖ … ‖ P_511)
id        = BLAKE3.derive_key("STP PQ3 identity v1", magic1[6] ‖ head)
```

- The STP address keeps its shape `[ip]:port:magic1:key`; under the PQ selector
  `key` is the 32-byte `id`. `STPAddress.key` stays a `Vec<u8>`.
- `id` commits to the selector (hence all parameter sets), both small keys and,
  through the piece list, every byte of the McEliece key.
- The two-level structure lets a client verify the McEliece key **piece by
  piece** (§4) and lets a peer prove its identity from `head` alone, without
  shipping 512 KB (§3).
- `sender_prefix = low_u16(id) << 1`. Simultaneous-initiation tie-break and
  replacement authentication compare/check the full 32-byte `id`s.
- Keys are content-addressed: a cached key never goes stale. Rotating an
  identity means a new address.

## 3. Handshake: `pqIK3`

Shape follows PQNoise's `pqIK` (Angel, Dowling, Hülsing, Schwabe, Weber, CCS
2022), extended to the triplet and keeping Noise IK's DH tokens so that the
classical properties of today's handshake are retained exactly.

Symmetric state: unchanged Noise machinery (`ChaChaPoly`, `BLAKE2b`,
MixHash/MixKey/EncryptAndHash, Split, then one REKEY per direction as today).
Protocol name `STP_pqIK3_25519+MLKEM768+McEliece460896f_ChaChaPoly_BLAKE2b`;
prologue = the six-byte selector.

```
pre-message:  <- MixHash(id_R)                         responder identity hash

-> e        send e.x25519 (32), e.mlkem_ek (1184); MixHash each
   es       MixKey(DH(e.x25519, rs.x25519))
   skem_L   (c,k) = MLKEM.Encaps(rs.mlkem);   send c (1088); MixHash(c); MixKey(k)
   skem_C   (c,k) = McEliece.Encaps(rs.mce);  send c (156);  MixHash(c); MixKey(k)
   s        EncryptAndHash(head_I)            (1248 + 16)
   ss       MixKey(DH(s.x25519, rs.x25519))
   payload  EncryptAndHash(offer)             (257 + 16)

<- e        send re.x25519 (32); MixHash
   ee       MixKey(DH(re, e.x25519))
   se       MixKey(DH(re, s.x25519))
   ekem     (c,k) = MLKEM.Encaps(e.mlkem_ek); send c (1088); MixHash(c); MixKey(k)
   skem     (c,k) = MLKEM.Encaps(s.mlkem_ek); send c (1088); MixHash(c); MixKey(k)
   payload  EncryptAndHash(choice)            (8 + 16)
```

The responder computes `id_I = derive_key(…, magic1 ‖ head_I)` from the
decrypted `head_I`; that is the peer identity exposed to the application, and
equals the initiator's own STP address key. Every KEM ciphertext and public key
enters `h`, and every shared secret enters `ck` by chained HKDF, so `ck` stays
secret if any one input secret does (the standard Noise / PQNoise combiner
argument); each payload tag binds the full transcript.

### 3.1 Confirmation (third packet) is now load-bearing

KEMs give no static-static non-interactive key, so post-quantum initiator
authentication is **implicit**: only the holder of `s.mlkem` (and `s.x25519`
via `se`) can derive the final keys. The responder learns this only from the
first AEAD-valid transport packet. STP already requires exactly this (the
initiator must send an authenticated data-class packet within 5 s; the
responder enters Connected only on AEAD success and sends no application traffic
before). For `pqIK3` that rule becomes a security requirement: the responder
MUST NOT report the peer identity, deliver data, or treat the offer as
authenticated before confirmation.

### 3.2 Properties compared with today's Noise IK

| Property | Noise IK (today) | pqIK3 |
|---|---|---|
| Flights before initiator may send data | 1 RTT | 1 RTT (after key is cached; §4) |
| Responder authenticated to initiator | at msg 2 (es, se) | at msg 2, **triplet** (es + ML-KEM + McEliece) |
| Initiator authenticated, classical attacker | at msg 1 (ss), KCI-weak | same (ss kept) |
| Initiator authenticated, quantum attacker | broken | at confirmation packet (se + ML-KEM skem) |
| msg 1 payload confidentiality | to responder static, no FS | same, triplet (PQ) |
| Transport forward secrecy | ee | ee + ML-KEM ephemeral |
| Initiator identity hidden from passive observer | yes (under es) | yes, under es + ML-KEM + McEliece (PQ, incl. harvest-now) |
| Responder identity on the wire | 15-bit prefix only | 15-bit prefix of `id` only |
| KCI resistance of transport | yes | yes |
| msg 1 replay | answered, cannot complete | same |
| Amplification (reply/request bytes) | 62/359 | ~2.3 KB / ~4.1 KB (< 1) |

### 3.3 Wire sizes and fragmentation

ClientHello body (after the selector) is 3997 B; ServerHello body is 2232 B.
Both exceed the 1232-byte IPv6-minimum UDP payload, so flights are fragmented
into equal-sized datagrams (zero-padded body), never IP-fragmented:

| Datagram | Range | Contents |
|---|---|---|
| ClientHello fragment (4 × 1016 B) | 0..6 | selector |
| | 6..14 | `hs_id`: random per handshake attempt, fixed across retransmits |
| | 14 | fragment index (0..3) |
| | 15 | fragment count (4) |
| | 16..1016 | 1000-byte slice of the padded 4000-byte body |
| ServerHello fragment (2 × 1132 B) | 0..6 | reply prefix |
| | 6..14 | echoed `hs_id` |
| | 14, 15 | index, count (2) |
| | 16..1132 | 1116-byte slice of the 2232-byte body |

ClientHello body: `e.x25519` 0..32, `e.mlkem_ek` 32..1216, ML-KEM ct
1216..2304, McEliece ct 2304..2460, encrypted `head_I` 2460..3724, encrypted
offer 3724..3997, zero padding 3997..4000 (outside the Noise message). ServerHello
body: `re` 0..32, ekem ct 32..1120, skem ct 1120..2208, encrypted choice
2208..2232.

Rules: retransmission resends every fragment byte-identically. The responder
reassembles by (source IP, port, `hs_id`) in a bounded table (proposed: 4 per
source IP, 1024 total, 5 s lifetime, ~4 KB each), replies only after a complete,
fully valid ClientHello, and never sends more bytes than it received. Fragments
add no state outside that table; a malformed set produces no response.

### 3.4 Deliberate limits — **DECISIONS 2–4**

2. **Initiator authentication is X25519 + ML-KEM, not the full triplet.** The
   responder would need the initiator's 512 KB McEliece key: either sent in
   every ClientHello, or fetched and cached by the responder — which costs
   memory per client and, if fetched in plaintext, reveals the initiator's
   identity to observers (losing IK's identity hiding). Proposed: dual for
   initiator auth. Alternative: an optional extra encrypted flight where the
   responder requests the initiator's McEliece key inside the handshake, only
   when not cached.
3. **Forward secrecy is X25519 + ML-KEM.** An ephemeral McEliece is impractical
   (slow keygen, 512 KB). An ephemeral HQC-128 would add ~2.2 KB to msg 1 and
   ~4.4 KB to msg 2. Proposed: no; the McEliece static encapsulation already
   protects recorded traffic until the responder's static key is also stolen.
4. **Noise hash stays BLAKE2b** (existing, audited code path); BLAKE3 is used
   only for identity and key-piece hashing. Alternative: BLAKE3 for both.

### 3.5 Cost per handshake and DoS

Responder: 1 ML-KEM decaps, 1 McEliece decaps, 2 ML-KEM encaps, X25519 keygen
+ 4 DH, all before any proof that the initiator is genuine — a bigger bill than
today's IK for a spoofable 4 KB input. Implementation must benchmark these and
bound handshake work per source and globally. A WireGuard-style stateless cookie
reply under load is a follow-up, not part of v1.

## 4. Key discovery: `KeyFetch`

A client holding only an address must obtain the responder's `head` and McEliece
key. The data is public and **self-authenticating** against `id`, so it is
served in plaintext by any STP endpoint for its own identities (and could be
mirrored by anyone — files, DNS, gossip — without trust).

Objects served per identity:

| Object | Bytes | Verified against |
|---|---:|---|
| 0 head | 1248 | `id` (once complete) |
| 1 piece list `P_0..P_511` | 16384 | `mce_root` in head (once complete) |
| 2 McEliece key | 524160 | each 1024-byte piece against `P_i` |

Every response carries at most 1024 data bytes at a 1024-aligned offset.

```
Request   selector_fetch[6] ‖ nonce[8] ‖ id[32] ‖ object[1] ‖ piece[u32] ‖ count[1]
          ‖ cookie[16] ‖ zero padding
Response  fetch_prefix[6] ‖ nonce[8] ‖ object[1] ‖ piece[u32] ‖ len[u16] ‖ data[len]
          ‖ cookie[16]
```

- Dispatch: requests use a dedicated odd selector; responses use
  `0xfffffffe0000 | sender_prefix` (bytes 2..5 = `fe ff ff ff`, distinct from
  ServerHello's `ff ff ff ff`). A client accepts a response only for an
  outstanding `nonce` (blocks off-path injection).
- **Anti-amplification.** A request without a valid cookie MUST be padded to
  1200 bytes and gets at most one response datagram (≤ 1061 B): ratio < 1,
  stateless. Every response includes a cookie
  `trunc16(BLAKE3.keyed(server_secret, src_ip ‖ src_port ‖ minute))`, valid for
  the current and previous minute. A request with a valid cookie needs no
  padding and may ask for `count` ≤ 16 consecutive pieces.
- The client keeps a bounded window of requests in flight, retries on timeout,
  verifies as described, and fails the connect after a deadline. Servers rate
  limit fetch egress per source IP. Unknown `id` or malformed request: no reply.
- Full fetch at `460896f`: 530 response datagrams, ~560 KB down, ~35 requests
  with cookies. Once per peer identity, ever.
- Privacy: the fetch reveals which server identity a client is about to contact
  (already visible from the destination); it carries nothing about the client.

### 4.1 Cache

- Keyed by `id`. Entries are immutable; no expiry or invalidation is needed.
- Library API (proposed): a `PeerKeyStore` trait (`get(id)`, `put(id, blob)`),
  a default bounded in-memory store, an optional directory store
  (`<hex id>.stpkey` = `head ‖ mce_pk`, re-verified against `id` on load —
  ~1 ms of BLAKE3), and `preload_peer_key(blob)` for keys distributed out of
  band. `IdentityKeyPair` exports its `public_key_blob()` for that.
- `try_connect(address)` with a cache miss runs KeyFetch, then the handshake;
  a fetch failure is reported as a distinct connect failure.
- Expanded keys (parsed ML-KEM `ek` with the FIPS 203 modulus check, McEliece
  matrix) are cached in memory per peer, not re-parsed per handshake.

## 5. Implementation plan (after the decisions above)

1. Crate evaluation: KATs for ML-KEM and McEliece candidates, timings of keygen /
   encaps / decaps on Linux x86-64, aarch64 and macOS, and a Cosmo build.
2. `pq3` crypto module: identity keypair (seeds → expanded), `head`/`id`/piece
   hashing, the `pqIK3` state machine on the existing Noise symmetric state, with
   test vectors.
3. Handshake fragmentation and the bounded reassembly table in `stp.rs`, under a
   new selector, alongside the existing IK selector.
4. KeyFetch server and client, cookie, `PeerKeyStore`, connect integration.
5. `PROTOCOL.md`: normative text replacing this draft; loopback and WAN tests
   (loss on fragments and on fetch).
