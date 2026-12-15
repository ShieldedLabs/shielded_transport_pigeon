# Post-quantum STP: KEM triplet, handshake and key discovery (DRAFT)

Status: design draft for review. Nothing here is implemented. Sizes assume the
proposed defaults in §1; items marked **DECISION** need a choice before code.

This fills the "magic1 dispatch boundary" contract in `PROTOCOL.md`: a new
selector whose address material is a **32-byte BLAKE3 identity hash**, not a raw
key, with its own flights, fragmentation and key-resolution rules.

## 1. The KEM triplet

| Family | Scheme | Public key | Ciphertext | Secret key |
|---|---|---:|---:|---:|
| Elliptic curve | X25519 (as DH, i.e. DHKEM) | 32 | 32 | 32 |
| Lattice | ML-KEM-768 (FIPS 203) | 1184 | 1088 | 64-byte seed `d‖z` |
| Code | HQC-192 (HQC v5.0.0 / FIPS 207 initial public draft) | 4514 | 8978 | 4602 |

All shared secrets are 32 bytes. Security goal: the session is confidential and
both peers are authenticated if **any one** of the three families holds. Forward
secrecy is the one place the triplet is not used by default (§3.4).

HQC is the code-based slot by decision (Classic McEliece is out). Its shape is
the opposite of McEliece: small public keys, **large ciphertexts**. That has
three consequences that shape this design:

- The whole public triplet is 5730 B. It is still too big for an address, so
  the address carries a hash, but it is small enough to send inline and to fetch
  in one round trip (§4).
- Because initiator keys are small, the initiator can be authenticated with the
  full triplet too.
- Every HQC encapsulation puts ~9 KB in a flight, so handshakes are
  ~17 KB / ~11 KB and need proper fragmentation with selective repeat (§3.3).

HQC sizes are from the v5.0.0 specification as implemented by the `hqc-kem`
crate; FIPS 207 is still a draft and its final sizes MUST be re-checked.

**DECISION 1 — HQC level.** **HQC-192 (cat 3) proposed**, matching ML-KEM-768.
HQC-128 (cat 1: pk 2241, ct 4433) cuts the handshake to ~10.5 KB / ~6.7 KB. See
the size table in §3.4.

Candidate crates (pure Rust, matching STP's no-C build and Cosmo target; not yet
evaluated): `ml-kem` 0.3.x (RustCrypto) or `libcrux-ml-kem` (formally verified)
for ML-KEM; `hqc-kem` 0.1.0-rc (RustCrypto-style, `no_std`, claims all official
KATs) for HQC. HQC's history of implementation timing attacks makes a constant-
time review of whichever HQC crate we take part of step 1. X25519 stays on
`curve25519-dalek`.

## 2. Identity and address

```
blob = x25519_pk[32] ‖ mlkem_ek[1184] ‖ hqc_pk[4514]                 (5730 B)
id   = BLAKE3.derive_key("STP PQ3 identity v1", magic1[6] ‖ blob)
```

- The STP address keeps its shape `[ip]:port:magic1:key`; under the PQ selector
  `key` is the 32-byte `id`. `STPAddress.key` stays a `Vec<u8>`.
- `id` commits to the selector (hence all parameter sets) and every byte of all
  three public keys. One level is enough now that the blob is small.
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
Protocol name `STP_pqIK3_25519+MLKEM768+HQC192_ChaChaPoly_BLAKE2b`; prologue =
the six-byte selector.

```
pre-message:  <- MixHash(id_R)                         responder identity hash

-> e        send e.x25519 (32), e.mlkem_ek (1184); MixHash each
   es       MixKey(DH(e.x25519, rs.x25519))
   skem_L   (c,k) = MLKEM.Encaps(rs.mlkem);  send c (1088); MixHash(c); MixKey(k)
   skem_H   (c,k) = HQC.Encaps(rs.hqc);      send c (8978); MixHash(c); MixKey(k)
   s        EncryptAndHash(blob_I)           (5730 + 16)
   ss       MixKey(DH(s.x25519, rs.x25519))
   payload  EncryptAndHash(offer)            (257 + 16)

<- e        send re.x25519 (32); MixHash
   ee       MixKey(DH(re, e.x25519))
   se       MixKey(DH(re, s.x25519))
   ekem     (c,k) = MLKEM.Encaps(e.mlkem_ek); send c (1088); MixHash(c); MixKey(k)
   skem_L   (c,k) = MLKEM.Encaps(s.mlkem_ek); send c (1088); MixHash(c); MixKey(k)
   skem_H   (c,k) = HQC.Encaps(s.hqc_pk);     send c (8978); MixHash(c); MixKey(k)
   payload  EncryptAndHash(choice)            (8 + 16)
```

The responder computes `id_I = derive_key(…, magic1 ‖ blob_I)` from the
decrypted `blob_I`; that is the peer identity exposed to the application, and
equals the initiator's own STP address key. Every KEM ciphertext and public key
enters `h`, and every shared secret enters `ck` by chained HKDF, so `ck` stays
secret if any one input secret does (the standard Noise / PQNoise combiner
argument); each payload tag binds the full transcript. The existing
`mix_key(&[u8; DHLEN])` already fits: every shared secret is 32 bytes.

### 3.1 Confirmation (third packet) is now load-bearing

KEMs give no static-static non-interactive key, so post-quantum initiator
authentication is **implicit**: only the holder of the initiator's static
secrets can derive the final keys. The responder learns this only from the first
AEAD-valid transport packet. STP already requires exactly this (the initiator
must send an authenticated data-class packet within 5 s; the responder enters
Connected only on AEAD success and sends no application traffic before). For
`pqIK3` that rule becomes a security requirement: the responder MUST NOT report
the peer identity, deliver data, or treat the offer as authenticated before
confirmation.

### 3.2 Properties compared with today's Noise IK

| Property | Noise IK (today) | pqIK3 |
|---|---|---|
| Flights before initiator may send data | 1 RTT | 1 RTT (after key is cached; §4) |
| Responder authenticated to initiator | at msg 2 (es, se) | at msg 2, **triplet** (es + ML-KEM + HQC) |
| Initiator authenticated, classical attacker | at msg 1 (ss), KCI-weak | same (ss kept) |
| Initiator authenticated, quantum attacker | broken | at confirmation packet, **triplet** (se + ML-KEM + HQC) |
| msg 1 payload confidentiality | to responder static, no FS | same, triplet |
| Transport forward secrecy | ee | ee + ML-KEM ephemeral |
| Initiator identity hidden from passive observer | yes (under es) | yes, triplet (incl. harvest-now) |
| Responder identity on the wire | 15-bit prefix only | 15-bit prefix of `id` only |
| KCI resistance of transport | yes | yes |
| msg 1 replay | answered, cannot complete | same |
| Reply / request bytes | 62 / 359 | 11370 / 17550 (< 1) |

### 3.3 Wire sizes and fragmentation

ClientHello body (after the selector) is 17301 B; ServerHello body is 11210 B.
Both far exceed the 1232-byte IPv6-minimum UDP payload, so flights are split
into equal-sized datagrams (zero-padded body), never IP-fragmented:

| Datagram | Range | Contents |
|---|---|---|
| ClientHello fragment (15 × 1170 B) | 0..6 | selector |
| | 6..14 | `hs_id`: random per handshake attempt, fixed across retransmits |
| | 14 | fragment index (0..14) |
| | 15 | fragment count (15) |
| | 16..1170 | 1154-byte slice of the padded 17310-byte body |
| ServerHello fragment (10 × 1137 B) | 0..6 | reply prefix |
| | 6..14 | echoed `hs_id` |
| | 14, 15 | index, count (10) |
| | 16..1137 | 1121-byte slice of the 11210-byte body |
| FragmentAck (18 B) | 0..6 | selector or reply prefix of the flight being acknowledged |
| | 6..14 | `hs_id` |
| | 14..18 | u32 bitmap of fragments received so far |

ClientHello body: `e.x25519` 0..32, `e.mlkem_ek` 32..1216, ML-KEM ct
1216..2304, HQC ct 2304..11282, encrypted `blob_I` 11282..17028, encrypted offer
17028..17301, zero padding 17301..17310 (outside the Noise message).
ServerHello body: `re` 0..32, ekem ct 32..1120, ML-KEM skem ct 1120..2208, HQC
skem ct 2208..11186, encrypted choice 11186..11210.

Rules:
- A flight of 15 datagrams loses at least one about 14% of the time at 1% loss,
  so retransmission is **selective**: a receiver holding an incomplete flight
  answers each arriving fragment with at most one FragmentAck (18 B, always
  smaller than what it acknowledges); the sender's retransmit timer resends only
  fragments not yet acknowledged, or all of them if it has no FragmentAck.
  Retransmitted fragments are byte-identical.
- FragmentAcks are unauthenticated. A forged one can only suppress
  retransmission, which an on-path attacker could do by dropping packets anyway.
- The responder reassembles by (source IP, port, `hs_id`) in a bounded table
  (proposed: 4 per source IP, 256 total, 5 s lifetime, ~17 KB each, ~4.4 MB
  cap), replies only after a complete, fully valid ClientHello, and never sends
  more bytes than it received. A malformed set produces no response.
- The initiator reassembles ServerHello for its one pending attempt only.

### 3.4 Deliberate limits — **DECISIONS 2–4**

Flight body sizes (bytes) by HQC level and use of HQC:

| Variant | HQC-192 msg 1 / msg 2 | HQC-128 msg 1 / msg 2 |
|---|---:|---:|
| A. **Proposed**: HQC in both statics, not ephemeral | 17301 / 11210 | 10483 / 6665 |
| B. A without HQC initiator auth | 17301 / 2232 | 10483 / 2232 |
| C. A plus ephemeral HQC (triplet forward secrecy) | 21815 / 20188 | 12724 / 11098 |

2. **Initiator authentication uses the full triplet** (variant A). Dropping HQC
   from it (B) saves ~9 KB in msg 2 but leaves initiator authentication on
   X25519 + ML-KEM. msg 1 is unchanged because `blob_I` must be sent whole for
   the responder to compute `id_I`.
3. **Forward secrecy is X25519 + ML-KEM** (no ephemeral HQC). Adding it (C)
   costs ~4.5 KB in msg 1 and ~9 KB in msg 2, and an HQC keygen per handshake.
   Without it, the HQC static encapsulation still protects recorded traffic
   until the responder's static key is also stolen.
4. **Noise hash stays BLAKE2b** (existing code path); BLAKE3 is
   used only for identity hashing. Alternative: BLAKE3 for both.

### 3.5 Cost per handshake and DoS

Responder: 1 ML-KEM decaps, 1 HQC decaps, 2 ML-KEM encaps, 1 HQC encaps, X25519
keygen + 4 DH, all before any proof that the initiator is genuine, for a
spoofable 17 KB input held in a reassembly table. Implementation must benchmark
these and bound handshake work and reassembly per source and globally. A
WireGuard-style stateless cookie under load is a follow-up, not part of v1.

## 4. Key discovery: `KeyFetch`

A client holding only an address must obtain the responder's 5730-byte `blob`.
The data is public and **self-authenticating** against `id`, so it is served in
plaintext by any STP endpoint for its own identities (and could be mirrored by
anyone — files, DNS, gossip — without trust).

```
Request   selector_fetch[6] ‖ nonce[8] ‖ id[32] ‖ piece[1] ‖ zero padding to 1200 B
Response  fetch_prefix[6] ‖ nonce[8] ‖ piece[1] ‖ count[1] ‖ len[u16] ‖ data[len ≤ 1024]
```

- The blob is served as 1024-byte pieces: 6 for HQC-192 (5 × 1024 + 610), 4 for
  HQC-128. The selector fixes the blob length, so the client knows the count.
- The client sends one request per piece **all at once**: one round trip, 7.2 KB
  up, ~5.8 KB down. It concatenates the pieces and accepts the blob only if
  `derive_key(…, magic1 ‖ blob) == id`. A missing piece is re-requested alone;
  on a hash mismatch the client refetches everything once, then fails.
- **Anti-amplification.** Every request is padded to 1200 bytes and gets at most
  one response datagram (≤ 1042 B), so a spoofed request can never make the
  server send more than it received. No cookie and no server state are needed.
- Dispatch: requests use a dedicated odd selector; responses use
  `0xfffffffe0000 | sender_prefix` (bytes 2..5 = `fe ff ff ff`, distinct from
  ServerHello's `ff ff ff ff`). A client accepts a response only for an
  outstanding `nonce`, which blocks off-path injection.
- Servers rate limit fetch responses per source IP. Unknown `id` or malformed
  request: no reply.
- Privacy: the fetch reveals which server identity a client is about to contact
  (already visible from the destination); it carries nothing about the client.

### 4.1 Cache

- Keyed by `id`. Entries are immutable (5.7 KB each); no expiry or invalidation
  is needed.
- Library API (proposed): a `PeerKeyStore` trait (`get(id)`, `put(id, blob)`),
  a default bounded in-memory store, an optional directory store
  (`<hex id>.stpkey` = `blob`, re-verified against `id` on load), and
  `preload_peer_key(blob)` for keys distributed out of band. `IdentityKeyPair`
  exports its `public_key_blob()` for that.
- `try_connect(address)` with a cache miss runs KeyFetch, then the handshake; a
  fetch failure is reported as a distinct connect failure.
- A responder learns `blob_I` in every ClientHello, so it MAY add confirmed
  initiators to its own cache: a later connection in the other direction then
  needs no fetch.
- Parsed keys (ML-KEM `ek` with the FIPS 203 modulus check, HQC pk) are cached in
  memory per peer, not re-parsed per handshake.

## 5. Implementation plan (after the decisions above)

1. Crate evaluation: KATs for the ML-KEM and HQC candidates, a constant-time
   review of the HQC crate, timings of keygen / encaps / decaps on Linux x86-64,
   aarch64 and macOS, and a Cosmo build.
2. `pq3` crypto module: identity keypair, `blob`/`id` hashing, the `pqIK3` state
   machine on the existing Noise symmetric state, with test vectors.
3. Handshake fragmentation with FragmentAck selective repeat and the bounded
   reassembly table in `stp.rs`, under a new selector, alongside the existing IK
   selector.
4. KeyFetch server and client, `PeerKeyStore`, connect integration.
5. `PROTOCOL.md`: normative text replacing this draft; loopback and WAN tests
   (loss on fragments and on fetch).
