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
both peers are authenticated, and past sessions stay secret after static keys
are stolen (forward secrecy), if **any one** of the three families holds.

HQC is the code-based slot by decision (Classic McEliece is out). Its shape is
the opposite of McEliece: small public keys, **large ciphertexts**. That has
three consequences that shape this design:

- The whole public triplet is 5730 B. It is still too big for an address, so
  the address carries a hash, but it is small enough to send inline and to fetch
  in one round trip (§4).
- Because initiator keys are small, the initiator can be authenticated with the
  full triplet too.
- Every HQC encapsulation puts ~9 KB in a flight, so handshakes are
  ~22 KB / ~20 KB: 51 + 47 fragments of 448 B, each sent twice and paced
  (§3.3).

HQC sizes are from the v5.0.0 specification as implemented by the `hqc-kem`
crate; FIPS 207 is still a draft and its final sizes MUST be re-checked.

**DECISION 1 — HQC level.** **HQC-192 (cat 3) proposed**, matching ML-KEM-768.
HQC-128 (cat 1: pk 2241, ct 4433) cuts the handshake bodies to 12724 / 11098 B:
30 + 26 fragments instead of 51 + 47. See the size table in §3.4.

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

-> e        send e.x25519 (32), e.mlkem_ek (1184), e.hqc_pk (4514); MixHash each
   es       MixKey(DH(e.x25519, rs.x25519))
   skem_L   (c,k) = MLKEM.Encaps(rs.mlkem);  send c (1088); MixHash(c); MixKey(k)
   skem_H   (c,k) = HQC.Encaps(rs.hqc);      send c (8978); MixHash(c); MixKey(k)
   s        EncryptAndHash(blob_I)           (5730 + 16)
   ss       MixKey(DH(s.x25519, rs.x25519))
   payload  EncryptAndHash(offer)            (257 + 16)

<- e        send re.x25519 (32); MixHash
   ee       MixKey(DH(re, e.x25519))
   se       MixKey(DH(re, s.x25519))
   ekem_L   (c,k) = MLKEM.Encaps(e.mlkem_ek); send c (1088); MixHash(c); MixKey(k)
   ekem_H   (c,k) = HQC.Encaps(e.hqc_pk);     send c (8978); MixHash(c); MixKey(k)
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
| Transport forward secrecy | ee | **triplet**: ee + ML-KEM + HQC ephemerals |
| Initiator identity hidden from passive observer | yes (under es) | yes, triplet (incl. harvest-now) |
| Responder identity on the wire | 15-bit prefix only | 15-bit prefix of `id` only |
| KCI resistance of transport | yes | yes |
| msg 1 replay | answered, cannot complete | same |
| Reply / request bytes | 62 / 359 | 42112 / 45696 incl. duplicates (< 1) |

### 3.3 Wire sizes, fragmentation, duplication and pacing

Before a connection exists there is no TU, so the pre-connection exchange
assumes one: every handshake, FragmentAck and KeyFetch datagram is at most
**448 bytes** (64 × 7). Probing has found a path that carried only 512 B, so
1200 B would fail outright. After the handshake, normal TU probing takes over.

ClientHello body (after the selector) is 21815 B; ServerHello body is 20188 B.
Each is zero-padded and split into fixed 434-byte slices, never IP-fragmented.
Because the sizes are fixed, the fragment counts are fixed (51 and 47), and the
**fragment index is carried in the six-byte selector / reply prefix** instead of
a header byte.

Selector block (all values odd because `magic1` is odd; arithmetic mod 2^48):

| Selector | Meaning |
|---|---|
| `magic1 + 2·i`, i = 0..50 | ClientHello fragment i |
| `magic1 + 2·(51 + i)`, i = 0..13 | KeyFetch request for piece i (§4) |
| `magic1 + 2·65` | FragmentAck for a ServerHello (initiator → responder) |

The address still carries only `magic1`; a responder recognises the selector
block by `(sel − magic1) mod 2^48` being even and below 132.

Reply prefixes (responder → initiator) are `sender_prefix[2] ‖ ff ff ff ‖ code`:
code 0x00..0x2e = ServerHello fragment 0..46, 0x40..0x4d = KeyFetch piece
0..13, 0x80 = FragmentAck for a ClientHello. A pending initiator or fetcher
recognises them; a connected endpoint tries ordinary AEAD admission first, as
for today's ServerHello.

| Datagram (448 B unless noted) | Range | Contents |
|---|---|---|
| ClientHello fragment i (51) | 0..6 | `magic1 + 2·i` |
| | 6..14 | `hs_id`: random per handshake attempt, fixed across retransmits |
| | 14..448 | slice i of the padded 22134-byte body |
| ServerHello fragment i (47) | 0..6 | reply prefix, code i |
| | 6..14 | echoed `hs_id` |
| | 14..448 | slice i of the padded 20398-byte body |
| FragmentAck (22 B) | 0..6 | ack selector or reply prefix code 0x80 |
| | 6..14 | `hs_id` |
| | 14..22 | u64 bitmap of fragments received so far |

ClientHello body: `e.x25519` 0..32, `e.mlkem_ek` 32..1216, `e.hqc_pk`
1216..5730, ML-KEM ct 5730..6818, HQC ct 6818..15796, encrypted `blob_I`
15796..21542, encrypted offer 21542..21815, zero padding 21815..22134 (outside
the Noise message). ServerHello body: `re` 0..32, ML-KEM ekem ct 32..1120, HQC
ekem ct 1120..10098, ML-KEM skem ct 10098..11186, HQC skem ct 11186..20164,
encrypted choice 20164..20188, zero padding 20188..20398.

**Duplication and pacing.** Every pre-connection datagram is sent twice, paced
at a fixed low rate (**DECISION 5**, proposed 1 Mbit/s = one 448-byte datagram
per 3.6 ms). The second copy of a flight follows the first whole copy
(0..N−1, then 0..N−1 again) rather than pairing copies (0, 0, 1, 1, …). Our
measurements show only independent random loss, so the order does not change
the delivery probability; it changes latency. With whole-copy order a loss-free
flight is complete after N datagrams, half the send time; with paired order the
last fragment's first copy goes out at slot 2N−1, so completion always takes the
whole send time. The half-flight gap between copies would also protect against
burst loss if a path ever showed it.

| | ClientHello | ServerHello |
|---|---:|---:|
| Datagrams incl. duplicates | 102 | 94 |
| Bytes on the wire | 45696 | 42112 |
| Send time at 1 Mbit/s | 366 ms | 337 ms |
| Gap between copies of a fragment | 183 ms | 168 ms |
| Whole flight arrives, 1% independent loss | 99.5% (60% without dup) | 99.5% (62%) |
| Whole flight arrives, 5% independent loss | 88.0% (7%) | 88.9% (9%) |

A receiver acts as soon as a flight is complete, usually after the first copy,
so a loss-free handshake costs about 183 + 168 = 351 ms of paced sending plus one
RTT, and at most ~0.7 s plus one RTT. A first connection adds KeyFetch (§4).

Rules:
- Retransmissions are byte-identical. If the flight is still incomplete one RTO
  after its last fragment arrived, the receiver sends one FragmentAck (22 B, smaller than
  anything it acknowledges) and the sender resends, duplicated and paced, only
  the missing fragments; with no FragmentAck it resends the whole flight.
- FragmentAcks are unauthenticated. A forged one can only suppress
  retransmission, which an on-path attacker could do by dropping packets anyway.
- The responder reassembles by (source IP, port, `hs_id`) in a bounded table
  (proposed: 4 per source IP, 256 total, 5 s lifetime, ~22 KB each, ~5.7 MB
  cap), ignores duplicate fragments, replies only after a complete, fully valid
  ClientHello, and never sends more bytes than it received (42112 < 45696).
- The initiator reassembles ServerHello for its one pending attempt only.

### 3.4 HQC use and remaining choices — **DECISIONS 2, 4, 5**

Flight body sizes (bytes) by HQC level and use of HQC:

| Variant | HQC-192 msg 1 / msg 2 | HQC-128 msg 1 / msg 2 |
|---|---:|---:|
| A. HQC in both statics, not ephemeral | 17301 / 11210 | 10483 / 6665 |
| B. A without HQC initiator auth | 17301 / 2232 | 10483 / 2232 |
| C. **Chosen**: A plus ephemeral HQC (triplet forward secrecy) | 21815 / 20188 | 12724 / 11098 |

2. **Initiator authentication uses the full triplet.** Dropping HQC from it
   would save ~9 KB in msg 2 but leave initiator authentication on X25519 +
   ML-KEM. msg 1 would not shrink because `blob_I` must be sent whole for the
   responder to compute `id_I`. Proposed: keep.
3. **Forward secrecy uses the full triplet** (decided, variant C). The initiator
   generates a fresh HQC keypair per handshake and the responder encapsulates to
   it, so a recorded session stays secret after both static keys are stolen
   unless all three families are broken. Cost over A: +4514 B in msg 1, +8978 B
   in msg 2, one HQC keygen + decaps for the initiator and one HQC encaps for the
   responder per handshake.
4. **Noise hash stays BLAKE2b** (existing code path); BLAKE3 is
   used only for identity hashing. Alternative: BLAKE3 for both.
5. **Pre-connection pacing rate** (§3.3): proposed 1 Mbit/s. Slower is gentler
   on thin paths but lengthens every handshake: at 250 kbit/s the two
   flights take ~2.8 s to send.

### 3.5 Cost per handshake and DoS

Responder: 1 ML-KEM decaps, 1 HQC decaps, 2 ML-KEM encaps, 2 HQC encaps, X25519
keygen + 4 DH, all before any proof that the initiator is genuine, for a
spoofable 22 KB input held in a reassembly table. Initiator: X25519, ML-KEM and
HQC keygen, 1 ML-KEM + 1 HQC encaps, 2 ML-KEM + 2 HQC decaps, 4 DH. Implementation must benchmark
these and bound handshake work and reassembly per source and globally. A
WireGuard-style stateless cookie under load is a follow-up, not part of v1.

## 4. Key discovery: `KeyFetch`

A client holding only an address must obtain the responder's 5730-byte `blob`.
The data is public and **self-authenticating** against `id`, so it is served in
plaintext by any STP endpoint for its own identities (and could be mirrored by
anyone — files, DNS, gossip — without trust).

```
Request   (magic1 + 2·(51+i))[6] ‖ nonce[8] ‖ id[32] ‖ zero padding to 448 B
Response  sender_prefix[2] ‖ ff ff ff ‖ (0x40+i) ‖ nonce[8] ‖ piece i[≤ 434]
```

- The blob is served as 14 pieces of 434 bytes (13 × 434 + 88). The piece index
  is in the selector and reply code, and the blob length is fixed by `magic1`,
  so no count or length field is needed.
- The client sends all 14 requests, each **twice**, paced like handshake
  fragments: one round trip plus ~100 ms of sending at 1 Mbit/s, 12544 B up,
  ~11.9 KB down. It concatenates the pieces and accepts the blob only if
  `derive_key(…, magic1 ‖ blob) == id`. A missing piece is re-requested alone;
  on a hash mismatch the client refetches everything once, then fails.
- **Anti-amplification.** Every request is padded to 448 bytes and gets at most
  one response datagram (≤ 448 B), so a spoofed request can never make the
  server send more than it received. Duplicated requests produce duplicated
  responses at the same 1:1 ratio. No cookie and no server state are needed.
- Dispatch: selectors and reply codes as in §3.3. A client accepts a response
  only for an outstanding `nonce`, which blocks off-path injection.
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
3. Pre-connection framing in `stp.rs`: the selector block and reply codes,
   448-byte fragments sent twice and paced, FragmentAck selective repeat and the
   bounded reassembly table, alongside the existing IK selector.
4. KeyFetch server and client, `PeerKeyStore`, connect integration.
5. `PROTOCOL.md`: normative text replacing this draft; loopback and WAN tests
   (loss on fragments and on fetch).
