# Post-quantum STP: KEM triplet, handshake and key discovery

Status: design rationale. Implemented as selector pqIK3 in `stp_rust/src/pq3.rs`,
`stp_rust/src/pq_wire.rs` and `stp_rust/src/stp.rs`; the normative wire specification is the
"pqIK3 post-quantum handshake" section of `PROTOCOL.md`, which wins where the
two differ. Sizes assume the parameter sets in §1. All design decisions are
taken (§1, §3.4).

This fills the "magic1 dispatch boundary" contract in `PROTOCOL.md`: a new
selector whose address material is a **32-byte BLAKE3 identity hash**, not a raw
key, with its own flights, fragmentation and key-resolution rules.

## 1. The KEM triplet

| Family | Scheme | Public key | Ciphertext | Secret key |
|---|---|---:|---:|---:|
| Elliptic curve | X25519 (as DH, i.e. DHKEM) | 32 | 32 | 32 |
| Lattice | ML-KEM-768 (FIPS 203) | 1184 | 1088 | 64-byte seed `d‖z` |
| Code | HQC-128 (HQC v5.1.0, ShieldedLabs/KEMs fork of RustCrypto hqc-kem) | 2241 | 4433 | 32 (seed) |

All shared secrets are 32 bytes. Security goal: the session is confidential and
both peers are authenticated, and past sessions stay secret after static keys
are stolen (forward secrecy), if **any one** of the three families holds.

HQC is the code-based slot by decision (Classic McEliece is out). Its shape is
the opposite of McEliece: small public keys, **large ciphertexts**. That has
three consequences that shape this design:

- The whole public triplet is 3457 B. It is still too big for an address, so
  the address carries a hash, but it is small enough to send inline and to fetch
  in one round trip (§4).
- Because initiator keys are small, the initiator can be authenticated with the
  full triplet too.
- Every HQC encapsulation puts ~4.4 KB in a flight, so handshakes are
  ~13 KB / ~11 KB: 30 + 26 fragments of 448 B, each sent up to three times
  at 20, 0.8 and 0.08 Mbit/s with 10 ms gaps (§3.3).

HQC sizes are from the v5.0.0 specification as implemented by the `hqc-kem`
crate; FIPS 207 is still a draft and its final sizes MUST be re-checked.

**Parameter levels (decided): ML-KEM-768 (cat 3) and HQC-128 (cat 1).**
ML-KEM is the primary post-quantum defence and stays at the deployment norm
(768); ML-KEM-512 would save only 4 fragments. HQC is the independent backup;
NIST rates HQC-128 secure on its own, and it cuts the handshake from 51 + 47 to
30 + 26 fragments compared with HQC-192 (pk 4514, ct 8978). See §3.4.

Candidate crates (pure Rust, matching STP's no-C build and Cosmo target; not yet
evaluated): `ml-kem` 0.3.x (RustCrypto) or `libcrux-ml-kem` (formally verified)
for ML-KEM; `hqc-kem` 0.1.0-rc (RustCrypto-style, `no_std`, claims all official
KATs) for HQC. HQC's history of implementation timing attacks makes a constant-
time review of whichever HQC crate we take part of step 1. X25519 stays on
`curve25519-dalek`.

## 2. Identity and address

```
blob = x25519_pk[32] ‖ mlkem_ek[1184] ‖ hqc_pk[2241]                 (3457 B)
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

Symmetric state: Noise machinery (MixHash/MixKey/EncryptAndHash, Split, then
one REKEY per direction as today) with `ChaChaPoly` and **BLAKE3** as HASH:
HASHLEN = 32, BLOCKLEN = 64, HMAC-BLAKE3 inside Noise's HKDF, exactly as the
Noise spec defines HASH-based HKDF. BLAKE3 is then the only hash in the
protocol (identity, handshake). Decided: Noise IK (`0xa91aaca6f0f9`, BLAKE2b)
stays supported alongside the PQ selector and is removed in a future version;
nothing new uses BLAKE2.
Protocol name `STP_pqIK3_25519+MLKEM768+HQC128_ChaChaPoly_BLAKE3`; prologue =
the six-byte selector.

```
pre-message:  <- MixHash(id_R)                         responder identity hash

-> e        send e.x25519 (32), e.mlkem_ek (1184), e.hqc_pk (2241); MixHash each
   es       MixKey(DH(e.x25519, rs.x25519))
   skem_L   (c,k) = MLKEM.Encaps(rs.mlkem);  send c (1088); MixHash(c); MixKey(k)
   skem_H   (c,k) = HQC.Encaps(rs.hqc);      send c (4433); MixHash(c); MixKey(k)
   s        EncryptAndHash(blob_I)           (3457 + 16)
   ss       MixKey(DH(s.x25519, rs.x25519))
   payload  EncryptAndHash(offer)            (513 + 16)

<- e        send re.x25519 (32); MixHash
   ee       MixKey(DH(re, e.x25519))
   se       MixKey(DH(re, s.x25519))
   ekem_L   (c,k) = MLKEM.Encaps(e.mlkem_ek); send c (1088); MixHash(c); MixKey(k)
   ekem_H   (c,k) = HQC.Encaps(e.hqc_pk);     send c (4433); MixHash(c); MixKey(k)
   skem_L   (c,k) = MLKEM.Encaps(s.mlkem_ek); send c (1088); MixHash(c); MixKey(k)
   skem_H   (c,k) = HQC.Encaps(s.hqc_pk);     send c (4433); MixHash(c); MixKey(k)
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
| Reply / request bytes | 62 / 359 | ≤ 2.6 per complete ClientHello (34944 / 13440, §3.3) |

### 3.3 Wire sizes, fragmentation, copies and pacing

Before a connection exists there is no TU, so the pre-connection exchange
assumes one: **every datagram of messages 1–4 is exactly 448 bytes** (64 × 7),
zero-padded where its content is shorter. The first client message is an
ordinary STP packet at the mandatory initial TU of 175 bytes (PROTOCOL.md). Probing has found a path that carried only 512 B, so
1200 B would fail outright. After the handshake, normal TU probing takes over.

ClientHello body (after the selector) is 12980 B; ServerHello body is 11098 B.
The offer is a count byte (1..64) and 64 little-endian u64 application-ID slots,
513 B (Noise IK keeps its 257-byte, 32-slot offer). Before 10.0.0 the pqIK3 offer
had 32 slots and the body was 12724 B; selector and protocol name are unchanged,
so this is a flag day: a pre-10.0.0 pqIK3 peer and a 10.0.0 peer cannot complete
a handshake (the responder's AEAD/length check fails silently and the initiator
times out).
Each is zero-padded and split into fixed 434-byte slices, never IP-fragmented.
Because the sizes are fixed, the fragment counts are fixed (30 and 26), and the
**fragment index is carried in the six-byte selector / reply prefix** instead of
a header byte.

**The five messages.** Everything a first connection sends, in order:

| # | Message | Direction | Datagrams | Bytes |
|---:|---|---|---:|---:|
| 1 | KeyFetchRequest | C → S | 1 | 448 |
| 2 | KeyFetchResponse | S → C | 8 | 3584 |
| 3 | ClientHello | C → S | 30 | 13440 |
| 4 | ServerHello | S → C | 26 | 11648 |
| 5 | First client message | C → S | 1 | 175 (initial TU) |

1 and 2 are skipped when the key is cached (§4.1). 5 is the first AEAD-valid
transport packet under the new keys (the confirmation, §3.1); everything after
it is ordinary STP. There are no other message types: no acknowledgements, no
cookies.

**`magic1` = `0x50c19a1dbb89`** (on the wire, little-endian:
`89 bb 1d 9a c1 50`). It was drawn at random, odd as every selector must be.
The 31 selectors it starts, `0x50c19a1dbb89` to `0x50c19a1dbbc5`, all differ only
in byte 0 (`0x89` to `0xc5`, no carry into byte 1), and none collides with the
selectors `0xa91aaca6f0f9` (Noise IK) and `0x1f34a6ae39ab` (reserved; formerly
developer plaintext, removed in 9.0.0).

Selector block (all values odd because `magic1` is odd):

| Selector | Meaning |
|---|---|
| `magic1 + 2·i`, i = 0..29 | ClientHello fragment i |
| `magic1 + 2·30` | KeyFetchRequest (§4) |

The address still carries only `magic1`; a responder recognises the selector
block by bytes 1..5 equal to `bb 1d 9a c1 50` and byte 0 odd in `0x89..0xc5`,
i.e. `sel − magic1` even and at most 60.

Reply prefixes (responder → initiator) are `sender_prefix[2] ‖ ff ff ff ‖ code`:
code 0x00..0x19 = ServerHello fragment 0..25, 0x40..0x47 = KeyFetchResponse
fragment 0..7. A pending initiator or fetcher
recognises them; a connected endpoint tries ordinary AEAD admission first, as
for today's ServerHello. Code 0xff (all four bytes `ff`) stays today's IK
ServerHello.

**Packet catalogue.** Every datagram of the PQ selector, with its id as it
appears in bytes 0..6 (`sp` = the sender's 2-byte `sender_prefix`):

| Packet | Direction | Bytes 0..6 on the wire | Index / code | Count | Size |
|---|---|---|---|---:|---:|
| KeyFetchRequest | C → S | `c5 bb 1d 9a c1 50` | — | 1 | 448 |
| KeyFetchResponse fragment i | S → C | `sp ff ff ff 40+i` (`40`..`47`) | i = 0..7 | 8 | 448 |
| ClientHello fragment i | C → S | `89+2i bb 1d 9a c1 50` (`89`..`c3`) | i = 0..29 | 30 | 448 |
| ServerHello fragment i | S → C | `sp ff ff ff i` (`00`..`19`) | i = 0..25 | 26 | 448 |
| First client message | C → S | `sp` (bit zero clear) ‖ counter[4] | — | 1 | 175 (initial TU) |
| Later connected packets | both | `sp` (bit zero clear) ‖ counter[4] | — | — | per TU |

**Which messages are copied.** KeyFetchResponse, ClientHello and ServerHello
(messages 2, 3 and 4) are sent in three copies at 20 / 0.8 / 0.08 Mbit/s,
with a 10 ms idle gap before copies 2 and 3.
The first client message (5) is sent once; KeyFetchRequest (1) is resent every
200 ms until a response fragment arrives.

| Datagram (448 B unless noted) | Range | Contents |
|---|---|---|
| ClientHello fragment i (30) | 0..6 | `magic1 + 2·i` |
| | 6..14 | `hs_id`: random per handshake attempt, fixed across retransmits |
| | 14..448 | slice i of the padded 13020-byte body |
| ServerHello fragment i (26) | 0..6 | reply prefix, code i |
| | 6..14 | echoed `hs_id` |
| | 14..448 | slice i of the padded 11284-byte body |

ClientHello body: `e.x25519` 0..32, `e.mlkem_ek` 32..1216, `e.hqc_pk`
1216..3457, ML-KEM ct 3457..4545, HQC ct 4545..8978, encrypted `blob_I`
8978..12451, encrypted offer 12451..12980, zero padding 12980..13020 (outside
the Noise message). ServerHello body: `re` 0..32, ML-KEM ekem ct 32..1120, HQC
ekem ct 1120..5553, ML-KEM skem ct 5553..6641, HQC skem ct 6641..11074,
encrypted choice 11074..11098, zero padding 11098..11284.

**Three copies, decreasing rate.** Messages 2, 3 and 4 are each sent three
times, each whole copy (0..N−1) after the previous one, at decreasing paced
rates: **copy 1 at 20 Mbit/s, copy 2 at 0.8 Mbit/s, copy 3 at 0.08 Mbit/s** (one
448-byte datagram per 0.1792 ms, 4.48 ms and 44.8 ms), with a **10 ms** idle gap
before copy 2 and before copy 3. Copy 2 plus 28 B of IP/UDP header per datagram
(0.85 Mbit/s on the wire) fits under a 1 Mbit/s bottleneck; the gap lets a
shallow bottleneck queue drain what copy 1 left and spreads the copies of one
index in time against short outages (measured with `stp_rust/examples/pq_links`). Measurements show only
independent random loss, so a fragment is lost only if all three copies are,
with probability p³. The fast copy makes the common case quick; the slow copies
get through paths whose bottleneck or buffers cannot take the fast one, where
loss would depend on rate. Whole-copy order beats pairing copies (0, 0, 1, 1, …)
for latency at equal delivery probability: a flight is complete as soon as every
fragment has one copy, and with pairing the last fragment always goes out at the
end.

| | ClientHello | ServerHello |
|---|---:|---:|
| Datagrams per copy | 30 | 26 |
| Copy 1 done (20 Mbit/s) | 5.4 ms | 4.7 ms |
| Copy 2 done (10 ms gap, 0.8 Mbit/s) | 150 ms | 131 ms |
| Copy 3 done (10 ms gap, 0.08 Mbit/s) | 1.50 s | 1.31 s |
| Whole flight arrives, 1% loss | 99.997% (74% with one copy) | 99.997% (77%) |
| Whole flight arrives, 5% loss | 99.6% (21%) | 99.7% (26%) |
| Whole flight arrives, 10% loss | 97.0% (4%) | 97.4% (6%) |
| Needs copy 3, 1% / 5% loss | 0.3% / 7% | 0.3% / 6% |

Handshake time, plus one RTT: ~10 ms of sending with no loss, up to ~0.28 s when
copy 2 fills the gaps, up to ~2.8 s when copy 3 is needed. Each 5-second limit
(reassembly lifetime, confirmation deadline) covers one flight, and the slowest
flight completes within 1.50 s. A first connection adds KeyFetch (§4).

**Stopping early.** A sender stops its remaining copies as soon as the reply
shows they are no longer needed, so the slow copies are mostly never sent:
- The initiator stops sending ClientHello copies once it holds a **complete**
  ServerHello for its `hs_id` (it then sends the first client message, the confirmation), not at
  the first ServerHello fragment.
- The responder stops sending ServerHello copies on the confirmation packet
  (first AEAD-valid packet under the new keys).
- **No anti-amplification budget (decided).** The responder sends its
  ServerHello flight exactly as the initiator sends its ClientHello: three
  copies on the same schedule, early stop on confirmation, no byte budget tied
  to the ClientHello bytes received. It answers only a complete ClientHello
  (30 × 448 = 13440 B) and its whole reply is 3 × 11648 = 34944 B, so a
  spoofer gets at most **2.6×** per forged ClientHello sent to the victim (QUIC
  allows 3×; KeyFetch accepts 24×). A replayed identical ClientHello re-sends
  the saved ServerHello and costs the spoofer another 13440 B, still ≤ 2.6×.
  The pump-wide handshake rate limit and the reassembly table limit stay.
- Typical bytes at 100 ms RTT with no loss: both sides send copy 1 and part of
  copy 2 before the reply lands: the initiator ~23 KB, the responder ~21 KB;
  copy 3 is never started. Worst case, all three copies: 40320 B and 34944 B.

Rules:
- **There are no acknowledgements.** No packet reports which fragments arrived;
  the three copies are the only loss recovery inside an attempt.
- Retransmissions are byte-identical. If the initiator holds no complete
  ServerHello **1 s** after its copy 3 should have ended (a fixed pre-connection
  retry timeout: no RTT has been measured yet), it sends the whole
  ClientHello again (same `hs_id`, same bytes) on the three-copy schedule, up to
  the connect timeout (decided). This is deliberate: repeated ClientHellos are
  what punch UDP holes through NATs when both sides connect to each other at
  once, as STP's simultaneous initiation does. The responder keeps fragments and its ServerHello for an
  `hs_id` for the 5 s lifetime; once its ServerHello schedule has ended, a whole
  fresh ClientHello copy (all 30 indices received again since the schedule last
  started) restarts that schedule, so every flight still answers 13440 B.
  Partial ClientHellos simply keep collecting fragments from the repeat.
- The responder reassembles by (source IP, port, `hs_id`) in one global table
  limited in **bytes** (default 64 MiB, configurable), 5 s lifetime. It stores
  only fragments that have arrived, so an attacker fills it only with bytes it
  actually sends; when full, the oldest entry is evicted. Evicting a real client
  needs the whole 64 MiB sent while its ClientHello is arriving: ~100 Gbit/s
  (complete in copy 1, 5.4 ms), ~3.6 Gbit/s (copy 2), ~360 Mbit/s (copy 3).
  There is no per-source-IP limit: sources can be forged, and real clients
  share NAT addresses. The responder ignores duplicate fragments, replies only after a complete, fully valid
  ClientHello, and sends at most 2.6× the bytes of the ClientHello it answers
  (34944 per 13440).
- The initiator reassembles ServerHello for its one pending attempt only.

### 3.4 HQC use and design decisions

Flight body sizes (bytes) by HQC level and use of HQC:

| Variant | HQC-192 msg 1 / msg 2 | HQC-128 msg 1 / msg 2 |
|---|---:|---:|
| A. HQC in both statics, not ephemeral | 17301 / 11210 | 10483 / 6665 |
| B. A without HQC initiator auth | 17301 / 2232 | 10483 / 2232 |
| C. A plus ephemeral HQC (triplet forward secrecy) | 21815 / 20188 | **12724 / 11098 (chosen)** |

These sizes were compared with the original 32-slot (257-byte) offer. Since
10.0.0 the offer has 64 slots and the chosen msg 1 is 12980 B (still 30 slices).

2. **Initiator authentication uses the full triplet.** Dropping HQC from it
   would save ~4.4 KB in msg 2 but leave initiator authentication on X25519 +
   ML-KEM. msg 1 would not shrink because `blob_I` must be sent whole for the
   responder to compute `id_I`. Decided: keep (variant C includes it).
3. **Forward secrecy uses the full triplet** (decided, variant C). The initiator
   generates a fresh HQC keypair per handshake and the responder encapsulates to
   it, so a recorded session stays secret after both static keys are stolen
   unless all three families are broken. Cost over A: +2241 B in msg 1, +4433 B
   in msg 2, one HQC keygen + decaps for the initiator and one HQC encaps for the
   responder per handshake.
4. **Noise hash is BLAKE3** (decided), so one hash covers the whole protocol.
   BLAKE3 is not one of the Noise spec's named hashes, so the PQ selector
   carries its own test vectors.
5. **Pre-connection pacing** (§3.3, decided): three whole copies at 20, 0.8 and
   0.08 Mbit/s with 10 ms gaps before copies 2 and 3 (measured with
   `stp_rust/examples/pq_links`), stopped early by the reply.
6. **No anti-amplification budget for ServerHello** (§3.3, decided): the
   responder paces its flight like the initiator's; the bound is 2.6× per
   complete ClientHello (34944 / 13440 B).

### 3.5 Cost per handshake and DoS

Responder: 1 ML-KEM decaps, 1 HQC decaps, 2 ML-KEM encaps, 2 HQC encaps, X25519
keygen + 4 DH, all before any proof that the initiator is genuine, for a
spoofable 13 KB input held in a reassembly table. Initiator: X25519, ML-KEM and
HQC keygen, 1 ML-KEM + 1 HQC encaps, 2 ML-KEM + 2 HQC decaps, 4 DH. Implementation must benchmark
these and bound handshake work and reassembly per source and globally. A
WireGuard-style stateless cookie under load is a follow-up, not part of v1.

### 3.6 Hourly self-migration: backward secrecy (decided)

Within a connection, STP's key epochs (PROTOCOL.md "Key epochs": one Noise
REKEY per direction every 600 s, previous key kept at most 10 s) give forward
secrecy: a stolen transport key does not open earlier epochs. They give no
backward secrecy: every later epoch key derives from the stolen one.

To recover, **the initiator migrates the connection to itself every hour**: it
redials the same peer from the same source IP/port with a fresh, ordinary pqIK3
handshake (fresh ephemeral X25519, ML-KEM and HQC), and a brand-new association
with the new keys takes over. This is PROTOCOL.md's confirmed parallel
replacement, unchanged; only the trigger is new:

- Every 3600 s after a PQ association was established, its initiator sends a
  fresh ClientHello (new `hs_id`, new ephemerals) to the peer. Only the
  initiator redials (the responder may not be reachable, e.g. behind NAT); one
  handshake mixes fresh secrets from both sides, so both directions recover.
- The old association stays fully live and keeps carrying data during the
  handshake. The responder switches when a packet authenticates under the new
  keys and not the old ones, exactly as for a peer restart; the initiator
  switches when it holds the complete ServerHello, and its first packet under
  the new keys (a keepalive) confirms the responder's candidate.
- **The library treats a self-migration as a new connection; the application
  treats it as a migration.** At the switch the old association is retired as in
  restart replacement and nothing carries over: streams, queues, in-flight and
  undelivered data, congestion control, RTT, TU, replay windows and packet
  counters all start fresh, and the new keys start at epoch 0 with a fresh 600 s
  rotation clock. Both applications see `Disconnected { reason: Replaced }` for
  the old association (after all of its other events) followed by `Connected`
  with the same peer key, address and application and a new handshake hash.
  Because both endpoints are identified by static key (ConnectionKey derives
  from the peer's static id), the application can treat the pair as a migration
  of the same peer, as it does for a peer restart or a network change. Data
  queued on the old association and not yet delivered is lost, as with any
  disconnect; the application resends what it needs after `Connected`.
- The responder applies the existing replacement checks: full peer `id`, local
  identity, selector and application must match; one candidate per association;
  the work gates (one attempt per 250 ms per association, 64 per second per
  pump); and a BLAKE3 digest of each established ClientHello to ignore duplicates.
- Only a listening identity answers (strict responder rule, as for every hello and
  KeyFetch): the responder's local identity must be listening (`try_listen`) when
  the ClientHello arrives. An existing association lends its identity to nothing,
  so a migration toward an identity that never listened, or after `stop_listen`,
  gets no ServerHello and fails as below; the old association carries on.
- A failed migration (no complete ServerHello before the timeout) is dropped
  silently: no events, the old association continues untouched, and the next
  attempt starts one interval after the failed one started.
- Cost: one handshake per hour per connection, ~25 KB each way (up to ~75 KB if
  all three copies run).

**Implementation rules (stp_rust/src/stp.rs).**

- *No flag, no in-place swap.* A self-migration ClientHello is indistinguishable
  from a restart's: offer byte 0 is the magic2 count only, and the responder
  handles it with the unchanged restart-replacement path (`prepare_pq_replacement`,
  confirmation by the first packet under the new keys, Disconnected{Replaced} +
  Connected). A responder that has no live association for the peer (it
  restarted) answers it as a new connection, which the initiator then takes over
  the same way.
- *Interval.* `PqOptions::self_migration_interval` (default 3600 s) is counted
  from the association's establishment; a failed attempt reschedules one
  interval after its start. `PqOptions::self_migration_timeout` (default the
  30 s connect timeout) bounds one attempt. The ClientHello uses the peer keys
  of the original handshake (no KeyFetch), the same local identity, offers only
  the live association's application, and leaves from the association's own
  socket, so the responder files it under the same ConnectionKey.
- *Initiator switch.* `PqMigration` (on the initiator's Connected state) holds
  the schedule and the attempt in flight. Datagrams that do not open under the
  live keys are fed to the attempt; when the complete ServerHello decrypts, the
  initiator builds a fresh association (`ConnectionTrackingData::successor`, the
  same constructor as the responder's candidate), publishes Disconnected{Replaced}
  + Connected through the same ring path as the responder (event capacity is
  checked before the ServerHello may complete), and replaces the old association
  whole. The fresh association starts with no data sent, so the next send pass
  emits a keepalive that confirms the responder.
- A ServerHello choosing a different application, or a migration that does not
  complete, leaves the old association untouched and counts as a failure.
  Counters: `Stats::pq_migrations_started`, `pq_migrations` (completions as
  initiator; a responder cannot tell a migration from a restart),
  `pq_migration_failures`.

Result: forward secrecy at 10-minute granularity from the key epochs, and
backward secrecy at 1-hour granularity from self-migration, both resting on the
triplet. A stolen static key still lets an active attacker impersonate its
owner; only a new identity (a new address) recovers from that.

## 4. Key discovery: `KeyFetch`

A client holding only an address must obtain the responder's 3457-byte `blob`.
The data is public and **self-authenticating** against `id`, so it is served in
plaintext by any STP endpoint for its own identities (and could be mirrored by
anyone — files, DNS, gossip — without trust).

```
KeyFetchRequest    (magic1 + 2·30)[6] ‖ id[32] ‖ zero padding          (448 B)
KeyFetchResponse   fragment i = sender_prefix[2] ‖ ff ff ff ‖ (0x40+i) ‖ slice i
                   slices of 442 B: 7 × 442 + 363 = 3457, i = 0..7;
                   fragment 7 zero-padded to 448 B                    (3584 B)
```

- The request is only the selector and the 32-byte `id` from the address. The
  response is the blob in 8 fragments; the fragment index is in the reply code
  and the blob length is fixed by `magic1`, so no count, length or nonce field
  is needed. A forged fragment cannot be accepted, only make the hash check
  fail, which an attacker able to forge could achieve by dropping packets.
- The client sends the KeyFetchRequest, and resends it every 200 ms while no
  response fragment has arrived (the deadline stays measured from the first
  request). The server answers each request it does not rate-limit with the
  KeyFetchResponse in three whole copies at 20 / 0.8 / 0.08 Mbit/s with 10 ms
  gaps: copy 1 done at 1.4 ms, copy 2 at 47 ms, copy 3 at 416 ms. Without acknowledgements the server
  always sends all three copies (24 datagrams, 10752 B). The client merges
  fragments across copies and proceeds to ClientHello as soon as it holds all 8:
  with no loss one RTT plus 1.4 ms.
- It accepts the blob only if `derive_key(…, magic1 ‖ blob) == id`. If fragments
  are still missing 1 s after copy 3 should have ended, or the hash does not match,
  the fetch fails with its own error; the application may retry. The whole fetch
  succeeds with 99.0% / 94.9% / 89.3% at 1% / 5% / 10% random loss, limited by
  the single request (the response alone: 99.2% at 10%).
- **Amplification.** A spoofed 448-byte request makes the server send 10752 B to
  the forged source, 24×. This is accepted by decision; it is bounded by rate
  limits: per source IP and global caps on KeyFetchResponse bytes.
  Unknown `id` or malformed request: no reply.
- Privacy: the fetch reveals which server identity a client is about to contact
  (already visible from the destination); it carries nothing about the client.

### 4.1 Cache

- Keyed by `id`. Entries are immutable (3.5 KB each); no expiry or invalidation
  is needed.
- Decided: one built-in cache with a configurable number of slots, least
  recently used out. Every use of an entry (a connect to, or a confirmed
  connection from, that `id`) moves it to the newest position; when the cache
  is full, the entry unused for longest is evicted, so frequent peers stay
  cached. `preload_peer_key(blob)`
  adds keys distributed out of band; `IdentityKeyPair` exports its
  `public_key_blob()` for that.
- `try_connect(&from, address)` with a cache miss runs KeyFetch, then the handshake; a
  fetch failure is reported as a distinct connect failure.
- A responder learns `blob_I` in every ClientHello, so it MAY add confirmed
  initiators to its own cache: a later connection in the other direction then
  needs no fetch.
- Parsed keys (ML-KEM `ek` with the FIPS 203 modulus check, HQC pk) are cached in
  memory per peer, not re-parsed per handshake.

## 5. Implementation plan

1. Crate evaluation: KATs for the ML-KEM and HQC candidates, a constant-time
   review of the HQC crate, timings of keygen / encaps / decaps on Linux x86-64,
   aarch64 and macOS, and a Cosmo build.
2. `pq3` crypto module: identity keypair, `blob`/`id` hashing, the `pqIK3` state
   machine on the existing Noise symmetric state, with test vectors.
3. Pre-connection framing in `stp.rs`: the selector block and reply codes,
   448-byte fragments on the three-copy schedule with early stop,
   whole-flight retry and the
   bounded reassembly table, alongside the existing IK selector.
4. KeyFetch server and client, the LRU key cache, connect integration.
5. Hourly self-migration: confirmed parallel replacement by the initiator.
6. `PROTOCOL.md`: normative text replacing this draft; loopback and WAN tests
   (loss on fragments and on fetch).
