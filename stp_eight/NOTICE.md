# Source and attribution

This is an Eight-language port of the Brevis STP implementation, not a wrapper
around a Rust or Brevis runtime. Source fingerprints and repository pins are
recorded in `source-provenance.json`; those fingerprints identify the source
snapshot, including local changes, rather than asserting a clean upstream tree.

- Protocol reference: Shielded Labs, `shielded_transport_pigeon`, commit
  `fc4d161c1123190860c39ca8a218e9a2d59f9d10`, wire profile 6, MIT; the v7
  behaviour ports below follow v7.0.0 (`87a502342a4a38e684c5928689b48d99ccf74f80`,
  `rust_reference_v7`). The original
  copyright and license are retained in `LICENSE`.
- Primary implementation reference: Lingua Brevis `cōdex/transport_stp` and its
  adjacent `fulcra` cryptographic helpers. Eight module names and ownership
  contracts follow that implementation. Original algorithm comments and source
  attributions remain with the modules where applicable.
- Wirehair forward error correction was created by **Christopher A. Taylor**.
  The compatibility algorithms and tables are ported through the Brevis STP
  implementation. Wirehair's BSD-3-Clause copyright, license and separate GF256
  notice are retained in `stp/wirehair/license`. No native Wirehair/C codec is
  a runtime dependency of the Eight implementation.
- BLAKE2b, X25519 and ChaCha20-Poly1305 are Eight ports of the corresponding
  Brevis computation, checked against public RFC fixtures. Source-level fixed
  loops and explicit wiping are not a compiler constant-time or non-elidable
  erasure guarantee. This port is not a cryptographic security audit.
- The post-quantum pqIK3 handshake (ML-KEM-768, HQC-128, Keccak/SHA-3/SHAKE,
  BLAKE3 derive_key) is an Eight-native port of the Rust reference
  `shielded_transport_pigeon` `42132390fe1e40c9b357ac39f76e9fa3a54333d5` (MIT)
  and its KEM dependencies: RustCrypto `ml-kem` 0.3.8 (Apache-2.0 OR MIT, FIPS
  203) and Shielded Labs `KEMs` `hqc-kem` branch `hqc-v5.1.0`
  (`f20b1b7106da94b4c7e7e7edb1e0fcd32ab90c5d`, Apache-2.0 OR MIT, HQC v5.1.0).
  It is checked against FIPS 202 / ML-KEM / HQC known-answer tests and the Rust
  and C (pq-c) cross-check vectors; it is not a side-channel audited KEM.
- Rust STP, Snow and native Wirehair may be used by isolated test-oracle
  binaries. They are not linked into the Eight transport. Oracle tests and
  cross-compilation do not by themselves qualify live network interoperability.

Later reference changes are ported selectively, and the provenance file says
which. A file entry with `brevis_commit` follows that Brevis file at that later
commit and carries that revision's fingerprint. A file entry with
`ported_commits` keeps the fingerprint of its `brevis_head` snapshot and lists
later Brevis commits whose changes to that file were ported on top; the rest of
that file's later history is not claimed. Entries with neither field are
unchanged by this paragraph.

- `receive/receiver` follows Brevis `34669e0bb`: accepted segmented receive
  state is kept across sender silence until completion or association
  teardown, bounded by the existing receive budget and slot table. This
  includes the receiver-local `slot_capacity` of `883917e1b`; `d35ffb156` only
  swaps a fill helper and has no Eight counterpart. The matching receive-work
  deadline hunks of `34669e0bb` are ported into `connection` and `pump/frame`.
- `connection` carries the application-idle generic probe backoff of
  `cc2598470`, `0ce486c71` and `c8cd61e47`.
- `connection_cc`, with two seed conditions in `connection`, carried the
  startup RTT refinement of `d9362a5e5`, `c72dca26c` and `830ac78fc`; the
  parity5 port below removes it again (`8ddc06065`).
- Ported on top of the `brevis_head` snapshot (LB sync to `7f2457af3`):
  `b3b1a88c9` and `bdf04e73e` (opaque handshake key wiping residuals);
  `883917e1b` and `b82524be3` (no 64-peer ceiling, FIFO codec pool, per-peer
  RX slots); `590217b85` (exact cached minimum restart deadline); `4211b4a3f`
  (authenticated RX FIFO head may pass a busy handshake); `8b23999b7` and
  `e6e81a6b4` (separate RX admission maximum; per-association RX
  receive-maximum control); `f83d78f94` (receive maximum rejects after close
  request or exit); `818d19e9b` and `c5d9086a6` (dirty-peer ready list;
  single-pass full reconciliation); `ba9ca6677` (persistent-delay congestion
  cuts removed: the Eight `connection_cc` and `fec/congestion` carry no delay
  cut or fresh-hold state, and `statistics` drops their counters).
  `connection_setup` carries LB's applications and max-UDP-payload validity
  checks in `stp_connection_setup_begin`.
- LB parity5 port (`7f2457af3..111e680e3`, Rust STP 5.0.0/6.0.0 parity):
  500 us active retry; an authenticated ServerHello with an unoffered magic2
  ends the attempt at once; packet-rate caps (`Stp_Rate_Limits`, per-connection
  and total, in and out; `stp_endpoint_try_rate_limits`); OS send errors are
  dropped attempts (`stp_connection_tx_drop`); Rust 5 removed diagnostics
  (`max_rtt_loss_*`, `test_dropped`, `fec_messages_count`); the STP 5.0.0
  delay response with the Rust 6.0.0 queue-clamp threshold max(B, M + 75 ms),
  regrowth class, ACK capacity, loss undo and curve RTT (new `cc_delay` and
  `cc_rate_cap` modules); Rust LocalService accounting; ACK-path fixes; FEC
  policy P4 only; TU recovery owns its ceiling; replacement capacity 32;
  per-(association, queue) send lanes with Rust SendBudget limits; try_send
  drops oversized, invalid-queue and unknown-peer sends itself, synchronously
  (`send.drop`) when the port drop ring is full. Commits per file are in
  `source-provenance.json`. The export-only commits `d04d38d9b`, `efcee4b42`
  and `95be916ed` have no Eight counterpart: non-`#local` `using` imports
  already make those names visible. `0de963812` fixes an LB-only syntax slip
  that the Eight `stp_delay_cubic_k` never had. `serenum/*` and
  `fulcra/protocol_cursus` have no Eight counterpart.
- Not ported: `d35ffb156` (fill-helper swap, no Eight counterpart).
- Ported `5c4468cd9` (STP minimum TU 175, stage 1: receivers accept a 175-byte
  TU; senders unchanged): `wire`, `packet_crypto` and `receive/receiver` accept
  data plaintext >= 153, FEC width >= 116, kind-6 extents >= 117 and K <= 18079,
  and size receive memory from width 116. Beyond the Brevis commit, the
  plaintext-profile receive check in `association.8` followed the same 153-byte
  floor (that profile has since been removed). Sender literals (512, 490, 482, 446, 445, 892, 113920) are unchanged.
  `tests/min_tu_175.8` checks the receiver; `tests/stp_peer.8`,
  `tests/min_tu_relay.py` and `tests/min_tu_175_interop.sh` run two builds
  against each other, optionally through a path that passes only <= 175 bytes.
- Ported `2af48be51` (STP minimum TU 175, stage 2: the sender) and `e50e3d931`
  (16 MiB sender codec workspace). `wire.8` derives every minimum from one
  constant, `STP_MIN_TU_BYTES` = encrypted ACK datagram (174) + 1. New
  connections start at 175; the recovery floor and small probe are 175
  (`fec/recovery`, `connection_cc`, `connection`); the planner, queue, policy,
  multi and framing guards use the 153 data / 116 width / 117 extent minimums
  (exposure k0 from 234, prefix cap 116 * 256); the tail-plan bound is
  18354560; `context.8` codec_bytes defaults to 16 MiB (a 2 MiB encoder at
  width 116 peaks at 9.4 MB). The local max_udp_payload ceiling stays 512..9216
  (the handshake initiation is 359 bytes). Not ported: the per-endpoint
  `send_min_tu` = 512 pin and its plumbing (`connection_setup`,
  `endpoint_owner`); Brevis uses it only for the th_rc hub, and Eight has no
  hub. `tests/min_tu_175_stage2.8` checks the sender values.

None of these changes wire profile 6, the handshake or the ACK format.

The all-zero X25519 result is rejected, following Brevis, even where a pinned
reference resolver may accept it. See the tests and their observed results for
the qualification boundary; no unexecuted platform is claimed as verified.


Ported to the Eight compiler (8c commit `a61d711e`): `#extern(...)` moved after the function signature, and sizes passed to `mem.NewSlice`, memory copy/fill `count:` and thread entry `index`/`count` converted to signed `ssize`.

v7 parity (Rust v7.0.0 through Brevis): V7-4 `e431e3959`, V7-5 `cc3c4f0a2`,
whole messages twice before the first congestion event `a05b99305`, V7-2
`ca10747f5` (adapted to this port's sliced encoder, which predates Brevis
`eeb9082b0`), and V7-7/8 `45205fd01` (Linux frame layer; `linux/netwatch.8`
ports `pump/linux_netwatch.lbc`) are listed as `ported_commits` on the files
they touch, also on entries that carry a `brevis_commit`.
`stp/platform/netwatch.8` ports the macOS and Windows watchers of Rust v7.0.0
`src/netwatch.rs` (87a5023, :705, :1059) and cursus_android
`core/net/netwatch.c`, with the Linux API.

V7-6 (pool window, Rust `60395f2`/`e8f9630`) is ported in `stp/pool_window.8`,
`stp/pump/pool.8` and the gate hooks in `stp/connection.8`,
`stp/connection_cc.8`, `stp/ack.8` and `stp/pump/frame.8`; the Rust commits are
listed as `ported_commits` on the corresponding Brevis-named entries.

Later Brevis ports, listed the same way: `0f907763b` (plain range cap,
`receive/receiver.8`, test `tests/plain_range_test.8`), `80f151aa1` (cached
static public key), the Wirehair solver speedups `17dcc8002` `f69e67461`
`272854336` `cc16bd1e7` `40a638dc6` (`wirehair/codec.8` regenerated by
`port.py`; `wirehair/gf256.8` hand-written), `bcdfed3f9` (400 us encode slice),
`d634ebae4` (idle retire for room; test `tests/retire_for_room.8`) and
`dab9a0095` (association-named commands). `tests/association_race*.8` and
`association_race_run.sh` are ported from lingua_brevis
`cōdex/transport_stp/bench/association_race_test.lbc`,
`association_race_api*.lbc` and `association_race_run.sh` (`dab9a0095`).

Repair turns (first written here, now upstream in Rust `a762f7f`, PROTOCOL.md
"Repair turns"): `send/repair.8` `stp_send_finalize` re-queues a unit already in
rescue at the back of the ready order when one of its symbols is lost, so a unit
the receiver keeps refusing for room cannot starve the other ready units; test
`tests/rescue_fairness.8`.

The X25519 (`stp/crypto/x25519.8`, `x25519_asm.8` from `gen_x25519_asm.py`) and
ChaCha20/Poly1305 (`stp/crypto/chacha_asm.8` from `gen_chacha_asm.py`) assembly paths are
original to this port; `tests/crypto_vectors.8` checks them against RFC 7748 and
RFC 8439 vectors and the previous scalar code kept in `tests/reference/`.

Local changes beyond the references (the_browser `listen-eight`). Listen
identities are dynamic: a context starts with no identity,
`stp_endpoint_try_listen` / `stp_endpoint_stop_listen` add and remove
listening keys, and `stp_endpoint_try_connect` names the local identity it
connects from. An incoming hello is answered only by an identity that is
currently listening (strict responder rule, 2026-12-16); the identity of an
existing association with the same peer address no longer answers, unlike
Rust `07e470c` (`handshake_identities`). After stop_listen an established
association keeps running but cannot be replaced by the peer. The cached public key check of `80f151aa1` runs when
an identity is handed in (connect, listen) instead of at context init. No wire
change. The public facade `stp/package.8` follows the shape of Brevis
`cōdex/transport_stp/transport_stp.lbc` at `2de318aa5`; `stp/address_text.8`
ports `address_text.lbc` at the same commit (both listed with `brevis_commit`).
`stp/platform/socket.8` is adapted from the_browser `src/net/os/udp.8`
(`f8ff55d1`) and `stp/platform/system.8` is original to this port.
`tests/stp_listen.8` checks listening, the datagram tier and teardown.
`tests/stp_tail_stall.8` ports Rust `tests/tail_stall.rs` (withheld datagram bursts
against a FEC unit tail); `tests/stp_rust_interop.8` runs Noise IK
against the Rust peer `lingua_brevis` `bench/rust_peer/brevis_peer.rs`.
