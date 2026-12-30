# Shielded Transport Pigeon (STP)

> **Post-quantum (PQ) is NOT ready for production use.** The PQ handshake and
> PQ data path (Wirehair V3 profile WHV3K002) are still changing, including on the
> wire, and implementations may stop interoperating between versions. Use Noise IK
> for production.

**Encrypted UDP messages, with scheduling owned by your application and isolated per-peer send lanes.**

STP combines post-quantum hybrid authentication (pqIK3: X25519 + ML-KEM-768 +
HQC-128; classical Noise IK is still supported), ChaCha20-Poly1305 encryption,
message packing and fragmentation, Wirehair forward error correction, and packet-rate
congestion control. It needs no TLS, certificates, relay service or peer-discovery
infrastructure. Applications supply peer addresses and keys.

STP provides **unordered, best-effort messages**, not reliable byte streams.
Proactive repair symbols and loss top-up improve delivery, but a sender forgets a
message soon after its planned send work is finished: once enough of it is
acknowledged, a newer message is submitted to the same queue, or a short cap
(at least 250 ms after its last send) passes. Delivery is not guaranteed.

- **No library threads.** You drive a `Pump` from a thread of your own
  (`run_for`) or between frames (`run_until`).
- **Isolated send lanes.** Each (peer, logical queue) pair has its own bounded
  lock-free send ring; the pump admits from lanes in fair round-robin order and
  skips blocked ones, so one slow peer does not stall the rest. Shared control and
  receive rings complete the connection to a single-owner `LockfreeEndpoint`.
  Sending moves the `Vec<u8>` allocation.
- **Pure Rust.** No build script, no C++ compiler. Wirehair is a Rust port.

## Quick start

```sh
cargo add shielded_transport_pigeon
cargo run --release --example lockfree_thread
cargo run --release --example lockfree_game
cargo run --release --example peer_isolation
```

New identities from `stp::new_keypair()` use pqIK3. To use Noise IK, explicitly
select `CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b` with
`stp::new_keypair_from_connect_magic1`. The destination address still selects the
handshake; existing addresses do not change and there is no automatic fallback.

Requires Rust with edition 2024 support. The first two examples show the supported
driving styles, and `peer_isolation` is the regression example that shows fast-peer
delivery while another peer is slow; the [API guide](docs/rings-api.html) covers ownership,
backpressure and configuration.

```rust
use shielded_transport_pigeon::pump::port::lockfree::*;
// setup(): stp::new_keypair(), STPAddress::from(..),
//          new_pump_with_options(..) -> (Pump, LockfreeEndpoint), try_listen(&key)
let (pa, mut a, key_a, _) = setup();
let (pb, mut b, _, address) = setup();
let mut worker_a = Worker::start(pa); // your own pump threads
let mut worker_b = Worker::start(pb);
let peer = connect(&mut a, &key_a, &mut b, address); // a.try_connect(&key_a, address)
send(&mut a, peer, b"owned rings, caller-owned threads".to_vec());
```

The complete, compiling version is [examples/lockfree_thread.rs](examples/lockfree_thread.rs)
with helpers in `examples/support/lockfree_common.rs`.

## Documentation

- [Application API guide](docs/rings-api.html): self-contained HTML with examples,
  ownership rules, backpressure and configuration.
- [Wire protocol specification](../PROTOCOL.md): packet layouts, handshake,
  authenticated fields, ACKs, nonce/key epochs, framing and FEC interoperability.

## Application API

`stp::new_pump(...)` or `stp::new_pump_with_options(..., NetworkThreadOptions {
rings: RingConfig { send: 128, control: 32, receive: 128 }, ..Default::default() })`
returns `(Pump, LockfreeEndpoint)`. Each ring capacity (`send` applies per lane) is a
power of two from 1 to 65,536; queue counts stay 1..=64. The pump and endpoint are `Send`; the endpoint is deliberately not `Sync`.
`NetworkThreadOptions` and `NetworkThreadStats` keep their names; they do not
imply library-owned threads.

Set `NetworkThreadOptions.application_protocols` to an owned, preference-ordered
`Vec<u64>` of 1–64 distinct nonzero Magic2 identifiers. pqIK3 offers up to 64; a
Noise IK connect with more than 32 fails (`ConnectFailed`, `InvalidAddress`) rather
than truncating the list. For a Cursus endpoint,
use `vec![stp::MAGIC2_APP_CURSUS]` (`0xeb4cb1b1136a9855`). The default remains
Crosslink only. The responder selects the first client-offered ID it supports;
no intersection or an unoffered selection fails the handshake. `Connected.magic2`
reports the negotiated application protocol. Configuration is validated before
socket construction and retained by the pump for initial and reconnect handshakes;
there is no implicit fallback outside the configured list. This application
selection is separate from the address's Magic1 cryptographic-profile selector.

- `try_send(peer, queue, class, &mut payload) -> bool` moves the allocation on
  `true`; `false` (lane slots, a byte cap, the global message or active-lane cap, a
  cap smaller than the message, or closed) leaves your `Vec` untouched. Lanes are
  created lazily per queue on the connected association; the first send to a queue
  may allocate, and an ordinary push onto an established lane copies no payload.
  Oversized messages, invalid queue indices and sends to unknown or
  still-handshaking peers are accepted, then dropped and counted in `stats()`
  synchronously, without allocating a lane. A peer without send credit blocks only
  its own lanes; admission is fair round-robin, not a strict latency guarantee.
  Shared global caps can still make `try_send` fail across lanes.
- `queued_send_bytes(peer, queue)` reports accepted bytes (in the lane and the
  protocol queue) until send work retires, meaning the last DATA attempt (a local
  UDP send error counts) or a drop/disconnect. It is not a delivery acknowledgement
  or total memory use: spare `Vec` capacity and FEC/parity buffers are excluded.
  `try_send` enforces the byte caps, independent of the low-level
  `send_buffer_params` credit, and `park_until_ready` wakes when capacity returns.
- Backlog limits live in `NetworkThreadOptions.send_queue: SendQueueConfig`:
  `per_queue_bytes` (default max(4 MiB, max message)), `queue_bytes` (per-queue
  overrides, length at most the queue count), `global_bytes` (default max(64 MiB, 4x the largest per-queue cap)),
  `max_active_queues` (default 1024, 1..=65,536; idle lanes stay allocated until
  teardown, and draining lifecycle events releases closed association handles) and `max_queued_messages` (default 65,536, counting
  messages already in the core). `RingConfig.send` is slots per lane.
- A pump starts with no identities. `try_listen(&identity)` copies an identity's
  keys into the library and accepts incoming handshakes addressed to it (at most
  `LISTEN_SLOTS` = 64 at once; listening again with the same identity reuses its
  slot). `stop_listen(&public)` cannot fail and takes effect at once: new incoming
  handshakes for that public key/id are refused, Listen records still queued for it
  are void, and established associations stay up. Only a listening identity answers
  any incoming hello (IK, pqIK3, KeyFetch): an association whose local
  identity is not listening (after `stop_listen`, or opened from one that never
  listened) keeps running but cannot be replaced, re-keyed or pqIK3-migrated by the
  peer. A simultaneous connect toward a non-listening key resolves through our own
  attempt only when the listening side has the larger key (the IK/pqIK3 tie-break
  makes the larger key the responder); in the other order nobody answers and both
  attempts end in `ConnectFailed { TimedOut }` after the 30 s connect timeout.
  Peer-to-peer applications where both sides may dial should connect from an
  identity they are listening with; then a simultaneous connect always resolves.
- `try_connect(&from, address)` connects as the local identity `from`, which need
  not be listening (its magic1 must match the address's); reconnects of that
  association reuse it. `try_listen`, `try_connect`, `try_disconnect(peer)` and
  `try_control(Control)` use the control ring. Disconnect cancels local state
  without flushing or sending a wire close. Duplicate connects are silent no-ops. `try_disconnect(peer)` hits whatever
  association holds the key when the pump applies it, possibly a replacement the
  application has not yet seen; `try_disconnect_association(peer, handshake_hash)`
  (hash from that association's `Connected`) is a no-op for any other association.
- Receive maximum: `max_message_size` is the ceiling that sizes receive memory.
  `NetworkThreadOptions.receive_maximum` (`None` = the ceiling, else
  `1..=max_message_size`) is the initial admission maximum of every new association,
  including restarts and replacements. `try_set_receive_maximum(peer,
  handshake_hash, bytes, token)` changes one association's at run time, applied in
  control order and completed by `Event::ReceiveMaximum { token, result, .. }`:
  `Applied`, `UnknownPeer` (not established), `StaleAssociation` (the key now holds a
  different handshake hash) or `Invalid` (0 or above the ceiling); a stop cancels
  unanswered requests. Messages that already stored content keep the maximum they
  were admitted under. Over the maximum, a message sent as one whole frame is
  not delivered and its packet goes unacknowledged (no disconnect; a later raise does
  not recover it), and one sent as fragments or FEC removes the association
  (`Disconnected { reason: TimedOut }`, no wire close), as for the ceiling. The
  sender picks the framing (FEC can carry even small messages), and peer maxima
  are not advertised. Same
  semantics as the Brevis library's `receive_maximum`.
- `try_recv() -> Option<Event>` drains one ordered stream: `Connected`, `Message`,
  `ConnectFailed`, `Disconnected`, `ReceiveMaximum`. `Connected` precedes a peer's
  messages and each association yields at most one `Disconnected`.
- `stats()` reads relaxed atomic counters; `request_protocol_stats()` /
  `try_protocol_stats()` request heavier per-peer telemetry.
- `park_until_ready()` blocks until there is something to do (futex on Linux, 1 ms
  polling elsewhere). `close()` and dropping an owner cancel; they do not flush.

A full receive ring drops data (counted), so a stalled application cannot starve
ACKs; while full, outgoing ACKs request ECN CE to slow the sender. Lifecycle events
are never dropped: the pump holds them until the ring has room.

### Rate limits

Most programs need none of this. A program that wants a bandwidth limit can cap
the packet rate in both directions, per connection and for the pump as a whole:

```rust
use shielded_transport_pigeon::stp::{NetworkThreadOptions, RateLimits};

let options = NetworkThreadOptions {
    rate_limits: RateLimits {
        out_per_connection: Some(2_000), // same cap as the `max_pps` argument
        out_total: Some(5_000),          // all connections together
        in_per_connection: Some(2_000),
        in_total: Some(5_000),
    },
    ..Default::default()
};
// Later, from the application side (control ring; `None` lifts a cap):
// endpoint.try_set_rate_limits(RateLimits { in_total: Some(1_000), ..Default::default() });
```

All four are packets per second and default to `None` (unlimited). Byte rate is
at most pps x datagram size, and the datagram size (TU, 175 to 9216 bytes plus
headers) is chosen by path discovery, so derive pps from the size you expect.
The existing `max_pps` constructor argument is the outgoing per-connection cap;
if both are set the lower one applies. `try_set_rate_limits` replaces all four
`RateLimits` values at once and never lifts a constructor `max_pps`.

- **Outgoing** caps bound data pacing. The per-connection cap is exact. The
  total is shared: connections with data waiting get equal shares, and what an
  idle or slower connection does not use goes to the others within about 0.2 s.
  The shares are recomputed every 10 ms, so the sum can exceed the total for
  that long when a connection with queued data starts or resumes, and for up to
  about 0.1 s while a connection that never queues data speeds up. A connection
  held back by the total is not treated as network-limited:
  `cc_out_total_limited` reports it and `cc_out_total_paused_ns` the time
  excluded from its congestion-control clocks.
- **Incoming** caps are advisory. STP cannot stop a peer from sending, so data
  packets over a cap are still delivered but reported to the peer as congestion
  (ECN CE), the same back-pressure a full receive ring uses, and its congestion
  control slows down. Expect a sawtooth at or a little below the cap, a brief
  overshoot when a transfer starts, and no effect on a peer that ignores CE.
  It works with existing peers. It cannot hold a peer below the rate its
  congestion control keeps under constant CE (currently roughly 150 pps at
  20 ms RTT, higher on longer paths), and it needs a path with several packets
  per RTT at the cap, so not bare loopback. `rx_rate_cap_ce_marks` counts the
  marked packets. The incoming total is one shared meter, not a per-connection
  split.
- Handshakes, ACKs, keepalives and probes are never counted, delayed or marked.
  A cap of `Some(0)` stops (outgoing) or marks (incoming) all application data
  and keeps the connection alive.

Independent of these caps and always on: while two or more connections of one
pump send data at the same time, the pump runs one shared window over them (the
pool window, see PROTOCOL.md), so together they keep the shared uplink queue short
instead of each filling it as if alone. ACK-only datagrams are exempt from it:
they leave at their normal due time and feedback pages repeat as usual. A
connection that sends alone behaves exactly as without it. There is no option for
it.

### Reconnects and network changes

- **Restarted peers.** An encrypted peer that restarts with the same key and IP/port
  can run a fresh handshake while the old session stays live. Once authenticated
  traffic confirms it, you get `Disconnected { reason: Replaced }` and then
  `Connected`. Unconfirmed candidates expire silently after 15 seconds.
- **Source-address changes.** Every `run_until`/`run_for` call probes the host's
  IPv4 and IPv6 source addresses (no payload is sent). If an address changes, old
  associations are dropped with `Disconnected { reason: NetworkChanged }` and fresh
  handshakes are scheduled to remembered peers. The automatic restart has a
  30-second deadline; on expiry you get `ConnectFailed { reason: TimedOut }` and
  STP stops until you reconnect. Explicit disconnects are never resurrected.
- **UDP send errors** are counted as dropped attempts (`local_send_drops`,
  `last_local_send_error`) and consume send attempts; they are not backpressure and
  never block ACKs or recovery.

### Caller-service diagnostics

Protocol snapshots (`request_protocol_stats` / `try_protocol_stats`) distinguish
`cc_app_limited` (no ordinary work in the core) from `cc_local_service_limited`.
The latter requires positive eligible TX/encoder work **and forfeited pacing
time**, not merely backlog, a late call, or a consumed pump budget. Healthy
frame-cadence batches that the existing pacer can recover do not qualify.

`cc_local_service_episodes`, `cc_local_service_paused_ns`, and the
`cc_local_service_{late,work}_entries` counters show scheduling pressure.
`cc_local_service_reason` is the last owner-assessed bitmask
(`LOCAL_SERVICE_WORK=1`, `LOCAL_SERVICE_LATE_CALL=4` in `stp`; bit 2 is retired,
and network outages are never counted); `cc_local_service_reasons` is the
cumulative OR.
`cc_local_service_observed_ns` is the assessment's monotonic timestamp in
nanoseconds; snapshot reads do not advance it. Times are **nanoseconds of
eligible pacing time excluded from curve growth**, not a CPU utilization or
capacity estimate. An unserviced pump cannot publish fresh telemetry. Local paused time includes overlap with
application-empty time once, and is not an app+local union counter.

Give the pump more frequent or longer positive service when these counters grow.
ACKs, receive work and lifecycle handling remain live. Only further growth of the
single congestion curve is paused for demonstrated forfeiture; existing bounded
pacing credit, congestion cuts and the default 125 MiB/s startup hint are unchanged.
This policy does **not** reduce an already excessive target to CPU capacity.

## Compatibility

Both peers must run this protocol: unknown handshake selectors are rejected.

Version 11.0.0 moves pqIK3 data to Wirehair V3 FEC (`src/wirehair3`): 32 MiB
units, up to 60,000 source symbols, symbol sizes a multiple of 64 bytes (at
least 576, split across neighbouring datagrams on small TUs), and PQ-only
repair planning (see PROTOCOL.md). This is a flag day for pqIK3: a pre-11.0.0
pqIK3 peer cannot exchange data with an 11.0.0 one. Noise IK keeps Wirehair V1
and is unchanged on the wire; it interoperates.

Version 10.0.0 widened the pqIK3 client application offer from 32 to 64 IDs
(513-byte offer, 12980-byte ClientHello body; same selector, same 30 fragments).
This is a flag day for pqIK3: a pre-10.0.0 pqIK3 peer cannot handshake with a
10.0.0 one (the attempt times out). Noise IK is unchanged and interoperates.

Version 9.0.1 exempts ACK-only datagrams from the pool window: the ACK spreading
of 60395f2 (a 100 ms per-connection grid while two or more connections received
data, and feedback pages sent once instead of three times while pooled) is
removed, so ACKs leave at their normal due time. No wire change.

Version 9.0.0 removed the developer plaintext mode (a breaking API and protocol
change): `CONNECT_MAGIC1_PLAIN_TEXT`, plaintext identities, plaintext hellos and
unencrypted connected packets are gone. Its selector `0x1f34a6ae39ab` is reserved;
an identity using it cannot listen or connect, and a hello carrying it is dropped
silently like any unknown selector. Use Noise IK or pqIK3, including in tests.
Constructor message limits are local and are not advertised to the peer, so
coordinate them in your application if they matter. The wire format is specified
in [PROTOCOL.md](../PROTOCOL.md).

## Security and transport boundaries

- Two encrypted handshakes are supported:
  `STP_pqIK3_25519+MLKEM768+HQC128_ChaChaPoly_BLAKE3` (post-quantum hybrid; the
  address is a 32-byte BLAKE3 id of the responder's key set, whose 3457-byte
  public keys are fetched from the responder and verified against it) and
  `Noise_IK_25519_ChaChaPoly_BLAKE2b` (classical; the responder's raw X25519
  static public key must be known; to be removed in a future version). pqIK3
  connections are re-established by the initiator every hour (local policy),
  seen as `Disconnected { Replaced }` then `Connected` for the same peer key.
  See [PROTOCOL.md](../PROTOCOL.md) and [docs/PQ_HANDSHAKE.md](../docs/PQ_HANDSHAKE.md).
  There is no unencrypted mode: the developer plaintext mode was removed in 9.0.0
  (see Compatibility).
- Peer discovery, authorization and deciding which keys to trust belong to the
  application.
- Overhead is 22 bytes per connected packet (6-byte header plus 16-byte tag). The
  UDP transmission unit starts at 175 bytes (the 174-byte encrypted ACK plus one)
  and is searched upward (1204, 1452, 1472, 2048, 4096, 8192, 9216) with
  default-on recovery probing. Paths below 175 bytes are unsupported. Peers older
  than this revision drop non-ACK packets under 512 bytes, so both ends must run
  it. Generic recovery probes alternate 175-byte/current-TU
  sizes every 250 ms while active. With no application send or receive they
  back off through 250 ms, 500 ms, 1 s, 2 s, 4 s to a 5 s cap; application
  activity resets the cadence. ACKs, probes and keepalives do not count as
  activity. Finalized generic-probe loss withdraws backoff using the existing
  loss threshold. Startup, upward discovery and outage probing rules/thresholds
  are unchanged, but their observed timing is not: idle backoff can increase
  outage frequency even on healthy long-RTT paths and delay blackhole recovery.
  In a two-native-peer 4 s RTT loopback test, downshift took 12.8 s after the
  first dropped full-size packet with fixed probing versus 17.1 s with backoff.
  The 60 s healthy controls saw per-peer outage counts (0, 1) versus (5, 5) at
  2 s RTT, and (1, 1) versus (4, 4) at 4 s RTT. These are phase- and scheduling-
  sensitive fixture measurements, not latency bounds. See PROTOCOL.md for the
  exact rules.
- Receive resources are bounded. Data may be dropped under memory or ring pressure
  even if its packet was acknowledged.
- Congestion control is rate-based with message-bound repair. Every sending
  direction uses the one RTT-seeded startup below; it is local sending policy,
  not a protocol variant, and has no mode switch.
- Authentication is not a claim of a security audit, anonymity, traffic-flow
  confidentiality, DoS resistance or reliable delivery.

Native Linux obtains secrets using blocking `getrandom(2)` and fails closed if it
is unavailable. It never falls back to a clock or deterministic seed.

## Startup and the rate hint

Every pump starts its **sending direction** the same way; there is no startup
mode to select. The only option is to override the default 125 MiB/s rate hint:

```rust
use shielded_transport_pigeon::stp::NetworkThreadOptions;

let options = NetworkThreadOptions {
    // Advisory NETWORK bytes/s (incl. 48 B IPv6+UDP overhead per packet); a
    // shoulder hint, not an application-data cap. None (default) = 131_072_000
    // (125 MiB/s); Some(0) = explicitly unknown, no shoulder.
    expected_send_bytes_per_second: Some(1_000_000),
    ..Default::default()
};
```

The first usable transport RTT seeds a 46720-byte/RTT network rate (4x the former 11680). Unique DATA
receipts, not wall-clock idle time, grow startup through a finite cautious shoulder
near the hint; existing delivery ceilings still apply (evidence allowance 4x during startup, 2x afterwards). Ordinary DATA is always padded to the
current TU and reserves TU+48 bytes, with byte credit and bounded maintenance
debt. ACKs/probes remain live, so this is not a strict total-traffic bandwidth cap.
Congestion/outage hands off to normal CC; no crypto, wire or FEC-policy change.
See PROTOCOL.md for seed guards, accounting, transition rules and limitations.

Use `..Default::default()` when constructing options. `StartupMode` and the
`startup_mode` field no longer exist: remove them from existing struct literals.

## Building and portability

Cryptography uses crates.io dependencies `curve25519-dalek`, `chacha20poly1305`,
`blake2`, `blake3` (pure-Rust feature) and `ml-kem` (ML-KEM-768), plus `hqc-kem`
(HQC-128) as a git dependency on
[github.com/ShieldedLabs/KEMs](https://github.com/ShieldedLabs/KEMs), branch
`hqc-v5.1.0`. The Noise IK handshake is STP's own `noise` module in
`src/crypto.rs`; pqIK3 is in `src/pq3.rs` (handshake) and `src/pq_wire.rs`
(fragmentation, pacing, KeyFetch). STP's FEC is a Rust port of
[Wirehair FEC](https://wirehairfec.com) by Christopher A. Taylor; its BSD-3-Clause
license is in `src/wirehair/LICENSE` (V1, Noise IK) and `src/wirehair3/LICENSE`
(V3, pqIK3), and notices for retained RNG code are in
`src/crypto/`. STP itself is MIT.

For an Actually Portable Executable, use the separate
[Cargo Cosmo](https://github.com/ShieldedLabs/cargo_cosmo) 10.0.0 toolchain:

```sh
cargo cosmo build --release --example portable_smoke
sh target/cosmo/release/portable_smoke.com
```

The smoke example opens a fresh encrypted connection and validates one 20 MB
response over IPv4 and IPv6. Linux is the primary runtime validation host; macOS
has had targeted testing. Windows and other targets need their own qualification,
and cross-compiling is not a pass.

## Benchmarks

The `lockfree_bench`, `pump_timing` and `throughput_matrix` examples and the
`stp_bench` binary are measurement tools. Throughput depends heavily on the
machine; measure on your own hardware, and do not treat loopback results as WAN
guarantees.
