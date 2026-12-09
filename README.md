# Shielded Transport Pigeon (STP)

**Encrypted UDP messages, with scheduling owned by your application and isolated per-peer send lanes.**

STP combines Noise IK authentication, ChaCha20-Poly1305 encryption, message
packing and fragmentation, Wirehair forward error correction, and packet-rate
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

Requires Rust with edition 2024 support. The first two examples show the supported
driving styles, and `peer_isolation` is the regression example that shows fast-peer
delivery while another peer is slow; the [API guide](docs/rings-api.html) covers ownership,
backpressure and configuration.

```rust
use shielded_transport_pigeon::pump::port::lockfree::*;
// setup(): new_keypair_from_connect_magic1(..), STPAddress::from(..),
//          new_pump_with_options(..) -> (Pump, LockfreeEndpoint)
let (pa, mut a, _) = setup();
let (pb, mut b, address) = setup();
let mut worker_a = Worker::start(pa); // your own pump threads
let mut worker_b = Worker::start(pb);
let peer = connect(&mut a, &mut b, address);
send(&mut a, peer, b"owned rings, caller-owned threads".to_vec());
```

The complete, compiling version is [examples/lockfree_thread.rs](examples/lockfree_thread.rs)
with helpers in `examples/support/lockfree_common.rs`.

## Documentation

- [Application API guide](docs/rings-api.html): self-contained HTML with examples,
  ownership rules, backpressure and configuration.
- [Wire protocol specification](PROTOCOL.md): packet layouts, handshake,
  authenticated fields, ACKs, nonce/key epochs, framing and FEC interoperability.

## Application API

`stp::new_pump(...)` or `stp::new_pump_with_options(..., NetworkThreadOptions {
rings: RingConfig { send: 128, control: 32, receive: 128 }, ..Default::default() })`
returns `(Pump, LockfreeEndpoint)`. Each ring capacity (`send` applies per lane) is a
power of two from 1 to 65,536; queue counts stay 1..=64. The pump and endpoint are `Send`; the endpoint is deliberately not `Sync`.
`NetworkThreadOptions` and `NetworkThreadStats` keep their names; they do not
imply library-owned threads.

Set `NetworkThreadOptions.application_protocols` to an owned, preference-ordered
`Vec<u64>` of 1–32 distinct nonzero Magic2 identifiers. For a Cursus endpoint,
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
- `try_connect(address)`, `try_disconnect(peer)` and `try_control(Control)` use the
  control ring. Disconnect cancels local state without flushing or sending a wire
  close. Duplicate connects are silent no-ops.
- `try_recv() -> Option<Event>` drains one ordered stream: `Connected`, `Message`,
  `ConnectFailed`, `Disconnected`. `Connected` precedes a peer's messages and each
  association yields at most one `Disconnected`.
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
at most pps x datagram size, and the datagram size (TU, 512 to 9216 bytes plus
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

## Connection capacity and memory budget

Pump constructors (`stp::new`, `new_pump`, `new_pump_with_options`) hold at most
`NetworkThreadOptions::max_connections` associations (default 1024, at least 1).
The limit counts main-map associations, including handshakes in progress, plus
scheduled restarts. Replacement candidates (a known peer handshaking again, at
most one per association and 32 per endpoint) live inside their association and
are not counted. Inbound hellos for a new association beyond the limit are
dropped and counted in `Stats::inbound_refused_capacity`; local connects fail
with `ConnectFailure::Capacity`. The association map reserves `max_connections`
entries up front.

Raising `max_connections` does not raise `SendQueueConfig::max_active_queues`
(default 1024). That limit counts each allocated (association, logical queue)
send lane, idle lanes included, until the association closes.

`endpoint_memory_budget(max_message_size, &options)` returns a planning
estimate for one endpoint:

```text
total = fixed + max_connections * per_connection + receive + send
```

- `fixed`: pump state, rings, the association map, and 32 replacement
  candidates sized as associations.
- `per_connection` (`connection_memory_bytes`): one association's protocol
  state, receive windows, ACK maps, send lanes and in-flight encoder headers;
  about 690 KiB with one logical queue and default rings.
- `receive`: the receive budget's limit less the per-association receive
  charges (reassembly, FEC decoders and their workers).
- `send`: FEC encoders for admitted send work (bounded by
  `SendQueueConfig::global_bytes`) plus the endpoint-wide retention pool.

Each term is preallocated or capped, so the estimate does not grow with traffic
or time. It excludes application payloads (queued sends, delivered messages not
yet dropped) and is not a heap or RSS upper bound: allocator overhead and a
small per-association allowance are calibrated, not proven. The receive term
holds only for an endpoint with its own `ReceiveMemoryBudget`; size one with
`receive_memory_for_connections`. A shared budget, including the 4 GiB
process-wide default used when `receive_memory` is `None`, bounds all of its
endpoints together. With defaults and a 1 MiB message limit, 1024 connections
and a private 256 MiB receive allowance give about 1.3 GiB.

FEC late-repair retention is one pool per endpoint (64 MiB of source, 4096
messages) rather than 64 MiB per association. It admits first-come,
best-effort: there is no per-peer share, waiting order or cross-peer eviction,
so one peer can fill it and others then take `P4Forget::Quota`. A refusal drops
late-repair retention for that message; it never blocks original sends.

These limits apply to the pump constructors. The low-level
`connect_to_endpoint` on a caller-owned map has no `max_connections` and gives
each association its own retention pool.

## Compatibility

Both peers must run this protocol: unknown handshake selectors are rejected.
Constructor message limits are local and are not advertised to the peer, so
coordinate them in your application if they matter. The wire format is specified
in [PROTOCOL.md](PROTOCOL.md); connection capacity does not change it.

Connection capacity changes the source API: exhaustive matches must handle
`ConnectFailure::Capacity`, which also replaces `InvalidAddress` when the
receive budget cannot reserve a local connect. Full struct literals and
patterns must name `Stats::inbound_refused_capacity` and
`NetworkThreadOptions::max_connections`; build options with
`..Default::default()`. `get_connected`, `get_connected_mut` and
`connect_to_endpoint` take a `ConnectionMap`
(`HashMap<ConnectionKey, Box<ConnectionTrackingData>>`), so box values in
caller-owned maps.

## Security and transport boundaries

- Only `Noise_IK_25519_ChaChaPoly_BLAKE2b` is supported for encrypted STP. The
  responder's raw X25519 static public key must be known. Developer plaintext is
  for tests and is **not secure**.
- Peer discovery, authorization and deciding which keys to trust belong to the
  application.
- Overhead is 22 bytes per connected packet (6-byte header plus 16-byte tag). The
  UDP transmission unit starts at 512 bytes and is searched upward (1204, 1452,
  1472, 2048, 4096, 8192, 9216) with default-on recovery probing. Paths below 512
  bytes are unsupported. Generic recovery probes alternate 512-byte/current-TU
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

Cryptography uses crates.io dependencies: `curve25519-dalek`, `chacha20poly1305`,
`blake2` and `blake3` (pure-Rust feature). The Noise IK handshake that combines
them is STP's own `noise` module in `src/crypto.rs`. STP's FEC is a Rust port of
[Wirehair FEC](https://wirehairfec.com) by Christopher A. Taylor; its BSD-3-Clause
license is in `src/wirehair/LICENSE`, and notices for retained RNG code are in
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
