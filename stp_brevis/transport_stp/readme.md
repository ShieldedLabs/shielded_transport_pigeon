# Shielded Transport Pigeon — Lingua Brevis port

Linux-first implementation of Shielded Labs STP, pinned to upstream
[`fc4d161c1123190860c39ca8a218e9a2d59f9d10`](https://github.com/ShieldedLabs/shielded_transport_pigeon/tree/fc4d161c1123190860c39ca8a218e9a2d59f9d10), protocol version **6**.
The implementation is Brevis source, not a wrapper around the Rust library.
Upstream attribution and MIT license are retained in `license`; component
licenses accompany their implementation directories.

## Public API

`transport_stp.lbc` is the application API; the rest of the directory is the
implementation. Usage is shown at the top of that file. In short: zero a
`Stp_Context_Config`, call `stp_context_config_default(c, max_message)`, create
the context (`stp_context_init_linux` owns a UDP socket, port 0 picks one and
`stp_local_port` reports it; `stp_context_init` on Serenum owns no socket and the
application hands datagrams in with `stp_serenum_pump_ingest` and sends what
`stp_serenum_pump_drain` gives out), then `stp_try_listen` / `stp_stop_listen`
identities at any time and `stp_try_connect(ctx, from, remote)` from any
identity, listening or not. Only a listening identity answers an incoming hello
(strict responder rule, 2026-12-16): an existing association or connect attempt
with the hello's source IP and port lends it nothing. So after `stp_stop_listen`,
or for a key that never listened, an established association keeps running but the
peer cannot replace or re-key it (a peer restart must wait for it to time out),
and a simultaneous connect resolves only when the listening side holds the larger
key (the tie-break makes the larger key the responder; otherwise nobody answers and
both attempts fail at the connect timeout). Peer-to-peer applications where both
sides may dial should connect from an identity they are listening with.
Tests: `bench/api_listen_test.lbc` (Linux sockets; phase 4 checks that refusal),
`bench/api_datagram_test.lbc` (socketless), `bench/api_rust_interop.lbc` with
`bench/rust_peer/brevis_peer.rs` (Rust reference peer).

[Wirehair forward error correction (FEC)](https://wirehairfec.com) was created by
**Christopher A. Taylor**. STP includes a pure Brevis compatibility port; its
BSD-3-Clause copyright, license and separate GF256 notice are retained in
[`wirehair/license`](wirehair/license). See [`notice.md`](notice.md) for attribution.

## Frame-owned API and message memory

The preferred path is now `context.lbc` + `message.lbc`, driven by
`pump/frame.lbc` and `linux/frame.lbc` or `serenum/frame.lbc`. The older
caller-arena Endpoint/Connection/Pump interfaces remain compatibility layers for
existing programs and differential fixtures; their historical network results
below do **not** qualify the new adapters.
Offline fake rings and crossbuilds alone are not network interoperability or
throughput proof.

- Legacy `stp_linux_memory_init(memory, virtual_bytes, maximum)` reserves a
  private anonymous window; `stp_serenum_memory_init(memory, base, bytes, maximum)`
  uses an exclusively reserved, initially unmapped window. Legacy free immediately
  returns backing. New `stp_linux_memory_init_policy(memory, virtual_bytes,
  minimum, maximum, grace)` enables reuse; Serenum's corresponding constructor
  takes `(memory, base, bytes, minimum, maximum, grace)`. Common platform init is
  `stp_memory_init_policy(memory, base, bytes, page, minimum, maximum, grace,
  back, drop)`. Callbacks must back a zero-filled range transactionally or drop
  the entire supplied range; failure preserves the range and existing ownership.
  Minimum rounds **up**, maximum **down** to a platform grain; inconsistent limits
  fail. The minimum is **total backing**, not idle cache in addition to live data.
  Startup provisions/touches that floor. Linux does not `mlock`: this is managed
  backing admission, **not** an unswappable RAM/RSS or fault-latency guarantee.
- Policy free retains dirty backing without a syscall or whole-buffer zero.
  Admission scrubs only newly exposed stale bytes, preserving zero-fresh semantics;
  `reserve` alone never exposes usable bytes. Pump continuations grow backing by
  one grain; application allocation/setup may zero the whole requested size and
  are outside the Pump budget. Fixed `minimum == maximum` preprovisions backing
  once and reuses it without hot back/drop calls when a suitable contiguous prefix
  exists. Reservation chooses the first fully retained fit, otherwise the fitting
  hole with the largest retained prefix (first wins ties). Live/root addresses never
  move. Cached pages in a different virtual hole cannot satisfy a stable reservation:
  budget, address fragmentation and the 4096
  descriptors can still refuse allocation. Explicitly trim idle excess and retry
  if a dynamic budget is occupied by unsuitable cached backing; no hidden eviction.
- For a deterministic fully backed **fixed arena**, use
  `stp_linux_memory_init_fixed(memory, capacity)` or
  `stp_serenum_memory_init_fixed(memory, base, capacity)`. These explicitly set
  virtual reservation, minimum and maximum all to `capacity`, with zero grace;
  capacity must be nonzero and platform-grain aligned. Every extent remains fully
  retained: reserve/admit/free/partial release/maintenance make no back/drop calls
  after successful startup, until explicit teardown. No backing is stranded in
  other holes, but contiguous virtual capacity and descriptors can still refuse.
  **The full virtual size of every outstanding reservation consumes arena space
  immediately**, even before admission; a root reserving the whole capacity leaves
  no room for another allocation. Existing sparse constructors are unchanged.
  Linux still does not lock pages or guarantee RSS/fault latency.
- `stp_memory_set_time(memory, now)` supplies monotonic caller time in the same
  units as `grace`; backwards time is rejected. Free/partial retirement stamps that
  time; merged idle tails conservatively use the newest timestamp. Call
  `stp_memory_maintain(memory, now, steps)` to return aged idle excess, or
  `stp_memory_trim_to_floor(memory, steps)` to ignore grace. Both return bytes
  dropped and never return live backing. Each budget credit permits at most one
  descriptor visit/adjacent merge and one grain attempt; a contiguous idle-tail
  batch consumes one credit per grain even on callback failure. Thus a call visits
  at most `steps` descriptors, attempts at most `steps * page` bytes, and may return
  early after a sweep. The linked cursor skips unused slots; dropping schedules
  one bounded follow-up coalescing sweep. There is no hidden unbounded scan,
  thread, timer, or automatic maintenance.
  `stp_memory_set_limit` refuses a maximum below current **total** backing/floor;
  trim before lowering it. `.used` is live admitted bytes, `.cached` idle bytes,
  `.backed == .used + .cached`; `.peak` is peak total backing. `.refusals` is split
  into `.refusal_budget`, `.refusal_os`, `.refusal_descriptors`, `.refusal_address`;
  `.back_calls`/`.drop_calls` include failed callback attempts and startup, while
  `.scrubbed_bytes` counts reusable-byte zeroing (not initial floor provisioning).
- Optional `Stp_Memory_Owner_Service` supplies an explicit **caller-driven** quiet
  maintenance deadline; it is not part of a Pump epoch and creates no timer/thread.
  Initialize it with `stp_memory_owner_service_init(service)`. After all application
  frees and ordinary maintenance, before every wait, call
  `stp_memory_owner_service_step(service, memory, now_ns, credits)` and clamp the
  application's wait deadline by `stp_memory_owner_service_wakeup(service)`.
  Supply fresh `stp_memory_set_time(memory, now_ns)` before epoch and application
  allocation/free/retirement boundaries to honor grace. Free stamps the last
  supplied time; service does **not** retroactively timestamp earlier frees. The
  performance drivers refresh time immediately before source-message free too.
  The owner must process queued application/release events before sleeping; the frame wakeup already
  returns immediately while its event ring is nonempty. A later free must cause
  another service step before a wait, including when the previous deadline was
  disarmed (`U64_MAX`). All helper time/grace units are **nanoseconds**.

  ```brevis
  // Once, after memory initialization:
  stp_memory_owner_service_init(service,);
  // Each owner turn, outside the Pump epoch and after application frees:
  stp_memory_maintain(memory,now_ns,8,);
  n1 valid=stp_memory_owner_service_step(service,memory,now_ns,256,);
  n64 wake=stp_memory_owner_service_wakeup(service,);
  sī application_deadline<wake { wake=application_deadline; }
  // Check valid before passing wake to the platform's ordinary wait API.
  ```

  First/recheck age delay is `max(grace, 100 ms)`, explicitly coarse even for
  `grace == 0`, not an exact expiry promise. Successful drops continue after 1 ms;
  zero-byte cursor walks after 10 ms, limited to 4096 no-progress credits before
  another coarse age wait. Failed drops back off from 50 ms to a 1 s cap. Earlier
  armed deadlines are never postponed by routine calls/frees. No excess backing
  disarms the service, so fixed arenas require no maintenance wakeups. Credits
  must be 1..4096; they bound descriptors and attempted bytes, **not wall latency**.
  The WAN driver uses 256 credits (1 MiB at 4 KiB); native uses 16 (1 MiB at 64 KiB).
  Native drops can take several milliseconds outside the epoch; choose a smaller
  explicit budget if needed. False reports invalid credits/backward time without
  mutation, or clock exhaustion with the deadline disarmed (a preceding bounded
  drop may already have succeeded). Saturated deadlines never rearm immediately.
  Callers must handle false as an explicit service/clock error, not busy-retry it;
  the performance fixtures stop with a diagnostic. Backing remains subject to the
  Linux residency and address-fragmentation caveats above.
- Linux destruction refuses live reservations, then unmaps backing **including
  the cached floor** and its exclusive window. For caller-owned windows,
  `stp_memory_decommit_step(memory, steps)` refuses live reservations, permanently
  clears the floor, and returns true once all backing is dropped; retry bounded
  calls before releasing the window. Linux decommit uses `MADV_DONTNEED`, not
  guaranteed after-free page protection. Stale raw pointers are invalid; message
  ownership/generation guards protect handles, not arbitrary raw pointer misuse.
- `stp_context_config_default(config)` and `stp_context_setup(context, memory,
  config, identities, identity_count)` allocate all persistent endpoint, queue,
  packet/codec metadata and work storage from that window. Setup, explicit
  shutdown and application message allocation/free are outside the Pump budget.
  No persistent external arena is retained. Persistent context metadata and codec
  backing count against the limit; the caller-stored `Stp_Memory` bookkeeping
  object (including its 4096 descriptors) does not. Low limits can refuse setup.

  **Peer capacity and predictable storage.** `peers` has no 64-peer ceiling:
  the only bounds are representable indices/address-space arithmetic and the
  configured memory window/limit. `stp_context_required_bytes(config,
  identity_count)` is pure: it returns exactly `context.bytes`, or zero for an
  invalid/overflowing configuration, before any allocation. The identity count
  is the same local key count passed to `stp_context_setup` (still 1..64; it is
  unrelated to the number of remote peers). Round the result up to the memory
  backend's page size when budgeting backed bytes. There is one context
  allocation, no per-connection allocation of persistent tables/workspaces.

  New config fields are `codec_slots` (0 means `min(peers+min(peers,2),16)`)
  and `rx_slots` (0 means 1024, otherwise 1..1024). Defaults preserve the legacy
  1024-entry RX identity retention, but share at most sixteen 8 MiB TX codec
  workspaces per endpoint instead of one per peer. `tags`, `sources`, `units`,
  and `queues` remain independently configurable per peer/queue. Reducing
  `rx_slots` reduces the number of retained RX unit/root identities, not the
  wire format or the maximum application-message size.

  Exact formula, with `S(T)=sizeof(T)`, `P=peers`, `A=P+min(P,2)`, `Q=queues`,
  `I=next_power_of_two(2*A)`, `C=effective codec_slots`, `R=effective rx_slots`,
  `L=send_lanes` (default `A*Q`),
  `B=codec_bytes`, `K=identity_count`, `M=message_slots`, `N=ring_capacity`:

  ```text
  fixed = S(Stp_Endpoint) + S(Stp_Port) + 3*S(Stp_Ring)
        + K*S(Stp_Endpoint_Identity) + S(Stp_Endpoint_Event)
        + M*S(Stp_Endpoint_Buffer)
        + N*(S(Stp_Endpoint_Send)+S(Stp_Endpoint_Control)+S(Stp_Endpoint_Event))
        + L*(S(Stp_Endpoint_Lane) + N*S(Stp_Endpoint_Send))
        + S(Stp_Codec_Pool)
  per_arena = S(Stp_Endpoint_Peer) + 2*S(Stp_Endpoint_Event)
            + S(Stp_Connection) + S(Stp_Connection_Config)
            + R*S(Stp_Rx_Slot) + S(Stp_Wh_Work)
  per_queue = S(Stp_Endpoint_Ledger) + S(Stp_Connection_Queue_Config)
            + S(Stp_Send_Queue) + S(Stp_Send_Policy) + S(Stp_Wh_Work)
            + sources*S(Stp_Send_Source) + units*S(Stp_Send_Unit)
            + tags*S(Stp_Send_Tag)
  bytes = fixed + A*per_arena + A*Q*per_queue + 8*I + C*(B+24)
  ```

  These types and `codec_bytes` have 8-byte sizes/alignment; the implementation
  checks every product/sum and matches the actual aligned suballocation layout.
  The two extra arenas are bounded confirmed-replacement capacity, not extra
  admitted peers. Historical example (not a current sizing formula): one
  identity/queue, sources=8, units=32, ring=64, message_slots=16, with
  rx_slots=64, tags=256 gave `bytes=29488+A*575696+8*I+C*(B+24)`:
  about 562.2 KiB persistent state per peer, plus shared codecs/index/fixed
  storage. The legacy RX/tag defaults give about 974.2 KiB per peer. The fixed
  CC/replay histories dominate that floor; they are not duplicated codec bytes.
  Lowering just `rx_slots` from 64 to 16 saves 15,360 B per peer (547.2 KiB
  per peer); the 1024-peer example with eight 8 MiB codecs then requires
  642,076,048 B. A smaller profile with `rx_slots=16, tags=64, sources=4,
  units=8` is 541,520 B per peer (528.8 KiB), or 622,770,832 B total at
  1024 peers with eight 8 MiB codecs. FIFO admission adds 24 B to the shared
  pool and 24 B to each send policy (including the embedded connection policy).
  Rebuild all consumers after public record-layout changes. The numeric examples
  above predate RX continuation state and RX-admission record growth; they are
  not current byte requirements. Use `stp_context_required_bytes` for sizing.
  This is an application choice, not a new default: only sixteen RX identities,
  four queued source slots and eight TX units can coexist. Fewer tags retain
  less optional send-feedback detail. A burst/loss/reordering workload with
  more live RX identities can be refused until completion or association teardown;
  lowering these pools is not a claim of unchanged throughput/loss tolerance.

  A codec lease covers a complete encode operation, including every incremental
  continuation, and returns at terminal success/error/cancel. Exhaustion waits
  without allocating, dropping the source, or consuming packet sequence/frame
  admission. Waiters form a cancel-safe FIFO: release reserves the slot directly
  for the oldest live request, so repeated reacquisition cannot jump the queue.
  A reserved request progresses independently of packet/pacing admission; stale
  unit/source identities cancel without pinning a source. Free slots retain
  cache affinity only when no waiter precedes them. Acquisition, release and
  cancellation/unlink are O(1), single-pump-owner, with no new locks.
  Holding a lease through message acknowledgement would let eight unreachable
  peers starve every healthy sender indefinitely; operation leases avoid that.
  A small pool under many simultaneous large/FEC senders can rebuild encoders
  frequently: configure enough slots for the desired active repair concurrency.

  Configured-but-unused peer connection/queue/RX pages and unused codec pages
  are reserved/backed but not touched by context construction. Establishing an
  idle peer clears its connection, queue/policy/tag/source/unit and RX tables,
  but does not touch its shared codec workspace. Actual codec activity faults
  only the used solver/cache pages, bounded by `C*B`; all persistent storage
  can be conservatively budgeted as page-rounded `required_bytes`.
  Application source/message payloads, sparse RX extents and RX decoder state
  remain dynamic allocations from the same separately configured `Stp_Memory`
  budget. They are **not included** in the persistent formula, nor are adapter
  packet rings, caller control objects, thread stacks or kernel socket buffers.
  The window/limit still bounds these dynamic STP allocations and refuses work
  cleanly when exhausted; payload allocation is not made a fixed peer charge.

  Partial segmented-message roots and admitted segmented units retain accepted
  bytes until completion or association teardown: silence is not an abort, and
  identity/worker pressure refuses new work instead of evicting accepted state.
  Bounded root copy/release work continues promptly across cursor wrap; backing
  or release refusal defers that root by 1 ms without blocking other roots.
  Codec-upgrade refusal preserves originals, bitmap, workspace and charge;
  unrecoverable segmented decode/recovery errors close before packet ACK.
  An active association can retain unfinished state indefinitely within existing
  limits, including empty root metadata from a refused first-unit admission.
  This is not a new delivery guarantee or an admission reservation. Teardown
  still requires event draining and release callbacks that eventually succeed.

  After confirmation and before the first usable RTT, each association has a
  once-only allowance of four ordinary DATA packets, charged at its current TU.
  A fresh confirmed association, including a network-change handshake, gets a
  fresh allowance; repeated readiness within the same association does not.
  Flight limits and handshake admission still apply. Only successful TX commits
  consume the allowance; local refusal does not. A usable RTT or outage cancels
  any unused allowance, and outage recovery does not re-arm it. It neither
  consumes network credit nor repays existing maintenance debt. After exhaustion,
  or when no allowance is available before a usable RTT, bootstrap uses the
  locally capped historical 100 pps.
  RTT-seeded, finite-shoulder startup is the only startup policy; there is no
  mode selector or legacy opt-out. It seeds startup from 46,720 network bytes per
  max(first usable transport RTT R0, 10 ms) (4x the original 11,680-byte
  numerator) and grows at raw 4x per max(R0, 10 ms) on delivery-backed active
  time. This floor affects only the startup seed and growth exponent; measured
  RTT, delivery-credit accounting and the normal congestion curve are unchanged.
  Zero or unknown/saturated RTT does not seed startup.
  The startup timebase is the first sample; it is never refined (STP 6.0.0).
  `expected_send_bytes_per_second` is the configurable network-byte-rate shoulder
  hint, not a cap or bandwidth evidence. Its smoothstep width is coupled to growth:
  `8*ln(1.5)/ln(4)` times `max(R0, 10 ms)`, delaying half that width; the
  minimum log slope is `ln(4)/4`, with matching value and slope at both joins. Context and low-level
  connection defaults set `STP_DEFAULT_EXPECTED_SEND_BYTES_PER_SECOND`
  (131,072,000 = 125 MiB/s). Callers may override the hint; an explicit zero means
  no hint, not a different startup policy. Fresh and shadow delivery evidence
  uses allowance 4 while startup is active, otherwise 2. Startup exit does not
  itself reset retained ceilings, last-delivery rate or overlapping evidence
  history; later complete windows evaluate with allowance 2. Existing
  first-congested-sample and outage resets remain unchanged. An accepted real
  loss or CE event bounds its discovered anchor by the maximum of the overlapping
  fresh/shadow delivery ceilings before the ordinary beta reduction only if
  `startup_done` was zero when the cut arrived. This includes the cut that exits
  startup; subsequent normal-mode cuts use the unchanged congestion curve without
  this bound. Declining delivery evidence alone is not a congestion event. The
  startup bound uses current evidence, not an independently known bottleneck rate. Exact RTT sampling,
  flight accounting, rate floors and byte credit/debt pacing also apply after
  startup. Initialize configs through their default procedures; removal of the
  selector changes record layouts, so rebuild callers and remove old selector
  assignments. Offline fixture qualification does not establish WAN throughput
  or fairness.
  `Stp_Context_Config.max_udp_payload` and `Stp_Connection_Config.max_udp_payload`
  optionally bound the **local outgoing UDP payload**, including probes. Zero
  preserves the legacy automatic maximum of 9216 bytes; explicit values must be
  512..9216 or construction/owner start fails. Initialize through the default
  procedures. Context copies the ceiling into every peer configuration, and each
  connection snapshots it at creation, including handshake setup. Keep legacy
  Endpoint peer configurations immutable while its owner runs; changing a caller
  config does not reconfigure an existing connection. There is no runtime setter.
  PMTU candidates are clamped to this ceiling using the existing byte-sized TU
  format (also used by midpoint recovery); 1232 can therefore reach a 1232-byte
  TU. No upward probe or retry wakeup is scheduled at the ceiling. The initial
  TU remains 512, with its startup assessment settled immediately at ceiling 512.
  Received packets, wire/crypto, congestion curves,
  byte accounting and source-release/TU-shrink ownership rules are unchanged.
  Set this ceiling to the adapter's physical UDP limit before construction;
  `Stp_Frame_IO.raw_ceiling` remains a separate raw-IPv6 transport setting.
- **Application-idle probe backoff.** Generic recovery probes retain their
  alternating 512-byte/current-TU sizes. When neither application sending nor
  application receiving is active, successful generic-probe commits schedule
  the next probe after 250 ms, 500 ms, 1 s, 2 s, 4 s, then 5 s (capped).
  Probe traffic and its ACKs do not count as application activity. Admitting an
  application send or parsing incoming application content resets the cadence;
  receiving does not wait for a complete message or application consumption.
  Pending application transmission/repair and unresolved TU work conservatively
  retain active probing. Retained receive assemblies or completed message leases
  alone do not keep a silent connection active. Failed local sends do not advance
  the ladder. A generic probe finalized as lost withdraws the backoff using the
  existing loss detector; it does not wait for new application traffic. The reset
  shortens the next deadline to at most the last generic commit plus 250 ms,
  which can already be due. Active-transfer and outage-probe rules, ACK policy,
  RTT/recovery thresholds and the five-second keepalive gate are unchanged.
  Lower idle probing delays idle path/TU-failure detection; it does not guarantee
  NAT binding survival. The existing two-second outage gate can also fire on
  healthy multi-second-RTT paths; backoff can change how often that gate fires,
  even though its threshold and recovery procedure are unchanged.
  Rebuild callers: the connection record gains private cadence state; wire format
  and peer negotiation are unchanged.
- **RX-only message admission.** `Stp_Context_Config.receive_maximum` and
  `Stp_Connection_Config.receive_maximum` select the initial incoming-message
  maximum; zero preserves the legacy `maximum`, otherwise use `1..maximum`.
  Every fresh, restarted or replacement core starts with that initial policy,
  before application exposure. The existing `maximum` remains the unchanged TX
  limit and absolute RX resource ceiling. Initialize configs through the default
  procedures and rebuild callers after these record-layout changes; there is no
  wire negotiation.

  On the serialized pump owner, `stp_endpoint_owner_receive_maximum(endpoint,
  peer_key, handshake_hash, bytes)` returns true only after applying the policy
  to that live association: the key's current association must have exactly
  that 64-byte handshake hash (from its Connected event). Unknown/stale peers, invalid
  bounds and stop-requested/stopped endpoints are refused without mutation.
  Low-level receiver owners may use `stp_receiver_set_receive_maximum` directly.
  Never modify live peer configurations to change policy.

  A separate application owner uses `stp_endpoint_try_receive_maximum(endpoint,
  peer_key, handshake_hash, bytes, token)`. True means **enqueued, not applied**.
  Wait for event kind 6 (ReceiveMaximum), matching token/peer/handshake_hash;
  `STP_RECEIVE_MAXIMUM_STALE` means the key's association is no longer that one;
  `data.m` echoes the requested bound, and `reason==STP_RECEIVE_MAXIMUM_APPLIED`
  means applied. Nonzero reasons reject the operation. Only then submit a
  DOCUMENT or other send that enables the newly allowed incoming operation:
  the control and send rings have no shared ordering. Stop cancels unanswered
  requests, including unpublished/unread completions; once stop is observed,
  abort enablement even if an old success event is subsequently read.

- **Packet-rate caps (Rust 5 `RateLimits`).** `Stp_Context_Config.rate_limits`
  (`Stp_Rate_Limits`: `out_per_connection`, `out_total`, `in_per_connection`,
  `in_total`, each enabled by its `have_` flag; zeroed is unlimited) is copied to
  every arena. `out_per_connection` combines with any constructor `max_pps` by
  taking the lower. `stp_endpoint_try_rate_limits(endpoint, limits)` replaces all
  four at runtime (enqueue only, no completion event); the owner applies them to
  every live connection and every later fresh, restart or replacement core.
  Caps count DATA packets only; incoming caps are advisory CE marking.

  The bound is snapshotted only when transport actually admits a fragment,
  symbol or root, not when it merely allocates a refused shell or begins decoder
  setup. Admitted messages retain that bound across lowering, including later
  segmented sibling units, retries and retained completion identities. New
  messages use the current bound. Lowering does not shrink memory/worker budgets
  or revoke already admitted data; global and per-receiver hard resource limits,
  allocation refusal and TX limits still apply. Admission permission is not a
  memory reservation or an allocation-success guarantee.
- **Association-exact commands.** Every app->pump command or app-owner call
  aimed at one connection names the association, not just the key: the key
  plus the 64-byte `handshake_hash` that its Connected event carried (Message
  and Disconnected events carry it too; ReceiveMaximum completions echo it).
  `try_send`/`stp_message_send`, `send_fits` and `queued_send_bytes` act only
  if it is the association the app owner last saw Connected and still open;
  otherwise the send is dropped as unknown peer (SourceReleased 1).
  `try_disconnect(endpoint, key, hash)` closes only the key's current
  association with that hash; a null/zero hash cancels only an attempt that
  has not published Connected (connect or logical restart). A command naming a
  replaced, restarted or reconnected association changes nothing
  (`stale_disconnects` counts refused disconnects); the app sees its
  Disconnected and the successor's own Connected, which it must name.
  `bench/association_race_test.lbc` provokes each race.
- Send lanes (Rust 5 `SendQueueConfig`): every accepted send waits on its own
  bounded lane, one per (association, logical queue), created by the first
  accepted send of that pair and kept until the association closes and the core
  has retired all of its bytes. Each lane holds `ring_capacity` records.
  `try_send` returns false without taking ownership when the endpoint is stopped,
  an argument is invalid, or a budget refuses: the message is larger than its
  queue's byte limit (`send_queue_bytes`, default `max(4 MiB, maximum)`, or
  `send_queue_limits[q]`) or than the remaining total (`send_total_bytes`,
  default `max(64 MiB, 4 * largest queue limit)`), `send_messages` (default
  65536) messages are queued, a new lane is needed while `send_lanes` (default
  `(peers + replacement arenas) * queues`; Rust's default is 1024) are live, or
  the lane is full or its queue's bytes would exceed its limit. Bytes and the
  message count stay charged until the core retires the message. A refusal
  makes the endpoint ready again as soon as any charge is released. True with
  no lane: an oversized (`len > maximum`), invalid-queue or unknown/closed-peer
  send is dropped and counted inside `try_send`, in that order, and its
  ownership returns as `SourceReleased` 2/3/1; if the port drop ring is full
  it is released at once instead: `send.drop` is set to that reason, the
  caller keeps data/token and no event follows (`stp_message_send` then frees
  the message and empties its handle). Sends still queued when their
  association closes return as uncounted `SourceReleased(1)`. The pump visits
  lanes round-robin, so a peer or queue whose core is full only counts
  `send_head_blocked` and never delays other lanes; each lane stays FIFO.
- Send: `stp_message_alloc(memory, bytes, message)` gives writable owned bytes;
  set `message.len` no larger than its backing, then
  `stp_message_send(endpoint, message, peer_key, handshake_hash, queue, dscp, token)`. False
  retains application ownership. True makes bytes immutable until the matching
  SourceReleased event (not delivery confirmation). `stp_message_receive`
  returns every lifecycle event and a message handle for Message/SourceReleased.
  `stp_message_free` releases received leases or application-owned allocations;
  stale handles, double free and free/send while STP owns a source fail.
  SourceReleased reasons are NORMAL=0, unknown peer=1, oversized=2, invalid
  queue=3, STOPPED=4 and UNSENDABLE=5. NORMAL waits for the source's final framed
  packet (including an adjacent duplicate) to reach local TX commit. A TU shrink
  can abandon a whole source whose fixed-width codeword no longer fits; cleanup
  visits at most 32 slots per service. UNSENDABLE returns ownership, not success:
  applications decide whether to retain/retry the content. Fresh upward proof
  promotes at the next packet-construction boundary, not a coded-unit drain.
  Admitted codewords remain immutable; their equations use the current padded
  packet TU. A one-shot startup guard caps new units at eight segment symbols
  through the prompt second probe outcome; failure/cancellation/expiry or an
  unavailable second probe ends it without waiting for data or adding a timer.
- Receive: `stp_rx_path_ingest(path, packet)` authenticates/decrypts directly from
  the dispatcher's transient ring record into pre-backed bounded STP packet slots.
  It retains metadata, not RX-ring pointers. Full queues refuse immediately.
  Unknown/Noise packets use a separate small bounded copied exceptional FIFO;
  no public-key work, FEC, message delivery or OS allocation occurs in ingest.
  A cryptographically ready responder (association state 2) also decrypts its
  first protected packet here; its Connected intent stays in that bounded packet
  record until Pump runs. In this new API, admission is independent of application
  event FIFO capacity: Pump retains at most the connection's existing Connected
  flag and completed message, publishing Connected exactly once before Message
  after application space returns. The legacy `endpoint_owner_input` entry point
  keeps its older lifecycle-capacity admission check. Full owned packet storage
  refuses before authentication, replay or state mutation, so exact retry works.
  Managed completed messages also stay core-owned on publication/lease-descriptor
  refusal, without reallocating or copying, and retry after space returns.
  Compatibility counters named `receive_dropped_full` / `receive_dropped_pool`
  count refused publication attempts; they are not necessarily lost managed
  messages. Packet/exception FIFO overflow counters do count discarded datagrams.
  Pump retries the oldest exceptional record first. While its Noise work is busy
  or retained, the authenticated FIFO head may proceed only if no older queued
  exceptional record shares its source IP and UDP port (scan bounded by 64).
  Network readiness uses the same rule; records and plaintext leases never move.
  This is not universal peer isolation: a same-source exception or application
  backpressure can still block the authenticated head and all records behind it.
  Ingest and Pump must run sequentially under the same serialized owner.
- `stp_udp_dispatch(ring, local_ip, routes, packet_budget, until, clock,
  timestamp_to_ns, stats)` validates IPv6/UDP length, destination and checksum,
  routes by destination UDP port, and consumes at most the packet/deadline budget.
  Other UDP users supply their own routes. Linux instead calls nonblocking recv
  in `stp_linux_frame_ingest` before its epoch.
- `stp_frame_pump_epoch(pump, absolute_deadline_ns, max_work)` never waits.
  A nonempty admitted epoch calls `acquire_tx(context) -> @Stp_Raw_Ring` and
  `release_tx(context, ring)` exactly once, including an empty/null TX view.
  V2 raw IPv6 ring layout is shared by Serenum, Linux and intermediate rings;
  `stp_raw_ring_zip` boundedly transfers complete records between such rings.
  Callback owners provide external multi-writer locking once per epoch, not per
  packet. Linux's callbacks boundedly flush the intermediate ring with sendmsg.
  For composed waits, `stp_frame_pump_poll_wakeup` separates CPU/timer work from
  a raw-output-blocked incomplete sweep; the existing `next_wakeup` API remains
  conservative. `stp_linux_frame_poll_state` returns that deadline and the socket
  poll mask (POLLIN, plus POLLOUT only with queued raw output). Keep the finite
  retry deadline, compose application work/deadlines, and ingest/epoch after any
  wake; queued output alone is not an immediate CPU-work deadline.
- A dedicated network owner can instead pair `stp_frame_pump_network_epoch`
  with `stp_frame_pump_network_poll_wakeup`. The corresponding Linux APIs are
  `stp_linux_frame_network_epoch`, `stp_linux_frame_network_poll_state` and
  `stp_linux_frame_network_wait`. Use the network epoch, not the legacy epoch,
  before this poll query: it skips known app-blocked stages without consuming
  their work budget. Existing epoch and conservative wake APIs retain their
  behavior. All frame calls still share one serialized owner.
  Unread app events alone do not request network CPU work. Network poll state
  returns an absolute RAW-clock deadline and socket mask: POLLIN while owned
  authenticated RX has capacity, and POLLOUT only with queued raw TX. Full app
  events or exceptional RX alone do not remove POLLIN. The common-pump caller
  must compose platform TX writability, the Port wake source, and its own work
  and return queues; a deadline alone is not a complete wait condition.
  Process owner work after every wake or EINTR. Linux network wait drains/resets
  the coalesced Port wake before its final readiness check; a pending notification
  returns 0 to the owner rather than sleeping over an application return queue.
  Stats requests remain an immediate caller obligation: frame adapters do not
  implement a stats service. The readiness queries are read-only advisory
  scans of the ACTIVE peer set (below), not of every configured peer.
  No fixed polling fallback or background thread is added.
- Frame peer scheduling is explicit state, not a rotation over every peer.
  Every `stp_endpoint_ready_dirty` (RX ingest/step, app send admission, owner
  commands, handshake, insert/remove) also queues the peer on the WORK FIFO,
  serviced in the next pass. After each visit the peer is classified:
  IDLE when it is established and quiet (no queued, in-flight or owed data,
  ACK timer, pending receive or event, outage, key rollover, closing or restart;
  nothing sent or heard for `hold_ns`, default 200 ms) and its own earliest
  deadline is not before the next slow-lane pass; otherwise ACTIVE, keeping that
  deadline. A pass visits WORK peers, ACTIVE peers whose deadline is due (or that
  have CPU work), and, every `slow_ns` (default 1 s,
  `stp_frame_pump_set_idle_lane`), every slot once; the three sources take
  turns pick by pick. Wakeups are the minimum
  over ACTIVE deadlines and the next slow-lane pass; idle peers cost nothing
  between passes, and their keepalive/expiry deadlines still fire on time. The
  owner clock is read once per pass and again only after RX/Noise/TX work.
  An empty receiver schedules no 100 ms maintenance sweep.
- Frame work is resumable: Noise/X25519, connection setup, Wirehair creation,
  feed, save, recovery/encode, root copies, plain bitmap backing and teardown.
  One Noise owner quantum is at most 32 bounded crypto microquanta; its child
  X25519 step remains one field operation. The frame still checks a fresh clock
  before the next Noise/RX/peer stage; max_work counts owner stages, not field ops.
  One codec owner quantum is at most 64 continuation micro-units, each with at
  most one 512-byte native bulk operation (32 KiB total bulk upper bound), plus
  bounded metadata work. Setup/root-copy/bitmap-zero chunks are at most 4096
  bytes; page operations use one platform grain (4 KiB Linux, 64 KiB Serenum).
  Close drops at most 32 queue records per continuation and gives RX pages back
  incrementally. Each owner quantum checks a fresh clock before proceeding.
  This bounds library work, not scheduler/syscall wall time or arbitrary callback
  time. Callbacks, including entropy overrides, must be nonwaiting/nonreentrant.
  Linux frame entropy is one `getrandom(GRND_NONBLOCK)` attempt, with failure
  explicit rather than blocking/retrying. No synchronous Noise fallback is used.
- Disconnect cancels an accepted but not-yet-inserted Connect. Any Disconnect
  advances a conservative endpoint admission epoch: already-admitted responder
  authentication is discarded, including unrelated peers, so senders may retry.
  Epoch wrap is modulo 2^64; no live work can survive 2^64 consumed closes.
  Pending ConnectFailed is retained under event FIFO backpressure until emitted.
  Work objects and their codec/input/output/snapshot storage stay pinned while
  busy. Partially saved cache rows are invalid and never published as valid.

All frame/context/message/memory calls share one serialized owner in the
application frame model. Do not concurrently allocate/free from the same memory
manager on another thread, or mutate borrowed message bytes. No SPMD/barriers or
spin-mode changes were added: no measured benefit justified them. Explicit frame
shutdown stops admission, cancels continuations, destroys core-owned unreturned
sources and drains compatibility state; published application leases still must
be freed before `stp_context_destroy`. `stp_frame_pump_close` returns 0 (retry)
while either producer admission guard is held, retaining all pump resources; call
again after the producer returns. It returns 1 once finalized, including repeated
calls. Linux/Serenum frame-close wrappers propagate retry without destroying RX,
state or sockets; their 0 with state already zero means already closed. Close and
epoch remain serialized owner calls, not concurrent teardown APIs. A source
retained for repair is not released merely because queued bytes reached zero.

## Local service limitation and scheduling diagnostics

Congestion growth excludes **demonstrated, eligible service time which the
existing pacer cannot retain or convert**, separately from application-empty
pauses. This is not a throughput estimator or a new rate cap. A busy quantum,
queued application bytes, encoder continuation, or expired deadline alone is
not sufficient. A connection must already have observed ordinary TX demand,
open flight/history capacity, and no output retry or outage. Only time beyond
its known pacing eligibility plus the 500 us cooperative retry quantum
is eligible for exclusion.

This follows STP 6.0.0 `LocalService`. Each send pass that reaches the send
setup ends with the app-limit update (pass clock, post-send has_data) and an
obligation stamped with a fresh monotonic read: eligible when data is left, the
last fill was not empty, flight and history have room, there was no outage or
local send drop, and (Brevis) the owner ring is not blocked and no TU sweep is
running. An outage pass keeps the previous obligation. A Brevis pass may be
suspended between packets by the owner; every packet boundary replans and the
pass ends when `tx` has nothing more to send or the next service begins. It is
due at once when a grant is ready, otherwise one packet interval later. Every admitted connected packet and every
connected service assesses the live byte pacer: the excluded time is the pause
since the obligation (beyond due plus grace), bounded by the pacing credit the
pause discarded over the four-slot cap. Only the not-yet-accounted part is
applied. It slides the curve anchor (never past now); while app-limited, the
part before the app-limit began shortens the app-limit offset instead. The whole
pause advances startup ACK credit, so startup stays delivery-backed. A CC reset,
undo or outage retires the obligation.

The public frame owner counts its calls (`WORK` vs `LATE`) and records actual
deadline/max-work yields. Direct `step`/`tx`/`tx_commit` users and the legacy
Linux owner share the connection accounting but not the call counter or those
yield reasons. Direct owners may call
`stp_connection_local_yield(connection, now_ns, reason)` after an actual yield;
it only labels telemetry.

STP reacts to congestion only through loss and CE; a queueing-delay response is intentionally absent pending a future design.

The single congestion curve remains authoritative. Local exclusions shift its
virtual epoch, not network send/ACK timestamps. Genuine CE, loss, recovery,
RTT reanchoring and outage processing remain active. Cuts from old sends
conservatively evaluate the one shifted curve; they do not reconstruct
historical curves or measured network capacity.

The loss/CE event guard is measured from the physical time of the last accepted
real congestion event, not from the virtual rate-curve time. Initialization,
startup seeding, accepted startup congestion, accepted ordinary loss/CE and
outage resume establish that physical guard epoch. Application-idle anchoring,
local-service exclusions and RTT reanchoring may move the curve coordinate but
must not move this guard or invalidate otherwise eligible post-event loss/CE
evidence. The existing RTT guard interval and stale-event rejection still apply.

Existing `Stp_Connection_Stats` snapshots (including Endpoint snapshots) add:

- `cc_app_limited` and `cc_local_service_limited`: distinct flags. The latter is
  the **last owner-assessed interval**, not a prediction that the CPU is still
  saturated at snapshot time; `cc_local_service_observed_ns` timestamps it.
  Preparing a new obligation does not erase that observation. A later healthy
  assessment, output refusal or outage clears it.
- `cc_app_limited_ns`, `cc_local_service_excluded_ns`, `cc_curve_paused_ns`:
  monotone nanosecond totals. The first two describe separate causes; the third
  is the effective union, not their sum. Overlap cannot charge the curve twice.
  `cc_pause_observed_ns` is the latest owner CC accounting sample. Snapshot reads
  do not extrapolate intervals or mutate the congestion controller.
- `cc_local_service_entries`: obligations with a first positive exclusion;
  `cc_local_service_reason`: bit mask of the latest positive assessment.
  `WORK=1` denotes forfeiture within the obligation's pump call (or entered
  before it was late), `DEADLINE=2` an observed deadline yield, and `LATE=4` an
  obligation already late when a later pump call began.
  Brevis additionally records `MAX_WORK=8` for an actual frame work-count yield,
  and `ENCODER=16` when that yielded eligible work was a live encoder continuation.
  The corresponding `cc_local_service_work`, `cc_local_service_deadline`,
  `cc_local_service_late`, `cc_local_service_max_work`, and
  `cc_local_service_encoder` counters count obligations with a first positive exclusion, not
  packets, CPU cycles, or all budget exits. Reasons may overlap.

All fields are initialized by the existing default/init procedures. Absolute
samples use the caller's monotonic nanosecond domain (Linux RAW); RTT statistics
retain their existing units. Applications can compare snapshots and give the
pump more frequent/longer service when local exclusions accumulate. Neither
these flags nor `actual_rate_upps` claim a measured hardware or kernel-send rate.
Frame TX commit means **raw-ring publication**; the Linux flush/sendmsg boundary
is later and is unchanged.

## Application protocol negotiation (Magic2)

`Stp_Context_Config.applications` and `Stp_Connection_Config.applications` are
owned `Stp_Applications` values: `count` plus `ids[64]`. Initialize configuration
with its existing `*_config_default` function, then use
`stp_applications_set(config.applications, ids)` before constructing the context
or connection. The setter copies the supplied slice, accepts **1–64 distinct
nonzero u64 IDs**, zeroes unused entries and leaves the destination unchanged on
failure. A Noise IK initiator offers at most 32 IDs: with more configured its
connect fails through the invalid-argument path (the list is never truncated);
pqIK3 offers up to 64. Directly constructed values must also have zero unused entries. Context
and connection construction reject malformed values before handshake work. Zero
is reserved by the implementations' unnegotiated/Connected invariant; the original
wire description explicitly required zero only for unused offer slots.

Defaults remain the single Crosslink ID `0x89444182b302528e`. Applications must
explicitly choose their own ID(s); no implicit fallback ID is appended. A client
sends IDs in application preference order. A responder chooses the **first
client-offered ID it supports**, regardless of its own list order. No intersection
means handshake refusal. Clients reject authenticated selections they did not
offer. The Noise IK offer is 257 bytes (one count byte, 32 little-endian u64
slots; ClientHello 359 bytes); Magic1 values, profile version, address/key
representation and Noise prologue are unchanged. The pqIK3 offer is 513 bytes (one
count byte 1–64, 64 slots; 529 encrypted), so its message 1 / ClientHello body is
12980 bytes, still 30 fragments of 434 bytes (40 bytes of padding). This size
change has no new selector: pqIK3 peers must both use the 64-slot layout. The full offer is validated before selection: invalid count, active
zero/duplicate IDs or nonzero unused slots are rejected, even after an early match.

Context construction copies the list into owned endpoint/config storage. Legacy
caller-arena Endpoint owners snapshot it from their peer configurations at owner
start; every peer arena must specify the same valid list. Keep the owner configuration
immutable while running. Connection initialization and both ordinary/incremental
Noise beginnings take owned snapshots; editing or discarding the original list
cannot alter an in-flight or established session. Disconnect/reconnect constructs a
new session with the endpoint's fixed list. Supporting an upgrade is an explicit
ordered list such as `[new_application, previous_application]`, not a wire-profile
change or automatic downgrade policy.

The selected nonzero ID is public in `Stp_Endpoint_Event.magic2` for Connected,
Message and Disconnected, and in `Stp_Connection_Event.magic2` for Connected and
Message. `stp_connection_magic2(connection)` returns it only while established
(zero otherwise). Dispatch application bytes using that selected ID, not just a
peer's address or short demultiplexing prefix. A new association binds its own ID,
peer identity, profile and Noise transcript; migration does not authorize changing
an existing association's application.

For direct wire/Noise/association users, explicit-list variants are
`stp_build_offer_applications`, `stp_negotiate_offer_applications`,
`stp_noise_initiate_applications`, `stp_noise_respond_applications`,
`stp_noise_work_begin_initiate_applications`,
`stp_noise_work_begin_respond_applications`,
`stp_association_connect_applications`, and
`stp_association_client_hello_applications`. Each takes an additional
`@Stp_Applications` (last argument, except offer negotiation where it precedes
`chosen`). The old names remain Crosslink-default compatibility wrappers. Finish
uses the initiating state's saved list. `Stp_Noise_Result.magic2` exposes the
selected ID to low-level callers.

## Qualification boundary (historical compatibility path)

This is an implementation under integration, **not a production-security
certification**. Successful fixtures do not prove absence of cryptographic,
constant-time, resource-management, concurrency, or protocol defects.

The reproducible Linux tests cover wire parsing, replay/ACK arithmetic, Noise IK,
packet epochs, component state machines, and real UDP interoperability with the
unmodified pinned Rust public Pump. Both IPv4 and IPv6, both peer roles, and both
Brevis debug and release builds are exercised. The full-connection UDP fixture
has also delivered an exact 2,097,153-byte request and 2,097,210-byte reply in all
eight combinations, including an explicit final application confirmation before
teardown. A three-queue variant sends the large message through queue 2 and the
confirmation through queue 0. A corrected, draining per-connection fixture also
passes a warmed 32 MiB request/reply in both roles and both IP families. These
are bounded tests, not universal parity claims or maximum-throughput claims.

The public multi-peer Endpoint has separate debug/release tests for two concurrent
Rust peers, aggregate readiness, ownership, and typed statistics snapshots. At
post-RX integration freeze `eac26fa2` (RX fix `7320d1b3`), all six default-FEC
32 MiB three-queue star cases passed at a 500 pps cap, covering IPv4/IPv6 and
Rust/Rust plus both Brevis roles. Separately owned application/I/O tests passed
24 cases at 5,000 pps, and the bounded public fault matrix passed 66 cases;
blackhole/outage cases check bounded outcomes, not guaranteed delivery.
The 54-file production-manifest SHA-256 for this freeze is
`1f4543415585e561408bac9c1bcf4eb75e9be7537332dbe1e4e61620efc2c22a`.
These are bounded Linux loopback correctness results. Warm steady-state
performance remains **pending**; they establish no new WAN qualification or
production-security certification.

The original mixed-mode fixture incorrectly requested a 2 MiB + 57-byte plain
reply: protocol 6 limits plain extents to 2 MiB, irrespective of the configured
application maximum. Preserved diagnostics show Rust rejecting exactly that
tail, with zero kernel or application drops. Source release and zero queued
bytes never prove delivery.

The optional per-queue no-FEC override therefore accepts at most 2 MiB. The core
submission API rejects larger plain sources without accepting ownership. The
public Endpoint retains its existing asynchronous admission contract: a successful
`try_send` transfers ownership until the pump classifies the oversized source at
its lane head, returns `SourceReleased(reason=2)`, counts it oversized, and
removes the queued-byte charge. Invalid
plain work is not retried forever at the FIFO head. This deliberately refuses an
invalid override case the Rust sender can emit but its own receiver cannot admit;
valid wire bytes and the default all-FEC public profile are unchanged.

**Deliberate stricter behavior:** `../fulcra/x25519.lbc` rejects an all-zero DH shared
secret and wipes its output; the pinned Snow resolver accepts that result. The
Noise layer propagates the rejection. Valid-key transcript parity is tested;
malformed/low-order-key behavior is intentionally not identical to upstream.
Do not remove this check to obtain a misleading blanket parity claim.

A bounded Serenum D1 vertical slice also passes: the single-owner IPv6 adapter
exchanged an exact 200-byte request and 257-byte reply with the pinned Rust peer
in Stockholm. Separate 65,536-byte request / 65,593-byte reply cases passed in
both peer roles, including DONE/ACK, source release and successful exit. The
owned ports, mappings, uploaded fixtures and temporary firewall rules were
cleaned up. These are bounded WAN interoperability cases, **not** Serenum
multi-peer, maximum-throughput or production-security qualification.

## Layers and ownership

- `wire.lbc`, `sequence.lbc`, `ack.lbc`: exact framing, sequence reconstruction,
  replay spaces, bitmap acknowledgments and feedback scheduling.
- `noise.lbc`, `packet_crypto.lbc`, `association.lbc`: Noise IK handshake,
  full-nonce packet protection, key epochs, identity/prefix binding and immutable
  handshake retransmissions.
- `connection.lbc`: one caller-driven association integrating the receiver,
  sender, ACKs, congestion, FEC, TU recovery, outage handling and explicit leases.
- `connection_cc.lbc`, `fec/`: connection-wide congestion/loss/MTU control and
  pinned adaptive-repair/target policies.
- `send/`, `receive/`: logical messages, codec units, fair queue scheduling,
  ownership accounting, reassembly and Wirehair operation.
- `endpoint.lbc`, `linux/`: public multi-peer Endpoint, caller-driven Linux Pump,
  immutable receive leases, aggregate readiness and typed asynchronous statistics;
  see `linux/contract.md` for the complete ownership/snapshot contract.
- `statistics.lbc`: pinned portable ConnectionStats and receive-sequence telemetry.
- `pump/`: bounded rings, wakeups, caller-driven pump primitives and Linux UDP.
- `wirehair/`: STP-local Wirehair encoder/decoder, GF256 kernels and tables.
- `../fulcra/`: shared reusable platform/printing/cryptographic dependencies.

The low-level connection has **one owner**. It does not own a socket, start a
thread, or free caller memory. Its configuration, source/unit/tag pools, optional
queue/policy arrays, codec workspace and receiver workspace must stay stable
until successful destruction. Applications must preserve submitted source bytes
until their source-release event, including while an FEC repair is retained.
Avoid passing pointers into temporary/literal-expression storage as an
asynchronously retained source; use explicitly owned, stable storage.

There is no hard real-time promise. Like the pinned Rust Pump, a native codec
operation can run synchronously without an internal deadline checkpoint. The
historical Rust `Worker` name denotes an admitted job, not a library-owned OS
thread. Scheduler and allocation delay can also exceed a service quantum.

## Low-level connection API

Import `connection.lbc`; import a dependency directly when calling that
dependency's procedures (Brevis imports are per-file).

1. Call `stp_connection_config_default(@config)` and provide stable receiver
   storage and source/unit/tag pools. Provide sufficient codec workspace for
   messages that require FEC; use the codec's workspace-bound API rather than
   assuming one constant serves every supported geometry.
2. `stp_connection_init(@connection, @config, now_ns)` initializes ownership.
3. Initiators use `stp_connection_connect`, supplying their own static key pair,
   authenticated peer public key and a freshly generated ephemeral secret.
   Responders use `stp_connection_client_hello`, or authenticate a trial
   association and transfer it with `stp_connection_adopt`.
4. Feed datagrams with `stp_connection_input`; call `stp_connection_step` and
   inspect `stp_connection_tx`. The prepared datagram is borrowed until
   `stp_connection_tx_commit(actual_send_ns, status)`.
5. Send status `1` means attempted (Rust 5 consume-on-attempt): every OS send
   error, EAGAIN/ENOBUFS included, is a dropped packet, not backpressure; call
   `stp_connection_tx_drop(c, -errno)` (-5 for a short send) before committing
   with status `1`. It counts `local_send_drops`, `local_send_drop_bytes` and
   `last_local_send_error`; sent totals count attempts and the hello retry clock
   advances. `0` is reserved for an LB-internal transmit ring that is full, and
   a negative value for an unexpected local failure. Prepared data-space
   ciphertext is retained byte-for-byte on status `0`. A time-sensitive ACK instead burns its nonce and
   is freshly snapshotted. A retained retry freezes congestion/loss progression
   and permits only one retry attempt per service round.
6. Drain `stp_connection_event` and acknowledge each with
   `stp_connection_event_commit`. Kinds are 1 connected, 2 message, 3 closed,
   4 source released. A message is borrowed until commit. Its source-release
   token identifies application ownership, not a receive queue number.
7. Update `stp_connection_application_full` before receiving/continuing work;
   application overload is sampled at data ACK admission, not folded into
   authenticated incoming ACK congestion evidence. The endpoint must separately
   sample overload for each actual outgoing ACK attempt.
8. `stp_connection_close` schedules closure and source releases. Destruction is
   refused while a borrowed event, completed message or source ownership remains.
   Drain events, then retry `stp_connection_destroy`.

Use a monotonic nanosecond clock. Repeated `tx` calls with the same service
sample share one pacing grant; call `step` for the next round. Receiver work may
pause behind an application message lease. `stp_connection_receive_continue`
resumes that work after the lease is committed.

### Multiple queues

`queue_count=0` preserves the embedded single-FEC-queue configuration. For
explicit 1–64 queues, provide `queue_configs`, `queues` and `policies` arrays.
Initialize each configuration using `stp_connection_queue_config_default`, then
provide its independent source/unit/tag pools and set `fec` as desired. All
queues share connection IDs, adaptive FEC and authoritative queue-0 target risk.
Codec/symbol/copy storage is serialized; it need not be duplicated per queue.

`stp_connection_submit_queue(connection, index, data, length, dscp, token)`
submits to an explicit queue; `stp_connection_submit` submits to queue 0.
`stp_connection_queue` returns a checked queue pointer for endpoint integration.
Rates and exposure use the count of currently active queues, not configured
queue count. `stp_connection_needs_active_retry` exposes the shared active-retry
predicate to the endpoint's wait policy.

## Serenum single-owner adapter

`serenum/loop.lbc` drives the same caller-owned `Stp_Connection` through an owned
NET_API V2 raw IPv6 port. This is **not** the public Linux `Endpoint` API and does
not qualify its multi-peer/threaded behavior on Serenum. All platform dependency
source is shared under `../fulcra/`; no kernel, desktop or Ferrum changes are needed.
Build D1 userspace with `--target_serenum_isa1`, not the ISA2/VF2 target.

The adapter validates UDP pseudoheader checksums (including odd tails), endpoints,
lengths and lease generations. IPv6 extension/fragment headers are rejected rather
than interpreted as UDP. DSCP/ECN are carried and RX CE is exposed to the core.
`STP_SERENUM_DEFAULT_RAW_CEILING=1452` is an explicit conservative adapter setting,
**not** a native hardware MTU claim: it permits 1404 bytes of UDP/STP ciphertext.
Oversize sends are tolerated local drops with no ring publication; ordinary local
admission refusal retains the exact pending ciphertext for retry. Core TU recovery
remains active. RX is not globally limited to the TX ceiling.

Only the adapter's specific port window is closed. Generation/address expiry closes
the connection; applications must drain events/source releases and destroy before
creating a fresh association. Responder identity is authenticated in a trial
association and compared with the configured pinned key **before** adoption or any
response. Live ephemeral randomness checks the TRNG success flag and fails closed.
Coalesced frames resumed after a held message lease keep the original arrival age.

### Public multi-peer Serenum Pump

`serenum/endpoint.lbc` adapts the public Endpoint to a caller-owned general IPv6
UDP port, reusing the shared owner, receive-continuation and snapshot machinery.
It allocates no storage and starts no threads. Keep the Endpoint, arenas, Pump,
port and watched generation words in stable storage. On D1, open general UDP
first, then call `stp_serenum_endpoint_bind`; drive it with `run_until`/`run_for`
or compose `drive` with `next_wakeup`. The injected-I/O initializer is available
for offline tests, without an implicit clock or entropy fallback.

`stp_serenum_endpoint_stop` only requests stop. The Pump owner's `close` drains
ownership and publishes completion, deferring while admissions are in flight.
It does **not** close or unmap the borrowed UDP port. Return outstanding message
and snapshot leases and require `stp_endpoint_can_destroy` before freeing arenas;
close the UDP port separately after the Pump is finished.

The bounded single-owner WAN results above do not qualify this Pump.

## Local source changes

Linux frame and compatibility endpoint service calls freshly probe IPv4/IPv6 source selection without sending a payload. Each family latches its first successful result; absence leaves that baseline unchanged. A subsequent successful change (no debounce) retires every old association, preserves already-published events, emits `Disconnected(NetworkChanged)` for established peers and automatically starts fresh handshakes with the same remote static identity/address, local identity and application configuration. Incoming established peers are remembered too; unsolicited unfinished incoming handshakes are discarded. Cipher/counter/CC/send/reassembly state is never transferred. Old unadmitted sends are cancelled, including sends admitted by an application that has not yet consumed the change notification.

A logical restart has a total 30-second deadline including resource waits and repeated changes, with exactly one `ConnectFailed(TimedOut)` and no indefinite retry. A completed new core establishes a new logical attempt if the source changes again before its Connected event is consumed. Local disconnect cancels an unfinished restart silently. Zero/expired-budget calls still observe and retire, but do not construct or send; positive-budget calls perform reconstruction. Resource-refused reconstruction retries no sooner than 1 ms, bounded by the same deadline. The caller must continue servicing the pump and draining lifecycle events. Normal `stp_endpoint_try_recv`/`stp_message_receive` consumers acknowledge the new association's send generation automatically. Raw Port consumers must call the app-owner-only `stp_endpoint_observe_event` after each consumed event; it updates only lifecycle bookkeeping, never the pump-owned allocator.

The Linux wildcard-IPv6 workaround is refreshed alongside the probes, and the actual forced source is observed. Explicit binds remain bound. This does not discover NAT mapping changes or change a peer's remembered remote address. The common frame owner also offers `stp_frame_pump_observe_sources` for injected-I/O tests; Serenum does not add Linux route probes and retains its existing platform address-generation policy.
