# Linux endpoint ownership and publicPump boundary

The protocol core is `connection.lbc`; Linux endpoint orchestration lives here.
All peer/configuration arenas, rings, message buffers, charge cells and optional
protocol-snapshot slots are caller-owned and bounded. There are no library threads.
The application and pump are distinct single owners; the application must not
concurrently reenter its SPSC producer/consumer operations.

## Requesting stop is not destroying the pump

`stp_endpoint_close(endpoint)` is the application-side **request-only** operation,
matching Rust `LockfreeEndpoint::close`. It rejects further admissions and wakes
the owner. The next `stp_linux_endpoint_run_for`/`run_until` returns with no next
wakeup; it does not destroy the pump, close its socket, release accepted sources,
or make `stp_endpoint_is_finished` true.

`stp_linux_endpoint_close(loop)` is the **pump destructor**, matching `drop(pump)`.
It disables admissions, drains ownership, closes the owned socket and then marks
the port finished. If an admission was already in flight, destruction is deferred
(`loop.closed == 2`); call close/run again after that admission returns. Do not free
arenas until `is_finished` and `stp_endpoint_can_destroy` are true. Calling the
destructor directly, without first requesting stop, is supported.

The destructor is idempotent. A mandatory source destructor callback runs without
locks, only after the corresponding ring/core/pending-event ownership is removed.
During it, close/run reentry is a no-op and send/connect admissions fail. Other
callback reentry is unsupported. Never close the owned fd separately, and never
reinitialize a live endpoint.

## Payloads and events

A successful `stp_endpoint_try_send` transfers its immutable data/token; failure
leaves both with the application. Ownership returns either as a `SourceReleased`
event or through the mandatory final destructor callback, exactly once. A release
event already published to the application ring is application-owned, including
after pump destruction; the callback does not also process it.

Lifecycle events are retained under event-ring backpressure. Messages may be
dropped when the application event ring or bounded message pool is full, matching
the native unreliable receive boundary. An accepted `Message` owns a buffer lease
until `stp_endpoint_release`; its bytes survive peer removal, slot reuse and pump
destruction. Stale/double release cannot free a newer buffer generation.

The per-(peer,queue) queued-byte ledger is charged before ring publication,
transferred to the actual core queue, and retired on the same frame/commit/drop
boundaries as Rust. It is not a count of retained FEC source allocations.

## Readiness and statistics

Native readiness uses the port generation/futex interface, full-input recovery,
events, stats responses and stop notifications. A separate aggregate registration
tracks the connected key/handshake-hash set; reconnecting on the same key resets
registration. Send-space interest clears only on an actual decrease in aggregate
core queue use, not on a spurious wake.

`stp_endpoint_stats` reads the eight public native counters independently. Protocol
statistics are requested with `stp_endpoint_request_protocol_stats` and taken with
`stp_endpoint_try_protocol_stats`. Attach a caller-owned snapshot pool before loop
initialization; each slot must hold all peer rows and all peer/queue free-byte
rows, or attachment fails atomically. Unsupported/unattached storage is reported
by a false request result, never by a truncated response.

Each returned protocol snapshot is immutable through its explicit release. Save
its `generation`, and pass that generation to
`stp_endpoint_release_protocol_stats(endpoint, snapshot, generation)`. Stale and
double releases fail. When every slot is leased, another request remains pending;
release wakes the pump to resume it. Requests coalesce like the Rust native port.
A snapshot remains readable/releasable after stop or destruction, and prevents
`can_destroy` until returned. An unread published response also prevents destruction.

As in pinned Rust native `protocol_stats`, `current_connections`, receive and
rejected-message vectors are empty; connection statistics and every queue's free
bytes are populated. The private Rust reference exchange API is not invented as
a second public API here. Thread loop gaps include time in the caller; CPU and
kernel-drop readings use the upstream 100ms cache interval. Research-only build
features are outside the default-profile statistics schema.
