# STP wire-profile 6 sender

Pure Lingua Brevis sender, ported against `shielded_transport_pigeon` 2.0.0,
commit `fc4d161c1123190860c39ca8a218e9a2d59f9d10`. This directory owns
message queues, source/identity lifetime, plain and coded framing, balanced
segmentation, the shipped target policy adapter, retained repair scheduling,
packet feedback tags, duplication and fair multi-queue packing. It does not own
UDP, Noise, ACK authentication, congestion control or receiver reassembly.

## Ownership and initialization

All memory belongs to the caller. No allocator, clock, thread, system call,
foreign implementation or sibling package is used. Calls on a connection are
serialized. Imports are per-file: callers accessing a type's fields must import
its defining file, not just `multi.lbc`.

1. Zero `Stp_Send_Ids.next/live` once per connection. Share that identity allocator
   between all queues. Allocation stops at 1024 live identities and before u64
   wrap; exhaustion backpressures, never reuses an identity.
2. Supply `Stp_Send_Source[]` and `Stp_Send_Unit[]`, then call
   `stp_send_queue_init(q,sources,count,units,unit_count,ids)`. Counts are physical
   pool limits, independent of logical queue byte limits. Set `target_us`,
   `min_bytes`, `max_bytes`, `rate`, `overhead_ppm`, `now` and `rtt_ns` explicitly.
3. Initialize the connection's `StpFecState` in `fec/adaptive.lbc`. Supply a
   `Stp_Send_Policy`, aligned-8 Wirehair workspace, symbol buffer, packet tag
   array, and duplicate buffer to `stp_send_policy_init`. It enables FEC and
   installs the shipped frozen target configuration. The symbol buffer must
   hold the largest block width (up to 16383); the duplicate buffer must hold
   the largest plaintext payload. Workspace requirements are those documented
   in `../wirehair/readme.md`. The 2MiB, width-445 encoder needs about 5.6MiB.
   No buffer may overlap source bytes or output. Per-policy packet tags need
   262144 slots for the original history horizon; fewer slots explicitly lose
   old feedback earlier. Zero slots disables repair feedback, not transmission.
4. For multiple queues initialize a contiguous policy array and queue array,
   then call `stp_send_multi_init(m,(@n8)policies,queues,count)`. Count is 1..64.
   Policies share IDs and FEC but use independent tag arrays. Codec workspace,
   symbol and duplicate buffers may be shared because calls are serialized.
   Policies on one non-pooled workspace run one encode at a time: a repair
   encode preempts another policy's prewarm or prefetch, which restarts later.
   Policy 0 owns the authoritative target `cfg`, `risk`, `exposure`, `outage`
   and background classification bits; the adapter synchronizes other policies
   when selected. Retention limits become 64MiB/count and 4096/count per queue.

`stp_send_submit(q,data,len,class,token)` returns acceptance. Immutable source
bytes and their backing storage stay live until released, including retained
repair lifetime. No copy is taken. Length is at most `STP_MAX_MESSAGE_BYTES`.
For a batch, stop at the first rejection to reproduce upstream's batch policy.
As upstream, an empty queue accepts one over-byte-capacity message. Class is
opaque and compared for equality. Token is opaque and may be zero.

`stp_send_take_released(q)` returns descriptor index+1, or zero for none. On a
nonzero return read the descriptor's token/data before submitting another source;
the descriptor is now reusable. `stp_send_free_bytes(q)` returns u64::MAX when
empty, otherwise saturating capacity-minus-filled. Neither free bytes nor a
completed original train permits early freeing of retained source storage.

## Production packet and feedback path

* `stp_send_policy_packet(s,out,payload,seq,written)` or
  `stp_send_multi_packet(m,out,payload,seq,written)` returns 0 for no work, 1 for a
  completed padded plaintext, 2 for invalid geometry, 3 for a target-policy
  error. Supported plaintext payload is 490..65535, subject to the connection's
  actual MTU limit. The target error is in `policy.error`. Wirehair failure
  follows upstream: abandon remaining repairs while preserving emitted source
  bytes. A too-small workspace is therefore a failed encoder, not a request to
  silently substitute a different code.
* On successful data commit, call `stp_send_policy_committed(s,seq,now)` or
  `stp_send_multi_committed(m,seq,now)` exactly once, with the acceptance time in
  monotonic nanoseconds. In the frame adapter this boundary is raw-ring
  publication, not the later socket send or wire transmission. A locally blocked
  datagram must be retained and retried byte-for-byte: construction already
  advances queue state, and must not be rerun for the same pending send.
* Forward each authenticated positive receipt through
  `stp_send_policy_received(s,latest,seq,now)` or `stp_send_multi_received`
  immediately, before ordered finalization, including late ACKs for previously
  declared losses. Receipt tags deduplicate symbols and original/copy pairs.
* For each authenticated, exactly-once ACK/loss result, call
  `stp_send_policy_finalized(s,latest,seq,lost,now)` or the corresponding
  `stp_send_multi_finalized`. `latest` is the transport's next/current data-space
  sequence horizon. The multi adapter applies tags to each queue but FEC and
  random-estimator accounting only once. Copy pairs resolve one coded-symbol
  outcome after both packet outcomes; either delivery makes it delivered.
* Refresh per-queue `now/rtt_ns/forget_rtt_ns` before constructing packets and
  feedback: `rtt_ns` is mean RTT in nanoseconds, `forget_rtt_ns` is SRTT in
  nanoseconds. The caller supplies connection exposure (rate_upps, RTT
  presence/value, unresolved packets, queue count, TU-unresolved state) and
  updates target risk from congestion/RTT observations using `fec/target.lbc`.
  Set `outage` before commit. Packet commit classifies random-background data;
  finalization resolves its frozen estimator. Generic/control data-space packets
  use `stp_send_policy_control_committed(s,seq,now)` or
  `stp_send_multi_control_committed(m,seq,now)` to clear reused background bits
  without recording data; finalize them normally. These helpers also refresh a
  live coded owner's send timestamp when the datagram is a duplicate copy.
  ACK-only packets outside data-space do not use these commit helpers.

Duplicate copies consume the immediately following data-space sequence and keep
framed data/class unchanged except the first frame's copy flag. Upward growth
pads retained plaintext to the current payload before sealing with its fresh
nonce. Drain a pending copy before shrinking or choosing another packet kind;
already-prepared ciphertext is never changed or resealed under a reused nonce.
The transport owns sequence exhaustion checks. Multi-queue service uses the
original service clock and `(debt,tier,scheduled_bytes)` selection, rotating tie
order and byte accounting; coded work does not opportunistically fill tails.
`stp_send_fair_set_rate` divides total byte rate across active queues.

## MessageBound seal and delayed forget

P4 seals the owner when its planned source, proactive and tail work is complete.
Sealing stops new planned work but does not itself forget retained units. While
an owner remains known, each newly finalized loss adds one replacement symbol
under the existing `k + base + lost + tail` demand rule, including lost repairs.
A sealed unit is forgotten at the first observed condition:

* Distinct positively acknowledged symbols reach `k+2`, including late positive
  receipts; duplicate transmissions count the underlying symbol only once.
* Every sent symbol is finalized and no repair deficit remains.
* A newer message is accepted into the same peer's send-queue FIFO. A successor
  accepted before sealing is remembered; rejection or another queue does not count.
* Time reaches the last successful send commit plus
  `max(250 ms, 2*rtt_mean + 10 ms + 2*SRTT + 10 ms)`, using saturating arithmetic.
  Each committed original or repair/copy send refreshes the cap; outage does not
  pause it. Construction and local refusal do not refresh it.

Retention remains bounded by the per-queue share of the connection's 64MiB/4096
quota. Bytes charge the entire pinned source once, even when several retained
units share it. Eviction selects the oldest eligible sealed owner, not another
owner's unfinished original train. If a source exceeds the byte quota or no
eligible victim can make room, the incoming completed unit is not retained.
Completed pre-seal units may release normally so a segmented message can progress
with a small descriptor pool.

Forget cancels unfinished encoding and prevents new repair construction. A fully
prepared immutable datagram may still complete a pending local send after forget,
but cannot revive the owner. Losses learned after the owner is forgotten add
nothing. This is a sender policy, not reliable-delivery completion or a wire-format
change; the cap is not a guarantee against arbitrary service stalls or ACK silence.

## Public queued-byte accounting

Optional `q.queued_account` is a stable aligned `Stp_Send_Account` supplied by the
endpoint for one send lane (association, queue). The producer atomically charges
bytes and one message permit **before** lane publication and rolls back on failed
publication. Set the queue pointer after initialization, before adopting charged
submissions; never change it while `queued_owned` or `queued_owned_messages` is
nonzero. Every release advances the account's epoch and wakes the application. Accepted `stp_send_submit` adopts the existing charge
without charging it again. Rejected submissions remain the endpoint's property.

This is the original Rust `QueuedLedger`, not retained-source accounting:
framing retires `queued_unretired` bytes into `queued_staged`, and the message
permit with the message's final retirement (`stp_send_queued_retire(q, bytes,
finished)`); a TU-shrink cancellation releases both (`stp_send_queued_cancel`); successful socket
commit releases them atomically using the shared `../../fulcra/stp_linux_native.lbc`
add primitive. Local refusal keeps them charged. The original packet of a target
copy pair does not release until its immediately following copy commits. The
policy/multi packet and commit/control-commit helpers perform these operations
automatically. A completed FEC original train releases public queued bytes on
commit even while its immutable source remains retained for repair.

`stp_send_queued_drop(q)` releases all **adopted** outstanding charge at teardown,
including staged bytes and message permits, and clears the account pointer. The endpoint independently
releases rejected/unadopted ring charges. It must keep the cell alive until all
producers, records and queues are quiescent. Lower-level manual framing can use
`stp_send_queued_framed(q,seq)` after writing a frame and before accept/reclaim,
and `stp_send_queued_commit(q,seq)` after actual acceptance; callers using the
plain convenience packer should instead use the production policy adapter when
queued-byte accounting is enabled.

## Lower-level API

`framing.lbc`: transactional `stp_send_frame_write`, MessageLayout group/wire-ID
arithmetic, rounded plans, balanced unit sizing and leased IDs. Frame writer
checks integer representability and destination capacity, not receive semantics.

`queue.lbc`: `start`, explicit `plan(payload,total_symbols,policy)`, `peek`,
`accept/cancel`, `reclaim`, `pack_plain` and `fill_tier`. Policies map to upstream:
0 Reliability, 1 MeanOpen, 2 MeanTopup, 3 Streaming, 4 MessageBound. `peek` returns
0 no fit, 1 source bytes, 2 repair requiring caller encoding, 3 missing plan.
Call `accept` only after writing a frame; a pending peek blocks another peek.
`plan` performs exact balanced <=2MiB admission, minimum source unit 446,
minimum block width 445. `reclaim` accounts finished work and expires retention.
The caller's unit descriptors contain intrusive free/live links. Initialization
visits capacity once; unit allocation/removal is O(1), and reclaim, rescue,
feedback lookup and root closure visit only live units, not unused capacity.
`unit_visits` counts inspected live descriptors (diagnostic work counter). Never
modify unit state or links directly; use plan/finalize/schedule/drop operations.

`repair.lbc`: `schedule`, `finalize`, retained FIFO rescue
`rescue_peek/rescue_accept`, `close_root`, packet `tag_*`. Direct `finalize`
requires caller-supplied exactly-once ranges; tag finalization provides consumed
proofs and copy-pair combination. Non-MessageBound timed retention remains
max(8 RTT,2s)+original train duration. Reliability refreshes that hold after rescue;
other bounded policies keep original expiry. MessageBound uses the seal and
delayed-forget rules above, not reliable-delivery completion.

## Public sender telemetry

`Stp_Send_Queue` owns cumulative `slipstream_info`, `event_info`, `budget_info`,
`category_bonus_messages` and `category_bonus_repairs`, using the public schema in
`../statistics.lbc`. Queue initialization clears them. Production policy init
sets `budget_enabled`: the shipped uncapped target budget then records each
coded root/unit's sources, u32 repair limit, monotonic demand and reservations.
Budget counter merges saturate with the original sticky overflow marker.

`event_info.repairs_emitted` counts every actually committed coded repair even
though event bonuses are disabled. Source/repair budget emissions are staged at
construction and published only by the existing data commit helpers. Socket
refusal changes no emitted counters; original-plus-copy packets count once, at
the original data commit, independently of the public queued-byte copy hold.
Control-kind copies clear their own marks without emitting repairs again.

Call `stp_send_event_accepted(q,kind)` or `stp_send_multi_event_accepted(m,kind)`
once for each accepted CC event (0 early, 1 timeout, otherwise CE). These accepted
counts are live even when the event-repair bonus is disabled. Connection-level
accepted-event drops/missing anchors remain the root transport's responsibility.

Slipstream, category bonuses and event-grant-only fields remain actual zero in
this frozen shipping profile: the corresponding research modes are not enabled.
The same applies to cap-limited/invalid-anchor budget paths under the shipped
uncapped target selector. This is not telemetry support for those research modes.

Policy 0 owns `dup_fallbacks`, incremented only for a duplicate-eligible whole
packet at `seq >= ACK_SPACE-2`. This is the construction-side Rust buffer counter;
the root copies it into public ConnectionStats only on an accepted data-space
send, not while locally blocked. Random-background snapshots come from
`stp_target_rand_counters(first.risk,first.cfg)` once per connection, not per queue.
The root getter merges each queue's nested schema counters into a fresh snapshot.
Any file publicly re-exporting a queue/policy must also import `statistics.lbc`
and re-export `Stp_Slipstream_Info`, `Stp_Event_Repair_Info`, `Stp_Budget_Base_Info`.

## Scope

The shipped default (P4 MessageBound, frozen target_mix, no research interleave,
no slipstream/event bonuses) is integrated. Lower-level reliability/topup/
streaming repair, grouped layout arithmetic, and plain mode are exposed and
checked, but nondefault research feature combinations are not production policy
modes here. Pools deliberately backpressure rather than allocating. The caller
must size them for its workload, drain released descriptors, and serialize all
mutation. Full-network interoperability is tested by the owning root transport
integration, not established by these sender tests alone.


Encoding (Rust V7-2: b24ee4b, ed13f65, 19bd30c). With `incremental` set, a
unit's Wirehair encoder starts when the unit is planned, before its first
source symbol. A unit of at most 256 blocks (`STP_FEC_INLINE_MAX_BLOCKS`) is
built whole there; a larger one runs until the tx's encode deadline
(`stp_send_multi_encode_budget`, 400 us per tx) and then on the pump's encode
slice. Once the current encoder is settled and its recovery rows are in the
repair cache, the next segment's encoder is prefetched with the same
start/length/width prediction as the planner; a unit whose geometry matches
takes it (`prefetch_hits`), otherwise it is dropped (`prefetch_misses`).
Encoded symbols are identical in every case.
