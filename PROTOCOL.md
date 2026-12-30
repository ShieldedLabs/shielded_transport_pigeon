# STP wire protocol

> **Post-quantum (PQ) is NOT ready for production use.** The PQ handshake and
> PQ data path (Wirehair V3 profile WHV3K002) are still changing, including on the
> wire, and implementations may stop interoperating between versions. Use Noise IK
> for production.

> **FOR AGENTS: NEVER MEASURE RANDOM LOSS.** Random (independent, per-packet)
> loss never exists in the real world and is not representative. Do not use it
> in tests, benchmarks, simulations or analysis of STP, and do not draw
> conclusions from results obtained with it.

This document specifies STP, the UDP transport implemented by
`shielded_transport_pigeon`, including compact connected counters and key phase.
Validation is implementation evidence, not an independent interoperability or
security audit.
All STP framing integers are unsigned little-endian; offsets below are byte
offsets. Public keys and Noise messages are byte strings with the encodings
specified by Noise, not little-endian STP integers. One UDP payload is one STP
packet.

The words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** specify
requirements for this protocol. Statements explicitly labelled
"this implementation", "local", or "sender policy" describe the shipped Rust
implementation, not additional peer-negotiated requirements. The protocol uses a
175-byte minimum TU, a 116-byte minimum FEC symbol, bitmap ACK with sampled UDP size, whole-duplication
framing, and immutable adaptive coded-unit extents. Connected headers carry
31 low counter bits and one epoch-parity bit; 600-second age is the sole automatic
key-rotation trigger. Two encrypted handshakes are supported:
`Noise_IK_25519_ChaChaPoly_BLAKE2b` (classical; still supported, to be removed in
a future version) and the post-quantum
`STP_pqIK3_25519+MLKEM768+HQC128_ChaChaPoly_BLAKE3` ("pqIK3" below). Neither
handshake has a transport declaration. The selectors
implicitly fix the complete wire interpretation; endpoints MUST NOT reinterpret
an unknown selector as a supported selector.

An independent implementation needs this document, the Noise specification for
the selected suite, FIPS 203 (ML-KEM) and the HQC specification for pqIK3, and
the exact vendored Wirehair codec pinned below. No Rust
object layout, thread model, queue index, or public API type is serialized.

## Scope and delivery

STP is an encrypted, packet-rate-paced UDP transport with unordered application
messages and optional Wirehair fountain-code redundancy. Data-class packet
numbers form a dense sequence; ACK numbers have a separate nonce space. Queue
numbers, DSCP classes, congestion-control rates, and FEC planning policies are
not transmitted inside frames. Each physical packet has one DSCP class.

Delivery is not a reliability promise after the sender forgets a message.
Duplicate packet admission is prevented before frame delivery. Incomplete
reassembly, decoder work, and very old packets may be erased when the fixed
receive support or local resource budget is exceeded. Such erasure must never
join different identities. Missing ACK bits are not declarations of loss.

The ordinary-UDP/Noise record format is specified here, not IPv6 jumbograms or
GSO super-buffers. Each GSO segment would need its own complete packet, nonce,
header, and authentication tag. Native implementation UDP payloads are capped
at 9216 bytes. Noise ciphertext records are capped at 65535 bytes (plaintext
65519), independently of the native socket limit.

## Handshake

The crypto selector is a six-byte little-endian `magic1` with bit zero set:

| Selector | Value | Crypto |
|---|---|---|
| Noise IK, BLAKE2b | `0xa91aaca6f0f9` | `Noise_IK_25519_ChaChaPoly_BLAKE2b` |
| pqIK3 | `0x50c19a1dbb89` (block `..89`..`..c5`) | `STP_pqIK3_25519+MLKEM768+HQC128_ChaChaPoly_BLAKE3`, see "pqIK3 post-quantum handshake" |
| Reserved (formerly developer plaintext) | `0x1f34a6ae39ab` | none; never accepted |

Unknown selectors MUST be rejected. The value `0x1f34a6ae39ab` was the
selector of a developer plaintext mode that STP no longer has; it is
reserved and MUST NOT be reused. A hello carrying it is an unknown selector:
the receiver drops it silently, creates no state and sends no response, exactly
as for any other unknown selector. The text from here to "magic1
dispatch boundary" specifies the Noise IK hello datagrams; pqIK3 reuses
their application offer and choice payloads unchanged
and has its own section, "pqIK3 post-quantum handshake", below. The
confirmation, replacement, source-address, liveness and bound rules that
follow the dispatch boundary apply to both encrypted selectors, as refined
by the pqIK3 section.

The Noise prologue is the exact six-byte selector. The initiator knows the
responder's static key; both use 32-byte X25519 static public keys. Noise IK's
first encrypted handshake payload is exactly the client application offer, and
the second is exactly the server application choice. The selector, offered IDs
and choice are thus bound to the authenticated handshake transcript. There is
**no version field or transport-parameter declaration in either payload**:
magic1 fixes the complete wire interpretation, not a negotiable set of local limits.

Client application offer (Magic2): one-byte count (1..32), then 32 little-endian
u64 application IDs; unused IDs MUST be zero. This is exactly **257 bytes** under
Noise IK. (pqIK3 uses the same layout with 64 slots: count 1..64, **513 bytes**;
see its section.) A configured list may hold up to 64 IDs; a Noise IK initiator
whose list has more than 32 fails its connect (`ConnectFailed` with
`InvalidAddress`) and never truncates the list. The
server chooses the first offered ID it supports, preserving client order, or
rejects the offer if none is supported. Applications configure an owned ordered
list through `NetworkThreadOptions.application_protocols`. The compatibility
default is only `0x89444182b302528e` (Crosslink); Cursus explicitly uses only
`0xeb4cb1b1136a9855`. Neither is an implicit fallback for a configured list.

The server payload is exactly its chosen little-endian u64 ID, **8 bytes**. A
client rejects a choice it did not offer. Wrong lengths, zero/oversized counts,
zero or duplicate active IDs, nonzero unused slots, and unsupported choices are
rejected. Zero is reserved by this implementation for the unnegotiated state.
`Connected.magic2` exposes the selected application ID to the caller; Magic1
continues to select the transport/cryptographic profile independently.

A Noise client datagram is `magic1[6] || Noise IK message 1` (**359 bytes**).
A Noise server datagram is `reply_prefix[6] || Noise IK message 2` (**62 bytes**).
`reply_prefix` is `0xffffffff0000 | sender_prefix`, where
`sender_prefix = low_u16(static_public_key) << 1` (truncated to u16).
These lengths are exact.
ClientHello dispatch uses bit zero of byte 0 (set); the selector is matched
exactly. An even prefix selects an existing association by source IP address,
source UDP port, and sender prefix. A pending initiator recognizes ServerHello
by bytes 2..5 all being `ff`; a connected endpoint instead attempts ordinary
AEAD admission. Handshakes are dispatched before ordinary size-based ACK
classification. Retransmissions reuse original handshake bytes, not a new Noise
transcript. Unknown selectors/associations, failed authentication, invalid
application IDs or wrong payload lengths produce no wire error response.

Complete encrypted STP handshake layouts (ranges are half-open):

| Datagram | Range | Contents |
|---|---|---|
| ClientHello (359 bytes) | 0..6 | little-endian six-byte selector / Noise prologue |
| | 6..38 | Noise initiator ephemeral public key `e` (32 bytes) |
| | 38..86 | Noise-encrypted initiator static key `s` (32 bytes + tag) |
| | 86..359 | Noise-encrypted client offer (257 bytes + tag) |
| ServerHello (62 bytes) | 0..6 | little-endian reply prefix, **not** a second prologue |
| | 6..38 | Noise responder ephemeral public key `e` (32 bytes) |
| | 38..62 | Noise-encrypted server choice (8 bytes + tag) |

Client payload offsets are count at 0 and the 32 ID slots at 1..257; server
choice occupies 0..8. The Noise IK pre-message is the responder static key;
flights follow `-> e, es, s, ss` and `<- e, ee, se`. Handshake hashes, cipher
state, DH order and handshake nonces follow Noise, not STP connected counters.
After the second flight, Noise Split gives initiator-to-responder and
responder-to-initiator keys; apply one REKEY per direction under "Key epochs"
before any connected packet.

### magic1 dispatch boundary

magic1 selects the **whole handshake and address-material interpretation**, not
just the hash in a fixed Noise template. Under the Noise IK selector the address
material is the raw 32-byte X25519 static public key; under pqIK3 it is a
32-byte BLAKE3 identity hash resolved by KeyFetch. Each selector fixes its own
flight count, sizes, fragmentation, reassembly and resource rules; pqIK3's large
fragmented flights do not inherit Noise IK's two-datagram assumptions, and Noise
IK is unchanged by pqIK3. Both end in the same connected packet format, nonce
rules and key epochs. Merkle key systems and other selectors are not
implemented.

### Handshake confirmation and simultaneous initiation

The states in each endpoint are ClientHello-sending, ServerHello-sending
(awaiting confirmation), Connected, and Closed. A valid ClientHello selects
an application under the selected handshake scheme and creates the responder's
ServerHello-sending state.
A valid ServerHello finishes the initiator's handshake (Noise IK or pqIK3) and enters
Connected. Noise completion alone does **not** tell the responder that its
reply arrived: the initiator MUST send an ordinary, authenticated data-class
packet within five seconds of accepting ServerHello, even if the application
is idle. An all-padding current-TU keepalive suffices. It MUST keep sending
ACK-eliciting keepalives as specified below until the responder is confirmed.
This implementation enters Connected on the first successfully authenticated
ordinary packet under the split/rekeyed keys, **before** checking packet type,
replay, minimum size or ACK semantics. It then processes that packet normally;
positive receipt feedback is generated only if subsequent data admission allows
it. Thus AEAD success confirms receipt of the responder's Noise flight, not
validity or application delivery of the confirming packet. There is no third
Noise flight. It does not send ordinary application traffic before this
transition.

| State | Input/action | Next state |
|---|---|---|
| Absent | local connect request: generate and save ClientHello | ClientHello-sending |
| Absent | valid ClientHello and local admission succeeds: save ServerHello and split keys | ServerHello-sending |
| ClientHello-sending | timer: resend saved ClientHello | unchanged |
| ClientHello-sending | valid valid ServerHello: split/rekey keys; schedule data/keepalive | Connected |
| ClientHello-sending | simultaneous ClientHello from smaller public key: answer it | ServerHello-sending |
| ServerHello-sending | timer: resend saved ServerHello | unchanged |
| ServerHello-sending | ordinary packet with valid transport AEAD | Connected, then ordinary admission |
| Connected | fresh admitted data or ACK | Connected; process as below |
| Connected | authenticated fresh ClientHello matching full peer/local identity, source and application | keep live association; optionally prepare one parallel replacement |
| Connected + replacement | old transport AEAD succeeds | process only old association; do not promote |
| Connected + replacement | old transport fails, replacement AEAD succeeds and lifecycle capacity is reserved | discard entire old association; install fresh Connected, then ordinary admission |
| Connected + replacement | candidate deadline | discard candidate only; no lifecycle event |
| Any live state | local disconnect, deadline, or safety exhaustion | Closed (remove local association) |

Closed is conceptual: there is **no close frame, reset packet, reliable stream
control, or wire disconnect reason**. Reconnection creates fresh handshake and
transport state. Endpoint lookup is by source address/port plus the 15-bit
prefix, not a cryptographic connection ID; this implementation does not support
address migration or concurrent identities that collide in that lookup key.
Admission may also refuse a handshake when lifecycle-event or memory capacity
is unavailable; that refusal does not negotiate a different wire interpretation.

If both peers initiate concurrently with the same identities and selector,
compare the complete 32-byte static public keys (pqIK3: `id`s) lexicographically as byte
strings: the smaller remains initiator; the larger abandons its pending client
flight and answers as responder. Self-connections are not initiated.

### Confirmed parallel replacement (local policy)

An encrypted peer that restarts with the same static key and source IP/port
can perform a fresh Noise handshake while the old Connected association stays
fully live. The responder authenticates the full 32-byte remote static key,
exact local keypair/selector and selected application ID; a 15-bit prefix match
alone never authorizes replacement.
There is no cross-address eviction or address migration. The association retains
a 32-byte BLAKE3 digest of its peer's establishing ClientHello (including an
observed simultaneous-initiation hello on the initiator side), so its delayed
duplicates are ignored without DH work or another response.

This implementation admits one **first-wins** candidate per live association,
with an absolute 15-second lifetime and a process-pump ceiling of 32 candidates.
A candidate owns a full, separately charged connection-bookkeeping reservation,
fresh connection receive-budget identity and empty send/reassembly/FEC state.
Before DH, matching source IP/port and local keypair select only a work gate:
at most one replacement attempt per 250 ms per matching live association and
64 such attempts per one-second window per pump. The full cryptographic checks
still follow. Pending candidates, duplicate original hellos and exhausted
candidate capacity refuse further work at this gate. Candidate responses reuse
the exact saved ServerHello with the usual 10 ms/2.5-second retry pacing and an
aggregate ceiling of 64 attempts per one-second window per pump. Budget-refused
responses consume their scheduled attempt. Duplicate hellos never move creation,
expiry or response deadlines, and never evict a candidate. Initial handshakes
without a matching live source/local identity retain their existing policy.

Each newly admitted candidate generates fresh responder ephemeral entropy,
Noise Split keys and initial REKEY separation. Expiry discards it without events;
a later admission starts a new Noise exchange, never resurrecting expired keys.
A captured historical hello can occupy this one slot until its deadline, and
repeated captures can delay reconnection. With no wire freshness challenge this
policy does **not** guarantee replay-proof availability or unconditional one-RTT
reconnection. A captured hello or old-session transport cannot confirm fresh
candidate keys or tear down live state.

Ordinary input tries the live association first, reconstructing its own nonce
and preserving the original ciphertext. Old AEAD success is processed only as
old traffic: replay or semantic rejection never falls through to the candidate.
Only on old open failure is the candidate tried independently, with its fresh
nonce reconstruction and isolated cipher state/output. Candidate AEAD success
confirms before semantic checks, exactly like normal responder confirmation;
that packet is authenticated and processed once, not reopened after promotion.
While a candidate exists, failed old authentication can incur one additional
candidate open (at most two AEAD verifications within that open) per received
packet. This transport verification is not separately rate-limited; the existing
packet/pump work budgets provide receive fairness. The handshake DH/response
limits do not claim bounded total CPU or reconnect availability under an
unbounded invalid-packet flood.

Before retiring old state the pump reserves ownership of two ordered lifecycle
notifications: `Disconnected(Replaced)`, then `Connected(new handshake_hash)`.
A full receive ring defers promotion without disconnecting the old association.
A capacity-one ring can hold the second event pump-side; new payload is dropped
and counted under ordinary best-effort overflow policy until Connected is
published, never delivered across that boundary. Already-published old messages
remain ahead of Disconnected. Replacement discards **all** old transport, ACK,
replay, CC/outage/MTU, reassembly/FEC and admitted outgoing work, including
untouched messages in old core queues, partially encoded packets and repairs.
Entries not yet admitted from the old association's application send lanes are
also cancelled; they cannot be transferred to a fresh association. Old asynchronous decoder
completions cannot match the new receive-budget identity. Local disconnect,
old expiry or safety closure removes its candidate too. This is a fresh
association, not an in-place rekey or a reset of old counters.

Handshake retransmissions reuse the exact saved flight. This implementation
expires a client attempt after 30 seconds from creation and a responder
attempt after 15 seconds. Its first send attempt is followed after about
10 ms, then at 2.5-second intervals. Every attempt advances this retry clock,
including local send errors, so persistent refusal cannot create hot retries.
An interoperating peer MUST tolerate duplicate flights and provide confirmation
within the responder lifetime. Precise retry pacing is local
policy, not a dependency of key or packet identity.

### Local source-address changes (implementation policy)

At the beginning of each public pump service call, this implementation freshly
probes IPv4 and IPv6 source selection using temporary UDP socket connect and
getsockname, without sending a UDP payload. Each family's stored address starts
as None. Its first successful lookup establishes a Some baseline without a reset;
a None result leaves the stored value unchanged. Only a successful lookup that
differs from that family's previously stored Some value signals a change, without
debounce. Such a change immediately retires **all** local associations, including
loopback, and queues fresh handshakes to
remembered live peers, including incoming peers, with their exact remote static
key/IP/port, local identity and application configuration. No old cipher,
counter, CC/pacing, candidate, admitted send, reassembly or decoder state is
transferred. Old decoder completions cannot match the fresh receive generation.
Published old events remain before the local `Disconnected(NetworkChanged)`;
the new `Connected` follows only after a fresh handshake completes, including
when a capacity-one/full receive ring delays lifecycle publication. An automatic
restart has a 30-second total deadline from scheduling, including resource waits;
construction and repeated source changes do not extend the logical attempt's
deadline. Expiry emits exactly one `ConnectFailed(TimedOut)`, not a second
disconnect, even if no handshake could be constructed. A restart moves to
Connected only if the packet completing it (the peer's ServerHello, or the
confirmation after a simultaneous ClientHello made it ServerHello-sending) is
processed before the deadline; at or after it the attempt times out instead.
STP does not retry
indefinitely after this failure; a new application connect request is required.
Timeout processing requires the caller to continue driving positive-budget pump
service; event publication may wait for receive-ring space.

Pending locally initiated/restarted handshakes are retried as the same logical
request without a false disconnect/failure. Unsolicited incomplete incoming
handshakes are discarded, not proactively reconnected. Repeated changes retain
only one pending restart per remembered peer. An admitted local disconnect
cancels restart; a queued Disconnect still follows normal admission ordering.
Cancellation before handshake completion is silent for ordinary and automatic
attempts. A success or genuine failure already committed before cancellation is
not retracted; disconnecting an established session emits `Disconnected(Local)`.
Unadmitted entries in the retired association's application send lanes are
cancelled, not transferred to the restarted association.
Expired/zero-budget calls still observe, retire and schedule, but do no protocol
work, handshake construction or packet sends. The next positive-budget call
starts fresh handshakes without waiting for the old liveness/outage timers.
Probes and change teardown have unbudgeted OS/allocation/destruction cost, the
latter proportional to retired state; wall-clock deadlines are not hard real time.

Probe failure is represented as absence, including transient resource errors,
and does not change the stored address or trigger a reset. Successful address
changes have no debounce. Linux also freshly selects its existing wildcard IPv6
send-source workaround and observes that exact forced source instead of the
route result when active, even if no IPv6 route was found. A fallback address
is not evidence of routability. Explicit Linux binds remain bound, not migrated;
other platforms continue to reject explicit binding. These observations do not
detect NAT/external mapping changes or migrate a peer's remote address. The
same-tuple encrypted reconnect uses confirmed replacement above; a genuinely
changed source tuple is a different remote association. Source-address handling does not alter the
wire format or outage/expiry policy.

### Connected liveness and outage

Every Connected endpoint, including an application-idle or ACK-only endpoint,
MUST emit an ACK-eliciting data-class packet at least once per five seconds
when locally able to send; ordinary data or a periodic 175-byte reachability
probe substitutes for an idle keepalive. Current-TU keepalives are all-padding
packets with fresh data-space nonces; generic reachability probes use the
active/idle schedule below (250 ms through a 5 s cap). A due generic probe is
sent before the separate strict >5 s keepalive gate.
A receiver sends normal fixed-size positive receipt feedback for them; ACKs
themselves never elicit ACKs. This supplies round-trip liveness and confirms
key updates in otherwise receive-only directions without an ACK-of-ACK.

This implementation enters outage after two seconds without positive ACK
progress while a data-class packet is outstanding (measured from the later
of the first outstanding send and last progress). It stops application sends
and MTU discovery but continues receive/ACK processing. During outage it MUST
replace the normal active/idle generic reachability schedule with ONE probe stream:
probe immediately, then after intervals of 250 ms, 500 ms, 1 s, 2 s, and 3.9 s
thereafter until peer expiry. Intervals are measured from the previous send
attempt; the steady interval is 3.9 s so that no gap exceeds 4 s.
This stream MUST continue alternating 175-byte and current-TU
probes (all small at TU 175). The first outage probe continues the generic
alternator without resetting it; no extra generic probe is sent on the entry tick.
A pending whole-packet copy MUST occupy the first slot at the current TU (a
probe, not a queue-TU datagram) to preserve its original+1 nonce; the next
slot MUST be small. Generic padding
probes use BE; a copy retains its application DSCP. Probe deadlines MUST NOT
be more than 4 s apart: this is both a backoff cap and a minimum keepalive
frequency for UDP/NAT state. No jitter, rounding, congestion pacing, application
budget or application-tag limit may extend that interval. The control send
history MUST admit this stream until association closure, including when
incoming-only authenticated liveness extends the 120 s inactivity expiry.
As with all sends, the owner must service the deadlines and the local network
must be able to send. Probes use fresh data nonces; ACKs/probes are subject to
the same consume-on-attempt and nonce-exhaustion rules as data (exhaustion
closes the association rather than leaving a silent live outage). On resumption,
the normal generic reachability clock MUST restart with a deadline 250 ms later.
Only an authenticated ACK positively receipting a still-outstanding recorded
outage probe aged at most max(4 s, twice the pre-outage RTT) resumes sending.
The sender retains 32 attempted outage/generic probe tuples in chronological
order, not nonce-modulo slots; generic traffic cannot overwrite a 2.5-second
proof after only eight sends. Each new outage clears this ledger. A candidate
must have been sent during the current outage, still be pending and at/after
the pending tail, and satisfy the age bound above. The lookup scans
at most 32 tuples and checks bitmap/sample membership, not every ACK bit per
tuple. Retired, consumed, pre-outage or replayed proof cannot resume sending.
Retirement is evaluated when an outage probe is sent. If a pending outage probe
leaves the ledger or exceeds its proof-age bound, the whole pending prefix up to
and including that probe MUST be finalized as ignored outage losses without a
congestion-loss signal, so incoming-only authenticated liveness cannot fill the
send history and stop probes.
Old withheld/replayed feedback cannot prove recovery. Outage resumption retains the
current TU (which the independent size-recovery policy below may lower),
nonce/epoch histories and message identities, and resets pacing credit. It
permanently exits startup, retains R0/RTT sampling, and resumes normal CC from a
conservative rate (the pre-outage anchor after an outage of at most one second
that began after startup, otherwise no more than the pre-outage/initial rate);
byte credit is reset but already incurred maintenance debt is not forgiven.
Local bounded FEC retention may pause over a real outage; it cannot resurrect
already-expired sources or change identities. This is a recovery policy, not
a reliability promise.

Peer expiry: the association closes when 120 seconds
have elapsed since the later of (a) the last new positive ACK progress and
(b) the last *fresh authenticated peer packet*, even if local sends have all
been refused. (b) is refreshed by any inbound packet that has passed AEAD,
nonce-space/type, replay and minimum-size admission: a well-formed fresh
ACK (even one that receipts nothing new and cannot end an outage) or any
data-class packet. Local sends never refresh it. This activity rule governs only
connection expiry: congestion control, outage resumption and RTT sampling
require positive ACK progress as described above. The initial deadline
is 120 s after the connection's start timestamp. A new association uses a
fresh handshake, never reset transport keys/counters.
Other implementations may choose different local outage pacing/timeouts;
they MUST maintain periodic ACK-eliciting traffic and MUST NOT treat mere
inbound traffic or ACK-of-ACK as round-trip confirmation.

### Implicit protocol bounds and local message limits

There is no transport declaration. The selected magic1 fixes these interoperable
bounds: maximum coded-unit size 2097152 bytes, grouped-codec maximum 32000 source
blocks per group, minimum full repair symbol 116 bytes, maximum Noise ciphertext
record 65535 bytes, scheduled ACK delay cap 10000 microseconds, previous-key
retention ten seconds, and per-space replay/receipt support 262144 packets in
this implementation. No version field is serialized. Incompatible wire
interpretations require distinct selectors.

The format's application-message ceiling is 1 GiB. Each constructor takes
a local maximum (1..1 GiB) and derives receive/decoder quotas from it; it also
applies the local send-admission policy. **This value is not sent,
negotiated, or substituted as the peer's limit.** The sender does not know the
peer's configured maximum and may send a locally admitted message that the peer
cannot admit. Applications needing compatible message limits must coordinate
those out of band. The receiver independently checks whole lengths, fragment
extents, unit/root lengths and resource caps against its own local maximum and
the fixed format bounds. Oversized/refused data may be discarded or close the
association according to the rejection rules below; there is no negotiation or
wire error response. No implicit unlimited receive promise exists.

The public rings' admission, dropping and counters are local API policy, not
wire receipts. Accepting a send into a ring never promises peer delivery.

## pqIK3 post-quantum handshake

This section is normative for selector `0x50c19a1dbb89`. Since 10.0.0 the pqIK3
client application offer has 64 slots (513 bytes, ClientHello body 12980 bytes);
the selector and protocol name did not change. This is a **flag day**: a pqIK3 peer
from before 10.0.0 (257-byte offer, 12724-byte body) and a 10.0.0 peer cannot
complete a handshake. The responder's AEAD or length check fails, no wire error is
sent and the initiator times out. Noise IK is unaffected. Design rationale,
loss/latency figures and the security comparison with Noise IK are in
[docs/PQ_HANDSHAKE.md](docs/PQ_HANDSHAKE.md); where the two differ, this
section describes what ships.

### Identity and address

A pqIK3 identity has three static key pairs: X25519, ML-KEM-768 (FIPS 203) and
HQC-128. Its public-key blob is exactly **3457 bytes**:

| Range | Contents |
|---|---|
| 0..32 | X25519 public key (RFC 7748) |
| 32..1216 | ML-KEM-768 encapsulation key `ek` (1184 bytes, FIPS 203 encoding) |
| 1216..3457 | HQC-128 public key (2241 bytes) |

`id = BLAKE3.derive_key("STP PQ3 identity v1", magic1_le[6] || blob)` (32 bytes;
`magic1_le` is `89 bb 1d 9a c1 50`). This is BLAKE3's key-derivation mode with
that context string, not plain `BLAKE3(blob)`. Under the pqIK3 selector the
address is (IP, port, magic1, `id`): `STPAddress.key` is the 32-byte `id`, and
the peer identity reported in events and `ConnectionKey` is the peer's `id`.
`sender_prefix = low_u16(id) << 1`, exactly as Noise IK derives it from a static
key. Keys are content-addressed: an `id` never changes meaning, and a new key set
is a new address.

A received blob (KeyFetchResponse, or `s` in ClientHello) MUST be rejected unless
it is exactly 3457 bytes and its ML-KEM `ek` passes the FIPS 203 §7.2 modulus
check; HQC public keys have no validity check. X25519 low-order points are not
rejected (as in Noise IK); the KEM secrets still enter the chaining key.
This implementation derives an identity from a 128-byte secret seed: X25519
secret (32) || ML-KEM `d||z` (64) || HQC key-generation seed (32); the seed
format is local, not wire.

ML-KEM-768 is FIPS 203 (encapsulation-key 1184, ciphertext 1088, shared secret
32 bytes; decapsulation uses implicit rejection). HQC-128 is the HQC
specification as implemented by the `hqc-kem` crate on the pinned
`ShieldedLabs/KEMs` branch `hqc-v5.1.0` (public key 2241, ciphertext 4433,
shared secret 32 bytes; encapsulation draws a 16-byte message and a 16-byte
salt). A wrong KEM ciphertext yields a wrong secret and then an AEAD failure,
not a distinct error.

### Selectors and reply prefixes

All pqIK3 pre-connection datagrams of messages 1-4 are exactly **448 bytes**.
Bytes 0..6 carry the packet id:

| Packet | Direction | Bytes 0..6 (little-endian value) | Count | Size |
|---|---|---|---:|---:|
| KeyFetchRequest | C → S | `magic1 + 60` = `c5 bb 1d 9a c1 50` | 1 | 448 |
| KeyFetchResponse fragment i, i = 0..7 | S → C | `sp[2] ff ff ff (0x40+i)` | 8 | 448 |
| ClientHello fragment i, i = 0..29 | C → S | `magic1 + 2i` = `(0x89+2i) bb 1d 9a c1 50` | 30 | 448 |
| ServerHello fragment i, i = 0..25 | S → C | `sp[2] ff ff ff i` | 26 | 448 |
| First client message | C → S | ordinary connected header | 1 | 448 (pqIK3 initial TU) |

`sp` is the little-endian `sender_prefix` of the **responder's** `id` (bit zero
clear). A receiver recognises the pqIK3 selector block by bytes 1..6 equal to
`bb 1d 9a c1 50` and byte 0 odd in `0x89..=0xc5`; other byte-0 values in that
range are not assigned and MUST be ignored. A pending initiator or key fetcher
recognises a reply by byte 0 bit zero clear, bytes 2..5 all `ff`, and code byte
5 in `0x00..=0x19` (ServerHello) or `0x40..=0x47` (KeyFetchResponse); code
`0xff` remains Noise IK's ServerHello. A connected endpoint first attempts
ordinary AEAD admission, as for Noise IK. Every decoder is strict: a datagram
that is not exactly 448 bytes, carries an unassigned index/code, or has a
nonzero byte in any padding position below is discarded. No pqIK3 datagram is
ever answered with an error.

### Message layouts

**KeyFetchRequest** (448 bytes): 0..6 selector `magic1 + 60`; 6..38 the
requested `id`; 38..448 zero.

**KeyFetchResponse** fragment i (448 bytes): 0..6 reply prefix with code
`0x40 + i`; 6..448 slice i of the blob, slices of 442 bytes (`7 × 442 + 363 =
3457`). Fragment 7 carries 363 blob bytes at 6..369 and zero at 369..448.

**ClientHello** fragment i (448 bytes): 0..6 selector `magic1 + 2i`; 6..14
`hs_id`; 14..448 slice i (434 bytes) of the 13020-byte padded body. The body is
pqIK3 message 1 (12980 bytes) followed by 40 zero bytes; fragment 29 carries
394 body bytes. `hs_id` is 8 random bytes chosen per handshake attempt and fixed
across all copies and retransmissions of that attempt.

**ServerHello** fragment i (448 bytes): 0..6 reply prefix with code i; 6..14 the
echoed `hs_id`; 14..448 slice i (434 bytes) of the 11284-byte padded body: pqIK3
message 2 (11098 bytes) followed by 186 zero bytes; fragment 25 carries 248 body
bytes.

Message 1 (ClientHello body):

| Range | Contents |
|---|---|
| 0..32 | initiator ephemeral X25519 public key `e.x` |
| 32..1216 | ephemeral ML-KEM-768 `ek` `e.L` |
| 1216..3457 | ephemeral HQC-128 public key `e.H` |
| 3457..4545 | `skem_L`: ML-KEM ciphertext to the responder's static `ek` |
| 4545..8978 | `skem_H`: HQC ciphertext to the responder's static HQC key |
| 8978..12451 | encrypted initiator blob (3457 + 16-byte tag) |
| 12451..12980 | encrypted client application offer (513 + 16) |

Message 2 (ServerHello body):

| Range | Contents |
|---|---|
| 0..32 | responder ephemeral X25519 public key `re` |
| 32..1120 | `ekem_L`: ML-KEM ciphertext to `e.L` |
| 1120..5553 | `ekem_H`: HQC ciphertext to `e.H` |
| 5553..6641 | `skem_L`: ML-KEM ciphertext to the initiator's static `ek` |
| 6641..11074 | `skem_H`: HQC ciphertext to the initiator's static HQC key |
| 11074..11098 | encrypted server choice (8 + 16) |

The offer has the Noise IK layout above widened to 64 slots: a one-byte count
(1..64), then 64 little-endian u64 IDs, unused slots zero, exactly **513 bytes**.
The choice is the Noise IK payload byte for byte (8-byte little-endian chosen
magic2). Validation is the Noise IK rule with 64 in place of 32: zero or >64
counts, zero or duplicate active IDs, nonzero unused slots and wrong lengths are
rejected; the responder picks the first offered ID it supports, in client order;
the initiator rejects a choice it did not offer. An initiator offers its whole
configured list (1..64 IDs).

### Transcript and key derivation

pqIK3 is a Noise-style handshake on Noise's SymmetricState (Noise §5.2) with:
HASH = BLAKE3 with 32-byte output (HASHLEN 32, BLOCKLEN 64); HMAC-HASH per
RFC 2104 with B = 64 (the 32-byte key zero-padded to 64); HKDF as Noise §4.3;
cipher ChaChaPoly as Noise (nonce = 4 zero bytes || little-endian u64 `n`,
associated data = `h`). Every shared secret is 32 bytes. Definitions:

- `MixHash(x)`: `h = BLAKE3(h || x)`.
- `MixKey(x)`: `ck, k = HKDF(ck, x, 2)`; `n = 0`.
- KEM token `kem(c, k)`: `MixHash(c)`, then `MixKey(k)`.
- `EncryptAndHash`/`DecryptAndHash` as Noise (ciphertext includes the tag; the
  hash mixes the ciphertext).

Initialization: `h = BLAKE3("STP_pqIK3_25519+MLKEM768+HQC128_ChaChaPoly_BLAKE3")`
(the name is longer than 32 bytes), `ck = h`; `MixHash(magic1_le[6])`
(prologue); `MixHash(id_R)` (pre-message: the responder's 32-byte `id`, not its
blob). Then, in exactly this order:

```
-> e        MixHash(e.x); MixHash(e.L); MixHash(e.H)      (each as sent)
   es       MixKey(DH(e.x, rs.x))
   skem_L   (c, k) = ML-KEM.Encaps(rs.L);  kem(c, k)
   skem_H   (c, k) = HQC.Encaps(rs.H);     kem(c, k)
   s        EncryptAndHash(blob_I)
   ss       MixKey(DH(s.x, rs.x))
   payload  EncryptAndHash(offer)
<- e        MixHash(re)
   ee       MixKey(DH(re, e.x))
   se       MixKey(DH(re, s.x))
   ekem_L   (c, k) = ML-KEM.Encaps(e.L);   kem(c, k)
   ekem_H   (c, k) = HQC.Encaps(e.H);      kem(c, k)
   skem_L   (c, k) = ML-KEM.Encaps(s.L);   kem(c, k)
   skem_H   (c, k) = HQC.Encaps(s.H);      kem(c, k)
   payload  EncryptAndHash(choice)
```

`rs` is the responder's static key set (from its blob), `s` the initiator's.
The responder parses `e.L` (modulus check) and `e.H` before any DH, decrypts
`blob_I`, validates it as above and computes `id_I` from it; that `id_I` is the
peer identity. A responder with several pqIK3 identities tries message 1 under
each (this implementation); message 1 carries no responder identifier beyond
the transcript.

After message 2, `k1, k2 = HKDF(ck, empty, 2)`: `k1` protects
initiator-to-responder and `k2` responder-to-initiator. Each side then applies
**one Noise REKEY** per direction before any connected packet, exactly as for
Noise IK (`REKEY(k)` = the first 32 bytes of `ENCRYPT(k, 2^64 - 1, empty,
32 zero bytes)`), giving epoch-zero keys. Connected packets, nonces and key
epochs are then identical to Noise IK's. The handshake hash is the final `h`
(32 bytes); the 64-byte `handshake_hash` field in `Connected` events carries it
in bytes 0..32 with bytes 32..64 zero (Noise IK fills all 64 with BLAKE2b).

### KeyFetch

An initiator needs the responder's blob; KeyFetch retrieves it in plaintext from
the responder. The data is public and self-authenticating against `id`.

- The client sends a KeyFetchRequest and resends the same request every
  **200 ms** while no response fragment has arrived (a lost request, or one the
  server dropped by its per-IP KeyFetch rate limit, would otherwise fail the
  fetch). It stops resending at the first fragment. The resends do not move the
  fetch deadline below, which is measured from the first request.
- A server answers only for `id`s of its own pqIK3 identities. Unknown `id`,
  malformed requests and requests refused by local rate limits get no reply.
  It sends the KeyFetchResponse in **three whole copies** (below), 24 datagrams,
  10752 bytes, always all three: there are no acknowledgements.
- The client accepts response fragments only with the prefix of the requested
  `id`, keeps the first copy of each index, and merges across copies. When it
  holds all 8, it MUST verify `derive_key(..., magic1_le || blob) == id` and
  validate the blob as above **before** caching or using it. A mismatch or
  invalid blob fails the fetch. If fragments are still missing **1 s** after
  the response's copy 3 would have ended, measured from sending the request
  (this implementation: 3 × 8 datagrams on the copy schedule, including the two
  10 ms gaps, plus 1 s, about 1.42 s), the fetch fails. A failed fetch is reported as its own connect
  failure (`ConnectFailure::KeyFetchFailed`); the application may retry.
- An implementation MAY obtain blobs out of band instead; the same verification
  applies. This implementation always fetches on a key-cache miss.

Key cache (local policy): one built-in cache keyed by `id`, least recently used
out, default 1024 slots (`PqOptions::key_cache_slots`). A connect to an `id`
and a confirmed incoming connection from an `id` touch its entry; the responder
caches each confirmed initiator's blob. Entries never expire.

### Copies, pacing and retransmission

There are no acknowledgements: no pqIK3 packet reports which fragments arrived.
KeyFetchResponse, ClientHello and ServerHello (messages 2-4) are each sent as
**three whole copies** in fragment order 0..N-1, copy after copy, paced at
**20 Mbit/s, 0.8 Mbit/s and 0.08 Mbit/s** respectively: one 448-byte datagram per
0.1792 ms, 4.48 ms and 44.8 ms. Copies 2 and 3 each start **10 ms** after the
last datagram slot of the previous copy ends (an idle gap, so a shallow
bottleneck queue drains and a short outage hits fewer copies of one index).
Copy 2 at 0.8 Mbit/s plus 28 bytes of IP/UDP header per datagram stays under a
1 Mbit/s bottleneck. The first client message (message 5) is sent once;
KeyFetchRequest (message 1) is resent every 200 ms until a response fragment
arrives (KeyFetch, above). Retransmissions are byte-identical. This
implementation rebases a schedule that falls more than 10 ms behind instead of
bursting (local).

- **ClientHello.** The initiator stops its ClientHello copies when it holds a
  **complete** ServerHello for its `hs_id` (not at the first fragment). If it
  holds none **1 s** after its copy 3 would have ended (a fixed pre-connection
  retry timeout; no RTT exists yet), it MUST resend the whole ClientHello (same
  `hs_id`, same bytes) on the three-copy schedule, repeating until the connect
  timeout (this implementation: 30 s from the connect request). The repeats
  are required: they punch NAT holes when both peers connect to each other.
- **ServerHello.** The initiator accepts ServerHello fragments only with its
  pending `hs_id` and the prefix of the responder's `id`, keeps the first copy of
  each index, and reassembles for its one pending attempt only. If the complete
  message 2 fails to decrypt, it discards the reassembly, restarts its
  ClientHello flight (same `hs_id` and bytes) and reassembles afresh until the
  connect timeout.
- The responder stops its ServerHello copies on confirmation (first AEAD-valid
  connected packet under the new keys). A ClientHello fragment for an
  `hs_id` whose ServerHello schedule has finished restarts that schedule from
  copy 1 once all 30 ClientHello fragment indices have arrived again since the
  schedule last (re)started, i.e. a whole fresh copy (this implementation; a
  restart on less would break the bound below).
- **Amplification bound.** The responder sends its ServerHello flight exactly as
  the initiator sends its ClientHello: three copies on the schedule above,
  stopped early on confirmation, with no byte budget tied to the ClientHello
  bytes received. It answers only a complete ClientHello (30 × 448 = 13440
  bytes) and each flight is 3 × 26 × 448 = 34944 bytes, so a forged ClientHello
  is amplified at most **2.6×** (QUIC allows 3×). A replayed identical
  ClientHello, or the whole fresh copy that restarts a finished schedule, costs
  the sender another 13440 bytes per flight, still ≤ 2.6×. KeyFetch (one
  448-byte request yields 10752 bytes, 24×) is bounded instead by local rate
  limits (below).

### Responder reassembly

The responder reassembles ClientHello by (source IP, source port, `hs_id`). It
keeps the first copy of each fragment index, stores only fragments that
arrived, and processes a ClientHello only when all 30 are present and valid. An
entry lives 5 s from its first fragment, renewed for 5 s at completion, and then
also holds the saved ServerHello flight for retransmission. After the
ClientHello is rejected or confirmed, later fragments for that key are ignored
until the entry expires. Requirements on the bounds are local policy; this
implementation uses one global table limited in bytes (default 64 MiB,
counting stored slices, saved ServerHello flights and 256 bytes per entry) and,
when full, evicts the entry with the earliest expiry first. There is no
per-source-IP reassembly limit.

### Confirmation, duplicates, simultaneous initiation and replacement

The first client message is an ordinary connected packet at the 175-byte initial
TU (this implementation: an all-padding keepalive), sent after the initiator
holds and has verified ServerHello; it is the confirmation. Initiator
authentication against a quantum adversary rests only on it, so the responder
MUST NOT report the peer `id`, deliver data or treat the offer as authenticated
before the first AEAD-valid connected packet under the new keys. The Noise IK
confirmation, lifetime and state table above apply unchanged, with "ClientHello"
and "ServerHello" meaning the whole reassembled messages (this implementation:
responder state expires 15 s after creation, client attempts 30 s).

The responder computes `BLAKE3(message 1)` over the 12980-byte body. A
ClientHello whose digest equals one an association or replacement candidate was
established from is never processed again: if that answer is still unconfirmed
the saved ServerHello flight is resent for the new reassembly entry, otherwise
the ClientHello is ignored.

Simultaneous initiation uses the Noise IK rule with the 32-byte `id`s compared
lexicographically: the endpoint with the smaller `id` remains initiator; the
endpoint with the larger `id` abandons its pending ClientHello flight and
answers the smaller one's ClientHello as responder.

Confirmed parallel replacement (above) applies to pqIK3 with the full 32-byte
`id` in place of the static key: a fresh authenticated ClientHello matching the
live association's peer `id`, local identity, selector, source IP/port and
application prepares one candidate; the candidate is promoted on the first
packet that fails under the old keys and authenticates under the new ones.
The same work gates apply before any KEM or DH work.

### Hourly self-migration

The pqIK3 initiator of every association MUST periodically replace it with a
fresh handshake to the same peer (backward secrecy; key epochs give only forward
secrecy). The interval and attempt timeout are local policy: this
implementation uses `PqOptions::self_migration_interval` (default 3600 s, counted
from establishment) and `self_migration_timeout` (default 30 s). On the wire a
migration is an ordinary pqIK3 handshake:

- The initiator sends a fresh ClientHello (new `hs_id`, new ephemerals) from
  the association's own source address and port to the peer's address, using
  the peer blob of the original handshake (no KeyFetch), the same local
  identity, and an offer containing only the live association's application.
  Only the initiator migrates; the responder never redials.
- The old association stays fully live during the handshake. Datagrams that do
  not authenticate under the live keys are offered to the migration attempt.
- The responder handles it with confirmed parallel replacement, unchanged; a
  responder with no live association answers it as a new connection. There is
  no migration flag on the wire.
- The initiator switches when the complete ServerHello decrypts with the same
  chosen application; its first packet under the new keys confirms the
  responder's candidate.
- The result is a **fresh association**: nothing carries over (messages,
  queues, congestion and RTT state, TU, replay windows, counters); keys start at
  epoch 0 with a fresh rotation clock. Both endpoints report
  `Disconnected { reason: Replaced }` for the old association after all of its
  other events, then `Connected` with the same peer `id`, address and
  application and a new handshake hash. Applications identify peers by `id` and
  can treat the pair as a migration; undelivered old data is lost.
- A migration that does not complete before its timeout, or whose ServerHello
  chooses a different application, fails silently: no events, the old
  association continues, and the next attempt starts one interval after the
  failed one started.

### Resource limits (local policy)

None of these limits is negotiated or visible on the wire beyond the absence of
a reply. This implementation (`PqOptions`) defaults:

| Limit | Default |
|---|---|
| Reassembly table | 64 MiB total, earliest expiry evicted first |
| pqIK3 ClientHellos processed (public-key work) | 256 per one-second window per pump |
| Replacement work gate | as for Noise IK: one per 250 ms per association, 64 per second per pump |
| KeyFetch responses per source IP | token bucket, 64 KiB/s, burst 64 KiB |
| KeyFetch responses, global | token bucket, 4 MiB/s, burst 4 MiB |
| KeyFetch bookkeeping | 65536 tracked source IPs, 4096 response flights in progress |
| Key cache | 1024 blobs, least recently used out |

A KeyFetchRequest is answered only if both buckets hold a whole 10752-byte
response; otherwise it is dropped. ClientHellos over the handshake rate are
dropped without reply.

## Ordinary connected packet

| Offset | Width | Field |
|---|---:|---|
| 0 | 2 | sender prefix (as above; bit zero clear) |
| 2 | 4 | low 31 counter bits in bits 0..30; directional epoch parity in bit 31 |
| 6 | variable | Noise ciphertext, including its 16-byte tag |

All **6 header bytes** are AEAD associated data; encrypted overhead is **22
bytes**. The reconstructed full u64 nonce, not the compact field, is supplied
to Noise.
The full directional epoch remains an internal u32; the wire carries only
`epoch & 1`. Reconstruction never derives keys or advances state by itself.

### Nonces, reconstruction and replay

Data/probe/keepalive nonce space is `0 .. 2^63-1`; ACK space is
`2^63 .. 2^64-2`. Noise reserves `2^64-1`. This implementation also reserves
data nonce `2^63-1`, closing before sealing it: both spaces therefore use
counters `0 .. 2^63-2`, with ACK bit 63 restored after reconstruction. Initial
outgoing nonces are zero for data and `2^63` for ACKs in each direction.
The counters are independent, dense (ACKs do not leave data holes), monotone,
and MUST NOT reset at rekey or low-bit wrap. A fresh handshake is required
before actual nonce or u32 epoch exhaustion. A `(direction, key, nonce)` MUST
NOT seal different plaintext or associated data. Every established UDP send
attempt consumes its packet and nonce, regardless of the OS result. A local
send error is a dropped packet, not backpressure: no ciphertext is retained
for retry and subsequent ACKs and recovery probes can proceed. Normal loss,
MTU and outage machinery handles the missing receipt; this does not change
socket-initialization or receive-error handling.

Before decryption, infer the nonce space from **exact received UDP payload
length**: encrypted ACK = `6 + 152 + 16 = 174` bytes. Every other connected length selects data space.
Handshake dispatch precedes this test. Length is untrusted until AEAD succeeds;
changing it cannot commit any state. After opening, the receiver MUST check
that plaintext length 152 agrees with this inferred class.

Independently in each space, let H be its largest authenticated, epoch-order-valid
counter (excluding bit 63), initially absent. For reconstruction only, absent H
means anchor 0. Among all integers c in `[0, 2^63-2]` with
`c mod 2^31 = wire_low31`, choose the one minimizing `abs(c - anchor)`;
**an exact half-cycle tie chooses the smaller c**. Equivalently, examine the
anchor's cycle and its immediately preceding/following cycles, discard illegal
finite-range representatives, then choose by `(distance, c)`. Negative values
and values above the last legal counter are never wrapped or saturated into
another nonce. Restore bit 63 only for ACKs. Initial and end-of-space cases use
the same finite rule: an initial low value at/above `2^30` can still be chosen
because there is no negative representative. Near exhaustion, the illegal next
cycle is absent. No distance filter applies to this nearest-legal rule.

After authentication, epoch ordering and class validation, update H by max,
**even if replay, ACK semantics, minimum-size, frames or resources later reject
the packet**. Replay duplicates never decrease H. Failed authentication or
ordering rejection MUST NOT alter H, replay or epoch state; expired previous-key
retirement is the sole existing exception. The two replay histories stay
independent across every rekey and retain 262144 positions each (as does data
receipt history); this capacity is separate from reconstruction's horizon.

A sufficient universal reconstruction condition is that the true arriving
counter be **strictly less than 2^30 positions from H** (or initial anchor 0).
This is a gap/reordering assumption, not a lifetime packet limit. Interior ties
and larger gaps may reconstruct a different full nonce and then fail closed at
AEAD; finite-range edges can allow larger gaps, so `2^30` is not an exact
accept/reject threshold. No alternative-cycle guessing or synchronization packet
recovers an ambiguous gap. Keys/epochs and replay do not reset to recover it;
close/reconnect with fresh handshake keys if necessary. At 1 million allocated
counters/s, `2^30` positions span about 1074 seconds. Each space has its own
horizon: healthy data cannot resynchronize ACKs. Missing packets include loss,
reordering and **locally consumed data and ACK nonces on socket errors**, not
only emitted UDP packets. Ten-minute rotation does not restore missing counter bits. A
restart/new association uses fresh Noise keys and initial counters, never a
counter reset under old keys.

ACK plaintext is recognized **only by its exact size, 152 bytes**. This
classification must agree with the inferred nonce space; otherwise the packet is
rejected. Receivers reject non-ACK plaintext shorter than
153 bytes (= 175 minus the maximum 22-byte transport/AEAD overhead). Data/probe/keepalive
plaintext must never be 152 bytes. There is no packet-type byte;
size determines the packet class. Ordinary sender data packets and idle/outage
keepalives fill exactly the current transmission unit (TU); upward MTU probes fill
exactly their probed TU. Periodic reachability probes alternate 175 UDP bytes
and the current TU.
Handshakes are the explicitly separate exception.
TU is the effective sender transmission unit. Local send errors never defer
TU changes. Downshift is deferred only across an intentional pending whole-
duplication copy: attempting its original cannot shrink the TU before the
planned copy is attempted. Each copy uses its own fresh nonce. Apply the
deferred TU before framing any subsequent packet, including within a multi-
packet send pass; run normal pacing finalization when the prepared width
becomes stale. Never seal changed plaintext under a used nonce.

### Receive admission and rejection order

The shipped receiver follows this order; malformed authenticated input is not
an atomic transaction and state changes are not rolled back.

1. Demultiplex by source address/port and prefix; require the 6-byte header.
   Infer space from exact UDP length and reconstruct one full candidate counter.
2. Resolve phase using the bounded epoch-order/AEAD procedure below, with the
   entire header as associated data. A valid, order-eligible next-key tag advances
   the incoming epoch and starts previous-key retention **at this point**, even
   if later semantic checks reject the packet. Invalid tags and failed ordering
   cannot advance epochs, counter anchors or replay history.
3. Classify ACK by plaintext length 152 and require agreement with inferred
   nonce space. Commit its authenticated counter anchor, not replay admission yet.
4. Commit packet replay admission. Duplicate/too-old packets stop here and do
   not regenerate ACK feedback. This replay commit precedes minimum-size,
   ACK semantic, frame and resource checks: a later rejected nonce stays spent.
5. Reject data plaintext shorter than 153. For ACKs, decode the fixed format
   and validate that the highest positive receipt is below the next **sent**
   data nonce (locally pending data have not advanced that counter). Reject the
   entire ACK if its sampled UDP size conflicts with retained exact emitted-size
   metadata, before activity, key confirmation, CE, receipt or TU effects. This
   semantic rejection does not undo replay admission. Valid ACKs
   refresh peer activity and may confirm outgoing keys; only new positive
   receipts progress delivery/loss state. ACK packets never elicit ACKs.
6. For data, refresh peer activity, apply whole-duplication admission and parse
   frames in order. A frame can complete/deliver before a later frame fails.
   Unknown frames are skipped. Truncated known frames stop parsing; this alone
   does not withhold receipt feedback for the physical packet.
7. If any receive-memory/table/decoder-ingress admission was refused, withhold
   the entire packet's positive receipt; otherwise record its nonce and ECN CE
   in the ACK receiver. This can acknowledge packets whose invalid/stale frames
   were skipped, and can withhold an ACK after another frame already delivered.

Further local distinctions: the local maximum is the association's receive
admission maximum (initially configured, changeable at run time, never above the
receive-memory ceiling; no wire field announces it). A message that has stored
content keeps the maximum it was admitted under; a kind 6 unit uses its root's.
An oversized whole frame stops packet processing
without an ACK but does not close the connection. An over-limit FEC unit/root,
a plain extent exceeding the local maximum, or plain u32 extent overflow
removes the association (the current API labels this `TimedOut`; there is no
wire reason). Other invalid FEC layouts, symbol lengths or role conflicts are
skipped. A plain extent above 2 MiB but within the local maximum fails
reassembly admission and withholds the ACK. A kind 6 unit that violates the
extent rules, or overlaps a different already-admitted extent of its root, is
likewise refused before receipt and withholds the ACK. These choices are implementation
error policy, not messages a peer must send. Compliant senders MUST respect
all protocol bounds and the consistency rules below.

A positive STP ACK is therefore packet feedback, **not** a reliable application
receipt. In particular the public receive ring may drop a completed message
when full while normal ACK processing continues. Neither replay admission nor
whole-duplication suppression is rolled back on such an application-side drop.
Application receive-ring fullness is also congestion evidence: this implementation
samples the shared ring after processing each admitted data-class packet and
counts it as CE while full, whether or not any message completed. Kernel CE and
local overload contribute at most once per unique packet. Independent
receive-memory/table/decoder admission refusals withhold that packet's
receipt and cumulative CE contribution; application-ring drops do not.

At every actual ACK send attempt it also samples current receive-ring fullness
and requests IP ECN CE while full, including any retry of a frozen ACK. This is
level-triggered across all peers sharing that application ring, not tied to the
peer whose last message filled it. IP marking is best effort (OS support and
path bleaching can remove it); the authenticated cumulative count supplies
feedback independently on fresh admitted packets. Async FEC completion or a
lifecycle event can fill the ring between receipt and ACK generation: the IP CE
request reflects that current state without inventing or altering packet receipts.
Draining stops new local marks, but cannot erase historical cumulative CE.
Receive-ring congestion feedback uses no ACK-of-ACK or additional timer; the
sender applies the ECN cut and event guard described below, so old feedback
need not cause a fresh cut.

An optional local **receive packet-rate cap** (per association, for the whole
endpoint, or both) is a further source of the same signal and needs no wire
field. Every admitted packet that carries frames takes one credit from each
configured meter; padding-only keepalives and probes, ACKs and handshakes are
never metered, and neither is a memory-erased packet (one refused under the
local resource budget: it is not acknowledged as received, so it takes no
credit and is never marked). A packet that arrives without a whole credit counts as CE
exactly like a packet received while the ring is full, with the same
once-per-unique-packet rule. A meter refills at the cap, holds at most
max(100 ms of the cap, 4 packets) of credit and lets at most max(100 ms of the
cap, 8 packets) be taken as debt. The credit makes the cap an average over
100 ms: a peer or a receiver that stalls for tens of milliseconds and then
catches up is not marked while its average is below the cap. The debt makes
the signal level-triggered, like the ring: marking continues until the peer
has been below the cap long enough to repay it, so the average converges on
the cap; marking only the excess packets would leave the peer above the cap by
whatever mark rate its controller absorbs. A zero cap earns no credit: every
such packet is marked.
Over-cap packets are still delivered and acknowledged; a cap never drops or
delays anything. The endpoint-wide meter is shared: every association is
marked while the sum is over, with no per-association split, and the peers'
equal multiplicative cuts keep the shares from diverging. The ACK-time IP CE
request is not used for caps: a meter is evaluated per packet at receipt, so
the authenticated cumulative count already carries every mark and no state
changes between receipt and ACK generation.

The cap is advisory. The arriving rate follows the peer's own ECN response: a
sawtooth at or a little below the cap once settled, above it for the feedback
delay during startup or after idle, and not at all for a peer that ignores CE.
The receiver can only push a sender down as far as that sender's response to
continuous CE allows: a cap needs several packets per RTT to act on (on a
sub-millisecond path a slow sender has regrown from a cut before its next
packet), and the sender's regrowth after a CE event sets a rate below which
marking has no further effect (a policy property, not a protocol constant).
With the regrowth slope of the CE class (Congestion control: min(0.07 × A,
2000 pps) per second + 200 pps/s) that rate is far lower than under the former
fixed minimum growth of 2000 pps/s, which settled near 5.5 pps per millisecond
of RTT (a cap of 500 at 150 ms left the peer at 630-790 pps with every packet
marked); the floor under the current slope has not been measured.

## Frame stream

Non-ACK plaintext contains frames followed, if needed, by authenticated
padding. There is no per-packet message-ID base and no queue ID on wire.

Every non-padding frame is `kind:u8 || body_length:u16 || body[body_length]`.
The length covers **all** kind-specific metadata plus application/symbol bytes,
not just data. Checked parsing must establish the full frame extent before
reading metadata. Unknown kinds are skipped by exactly `3 + body_length`
bytes, including unknown kinds with longer metadata than today's frames.
Truncated/undersized known frames terminate processing of that packet's
remaining frames without allocation. A receiver may reject the entire packet
instead. Already admitted earlier frames need not be rolled back.

Kind **255** is padding: it consumes the entire remaining tail and terminates
parsing in constant time. Senders fill that tail with `0xff` bytes. A padding
byte is recognized only at a frame boundary; it never conflicts with any
length, identity, or data value. Other unknown kinds, including zero, remain
length-delimited. Zero-length unknown bodies consume three bytes and cannot
cause an infinite parsing loop.

The kind 4/5/6 layouts in the two tables below, and the Wirehair V1 rules in
"Wirehair symbol and segmentation validation", apply to the Noise IK magic1
(`CONNECT_MAGIC1_Noise_IK_25519_ChaChaPoly_BLAKE2b`) only. A PQ connection
(`CONNECT_MAGIC1_PQ3`) uses the same kinds 1-3 and the same frame stream, but
its symbol frames, codec and limits are those of "PQ FEC (pqIK3 only)" below.

| Kind | Frame | Body fields before data | Header bytes, incl. kind/length |
|---:|---|---|---:|
| 1 | whole plain message | none | 3 |
| 2 | non-final plain fragment | message_id:u64, offset:u32 | 15 |
| 3 | final plain fragment | message_id:u64, offset:u32 | 15 |
| 4 | ordinary Wirehair symbol | unit_id:u64, block_id:u32, unit_len:u32, block_bytes:u16 | 21 |
| 5 | grouped Wirehair symbol | same as kind 4 | 21 |
| 6 | segmented Wirehair symbol | kind-4 fields, root_id:u64, total:u32, unit_offset:u32 | 37 |

Complete frame layouts (offsets relative to the frame's first kind byte;
`L` is body_length, and each frame ends at `3+L`):

| Kind | Byte ranges and contents | Minimum L |
|---|---|---:|
| 1 | kind[0], L[1..3], message[3..3+L] | 0 |
| 2, 3 | kind[0], L[1..3], message_id[3..11], offset[11..15], data[15..3+L] | 12 |
| 4, 5 | kind[0], L[1..3], unit_id[3..11], block_id[11..15], unit_len[15..19], block_bytes[19..21], symbol[21..3+L] | 18 |
| 6 | kind[0], L[1..3], unit_id[3..11], block_id[11..15], unit_len[15..19], block_bytes[19..21], root_id[21..29], total[29..33], unit_offset[33..37], symbol[37..3+L] | 34 |
| 255 | kind[0], ignored tail[1..end of plaintext]; **no L field** | n/a |

A sender MUST NOT place duplication flags on later frame-kind bytes. For
robustness the current parser strips a recognized flag nibble on any frame;
only the **first** byte controls whole-message duplicate suppression. Unknown
high-nibble combinations are ordinary unknown TLV kinds, not a reason to infer
another flag format. Padding terminates parsing without inspecting the tail;
conforming senders fill the complete padding tail with `ff`.

All remaining body bytes are data. A whole frame, even a zero-byte message, is
one complete application message; its identity is its containing packet nonce
and frame position. Packet replay admission suffices for its duplicate
suppression, so whole messages carry **zero identity bytes**. In particular a
16383-byte whole message is valid framing.

#### Whole-message duplication flags

The **first** frame-kind byte of a data-class plaintext MAY carry one
duplication flag in its high nibble: `0x10` marks an *original* datagram,
`0x20` marks its *copy*. A flagged byte is valid only when its low nibble
`kind & 0x0f` is a base kind 1..6 and its high nibble is exactly `0x10` or
`0x20`; base kinds 1..6 use neither bit, so the flags cost zero bytes. The
flag only appears on the first frame of the datagram; later frames are
unflagged. The receiver parses the first frame as its base kind. Unflagged
datagrams behave exactly as above and never touch the duplication history.

Local duplication-selection policy (not required to match the peer): a sender
may send no flagged pairs at all. The frozen sender does the following.

- A datagram that carries at least one whole frame and is assembled while
  the sender's duplication decision is high (see "Sender policy") is sent twice.
  Every whole frame in it is protected; this is not a random fraction. Packed wholes share one duplicated datagram, and a
  high-risk small message is not split to fill the tail of a datagram.
- A flagged copy MUST carry the same frames and application bytes as its
  original, apart from the first-kind flag nibble. It MUST be padded to its
  original's size (the original's queue TU), even if the sender's TU grows
  between pair members; only an outage-recovery probe carrying it is padded
  to the current TU ("Queue TU"), so exact plaintext length equality is not
  required. A TU decrease is deferred until a pending copy has been sent. The
  copy MUST use a fresh data-space nonce exactly the original's nonce + 1. This sender
  also retains the original DSCP and takes a separate pacing, flight and
  congestion-control slot. ACK-space nonces are unaffected. Copies need not
  share the original's key epoch if a permitted rotation occurs between them.
- A pending copy is sent before any other data-space packet (data, MTU probe,
  keepalive, periodic reachability probe). If an outage begins before it is sent, the copy itself is the
  first outage probe. On local send refusal the exact ciphertext is retained.
  If the nonce cannot be allocated, no copy is sent (the fallback is counted).

Receiver rules:

- The *canonical nonce* is the packet nonce for an original and the packet
  nonce − 1 for a copy (a copy with nonce 0 has no canonical nonce and its
  wholes are not delivered). Canonical nonces
  are tracked in a second replay-style history with the same 262144-position
  support as packet replay (allocated lazily, 64 KiB). Below its watermark
  canonical identities are permanently stale, never reopened.
- If the canonical nonce has already been committed, the whole frames of the
  packet are skipped. Fragment and Wirehair frames in the packet are still
  processed with their own identity deduplication, so the second arrival can
  still supply a symbol.
- Otherwise this implementation scans parseable frames and reserves receive
  memory for all whole frames first, then commits the canonical nonce before
  processing/delivering individual frames. If reservation is refused the packet
  counts as memory-erased and the canonical nonce stays fresh, so the other
  copy can still be delivered. This is atomic memory admission, **not** atomic
  validation/delivery of a malformed frame stream or guaranteed admission into
  the public application receive ring.
- Each physical packet keeps its own nonce and its own ACK/CE accounting.
  On the sender, a coded symbol carried in a duplicated pair counts as one
  lost FEC symbol only when both copies are lost. Congestion control still
  sees every physical loss.

Both peers must implement these flags. The flags use the frame-kind byte and
add no header bytes.

Plain fragmented messages and coded units have connection-direction-scoped
u64 identities, allocated from one nonwrapping namespace across all sender
queues, roots and units. Roots and their units have distinct identities. A
sender never reuses an identity in a connection, including after its local
lease expires or it restarts a unit with a smaller symbol layout. u64::MAX is
reserved to force a new handshake rather than wrap. Receiver table indices
are never message identities. This implementation maps full IDs to fixed
1024-entry storage, with assembly/decoder bytes additionally charged to the
connection receive budget. On table pressure it permanently retires a completed
or already-erased identity older than the arriving ID first, otherwise the
least recently active older identity inactive for more than max(4*RTT, 2s).
If all entries are live/recent it refuses the new ID and withholds that packet's
ACK; it does not evict already-ACKed active state. Inactivity alone does not
retire an incomplete unit, decoder or segmented root before 120 s: a stalled
path can deliver its held blocks seconds later. One inactive for more than
max(4*RTT, 2s) is retired only when room is needed, least recently active
first: on table pressure as above, when the decoder-worker limit is reached,
and when the connection receive budget refuses a new unit or root (one is
retired; the refused block is dropped and the next block of the new one is
admitted if room was made). Connection expiry releases everything. A refusal
by the process-wide budget only retires in the refusing connection. The
retirement watermark only erases unretained older arrivals:
retained active roots/units/plain messages remain usable below it. A frame for
an unretained ID (or segmented root) below the watermark is stale: ignore it
without allocating or reopening the ID, but acknowledge the physical packet.
In particular surplus repair symbols for an evicted completed unit are network
receipts, not new admission refusals or congestion evidence. Thus neither
completed-message churn nor a flood of concurrent incomplete messages can
evict a recently active assembly or grow the table.
It does not use `id % 1024` as identity or infer a 16-bit generation.

Local sender packing policy: a message fitting one packet is not split simply
because the current tail is too small. Whole FIFO-head fillers are preferred.
The fill exception allows chopping a small message across at most **two
packets** to use a tail, provided its remainder fits a fresh packet with the
15-byte fragment header. Both pieces carry the same full message ID. A
continuation cannot be chopped into a third piece as another tail filler. No
small plain message is retransmitted/FEC-rescued by this rule. These sender
choices do not limit a receiver to two fragments per message. So an
application that needs a lone small message delivered must detect and handle
its loss itself; whole-message duplication, used only while risk is high,
makes that loss less likely but does not remove it.

For plain fragments, `offset + data_len` MUST fit u32, the receiver's local
application maximum, and STP's 2 MiB plain-reassembly bound. The final
fragment declares that sum as the total extent. A compliant sender MUST keep
that total fixed and MUST send identical bytes in any overlapping ranges for
the same ID. Completion requires coverage of `[0,total)` and a final fragment;
equal overlaps and duplicate fragments add no new bytes. Empty fragments are
legal subject to the same extent checks. Coded segmentation is used for larger
original messages.

**Current receiver conflict policy:** conflicting overlap, a changed final
extent, or bytes beyond a previously declared total fail insertion. Unlike
FEC layout conflicts, the implementation then discards the incomplete plain
assembly and retries the incoming fragment under the **same** ID; it does not
freeze or permanently reject that ID's byte contents. Completed plain IDs do
not redeliver. Thus immutable byte-content binding against an authenticated
malicious/buggy plain sender is not guaranteed. Resetting does not join
*different* IDs, and network loss/reordering of a compliant sender's consistent
fragments cannot itself create these conflicts. An independent receiver MAY
instead discard conflicting fragments or permanently erase that incomplete ID.

### Wirehair symbol and segmentation validation

The normative codec/reference is the `third_party/wirehair` source tree at STP
commit `4bdea0bde6a8794ee0f7606bdb62f657bc2a36a9`, Git tree object
`3d8e99a30a94ac1d0fd66762baef5eeb3d791a45`.
This implementation uses the in-crate Rust module `stp_rust/src/wirehair/`, not a
C++ build dependency.
The reference's coefficient/seed generation,
GF(256) arithmetic, peel/dense/heavy construction and repair-ID interpretation
are part of the codec, not implementation-selected random choices. This pins
the complete reference, including the bundled fixup tables; merely agreeing
on the name Wirehair is insufficient. Source IDs are systematic first, with
immutable grouped-symbol mapping for the declared group maximum. K is
`ceil(unit_len / block_bytes)`; Wirehair supports K in 2..64000 per codec.
Up to K=64000 there is one codec (ordinary kind 4). Above that threshold,
grouped kind 5 uses G=ceil(K/32000) balanced codecs. Set B=floor(K/G) and
E=K mod G. Group g has K_g=B+(g<E) source blocks, starts at global source
index S_g=g*B+min(g,E), and codes bytes starting at S_g*block_bytes, length
min(K_g*block_bytes, unit_len-S_g*block_bytes). A source block_id<K selects
the unique group with S_g<=block_id<S_g+K_g and local ID block_id-S_g. A
repair block_id>=K selects g=(block_id-K) mod G and local Wirehair ID
K_g+floor((block_id-K)/G). Thus the equation selected by an ID does not depend
on send order. The sender interleaves systematic sources round-robin across
groups, then repair rounds; this ordering is not required for decoding.
Block IDs are u32, must select valid source/repair positions, and must never
wrap to represent a different equation in the same unit. Repairs are full
`block_bytes` bytes. A final systematic source can be shorter, exactly the
remaining source bytes. Invalid symbol lengths/IDs are discarded before
creating any decoder or resource reservation.

The ordinary STP receiver requires `block_bytes >= 116`, a unit at most
2 MiB, and a bounded source-block count (at most ceil(2 MiB/116) = 18079). Thus grouped
kind 5 is structurally parseable and round-trip tested, but cannot be needed
by a valid STP production unit; tiny-symbol or oversized-unit
uses are rejected. Kind 5 is therefore rejected by the current transport's
layout/kind check, not an alternate way to encode an ordinary unit. Kind 6
requires the unit itself to have one codec. In STP, K MUST be in
2..18079 and `116 <= block_bytes <= 65535`, additionally constrained by the
frame's u16 body length and the actual packet extent. All u32 block IDs are
source or repair equation IDs according to the mapping; no separate repair
flag is transmitted. Decoding may require more than K distinct equations:
Wirehair is a fountain code, not a guarantee that every K-symbol subset solves.

A sender MUST NOT change an ID's role (plain fragmented message, FEC unit, or
segmented root). A unit's length, width, and full segment tuple and a root's
total MUST NOT change under an ID. The receiver binds these role/layout fields
and discards conflicts rather than resetting a decoder or completed identity.
This does not guarantee rejection of every inconsistent coded equation from
an authenticated malicious sender, nor does it freeze plain byte contents
(see the plain conflict policy above). Resource retirement may erase content,
but cannot rebind a retained ID to another role/layout. Deferred completion is
delivered only for its exact still-live decoder instance and connection
generation, once; a Done slot is not live.

Kind 6 uses immutable extents; a receiver MUST NOT enforce a global uniform
span. A segmented root of `total` bytes (`total <= receiver maximum <= 1 GiB`)
is covered by disjoint **extents**
`[offset, offset + len)`, one coded unit each; `unit_offset` is the offset and
the unit's length `len` is its FEC message length. Every extent MUST satisfy
(all arithmetic checked):

- `117 <= len < total`. The 117-byte minimum (one byte above the 116-byte
  minimum symbol) applies to **every** extent, including the one ending at
  `total`. A root therefore has at most `floor(total / 117)` extents, and only a
  root of at least 234 bytes can be split. A root that needs no split is an
  ordinary kind 4 unit.
- `offset + len <= total`.
- `len <= 2097152`, the fixed per-unit maximum (and the unit remains one
  codec, so at most 18079 source blocks).

Extents of one root are immutable and pairwise disjoint; boundaries are chosen
by the sender (policy below) and are not negotiated or derived from peer limits. The
receiver keeps a per-root ledger of admitted extents:

- An extent identical in `(offset, len)` to an admitted one is accepted (a
  restart under a fresh unit ID, or a duplicate).
- Any other overlap with an admitted extent, including the same offset with a
  different length, is refused before receipt: the packet's positive receipt is
  withheld and nothing is bound. Conflicting total/root metadata is discarded
  as above.
- The ledger persists, completed extents included, until the root is done. It
  is charged to the receiver's existing memory accounting and grows only after
  the larger charge is granted, within the hard caps; a refused
  charge binds nothing. The 117-byte minimum bounds the ledger to
  `floor(total / 117)` entries. This document specifies no exact maximum
  metadata size.
- Completion requires every byte of `[0, total)` to be covered by completed
  extents, once, with nonconflicting total/root metadata. A completed root is
  not redelivered.

A sender's restarted unit uses a fresh unit ID, preserving its root, offset and
length. These extent rules are part of the wire interpretation, not local
tuning parameters.

### PQ FEC (pqIK3 only)

Applies only to connections whose magic1 is `CONNECT_MAGIC1_PQ3`. Nothing in
this section changes the Noise IK magic1. There is no Wirehair V1 on a PQ
connection: every multi-datagram FEC unit is Wirehair V3, upstream profile
`WHV3K002` (catid/wirehair e771fd92) with wire seed 0
(`stp_rust/src/wirehair3`, `Descriptor::new_pq`, `stp_rust/src/fec_pq.rs`). The profile's keys
depend only on K and the effective seed: no message length and no symbol size.
One encoder plan per K serves every unit of that K at any symbol size. PQ uses
upstream K002 directly; it has no custom PQ profile or seed exception table.
The PRF effective seed is `0 XOR wh3_default_seed_offset(K)`: this vetted
upstream schedule is part of K002 and is not a per-connection seed selection.

Constants:

| Name | Value | Meaning |
|---|---:|---|
| C (`fec_pq::UNIT_CAP`) | 32 MiB = 33,554,432 | largest unit; exact length of every non-last unit |
| `MAX_K` | 60,000 | most source symbols per unit (2..=60,000; K = 1 see below) |
| `MIN_SYMBOL` | 576 | least multiple of 64 with 60,000 x S >= C |
| `MAX_SYMBOL` | 16,384 | largest S |
| largest message | 1 GiB (`MAX_JUMBOGRAM_LEN`) | as on IK; bounded further by the receive maximum |

**Symbol size S.** S is a multiple of 64 in 576..=16,384. It is carried as one
byte `s_code = S/64 - 1`; codes 0..=7 (S < 576) are invalid and the frame is
ignored before anything is allocated, so S that is not a multiple of 64 is not
representable. The sender picks the largest multiple of 64 that fits the
datagram after the symbol frame header (`symbol_for_room`). With the 22-byte
connected overhead and the headers below: IPv6/1500 (UDP payload 1452, TU 1452)
and IPv4/1500 both give S = 1408; TU 1280 gives S = 1216; a whole S = 576 frame
needs TU >= 618 (kind 4) or 627 (kind 6). Below that every symbol is a piece
train (see pieces) and S fills its datagrams (`fec_pq::symbol_for_payload`):
with first room `r0 = payload - header` and continuation room
`r1 = payload - 1` (both capped at `MAX_PIECE_BYTES` = 604), n is the least
piece count with `576 <= r0 + (n-1) r1`, and S is the largest multiple of 64
`<= r0 + (n-1) r1`, so a full block's train leaves under 64 bytes of its n
datagrams unused:

| TU | kind 4: n, S, piece 0 / continuation, fill | kind 6: n, S, piece 0 / continuation, fill |
|---:|---|---|
| 175 | 4, 576, 133 / 147..148, 97.9% | 4, 576, 124 / 150..151, 99.3% |
| 300 | 3, 768, 258 / 255, 94.7% | 3, 768, 249 / 259..260, 95.8% |
| 448 | 2, 768, 406 / 362, 92.6% | 2, 768, 397 / 371, 93.7% |
| 512 | 2, 896, 470 / 426, 93.6% | 2, 896, 461 / 435, 94.5% |
| 600 | 2, 1088, 558 / 530, 95.9% | 2, 1088, 549 / 539, 96.7% |
| 617 | 2, 1152, 575 / 577, 98.6% | 2, 1152, 566 / 586, 99.3% |
| 618 | 1, 576 (whole) | 2, 1152, 567 / 585, 99.2% |
| 627 | 1, 576 (whole) | 1, 576 (whole) |

Fill is the share of the n datagram payloads holding the header, the n - 1
continuation kind bytes and the symbol. The largest pieced S is
`MAX_PIECED_SYMBOL` = 1152. The receiver learns S from s_code as always.

**Symbol frames.** All integers little-endian. Offsets relative to the kind byte.

| Kind | Byte ranges and contents | Header bytes |
|---|---|---:|
| 4 | kind[0], L[1..3], unit_id[3..11], block_id[11..15], unit_len[15..19], s_code[19], symbol[20..3+L] | 20 |
| 6 | kind[0], L[1..3], unit_id[3..11], block_id[11..15], s_code[15], root_id[16..24], total[24..28], unit_index[28], symbol[29..3+L] | 29 |

Kind 5 does not exist on a PQ connection (no grouped codecs); a PQ receiver
ignores it. Kind 6 carries no unit offset or unit length: `unit_offset =
unit_index x C` and `unit_len = min(C, total - unit_offset)`, so every non-last
unit is exactly C bytes by construction; a receiver ignores a frame whose
`unit_offset >= total`. Duplication flags (0x10/0x20) work as on IK.

**Units.** A message of more than one datagram and at most C bytes is one
kind-4 unit. A larger message is segmented into kind-6 units of exactly C bytes
and a last unit of the remainder. A last unit of at most S bytes has K = 1 and
is a repetition code: block 0 is the unit, every repair id is the unit
zero-padded to S. K = 1 is valid only for that last unit; a kind-4 unit, or a
non-last kind-6 unit, with K = 1 is ignored. Block lengths are as on IK: source
blocks are S bytes except a short final one, repairs are S. Source blocks are
the message bytes themselves (systematic).

**Threshold.** A message that fits one datagram is a kind-1 frame (unchanged).
A larger message uses FEC when its first unit has K >= 2 at the chosen S;
otherwise it is sent as plain fragments (kinds 2/3). With S chosen as above
K >= 2 for every multi-datagram message whenever the datagram carries a full
symbol. When it cannot (TU < 618/627), S is the pieced size above and every
symbol is sent as a piece train (see pieces); a message larger than one datagram
but at most S bytes then has K = 1 and goes as plain fragments.

**Startup geometry hold.** A unit's S is fixed when the unit is cut and a
kind-4 unit is the whole message (up to C), so a unit cut at the 448-byte
startup TU sends every symbol as an S = 768 two-piece train for its whole life,
even after the startup trials raise the TU to 1452 (S = 1408). Therefore, while
the one-shot startup geometry guard (TU discovery, below) is active, a pqIK3
sender MUST NOT start a message whose first unit would have K > 8 at the S of
the current TU: the first unit is the whole message (kind 4) or its first C
bytes (kind 6), and K = ceil(first unit length / S) with S chosen as above.
Such a message stays queued, together with everything queued behind it, and is
cut when the guard ends, at the TU then in force. The wait is bounded by the
guard's own terminal events: the 1204 trial's acceptance and then the prompt
second trial's outcome, or the first trial's failure, cancellation or
ineffectiveness, each under the ordinary probe failure deadlines; it adds no
timer of its own. A message that fits one datagram, goes as plain fragments, or
has K <= 8 at the current S starts immediately. The hold decides only when a
message starts. It never re-plans or restarts a unit already cut, and it does
not apply to later units of a segmented message or to messages started after
the guard ends. While held, the message is not unsent data (the connection is
application-limited), as with a message held back by startup retention. The
wire format is unchanged. Noise IK does not use this hold; its startup guard
caps unit size instead (C = min(C0, 8 × W)).

**Receiver validation**, all on the first packet of a unit, before any decoder
or memory is reserved: valid s_code; `1 <= unit_len <= C` and
`ceil(unit_len/S) <= 60,000`; K = 1 only as a segmented last unit; for kind 6:
`C < total <= 1 GiB`, `unit_offset` a multiple of C and `< total`, and the
derived length; the message (or root total) within the connection's receive
maximum (`Control::SetReceiveMaximum`); the root's memory charge within the
receive budget. A root whose units disagree with these (for example a shorter
non-last unit) never completes.

**Receive budgets.** A PQ connection is charged against
`receive_connection_memory_limit_pq(max, queues)`, the IK connection against
the unchanged `receive_connection_memory_limit`. Both are derived from the
process's maximum message size: units are `min(max, C)` bytes, so a process
whose maximum is small does not budget for 32 MiB units. The PQ decoder charge
is the largest `Decoder::requirements(...).arena_bytes` over every valid S, plus
the unit output, plus ingress when decoded on a worker. PQ decode workers:
`queues x min(units per message, 2)`, at most `MAX_FEC_DECODE_WORKERS`. Partial
symbols (pieces) add `PIECE_STATE_BYTES` (64 x 704 bytes).

**Sender.** Encoder plans for K <= 256 are cached process-wide (LRU, 64
entries) and finish in one step. Larger K run a Wirehair V3 `EncoderJob` sliced
by the existing `EncodeBudget` on the pump thread. Decoding of units above 256
symbols runs on the existing decoder workers, single-threaded per unit.

#### PQ symbol pieces

When a datagram cannot carry one S = 576 symbol frame (TU below 618/627), a
symbol is sent as a train of n = 2..=8 pieces in separate datagrams. Pieces are
only valid for S <= `MAX_PIECED_SYMBOL` (1152). Each piece is the first and only
frame of its datagram.

- First piece: kind byte `((n + 1) << 4) | base` with base 4 or 6 (0x34..0x96),
  then the normal PQ kind-4/6 header; L covers the header and piece 0 only.
- Continuation: one byte `0xC0 | d`, d = 1..=15, followed by the piece bytes and
  padding. Its predecessor piece is the packet whose data nonce is
  `nonce - d`. Data nonces are AEAD-authenticated and unique per direction;
  probes, keepalives and other datagrams may sit between pieces as long as each
  gap is at most 15.
- The B-byte block (B = the block's length) is split so the first datagram is
  full: piece 0 holds `len0 = min(B, r0)` bytes (r0, r1 the first and
  continuation rooms, each capped at `MAX_PIECE_BYTES` = 604), and the other
  `B - len0` bytes are split evenly over the n - 1 continuations: each holds
  `floor((B - len0)/(n - 1))` bytes, plus one for the last
  `(B - len0) mod (n - 1)`; `n = 1 + ceil((B - r0) / r1)`. The receiver reads
  len0 from the first piece's L (`L - (header - 3)`) and derives each
  continuation's length from B, n and len0; it takes that many bytes after the
  kind byte and ignores the rest (padding).
- The receiver follows the chain from the first piece; the symbol is complete
  when the chain reaches n pieces, and the reassembled kind-4/6 frame is then
  processed as if it had arrived whole. Any lost piece loses the symbol.
- Two continuations naming the same predecessor are a fork: the train is
  discarded. A duplicate nonce is dropped (replay protection already does).
  A first piece whose L, S or n is inconsistent is dropped before anything is
  held: S above 1152, n outside 2..=8, len0 = 0 or >= B or above 604, fewer than
  n - 1 bytes left for the continuations, a continuation above 604 bytes, or a
  datagram shorter than its L. A continuation
  whose train is never completed (first piece missing) is held only within the
  bound below.
- State: at most 64 held pieces per connection (each at most 604 data bytes,
  first pieces at most 29 + 604), charged once as `PIECE_STATE_BYTES` to the
  connection's receive budget; the oldest is evicted first, and pieces more than
  1024 nonces behind the newest piece are dropped.
- Duplication: a piece is never sent as a duplication copy (a copy has another
  nonce and would break the chain). Redundancy for pieced symbols comes from
  whole additional trains (more repair symbols).
- Placement: within the 15-nonce window the sender may place pieces wherever
  is convenient; nothing requires them to be adjacent (see the loss model).
- Loss model and function. The network is lossless except in short local
  pockets caused by capacity probing, STP's own or another flow's on the
  path. Globally loss is not random; within a pocket, losses are independent.
  Steady random loss (a constant rate for the whole run) is not a valid model
  and not a design target: on a link that really lost packets all the time the
  correct congestion response is to send nothing. Inside a pocket a symbol of n
  pieces, each lost independently with the current packet loss rate p, is lost
  with probability
  `q = 1 - (1 - p)^n` (`fec_pq::symbol_loss(p, n)`), whatever the spacing of the
  pieces inside the window. The sender sizes repairs from q instead of p. That
  is why p is the short-term estimate, not a long-run average: loss is local,
  so p must describe the pocket the connection is in now, not an average over
  mostly lossless time. p is the adaptive-FEC tracker's short-term mean
  (`LossTracker::mean`, an EWMA with weight 1/8 over samples of at least 1 s and
  500 finalized packets, the value reported as `fec_loss_estimate`). The
  ten-minute windowed estimate is not used for it. n is the piece count of the
  kind-6 symbol size chosen at the current TU (`pq_pieces_per_symbol`); for n = 1, which
  is every TU >= 627 including the IPv6 minimum 1,280, q = p exactly and repair
  sizing is unchanged.

**Sender rules** (`SendQueues::fill_packet_with_dup`):

- A train starts only in an empty datagram, as its only frame: the symbol frame
  is built whole, split with `fec_pq::split_symbol_frame` for the current
  datagram size, and the first piece sent.
- Each following data packet carries the next continuation, before anything
  else (a pending duplication copy, which cannot coexist with a train, comes
  first), with d = its nonce minus its predecessor's. Probes, keepalives and ACKs
  take nonces in between; data never does while a train is in flight.
- If a continuation cannot be sent with d <= 15, or no longer fits the
  datagram after the TU fell, the train is abandoned: its remaining pieces are
  never sent (no stale continuation) and the symbol counts as lost. The next
  data packet carries ordinary frames or a new train.
- A unit keeps its S when the TU changes. Each symbol frame is split for the
  datagram size at the moment its train starts, so after a TU change n follows
  the new size (S = 896 chosen at TU 512 goes as 7 pieces at TU 175); a frame
  that fits again goes whole. A symbol of S <= 1152 that fits neither whole nor
  in 8 pieces, or a larger S that no longer fits, is the TU-shrink case
  (unchanged).
- Loss accounting: the symbol's tags sit on the first piece's sequence number.
  They are finalized when every piece is resolved, lost if any piece was lost or
  never sent; the symbol counts as acknowledged only when every piece is.
- Piece datagrams are never planned for duplication.
- Statistics: `pq_piece_trains` (trains started) and
  `pq_piece_trains_abandoned`.

At TU >= 627 no train is ever formed and the sender is unchanged.

## Fixed-size arbitrary-window ACK

ACK plaintext is **152 bytes**. The encrypted UDP size is therefore
**174 bytes** (6 header + 152 plaintext + 16 tag). No other connected traffic uses that size.

| Offset | Width | Field |
|---|---:|---|
| 0 | 8 | receipt_base |
| 8 | 8 | sample_seq (also positively acknowledged) |
| 16 | 8 | cumulative unique kernel-CE or receiver-overload-marked data-class packet count |
| 24 | 4 | delay_us for sample_seq only |
| 28 | 1 | receipt encoding (1 = bitmap with sampled UDP payload size) |
| 29 | 1 | reserved zero |
| 30 | 2 | sample_udp_payload_bytes (nonzero, for sample_seq only) |
| 32 | 120 | 960 receipt bits, least significant bit first in each byte |

Bit i means positive receipt of `receipt_base + i`. The base is absolute and
may address **any** old or new window; it is not inferred from a highest
packet. `sample_seq` is independently acknowledged even outside the bitmap.
All positive receipts and the sample MUST be in data nonce space and below
the sender's next emitted data nonce; an allocated/sealed but still locally
pending datagram cannot yet be receipted. `receipt_base` itself must be in data
space even if its bitmap is empty; zero-bit positions need not be below the
next emitted nonce. There is no "no sample" sentinel: sample_seq always
positively receipts a packet, even with an empty bitmap. Additions are checked.
Unknown ACK encodings, nonzero reserved bytes,
and a zero sampled size are rejected safely. The sample size is the exact
received UDP payload length, including STP framing and any AEAD tag but excluding
UDP/IP headers; it is not decrypted plaintext size or a largest-ever counter.
The receiver retains it with the latest unique admitted sample; duplicates and
old rejected packets cannot replace it. Before admitting receipt, CE or MTU
feedback, this implementation rejects the entire ACK if its sampled size
conflicts with retained exact emitted-size metadata, including protected generic
history or the outstanding upward probe. Missing history remains unknown and
cannot itself reject feedback. This field describes only sample_seq, never all
bitmap receipts, and size alone is not positive receipt or loss evidence. A highest receipt,
when needed internally, is derived from set bits and the sample; it is not a
separate wire field.

Zero bits, omitted windows, and reordered ACK bases never declare losses.
Multiple ACKs can cover an arbitrarily deep sequence window; finite local
history may safely erase older receipts. This implementation queues affected
960-position pages and transmits each three times in round-robin order,
refreshing a page on new receipts, and schedules residual feedback even when
new traffic stops. A page with receipts that no ACK has carried yet is due at
once: after an ACK, if any queued page is fresh, the next ACK goes immediately
rather than after the ACK delay. Without this, while an old page still repeats
the newest page is reported only every other ACK, so its packets wait two ACK
delays (20 ms when ACKs are timer-driven, as at TU 175 below about 5000
packets/s); that exceeds a loss timeout of about SRTT + 1 ms when SRTT is the
10 ms ACK delay, and the resulting spurious losses cut the sending rate. Pages outside retained history are discarded. The timing
sample remains the latest unique admitted packet; duplicates do not change
its origin. ACK losses do not erase the underlying receipt history.

Delay uses microseconds, saturates at u32::MAX, and applies only to the timing
sample, not every bitmap receipt. It measures from that sample's receive time
to generation of this ACK snapshot. The declared 10000 us is the maximum
**scheduled** ACK delay, not a clamp on delay_us or a real-time execution
guarantee: a caller that does not drive Pump, local socket refusal or retained
feedback pages can make the actual sample age larger. CE is a monotone u64
cumulative count of
unique admitted data/probe/keepalive packets marked by kernel CE or receiver
application-ring overload (coalesced per packet); old/repeated counts do not move
the sender's remembered count backwards. Exhaustion requires a fresh
handshake; it must never wrap. Counts decreasing or greater than the sender's
total sent data-class packets MUST NOT change its remembered CE baseline.
A lower delayed count is harmless and does not invalidate its other positive
receipts. CE feedback is idempotent under ACK loss, duplication and reordering.
An authenticated receiver is still trusted to report CE honestly: plausibility
is not proof that any particular packet really experienced congestion.

**ACK timing** (local receiver policy). This implementation schedules an ACK
once n admitted data packets are unacknowledged, or once the oldest of them
is t old, whichever comes first. The first packet of a connection, CE marks
and sequence gaps have their own earlier deadlines. n is at least 8 and at
most 64; it grows with the packet rate and stays large enough that ACK bytes
are at most about 2% of data bytes. t is RTT/8, clamped to [1 ms, 10 ms], and
at least the time n packets take to arrive, but never above 10 ms.

Implementation note on the receive time (advice, not a wire change): stamp a
packet's receive time when STP reads it from the socket or ring, as the Rust,
Eight and C implementations do. Some platforms provide an earlier timestamp
from a lower layer, such as a window manager or OS queue stamping the packet
when it is enqueued (Serenum boards do this). If such a stamp is used, a
receiver that drains its queue late sees every packet as already older than
t. Each packet's deadline has then already passed, and it sends an ACK on
every service pass: an ACK storm. On a Serenum VF2L board this was 27.9k ACKs
for 37.6k packets of a 48 MB download, about 20% of its CPU, and an
overflowing receive ring (649 packets lost). A receiver that must use such a
stamp counts the delay from the later of the packet's arrival time and the
time it last sent an ACK. The deadline is then `max(arrival, last_ack) + t`
instead of `arrival + t`. An unbacklogged receiver behaves exactly as before.
A backlogged one again batches n packets or waits t. Brevis made this change
(lingua_brevis 8a041df69): on that board the download went from 8.2 to
12.7 MB/s, with 3508 ACKs for 36228 packets and 3 packets lost. The delay_us
field still measures from the sample's real receive time.

## Key epochs and operational rotation

Epochs are directional u32 counters `0 .. 4294967295`, starting at zero.
The last epoch remains usable, but a required update beyond it closes instead
of wrapping. Epoch zero's keys are
the handshake's split transport keys (Noise IK, or pqIK3's
`HKDF(ck, empty, 2)`) after **one Noise REKEY** per direction
for post-handshake key separation. Epoch n+1 is one additional
Noise REKEY of epoch n's directional key. REKEY is the ChaChaPoly REKEY of the
Noise specification (`ENCRYPT(k, 2^64 - 1, empty, 32 zero bytes)`, first 32
bytes) for both selectors; it does not use the handshake hash, so pqIK3 epochs
and the 600-second rotation below are identical to Noise IK's. ACK and data share the directional
key but have distinct, persistent nonce spaces.

Before encryption, attempt an update **600 seconds after the first encryption
under the current directional key**. This elapsed age is the **sole automatic
rotation trigger**; there are no packet-count or byte-volume rotation triggers
and no raw-key packet/byte budget close. Epoch zero starts confirmed; an
unconfirmed update defers further age-based rotation. Idle time before a key's
first encryption does not age it, and retries of immutable ciphertext do not
restart its age. ACKs and data use the same directional key/age.

Safety assumptions: the actual AEAD is IETF ChaCha20-Poly1305 as used by Noise
ChaChaPoly, with the full unique 64-bit Noise nonce in its 96-bit nonce field.
[RFC 8439 sections 2.8 and 4](https://www.rfc-editor.org/rfc/rfc8439#section-4)
requires nonce uniqueness and limits each invocation to fewer than 2^32 64-byte
blocks; STP's 65535-byte ciphertext record cap is far below this per-invocation
limit. The absence of volume guards is **not** a proof of arbitrarily safe aggregate
key usage. [RFC 9001 section 6.6](https://www.rfc-editor.org/rfc/rfc9001#section-6.6)
documents a ChaCha20-Poly1305 confidentiality limit greater than 2^62 packets
and an integrity limit of 2^36 failed verifications. STP enforces neither an
aggregate per-key encryption limit nor a failed-verification limit. Deferred
confirmation can keep one key active beyond 600 seconds; the finite nonce
namespace alone is not a conservative aggregate AEAD security budget. Deployment
must bound traffic and active-forger exposure to its threat model. A compact
opposite-phase packet can cost two failed verifications. Global verification
throttling/attempt accounting is unimplemented; invalid attempts are silent and
do not trigger rekey or close. STP claims no formal multi-user proof,
unlimited-forgery integrity, or 1 Tbit/s validation.

### Confirmed, loss-tolerant key updates

Epoch zero starts confirmed. After rotating to epoch e+1, the sender MUST NOT
rotate again until an authenticated, plausible positive ACK receipts a
data-class nonce actually emitted in e+1. Because nonces never reset and
outgoing epochs never decrease, remembering the first data nonce sealed in
the current epoch and comparing a validated highest positive receipt suffices;
a receipt for an allocated-but-not-yet-accepted pending send is not plausible.
This also works for updates first used by an ACK: the next periodic keepalive
(or ordinary data/probe) provides a receiptable nonce in the new epoch.
ACK-only and idle directions therefore do not depend on application traffic.

Without confirmation, age alone MUST NOT rotate again or close the
association; continue sending in e+1 until confirmation or actual nonce/epoch
exhaustion (ordinary liveness expiry still applies). Do not send e+2 before
confirmation.
Consequently loss of **all** e+1 packets cannot strand a conforming receiver
at e with an endless stream of undecryptable e+2 packets: the sender continues
e+1, receives confirmation, or closes at actual exhaustion/liveness expiry.
No reliable key-update control flight, ACK-of-ACK, additional wire field or unbounded
catch-up derivation is required. A malicious authenticated receiver can lie
about receipts and harm its own association, as with ordinary ACK feedback.

The sender writes its chosen epoch parity in the authenticated packet header.
Locally blocked data sends retain/retry exact ciphertext at the effective TU;
they do not re-encrypt a different snapshot under its nonce. A refused
time-sensitive ACK burns its nonce before generating a later snapshot.

A receiver holds current, optional previous, and one prederived next incoming
key, and a full internal u32 incoming epoch e. It performs **at most two AEAD
verifications per packet**, never a derivation loop or search across other keys
or counter cycles. The following bounds are maintained independently per space,
using counters without ACK bit 63:

- L: largest authenticated counter across all epochs, initially absent.
- Cmin: smallest authenticated counter in current epoch, initially absent.
- F: largest authenticated counter from epochs older than current, initially absent.
- P: largest authenticated counter from epochs older than previous, initially absent.

Matching phase (`wire_phase == e & 1`) tries **only current**, and only if the
counter is greater than F when F exists. On success update L by max and Cmin by
min. Opposite phase first tries retained **previous**, only before its expiry,
with counter greater than P when P exists and less than Cmin when Cmin exists.
On previous success update L and F by max (not Cmin), without refreshing key
retention. If no previous success, try prederived **next** only when e is below
u32::MAX and the counter is greater than L when L exists. At next-key success,
advance exactly once: discard the older retained key, move current to previous,
next to current, derive one new next key, set P=F, F=L, clear Cmin, increment e,
then record the new packet in L and Cmin. Absent minima impose no upper bound;
absent maxima impose no lower bound. F/P/L preserve per-space cumulative values
through epochs silent in that space, never substituting zero or another space's
counter. A late previous packet raises F too, preventing a later current packet
below that authenticated older-epoch counter. No ordering or failed-tag path
commits these fields. Stateless trials always authenticate the original input
ciphertext; failed previous scratch output is not used as next input.

These monotonic boundaries, full AEAD and confirmation gating resolve the
previous/next parity collision without interpreting an unauthenticated phase
flip as an update. Matching phase cannot open an epoch two ahead or two behind.
Only successfully authenticated and order-eligible next packets promote; replay
history stays unchanged until the ordinary replay-admission step. At u32::MAX
previous remains eligible but next is disabled. The responder's first connected
packet uses the same initial reconstruction; its transition and repeated ordinary
open retain epoch-order metadata and cannot ratchet twice.

The previous epoch is accepted for at most ten seconds after advancement, and
only within replay support for ordinary admission. This implementation accepts
the exact expiry timestamp and erases at the first later timer/open. Stored keys
are overwritten and dropped on expiry (including idle send timers), or earlier
on another advance. This is logical retirement plus best-effort overwrite of
live stored keys, not compiler-resistant erasure of all process-memory copies.
Packets older than one epoch are safely discarded even within ten seconds;
this bounded retention does not retain arbitrary high-rate old epochs.
Replay state never resets at rekey. Deterministic Noise REKEY protects
past erased epoch keys against compromise of a later key; it does **not**
provide post-compromise recovery or hide future keys from a transport-key
compromise. A fresh authenticated handshake is needed for fresh DH entropy.

Before nonce, u32 epoch or u64 identity exhaustion, implementations MUST
stop sealing and close or arrange a fresh handshake, never wrap or abort the
process. This implementation closes cleanly and reports the association gone;
the caller may request reconnection. It conservatively reserves the last
data nonce rather than trying to allocate beyond it. No old decoder completion
may deliver into a replacement connection with the same endpoint lookup key.
Invalid tags elicit neither ACKs nor frame allocation.

## Minimum TU and byte costs

The minimum TU is **175 bytes**: one byte more than the 174-byte encrypted ACK
datagram (`6 + 152 + 16`), because packet class is told by size. It is the
initial TU of every new Noise IK connection, the floor recovery lowers to for
both protocols, and the size of the small reachability and outage probes. Its
largest symbol header leaves `175 - 6 - 16 - 37 = 116` bytes, the minimum FEC
symbol. At TU 1204 the sender width is 1145 bytes; a Noise IK sender starts at
TU 175 (width 116). Receiver
source-block and memory admission bounds derive from the 116-byte minimum: a
kind-6 extent is at least 117 bytes and the maximum 2 MiB unit has at most
ceil(2 MiB/116) = 18079 source blocks.

Handshake datagrams are not TU-sized. Noise IK sends one 359-byte ClientHello
and one 62-byte ServerHello per attempt. pqIK3 sends 448-byte datagrams: per
copy, 30 for ClientHello (13440 bytes) and 26 for ServerHello (11648 bytes),
three copies each per flight; KeyFetch is one 448-byte request and three copies
of 8 response datagrams (10752 bytes). Its first client message is an ordinary
448-byte packet at the pqIK3 initial TU below.

TU is directional and measured in **UDP payload bytes**, excluding UDP/IP
headers. A Noise IK sender starts at 175; there is no explicit MTU frame or
negotiated common TU.

**pqIK3 initial TU 448.** A pqIK3 sender starts at **448**, the size of every
pqIK3 handshake datagram, because each side becomes Connected only after its
own sending direction has carried 448-byte datagrams of this handshake:

- The initiator becomes Connected on a complete ServerHello. The responder
  sends ServerHello only for a complete ClientHello (30 × 448 bytes, C → S),
  so C → S carries 448. The initiator's first packet is 448 bytes.
- The responder becomes Connected on the initiator's first AEAD-valid packet,
  which needs the complete ServerHello (26 × 448 bytes, S → C), so S → C
  carries 448. Until then the responder sends no connected packets.

This holds for a fresh connection, a parallel replacement and a self-migration
alike: each is a complete pqIK3 handshake on the path it then uses. A local
outgoing ceiling below 448 would bound it (the shipped ceiling is 9216).
Nothing else changes: MIN_TU stays 175 for both protocols; the small
reachability and outage probes are 175 bytes and alternate with the current
TU; a failed probe leaves the current TU; recovery lowers to 175 and coarse
search climbs from there; the 174-byte ACK and size-based packet class are
unchanged. The startup trial below applies from 448 as from 175. At TU 448 a
576-byte pqIK3 symbol travels as 2 pieces (5 at TU 175). All data receivers MUST accept valid STP packets independently of
their own send TU. Receivers MUST accept non-ACK plaintext of 153 bytes
(`175 - 22`) or more. Peers that implement the older 512-byte minimum (490-byte
plaintext, 445-byte symbol) drop smaller packets, so both ends must implement
this revision.

**Application data is always padded to its queue TU.** Every send queue has
a **queue TU**, at most the sender's current effective TU. Every datagram that
contains real message data MUST be exactly the queue TU of the queue its frames
come from, in UDP payload bytes: the plaintext is filled with `ff` padding up
to `queue TU - 22` bytes. This covers every frame kind 1 to 6 and every way
such a frame is sent: whole messages, packed wholes, plain fragments including
the final partial fragment of a message, FEC source and repair symbols
(including PQ symbol pieces and rescue repairs) and whole-duplicate copies. A
sender MUST NOT trim such a datagram to its framed length, to the 175-byte
minimum or to any other size that depends on the messages in it. What the
application sends must not be readable from datagram sizes. A receiver cannot
verify this, because it does not know the sender's TUs; it is a sender
obligation. Receivers MUST accept application data of any valid size up to
their receive maximum, whatever size they last saw from that sender.

**Queue TU (sender policy, IK and PQ).** A queue *holds* its queue TU while
one of its admitted FEC units still has unsent equations: unsent systematic
or planned repair symbols, a suspended unit, or a retained unit with repair
due. The queue TU then changes only as follows:

- **Raise.** When the effective TU is above the queue TU and the queue does
  not hold it (it is idle, between units, or sending plain or whole frames),
  the queue TU becomes the effective TU at once, before its next frame is
  chosen; so a new unit is always admitted at the queue TU current at its
  admission. A queue that holds keeps its queue TU until its units end, then
  switches. A unit therefore keeps one datagram size from admission to its
  last equation, and the queue's next unit is admitted at the new TU. The
  queue TU never falls on its own.
- **Decrease.** When the effective TU falls below a queue TU, that queue TU
  falls to the effective TU at once, for every queue. Units admitted wider
  than the new TU are handled as specified for a TU shrink (PQ symbol pieces,
  or a restart of the unit at the smaller TU; "TU-shrink replanning").
- **Packed datagrams.** A datagram takes the queue TU of the queue of its
  first frame; frames of other queues MAY be packed into it only if their
  queue TU is equal to it. A queue whose queue TU changes in the middle of a
  datagram contributes no further frames to that datagram.
- **Copies.** A whole-duplicate copy is padded to its original's size (the
  original's queue TU), not to a TU that grew between them. An
  outage-recovery probe that carries a pending copy is a probe: it is the
  current effective TU, and the copy's frames are padded up to that.

**Privacy (accepted leak).** While a raise is in progress, queues that hold
send smaller datagrams than queues that have switched, so datagram sizes can
tell such queues apart, and a queue's last datagram of the old size roughly
reveals when its unit ended. This is accepted: TU raises are rare (mostly
during startup), and the leak is limited to the units in flight at that
moment. Apart from that, sizes still never depend on message lengths: a queue
TU is always a TU the path selected, and a switch is driven by a path change.

**Interoperation.** The queue TU is a sender-only rule. Earlier senders pad
every datagram to the effective TU, which is the case where every queue TU
equals it. Receivers are unaffected: frames carry their own lengths and
symbol widths, and the receive rules above already require any valid size
from one sender in any mix, independent of the receiver's own TU.

Packets without application data are not covered and keep the size selected
for them: ACKs (fixed 174 bytes),
handshake packets (fixed), and the all-`ff` keepalives (current TU),
reachability probes (175 or current TU), outage probes (175 or current TU) and
upward PMTU probes (the probed size). A size test must not become a different
size. Actual UDP lengths are recorded in send history, ACK size validation,
byte statistics and loss/recovery accounting; for application data that
length is the queue TU at the time of sending. Pacing charges an
application-data datagram its actual size, so a datagram below the current TU
costs less than a full slot. Local upward
discovery searches up to 9216 bytes using best-effort (BE) all-`ff` padding probes. Only an exact new
positive receipt of the recorded probe, at most `B + 1 s` old (B defined below),
can promote TU. Its full accepted timestamp is paired with its recorded nonce.
The probe's own delayed ACK cannot expand B to justify its freshness. With no
live failed-size bound, search chooses the first rung above the confirmed TU
from **1452, 1472, 2048, 4096, 8192, 9216**, identically for both IP families.
A failed candidate above current TU establishes a temporary exclusive upper
bound (the smaller of it and any live bound), expiring 30 seconds after that
failure. While the gap exceeds eight bytes, search tries the integer midpoint
between confirmed TU and the bound, with a **500 ms send-attempt floor**.
Success moves only the confirmed floor; it does not erase a useful upper bound.
Further interior failures renew the 30-second bound. When an outcome first
settles the gap to at most eight bytes, an independent clock schedules a recheck
of the **exact remembered upper**, not a coarse rung. Its delay is
`min(30 s, max(5 s, B) * 2^min(boundary_failures, 3))`, with B snapshotted when
that deadline is armed. Only completed failures of accepted exact-boundary
attempts increment this separate counter: low-RTT waits are initially 5 s, then
10, 20 and 30 s. Intermediate floor gains and interior failures neither restart
an already armed clock nor increment its counter. An expired settled upper stays
a revalidation target, not fresh evidence or a promotion/hold exception. Fresh
authenticated success at that exact upper clears it only upon effective TU
promotion, allowing normal coarse discovery after the send-attempt floor;
a partial path increase is therefore not trapped below the old boundary. With
an unsettled expired bound, coarse search retains
`max(500 ms, min(30 s, failures² * 250 ms))` backoff; it never slows interior
refinement. These are issuance deadlines once locally eligible, not ACK-arrival
guarantees. Both issuance and pump wakeups use the same candidate/deadline plan,
independent of CC/application occupancy. Outside the one-time startup exception
specified below, success never bypasses the last send attempt's 500 ms floor.
Only an **effective** shrink resets the failure count and seeds a bound from
the old effective TU, not from an unrelated upward probe. During the ten-second
post-recovery hold, strictly interior candidates below that live failed-size
bound may issue and promote; candidates at or above it remain excluded. An
obsolete pre-shrink attempt retains its exact size and nonce in send history,
but its later ACK or failure cannot undo the reset search. A valid loss declaration
may narrow the bracket even if its ordinary loss timer exceeds B+1 seconds;
only positive promotion proof is subject to that freshness limit.

**Upward promotion and immutable coded units (sender policy).** An accepted,
fresh exact probe success makes the larger outgoing TU effective at the next
packet-construction boundary. A sender MUST NOT wait for a complete application
message, coded-unit drain, positive receipt of that unit, or retained repair
lifetime merely to apply upward promotion. A coded unit's identity, source
extent, nominal symbol width, K and encoder remain fixed after admission.
Unsent systematic and repair equations of that unit retain that layout; they
are framed and padded in packets of their queue's TU, which stays at the
unit's admission TU until the queue's units end ("Queue TU"). Only a newly
admitted unit selects a width from the new TU. An upward change MUST NOT re-split
an admitted extent or reclassify an active FEC unit as WHOLE.

**Prepared packets and proof lifetime.** An already-sealed, uncommitted packet
is completed or abandoned under the existing TX ownership rules before changing
effective TU; ciphertext MUST NOT be modified or resealed under a reused nonce.
A pending plaintext intentional copy keeps its original's size ("Queue TU")
and uses its next fresh nonce, as already specified; only an outage probe
carrying it grows it to the current TU. A sender that defers effective
promotion retains the exact proof identity and its original send time, with
the freshness deadline derived without admitting that proof's own delayed ACK
into its justification. At effective promotion it revalidates the deadline and
current recovery/hold eligibility using the actual owner/commit clock, not a
queued ACK's earlier receipt timestamp; receipt time remains the RTT input.
Expired, canceled or invalidated proof is
discarded, never applied because a queue eventually drained. The effective-TU
conversion preserves byte credit/debt and delay-controller state; newly
constructed packets are checked against the new actual byte charge. Rust
commits accepted upward proof immediately; it has no deferred upward proof.
These are sender-policy rules; the wire encoding and receiver extent rules
are unchanged.

Default-on local size-recovery policy:

- Alternate generic **175-byte and current-TU BE** all-padding data-space probes
  outside outage when locally able. Active connections retain **250 ms** slots
  (four probes per second total). With no application send or receive, committed
  idle generic probes schedule the next delay as **250 ms, 500 ms, 1 s, 2 s,
  4 s, 5 s**, then **5 s** indefinitely, retaining the size alternation. At TU
  175 every slot sends a small probe. Each committed attempt, including a
  tolerated local UDP drop, advances the ladder; a pre-send refusal does not.
  Application-message admission, application original/repair/duplicate send
  commits, or authenticated, replay-admitted recognized application frames
  (kinds 1..6, before caller consumption) reset the ladder to 250 ms and shorten
  the deadline to at most the last generic commit + 250 ms. They do not force
  an additional immediate send. ACKs, padding/probes, keepalives and unknown
  controls do not reset it. Queued/unsent data, retained repair or codec work,
  outstanding application flight, unresolved startup geometry, deferred TU
  changes and upward probes in flight keep the ordinary active cadence. Generic
  flight alone and retained receive assemblies do not prevent idle backoff.
  A generic probe loss finalized by the existing native loss rules also resets
  the ladder/deadline to 250 ms, withdrawing backoff on failed path health;
  successful probe receipts do not reset the idle ladder. The ACK-hole early
  congestion signal affects CC only; this reset waits for finalized loss.
  No separate health
  timeout or recovery latch is introduced. At the cap a changed path may wait
  up to 5 s for its next generic attempt, before the existing evidence windows
  can classify it.
  During outage, use only the unchanged shared outage cadence specified above,
  retaining the size alternation and mandatory maximum 4 s inter-probe deadline.
  Startup/upward discovery, RTT/stall evidence windows and the separate strict
  >5 s keepalive gate are unchanged; due generic probes run before keepalives.
  Only an intentional whole-packet copy takes priority; send-ring capacity still
  applies. Pump wake deadlines include the generic probe and the upward hold.
  No thread is created. Unchanged outage thresholds and evidence rules do NOT
  mean identical observed behavior: reduced idle traffic can increase native
  outage frequency even on healthy long-RTT paths, and delay recovery after a
  TU blackhole. In a two-native-Pump loopback test with a 4 s RTT, 60 s healthy
  warmup and a one-direction >512-byte blackhole, downshift occurred 12.8 s after
  the first lost full-size packet with fixed 250 ms probing versus 17.1 s with
  idle backoff (a fixed-probe repeat took 12.4 s). In 60 s healthy controls,
  per-peer outage counts were (0, 1) fixed versus (5, 5) backed off at 2 s RTT,
  and (1, 1) versus (4, 4) at 4 s RTT; the initial fixed-probe 4 s run gave (3, 2).
  These measurements depend on ACK batching, RTT variance, phase and scheduling;
  they are not bounds. A raw immediate-ACK-generating peer with delayed ACK
  delivery does not reproduce the native peer's RTT variance/evidence windows
  and is only a component/wire diagnostic, not equivalent liveness coverage.
- Feed only native authenticated, exact first-positive receipts into a bounded
  4096-entry nonce/size/send-time allocation: 3840 nonce-indexed metadata entries
  and a protected chronological 256-generic-probe ledger (64 seconds at four
  probes/s). Ordinary-send churn cannot erase recent generic evidence. Exact
  first-positive generic receipts train a separate raw RTT EWMA from their full
  send-attempt times, before freshness/classification; ordinary and upward
  probes do not train it. First sample initializes SRTT=raw and variance=raw/2;
  subsequent samples use 1/8 SRTT and 1/4 absolute-error variance updates.
  Define `B = min(30 s, max(1 s, SRTT + 4*variance, 2*SRTT + ACK_delay_cap))`.
  Samples older than the absolute 31-second supported freshness ceiling are
  marked received but cannot train the estimate or prove recovery. With unknown
  RTT or a stable 20 ms path, B is one second.
  A fresh exact small receipt can lower the effective TU to 175 only after at
  least **B without fresh larger ordinary or exact-current-TU generic progress**,
  with **at least two unconfirmed exact-current-TU generic probes aged B to B+2 s**
  and **at least two positive generic 175-byte receipts whose sends are at most
  B+1 s old**. All counted sends must follow the last such larger progress.
  Upward-probe failures and old ordinary losses supply no failure evidence;
  old-TU failures cannot classify a newly promoted TU. Fresh larger progress
  anywhere in the same ACK vetoes the decision regardless of receipt order.
  The complete predicate is rechecked after the whole ACK using its final RTT
  budget: a later sample cannot leave earlier, now-immature failure proof valid.
  A native first-positive receipt with overwritten metadata can only veto,
  never establish evidence. ACK-highest, aggregate counts and duplicate
  receipts supply no proof. Normal larger receipts take constant-time lookup;
  unknown metadata uses binary search of the rotated chronological generic ring,
  not a linear 256-entry scan. Only eligible fresh small proofs scan that ledger.
  A downshift clears both history rings, their cursor and valid count, while
  retaining the independently learned raw RTT estimate.
- Hold discovery/promotion at or above the failed TU for ten seconds after a
  decision; strictly interior bracket refinement is allowed as above. Planned
  duplication copies retain their exact plaintext and use a fresh nonce;
  effective shrink waits for their attempt, not local acceptance. Restart a
  still-active FEC unit from its full shared source under a fresh unit ID if its symbol no longer fits;
  preserve segmented root/offset, and never reopen a sealed root or mutate an
  existing unit's layout. Already-forgotten messages are not made reliable.
- Startup trial and initial unit assessment (local sender policy; nothing
  here is transmitted). A new connection starts at TU 175 (pqIK3: 448, see
  "Minimum TU and byte costs"). From any initial TU below 1204 its first generic
  larger-size trial is 1204, issued at the ordinary first-issuance deadline with
  no extra delay (startup state Candidate, then Issued when that attempt is
  issued). One lost datagram is weak evidence of a path limit, so the first
  1204 trial gets **one prompt retry**: when that first attempt's outcome is a
  declared loss (the ordinary native loss declaration of an upward probe, the
  same failure deadline as any upward probe), the loss establishes **no**
  failed-size bound and does not count as an upward failure; the state becomes
  Retry and an attempt of the same size (1204, bounded by any local outgoing
  ceiling) is due at once. Like the prompt 1452 attempt, it bypasses only the
  500 ms send-attempt floor (hold, failed-size bounds and every other
  eligibility rule still apply); issuing it makes the state RetryIssued. Its
  outcome is handled exactly as the first attempt's would have been, except
  that it has no retry of its own: its loss is an ordinary upward failure
  (failed-size bound, failure count). Only the first 1204 attempt is retried;
  a positive but unpromotable receipt (stale proof, outage) is not a loss and
  gets no retry, and no other attempt (the 1452 trial, later discovery) does.
  Only a fresh, accepted success of an exact 1204 attempt (first or retry) that
  is promoted allows **one** prompt 1452 attempt once 1204 is effective; it
  bypasses only the 500 ms send-attempt floor (hold, failed-size bounds and
  every other eligibility rule still apply). Afterwards, and in every other
  case, ordinary coarse search applies. The initial *assessment* is
  **unresolved** while the state is Candidate, Issued, Retry or RetryIssued.
  It settles once, when the 1204 trial (its retry, if the first was lost)
  reaches an outcome and any promotion it caused is effective; a failed retry,
  a cancellation, outage entry, or an effective shrink also ends it,
  including while the retry is pending or in flight (no retry is issued after
  that; a pending retry is simply dropped). Nothing re-arms the assessment for
  the connection. Against a real black hole the retry costs one extra
  loss-declaration interval of an upward probe (its ordinary loss timeout,
  which early in a connection can be several round trips) before the
  failed-size bound and interior refinement begin, and before the geometry
  guard ends.
- **One-shot startup geometry guard.** Separately from that first-trial
  assessment, a new connection starts with an active geometry guard. While it
  is active, each newly admitted unit uses `C = min(C0, 8 × W)`, with C0 and W
  defined under segmented unit selection below. No existing unit is changed.
  A lost first 1204 attempt whose retry is pending or in flight keeps the
  guard. The guard ends once the startup trial fails (the retry is lost or the
  outcome is otherwise not a promotion), is canceled, or becomes
  ineffective through outage/shrink. If the exact 1204 trial (first or retry) is accepted and
  effectively promoted, keep the guard through its one permitted prompt second
  trial, normally 1452 and bounded by any local outgoing ceiling. It ends on
  that second trial's terminal outcome, including any successful effective
  promotion. If the ceiling is already reached or the prompt second trial is
  unavailable under the existing eligibility rules, it ends then; it MUST NOT
  wait for later ordinary discovery. Pending successful promotion keeps the
  guard active only while its proof remains eligible. The guard never re-arms
  after ending. Local ceilings, failed-size bounds, outage/hold rules, and
  ordinary probe issuance/failure deadlines are unchanged.
  The guard neither waits for data nor creates an application-admission timer.
  Data starts immediately at the mandatory initial TU (175; pqIK3 448). pqIK3
  unit selection does not use C at all (its units are 32 MiB), so the
  eight-symbol unit cap acts only on Noise IK. On pqIK3 the same guard instead
  holds a message whose first unit would have K > 8 until the guard ends (PQ
  FEC, "Startup geometry hold"); a message with K <= 8 starts immediately at
  448. A terminal startup
  failure permits normal larger unit admission at the smaller effective TU;
  the eight-symbol cap MUST NOT remain indefinitely merely because the path
  cannot reach 1452.
- During outage, either generic probe class also records an outage probe, so a
  fresh positive receipt of a 175-byte OR current-TU probe MUST be eligible for
  outage resumption. There is no independent current-TU outage probe stream.

This is a conservative classifier, not proof of a path failure. Old unconfirmed
ordinary sends alone cannot trigger idle/drain fallback, but recent repeated
size-selective loss can. Sustained occasional positive progress at the larger
size can delay or prevent downshift even under severe size-selective loss.
A successful size proof does not guarantee future delivery at that size. The
one-second minimum B is an evidence-aging floor, not a fallback deadline:
repeated current-TU attempts must each mature, and the decision still waits for
a fresh small receipt. A change in size-selective delivery can therefore cause
an interval of application loss after a valid promotion; starting at 175 does
not prevent that later failure. Shrink does not retransmit already-forgotten
unreliable messages. History overwrite and local backpressure may further delay
recovery; paths below 175 bytes are unsupported. The
history uses 96 KiB per connected peer on Linux x64, charged in the 608 KiB
connection-bookkeeping reservation separately from the derived receive-data cap.
The 32-entry outage ledger and generic RTT/count state add 416 inline bytes on
Linux x64 within that existing reservation, with no extra history allocation.
The upward bracket and independent boundary clock use another 32 inline bytes
within that reservation, with no additional history allocation.
Adaptive classifier windows do not promise native 5–10-second RTT support: the
ordinary compact send-time history still has an approximately 4.295-second
horizon and the CC RTT mean is capped at 6.5535 seconds. Packet-rate congestion
control and FEC planning follow the sender policy below. These schedules/search
limits are local sender policy, not additional wire fields.

The table excludes IP/UDP headers, padding and coding redundancy; these are
encoding overhead bytes, not a claim about measured wire/app ratio. The
packet overhead includes the AEAD tag. Whole headers are per packed message.

| Item | Bytes |
|---|---:|
| Data packet outer header + tag | 22 |
| Whole message frame | 3 |
| Plain fragment frame | 15 |
| Ordinary/grouped FEC symbol frame | 21 |
| Segmented FEC symbol frame | 37 |
| One ordinary FEC symbol, packet + frame | 43 |
| One segmented FEC symbol, packet + frame | 59 |
| ACK plaintext | 152 |
| ACK encrypted UDP | 174 |

At TU1472, seventeen 80-byte whole messages fit: logical unpadded cost is
`22 + 17*83 = 1433` bytes. The physical datagram is padded to 1472 bytes.
An isolated 1000-byte whole message has 25 bytes logical encoding overhead
(22 packet + 3 frame), while ordinary packets are uniformly TU padded.
Fragmented/coded identities, flags and frame parsing follow the rules above;
the compact field is never used as a message or duplicate identity.

## Security and traffic-analysis boundaries

ClientHello authentication requires Noise IK DH work before return routability
is known. Anyone knowing the responder's public key can generate a valid
hello, and matching-selector garbage still incurs responder DH attempts.
Half-open state is memory-bounded and expires after 15 seconds. Replacement
work/responses have the bounded local gates above; initial handshakes from
sources without matching live associations remain CPU-unlimited. The initial
359-byte request/62-byte response is not large-response reflection; retransmitted
responses before confirmation can exceed the request cumulatively. Stateless
return-routability retry cookies and a universal aggregate pre-confirmation
response budget are **not** part of STP. No anti-spoofing/strict
anti-amplification guarantee is claimed; such an exchange requires a separately
specified compatible mechanism or a distinct selector.

pqIK3 differs: a ServerHello flight (34944 bytes) answers only a complete
30-datagram ClientHello (13440 bytes), and each restart needs another whole
ClientHello copy, so ServerHello amplifies at most 2.6× per forged ClientHello;
the pump-wide ClientHello work limit and the reassembly table limit bound the
total. Its KEM/DH work and KeyFetch responses (24 datagrams per
448-byte request, a 24× reflection) are bounded only by the local rate limits
in "Resource limits (local policy)". KeyFetch reveals whether an address
serves a given `id` to anyone who knows that `id`.

All packets that contain real message data are padded to the same current TU
size (see "Minimum TU and byte costs"). That TU can change, but what the
application is doing must not leak into packet sizes: senders MUST NOT trim
application-data datagrams. Uniform current-TU padding hides application
message sizes, fragment shape and packing boundaries, not all metadata. What
an observer still sees:

- The number, rate and timing of current-TU datagrams, and so roughly the
  volume sent (datagram count times TU), including FEC repair and duplicate
  copies. A message is not rounded up to more than the datagrams it needs.
- The TU value and when it changes. Growth follows PMTU probe receipts and
  shrinkage follows loss recovery; both are path events, but they are visible.
- Packets with no application data, by their size: fixed-size ACKs (their
  cadence exposes receive timing, and their CE mark exposes a full application
  receive queue), fixed-size handshakes, 175-byte reachability probes and
  upward PMTU probe sizes. Generic idle probes back off to 5 s while retaining
  their small/current-TU alternation; the separate outage cadence also retains
  this alternation. A keepalive has the current-TU size of data and is eligible
  after more than 5 s without a data-space send (including probes), so idleness
  is visible as timing.
- DSCP: application data carries the class the application chose for the
  message; ACKs, keepalives and probes use fixed classes.
- The clear low counter reveals counts modulo 2^31, gaps and rate; the phase
  bit reveals update parity/cadence, including the 600-second target. The
  static-key-derived 15-bit sender prefix permits cross-address correlation
  and leaks those key bits. IP/UDP endpoints are observable.

STP does not provide traffic-flow confidentiality,
constant-rate cover traffic, unlinkable connection identifiers or epoch-age
jitter. These residual surfaces are deployment threat-model considerations,
not removed by encrypting/padding message frames.

## Implementation and verification boundaries

Receiver admission and assembly are subject to the memory caps.
An extent that cannot be charged is refused and its receipt withheld. Completed
unit buffers transfer into root assembly together with their memory charges;
assembly does not make a second unit copy. If a contiguous join cannot grow its
destination buffer, its charged parts remain owned for a later retry. Periodic
maintenance retries a root before applying that root's inactivity expiry and
checks the caller's work budget between roots: the first root of each
maintenance entry is prepaid, so a deadline that already passed still advances
one root, and every later root first takes a fresh monotonic clock sample.
Erased incomplete work is never reported complete, and a completed root is never
redelivered. A single root join remains an indivisible work item; no hard
wall-clock latency bound is claimed.

The receive budget counts charged allocations (decoders, unit buffers, root
ledgers and part tables), not process RSS. Each connection's fixed 1024-slot
reassembly ring is allocated outside that dynamic budget; cached per-root part
sums add about 16 KiB to it on 64-bit targets. Extent and part
lookups are binary searches; finding and removing the next contiguous part is
O(1), excluding the copy of its bytes. Inserting a unit in the middle of a
root's ledger or part table shifts a vector. A peer that
sends a large root's units in an adversarial order can therefore force O(n²)
element moves for n <= `floor(total / 117)` extents, within the memory caps. The
sender's per-root unit plan is updated in O(log n) per unit.

FEC job quotas, slot counts, sender retention, congestion/loss estimators,
ACK batching cadence and native socket limits are implementation policies,
not identity widths or implicit wire generations. The selector fixes
current wire interpretation; local resource limits are not peer-advertised. The library
creates no worker threads: the caller drives a Pump; encoder construction and
persistent decoder work run on that caller's thread. Internal "Worker" names
and worker counters denote admitted decoder jobs, not library-owned threads.
Worker-capable connections may admit up to the process-wide ceiling of eight
decoder jobs, subject to full per-job byte leases and the connection/process
receive-memory caps; inline-only connections admit no worker jobs. The
configured worst-case worker dimension sizes the connection byte cap, not its
runtime job count. Job generations prevent stale
completions from reaching a different decoder or replacement association.

Between passes a Pump blocks in one readiness wait (local policy): Linux and
the Cosmopolitan build use `ppoll` on the socket and an eventfd/socketpair,
macOS a kqueue with the socket (`EVFILT_READ`, re-added every wait since the
socket can be replaced) and an `EVFILT_USER` event. The wait ends when a
datagram (DATA or ACK) is readable, the application or a decoder job notifies,
or the earliest deadline passes. With active transfer work the deadline is the
earliest of the connections' timers, each pacing-limited sender's next batch
(see the DATA pacing bullet under "RTT-seeded network-byte startup"; never sooner than 250 us,
above the VM timer-stall threshold) and, for any other active connection
(flight-limited, ACK feedback pending), a 500-us retry poll. Platforms without a
readiness wait here (Windows, other Unix) poll at most every 150 us.

### Sender policy (frozen)

Nothing in this section is transmitted except the duplication flags above;
it is sender policy. Peers need not agree on it. Rates are in packets per
second (pps); internally micro-packets/s. "RTT" below is the smoothed CC RTT
unless stated. A *delay-corrected RTT sample* is raw ACK RTT minus the
peer-reported ACK delay, floored at 0.1 ms. The *connection min RTT* is the
minimum of all such samples. The sender implements only this policy; it has
no runtime overrides.

#### Congestion control

Startup and pacing are the single RTT-seeded network-byte policy below; there is
no startup mode, opt-in or opt-out. It is local sending policy, not wire format,
crypto, FEC planning or the normal post-congestion curve. That rate-based curve
uses the frozen parameters (`ship::CC`):

| Parameter | Value | Parameter | Value |
|---|---:|---|---:|
| beta | 0.8 | recovery_rtts | 9 |
| rate_rp | 0.92 | rate_pg | 1.02 |
| rate_gs | 2.0 | time_pg | 6.0 |
| time_gs | 10.0 | loss_threshold | 2 |
| loss_timeout_rtts | 2.0 | event_guard_rtts | 0.5 |
| initial_rate | 100 pps | relative_growth_per_rtt | 0.015 |
| max_growth | 1000 pps/s | | |

After a congestion event at anchor rate A (the *discovered* rate), with
k = recovery_rtts × T(RTT): phase R recovers quadratically from beta·A to
rate_rp·A over k; phase P rises linearly to rate_pg·A by time_pg·k; phase G
rises quadratically to rate_gs·A by time_gs·k; phase S then ramps steeply.
Every phase adds g·t and is capped by the absolute envelope
beta·A + (g + max_growth)·t and the relative envelope
beta·A·exp(relative_growth_per_rtt·t/T(RTT)) + g·t. The curve's time unit
T(RTT) is the smoothed RTT up to 100 ms and grows ever more slowly above it,
piecewise linear through 200 → 150, 300 → 180, 400 → 210 and 600 → 240 ms, then
at 15% of the slope: a long RTT is mostly a queue another flow keeps full, and
timing the curve by it would leave the sender cut for minutes between that
flow's losses. Every use of the curve (rate, re-anchoring on an RTT change, loss
and CE events, loss undo) uses T. The *regrowth slope* g is a
share of the anchor set by the class of the last accepted congestion event
(frozen parameters, `regrowth`); there is no fixed minimum growth:

| Class of the last event | g |
|---|---|
| loss, and before the first event | min(0.07 × A, 2000 pps) per second |
| CE | min(0.07 × A, 2000 pps) per second + 200 pps/s |

A loss event is a queue overflowing and CE marks ask for less, from a queue
or from a receiver marking for application backpressure: regrowing fast into
either repeats the event. Loss events are not told apart by how many packets
were lost around them: a slow approach to a full queue loses as few as a
lossy link does. The absolute 200 pps/s after CE lets a sender that marks
hold far below the path rate recover; where an AQM marks on a slow link its
overshoot is marked, not dropped. The class lasts until the next accepted
loss or CE event; startup exit, outages and regime changes leave it.

Loss and CE are the only congestion events. Queueing delay never cuts the
rate curve; the delay response below bounds the flight, ends startup and
selects the regime (frozen parameters, `delay_response`):

- **Recent minimum RTT M.** The lowest delay-corrected RTT sample since a
  drain probe last moved it; unlike the connection minimum it can rise. A
  sample at or below M replaces it; a sample within 1 ms of M keeps it fresh.
  While startup is active, once no sample has kept M fresh for 8 s the next
  sample above M replaces it: an M measured by the handshake, before a queue
  filled or the path changed, must not end startup at its first samples.
  Before the first sample there is no M and no delay response.
- **RTT floor F.** The lowest delay-corrected RTT sample of the current and
  the previous 300 s window; within a window only a lower sample moves it.
  Unlike M, no probe raises F, so a queue another flow already kept full when
  M was learned or raised still stands above F.
- **Delay bound B = 1.5 × M + 25 ms.** In the SOLO regime the packets allowed
  in flight are `rate × (min(RTT, B) + ack pace)`, RTT being the smoothed RTT.
  A queue of the sender's own therefore cannot hold the RTT far above B.
  Without M, and in COMPETE, the allowance is `rate × (RTT + ack pace)` at the
  startup flight price below.
- **Drain probe.** The flight is held to 4 packets until it has drained to
  that, at most 2 RTT + 300 ms. The probe then takes p, the minimum of up to
  3 samples of packets sent after the drain, and ends at the third or after
  1.5 × min(RTT, 2.5 s) + 100 ms; without any such sample it has no verdict.
  With B from the M the probe started with and B_F = 1.5 × min(F, M) + 25 ms,
  the verdict is EMPTY if p ≤ B, OCCUPIED if p > 2 × (B_F + min(ack pace, B_F)),
  otherwise undecided. No probe
  starts during an outage, and an outage ends one without a verdict.
- **SOLO probes** when the probe interval has passed since a sample last
  kept M fresh and since the last probe ended, 1 s after a first OCCUPIED
  verdict, and early when, after startup and with ACKs flowing, the smoothed
  RTT has stayed above 3 × (B_F + min(ack pace, B_F)) for max(2 s, 4 RTT) while
  data waited on the flight allowance for at least half of that time. The
  interval is 8 s after a probe with p below 60% of the smoothed RTT before
  it, otherwise it doubles, up to 24 s. EMPTY sets M = p: this is how M rises
  with the path. An undecided probe with p at least 85% of the smoothed RTT
  before it drained no queue of the sender's own, so the path delay itself
  rose: M = p and the interval returns to 8 s. Any other verdict leaves M.
- **Regimes.** A connection starts in SOLO. Two or more OCCUPIED verdicts in
  a row, the last at least 1 s after the first, mean a competitor holds the
  queue, where yielding to delay would starve this flow: the sender enters
  COMPETE. Two or more EMPTY verdicts in a row, the last at least 1 s after
  the first, return it to SOLO. Any other probe outcome starts the count
  over. A confirmation probe starting more than 4 s after the first
  verdict starts a new pair instead: an idle gap must not join unrelated
  bursts. An outage keeps the regime and discards the count.
- **COMPETE** drops the delay bound. The rate is the RFC 9438 Cubic window
  (C = 0.4, beta = 0.7, Reno-friendly slope 0.53 packets per RTT) divided by
  the smoothed RTT, at least 100 pps, still under `max_pps` and the
  delivery-backed ceilings. On entry, and after an outage, the window is
  rate × RTT with K = 0. An accepted loss or CE event sets Wmax to
  rate × RTT and restarts the window at beta × Wmax; application-limited time
  does not advance it. COMPETE probes 8 s after entry and then at an interval
  that each probe without an EMPTY verdict doubles, up to 24 s. An earlier
  check is allowed after a 2 s cooldown from the last probe if the sender
  is busy, ACKs are flowing after startup, and smoothed RTT stays at or
  below B_F for max(250 ms, 3 RTT) under those conditions. Do not advance
  a pending confirmation. A probe
  moves M only down, to a lower p. Startup still active at entry ends as
  below. On the return to SOLO the rate curve resumes as if cut to the
  current rate (anchor = rate / 0.8), and the probe interval is 8 s.
- **Startup exit.** Startup also ends, without a congestion event, once the
  smoothed RTT has stayed above B for max(B, 100 ms) while the sender was
  **backlogged** (not application-limited: data waiting to be sent), with no
  probe running and no outage, **and** the last closed fresh delivery window
  was backlogged. A send pass that finds the sender application-limited
  restarts the max(B, 100 ms) timer. A delivery window is backlogged when no
  part of it was application-limited, not data-active, or in an outage (the
  same marking as the PQ risk ratchet's limited windows); the flag is set or
  cleared each time a fresh window closes and is cleared when delivery
  evidence restarts (startup seed, startup end). Without a backlogged window
  the exit waits: an RTT seen by an idle or application-limited sender
  measures someone else's queue (the reverse direction's, on an echo), and
  its delivery evidence measures what the application offered, not the path.
  The anchor is 1.25 × the measured delivery rate (the delivery-backed
  ceiling divided by its allowance of 4), at most the startup rate reached;
  delivery evidence restarts from that anchor. Any startup exit without a
  congestion event (this one, or COMPETE entry) with no backlogged window
  anchors at the startup rate reached: an exit MUST NOT anchor on
  non-backlogged evidence.
- **Repair.** After startup, while a SOLO send pass found the smoothed RTT
  above B within the last 1 s + 2 RTT and the last accepted loss event is at
  least 32 RTT old, the bound and not the rate is what holds the sender: the
  risk policy is given rate 0, so the `cc` term of raw risk is 0 and the
  end-of-message tail has kt = 0.

Protocol-stat snapshots report `cc_min_rtt_ns` (M, zero before the first
sample), `cc_compete`, `cc_drain_probes` and `cc_regime_switches`.

Congestion events (all respect a guard: evidence must have been *sent* more
than event_guard_rtts × RTT after the previous accepted event):

- **Loss**: loss_threshold (2) eligible packet losses inside one 1-RTT
  counting window.
- **ECN CE** feedback.

On a loss or ECN event the next recovery starts at beta = 0.8.

**Spurious loss events** (frozen parameter, `loss_undo`). A delay spike or
reordering can hold packets back for longer than the loss detectors wait:
they are judged lost and acknowledged afterwards. A loss event whose packets
all turn out so is undone. From the first loss counted towards the event on,
every packet the detectors have judged, declared lost by the loss timeout or
found as an ACK hole, must have been acknowledged; packets still in flight
and not yet judged do not hold the undo back. The undo restores the anchor,
the event class, the evidence guard and, in COMPETE, the Cubic window from
before the event. The curve resumes at the age it had at the event, entered
on the curve of the current RTT as for an RTT change, so the time spent cut
earns no growth. Because the guard is restored, losses of the same burst
that prove real after the undo count towards a new event. Only the most
recent loss event can be undone, and only within 4 RTT (the RTT at the
event) of it: a later accepted loss or CE event, an outage, a regime or TU
change, or any other restart of the rate state ends it. The loss event that
ends startup is not undone. `cc_loss_events_undone` counts the undos.

**Loss anchor cap** (frozen parameters, `ack_capacity`). The send rate can
stand above what the path delivers for as long as a queue takes to fill, so
the anchor of an accepted loss event is at most the sender's *acknowledged
capacity*. Newly acknowledged data packets are counted in buckets whose
clock runs only while the sender is data-active (it has DATA waiting or in
flight). Time in which it is not data-active belongs to no bucket: the open
bucket's clock stops when the sender stops being data-active and resumes when
it next is. A bucket closes at the first ACK by which it has run at least 1 s
of data-active time, with the rate of its packets over that data-active time.
The capacity is the highest rate of the last 8 closed buckets, in packets of
the current TU; before the first bucket closes there is none. A recent
window measures the same acknowledgements over the same data-active time:
it opens at an ACK, counts the packets of the ACKs after it, and closes at
the first ACK by which it has run at least one feedback interval (smoothed
RTT + the maximum ACK delay), with the rate of its packets over that span;
the next opens there. When the sender becomes data-active again after not
being so, the open window is dropped and the next opens at the next ACK.
The cap is the higher of the capacity and the highest rate of the last 4
closed windows that closed within 6 of their own lengths of data-active
time before the event; with neither there is no cap. Several windows keep a
burst of losses in the newest one from understating the delivered rate.
The buckets alone would cap a sender that closed a bucket while
application-limited and then ramped up within the open one (startup after a
slow warmup) at its warmup rate, a few percent of the path. CE events are
not capped. In COMPETE the event's
rate is that of the Cubic window as above.

#### Pool window (several connections of one pump)

One pump serves many connections over one socket and, usually, one uplink.
Connections that send at the same time must share the uplink queue like one
connection instead of stacking their independent rates. The pump therefore runs
one window over its connections. A connection is *data-active* while it has
application data unsent or a DATA packet neither acknowledged nor declared lost
(keep-alives and probes alone do not count). The pump is *pooled* while at least
two connections are data-active, evaluated once per service pass. With at most
one data-active connection there is no window: no budget, no gate, no rate
floor, and every connection sends exactly as described elsewhere in this
section. ACK-only datagrams are exempt from the pool window: they are never
gated, delayed or thinned by it, and feedback pages repeat as without the window.

Budget. At every service pass the pump computes W − B (bytes). While pooled,
data-class datagrams (DATA, repair, keep-alive, TU and recovery probes) of a
data-active connection may leave only while it is positive, and each one that
leaves subtracts its wire size. ACK-only datagrams are never gated or charged.
A connection takes at most one gated datagram per pass, and each pass serves the
connections starting after the one that took the last gated datagram, so waiting
connections are served round-robin. A pass in which a connection had a gated
datagram ready and the budget refused it counts as a refusal; a refused
connection with data waiting is served again at the next pass.

- B: for each data-active connection i, `max(0, inflight_i − rate_i × base_i)`,
  summed, plus held bytes. inflight_i is its data-class packets neither
  acknowledged nor declared lost times its mean recent wire size (EWMA, 1/8 per
  pass in which it sent), rate_i its delivery rate (EWMA with a 1 s time
  constant, updated in steps of at least 10 ms), base_i its RTT floor. A
  connection that heard no ACK for 10 s does not count. Only the bytes beyond a
  connection's own path pipe count, so W bounds the shared queue.
- W = max(floor, w), floor = `2 × n_active` full packets, capped at
  `max(4 full packets, sum rate_i × 100 ms)`. A full packet is the wire size of
  a 1500-byte TU.
- w starts at 32 full packets. It grows only while the window binds (a refusal
  since the last pass) and bytes were acknowledged pump-wide (`acked`, wire
  size): before the first shared signal by `acked` (slow start); afterwards by
  `acked × full × max(1, (D + q) / 100 ms) / max(w, flight)`, flight being all
  data in flight of the active connections, i.e. about one full packet per
  max(RTT, 100 ms).
- D is the delivery-weighted base RTT of the active connections, q their
  delivery-weighted mean of (SRTT − base RTT) over those with an ACK within
  max(200 ms, SRTT).
- A shared signal cuts `w ← max(4 full packets, 0.7 × w)`, at most once per cut
  gap `max(D + 100 ms, 50 ms)`. Signals: queue, q > 100 ms; loss, at least two
  packets newly declared lost pump-wide in one pass, not during a silence or
  within *near* after its end, and at least 1 % of the packets resolved (lost
  plus acknowledged) pump-wide in the current and the previous cut-gap bucket.
  The share condition keeps background loss at a high packet rate (2 of 2000)
  from walking W down to the floor, while the same 2 losses among 198 cut.
- Entering the pooled state, w ← max(w, B). One second after leaving it, w, slow
  start, held bytes, silence and probe state return to their initial values.

Timers scale with the smallest (r_min) or largest (r_max) SRTT among the active
connections with data in flight: hold `max(100 ms, 1.25 r_min)`, silent
`max(200 ms, 1.5 r_min)`, silence end `max(500 ms, 2 r_min)`, near
`max(1 s, 2 r_max)`, probe `max(1 s, 2 r_min)`.

- Silence: data in flight (or held bytes) and no ACK pump-wide for *silent*. An
  ACK ends it; a silence that lasted at least *silence end* marks its end time.
- Held bytes: bytes declared lost while no ACK arrived pump-wide for *hold* stay
  in B (a stall keeps packets; a loss timeout is no evidence that they left the
  queue). All are released by an ACK after a probe sent later than the hold
  began (the uplink is FIFO), by a positive receipt on any connection after the
  hold began, or after 10 s without an ACK; otherwise, while ACKs flow, by the
  acknowledged bytes plus a decay with time constant `max(D + 100 ms, 1 s)`.
- Probe: with no ACK pump-wide for *probe* and B ≥ W, W becomes B + 2 full
  packets, again after 2× and 4× that interval; the permission stands until it
  is used, an ACK arrives or the next probe.

Rates. While pooled and not silent, every connection's own rate is at least the
pool's delivery E divided by the number of active connections (E: the largest
pool delivery, in wire bytes, of the 500 ms slots in the last 10 s of non-silent
time): the window, not a member's own controller collapsed to its gated share,
is the limit. When the pool dissolves, the remaining data-active connection, if
past startup and not in an outage, continues from E if its own rate is lower.
While a connection is gated, the rate its FEC plan and design risk use is at
most `10_000_000 / n_waiting` micro-packets/s, n_waiting being the connections
with DATA waiting (itself counted). A due MTU recovery probe gives way to the
connection's own waiting DATA once and to other connections' waiting DATA for at
most 250 ms past its due time; an upward TU probe gives way while DATA waits,
for at most 250 ms past its due time. The outgoing total cap, if set, applies
as without the window.

#### Local caller-service limitation (growth pause only)

Each peer records a bounded ordinary-TX obligation only after observing pending
TX/encoder work, open flight and sequence room, no outage and no failed output
attempt. Application-empty, feedback/flight waits, output refusal and pure
pacing waits do not by themselves prove local service limitation. A peer whose
flight was closed at the observation is conservatively unclassified even if an
ACK could have reopened it during the gap.

At the next peer service, before ACK growth and RTT admission, STP previews the
**unchanged** pacer. Eligible time is forfeited when the backlogged pacing
credit cap (one batch plus the 1-ms wake slack, at least four slots) cannot
retain it. A grant that a real
deadline interrupted stays as byte credit and is not by itself evidence. A
network outage retires the pending obligation; outage time is never local. The
obligation is due at the scheduled pacer wake (when a batch of credit accrues;
immediately if credit was left) and must be overdue by more than the 1-ms wake
slack, which also covers the 500-us active-retry poll.
Excluded time is the minimum of demonstrated forfeiture, elapsed time since the
observation and time beyond that tolerance. Healthy batches that catch up fully
are not limited; generic runnable work or budget expiry is insufficient.

Only this excluded portion pauses the single curve. Application and local
pauses overlap as a union, never two slides of the same interval. Startup
shifts its ACK clock by the excluded portion rather than discarding an
entire ACK batch; serviced delivery time still earns growth. Per-obligation
accounting prevents repeated RX observations or snapshots from charging twice.
ACK/RX/lifecycle work and the existing pacing credit/debt/grants remain live.

The congestion evidence guard uses a separate physical event timestamp, set at
connection creation and reset on initial anchoring, RTT seed installation, the
first startup congestion exit, accepted loss/CE events, and outage resumption;
the undo of a spurious loss event puts back the timestamp from before it.
Application-idle pauses, RTT reanchors and local-service curve slides MUST NOT
move it. A pre-pause send can still cause a genuine cut. Its curve-age
reconstruction remains a saturating lower-bound approximation, bounded by
current active age and the existing actual-rate bound, not an exact historical
rate reconstruction or a new history buffer.

Protocol snapshots copy the last owner-assessed local flag/reason bits,
`cc_local_service_episodes`, `cc_local_service_paused_ns` (local excluded wall
nanoseconds, not app+local union duration), and late/work entry counters.
The reason bits are WORK=1 and LATE_CALL=4 (bit 2 is retired). The monotonic
`cc_local_service_observed_ns` timestamps the assessment in nanoseconds; snapshot
reads do not advance it or infer eligibility, and a new obligation alone does
not erase the last assessment. Telemetry is necessarily late if its owner is
not serviced. TX-site lateness is measured to the pump iteration's existing
time sample, so it may under-measure by in-iteration time before the peer is
serviced (never over-excludes). Zero-local equivalence means same-timestamp
numerical equality of the controller; the pump adds assessment clock reads and
stats fields, so pump timing is not claimed bit-identical. The policy estimates neither CPU capacity nor
the required thread utilization, and does not lower an already excessive target.
No throughput cap, synthetic ECN/loss, wire or cryptography change is involved.

#### RTT-seeded network-byte startup

This is the startup of every sending association on every pump, including
replacements/reconnects. It cannot be selected, disabled or replaced by another
startup. The only option is the hint:
`NetworkThreadOptions.expected_send_bytes_per_second` is an `Option<u64>` local
advisory **network** byte rate (including 48 B IPv6+UDP overhead per packet; a
shoulder, not a cap). `None` (default) resolves at construction to 131072000 B/s
(125 MiB/s); `Some(n)` overrides it; `Some(0)` means explicitly unknown (no
shoulder). It is not transmitted. The low-level connected constructor, which
takes no options, uses the default hint. Use `..Default::default()` in options
literals.

- After the existing association-confirmation gate, a sender MUST allow a
  one-time burst of **4 ordinary data packets**, each at the current TU, before
  a usable transport ACK RTT sample. This never authorizes pre-confirmation
  application data and does not change the initial TU (175; pqIK3 448). The allowance
  is separate from ordinary byte-pacing credit: probes/ACKs neither consume it
  nor reduce it through maintenance debt, and spending it does not add pacing
  debt. Each packet still incurs its full network-byte, in-flight, loss and
  retransmission accounting. Existing flight/byte resource bounds and the
  `max_pps` rate cap remain; like catch-up credit, this bounded burst is not
  subject to instantaneous packet spacing. Consume one allowance slot only on
  committed ordinary-data transmission (not local refusal/retry); never replenish
  slots within the association. Discard unused slots on the first usable RTT
  sample or entry into outage; outage recovery does not re-arm them. A fresh
  confirmed association, including a network-change handshake, gets a fresh
  allowance. After exhaustion, or when no allowance is available, bootstrap at
  the locally capped historical 100 pps. The first delay-corrected sample R0 must
  be in [0.1 ms, 6.5535 s).
  ACK sampling uses the exact retained send time when available, not the
  4.194304 ms history-band timestamp; other loss history is unchanged.
- Define `Rstart = max(R0, 10 ms)`. Seed **network bytes/s** at
  `46720 / Rstart_seconds` (four times the former 11680,
  which was 80% of ten 1460-byte reference segments), converted to
  micro-packets/s by dividing by `current_TU + 48`, then applying `max_pps` and the existing implementation rate limit. Retain the
  capped seed in micro-bytes/s. R0 is never reseeded by later RTT changes.
  The 10 ms floor applies only to the seed denominator and growth clock:
  measured R0, RTT telemetry, delivery-credit caps, loss/timeouts and startup
  backoff continue to use the measured value.
  Installing the seed immediately discards old pacing credit and elapsed time,
  even at the same service timestamp, but not already incurred debt.
- Let x = delivered-work active time / Rstart and g = ln(4). With no useful hint,
  rate = seed × exp(g × x). For a hint H above the seed bytes/s, let
  `w = 8*ln(1.5)/ln(4)` (about 2.340), `start = max(ln(H / seed_bytes_per_second) / g - w/4, 0)`,
  `u = clamp((x - start) / w, 0, 1)` and
  `age = x - (w/2)*u*u*(3 - 2*u)`; use seed × exp(g × age).
  A hint at/below the seed is ignored. The smooth w-Rstart shoulder slows growth
  to as little as one quarter its logarithmic slope, then restores the original
  slope after a permanent w/2-Rstart lag. It is not a rate cap or a congestion event.
  Exponents saturate at 40 and integer arithmetic saturates rather than wrapping.
- Only unique positive ordinary DATA receipts (including FEC/repair/duplication)
  from the current delivery epoch earn active time. Their actual recorded UDP
  length +48 (the TU they were sent at) is delivered work, not application bytes.
  Per ACK, advance by at most `min(elapsed_backlogged_time, R0,
  delivered_network_bytes / current_nominal_network_byte_rate)`. ACK compression,
  replay, maintenance receipts, idle and outage cannot manufacture growth.
  Existing fresh/shadow delivery-backed ceilings remain an outer rate limit. While
  startup is active (not yet handed off) the delivery-evidence allowance (floor
  and measured-rate multiplier) is 4; post-startup uses 2. Stored ceilings
  persist across handoff and are not reset.
- Ordinary DATA attempts reserve a **full current TU +48** byte slot, which is
  their padded size; a larger retained packet reserves its larger actual size. This counts
  all FEC/repair/duplicate packets and local UDP errors, not just useful payload.
  Pacing uses micro-network-byte credit, released in **batches** (local policy,
  no wire effect). The pacing quantum is `q = clamp(base_RTT/8, 250 us, 1 ms)`
  (1 ms before an RTT sample); one batch is the credit `rate × q`, at least one
  current slot and at most 64 KiB of network bytes (or one slot, if larger).
  While backlogged, credit is capped at one batch plus 1 ms of credit at the
  current rate (the wake slack), and never below four current slots; one slot
  when app-limited or held at the pool gate. No earnings from repeated services at
  the same clock. A pacing-limited sender's pump wakes when a batch has accrued
  (or earlier, on an ACK, datagram or application notify) and sends all whole
  slots of credit, so at low rates sending is spikier but the long-run rate is
  unchanged; credit is forfeited only after a pump wake later than the slack.
  Outside the four-packet startup allowance, the next DATA attempt rechecks
  current-size byte credit, not just a stale grant.
- ACK, keepalive, reachability, PMTU and outage attempts remain live outside DATA
  pacing. Their actual UDP length +48 accrues debt up to a fixed 4×9264-byte cap;
  excess is reported in `network_maintenance_exempt_bytes`. Debt is repaid from
  at most half each new credit, so maintenance cannot starve DATA. Ordinary debt
  is never forgiven by this maintenance cap. These exceptions mean the policy is
  **not a strict total-traffic bandwidth cap or a proof of TCP fairness**.
- TU changes preserve byte credit/debt and rescale packet-rate anchors and
  delivery ceilings by `(old_TU+48)/(new_TU+48)`. Packet-count evidence windows
  restart, excluding old-epoch receipts. Hidden curve progress behind `max_pps`
  is reduced before promotion can release it as a byte-rate jump. Outstanding
  flight is conservatively priced at max(current charge, largest outstanding
  recorded charge), except under the SOLO delay bound, which replaces that
  price. An upward TU probe pays pacing debt but does not enter the
  counted flight and must not raise its price. Integer rate conversion
  retains a one-micro-packet/s floor,
  including `max_pps=0`; outside COMPETE there is no 100 pps rate floor.
- A pump-wide **outgoing total cap** is local policy on top of the
  per-association `max_pps`. It is applied as one shared level L
  (micro-packets/s) that bounds every association alike:
  `rate = min(curve, max_pps, L)`, then the delivery ceiling. At most every
  10 ms L is set to the max-min fair level, the largest L with
  `sum(min(demand, L)) <= total`. An association's demand is what it recently
  sent (the larger of its last two 100 ms windows) and, while it has data
  waiting, at least the rate it would have without L. Busy associations
  therefore get equal shares, a slower one keeps its own rate, an idle one
  keeps what it uses, and the remainder is redistributed; a share reserved for
  an association with data waiting is not lent out while something else (its
  in-flight limit, say) keeps it below its rate. An association in an outage
  paces no DATA and demands nothing. Until the first usage window after the
  cap appears has closed, L is the equal split total/n, the only level that
  cannot exceed the total without usage evidence, and usage from before the
  cap is not counted. While an association is held (data waiting, and L rather
  than the curve or the delivery ceiling is what binds), that time is excluded
  from its curve clock (in COMPETE, from its Cubic window's clock) and from
  startup progress, like locally forfeited
  service time and never twice for an interval both cover
  (`cc_out_total_paused_ns`): the cap is neither evidence of network capacity
  nor time in which a hidden curve grows, and when L rises the association
  resumes from the rate it had reached. A congestion event still anchors at
  min(curve, actual rate), and a loss event's anchor is still capped at the
  acknowledged capacity. The total bounds DATA pacing as `max_pps` does
  (maintenance stays live and accrues the same bounded debt) and keeps the
  one-micro-packet/s floor at zero. Every association is bounded by the current
  L at all times, so the sum can exceed the total only until the next update
  (10 ms) after an association with data waiting starts or resumes, and for up
  to one usage window while one that never queues data speeds up.
- Accepted loss/CE backs off one **active R0** before handing off to the
  existing normal controller and its actual-rate bound. **Only while startup is
  active** and the last closed fresh delivery window was backlogged (see
  "Startup exit"), an accepted loss or CE event additionally bounds the
  discovered rate anchor by `max(fresh_delivery_ceiling, shadow_delivery_ceiling)`
  before applying the normal controller's beta. Test startup state before the
  event exits it: the startup-exit cut MUST receive this bound when the window
  was backlogged, and MUST NOT when it was not (a ceiling from idle windows
  would anchor the exit at the idle traffic's rate). Retained last-delivery
  credit cannot override it. Once startup has exited, loss/CE uses the unchanged normal
  cut (including its 0.8 beta), with no delivery-evidence clamp; low evidence from
  an idle or app-limited sender must not further reduce that ordinary-mode cut.
  The loss anchor cap above is the one exception: a sender that stayed
  application-limited through 8 buckets has its next loss anchor capped at the
  rate it used while data-active; idle time does not lower the capacity.
  This uses already-stored overlapping evidence and does not promise one-event
  convergence to actual path capacity. Quiet or delay-only feedback still cannot
  trigger a cut by itself; the delay response's startup exit is not a
  congestion event. A congested first sample
  may measure R0 but cannot increase the bootstrap anchor: it exits immediately
  at min(seed, bootstrap) in network-byte units, even if the same ACK changes TU;
  it consumes the mark once, and normal CC applies beta.
  A real outage permanently retires this startup; resumption resets credit/time,
  preserves debt/R0, and uses normal CC at the conservative retained rate.

Protocol-stat snapshots report `startup_rtt_ns` and `startup_active_time_ns`
(zero before the first seed). This is local policy and deterministic/localhost validation,
not WAN performance or interoperability certification.

#### Segmented unit selection (sender policy)

Local policy; the wire requires only the extent rules above. A root that fits
the unit cap C is one ordinary kind 4 unit and is not segmented. Let W be the
current segment symbol width (current TU payload minus the 37-byte kind 6
header, at least 116). The existing base cap C0 is:

- **2097152** once the initial TU assessment has settled;
- **29696** (= 116 * 256) while it is unresolved and the P4 budget base is
  inactive (no frozen root risk exists);
- otherwise, while unresolved, the **exposure cap** below.

While the separate startup geometry guard is active, use `C = min(C0, 8 × W)`
for every newly admitted unit; when inactive, use C0. Retain the balanced,
floor-aware extent selection and frozen root risk/draw below. The first-trial
assessment used in C0 can settle while the guard remains active through the
prompt second trial.

Exposure cap. Each send tick copies one connection snapshot to every queue: R,
the last allowed congestion-control pacing rate (0 before the first CC pass);
T, the mean of ACK-measured RTT samples, absent while none is valid; Q =
max(1, queues holding unsent work); and E, the committed but unresolved DATA
packets in the repair span ledger. With

    k0 = max(2, ceil(234 / W)),   k_max = max(k0, floor(29696 / W))
    B0 = ceil(R × T / Q)  packets  (T valid),   else  B0 = ceil(E / Q)
    B  = max(B0, U(k0))

C0 = k × W for the largest k in [k0, k_max] with U(k) <= B; if U(k0) is
unavailable, C0 = k0 × W. U(k) is an upper bound on a new unit's initial packet
train: K = k source packets plus its repairs. With target validation off it is
`k + min(k, 2)`. With target validation on it is k plus the smallest reserve r
whose modeled binomial miss probability for K = k at the root's frozen p_eff is
at most the smallest possible unit share, ε_root × 117 / total (frozen EPS, or
ε_root from K_up below). No admission, draw or zero band is applied; it is meant to
be no smaller than a unit's actual initial train. U(k) is unavailable if the frozen risk is
missing or the computation fails, and such a k does not fit. The search assumes
U is non-decreasing in k. 29696 remains the largest cap of the unresolved phase.
B is a one-flight estimate from a mean RTT and the current rate, not a strict
all-path RTT bound, and U(k) sizes units; neither is a delivery or miss bound.
A root of at least 234 bytes that may exceed the smallest cap k0 × W freezes its
single root risk admission, draw and ordinal before the split decision; every
unit, restart and whole-root start of that message reuses it.

C is recomputed from the current snapshot and width whenever a new unit starts.
With `R` bytes remaining, the next unit has length

    g   = max(1, min(ceil(R / C), floor(R / 117)))
    len = ceil(R / g)                  (balanced, floor-aware partition of R)

so every unit, including the last, is at least 117 bytes. Each unit's symbol
width is `min(W, max(len - 1, 116))`, fixed when the unit starts. This clamp
gives every unit K >= 2; a same-range restart after a TU shrink applies the same
clamp. A unit already admitted is immutable: changes to C affect only the
unstarted remainder. There is no hold or admission timeout waiting for the
assessment, and no upward recode: a started unit is never re-split or re-encoded
at a wider symbol to exploit TU growth (a same-range restart after a TU shrink
remains as described above).

#### Proactive coded parity (P4 target policy)

Race policy P4 (message-bound repair), interleave width 1, no slipstream,
no event-triggered repair, no medium-duration bonus (0) and no planned repair
after a message finishes sending: P4 seals an owner when its planned send
work (sources, proactive repair and tail) is done. A sealed owner takes no new
planned work, but it is forgotten later ("Loss top-up" below) and until then
each loss declared for its DATA still adds one repair. Messages that fit in
one datagram are whole frames and get no coded parity (only duplication,
below).

For a coded logical message with K source symbols (K ≤ 32000 per plan) the
sender picks the smallest proactive repair count r with
`1 − delivery(K, r, p_eff) ≤ ε`, where `delivery(K, r, p)` is the binomial
probability of at most r losses among K + r packets at independent loss p.
Target miss ε = **EPS = 0.002**. (Without EPS the target would be
`p/(1 + (K/H)^E)` with P = 0.001, E = 1, H = 100/3. H and E are frozen
configuration but are not used for planning while EPS is set.)

PQ only (pqIK3): one plan covers a whole unit, K ≤ 60,000 (`fec_pq::MAX_K`).
For K > 12 the sender evaluates `delivery` by truncated summation (from the mode
outward, stopping once the remaining binomial mass is below 2^-54 of the total,
`tail_delivery`) and finds r with a guess-and-refine search instead of a
bisection; r is still the smallest r, at most the largest power of two
≤ 60,000, that meets the target, and `delivery(K,lo,p)`, `delivery(K,hi,p)` in
the Selector 2 mix below are the truncated values. Over K = 2..60,000,
p = 0.001..0.1 and ε from 0.002 down to 2e-9 these plans (r and threshold) were
identical to the full sum. IK planning (K ≤ 32,000, full sum) is unchanged.
These are sender-local choices; the receiver does not depend on them.

Selector 2 mixes adjacent integers: with hi = r, lo = r − 1,
`w = clamp((1 − ε − delivery(K,lo,p)) / (delivery(K,hi,p) − delivery(K,lo,p)), 0, 1)`,
`threshold = floor(w × 2^64)`; use hi if `w = 1` or `draw < threshold`,
else lo. Define `D(x)` as the SplitMix64 finalizer applied to
`MIX_SEED + x × 0x9e3779b97f4a7c15`, with wrapping u64 arithmetic and
MIX_SEED = 0x5354505f544d0001. The finalizer successively applies
`z = (z XOR (z >> 30)) × 0xbf58476d1ce4e5b9`,
`z = (z XOR (z >> 27)) × 0x94d049bb133111eb`, and
`z XOR (z >> 31)`. The admission draw is `D(seq)`, where seq is the root's
admission sequence; it does not depend on timing or outcomes.

The risk admission (p_eff, ε) is evaluated **once** at a logical root's first
admission and frozen for all its groups, segments and replans. PQ units longer
than one planning slice are the exception: they re-sample p per slice ("PQ
repair curve", slices).

##### PQ repair curve

PQ only (pqIK3). An IK unit plans with the ε rule at the same design loss p
("Design loss and risk"). A PQ unit (or whole root) of K
sources and `len` bytes at root byte offset `off`, admitted at design loss p
("Design loss and risk", PQ part), plans in expectation

    free = 512 B / p                       (51,200 at 1%, 25,600 at 2%,
                                            10,240 at 5%, 5,120 at 10%, 3,413 at 15%)
    E    = p × max(0, off + len − max(off, free)) / S,   S = len / K
    E'   = E + w(K) × max(0, m_ε − E)      (K > 200)
    w(K) = clamp(ln(K/200) / ln(1000/200), 0, 1)     (deterministic ln_det)
    r    = floor(E') + [D < frac(E')]

m_ε is the mean of the ordinary Selector 2 ε plan for the unit at p (above).
D is a deterministic draw derived from the root's draw and the unit offset, so
r equals E' in expectation, is reproducible and needs no libm. The plan is
lower = floor(E'), upper = lower + 1 (or lower = upper when E' is whole).

- The no-repair zone: the first 512 B / p bytes of a root carry none. A root
  inside it gets no proactive repair (and, like any root, relies on the
  reactive path; see the caveat in "Design loss and risk"). In a multi-unit
  root each unit counts its own bytes, so only the first 32 MiB unit carries
  the offset.
- Below K = 200 the plan is the curve alone: on average p of the bytes past the
  zone. From K = 1000 on it is max(curve, ε mean) — the binomial margin, which
  at large K (where a pocket can cover a whole unit) is what keeps the miss rate
  at ε. In between, a log-linear blend. E' is continuous and monotone in K, in
  p and in the bytes.
- K = 1: a one-symbol message travels as whole frames; it gets no coded repair
  unless it extends past the zone (only possible at large S and high p), and is
  duplicated while the stepped risk is 1 (p ≥ 10%).
- The tail reserve ("End-of-message tail parity") uses the same p and the same
  curve over its exposure kt, placed at the root offset (K − kt) × S, blended
  above kt = 200; the root's still unsent repairs count against it, so the
  curve is never stacked.

Slices. A unit's repairs are all sent after its last source, so its plan is
needed only then. A PQ unit longer than one planning slice is therefore planned
slice by slice instead of at the root's admission p:

    slice = clamp(rate × SRTT × S, 64 KiB, 1 MiB) / S sources
            rounded up (1 MiB / S while the rate or SRTT is unknown)

- At the unit's start and at the end of each slice the sender samples p (the
  admission rule above, for the root's packet count, at that moment) and the
  length of the next slice. The last slice ends at the unit's last source.
- Each slice adds the curve for its own sources and root byte range at its
  own p: `E = Σ p_i × max(0, end_i − max(start_i, free_i)) / S`, so the
  no-repair zone is still counted once per root.
- At the last source, `E'` blends E with m_ε as above, m_ε taken at the
  source-weighted mean of the slices' p, and r is resolved with the same unit
  draw. Until then the unit plans no proactive repair; repairs for losses it
  already learned of are added as usual. The tail reserve is computed after r,
  so the unsent r counts against it.
- A unit that fits in one slice (every message up to 64 KiB) is planned at
  admission as before. So is a same-range restart, and the IK.

This keeps a startup overshoot from setting p for a whole long message: only
the slices sent during it plan at its p.

Expected repairs E' (and E'/K) by root size B and symbol size S, from the
planner (`cargo test --release --lib smallrisk_table -- --ignored`):

| S | p | 4 KB | 20 KB | 50 KB | 64 KiB | 100 KB | 256 KiB | 1 MiB | 16 MiB | 32 MiB | 100 MiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 576 | 1% | 0.00 (0.00%) | 0.00 (0.00%) | 0.00 (0.00%) | 0.25 (0.22%) | 0.85 (0.49%) | 7.69 (1.69%) | 31.53 (1.73%) | 344.58 (1.18%) | 659.34 (1.13%) | 2111.86 (1.16%) |
| 576 | 2% | 0.00 (0.00%) | 0.00 (0.00%) | 0.85 (0.98%) | 1.39 (1.22%) | 2.59 (1.49%) | 13.68 (3.00%) | 55.64 (3.06%) | 666.09 (2.29%) | 1289.88 (2.21%) | 4103.34 (2.25%) |
| 576 | 5% | 0.00 (0.00%) | 0.85 (2.44%) | 3.46 (3.98%) | 4.81 (4.22%) | 7.81 (4.49%) | 30.81 (6.76%) | 125.59 (6.90%) | 1649.51 (5.66%) | 3230.40 (5.55%) | 10211.68 (5.61%) |
| 576 | 10% | 0.00 (0.00%) | 2.60 (7.44%) | 7.81 (8.98%) | 10.51 (9.22%) | 16.51 (9.49%) | 59.31 (13.01%) | 246.47 (13.53%) | 3410.02 (11.71%) | 6717.84 (11.53%) | 21166.37 (11.63%) |
| 576 | 15% | 0.15 (2.20%) | 4.35 (12.44%) | 12.16 (13.98%) | 16.21 (14.22%) | 25.21 (14.49%) | 89.07 (19.53%) | 378.46 (20.78%) | 5365.19 (18.42%) | 10597.96 (18.19%) | 33342.53 (18.32%) |
| 1408 | 1% | 0.00 (0.00%) | 0.00 (0.00%) | 0.00 (0.00%) | 0.10 (0.22%) | 0.35 (0.49%) | 1.50 (0.80%) | 14.46 (1.94%) | 152.82 (1.28%) | 286.34 (1.20%) | 928.61 (1.25%) |
| 1408 | 2% | 0.00 (0.00%) | 0.00 (0.00%) | 0.35 (0.98%) | 0.57 (1.22%) | 1.07 (1.49%) | 3.37 (1.80%) | 24.94 (3.35%) | 289.28 (2.43%) | 551.24 (2.31%) | 1769.95 (2.38%) |
| 1408 | 5% | 0.00 (0.00%) | 0.37 (2.44%) | 1.43 (3.98%) | 1.98 (4.22%) | 3.23 (4.49%) | 8.98 (4.80%) | 54.58 (7.33%) | 701.94 (5.89%) | 1359.74 (5.71%) | 4324.86 (5.81%) |
| 1408 | 10% | 0.00 (0.00%) | 1.12 (7.44%) | 3.23 (8.98%) | 4.33 (9.22%) | 6.83 (9.49%) | 18.33 (9.80%) | 104.55 (14.03%) | 1435.37 (12.05%) | 2805.10 (11.77%) | 8877.84 (11.92%) |
| 1408 | 15% | 0.07 (2.20%) | 1.87 (12.44%) | 5.03 (13.98%) | 6.68 (14.22%) | 10.43 (14.49%) | 27.68 (14.80%) | 157.98 (21.20%) | 2247.12 (18.86%) | 4409.24 (18.50%) | 13923.41 (18.70%) |
| 9152 | 1% | 0.00 (0.00%) | 0.00 (0.00%) | 0.00 (0.00%) | 0.02 (0.22%) | 0.05 (0.49%) | 0.23 (0.80%) | 1.09 (0.95%) | 31.70 (1.73%) | 55.37 (1.51%) | 183.04 (1.60%) |
| 9152 | 2% | 0.00 (0.00%) | 0.00 (0.00%) | 0.06 (0.98%) | 0.10 (1.22%) | 0.16 (1.49%) | 0.52 (1.80%) | 2.24 (1.95%) | 55.93 (3.05%) | 100.74 (2.75%) | 328.34 (2.87%) |
| 9152 | 5% | 0.00 (0.00%) | 0.07 (2.44%) | 0.24 (3.98%) | 0.34 (4.22%) | 0.49 (4.49%) | 1.39 (4.80%) | 5.69 (4.95%) | 126.37 (6.89%) | 234.85 (6.40%) | 754.64 (6.58%) |
| 9152 | 10% | 0.00 (0.00%) | 0.22 (7.44%) | 0.54 (8.98%) | 0.74 (9.22%) | 1.04 (9.49%) | 2.84 (9.80%) | 11.44 (9.95%) | 248.05 (13.53%) | 469.66 (12.81%) | 1496.42 (13.06%) |
| 9152 | 15% | 0.02 (2.20%) | 0.37 (12.44%) | 0.84 (13.98%) | 1.14 (14.22%) | 1.59 (14.49%) | 4.29 (14.80%) | 17.19 (14.95%) | 380.94 (20.77%) | 727.67 (19.84%) | 2308.17 (20.14%) |

Below K = 200 the curve plans about p of the bytes. From K = 1000 the ε rule
takes over, and since repairs are lost at the same rate it needs about
p/(1 − p) plus the binomial margin: 1.2–1.9% at 1%, 11.5–14% at 10% and 18–21%
at 15% (a large root admitted during startup or a steep climb pays that).

##### Segmented roots

A root sent as several kind 6 units keeps the single frozen root risk admission
and root draw. Each unit extent `[offset, offset + len)` of a root of `total`
bytes receives, when it is first admitted:

    ε_root = EPS                                  (EPS set)
           = p_eff / (1 + (K_up / H)^E)           (EPS off; uncapped, no 32000 limit)
    K_up   = n + floor((total - n) / 116),   n = max(1, floor(total / 117))
    ε_unit = ε_root × len / total
    draw   = D(root_draw XOR (0x554e495400000000 OR offset))

where 0x554e4954 is ASCII "UNIT" and `offset` is the unit's start offset as a
32-bit value. With EPS off, K_up is the largest possible total source-symbol
count over any partition of the root into units of at least 117 bytes at
symbol widths of at least 116 bytes. n such units hold at most
`n + floor((total - n) / 116)` symbols; this grows with n and is attained by
n - 1 minimum units plus the remainder. K_up is therefore independent of layout
and TU (a whole unsplit root uses the same formula with n = 1 when
total < 117). ε is allocated by byte length, so a unit's share does not depend
on its K or width. The unit draw depends only on the root draw and the
immutable offset: not on unit number, TU, timing or outcomes. A unit that is the
whole root (`len = total`) uses the root draw and exactly the pre-unit plan. Each
unit's plan is the Selector 2 plan above for its own K and codec groups at
ε_unit. These shares of any disjoint cover of `[0, total)` sum to ε_root.

Model statement, not a guarantee: *if* every unit meets its modeled share ε_unit,
the union bound gives a modeled probability of at most ε_root that some unit
misses, whatever boundaries were chosen, because shares are allocated by the
byte length of immutable extents. This is conditional on the per-unit model.
Selector 2 is a mixture over an ensemble of draws, not an absolute per-draw
target: a particular draw gets r or r - 1. The draws are deterministic
pseudorandom values and boundaries may depend on outcomes (TU assessment,
feedback); neither proves independence conditional on every history, so they do
**not** establish a physical delivery guarantee. The model also assumes
independent packet loss at p_eff and ideal rank; Wirehair may need more than K
equations and real loss is correlated.

##### TU-shrink replanning

When a still-active unit restarts at a smaller TU its symbol count K grows. The
sender replans for the current K using the same frozen root risk admission,
the same ε_unit share and the same unit draw as above, rather than keeping the
old proactive count. The cumulative repair allowance retains every repair already charged to the
old layout, without refund. The new layout reserves its full proactive plan
again within that same remaining allowance, not merely the difference between
the old and new proactive counts; previously emitted equations are not useful
to its new decoder. The 1:1 loss top-up is preserved while the owner is
known, the end-of-message tail is applied once at the final tail, and nothing
but loss top-up is added after the owner is sealed.

Loss top-up: while an owner is known, its planned repairs are
`proactive + tail_added + one replacement per known lost own DATA packet`
(exactly 1:1). Losses learned after the owner is forgotten add nothing.

Repair turns (sender policy; no wire effect): the units of one send queue that
owe repair are served one at a time, in the order they became ready. When the
sender learns that a symbol of the unit it is repairing was lost, the
replacement is still planned (loss top-up above), but the unit gives up its
turn and rejoins the ready order behind the other ready units of that queue; if
no other unit is ready it continues. Otherwise a unit the receiver refuses for
room (every symbol unacknowledged, so lost, each loss raising its demand) keeps
the turn forever and starves the units whose completion would free that room.

Seal, then delay the forget. Sealing ends planned work; it does not forget.
A unit of a segmented message that is not the last is still released as soon
as every symbol sent for it is finalized with no deficit. Once the root is
sealed, each unit still held is forgotten at the first of:

- (a) positive receipts cover all k of its source symbols (ids 0..k-1), or at
  least k + 2 of its symbols, or every symbol sent for it is finalized with no
  deficit. The code is systematic: a receiver holding every source symbol
  holds the message as sent and completes it with no decode, so no repair is
  owed; k + 2 is the target only when some source symbol is lost or
  unconfirmed and the receiver must decode from repairs. A unit with more than
  one coding group (none at or below 2 MiB) needs, in every group g, all of
  its k_g source symbols or k_g + 2 receipts, since each group decodes on its
  own. A PQ symbol sent as a piece train counts only once every piece of it is
  acknowledged. A symbol counts once, when the first
  positive receipt for a datagram carrying it arrives: this includes a receipt
  for a datagram already declared lost, does not wait for ordered
  finalization, and counts an original and its duplicate copy as one;
- (b) a newer message is accepted into the same send FIFO (same connection,
  same send queue), including one accepted before the older root sealed. A
  message on another queue does not forget it. A unit started in startup is
  exempt: see "Startup retention";
- (c) the unit's expiry passes. The expiry is
  `latest accepted send + max(250 ms, 2 × rtt_mean + 10 ms + 2 × SRTT + 10 ms)`,
  where `2 × rtt_mean + 10 ms` is the minimum component of the loss timeout
  above, not the whole timeout: the cap does not promise to outlast every
  loss declaration. It is computed when the root seals and again at each
  later accepted send of the unit, from `rtt_mean` and SRTT as they are at
  that moment, and stored. An RTT change between those points does not move
  it, and an outage does not pause it. Before any accepted send, the send
  anchor is zero, not the unit's creation time. A unit already past its expiry
  at the seal is forgotten at the seal.

Every accepted datagram that carries symbols of the unit moves the expiry:
an original, a repair, and either copy of a duplicated datagram, whatever
path sent the copy (an outage probe included). ACK-only datagrams and
building a datagram do not. At each accepted send the expiries that have
passed by the send time are applied first, on every queue, and only then is
the unit renewed: a repair built before the expiry and accepted at or after
it leaves, but does not renew the unit.

Sender hold. The forget at (c) waits for evidence that the unit's losses are
knowable. Let `hold` be the current `max(250 ms, 2 × rtt_mean + 10 ms + 2 ×
SRTT + 10 ms)` (computed at each send tick, not stored), `last` the latest
positive receipt on the connection and `resume` the time positive receipts last
resumed after at least 250 ms without one. While `now − last ≥ 250 ms` no unit
is forgotten by (c): the path may be stalled with its symbols in it. Otherwise
a unit is forgotten by (c) at
`max(stored expiry, resume + hold, latest accepted send of the unit + hold)`.
The wake-up for (c) is scheduled at that time, and not at all when it lies at
or past `last + 250 ms` (a receipt wakes the sender then anyway).

Unresolved tail. A unit that is not delivered enough is forgotten by (c) only
once every symbol sent for it is resolved, that is acknowledged or declared
lost. Until then (c) does not fire and schedules no wake-up. A lost tail has
no later datagram on the connection to reveal it, so it is declared by the
loss timer, which includes twice the time since the last positive receipt
(capped at 1 s) and can therefore run later than `hold`; forgetting the unit
first would strand the message. The repair that the declared loss triggers is
an accepted send and renews the expiry. A unit that is delivered enough is
forgotten by (c) whatever the state of its tail.

Due repair. Nor does (c) forget a unit that is not delivered enough while a
repair for it is due, that is the repair plan has raised its `n` above the
symbols sent so far (queued for a repair, or the active repair still owing
symbols), unless the connection is in outage. A tail declared by the loss
timer is declared after `hold` has passed, so without this (c) would forget
the unit at its next application, which here already comes when the next
datagram is built in the same send pass, before the repair can be picked;
the congestion window and pacing can defer the repair longer. The
accepted send of the repair renews the expiry as above. Retention stays
bounded: the repair plan limits `n` (the default plan plans at most k_g
repairs per group, so about 2k symbols per unit; the base and budget plans
have their own caps), and a unit whose
plan is exhausted with every symbol resolved is forgotten (as finalized, or
by (c)); (b), the retention quota, an outage (where a due repair does not
hold (c)) and the connection's close bound it as well.

"Accepted" is the point where the implementation commits a datagram, and
that point is implementation-specific. Here it is the local socket accepting
the datagram: a send the socket refuses is consumed as a dropped packet
(every send attempt consumes its packet and nonce, see the nonce rules) and
does not move the expiry. The Brevis frame adapter
commits when it publishes the datagram to its raw transmit ring, before the
socket send, and its direct path retries a refused datagram instead of
consuming it.

Memory policy after the seal is also implementation-specific and can change
repair traffic under memory pressure. Here an open root is not charged to
the retention quota (a unit under startup retention is, from its start); at
the seal each unit still held charges its own buffer
once, whether it is waiting or encoding a repair, and a unit that does not
fit is forgotten at the seal. Nothing is evicted to make room. Brevis
charges the whole source message once when a unit completes its original
train, and makes room by evicting the sealed unit with the oldest latest
send. With an interleave width above 1 (the shipped width is fixed at
1) a root that seals while another root is parked is forgotten at once.

Forgetting cancels a repair that is planned or being encoded and releases
the source. A datagram already serialized before the forget is immutable and
may still be transmitted afterwards, but its commit, receipt or loss can
never revive the owner.

#### Startup retention

Startup doubles the rate about every RTT until its first accepted congestion
event, overshoots the path, and loses a burst of datagrams at the exit that
no proactive repair plan covers (measured: about 2.9× the link rate and up to
65% of the offered datagrams for about 110 ms on a 1 BDP drop-tail queue).
Under rule (b), and with a single-datagram message being sent once, messages
sent back to back in startup were lost for good. Startup retention keeps
them until they are delivered.

Scope. It is a sender-only rule with no wire change, and it applies to every
send queue of the connection; there is no per-queue or per-message option.
While the connection is in startup (it has accepted no congestion event), every
message it starts is retained:

- a FEC unit (a whole message, or each unit of a segmented one) keeps its
  source and encoder past rule (b): a newer message accepted on the same queue
  does not forget it. Its losses are repaired with new repair symbols, as for
  a unit of a sealed root;
- a single-datagram message (frame kind 1) keeps its plaintext. When a
  datagram carrying it is declared lost, the whole message is sent again as a
  kind 1 frame in a new datagram under a new nonce. Kind 1 carries no message
  identity, so the receiver cannot recognise the resend: **a message whose
  original was only late, or whose resend crosses a late receipt, is delivered
  twice.** STP permits duplicate delivery; an application that cannot accept
  it must deduplicate. A message whose first send was chopped into fragments
  is delivered by the receipt of every fragment, and is resent whole. The
  resend is an ordinary small message to the duplication rule: it is
  duplicated only when the current design loss calls for it (p ≥ 10% or an
  active latch), never by default.

End of new retention. Messages started after the first of these are not
retained (rule (b) and send-once apply to them as before), and retention is
never re-armed on the connection, an outage restart included:

- the first accepted congestion event (startup exit);
- the stall time limit: new sending has waited for retention room (below) for
  1 s in total (`STARTUP_RETAIN_STALL_LIMIT`). The clock runs only while a
  queue is held back, so a sender that never stalls is never cut off by it,
  and a sender that does is capped at the pace of its confirmations for at
  most 1 s over the life of the connection. 1 s is several startup rounds on
  any path startup can ramp on, and it is the same order as the forget cap
  (c), so a sender stalled behind retained messages that will never be
  confirmed is released by the cap first.

Release. What is already retained is not released at the congestion event:
the loss reports of the exit burst arrive about one inflated RTT later. Each
retained message stays until the first of:

- it is delivered, as (a): receipts for every source symbol of a unit, or
  for k + 2 of its symbols (per group: all k_g source symbols or k_g + 2); for a single-datagram message, a receipt for a datagram
  carrying it whole (or for every fragment of a chopped first send). A late
  receipt for a datagram already declared lost counts and cancels a resend
  not yet sent;
- every symbol sent for it is resolved (acknowledged or declared lost) and
  its deficit is repaired. A unit not delivered by (a), so short of k + 2
  receipts with a source symbol unacknowledged, with nothing in
  flight and its repair plan exhausted has the missing count planned again,
  outside the plan's bound, for at most 8 rounds; a single-datagram message
  is resent at most 8 times. After that it is released undelivered and
  counted (`released_unconfirmed`);
- the forget cap (c): the same expiry and sender hold, from the message's
  latest accepted send, applied to a retained message whether or not its
  root is sealed. As in (c) it waits while a symbol is unresolved or a repair
  or resend is due, except in outage.

Order. Resends and repairs of retained messages are sent before new
messages: a queue with such work is served before every queue without, and
within a queue a due resend goes first, then a due repair, then new data.
After the exit burst the sender therefore repairs what startup lost before it
continues, and a newer message can be delivered before the older one it
overtook is repaired (STP does not order messages).

Memory and the stall. A retained message is charged to the queue's retention
quota (64 MiB divided by the number of send queues, and 4096 entries; the
same quota that bounds sealed units) from the moment it starts, not from the
seal. When a new message does not fit, it is not started: new sending on that
queue waits until confirmations free room, and the queue reports no unsent
data meanwhile, so the connection is application-limited rather than
congestion-limited. Nothing is evicted to make room. The first such wait sets
the sticky diagnostic `stalled`: the application sent faster in startup than
retention could cover. A message no empty quota could hold is sent
unretained (`unretained`) instead of waiting forever.

Retention holds about one inflated RTT of what the queue sends, so a queue's
quota covers startup up to roughly quota ÷ RTT (64 MiB at 130 ms is about
3.9 Gbit/s; the quota is divided among the send queues). Above that the
sender is paced by its confirmations, startup stops growing, and if that
lasts for the stall time limit retention ends with the connection still in
startup: its exit burst is then unprotected, as without this rule (measured
with the quota forced to 200 kB at 100 Mbit/s: `stalled` set, and the burst
and its losses arrive 1.5 to 2.3 s later than without the stall).

Identity window. The receiver refuses a FEC unit once about 1024 newer
message identities have passed it. While a retained unit has no acknowledged
symbol (the receiver may hold nothing of it), the sender starts no identity
more than 768 beyond it (`STARTUP_RETAIN_ID_WINDOW`; the margin covers
entries the receiver holds incomplete), and stalls as above. A single-datagram
message has no identity and neither holds nor consumes the window, unless
it has to be chopped into fragments. At the stall time limit the window is
lifted with the rest of the stall: a retained unit the receiver never saw
may then be refused when its repair arrives.

Not covered: a queue in slipstream mode or with an interleave width above 1
(the shipped width is 1); those send as before.

Startup retention is the normal behaviour of every connection, IK and PQ.
For benchmarks against the old rule this implementation can turn it off per
process with `STP_STARTUP_RETAIN=0`, or per connection with
`SendQueues::set_startup_retain(false)`.
`ConnectionStats.startup_retain` reports `stalled`, `timed_out`, `stall_ns`,
`peak_bytes`, the retained units and messages, resends, top-up rounds,
`released_unconfirmed` and `unretained`.

Startup retention does not cover losses after startup. A congestion event in
steady state still drops datagrams, and a single-datagram message or a unit
forgotten by (b) that it hits is lost as before.

#### Design loss and risk

Both handshakes now use the design-loss model below ("design loss from rate
overshoot and queue level"), with its ratchet and application-limited rules.
The RAND/PHI rule that follows is the earlier IK rule, kept for reference and
for its unit tests; no connection uses it.

Base floor: `p_base = min(max(RAND_MULT × p̂, P), RAND_MAX)` with P = 0.001
(see RAND). Effective design loss:

    phi' = max(PHI, p_base),  PHI = 0.1
    p_eff = p_base + (phi' − p_base) × risk

Raw risk uses SRC = 4 (both signals must be high):

    ramp(x, lo, hi) = clamp((x − lo)/(hi − lo), 0, 1)
    cc    = ramp(rate / anchor, 0.98, 1.02)        (anchor 0 → 1)
    queue = ramp(qd / qd_ref, 0.5, 0.7)            (qd_ref unknown → cc)
    raw   = min(cc, queue)

Both are sampled on every send pass. rate is that pass's sending rate after
the local cap, the pump-wide outgoing level and the delivery-backed limit (in a
gated pool window also capped at its plan share, see "Pool window"), or 0
while **Repair** quiets risk. anchor is the CC curve anchor, the same value
the rate curve grows from. It is always known and at least 1
micro-packet/s:

- it is the initial rate, 100 pps, from connection creation, and is set to
  100 pps again on the first send pass while no event time is recorded;
- the first usable RTT sample replaces it with the startup seed rate (the
  capped seed of "RTT-seeded network-byte startup"), the rate startup starts
  from;
- after that, accepted congestion events, startup exit, outage resume, the
  return to SOLO, the pool-dissolve handoff and TU rescaling set it as their
  own sections describe. Startup growth does not move it.

`qd = latest delay-corrected sample − connection min RTT`. `qd_ref` is the
qd measured at the last accepted congestion event of any kind; an event that
measures qd = 0 keeps the previous reference. Each event also updates the
anchor. The anchor is never unknown: it is the controller's anchor rate
(`congestion_event_rate_upps`), which starts at the rate floor
`RATE_FLOOR_UPPS` (100 packets/s, equal to the initial rate) and is also
moved by the startup and pool re-anchors. Before the first congestion event
`qd_ref` is unknown, so `raw = cc = ramp(rate / anchor, 0.98, 1.02)`: on a
fresh connection whose rate is still the floor this is ramp(1) = 0.5, so it
does not duplicate (STEP below) and its p_eff lies halfway between p_base
and phi'; raw reaches 1 only once the rate reaches 1.02 × the anchor.
But startup raises the rate from its seed while the anchor stays
at the seed. Once the rate exceeds 1.02 × the seed, raw and stepped risk are 1
and every datagram with whole frames is sent twice. This lasts until a
congestion event sets `qd_ref`, or until an anchor update or a lower rate
brings rate / anchor back below 1.02. A connection whose rate never rises
more than 2% above its anchor duplicates nothing before its first event. A
connection that keeps growing without loss can keep duplicating. Example: a
lossless 500 Mbit/s path, 1000-byte messages every 1 ms. The rate reached
6816 pps against a 750 pps anchor with no congestion event, and every whole
message from about 300 ms on was sent twice.

**Design loss from rate overshoot and queue level (both handshakes).** The
rules below apply to the risk computation of every connection (coded-parity
admission, the tail reserve and duplication). The congestion controller's own
rate curve and anchor never read them. The `_PQ` suffixes are historical: an
IK connection (`CONNECT_MAGIC1_IK`) uses the same constants, and plans its
units with the ε rule at p instead of the PQ repair curve.
Model: the network is lossless except in short local pockets at a full
bottleneck, caused by capacity probing (ours or another flow's). When a sender
overshoots a full bottleneck at rate A, drop-tail drops the excess, so the loss
inside the pocket is about 1 − A / rate.

    P_FLOOR_PQ  = 0.01                       (constant; no RAND estimator)
    PHI_PQ      = 0.15
    risk_anchor = max(anchor, ratchet)
    rate_risk   = min(rate, send_rate)       (send_rate unknown: see
                                              "application-limited roots")
    p_rate      = 1 − risk_anchor / rate_risk   if rate_risk > risk_anchor, else 0
                  (PHI_PQ before the first anchor is known)
    p_queue     = PHI_PQ × ramp(qd / qd_ref, 0.5, 1.0)   (qd_ref unknown → 0)
    p           = clamp(max(p_rate, p_queue), P_FLOOR_PQ, PHI_PQ)
    p_base = P_FLOOR_PQ,  p_eff = p,  risk = (p − P_FLOOR_PQ) / (PHI_PQ − P_FLOOR_PQ)

p_rate is 2% at 1.02 × the risk anchor, 4.8% at 1.05×, 9% at 1.1×, 13% at
1.15× and reaches the cap at 1.18×. A sender at or below the risk anchor with
a quiet queue (steady at the ratcheted rate, recovering toward the anchor
after a cut, application-limited) plans at exactly 1%. p_queue is a level
signal: the controller aims for the smallest standing queue that still fills
the link, so solo it stays under half of qd_ref and p_queue at 0; a queue held
standing by another flow raises it. There is no 2× factor on the overshoot:
a queue that is already filling is p_queue's case.

p feeds the repair curve ("PQ repair curve"; IK: the ε rule), the tail
reserve (same planner) and duplication: the stepped risk is 1 when p ≥ PQ_DUP_P = 10% (about 1.11×
the anchor, or qd ≥ 0.67 × qd_ref), with the latch below. The RAND estimator
is not run. Trace: send-pass time with p above 1% (`probe_ns`) and at it
(`floor_ns`), by p band (`ratio_band_ns`: = 1%, ≤ 2%, ≤ 5%, ≤ 10%, ≤ 12.5%,
< 15%, = 15%), the time integral of p (`p_ppm_us`) and by qd / qd_ref band
(`qd_band_ns`). `STP_PQ_RISK_LOG` prints p_rate, p_queue and p every 20 ms (a
measurement aid).

The ratchet starts at 0, so risk_anchor is the anchor. It rises to a level L
only when both of these hold, with N_SUSTAIN = 20 and N_QUIET = 50 (smoothed
RTTs):

- (a) every ACK-backed delivery-rate sample whose window overlaps the last
  N_SUSTAIN × RTT is at least L, and those samples form one unbroken run that
  started at least N_SUSTAIN × RTT ago. L is the minimum of the samples, not
  their mean.
- (b) at least N_QUIET × RTT have passed since the last accepted congestion
  event of any kind, or since connection start if there has been none.

A sample is one closed window of the fresh delivery evidence (see "Delivery
growth limit"): the data packets newly acknowledged in it, divided by the
window's span. A window closes after at least the feedback interval (RTT plus
the peer's maximum ACK delay). A window in which the sender was ever
application-limited, in an outage or not data-active breaks the run. So does
a zero-rate window, and the run restarts at the next good sample. The
pump-wide outgoing cap (`held`) does not break the run: delivery at a
locally capped rate is still lossless delivery at that rate. The ratchet only
moves upward. Every accepted congestion event sets it to the new anchor and
restarts the quiet period of (b). A TU change rescales it like the anchor
and restarts the run. Samples finer than the ring of 32 merge pairwise
(latest end, lower rate), which can only lower L.

send_rate is the data-packet rate the sender actually sent while
backlogged. It is measured over consecutive windows of at least the feedback
interval F = SRTT + the ACK policy's maximum delay (10 ms), the shortest span
of any delivery sample behind L and the evidence, so send_rate and the anchor
are rates on the same time scale. When the last two windows were both
backlogged, send_rate is the lower of the two: sending sustained over two
feedback intervals, not a burst confined to one. A window in which the sender
was application-limited or in an outage gives no value. So does a window
whose end is more than 2 F old, or one followed by an application-limited
period. With no value, rate_risk = rate.

Why F and two windows, not one SRTT: on a sub-millisecond path (loopback,
SRTT 0.1-2 ms) an SRTT window holds a handful of packets and its rate is
pacing-burst and scheduler noise (measured on loopback, 20 KB messages: window
median 13 packets over 0.35 ms, 5-95 % range 3 k-128 k packets/s), while every
delivery sample spans at least F (≥ 10.2 ms). Even with F windows, a sender
stalled by its own CPU alternates fast and slow windows, and comparing one
window against the minimum of several delivery samples reads the fast ones as
overshoot: the ratio sat at 1.3-1.47 (p 0.21-0.30) through a lossless 16 MiB
transfer. Real probing raises the sent rate over many feedback intervals (the
CC grows its rate per RTT), so the minimum of two consecutive windows still
shows it, one F later; on a 20 ms path F is 30 ms. The reason for rate_risk: rate is the
allowed rate, which the delivery-growth limit lets run up to 2× (4× in
startup) the delivered rate. On a sender limited by its own CPU or by the
pump, the allowed rate therefore stays a constant factor above any
delivery-backed anchor, however long lossless delivery lasts. Allowed
headroom the sender never uses is not probing; sending above the sustained
level is. The tail's kt uses the same rate_risk on PQ.

Effect, lossless loopback: before this rule the risk was 1 on every root (rate
/ anchor ≈ 300). With it the ratchet tracks the delivered rate, rate_risk
tracks the sent rate, and the ratio settles near 1. The first roots of a
connection, before N_QUIET × RTT, keep the old behaviour.

**Application-limited roots (both handshakes).** When the sender is not backlogged
(send_rate has no value: the last window was application-limited, idle or too
old) the allowed rate says nothing about what the sender puts on the path. Then
the pass-time rate_risk is the *recent* send rate, and each new root is
admitted with the rate it will actually be sent at:

    W         = max(2 SRTT, 50 ms)           (the application-limited window)
    recent    = data packets sent in the last W / W (application-limited
                sending included)
    H         = max(W, n / rate)             (n: the root's data packets,
                                              rate: the allowed rate)
    prior     = data packets sent in (now + n / rate − H, now]
    root_rate = min(rate, (prior + n) / H)   (the send rate over a window of
                                              H that ends with this root)
    rate_risk = root_rate                    (at this root's admission)

With no value (application-limited or idle sender), rate_risk at a send pass
is `min(rate, recent)` rather than the allowed rate. A root that needs at
least W at the allowed pace (n ≥ rate × W) is sent at the allowed rate, so a
large message from idle (100 MiB) is admitted exactly as before, at risk 1
when the allowed rate is above the anchor. A small root is counted with what
the sender sent in the rest of its window, so a lone 64 KiB message over a
tiny SRTT is n / 50 ms, not n / SRTT, and a root of a steady stream counts the
stream's rate once.

Application-limited delivery evidence: ACK-backed delivery samples,
application-limited ones included, are merged into windows of at least W;
the evidence level D is the highest window rate in the current and previous
hold periods (each max(N_SUSTAIN × SRTT, 1 s)), cleared by any accepted
congestion event and rescaled with the anchor. Delivered traffic is a lower
bound on what the path carries, so while the sender is not backlogged the risk
anchor is max(anchor, ratchet, D); at a root's admission D is raised by the
root's own packets (at most 48) over H, because a steady stream's count of
roots in a window of W shifts by one root with its phase. Steady sending the
path has been delivering then plans at 1% even under a stale low
congestion-controller anchor; a rate increase above what was delivered, or a
burst that needs W at the allowed pace, still raises p_rate. Backlogged
senders do not use D.

Such a root's p is then computed like any other's: p_rate from root_rate over
the risk anchor. A small root sent well below the anchor plans at 1%, so a
root under 50 KiB plans no repair; a large root from idle that fills the link
above the anchor plans at its overshoot (the cap from idle). A root at or below
half the anchor is counted as **slow** in the trace (`risk_slow_roots`).
Backlogged senders keep rate_risk = min(rate, send_rate), so a sender probing
above the anchor keeps its full repair and duplication. Because the pass-time
rate_risk of an application-limited sender is its recent rate, its stepped risk
and duplication also follow what it sends, not the allowed rate.

Caveat (a sender forgets a FEC message once the next message on the same queue
is accepted, often before the loss timeout): a root inside the no-repair zone
has no proactive repair, so a lost packet in a stream of back-to-back messages
may lose the message; see the wh3 integration notes for the measured cost.
Messages started in startup are exempt ("Startup retention"); the caveat
stands for every message started after it.

STEP = 2: coded-parity admission and the tail use the continuous `raw`.
Duplication uses a stepped value: 1 if `raw ≥ 1` or a latch is active,
else 0. Latch (HOLD = 1 RTT, HOLD_MAX = 10 RTT): when no latch is active and
`raw ≥ 1`, latch at now. An active latch expires, once smoothed RTT is
known, at 1 × RTT after the latest accepted congestion event that came
after the latch time, or, if there is none, at 10 × RTT after latching. Low
raw risk cannot cut a latch short. A still-high raw risk re-latches at once.
On PQ the trigger `raw ≥ 1` reads `p ≥ PQ_DUP_P` (10%) in both places; the
latch rule is the same.

#### End-of-message tail parity

TAIL = 3.0 RTTs. Once per logical root, when the last source symbol of the
final segment is emitted (before sealing):

    kt       = min(K, ceil(rate_pps × RTT_s × 3.0))
    reserve  = proactive count for kt from the rule above, using a fresh
               risk admission with phi' = max(PHI, root p_base) and draw
               D(root_draw XOR 0x5441494c5f525356)   ("TAIL_RSV")
    added    = max(0, reserve − repairs still planned but not yet sent)

PQ: reserve is the "PQ repair curve" for kt sources at the pass's p, placed at
root offset (K − kt) × S, blended into the ε rule above kt = 200, with the same
draw.

`added` repairs are added to the owner's plan (kt = 0 gives 0). The 1:1
loss top-up continues to apply afterwards. Only repair symbols count as
"still planned": the last source symbol is already accounted as sent, so a
block with no proactive repair planned (N = K) adds the whole reserve.

K here is the root's source-symbol count in its first admitted layout; a later
same-range restart at a smaller TU does not change it (it is not the then-current
K). For kt <= 32000 the plan is the ordinary one above. For a larger segmented
root kt may exceed 32000. It is bounded by K_up at the 1 GiB maximum root,
18,354,560. The reserve then uses the same pooled binomial model over the one
exposure kt, not chunked per codec, evaluated by a bounded-term CDF that expands
outward from the mode and stops each direction when the omitted-mass bound falls
below EPSILON/4 of the accumulated normalization. Floating-point error is
additional, so this is not a formal probability certificate. For ordinary
per-codec planning, the cap is 32000 and admission follows the rules above.

#### Whole-message duplication

When the stepped risk is 1 (p ≥ 10%; under the earlier IK rule, raw ≥ 1), every datagram
containing whole frames is duplicated as described in "Whole-message duplication flags".

#### RAND: background random-loss estimator

Part of the earlier IK rule; no connection runs it now. The base design loss
is the constant P_FLOOR_PQ = 1%.

Constants: RAND_MULT = 2, RAND_HALF = 4000 packets, RAND_MAX = 0.05.

- Each DATA packet (including copies) is classified as *background* when
  sent: not in outage, `now > guard_until`, and the estimator's raw risk is
  exactly 0. Estimator risk is SRC 4 with missing signals treated as absent:
  if one ramp is unknown the other is used, if both are unknown risk is 0.
  The latch is ignored.
- `guard_until = max(guard_until, now + RTT × max(0.5, 9))`, i.e. 9 RTT,
  on every accepted ECN CE event; with no RTT yet the
  guard is unbounded. Loss-only events
  set no guard.
- When the outcome of a background packet is final (one sample per physical
  packet): `p̂ += α × (lost − p̂)` with `α = 1 − exp(−ln 2 / 4000)`. Later
  spurious-loss corrections are ignored.
- `p_base` is computed at each root admission and frozen with it. On a clean
  link it stays at P = 0.001.

Tests are implementation evidence, not a cryptographic proof or
cross-implementation interoperability result. Performance at 1 Tbit/s is not
claimed. This document makes no independent interoperability, audit or
performance claim.
