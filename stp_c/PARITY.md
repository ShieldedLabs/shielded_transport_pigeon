# stp_c parity notes

This file collects the C library's parity record with the Rust reference
(`../stp_rust`). It was carried over from the Cursus Android tree
(lingua_brevis `private_cōdex/cursus_android`, PARITY.md rows 13.x and the
`stp` section of SPEC_CHECKLIST.md) when the library moved here. Commit ids
in the carried-over rows are lingua_brevis commits for C and
shielded_transport_pigeon commits for Rust; "spec L…" line numbers refer to
the Cursus web protocol spec, chapter 3 (STP) and appendix W (Wirehair).
Where a row names an out-of-tree test rig of that time, it is described rather than linked.

## Audit vs Rust 1f3e2be

Audit of `core/` against `../stp_rust` v11.0.0 (shielded_transport_pigeon
1f3e2be) and PROTOCOL.md, 2026-12-19, branch c-audit. Method: every numeric
constant of the Rust sources (stp.rs, wire.rs, congestion.rs, fec.rs,
fec_pq.rs, pq_wire.rs, hello_backlog.rs, pool_window.rs, netwatch.rs,
native_sockets.rs, lockfree.rs; 342) looked up in the C sources; every Rust or
PROTOCOL.md commit since v7.0.0 (87a5023) traced to a C row below or to code;
the subsystems below read side by side (Rust function / C function), the
glue around them (outage, server buckets, limits) line by line; then the
timing matrix at the end. Status: **same**, **fixed** (diverged, fixed on
c-audit), **diff** (deliberate or needs a decision, unchanged), **missing**.
Rust lines are stp_rust/src at 1f3e2be, C lines core/stp unless named.

| # | behaviour | Rust | C | status |
|---|---|---|---|---|
| 1 | Packet header, nonce/epoch, AEAD, replay window 2^18 | stp.rs packet path, wire.rs | packet.c, epoch.c, stp_internal.h:35-51 | same |
| 2 | Noise IK handshake, 257-B offer (1..32), 8-B ServerHello, plaintext selector refused | stp.rs:44-90 | handshake.c, cx_stp.h:18-21 | same |
| 3 | pqIK3: KeyFetch, 448-B fragments, 30-fragment ClientHello, 513-B offer (1..64), key cache, migration | pq3.rs, pq_wire.rs, stp.rs | cx_pq3.c, pq_wire.c, pq_client.c, server.c | same (vectors, interop) |
| 4 | pqIK3 copy pacing 20 / 0.8 / 0.08 Mbit/s, 10 ms gaps (63f642e) | pq_wire.rs | pq_wire.c:8 | same |
| 5 | Handshake resend: first at +10 ms, then every 2.5 s; 30 s expiry | stp.rs retry_handshake | handshake.c:65-97, server.c:696-698, stp_internal.h:54 | same |
| 6 | Default application id | stp.rs:51-54: Crosslink 0x89444182b302528e; Cursus = 0xeb4cb1b1136a9855 (PROTOCOL.md:100-102) | cx_stp.h:38 `CX_STP_MAGIC2_CURSUS` 0xD6647F915C394A7C, default list assoc.c:541-552 | **diff: decision** (the deployed apps use 0xD664…) |
| 7 | Responder: listen identities, strict responder, duplicate ClientHello drop, hello backlog 1024 + slicing | stp.rs, hello_backlog.rs | server.c | same |
| 8 | Replacement limits: 32 live, 15 s lifetime, 64/s admission | stp.rs:7245-7265 | server.c:56-65 | same |
| 9 | Replacement ServerHello resends: own 64/s bucket (`replacement_responses`), refusal = dropped flight | stp.rs:7553-7590, 11511-11514 | server.c:591-626 | **fixed** 57174d1 (C shared one bucket with admission) |
| 10 | ACK format, ACK receiver scheduling/delays, ACK-of-ACK | wire.rs:100-330 | ack.c | same |
| 11 | ACK IP-ECN CE while the application receive ring is full | stp.rs:14394 | ack.c:200-214 | same |
| 12 | DSCP: AF21 on handshake/ACK/padding/keepalive, per-message DSCP for data, Apple SO_NET_SERVICE_TYPE | stp.rs:1457, 14146-14841; native_sockets.rs:253, 1664 | none: DSCP 0 everywhere (ECT(0) / CE only); no per-message DSCP in the API | **diff: decision** (QoS marking on the apps' networks, new API) |
| 13 | RTT sampling and smoothing, reanchor | stp.rs:16035-16122 | cc.c:327-358, cc_conn.c:49-100 | same |
| 14 | Congestion controller: RTT-seeded startup + startup trial retry (0ce7ee7), curve, delay rule, loss/ECN events, growth, local guard, app-limit | stp.rs:15738-16775, congestion.rs | cc*.c | same (read; cc_update_app_limit cc_conn.c:464 = update_app_limit) |
| 15 | Local-service reason bits WORK=1, LATE_CALL=4 | congestion.rs:1140 | stp_cc.h:66 | **fixed** b8ef2e3 (internal values were swapped/2; not exported) |
| 16 | Outage entry: 2 s ACK silence since first unacked send | stp.rs:14415-14430 | live.c:44-62, 201: max(2 s, 2·SRTT, SRTT+4·var), at most 10 s | **diff: decision** (PROTOCOL.md:351/411 lets implementations choose; C waits longer on long-RTT paths) |
| 17 | Outage probes: 250 ms first, ladder to 3.9 s, 32-entry ledger, proof age max(4 s, 2·RTT), 120 s expiry, BE DSCP | stp.rs:15405-15470 | live.c, stp_internal.h:50,56 | same |
| 18 | Outage enter/resume congestion state: resume rate = min(rate, initial); ≤1 s after startup resumes at the anchor; growth restart; startup stays done; losses before resume ignored; ACK pace, loss window, app-limit offset, TU probe failures cleared | stp.rs:15475-15483, 15604-15716 | cc.c:451-497 | **fixed** 358e6bd (C always took the anchor, uncapped resume rate, resumed growth instead of restarting it, never set `ignore_loss_before_seq`, kept the rest); test tests/stp_outage_cc |
| 19 | Outage resume: retained expiries shifted by the pause | stp.rs resume_outage | send.c:1131, 2448 (P4 floor at resume + hold) | same in effect (expiry + pause ≤ resume + hold) |
| 20 | Outage redial after 10 s silence | none (application) | stp_internal.h:57, live.c:208 | diff (C link API: links redial themselves) |
| 21 | Keepalive 5 s after last data send | stp.rs:15184 | live.c KEEPALIVE_GAP | same |
| 22 | TU discovery: rungs, 500 ms floor, 8-byte gap, 30 s bound, recheck, coarse retry, startup trial retry | wire.rs, stp.rs; PROTOCOL.md:1712-2047 | pmtu.c:16-404 | same |
| 23 | TU black-hole downshift: stall budget 1..30 s, 2 failures, 2 small acks, 10 s upward hold, outage resume restarts evidence | wire.rs:733-1230 | pmtu.c:16-26, 251; live.c:118-135 | same |
| 24 | Key epochs: rekey at 600 s, previous key kept 10 s | stp.rs | stp_internal.h:52-53, epoch.c | same |
| 25 | Frames, segmentation, identities, 1024-entry receive table, retire-for-room, 120 s backstop | stp.rs | reasm.c, coded.c | same |
| 26 | Receive-table gap rule max(4·RTT, 2 s) | stp.rs | reasm.c:255-275 bounded approximation (only lengthens waits) | diff (deliberate: no per-slot RTT history) |
| 27 | Receive memory: process-wide 4 GiB budget, connection cap formula, 8 decode workers | wire.rs:495-610, stp.rs:9759 | reasm.c:41 per association receive_max + 64 MiB; inline decode | **diff: decision** (no process-wide budget in C) |
| 28 | Receive maximum (runtime), app ring, RECEIVE_MAX events | stp.rs | cx_stp.h, reasm.c | same (C API shape) |
| 29 | Implicit protocol bounds (2 MiB unit, 32000 group, 116-B repair minimum, 10 ms ACK delay) | PROTOCOL.md:415-470 | stp_internal.h, fec headers | same |
| 30 | IK FEC: ε rule, design-loss risk (1 % floor, 15 % cap, ratchet, dup at 10 %), no RAND (3492cf2, dd47e6c) | fec.rs, stp.rs | fec_plan.c:532-1300, send.c | same (stp_fec_risk) |
| 31 | PQ FEC: Wirehair V3 WHV3K001, repair curve, slices (c223ea1), split symbols filling datagrams (683c8fd), backlogged rate time scale (6ff9e1f), app-limited slack (7a1d3b2) | fec_pq.rs, wirehair3.rs | wh3*.c, pqfec.c, fec_plan.c:938-1604 | same (stp_pq_plan grid bit-identical) |
| 32 | Rescue yield (a762f7f), P4 retain/forget, startup retention on by default | stp.rs | send.c:713, 841, 1131 | same |
| 33 | Send queues, fill_packet_with_dup, duplication flags | lockfree.rs, stp.rs | send.c:1797-1940, dup.c | same |
| 34 | Pool window (server multi-association pump) | pool_window.rs | pool_window.c | same (bit-identical) |
| 35 | Local caller-service limitation | PROTOCOL.md:2418-2472, congestion.rs | cc_ctl.c, stp_cc.h:66 | same after row 15 |
| 36 | Receive moderation, pacing wake (1b772c4) | stp.rs | rxmod.c, send.c | same |
| 37 | Network watcher, source probe, 30 s restart deadline | netwatch.rs, PROTOCOL.md:281-337 | net/netwatch.c, roam.c, stp_internal.h:55 | same |
| 38 | Sockets: buffers (FORCE first), DONTFRAG, ECN | native_sockets.rs:599-620 | platform/posix.c:300-344 | same; Windows keeps the system default (decided) |
| 39 | Socket batching | none | posix.c:348-367 UDP_GRO + recvmmsg | diff (receive-path performance only) |
| 40 | Threading: pump thread, FEC decode workers, prefetch copy chunking | stp.rs pump | single poll loop, inline decode | diff (deliberate, C API) |
| 41 | Public API | stp.rs NetworkThread | cx_stp.h links/events/listen | diff (own API; feature subset tracked in the rows below) |
| 42 | cx_stp.h header comment | — | cx_stp.h:20-24 | **fixed** 6665377 (described the pre-port AIMD sender) |
| 43 | Congestion accounting of non-data data-space packets (keepalive, outage and generic padding probes): in flight, ACK-hole and loss-timeout signals, only the upward TU probe exempt | stp.rs:15848-15960 (commit_connected_send), 14580-14615, 16190-16225; PROTOCOL.md:1871-1874 | send.c:2036-2047 tracks app data (TX_P_APP) and upward probes only; live.c:172 padding untracked; cc.c:29, 436 | **diff: decision**: a 1.5 s two-way blackout (interop matrix `blackout`) makes a startup, app-limited Rust server count its lost probes as a loss event anchored at 1.7k-6k pps (34 MB echo 7.5-40 s); C takes no event (about 3 s). Rust matches the spec text; the Rust behaviour is reported |
| 44 | Packets in flight / sent-record window: 262144 records, committed on demand | stp.rs:9015-9016 PACKETS_WAITING_ACK_CAPACITY (lazily paged, gate stp.rs:14947 `< CAPACITY - 1`), congestion.rs:938 | stp_internal.h:45-52 STP_SENT_RING, ack.c stp_sent_make/stp_sent_service (pages released 8192 behind the lowest pending nonce), send.c tx_make/tx_ring_trim, send.c flight_open, stp_cc.h:232 CC_WAIT_CAPACITY | **fixed**: C had a fixed 8192 ring preallocated per association (records are not overwritten in flight; flight_open gated app data at 8192-64 instead). At 200 ms RTT a C sender peaked at 8008 in flight; 200 MB IK echo 13.6 s, now 8.6 s with a 18-34k peak (Rust↔Rust 14.7 s, its own peak about 8.0-8.4k from congestion control, not a cap). |

Counts: 44 rows; same 29 (incl. row 19 in effect), fixed 5, diff 10 (5 need a
decision: rows 6, 12, 16, 27, 43; 5 deliberate: 20, 26, 39, 40, 41), missing 0.
No Rust defect found. Two Rust weaknesses are reported (row 43, and the startup history below): a sender still in
startup and app-limited exits startup at its app-limited ceiling when only its
probes are lost in a sub-outage blackout. Evidence: with the matrix blackout
(20 ms RTT, 1.5 s both ways) a Rust server logs `congestion event PACKET
DROPPED ... rate discovered: 1675..5958 pps now:I@0.9x`; with the same blackout
on c2s only (server probes survive) it takes no event and echoes 34 MB in
2.7 s, as C does both ways. Kept as a divergence pending Sam's decision.

Second Rust weakness (reported, Rust unchanged): Rust's startup growth only
counts delivered work from packets still in the MTU-recovery history,
`RECORDS = 4096` (3840 per-packet slots, stp_rust/src/wire.rs:737-740). It reads
them via `startup_receipt` (wire.rs:924; stp.rs:12938, 12993). When the
sequence span between send and ACK outgrows those 3840 slots, every receipt
reports 0 bytes. Startup progress then freezes (traced: progress stuck at
797 ms, rate fixed at 38.5k pps, about 8k in flight, not app-limited, no
`out_share` hold), although the delivery ceiling stands at 104k pps.
PROTOCOL.md:2522-2527 counts every unique positive ordinary DATA receipt at
its recorded UDP length, with no history window. C counts every receipt from
its tx record (cc.c:326, 262144 records since row 44), so C follows the spec.
Evidence, 200 MB IK echo at 200 ms RTT through a delay relay, harness resends off:
- Stock Rust↔Rust: 13.9 s (twice).
- Rust with RECORDS = 262144+256 (scratch build): 9.0-9.2 s, relay queue 11.7k.
- C↔C: 8.6-8.9 s.

Harness note: the Rust echo client (tests/stp_pq/rust_pq_peer.rs) resent
the whole message every 2 s without an echo, ignoring RESEND_SECS, and did
not report it. Any Rust-client echo longer than 2 s carried extra copies:
34 MB at 200 ms RTT made 3 resends, 131k datagrams against 33k. It now
honours RESEND_SECS like cpeer and prints `(N resends, ...)`. Rust-client
cells measured before this were inflated.

Open item, not resolved: a slow tail with a C client when the first 1204-byte
datagram is dropped. Setup: 34 MB IK echo, 20 ms RTT, lossy_relay
`--drop-size 1204`. C-client runs: 5 of 60 took 2.8-16 s (cc 3/30, rc 2/30).
Rust-client runs: 0 of 60 (cr and rr, max 1.38 s). Medians match (1.15-1.17 s).
In the slow runs the server's own early packets look ACKed late while the
C client sends in bulk:
- A Rust server ends startup by delay while still app-limited ("rate
  discovered: 5 pps", congestion.rs:531-563), so the echo crawls.
- A C server loses its 1204 trial and its resend, then bisects its TU down
  to 1199.
Both servers run the same exit logic (cc_delay.c:300-323, 425). The C ACK
policy (ack.c:49 ack_delay) matches Rust AckReceiver::policy. The C client's
pump passes stay under 4 ms; its send call takes 5 ms. With a tracing Rust
server the tail did not reproduce in 120 runs, so it is timing-sensitive.
Logs of slow runs: `KEEP_SLOW=SECS` in tests/stp_pq/bench.sh.

### Measurements (after the fixes above)

`tests/stp_pq/bench.sh`: one echo per run, 5 runs per cell, C with every fix
above, Rust 1f3e2be peers built by tests/rust_peers.sh. Pairs are
server then client (`cr` = C server, Rust client). No independent random
loss. Paths go through lossy_relay.py:
- direct: no relay.
- d20 / d50: 20 and 50 ms RTT.
- bneck: 20 ms RTT, 4 MB/s, 80 kB queue.
- blackout: 20 ms RTT, 1.5 s blackouts in both directions.
- drop1204: 20 ms RTT, the first 1204-byte datagram dropped.
- outage: 20 ms RTT, one 3 s blackout.

Cells show the median and, in parentheses, the maximum, in seconds.

| path | mode | size | cc | cr | rc | rr |
|---|---|---|---|---|---|---|
| blackout | ik | 10 MB | 4.520 (4.654) | 4.449 (4.758) | 4.584 (5.374) | 4.591 (4.722) |
| blackout | ik | 34 MB | 7.521 (8.855) | 8.476 (13.174) | 7.647 (7.703) | 8.992 (13.120) |
| blackout | pq | 10 MB | 5.765 (5.878) | 5.858 (6.478) | 17.093 (17.588) | 17.167 (17.670) |
| blackout | pq | 34 MB | 9.578 (9.687) | 10.266 (10.423) | 22.583 (23.461) | 23.098 (23.375) |
| bneck | ik | 10 MB | 7.651 (8.185) | 7.823 (8.275) | 7.055 (7.633) | 6.848 (7.954) |
| bneck | ik | 34 MB | 21.282 (21.767) | 21.495 (22.399) | 21.445 (21.924) | 21.857 (22.666) |
| bneck | pq | 10 MB | 14.086 (14.831) | 14.448 (14.949) | 14.310 (15.666) | 14.132 (14.929) |
| bneck | pq | 34 MB | 53.727 (53.727), 4/5 fail | 53.924 (53.924), 4/5 fail | 5/5 fail | 5/5 fail |
| d20 | ik | 10 MB | 0.553 (0.605) | 0.571 (0.613) | 0.566 (0.589) | 0.581 (0.670) |
| d20 | ik | 34 MB | 1.114 (1.215) | 1.149 (1.199) | 1.109 (1.258) | 1.132 (1.234) |
| d20 | pq | 10 MB | 0.540 (0.635) | 0.533 (0.538) | 0.545 (0.663) | 0.554 (0.717) |
| d20 | pq | 34 MB | 1.118 (1.186) | 1.163 (9.603) | 1.297 (16.439) | 1.135 (1.353) |
| d50 | ik | 10 MB | 1.276 (1.336) | 1.267 (1.268) | 1.292 (1.330) | 1.275 (1.304) |
| d50 | ik | 34 MB | 1.843 (1.849) | 1.862 (1.941) | 1.785 (1.804) | 1.793 (1.902) |
| d50 | pq | 10 MB | 1.261 (1.267) | 1.256 (1.258) | 1.260 (1.269) | 1.261 (1.263) |
| d50 | pq | 34 MB | 1.946 (2.046) | 2.032 (2.139) | 1.976 (2.002) | 1.995 (2.053) |
| direct | ik | 10 MB | 0.208 (0.211) | 0.660 (0.662) | 0.197 (0.203) | 0.630 (0.638) |
| direct | ik | 34 MB | 0.512 (0.525) | 1.009 (1.030) | 0.528 (0.567) | 1.004 (1.057) |
| direct | pq | 10 MB | 0.195 (0.223) | 0.561 (0.662) | 0.179 (0.188) | 0.605 (0.622) |
| direct | pq | 34 MB | 0.537 (0.703) | 0.985 (1.020) | 0.638 (0.759) | 0.990 (1.036) |
| drop1204 | ik | 10 MB | 0.631 (0.655) | 0.604 (0.623) | 0.607 (0.639) | 0.610 (0.650) |
| drop1204 | ik | 34 MB | 1.339 (10.251) | 1.256 (1.393) | 1.205 (1.287) | 1.266 (1.278) |
| drop1204 | pq | 10 MB | 0.867 (0.887) | 0.816 (0.822) | 0.856 (0.860) | 0.831 (0.838) |
| drop1204 | pq | 34 MB | 1.436 (9.261) | 1.415 (1.462) | 1.409 (1.611) | 1.507 (1.561) |
| outage | ik | 10 MB | 11.032 (14.280) | 13.093 (13.885) | 13.418 (13.626) | 13.569 (13.676) |
| outage | ik | 34 MB | 18.727 (19.132) | 18.934 (19.054) | 18.872 (19.003) | 18.908 (19.057) |
| outage | pq | 10 MB | 16.652 (16.876) | 16.713 (17.082) | 16.684 (17.785) | 16.906 (17.026) |
| outage | pq | 34 MB | 20.231 (20.550) | 20.594 (20.806) | 20.241 (20.484) | 20.436 (20.738) |

Reading:
- Medians agree within 10% across all four pairings in every cell except the
  three explained below.
- direct: the Rust *client* is about 3x slower whichever server it talks
  to (Rust↔Rust too, 0.63 against 0.20 s for 10 MB). This comes from the
  Rust client role on loopback, not from C. It is not CPU-bound.
- blackout pq: a Rust *server* takes 17 s at 10 MB and 22.5 s at 34 MB,
  against 5.8 s and 9.6-10.3 s for a C server. This is row 43.
- bneck pq 34 MB: about 54 s in every pairing. That exceeds bench.sh's
  60 s ECHO_SECS with its overhead, so most runs fail on the time limit;
  rerun with ECHO_SECS=150 to time it. pqIK3 through the 4 MB/s
  bottleneck runs at about 40% of IK in all four pairings.
- Tails, 1-2 runs in 5:
  - d20 pq 34 MB: cr 9.6 s, rc 16.4 s.
  - drop1204 34 MB, C client: cc 10.3 s (ik), cc 9.3 s (pq); see the
    open item above.
  - blackout ik 34 MB, Rust client: cr 13.2 s, rr 13.1 s.

Burst of small messages, `BURST_N=2000 SIZES=1000`, 3 runs per pairing:
- IK at 20 ms RTT: 0.26-0.42 s for every pairing.
- IK at 50 ms: 0.62-0.90 s.
- pqIK3 at 20 ms: 0.26-0.52 s.
- 8000 messages, IK at 20 ms: 0.55-1.04 s.

C has no per-peer slot cap below Rust's: 1024 live identities
(send.c:893), a 768-identity startup-retention window (send.c:837) and 4096
retention slots (send.c:35). One cc 8000-message run failed once with
other jobs running. `tests/stp_pq/burst_repeat.sh` repeats a burst and keeps
each run's logs; run alone, it gave 50/50 and 50/50 (cc IK), 20/20 (rc IK)
and 20/20 (cc pqIK3).

High bandwidth-delay path, through a C delay relay at 200 ms RTT, 200 MB IK:
C↔C 8.6-8.9 s (row 44); Rust↔Rust 13.9 s, limited by the startup history
(above).

## Rust parity history

| id | feature | status | evidence / note |
|---|---|---|---|
| 13.x | STP parity with upstream Rust STP v7.0.0 (87a5023) | done | min TU 175 (V7-1, 9b29608d2); idle backstop 120 s + retire-for-room on budget refusal (V7-4); debounced netwatch path checks, only broken links torn down (V7-7); per-association source pinning via one connected socket (V7-8). V7-2/5/6: see the send-path, early-encode and pool-window rows below. V7-3 checked, no change: with a vanished server the outage loop sleeps to its probe/expiry deadlines (host test: 156 wakeups in 10 s incl. ~110 1-ms loss timers in the first 140 ms, then ~1/s). Interop host tests (out-of-tree at the time): C client vs Rust v7 and Brevis servers, 1 B..6 MB, direct and through a lossy relay; in this repo the C <-> Rust interop is tests/stp_pq/interop.sh |
| 13.x | STP retire-for-room of segmented roots and units (V7-4) | done | f14aa1f84: segmented roots and kind-6 units are retired on table pressure and at the 120 s backstop, as Rust `retire_idle_for_room` stp.rs:7339; tools/stp_retire_room_test.c; interop 97efa8af4 |
| 13.x | STP standalone library, OS netwatch, source pinning (V7-7/8) | done | ffab57b90, e299a279d: build_stp.sh builds libcx_stp for Linux/macOS/Windows; OS watchers rtnetlink / PF_ROUTE / iphlpapi (cx_netwatch.h, cfg.netwatch; Android/iOS keep the app shell's events), 5 s fallback poll without one; IPv4 link-local sources pin the interface (Rust native_sockets.rs send_to_from). Tests: build_stp.sh test (netwatch_test, pin_test), tests/stp_platform/netns_live.sh |
| 13.x | STP responder (cx_stp_listen, cx_stp_server.h) | new | a2ee9a357, 55004ec4a: many associations per UDP socket, bounded initiation backlog after data, duplicate ClientHello drop, replacement limits, deadline-heap pump; per-stp ALPN list (cfg.alpn, 40525ea9e). tests/stp_server/run.sh (C in-process, 100/400 peers; Rust and Brevis clients) |
| 13.x | STP runtime receive maximum per association (dynmax) | new | 22b55752b: cx_stp_try_receive_max over an app->pump ring, CX_STP_EV_RECEIVE_MAX; cfg.receive_max_default; cx_stp_close_exact. tests/stp_rmax/run.sh (incl. interop peer) |
| 13.x | STP Rust-parity send path: Wirehair FEC repairs, adaptive FEC planning, P4 forget cap (V7-5), Rust congestion controller | new | 396e7dfc5, 0a50be128, 0af3a10c1: UnreliableSendBuffer port (proactive/tail/top-up repairs, target duplication, P4 retain/rescue/forget), fec.rs planning (tools: fec_plan_cmp identical), congestion.rs port replaces C's own cc/pace |
| 13.x | STP V7-2 early encode | new | 0cfd1f470: the encoder starts with the unit and is time-sliced in the pump (400 µs per tick, 500 µs retry while building). Next-segment prefetch is taken over by `start_segment` when the geometry matches. Repair symbols are byte-identical to Rust (`wh_encode_identity`, whole and sliced). Streamed sources are not prefetched. |
| 13.x | STP V7-6 pool window | new | f141b3fc9, 594735755: the C server's multi-association pump runs `pw_pass`, the pool gate, floor/handoff per Rust 87a5023 (server.c `pool_pass`); ACK-only datagrams exempt from the pool window per Rust ff2a99b (2680a6faf); pool_window.c bit-identical to Rust over 300 random scenarios (pool_window_cmp). Measured against a Rust server on a netem rig with C and Rust clients. |
| 13.x | STP listen identities (dynamic listen identities) | new | fc031696c (client half 674eefc7c): cx_stp_listen opens the socket only (no identity, port 0 = OS picks); cx_stp_try_listen goes through the control ring into a 64-slot table; cx_stp_stop_listen is immediate and cannot fail (atomic per-slot stop stamp = records admitted); several identities listen at once; hellos (new, replacement, simultaneous) are answered ONLY by listening identities (SPEC.md strict responder rule 2026-12-16; strict-c): associations survive stop_listen but the peer cannot replace/re-key them; cx_stp_connect names its from identity. pqIK3 hellos: see the pqIK3 row. tests/stp_server test_listen, test_replace(stopped); interop both ways vs Rust 87a5023 |
| 13.x | STP API parity: send queues, rate limits, counters, stats (Rust lockfree.rs SendQueueConfig/Stats, congestion.rs RateLimits, stp.rs ConnectionStats/NetworkThreadStats) | new | cx_stp_config.send_queues + cx_stp_send_q / cx_stp_send_source_q: per-queue high-water (queue_bytes_default 4 MiB, queue_bytes[i]), global (send_global_bytes, max(64 MiB, 4x)), max_queued_messages 65536; each queue is a separate sender as in Rust (stp_tx.h `tx_sq`: own message being framed, active/suspended/rescued FEC unit, retained units and rescue FIFO, budget root, P4 state, segment prefetch, a 1/send_queues share of the retention quota; FEC slots and package ids shared), interleaved frame by frame by send.c `fill_packet` = Rust `fill_packet_with_dup` (key (debt, fill_tier, scheduled_bytes), round robin from the queue after the last served, debt = more than a packet ahead of the service clock, idle queues catch up to the clock, `can_emit`/`fill_tier` per queue); exposure B0/E divided by the queues with unsent data (Rust ExposureSnapshot.queues); P4 newer-message forget per queue. Head of line (tests/stp_api `test_queue_head_of_line`, 2 MB on q0 then 1 kB on q1 at 100 pps on loopback): 1 kB delivered after 1 packet, 13-50 ms (Rust same scenario 17 ms); before: 4.2 s, after the whole 2 MB. As in Rust a packet carries at most one FEC symbol (fill_tier), so a unit laid out before the TU grew no longer packs several symbols into a packet. `cx_stp_set_rate_limits` (any thread, also cfg.rate_limits): out_per_connection / out_total over initiated links and server peers (one cc_out_total, `stp_rate_links`), in_per_connection / in_total CE-mark via `cc_receive_cap_admit` (packet.c). `cx_stp_get_counters` (sent, received, send_dropped_unknown/oversized/invalid_queue, send_head_blocked, hello_queued/duplicates/backlog_full, network_events/checks/teardowns; receive_dropped_full / inbound_refused_full stay 0: delivery is a synchronous callback), `cx_stp_get_network_stats` (loop iterations, max gap, gaps over 1/10/100 ms; no kernel_rx_drops), `cx_stp_stats` gains the ConnectionStats subset the core tracks. Test tests/stp_api/run.sh (ASan+UBSan and -O2). |
| 13.x | STP responder handshake slicing + static key cache (Rust hello_backlog.rs, d32ae85) | new | server.c `hello_service`: each queued ClientHello takes two slices (`hello_read`: first Noise message, two DH; `hello_accept`: negotiate, replace/create, ServerHello), run after the pass's data for as long as the rest of the pass took since the last slice (clamped 0.25-2 ms, real clock), or one slice every 4th pass while the receive batch came back full; the hello being read counts for duplicate suppression. Backlog default 64 -> 1024 (Rust HELLO_BACKLOG); handshake_budget 0 = quantum only. Static public keys: listen identities keep theirs, initiator identities use a 4-entry cache (`keyc`). Test: tests/stp_api burst (200 initiations: 2.2 s, 0 backlog full; before 5.0 s, 284 full), stp_server many 100/400, stp_pq. |
| 13.x | STP pqIK3 (post-quantum handshake, PROTOCOL.md "pqIK3", Rust stp.rs/pq3.rs/pq_wire.rs) | new | Crypto (e94d2fe80): core/crypto/cx_pq3.c (X25519 + ML-KEM-768 + HQC-128 IK pattern, BLAKE3 transcript), cx_mlkem768.c / cx_hqc128.c / cx_blake3.c over vendored mlkem-native v1.1.0, HQC v5.1.0 reference, BLAKE3 1.8.9 C (core/vendor/PROVENANCE; HQC's Karatsuba leaf uses PCLMUL/PMULL when the CPU has them, else the reference loop). KATs: C2SP CCTV ML-KEM accumulated 100/10000, ShieldedLabs hqc-v5.1.0 xcheck 256/256 (both multiply paths), Rust tests/pq3_vectors.txt; C-written vectors via tests/pq3/pq3_test.c -write. Transport: stp/pq_wire.c (448-B fragments, strict decoders, 3-copy pacer, token buckets), stp/pq_client.c (KeyFetch, ClientHello flight with whole-flight restart, ServerHello reassembly, key cache LRU 1024, `cx_stp_pq_add_peer`), server.c pq block (reassembly table 64 MiB with earliest-expiry eviction, KeyFetch answers with per-IP/global buckets, pq backlog, 256 hellos/s, ServerHello flight stopped on confirm, BLAKE3(msg1) delayed-duplicate dedupe, simultaneous initiation by id, confirmed initiator blob cached). API: `cx_stp_connect_pq(s, ep{key=id}, seed128)`, `cx_stp_try_listen_pq(s, seed128)`, `cx_stp_stop_listen(id)`, CX_STP_R_KEY_FETCH_FAILED, server stats pq_*. Connected event: handshake_hash = h, upper 32 bytes zero. CPU per handshake (all four messages, x86-64 ferreum, 50 rounds): C 2.3 ms (gcc -O2) / 1.7 ms (clang), Rust 6.1 ms (`cargo test --release pq3_timing`); identity keygen 0.15 vs 0.37 ms; reference multiply 19 ms. Tests: tests/stp_pq/run.sh (KATs; C pq clients vs C server: KeyFetch, cache, add_peer, KeyFetch failure at ~1.4 s, self-connect, mixed IK+pqIK3 identities, stop_listen, 100 clients ASan and 400 at once -O2, server backlog). tests/stp_pq/interop.sh: C and Rust (a scratch `pq_peer` example on shielded_transport_pigeon 4213239) in all four client/server pairings, cold cache, 40 echoes 1 B..60 KB, 0% and 5% random loss: all pass, handshake hashes equal. NDK 29 (4 ABIs) and zig (macOS arm64/x86_64, Windows) build -Werror and link. Hourly self-migration (Rust PqMigration, service_pq_migration, pq_migration_reply): `cfg.pq_migrate_ms` / `pq_migrate_timeout_ms` (0 = 3600 s / 30 s); the connected initiator keeps the peer keys (a->pqm) and sends a fresh ClientHello from the association's own socket offering only the live application; ServerHello fragments for its hs_id are taken before the live path; on success `stp_assoc_successor` builds a fresh association on the same link and socket (new generation, nothing carried over), the old ends DISCONNECTED(REPLACED), then CONNECTED with the new hash; a ServerHello that does not decrypt restarts the flight; timeout or another application fails silently; skipped while a redial candidate exists, in outage, or over an I4T6 bridge (not supported). Tested: test_stp_pq migrate (two migrations, both sides REPLACED then CONNECTED, traffic across), interop.sh at a 300 ms interval with 400 echoes: C client against Rust and C servers and Rust client against the C server, at 0% and 5% loss; client migrations equal server REPLACED counts. Not run: the PMULL path on real arm64 hardware, iOS (build_apple.sh needs Xcode). |
| 13.x | STP pqIK3 64-id magic2 offer (flag day, Rust shielded_transport_pigeon 10.0.0, 846237681) | done | pqIK3 only: the encrypted application offer is a count byte 1..64 + 64 LE u64 (513 B, 529 encrypted), ClientHello body 12724 -> 12980 B, still 30 fragments (padding 296 -> 40); Noise IK keeps 257 B / 1..32 / 359-B ClientHello. CX_PQ_OFFER_BYTES/CX_PQ_OFFER_IDS (cx_pq3.h), CX_NOISE_OFFER_IDS (cx_crypto.h); stp_offer_build/parse/has take the slot count (handshake.c); cfg.alpn up to 64; cx_stp_connect (Noise IK) with more than 32 configured ids returns CX_E_ARG (no truncation); the responder parses 64 slots for pqIK3, 32 for IK. Tests: test_stp_pq offer (codec at 64/32, 64-id pqIK3 connect picking the 64th, IK 64 ids = CX_E_ARG, IK 32 ok), tests/pq3 against the regenerated Rust pq3_vectors.txt and pq3_pre_offer64_hello.txt (old 12724-B hello refused raw and zero-padded), live C<->Rust hs_interop with the common id in slot 64 both ways. |
| 13.x | STP rescue fairness (sender repair starvation) | new | core/stp/send.c `rescue_yield`: when a symbol of the unit being rescued is lost, its replacement repair is still planned (loss top-up), but the unit gives up its rescue turn and rejoins the ready order behind the other ready units; with none ready it continues. No wire change. Same rule in Eight (the_browser 649ca133), Brevis and Rust. Fixes a deadlock where a unit refused for receive room (every symbol lost, n growing) kept the rescue forever and starved the units holding that room. tools/stp_rescue_fairness_test.c (old: picks 40 0 0, fixed: 34 3 3) |
| 13.x | STP pump wait while sending | done | `cx_stp_poll` returns true when its pass made progress (read a datagram, served a handshake, sent a data/repair packet: Rust pump `should_sleep = false`) or data waits with cwnd open and the next pacing slot is under 50 µs away (`STP_SPIN_NS`); `cx_stp_next_deadline` then returns 0. The engine loop (threads.c), `stp_cxfer` and `stp_page` run the next pass without a wait or poll syscall; other loops honour it through the 0 deadline. Idle CPU unchanged (400 idle server peers 4.4–4.5% vs 4.7–5.1%; idle client 0.02 s per 20 s). Per-packet CPU: 4-block ChaCha20 now also under GCC, 8-block AVX2 chosen at run time (`cx_chacha_level`, RFC 8439 vectors: tools/stp_test/chacha_vectors.c), vector `wh_xor`, FEC slice reads the clock only around encoder steps. Remaining gap on the loopback relay (~45 vs 59 MB/s, 50 MB) is congestion response at the relay's drops, not CPU: a faster C sender overflows the Python relay's socket buffer and drops to ~33 MB/s; on a netem 400 Mbit bottleneck C 30–31 vs Rust 37 MB/s before and after. |
| 13.x | STP congestion response at relay drops (the gap above) | done | Traced rate/window/loss events on both sides for the same runs. The loss response (apply_loss_congestion, discovery rate, ACK-hole and timeout grouping) is the same as Rust's. Burstiness was not the cause either: C paces mostly single packets (Rust sends runs of 4–7). The gap came from the harness. `stp_cxfer` filled and hashed the 50 MB message after connect, and the core runs on the caller's thread. The first ACK therefore sat unread for ~75 ms, and that stretched first RTT sample seeded startup (`startup.rtt_ns`). The ramp then doubled every 75 ms, and the first relay drop anchored at `startup_backoff_rate` (the rate one stretched RTT earlier, ~50k pps) instead of the growth ceiling (Rust: backoff unlimited, anchor ~150–220k pps). In C that cut the window to ~85 packets at 33 MB/s. Fix d8514ae3f: messages are prepared before connect, and timing excludes the fill, as in Rust's peer. Port bug found by the same traces: C never kept `cc_rate_upps` (Rust `stats.cc_rate_upps`, set every send tick stp.rs ~11236, zeroed on outage entry). As a result the discovery clamp, delay resync, COMPETE's event and the cc_ctl pacing clip never ran. Fix 0e6d121d5. Relay, MB/s, 3 runs each, Rust / C before / C after: 50 MB 0% 54.6 / 29.4 / 50.2; 20 MB 0% 51.5 / 34.4 / 56.5; 50 MB 2% 2.42 / 2.22 / 2.23; 20 MB 2% 3.00 / 2.15 / 2.79. netem 30 MB upload: 400 Mbit 35.1 / 31.4 / 36.7; 100 Mbit 20 ms 7.40 / 8.5 / 8.6. Brevis keeps `actual_rate_upps` each tick (connection.lbc:933), so it has no such bug. The C server echo path (~7 MB/s at that point) is the next row. |
| 13.x | STP server pump wait while sending (echo path) | done | A Rust client uploads 50 MB and `stp_srv_peer` echoes it through the loopback relay. Traces (per-pump spin reasons, embedder wait histogram) showed the peer's pump running at every pacing slot and asking to spin (slot < `STP_SPIN_NS`), yet the server polled it only every other pass. `s->spin` lasts one pass. The next pass found the slot not yet due in the deadline heap, served nobody, cleared `spin` and returned the slot as the deadline. `stp_srv_peer` waited for it with `poll()` rounded up to 1 ms, cut short by ACKs to ~0.7 ms. So ~1300 pumps/s × the 4-charge pacing cap gave 24k pps; startup could not grow faster than it was allowed to send. Fix: each served peer remembers whether its service asked to spin (`stp_link.spin`). `stp_srv_poll` keeps `s->spin` while such a peer's slot is the heap's earliest deadline and under `STP_SPIN_NS` away (server.c, end of `stp_srv_poll`). This matches the client pump, which serves its links every pass, and Rust, where a sending connection never waits for the socket. `stp_srv_peer` waits with `ppoll` at ns resolution, like threads.c and Rust's pump. Relay 50 MB 0%, upload+echo seconds, base / new / Rust echo server (793532b, 10 runs): base 7.7–8.7, Rust 1.53–1.69. New: 1.56–2.7 in 6 of 10 runs, ~5.7–6.2 in 4. 20 MB 2%: base 13.4–17.2, new 13.7–17.3, Rust 16.4–18.7. Download (C stp_page server, Rust client, 50 MB): 41–43 / 51–64 / 56 MB/s. Idle 400 peers: 4.68–4.73% / 4.75–4.90%. Open: the ~6 s runs are a shared congestion-control case, not the pump. The C echo paces at its startup rate, 80–120k pps, and overruns the Python relay's socket (Udp6RcvbufErrors 30–160). Rust's allowed rate also reaches 220–240k pps, but its echo sends slower and drops nothing in 9 of 10 runs. The loss then anchors at the ACK-capacity estimate (`cc_conn.c` / Rust `apply_loss_congestion`). Both sides open that 1 s bucket at the first ACK after connect (cc_ctl.c `cc_ack_capacity_acknowledged`, Rust congestion.rs `AckCapacity`), long before the echo. So it averages in the quiet upload time: ~5k pps, then linear growth. |
| 13.x | STP ack-capacity bucket clock (the open case above) | done | Spec fix (a), Rust 7a9fe19: the loss-anchor cap's 1 s buckets counted idle time, so after a quiet upload the echo's first loss anchored at a few pps (C 1 pps, Rust 3 pps in traces) and grew linearly for seconds. The bucket clock now runs only while the sender is data-active (`tx_cc_data_active`): cc_ctl.c `cc_ack_capacity_data_active`/`cc_ack_capacity_acknowledged`, fed from cc.c at each ACK and in `tx_cc_tick`; a bucket closes at the first ACK after 1 s of data-active time. Test tests/stp_ackcap. Netem 200 Mbit/300 pkt, 20 MB upload+echo: 14.2/2.6/2.5 s -> 2.5/2.5/2.7 s. Relay 50 MB echo: 5.1/1.7/1.8/1.7/2.5 -> 1.8/2.0/1.8/1.9/1.7 s. |
| 13.x | STP IK FEC risk model (Rust ik-risk 3b0b945, PROTOCOL.md "Design loss and risk") | new | c8a4c819f: IK uses the design loss p = clamp(max(p_rate, p_queue), 1%, 15%) (`fec_pq_p`; cap 30% -> 15% per Rust dd47e6c); duplication at p >= 10% plus the hold latch; the risk rate is the measured backlogged send rate over F = SRTT + 10 ms (min of the last two windows, valid 2F; `fec_risk_send`), else per-root app-limited admission (`fec_root_send_rate` + root slack); risk-anchor ratchet and app evidence fed by the CC ACK delivery sample, reset by accepted congestion events; per-segment re-sampled admission; tail at the current p; RAND off. IK keeps its epsilon-rule unit planner (no PQ curve/slices). tests/stp_fec_risk/run.sh (Rust risk_ratchet_tests + smallrisk_tests). Not ported: risk traces, RiskAdmission.slow (PQ only) |
| 13.x | STP PQ repair planning (Rust b0547a2, PROTOCOL.md "PQ repair curve") | new | 443c97350: fec_plan.c ports the PQ curve (no repair in a root's first 512 B/p, E = p x bytes / S, blended into the epsilon rule mean above K = 200 via ln_det, fully at 1000), `fec_pq_resolve`, the truncated-sum guess-and-refine planner up to K = 60000 (`fec_pq_reserve`, `fec_plan_with_policy_max(pq)`), unit plans (`fec_pq_plan_at_unit_admission`, `_slices`), the PQ tail (`fec_pq_tail_plan`), planning slices (`fec_pq_slice_symbols` clamp(rate x SRTT x S, 64 KiB, 1 MiB), `fec_pq_slice_open/advance/settle` = stp.rs pq_slice_advance/settle), `fec_symbol_loss` + `fec_adaptive_set_pieces`, the slow-root admission flag and per-root trace (`fec_trace_root/proactive/tail`). API for the PQ send path documented in stp_fec.h; send.c does not call it yet (no PQ units there). IK plans unchanged (fec_plan_cmp identical). tests/stp_pq_plan/run.sh: Rust tests ported, K = 60000 plan 3-42 us at -O2, 60937-line C-vs-Rust grid bit-identical. Cap 15% (Rust dd47e6c, FEC_PHI_PQ 0.15): pq_rust.sha256 regenerated from dd47e6c, grid bit-identical again. |
| 13.x | STP PQ FEC wire + piece trains (Rust b0547a2, PROTOCOL.md 1265-1458; gaps 2,3,4,6,8 of the 11.0.0 PQ report) | new | 49fd362ce: core/stp/pqfec.c + stp_pqfec.h (S code (c+1)*64 in 576..16384, 32 MiB units, K <= 60000, unit_index extents, symbol_for_room/payload, pq_symbol_bytes/piece_train/pieces_per_symbol, piece_plan/range, split, PieceAssembler: 64 held, 1024 nonces back, forks dropped); core/stp/wh3.h = Wirehair V3 codec interface (encoder begin/step/ready/encode, decoder bound/new/decode/recover, plan-cache hooks) with wh3_stub.c: SYSTEMATIC ONLY (source ids copied; repair ids refused by the encoder, ignored by the decoder). d176e4d69: receive (frame.c read_frame_pq: kinds 4/6 PQ headers, kind 5 / bad code / bad extent skipped; pieces held and reassembled before the frame loop, one 45056-B receive-budget reservation, refused = withheld; coded.c PQ layout checks incl. valid_pq segments and K = 1 only for a message's last unit, the K = 1 repetition code decoded, wh3 decoder for repairs); a->pq + stp_tx_set_pq: pqIK3 starts at TU 448 (175 floor kept). ca4e11afa: send (send.c: PQ units of 32 MiB at S = pq_symbol_bytes, plain fragments when the message fits one symbol, S re-chosen on TU shrink with the extent kept, PQ kind 4/6 headers, repetition-code repairs, a repair the codec cannot make ends the repairs (n = next_id); trains: the first piece the datagram's only frame, continuations next (0xC0|gap, padded), abandoned on gap > 15 or a smaller TU; ledger on the first piece's record: items settle once every piece resolved, delivered only if all acked; fec_pq_slice_open/advance/settle, fec_pq_plan_at_unit_admission, fec_pq_tail_plan, fec_adaptive_set_pieces, fec_trace_proactive/tail; no prefetch for PQ); stats pq_piece_trains / pq_piece_trains_abandoned. IK paths unchanged. Tests: tests/stp_pq_frames (Rust fec_pq.rs tests: codes, limits, pieces, symbol_for_payload table 175..700, round trip any order, gaps, loss/dup/missing-first/fork, too-old, 64-held, kind-6 trains, stub codec; ASan+UBSan and -O2), stp_pq, stp_api, stp_server, stp_fec_risk, stp_pq_plan, stp_rmax, stp_tail_stall pass (gcc). Interop (interop.sh SIZE/LOSSES/NO_MIG/MAXLEN; Rust pq_peer scratch build of b0547a2): 100 B, 20 KB, 1 MiB x 10 echoes, all four pairings, plain loopback and with the TU pinned at 448 (relay MAXLEN=448: 13650 trains per 10 MiB, none abandoned); 34 MB (segmented) with PQ_PEER_MAX=64 MiB: all pass. NOT DONE: Wirehair V3 (gaps 1, 5): with the stub any lost source symbol of a K >= 2 unit is never recovered (the sender's repairs stop, the receiver ignores Rust's); seen as stalls/message resends whenever datagrams drop (5% relay loss, kernel buffer drops on large bursts). Not ported: Rust's PQ prefetch copy chunks; C validates a PQ symbol's layout before the admission-limit disconnect (Rust checks admission first). |
| 13.x | Wirehair V3 codec in C (Rust b0547a2 src/wirehair3*, upstream catid fab0d13, PQ profile WHV3PQ26) | new | e3044a337/42afb9cb9/a69f40c52: wh3_prf (parameter schedule, SipHash PRF keys incl. PQ m1=0, supports, precode/tags, resumable precode job), wh3_kernels (+ NEON/PMULL, runtime detect), wh3_fr; tests/stp_wh3_leaf (2683-line Rust reference dump, identical). 6bbdff769: wh3_tape/gj/pencil/solver, wh3.c codec top level (plan refcount, encoder, EncoderPlanJob, in-place/deferred decoder with and without plan) and the wh3.h layer (LRU plan cache, sliced encoder, deferred in-place decoder, inline solve <= 256 KiB); wh3_stub.c removed; wh3.h: decoder_new takes the unit output buffer, new set_deferred/pending/run/out; coded.c stp_rx_decode_service (250 us slices). Tests: tests/stp_wh3 golden 8/8, Rust oracle 954 lines identical; stp_pq_frames real-codec loss test; STP suites pass; C<->Rust pqIK3 interop at 5% loss recovers via repairs (400 KB x10, 0 resends). The stub note in the row above is superseded. NOT DONE: PQ prefetch copy chunks; NEON not run on hardware; 3 MB x6 at 5% interop times out (Rust<->Rust too, not codec). |
| 13.x | Wirehair V3 codec in C updated to upstream WHV3K001 (catid 431f9c4; Rust stp_rust/src/wirehair3*, wh3-k001 77129d7..1ca1147, merge 8704c3d) | new | c-wh3 59c9594: PRF keys m0 = profile, m1 = seed \| K << 32 (wh3_prf_derive_prf_keys_konly; STANDARD/PQ profile ids are aliases of WHV3K001 = 0x574856334B303031); K <= 128 parameters (h = 32, s/p/tag_m/c0/degree rule), 2-word Lehmer LDPC sampler for K <= 63; Pc16 ends at K 58368, K 58369..60000 regime E with 32-bit column ids (wh3_col = uint32_t everywhere, peel row state 64-bit); wh3.h API unchanged. 835ebc5: tests/stp_wh3 checks stp_rust/tests/data/wirehair3 directly (golden 21/21 K 2..60000) plus test_upstream.c (upstream boundaries 21 K incl. 58368/58369/60000, byte-exact K 63/64 packets, 9 decode + 2 bad-seed witnesses, pq_vectors 88, adversarial 132 scenarios per push incl. K 58369/60000 using adv_gen id lists written by rust_peers.sh); oracle_ref.txt and stp_wh3_leaf/ref.txt regenerated (gen_ref.rs on the K-only API, u32 column hashes); stp_pq_plan grid unchanged (codec-independent, 60937 lines identical). Decode success (S 64, PQ descriptor, 5/30/70/100% source loss): K 64/128/1000 x400, K 60000 x300 all decoded at K. Speed (S 1216, old -> new): K 128 decode +31% (h 24 -> 32, as Rust +29%), K 10000/60000 within 3%. Interop (interop.sh, Rust pq_peer from stp_rust via rust_peers.sh, ports 441xx): 20 KB and 1 MiB x10, all four pairings, loss 0 and 0.05: all pass, hashes match. NOT DONE: cross builds (no zig/clang/mingw/aarch64 gcc on this host), NEON not compiled. |
| 13.x | STP congestion/pacing parity with Rust main (7754530, 87a5023 grant, 0554cbe, 9361d65, b85a745, 4e1fed8, 2eda6c0, CE reaction) | new | Branch stp-c-cc. Loss-anchor cap = max(bucket capacity, last 4 recent acknowledged-rate windows of RTT+max ACK delay in data-active time) (cc_ctl.c `cc_ack_capacity_loss_cap_upps`, tests/stp_ackcap). Pacing grant idle also while refused at the pool gate. Batched pacing: quantum base RTT/8 in [250 us, 1 ms], batch <= 64 KiB, backlogged credit cap batch + 1 ms of rate, service grace 1 ms; a pacing-limited peer wakes when a batch has accrued (>= 250 us, `tx_cc_when`), the `STP_SPIN_NS` spin of the pump-wait row above is gone (tests/stp_pacing). Receive moderation: rxmod.c, sockets unwatched (events 0) for a 250 us..1 ms hold during steady inbound streams on paths with min RTT >= 2 ms (tests/stp_rxmod; not exercised by the loopback suites). Network watcher read at most once per ms. CE feedback on ACKs is a congestion event (cc.c, tests/stp_ce); IP CE on the ACK itself waits for the IP ECN port. |
| 13.x | STP startup retention, on by default (Rust 7871f9f..7abfb2d, PROTOCOL.md "Startup retention") + live identity cap | new | e8dedb0, live cap bb796d1 (this repo): until the first congestion event every message is retained until delivered. FEC units take a lease of the queue's retention quota from their start (64 MiB / 4096 units over the queues; quota taken at the seal and kept by P4 units too), survive a newer message, are topped up to k + 2 receipts over 8 rounds when a source symbol was lost, and are forgotten when delivered or at their own forget cap; single-datagram messages are resent whole and unchanged (tag package << 64 \| ordinal), ahead of repairs and new messages, up to 8 times, a late receipt cancelling a queued resend; queues with such work are scheduled first; the id window holds new wire identities to 768 past the oldest retained unit with no acknowledged symbol; a start with no quota room waits (app-limited); stalls adding up to 1 s end retention and lift the window; `STP_STARTUP_RETAIN=0` turns it off; diagnostics `cx_stp_stats.startup_retain`. P4 moved to Rust's per-unit model (own expiry and last commit, delivered rule for every retained unit, late receipts of datagrams declared lost counted, forget gate without an outage exemption). Live identities (Rust `PackageAllocator`, 1024: every FEC unit, a segmented root while referenced, a plain message while framed): a start or a TU-shrink restart finding none waits, a stall (`blk_id`) while startup-retained units hold them. Tests: tests/stp_startup_retain (white box over send.c, mirrors the Rust startup_retention_* unit tests plus the identity cap; ASan+UBSan and -O2); tests/stp_rmax now expects the withheld single-datagram message to be resent after the raise, as Rust. |
| 3.16.2 | Outage probe gaps jittered (Rust a3d8208, `OutageState::probe_sent`) | new | core/stp/live.c `outage_gap`: each gap of the 250 ms * 2^k / 3.9 s ladder is step - step/4 + splitmix64(now) % (step/2), i.e. [3/4, 5/4) of the step, with Rust's splitmix64. The exact ladder phase-locked onto periodic (50 ms) burst loss, so once one probe hit a burst every later one did and the outage never ended. Test: tests/stp_outage_jitter (splitmix64 vectors, the gap range and formula, a ladder started in a burst window leaves it). |
| 13.x | PQ startup geometry hold + Rust startup geometry guard (Rust 0ff7628, PROTOCOL.md "PQ FEC" / "Startup geometry hold", "TU discovery" guard paragraph) | new | Guard: C ended it when the 1204 trial was *issued* (`!pm.init_done`); now core/stp/pmtu.c `pm.guard` follows Rust `GeometryGuard` (FIRST until the 1204 trial resolves; promoted to 1204 below the ceiling -> PROMPT until the 1452 trial goes (SECOND) and resolves; anything else, TU at the ceiling, the prompt trial not due at once (`tx_pmtu_guard_refresh` each service), a TU shrink, or outage entry (live.c) ends it for good). It also keeps the generic probe out of idle (`stp_tx_has_work`, Rust `generic_probe_idle`). Hold: send.c `pq_geometry_hold` in `start_message`: pqIK3 + guard + K = ceil(min(len,C)/S) > 8 with S = pqf_symbol_bytes(min(len,C), payload, len > C ? 29 : 20) -> the message stays at the queue head (with all behind it), `pq_held` makes the queue not unsent (`sq_held` in `sq_unsent`/`data_work`: application-limited); cut when the guard ends, no new timer. tests/stp_pq_geometry (loopback relay, fixed delay, one targeted drop): 2 MB PQ at 40 ms RTT 2921 -> 1583 datagrams (Rust 2907 -> 1674); first 1204 trial dropped: delivered in 0.44 s; IK 2 MB 1637-1646 before, 1625-1640 after. |
| 13.x | Lost first 1204 startup trial resent once, promptly (Rust 0ce7ee7, aa488c4; PROTOCOL.md "Startup trial and initial unit assessment") | done | C has no Startup enum (Candidate = `!pm.init_done`, Prompt = `pm.prompt`); `pm.retry` (core/stp/stp_tx.h `TX_RETRY_*`) carries Issued -> Retry -> RetryIssued. core/stp/pmtu.c `tx_pmtu_resolved`: a declared loss of the first trial (size min(1204, ceiling), above the current TU, not pre-shrink) sets Retry, records no failed-size bound, counts no failure, leaves the guard at FirstTrial; `choose` plans the resend at the last upward send (no 500 ms floor, hold and other gates kept); `upward_issued` moves it to RetryIssued; its success -> Prompt + guard PromptSecond, its loss -> the ordinary bound + failure, guard Done. `tx_pmtu_startup_cancel` (outage entry in live.c, shrink) and TU at the ceiling (`tx_pmtu_guard_refresh`) drop it; `tx_pmtu_assessment_unresolved` keeps send.c `tu_unresolved` (PQ geometry hold, IK cap) through the retry. Test: tests/stp_tu_retry (the four Rust lost_startup_trial_* / startup_cancel tests, ceiling/downshift cancel, pqIK3 448 after two losses). tests/stp_pq_geometry measure takes STP_GEOM_BLACKHOLE. Interop at 20 ms RTT, first 1204 dropped each way: C client resends 52 ms after the drop and reaches 1452 at 92 ms (Rust<->Rust 52 / 93 ms); 10 MB echo, 5 runs: IK C<->C 0.68-0.81 s (Rust 0.66-0.75 s, C before 2.0-9.6 s with resends), pqIK3 C<->C 0.90-1.17 s (Rust 0.85-0.89 s, C before 1.11-1.19 s at TU 1015). |
| 13.x | UDP socket buffers (Rust native_sockets.rs; Eight defect of 2026-12) | done | Defect: C asked for 4 MiB with the plain SO_RCVBUF/SO_SNDBUF only (posix.c cx_udp_open and cx_udp_bind, win32.c both opens), so on Linux the kernel capped it at net.core.[rw]mem_max even when privileged; the server socket asked for 8 MiB, plain then FORCE. Rust: 16 MiB, SO_*BUFFORCE first, plain on failure, warn on failure or a read-back shortfall, never fail the socket; macOS halves from 16 MiB until accepted. Fix: one helper `cx_udp_sockbufs` (cx_platform.h) for every UDP socket the library opens, doing exactly that on Linux/Android and the halving loop on Darwin/BSD; the warning is once per process (Rust warns per socket; a phone opens many). Windows keeps the system default, as Rust does (`cx_udp_sockbufs` is a no-op there; C used to raise it to 4 MiB). Checked with strace: root gets FORCE 16 MiB (reads back 32 MiB); without CAP_NET_ADMIN FORCE is EPERM, plain gives the sysctl cap and one warning. Measured on a host with rmem_max 4 MiB, so C already had 4 MiB before: 10 MB IK echo (cpeer, lossy_relay.py --delay, 6 runs) RTT 20 ms C<->C before 0.555-0.899 s, after 0.551-0.578, Rust<->Rust 0.548-0.812; RTT 50 ms before 1.272-1.375, after 1.266-1.351, Rust 1.279-1.326; Udp6RcvbufErrors 0 in every run before and after. The Eight's 2x gap came from the 208 KiB default, which C never had; the fix matters on hosts where rmem_max is the stock 208 KiB and the process is privileged. |
| 13.x | PQ encoding vs receive (Eight defect: pump granted 400 us encoder slices until a 20 ms epoch ended) | checked, no change | C already runs one slice per pump pass as Rust: send.c `fec_encode_service` steps the encoder up to `enc_deadline` = pass start + FEC_ENCODE_SLICE_NS (400 us), `stp_tx_pump` calls it once, `stp_service` (assoc.c) calls the pump once per pass, after `stp_rx_service`; `fec_encoder_start` uses what is left of the same slice; `wh3_encoder_step` honours the deadline through a wh3c budget. Measured with a timing build, 34 MB PQ echo: longest encoder service 1.28 ms (one plan step past the slice), longest encoder start under 1 ms, longest whole pump pass 3-4.5 ms (send bursts, not encoding). |
| 13.x | PQ retention charge (Eight defect: whole message charged next to the first unit's startup charge, the tail unit forgotten at its finish) | checked, no change | C charges each unit its own bytes, as Rust: startup lease `sr_hold` = f->len (send.c, Rust startup_hold), a segmented PQ message is admitted without a lease (`sr_admit(..., !pseg)`), and a P4 unit is charged only at the seal, `p4_seal_retained`: forget if delivered enough, keep a startup lease, else acquire f->len or forget (Rust stp.rs p4_seal_retained). Repro build with the per-queue quota from an env var and a seal log, 34 MB PQ echo with an s2c blackout near the tail: quota 1 MB (far below the message, above the 445568-B tail unit) -> tail 'charged (rq_bytes 445568)', 32 MiB unit 'delivered'; quota 400 kB -> tail forgotten by quota, as intended. 34 MB PQ C<->C direct 20/20 0.450-0.533 s; C client -> Rust server 5/5 0.487-0.518 s; Rust client -> C server 5/5 1.005-1.034 s; C<->C at RTT 20 ms 5/5 1.054-1.085 s; RTT 10 ms with a 50 ms s2c blackout near the echo's tail (90-4983 datagrams dropped), C client -> Rust server 3/3 0.84-1.10 s and Rust client -> C server 3/3 1.04-1.07 s. Suites (gcc, ASan+UBSan and -O2) pass; interop.sh IK and PQ 100 B..10 MB, all four pairings, pass. |

## Spec checklist: STP (spec ch. 3, Wirehair appendix W)


Client role: initiator. Profile: encrypted Noise IK only; the developer
plaintext profile (L1637-L1659) MUST NOT be accepted as a fallback (L1402-L1404);
the Android client does not implement it at all.

Design latitude the client uses (each is spec-sanctioned): a sender MAY use
plain whole/fragment framing without coding (L2968); a different safe
congestion policy interoperates if accounting, nonce safety, liveness and ACK
interpretation are kept (L2664-L2667); ACK batching is local policy, peers
parse any valid window (L2563); path-size discovery decisions are local
(L2872). The RECEIVE side has no latitude: it must accept everything a Brevis
server sends (kinds 1, 2, 3, 4, 6, flagged copies, epochs, every TU up to 9216).

### Primitives (L1360-L1563) — module `crypto`
- [x] X25519 per RFC 7748 (clamp: clear low 3 bits, clear bit 255, set bit 254; mask public input high bit); base point 9 (L1362, L1374-L1376).
- [x] Reject any DH whose 32-byte result is all zero — every static and ephemeral DH (L1376-L1378).
- [x] Fresh 32-byte ephemeral from a CSPRNG per exchange; never reuse; entropy failure fails the operation (no fallback) (L1367-L1372).
- [x] MUST NOT self-connect with identical local/remote static key (L1380).
- [x] H = unkeyed BLAKE2b-512 (RFC 7693) (L1471-L1472).
- [x] HMAC over BLAKE2b with 128-byte block, ipad 0x36 / opad 0x5C, key >128 hashed first (L1473-L1478).
- [x] AEAD = ChaCha20-Poly1305 RFC 8439, 32-byte key, 12-byte nonce = 4 zero bytes || u64 LE n, 16-byte tag appended (L1484-L1497). Tag compare constant time (L1488).
- [x] HKDF2: temp=HMAC(ck,input); o1=HMAC(temp,0x01); o2=HMAC(temp,o1||0x02); 64-byte outputs (L1507-L1514).
- [x] MixHash, MixKey (k = first 32 bytes of o2, n=0), EncryptAndHash, DecryptAndHash (hash ciphertext, never plaintext; n++ only on success) (L1516-L1524).
- [x] Init: h = ck = "Noise_IK_25519_ChaChaPoly_BLAKE2b" zero-padded to 64; MixHash(6 magic1 bytes f9 f0 a6 ac 1a a9); MixHash(responder static pub 32) (L1526-L1538).
- [x] Split: HKDF(ck, empty); k1 = o1[0..32), k2 = o2[0..32); REKEY each once: REKEY(k) = first 32 bytes of AEAD(k, nonce 0xFFFF_FFFF_FFFF_FFFF, ad empty, 32 zero bytes) (L1542-L1552). Initiator out = REKEY(k1), in = REKEY(k2) (L1554).
- [x] Final h (64 bytes) = handshake hash exposed to the application (used by session layer: 4.2) (L1556-L1557).
- [x] SHOULD erase transient secrets; MUST retire live keys on close (L1559-L1563).
- [x] Test vectors: RFC 7748 §5.2/§6.1, RFC 8439 §2.8.2, RFC 7693 Appendix A (BLAKE2b "abc"), plus a Noise IK transcript cross-checked against the Brevis server (live).

### Handshake (L1565-L1734)
- [x] Application offer: exactly 257 bytes: u8 count (1..32) + 32 u64 slots, unused slots zero (L1418-L1431). Client offers count=1, id 0xD6647F915C394A7C (bytes 7c 4a 39 5c 91 7f 64 d6) (L1408-L1412).
- [x] Choice from server: one u64; MUST be in the offer (so must equal Cursus id), zero rejected (L1436-L1437). MUST verify selected id before exposing the link (L1410-L1412).
- [x] ClientHello 359 bytes: magic1(6) E_i(32) enc S_i(32+16 tag) enc offer(257+16) (L1569-L1592). Steps: MixHash(E_i); MixKey(es); EncryptAndHash(S_i); MixKey(ss); EncryptAndHash(offer).
- [x] ServerHello 62 bytes: prefix(2) ff ff ff ff E_r(32) enc choice(8+16) (L1602-L1629). Client checks exact length, reply marker, prefix == prefix(server key); MixHash(E_r); MixKey(ee = DH(e_i,E_r)); MixKey(se = DH(s_i,E_r)); DecryptAndHash(choice); Split+REKEY.
- [x] A forged/invalid ServerHello MUST NOT destroy the pending transcript: verify in a copy (L1631-L1635).
- [x] Sender prefix = ((p[0] + 256*p[1]) * 2) mod 65536 of the SENDER's static key; always even (L1446-L1460). ClientHello first byte has bit 0 set; ordinary header bit 0 clear.
- [x] After ServerHello: Connected; MUST send an ordinary data-class packet within 5 s even with nothing to send (all-padding keepalive at current TU ok) (L1673-L1676).
- [x] Retransmit the SAME saved ClientHello bytes: first retry ≈10 ms after first send, then intervals strictly > 2.5 s; never rebuild with new ephemeral (L1691-L1696).
- [x] Client attempt expires after > 30 s from creation (L1698-L1699).
- [x] Unknown selectors/failed tags/bad DH/malformed flights: silently drop, no reply (L1731-L1734). Never allocate unbounded state from unverified lengths (L1733).

### Ordinary packets (L1736-L1880)
- [x] Header: u16 sender prefix, u32 compact counter (bits 0-30 low counter, bit 31 = key phase = epoch mod 2); ciphertext; 16-byte tag. All 6 header bytes are AEAD associated data (L1740-L1753).
- [x] Encrypted overhead 22 bytes; plaintext ≤ 65519; native UDP limit 9216; extent checks before decryption (L1754-L1758).
- [x] Encrypted datagram of exactly 174 bytes = ACK class (152 plaintext); every other length = data class (L1766-L1774). Require decrypted ACK length 152.
- [x] Data plaintext < 153 bytes (UDP < 175 = ACK 174 + 1) rejected after replay admission; data plaintext never exactly 152 (L1778-L1779).
- [x] TU starts at 175; local ceiling ≤ 9216; every application-carrying datagram padded to exactly the current TU (plaintext capacity TU-22) (L1783-L1793). Padding = 0xff at a frame boundary to the end (L1795-L1798).
- [x] Nonce spaces: data nonce = counter; ACK nonce = counter | 1<<63; counters 0..0x7FFFFFFFFFFFFFFE, never wrap, never reset at rekey; close before exhaustion (L1809-L1817).
- [x] Compact reconstruction exactly per L1836-L1852 (anchor H, candidates base-2^31/base/base+2^31, legal range, nearest, tie → smaller, restore bit 63 for ACK).
- [x] Replay history 262144 positions per incoming space; update H by max after auth+class check even if later rejected; replay commit before size/frame checks; duplicates stop processing (L1863-L1882).

### Key epochs (L1884-L1980)
- [x] Outgoing rotation SHOULD/MAY happen after 600 s of use; only after the previous update is confirmed by an ACK of a data nonce sealed in the new epoch; epoch u32 never wraps (close) (L1888-L1913). (Client MAY simply never rotate: rotation is "considers an automatic update" — the Android client implements it anyway for long-lived pages.)
- [x] Incoming: keep current, optional previous (expires 10 s after advance), prederived next = REKEY(current); bounds L, Cmin, F, P per space; at most two AEAD trials per packet; exact algorithm L1915-L1958.

### Frames (L1982-L2242)
- [x] Envelope u8 kind, u16 body_length, body; establish full extent first; 0xff = padding ends parsing; unknown kinds (incl. 0) skipped by 3+L (L1986-L2008).
- [x] Kind 1 whole message (L2024-L2035), kinds 2/3 plain fragments with u64 message_id + u32 offset (L2037-L2070; reassembly bound 2,097,152), kind 4 coded unit (u64 unit_id, u32 block_id, u32 unit_len, u16 block_bytes; checks (a)-(f) L2086-L2093), kind 5 parse-but-reject (L2099-L2102), kind 6 segmented (adds u64 root_id, u32 total, u32 unit_offset; checks L2121-L2145).
- [x] Identity namespace per direction; receiver slots default 1024; retirement watermark; stale IDs ignored but packet ACKed; inactivity grace max(4*RTT, 2 s) (L2147-L2175).
- [x] **STP v7 parity (V7-4)**: an incomplete assembly idle for more than the grace retires only when room is needed: table pressure (as Rust 87a5023 stp.rs:627-680 admit_at: the least recently active idle slot of any role, segmented roots and units included), or a receive-budget refusal of a new coded unit, root, or a unit's decoder (as Rust 87a5023 stp.rs:7337-7378 retire_idle_for_room: any incomplete unit or assembly, segmented roots and units included; oldest unit vs oldest assembly, the unit wins a tie; a root goes with its open units; the refused packet is still dropped with receipt withheld; the next one is admitted; `rx_retire_for_room`, reasm.c). A plain-message budget refusal retires nothing, as in Rust. Silence alone retires an incomplete slot of any role (plain, unit, segmented unit, root with its open units) only at the 120 s backstop (3.8.6 outage maintenance grace; Rust stp.rs:10604-10635; `stp_rx_service`/`stp_rx_deadline`, reasm.c). Budget is per association. No decoder-worker pool (decoding is inline), so no worker limit. — test: an out-of-tree unit test of the backstop at the time, now tests/stp_retire_interop (receiver retirement against a Rust sender); retire-for-room: tools/stp_retire_room_test.c
- [x] Duplication flags on FIRST frame kind byte only: 0x10 original, 0x20 copy; canonical nonce = nonce (orig) or nonce-1 (copy); second 262144-position canonical history; skip already-delivered whole frames but still use fragments/symbols; receiver MUST understand 0x11/0x21 (L2179-L2242).
- [x] Receive processing order L2248-L2273 (steps 1-8), incl. withholding the whole packet's receipt on any memory/table refusal.
- [x] Limits: whole frame above receive maximum → drop packet, withhold receipt; over-max plain extent / coded unit / root → close association locally (L2283-L2297). Default message maximum 2,097,152; configurable to 1 GiB (L2304-L2308). Android client: configure the receive maximum to the Cursus document ceiling (see `session` 5.2). (STP side done in WP-STP-RECV; the session must pass its ceiling as cx_stp_config.receive_max.)

### Coded units / Wirehair (L2343-L2433, appendix W L15596-L18187)
- [x] block_id 0..K-2: W-byte source slices; K-1: short final slice (never padded on wire); ≥K: full-width repair (L2351-L2361).
- [x] Systematic fast path: complete from K sources without the solver (L2368-L2370).
- [x] Codec parameters derived only from K (and M,W); no extra seed (L2376-L2385). K 2..18079 in production (2 MiB at W >= 116) (L2387-L2390). Validate before reserving a decoder; need-more after K equations is normal (L2392-L2396).
- [x] Wirehair decoder bit-exact per appendix W, test with W.12 worked example (L16419) and W.11 identity hashes (L16320).

### ACK (L2435-L2567)
- [x] 152-byte layout: u64 receipt_base, u64 sample_seq, u64 cumulative_ce, u32 delay_us, u8 encoding=1, u8 reserved=0, u16 sample_udp_payload_bytes (nonzero), 120-byte bitmap (960 bits LSB-first) (L2439-L2455).
- [x] sample_seq always positively acknowledged; sample size = exact UDP payload of that packet incl 6-byte header and tag (L2457-L2464).
- [x] Validate incoming ACKs per (a)-(e) L2468-L2476; semantic validation after replay commit, before any effect (L2484-L2487). Reordered ACKs never move state backward (L2492).
- [x] delay_us = floor((now - sample_arrival)/1000) saturating (L2507-L2510). cumulative_ce never wraps; client reports CE from app-FIFO fullness (L2517-L2522, L2331-L2335).
- [x] Receiver: 262144-position receipt history; page of 960 scheduled 3 times; queue 276 slots; residual feedback in 10 ms; scheduled delay cap 10,000 µs (L2530-L2564). ACKs never elicit ACKs (L2566).

### Loss / congestion (L2569-L2808) — client sender policy
- [x] Record per data packet: nonce, send time, exact UDP size, role; window 262144 (L2573-L2577).
- [x] RTT: S=sample, V=sample/2 first; then V=(3V+|S-sample|)/4, S=(7S+sample)/8 (L2589-L2590); corrected RTT floored 0.1 ms; ack delay subtracted from the sample packet only (L2512-L2515). — WP-STP-SEND (tests/stp_send)
- [x] Loss timeout max(2R+10 ms, S+max(4V,1 ms), min(2A,1 s)) (L2587).
- [x] Startup allowance 4 DATA packets before first RTT, then ≤100 pps bootstrap until an RTT sample (L2671-L2681). The client may use a simpler safe controller (L2664); see ARCHITECTURE.md §STP. — WP-STP-SEND
- [x] Pacing charge TU+48 per packet (L2780-L2783). — WP-STP-SEND

### Path size (L2810-L2962)
- [x] Each direction independent TU, start 175, never below 175, max 9216; MUST accept any valid incoming size regardless of own TU (L2814-L2819).
- [x] Probes are all-0xff data plaintext; generic probes alternate 175 and current TU; keepalive current TU (L2821-L2826).
- [x] Optional upward search rungs 1204 (first), 1452, 1472, 2048, 4096, 8192, 9216 (L2840-L2846); downshift predicate L2939-L2955. — WP-STP-SEND (1452 on 1500 MTU, 1232 over I4T6, downshift tested)

### Liveness (L3158-L3249)
- [x] MUST send ACK-eliciting data-class traffic at least every 5 s when Connected (L3162-L3166).
- [x] Generic probe cadence 250 ms active; idle backoff 250 ms, 500 ms, 1 s, 2 s, 4 s, 5 s, 5 s… (L3168-L3173).
- [x] Keepalive eligible > 5 s after last non-upward data-space send (L3187-L3190).
- [x] Outage: 2 s without positive ACK progress while data outstanding; suspend app sends; outage probes immediately then 250 ms, 500 ms, 1 s, 2 s, 3.9 s…; ≤ 4 s apart (L3194-L3219). Resume only on ACK of a probe sent during this outage (L3223-L3227).
- [x] Close association after 120 s since the later of last positive ACK progress and last fresh authenticated peer packet (L3237-L3243).

### Roaming (L3251-L3338)
- [x] Observe local source address per family (UDP connect + getsockname; on Android ConnectivityManager callbacks, on iOS NWPathMonitor); a broken path retires the association and schedules a fresh handshake to the same peer key/IP/port; restart deadline 30 s; then Connected with fresh keys (L3255-L3286). Session layer resumes (4.6).
- [x] **STP v7 parity (V7-7, V7-8)**, roam.c: network events (`cx_stp_network_changed`, `cx_stp_addresses_changed`) are debounced (check 1 s after the last event, at most 3 s after the first); the periodic poll (`src_period`) stays the fallback; a send refused with EADDRNOTAVAIL checks at once. Each association is judged by the Rust netwatch `check_path` verdicts against its pinned source (the getsockname of its own connected socket: one socket per association pins the source, V7-8): address gone, interface down (getifaddrs IFF_UP/IFF_RUNNING), route moved to another interface (UDP-connect route probe + address table, as Rust does on macOS), server unreachable (probe ENETUNREACH/EHOSTUNREACH/EADDRNOTAVAIL). Only broken links restart; a new address beside the held one (temporary IPv6, a second network coming up on the same interface) leaves the link intact. A new default network no longer restarts every routed link: a dead path behind an unchanged address is left to the outage redial (3.17.4). Not mapped: tentative/duplicate address flags (no netlink/in6_var on Android/iOS app APIs). — test: unit.c (verdict table)
- [x] No migration; a new source tuple is a new association (L3296-L3301).

### Events / ownership / close (L3340-L3457)
- [x] Events: Connected(peer, magic2, 64-byte handshake hash, generation), Message, Disconnected(reason), ConnectFailed(reason), SourceReleased (L3344-L3360).
- [x] Connected before Message; message order is arbitrary (L3357-L3366).
- [x] Sends queued on an old link MUST NOT go out on a new association (L3410-L3414). Generation labels everything.
- [x] No FIN: local close just stops (L3424-L3428).
- [x] Never re-encrypt different bytes under a used nonce (L3445-L3450).

| 13.x | Interop C client -> Rust server slow at 34 MB (5.9 s, 1 resend, vs ~1.3 s) | done | Harness, not core; same mechanism as row 31. `tests/stp_pq/cpeer.c` filled each message on the core's only thread after CONNECTED (~55 ms for 34 MB), so the Rust server's first data packet (seq 1) sat unread and its ACK said delay_us 0 for a 60.6 ms hold. Rust took that RTT sample against a bound of 1.5 min RTT + 25 ms and ended startup by delay 100 ms later at ~160 pps; its 34 MB echo crawled and the C client resent after RESEND_SECS. Rust's pq_peer pumps on its own thread. Fix: messages are made before connect; interop.sh fails a C client resend at 0% loss. C->Rust 34 MB IK 0%: 5.9 s -> ~1.0 s, 0 resends. |
| 3.14 | Path-size startup trial waited for an RTT sample | done | `core/stp/pmtu.c` choose() returned false while `!a->has_rtt`; Rust's first STARTUP_TU trial is due at once (wire.rs `Startup::Candidate`, stp.rs test `pq_starts_at_handshake_tu_ik_at_minimum`). An IK responder has no RTT until its own ACK-eliciting data is ACKed, so while it only ACKed an upload the C server sent ~30-75 datagrams first and began its echo at TU 175 (Rust server: 1204 trial as datagram 4, 1452 as 6). Under loss that late trial was often lost while data was already flowing, leaving a 30 s upper bound and 500 ms bisection steps (689, 946, ... 1199): Rust->C and C->C 1 MB at 5 % loss took 11-13 s in ~1 run of 5, Rust->Rust and C->Rust never. The gate is gone; tests/stp_tu_trial asserts the responder's trial is among its first 10 datagrams (old core: #33; now #2, as Rust). |
