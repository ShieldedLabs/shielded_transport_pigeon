# stp_eight parity with stp_rust

## Audit vs Rust 1f3e2be

Audit of 2026-12-19 (branch eight-audit). Reference: stp_rust v11.0.0 at 1f3e2be and
PROTOCOL.md. Paths are relative to stp_rust/src (Rust) and stp_eight/stp (Eight). Method:
PROTOCOL.md was read section by section and each behaviour mapped to its Rust and Eight code.
Rust constants were matched against Eight constants by name (110 names match with equal values;
51 more differ only in spelling, an expression in Rust against a folded literal in Eight; the
rest are renamed in Eight and were checked by hand where they are behavioural). Rust commits
after 7cdbde5 (a3d8208, 0ff7628, 0ce7ee7) are ported (log below); aa488c4 only adds a test tool.
Every row is backed by the code reading plus run_unit.sh (unit tests that mirror Rust's), the
interop matrix and the timing matrix at the end of this section.

Status: S = same, D = different (deliberate or architectural; reason given), M = missing.

### Wire and cryptography

| Behaviour | Rust | Eight | |
|---|---|---|---|
| Magic2 offer: 32 slots IK, 64 slots PQ, application negotiation | stp.rs:67, wire.rs | wire.8:184-262, pump/handshake.8:328; tests/offer64_test.8 | S |
| Frame kinds, frame walk, symbol validity (IK, PQ) | wire.rs, fec_pq.rs:37-51 | wire.8:269-469 | S |
| Connected header, AEAD, nonce, rekey ratchet | stp.rs:7907 | packet_crypto.8:24-93, noise.8:86-91 | S |
| ACK frame: base, 15-byte bitmap, pages, CE count | wire.rs:21-97, 385-411 | ack.8:18-98 | S |
| ACK policy: every max(8, 50 ACK budget) .. 64 packets, delay clamp(RTT/8, 1, 10 ms) | wire.rs:268-283 | ack.8:141-150 | S |
| Fresh-page immediate feedback, page repeats (3) | wire.rs:316-340 | ack.8:232-265 | S |
| CE count monotone and bounded by sent | wire.rs:340-356 | ack.8:267 | S |
| Replay window (data and ACK spaces) | wire.rs:420-490 | sequence.8:84, ack.8:157 | S |
| Noise IK handshake, applications in hello | stp.rs (Noise) | noise.8:190-339, noise_incremental.8 | S |
| pqIK3 messages 1/2, identity blobs, ML-KEM/X25519 hybrid | pq3.rs:665-940 | pq3.8:201-318; tests/pq_vectors.8 | S |
| PQ hello/server-hello fragments, selectors, key fetch request/response | pq_wire.rs:118-400 | pq_wire.8:38-125, pq_server.8:134+ | S |
| PQ copy pacer (three copies, spacing) | pq_wire.rs:397-442 | pq_wire.8:34-35, 145-162 | S |
| PQ responder table, expiry, make_room, reply | pq_wire.rs:671-1015 | pq_server.8; tests/pq_server_test.8 | S |
| WHV3K001 / Wirehair codec, PQ unit layout and piece plan | fec_pq.rs:55-160, 637-851 | fec_pq/fec_pq.8, wirehair3/; tests/fec_pq_test.8, wh3_* | S |
| Padding of application payloads | stp.rs:7167 | send/framing.8 | S |

### Handshake, associations, migration

| Behaviour | Rust | Eight | |
|---|---|---|---|
| Handshake retry 10 ms then 2.5 s; client 30 s, responder 15 s | stp.rs:15716 | association.8:316-365, pump/handshake.8:1043 | S |
| Replacement candidates (15 s, 32 per pump, 250 ms per association, 64/s) | stp.rs:7553-7794 | endpoint_owner.8:1177-1389 | S |
| Hello backlog: 1024 hellos, duplicate drop, quantum 0.25-2 ms, 3 deferred passes | hello_backlog.rs:23-28, 249 | rx_path.8:48-127, 263, 275; noise_incremental.8 | D: Eight is a single-owner pump with no network thread; its backlog is sized from the exceptional FIFO and Noise is sliced by noise_incremental. Same stats and drop rules. |
| PQ initiator, migration, hourly self-migration | stp.rs:7407, 9578, 11505 | association.8:29, 403-430; connection.8:2401; endpoint_owner.8:1431-1482 | S |
| Network change watch, source replacement | netwatch.rs:93-200 | platform/netwatch.8:427-503, endpoint_owner.8:1059 | S |

### Liveness and outage

| Behaviour | Rust | Eight | |
|---|---|---|---|
| Outage after 2 s without ACK progress | stp.rs:15604 | connection_cc.8:1790-1888 | S |
| Outage probes at 0, 0.25, 0.5, 1, 2, 3.9 s; 32-tuple ledger; 120 s expiry | stp.rs:15509-15636 | connection_cc.8:140, 1818-1955 | S |
| Resume after outage (delay and receive state) | stp.rs:15636 | connection_cc.8:1917, cc_delay.8:289, receive/receiver.8:598 | S |
| Keepalive 5 s | stp.rs | pump/frame.8:528, connection.8:339 | S |

### Congestion control and pacing (congestion.rs, stp.rs CC)

The Eight files are line-for-line translations of congestion.rs; constants agree.

| Behaviour | Rust | Eight | |
|---|---|---|---|
| Startup seed, growth, first congestion, startup TU | stp.rs:8234-8323, congestion.rs | connection_cc.8:536-588, 1395; fec/congestion.8:234-241 | S |
| RTT sampling, SRTT/RTTVAR, quantized mean, reanchor | stp.rs:16035-16079 | connection_cc.8:1002-1125, fec/congestion.8:178-226 | S |
| Loss timeout max(RTT*k+10 ms, SRTT+max(4 RTTVAR, 1 ms), ...) | congestion.rs | connection_cc.8:1014 | S |
| Cubic regrowth, compete, loss undo, loss anchor cap | congestion.rs:66-366 | fec/congestion.8:60-178, connection_cc.8:857, 2075 | S |
| Delay response, drain probe | congestion.rs:66-531 | cc_delay.8:79-289 | S |
| ACK-capacity estimator | congestion.rs:1026-1218 | cc_delay.8:318-398; tests/ack_capacity_test.8 | S |
| ECN response | stp.rs:16287 | connection_cc.8:185 | S |
| Pool window, per-connection gate, handoff, probe defer | pool_window.rs, congestion.rs:1356-1716 | pool_window.8:148-578; tests/pool_window_test.8, pool_data_active_test.8 | S |
| Byte pacing, pacing quantum RTT/8 in [min, 1 ms], batch | congestion.rs:1798-1921, stp.rs:8228 | fec/congestion.8:257-305 | S |
| Out-total fair share, receive cap admit, rate limits | stp.rs | cc_rate_cap.8:20-76, endpoint.8:1646 | S |
| Local service obligation | stp.rs | connection_cc.8:459-532 | S |
| App-limited accounting | stp.rs:15969 | connection_cc.8:1558 | S |
| Packet tag window: 262144 packets in flight, tags paged on demand | stp.rs:9015-9030 (PacketTags) | send/repair.8:263-493, connection.8:1565, context.8:72; tests/tag_pages_test.8 | S since 74f3533 (was D: flat 2048-slot default capped flight; the IK/PQ RTT gap) |

### TU discovery

| Behaviour | Rust | Eight | |
|---|---|---|---|
| Boundary retry, settled plan, upward plan, generic records, stall budget | wire.rs:668-1263 | fec/recovery.8:80-235 | S |
| Upward probe prepare/finish, downshift for recovery | stp.rs:8834-8904 | connection_cc.8:1640-1782, fec/recovery.8:449 | S |
| Minimum TU 175 path | stp.rs | tests/min_tu_175*.8 | S |
| DF / PMTU socket options | native_sockets.rs:527 | platform/udp.8:56 | S |

### FEC, risk and PQ planning

| Behaviour | Rust | Eight | |
|---|---|---|---|
| Design loss, risk evidence, ratchet, target duplicate, admission | stp.rs:183-262, fec.rs | fec/risk.8, fec/target.8:133-357; tests/risk_test.8 | S |
| Background RAND estimator | PROTOCOL.md 3354: no connection runs it | fec/target.8:268 (unused like Rust) | S |
| Adaptive unit cap, exposure cap, balanced parts | stp.rs:2652-2673, 4853 | send/planner.8:37-107, send/framing.8:90 | S |
| Budget plan, PQ slice planning, piece train | stp.rs:2052-2116, 2770 | send/queue.8:1104-1373 | S |
| Async budgeted encode, worker decode, decode max slice | stp.rs:10771, fec.rs:343-461 | send/policy.8:323-867, receive/receiver.8:2246, connection.8:2003 | S |
| Startup geometry guard | stp.rs:6403 | send/queue.8:1039-1050, send/policy.8:166 | S |
| Span/loss tracker, set_pieces, PIECE_STATE_BYTES | fec.rs | fec/adaptive.8:23-198 | S |

### Send retention (startup and policy 4)

| Behaviour | Rust | Eight | |
|---|---|---|---|
| Retention quota: on a full quota the new unit is forgotten | stp.rs:4241-4272, 4327 | send/queue.8:767-819 | S (the older note "evicts oldest" was stale) |
| Forget hold, cap, delivered-enough | stp.rs:1713-1750, 4093-4176 | send/queue.8:572-649 | S |
| Sweep of expired plain and detached units every STARTUP_SWEEP_NS (31.25 ms); wake = max(earliest cap, next sweep) | stp.rs:1750, 4093-4176 | send/queue.8 stp_send_sweep_begin/sweep_end/sealed_settle/forget_deadline (after stp_send_reclaim); delay_done skips a detached unit off-tick without a sealed root; plain_expire only on a tick; connection.8 maintenance/service deadlines use stp_send_forget_deadline | = (eight-followup) |
| Startup admit, stall limit, retry of lost startup trial, prompt trial not resent | stp.rs:5295-5360, 4465 | send/queue.8:1009, send/framing.8:116, send/policy.8:988; tests/startup_retain_test.8, startup_retry_test.8 | S |
| Event repair of policy-4 units | stp.rs:4589 | send/queue.8:587 | S |
| fec-off plain packing | none in Rust (every queue is FEC) | send/queue.8:1468 stp_send_pack_plain has no callers | S (old note moot) |

### Receive

| Behaviour | Rust | Eight | |
|---|---|---|---|
| Segment reassembly, plain range bound | stp.rs:9950-10091 | receive/receiver.8:751-991; tests/plain_range_test.8 | S |
| Receive memory limits, worker limit, decoder charge | stp.rs:9694-9759, fec.rs:16-25 | receive/receiver.8:228-348 | S |
| Retire idle unit for room (least recently active) | stp.rs:10347 | receive/receiver.8:1977; tests/retire_for_room.8 | S |
| Receive moderation | stp.rs | tests/rx_moderation_test.8 | S |

### Fixed-size rings, tables and limits

| Table | Rust | Eight | |
|---|---|---|---|
| Packet tags (in-flight packets) | 262144, lazily paged (stp.rs:9015-9030) | 262144 default, paged on demand, freed when idle (context.8:72, send/repair.8:263-493); max 262144 | S since 74f3533 (was 2048 flat) |
| Live message ids per queue | IdWindow 1024 (stp.rs:696-700) | framing.8:152 1024 | S |
| Send sources / units per queue | bounded only by the id window (1024) | 1024 / 1024, paged on demand, freed when idle (send/queue.8, context.8:70-71); tests/slot_pages_test.8 | S since a538d74 (was 8 / 32 flat: capped bursts at ~7 messages per RTT) |
| Lane (send) ring, event (receive) ring, control ring | RingConfig send 128, receive 128, control 32 (lockfree.rs:26-31) | ring_capacity 128 for all three (context.8:76) | S since 220dc97 (was 64: the event ring filled in 1 KB bursts and marked local app-overload CE, stp.rs:13765 / connection.8:358, cutting startup) |
| Queued send messages | max_queued_messages 65536 (lockfree.rs:41) | send_messages 65536 | S |
| Send lanes | 1024 (lockfree.rs:40) | (peers + arenas) * queues, sized by the endpoint config | D: Eight sizes lanes from its explicit peer count |
| Receive id slots | new_ring(1024) (stp.rs:7754-7755) | rx_slots 1024 | S |
| Hello backlog | 1024 | see Handshake table | D (architectural) |
| message_slots (endpoint receive buffers) | no counterpart (Vec per message) | 16 default, grows with ring | D: Eight-only buffer pool; not throughput limiting (A/B with 1024 unchanged) |

Memory (echo peer client, peers 2, queues 1, IK 34 MB at 20 ms RTT; /tmp/eaud/mem_final.txt):
pre-audit (2048 flat tags, 8/32 flat slots) init 75071488 B, busy peak 111079424, idle 75071488;
now (220dc97) init 74604544 (-467 KB), busy peak 110874624, idle 74604544 (all pages freed).
Flat 262144 tags would have cost 32 MiB per peer-queue; paged they cost one 256 KiB page per
2048 packets in flight.

### API

| Behaviour | Rust | Eight | |
|---|---|---|---|
| try_send/queued_send_bytes/try_connect/try_listen/stop_listen/try_disconnect(_association)/set receive maximum/set rate limits/try_recv/stats/protocol stats/readiness | lockfree.rs:452-759 | endpoint.8:1230-1762, endpoint_statistics.8:101, package.8:506-1065 | S |
| Threads: Rust runs a network thread behind lock-free rings | lockfree.rs, native_sockets.rs | single-owner pump (package.8 stp_pump*) | D: architectural; the_browser drives the pump |

### Timing against Rust

Echo round trip in ms, median [min-max] of 5 runs, columns are server+client (E = Eight, R = Rust),
ratios against Rust<->Rust. No random loss. Paths through tests/lossy_relay.py: rtt20 / rtt50
(--delay 10 / 25), bneck4MB (4 MB/s bottleneck), blackouts (burst blackouts), drop1204 (first
1204-byte datagrams dropped). The host was shared with other agents' benchmarks, so +-10% is noise
on single cells; look for rows that are off in every pairing.

Before the audit (base, HEAD at start of branch):

```
path       hs   MB    | EE                ER                RE                RR                | EE/RR ER/RR RE/RR
rtt20      IK   10    |   636 [  623-  888]    609 [  555-  843]    592 [  566-  645]    595 [  541-  688] |  1.07  1.02  0.99
rtt20      IK   34    |  1259 [ 1190- 1358]   1172 [ 1082- 1315]   1364 [ 1142- 1455]   1208 [ 1068- 1264] |  1.04  0.97  1.13
rtt50      IK   10    |  1319 [ 1311- 1376]   1276 [ 1261- 1281]   1333 [ 1310- 1346]   1274 [ 1255- 1328] |  1.04  1.00  1.05
rtt50      IK   34    |  2120 [ 2098- 2149]   1872 [ 1822- 1961]   2082 [ 2032- 2288]   1796 [ 1788- 1988] |  1.18  1.04  1.16
```

After (220dc97 library, a538d74 echo peer; /tmp/eaud/final.txt):

```
path       hs   MB    | EE                ER                RE                RR                | EE/RR ER/RR RE/RR
direct     IK   10    |   411 [  372-  788]    679 [  627-  682]    381 [  318-  525]    583 [  467-  606] |  0.70  1.16  0.65
direct     IK   34    |  1177 [  913- 1204]   1045 [  997- 1163]    851 [  792- 1214]    970 [  829- 1057] |  1.21  1.08  0.88
direct     PQ   10    |   506 [  488-  551]    489 [  425-  514]    556 [  407-  579]    602 [  454-  607] |  0.84  0.81  0.92
direct     PQ   34    |  1153 [ 1068- 1809]   1006 [  957- 1519]   1037 [  983- 1125]    954 [  852-  985] |  1.21  1.05  1.09
rtt20      IK   10    |   614 [  595-  715]    599 [  554-  668]    593 [  583-  664]    573 [  561-  671] |  1.07  1.05  1.03
rtt20      IK   34    |  1268 [ 1210- 1400]   1195 [ 1132- 1597]   1296 [ 1134- 1587]   1137 [ 1096- 1521] |  1.12  1.05  1.14
rtt20      PQ   10    |   573 [  547-  690]    562 [  537-  582]    583 [  539-  645]    567 [  517-  577] |  1.01  0.99  1.03
rtt20      PQ   34    |  1541 [ 1345- 2456]   1316 [ 1266-15983]   1192 [ 1128- 1510]   1183 [ 1105- 1599] |  1.30  1.11  1.01
rtt50      IK   10    |  1300 [ 1281- 1318]   1273 [ 1258- 1274]   1310 [ 1286- 1315]   1262 [ 1256- 1332] |  1.03  1.01  1.04
rtt50      IK   34    |  1972 [ 1864- 2358]   1832 [ 1812- 1837]   1872 [ 1860- 2091]   1859 [ 1780- 1902] |  1.06  0.99  1.01
rtt50      PQ   10    |  1269 [ 1265- 1286]   1255 [ 1245- 1268]   1264 [ 1254- 1275]   1256 [ 1243- 1266] |  1.01  1.00  1.01
rtt50      PQ   34    |  2282 [ 2048- 2754]   2254 [ 1965- 2947]   2137 [ 2106- 2421]   2210 [ 1994- 2510] |  1.03  1.02  0.97
bneck4MB   IK   10    |  7567 [ 6578- 7958]   6941 [ 6642- 7834]   6720 [ 6656- 7259]   7592 [ 7388- 7663] |  1.00  0.91  0.89
bneck4MB   IK   34    | 22188 [21729-22589]  21614 [21316-22589]  22092 [21330-22691]  22201 [21125-22341] |  1.00  0.97  1.00
bneck4MB   PQ   10    | 11300 [10488-14368]  13976 [13853-14271]  12809 [11318-14352]  13799 [13779-14010] |  0.82  1.01  0.93
bneck4MB   PQ   34    | 68444 [67922-69020]  67331 [66840-67712]  68934 [67462-69518]  66920 [63231-67205] |  1.02  1.01  1.03
blackouts  IK   10    | 15514 [13381-16371]  15456 [14047-15842]  15477 [13357-16685]  15454 [14266-17257] |  1.00  1.00  1.00
blackouts  IK   34    | 16874 [16770-18673]  19205 [18407-19558]  18231 [16545-18709]  19172 [17938-19486] |  0.88  1.00  0.95
blackouts  PQ   10    |  5735 [ 5650- 5891]   5694 [ 5654-11711]   5674 [ 5638- 5866]   5781 [ 5775- 5843] |  0.99  0.98  0.98
blackouts  PQ   34    |  9995 [ 9579-13168]   9927 [ 9608-10224]   9847 [ 9769-17492]   9780 [ 9549-16998] |  1.02  1.02  1.01
drop1204   IK   10    |   692 [  631-  706]    618 [  597-  643]    649 [  623-  805]    651 [  585-  692] |  1.06  0.95  1.00
drop1204   IK   34    |  1296 [ 1189- 1466]   1282 [ 1154- 1380]   1395 [ 1296- 1509]   1051 [ 1046- 1234] |  1.23  1.22  1.33
drop1204   PQ   10    |   895 [  883-  906]    877 [  830-  907]    821 [  812-  832]    841 [  838-  860] |  1.06  1.04  0.98
drop1204   PQ   34    |  1813 [ 1622-16379]   1558 [ 1453- 2000]   1837 [ 1657- 1862]   1414 [ 1351- 1563] |  1.28  1.10  1.30
```

2000 x 1 KB burst (STP_BURST), round trip ms, 5 runs (a538d74, before the ring fix):
rtt20 EE 381-521, ER 391-424, RE 360-506, RR 260-267; rtt50 EE 753-1181, ER 714-775,
RE 799-1213, RR 614-625. Before the slot paging (8/32 flat) the same burst took 7574 ms at rtt20.
Direct (no relay), 220dc97: Eight 209-260, Rust 193-195.

Interop matrix (tests/interop_matrix.sh, 220dc97): 8/8 PASS, Eight<->Rust both directions, IK
and PQ, 100 B to 34 MB, direct and through the relay with no loss. run_unit.sh: 23/23 ok.

### Open items and decisions

1. STARTUP_SWEEP: done on eight-followup. Eight copies Rust's 31.25 ms tick (stp.rs:1750,
   4093-4210): send/queue.8 stp_send_sweep_begin/sweep_end/forget_deadline; tested in
   tests/startup_retain_test.8 (plain kept past the cap until the tick; detached unit kept
   between ticks with no sealed root).
2. rtt20 PQ 34 MB tail stall (one run in ~3 to 20 takes 15-16 s): early startup delay exit
   with no delivery evidence, anchor at 5 pps. Rust<->Rust also hits it (1 in 30). Handed to the
   Rust side: /root/dev/stp-handoff/pq34-stall.md. Not fixed in Eight on purpose.
3. 1 KB burst residual through the relay (1.4x at rtt20, 1.2-1.35x at rtt50): after the send-out
   both Eight sides hold ~1300 packets in flight without ACK progress for ~120 ms, then exit
   startup on delay (connection_cc.8:2034). Not CPU: direct, Eight is as fast as Rust. Not traced
   to the end.
4. drop1204 34 MB cells read 1.1-1.3x, but the Eight time matches its own rtt20 time (the drop
   itself costs ~30 ms); the Rust baseline was fast in that batch. Same rtt20 34 MB residual
   (1.05-1.14), not drop-specific.
5. The IK RTT gap from the earlier notes (50-90 ms over 10 MB at 20/50 ms RTT) was the flat
   2048-tag window capping flight; with 262144 paged tags rtt20/rtt50 IK10 are within 1-7%.

Older notes further down this file are working history. Their open gaps are settled by this audit:
"retain() evicts oldest" is stale (send/queue.8:767-819 forgets the new unit on quota, as Rust);
"fec-off pack_plain not retained" is moot (no caller; Rust has no fec-off queue); the RAND
estimator is unused in both; slice planning, budgeted encode, worker decode, PIECE_STATE_BYTES
reservation, LossTracker set_pieces and hourly self-migration are ported (rows above). Only the
STARTUP_SWEEP tick remained (item 1, since done).


## Parity table

Rust paths are stp_rust/src at main 7cdbde5; Eight paths are stp_eight/stp.

| Rule | Rust | Eight | Test |
|---|---|---|---|
| Design loss: p = clamp(max(p_rate, p_queue), 1% floor, 15% cap) | fec.rs:3075-3110 (PHI_PQ, P_FLOOR_PQ, pq_p) | fec/target.8:153 stp_target_design_p, fec/risk.8:14-16 | risk_test |
| Design admission (p_base floor, risk of p, p_eff) | fec.rs:3112 pq_admission | fec/target.8:164 | risk_test |
| Duplication at design p >= 10% (stepped latch) | fec.rs:3079 PQ_DUP_P, :2494 step_hit | fec/target.8:222 | risk_test |
| No background (RAND) estimator under design loss | fec.rs:2136 | fec/target.8 stp_target_rand_background | - |
| Tail plans at current design p | fec.rs:2724 tail_from | fec/target.8:564 | - |
| Root admission with root packets; not backlogged: root_send_rate + app slack | fec.rs:2560-2600, :2427 root_send_rate | fec/target.8 stp_target_risk_admission, fec/risk.8:190 | risk_test |
| Per-segment risk re-check (IK, later segments) | stp.rs:5009 | send/planner.8:119 | interop |
| Root packets: segmented ceil(len/payload), unsegmented ceil(k*total/len) | stp.rs:4966, :5399 | send/planner.8:94, :114 | - |
| AppEvidence (W-window mean, per N_SUSTAIN SRTT period) | fec.rs:1776 | fec/risk.8:86 | risk_test |
| RiskRatchet (clean run, N_QUIET, lowest sample) | fec.rs:1866 | fec/risk.8:148 | risk_test |
| risk_delivery from the closed fresh delivery window | stp.rs:16535 acknowledged_samples, :13036 | connection_cc.8:1360, connection.8:1237 | interop |
| note_risk_limited (app-limited, outage, not data-active) | stp.rs:8193, :13031, :14331 | connection_cc.8:721, connection.8:1237, service | - |
| risk_event on every accepted congestion event | stp.rs:16420 | connection.8:553 | - |
| risk_rescale on TU change | stp.rs:8339 | connection_cc.8 apply_tu, connection.8:1670 | - |
| RiskSendRate meter (backlogged rate, recent, tail) | stp.rs:16333, :15918 | fec/risk.8:206-294, connection_cc.8:612 | risk_test |
| Risk rate: backlogged min(rate, sent), else recent + AppSend | stp.rs:14725-14752 | connection.8:2008 | interop |
| PQ unit of K > 256 blocks: decode worker, deferred decoder, in place | stp.rs FecRecvState::Worker, fec.rs set_deferred (4f73b03, 9779204, ee9ebcf) | receive/receiver.8 pq_fec_add, fec_pq/fec_pq.8 fec_pq_decoder_use_out | interop PQ 10 MB |
| Deferred decodes run in slices of a 250 us per-pump-pass budget | stp.rs FEC_DECODE_SLICE_NS, fec_decode_due | receive/receiver.8 stp_receive_decode_service, connection.8 stp_connection_decode_service | interop PQ @5% |
| fec_decode_max_slice_ns thread stat | stp.rs NetworkThreadStats (0807ab1) | endpoint_statistics.8, endpoint.8 Stp_Endpoint_Stats | echo peers print fec_decode_max_slice_us |
| PQ encoder: K <= 256 built inline, larger a budgeted EncodeJob in the send tick's slice; repairs wait while it builds | stp.rs FecEncoderState::Building, fec_encode_service, FEC_ENCODE_SLICE_NS | send/policy.8 pq_encode, pq_prestart, pq_job_drive | interop PQ 10 MB |
| PQ encoder per unit (FecSendSlot.encoder), freed with the unit; bounded by unit retention (64 MiB, 4096 slots); waiting repair's build stepped first | stp.rs FecSendSlot, fec_encode_service, FEC_RETAIN_SOURCE_BYTES/SLOTS | send/queue.8 Stp_Send_Unit.pq_codec, stp_send_unit_pq_codec_free; send/policy.8 pq_job_start, pq_job_drive, pq_next_job | interop PQ 34 MB |
| UDP socket buffers 16 MiB (SO_RCVBUFFORCE/SO_SNDBUFFORCE, else plain) | native_sockets.rs | platform/socket.8 bind | IK 10 MB at 20 ms RTT 0.60 s |
| One FEC encode slice per pump pass, then receive | stp.rs FEC_ENCODE_SLICE_NS, pump loop | connection.8 encode_slice_ran, pump/frame.8 frame_service | 34 MB PQ direct |
| Retention charge = unit bytes; PQ unit quota taken at root seal (delivered enough: forget) | stp.rs retain_fec, p4_seal_retained, segment prefetch copy | send/queue.8 stp_send_lease, stp_send_retain; send/repair.8 stp_send_close_root | 34 MB PQ under receive loss |
| pqIK3 starts at TU 448 (handshake size); first startup trial below STARTUP_TU | stp.rs new_connected_with_startup (PQ_HANDSHAKE_TU), wire.rs upward_plan `current < STARTUP_TU` | connection.8 protocol_ready, fec/recovery.8 stp_recovery_upward_plan | relay log: first data 448 B |
| Startup geometry hold: while the guard is active a PQ message whose first unit has K > 8 at S = pq_symbol_bytes(min(len,C), payload, 20/29) does not start; not unsent data; retried when the guard ends, no timer | PROTOCOL.md PQ FEC "Startup geometry hold"; stp.rs pq_startup_geometry_hold, start_message, has_unsent, set_startup_geometry_guard (0ff7628) | send/queue.8 stp_send_pq_geometry_hold, stp_send_start, stp_send_set_geometry_guard; send/fair.8 stp_send_has_unsent; connection.8 exposure refresh | 2 MB at 40 ms RTT: forward datagrams 3998 -> 1891 |
| Startup trial retry: a lost first 1204 trial (Issued) becomes Retry with no failed-size bound and no upward failure; the retry is due at once (no 500 ms floor), Retry -> RetryIssued; its loss ends startup and guard as an ordinary failure; assessment unresolved through Retry/RetryIssued; cancel drops it | PROTOCOL.md "Startup trial and initial unit assessment"; wire.rs Startup::Retry/RetryIssued, upward_plan, upward_lost; stp.rs finish_upward_probe (0ce7ee7) | fec/recovery.8 stp_recovery_upward_plan, stp_recovery_upward_issued, stp_recovery_upward_finished, stp_recovery_upward_lost; connection_cc.8 stp_connection_cc_finish_upward | startup_retry_test |

## Progress log

- Import: the_browser origin/master 74e0abe `vendor/stp8` copied as `stp_eight/`
  (same layout). `vendor/stp8/` paths in comments and test file paths became
  `stp_eight/` (run tests from the repository root).
- Compiler: 8c `4e4b5ca9` (`8.exe`, sha256 74be9967...a3f9). The older `8.com`
  (8c 0d0db49f) rejects package.8 (alias overriding a receiver procedure).
- association_race now uses UDP 43411/43412 (shared test machine port range).
- stp_echo_peer.8: `STP_PQ=1` selects pqIK3 (seed byte i = (i + base) & 255).
- tests/rust_peer: Rust peer with the same command line, built against ../stp_rust.
- Rust peer: `STP_PQ=1` uses `new_pq_keypair_from_identity_seed`. At import, pqIK3
  Eight client -> Rust server: handshake and 100 B pass, 100 kB stalls (PQ FEC wire).
- PQ startup geometry (branch eight-startup): a 10 MB PQ message sent right after
  connect was one unit cut at the pre-trial TU (Eight started PQ at 175: width 576,
  K 17362), so it ran at one small symbol per datagram (22 s instead of 11 s round
  trips at 5% loss). Fixed by the 448 start TU and the startup geometry hold, which
  follows PROTOCOL.md and Rust 0ff7628. Without the hold, Rust avoided this only
  when its first-unit prefetch copy (about 9 ms) outlasted the trial round trip,
  i.e. on loopback. If the rule is refined in PROTOCOL.md, only
  stp_send_pq_geometry_hold (send/queue.8) has to change.
- Segmented PQ units are C-aligned, as in Rust segment_geometry: Eight used to
  balance them (34 MB -> 2 x 17 MB), which the PQ frame's unit_offset / C cannot
  carry (closed with reason 5).
- IK over real RTTs (10 MB echo, 6 runs/cell, relay with 16 MiB buffers): Eight <-> Eight
  was 1.3-1.8 s at 20 ms RTT, 2.1-3.0 s at 50 ms, 2.4-3.0 s at 20 ms with the first 1204 B
  trial dropped; Rust <-> Rust 0.54-0.57 / 1.25-1.29 / 1.35-1.78 s. Cause: the endpoint
  socket (platform/socket.8 bind) kept the default 208 KiB receive buffer, so loopback
  bursts overflowed it (Udp6RcvbufErrors, 500-1500 per run) - loss nobody configured,
  which the congestion controller answered. Rust native_sockets sets 16 MiB
  (SO_RCVBUFFORCE, else SO_RCVBUF). The relay itself had the same defect (default
  buffers: about 1100-1500 uncounted drops per run), fixed first. After (all fixes
  below too): 0.62-0.64 / 1.33-1.37 / 1.14-1.16 s, Rust same run 0.54-0.58 / 1.25-1.29 /
  1.46-1.58 s. A 4 MB/s bottleneck was and is equal (6.4-8.2 s). Remaining: Eight about
  60-80 ms slower at 20-50 ms RTT, not traced further.
- 34 MB PQ Eight <-> Eight direct (no relay) stalled past 60 s in 16/24 runs (3
  parallel streams), two causes:
  1. Same receive-buffer drops (fixed above): 24/24 passed then, but bimodal (1.05 s or
     8.7 s). The slow mode: the PQ encoder plan job for the 32 MiB unit ran on the pump
     thread in 400 us slices, but frame_service kept granting slices until the 20 ms
     epoch ended, so no datagram was ingested for ~20 ms; the ACKs of the first flight
     looked lost (spurious), startup ended at a few hundred packets/s and grew linearly.
     Rust runs one FEC_ENCODE_SLICE_NS slice per pump pass and goes back to recv.
     Fixed (connection.8 encode_slice_ran, pump/frame.8 frame_service): the epoch ends
     after a sliced encode visit. After: EE 8/8 0.98-1.08 s.
  2. Under receive loss (reproduced with a build forced to 208 KiB socket buffers: EE
     7/24 runs stalled; Rust sender into the same Eight receiver 16/16 passed) the
     sender dropped the 445 KB tail unit as it finished: stp_send_retain charged the
     whole message (34 MB) against the 64 MiB quota next to the first unit's 32 MiB
     startup lease. Its losses were never repaired. Rust charges a unit's own bytes
     (a segmented unit holds its segment copy) and checks the PQ unit's quota only at
     root seal (p4_seal_retained: forget when delivered enough, else acquire or
     forget). Fixed in send/queue.8 (Stp_Send_Unit.leased, stp_send_lease) and
     send/repair.8 stp_send_close_root. After: small-buffer EE 24/24 + 10/10; normal
     build EE direct 30/30 at 0.75-1.14 s; ER 6/6 0.95-1.01 s, RE 6/6 0.90-1.08 s,
     RR 6/6 0.82-0.98 s.
- lossy_relay.py: --drop-nth DIR:FIRST:COUNT[:EVERY] for targeted drops.
- Startup trial retry (Rust 0ce7ee7, PROTOCOL 0a8a43f/efbf9bc): startup states Retry=4 and
  RetryIssued=5 in fec/recovery.8. tests/startup_retry_test.8 ports
  pq_starts_at_handshake_tu_ik_at_minimum and the four retry tests. lossy_relay.py
  --drop-above B is a size black hole. Relay at 20 ms RTT, 1 MB, the first 1204 datagram
  dropped, times from the first data datagram (drop / retry / first 1452):
  Eight client -> Rust 10.8 / 59.3 / 82.6 ms (no drop: 1204 at 10.4, 1452 at 30.9);
  EE IK c2s 10.9 / 57.5 / 77.9, RR 10.9 / 59.7 / 82.6; EE PQ c2s 60.7 / 331.8 / 362.1,
  RR 74.4 / 346.4 / 376.4; the server's direction (no data until the echo, so its loss
  is declared later) EE IK 21.1 / 246.6 / 268.4, RR 21.5 / 241.4 / 262.4. Black hole
  (>= 1204 dropped, Eight client): 1204 lost at 14.0 and 63.1 ms, then 689 at 563 ms.
  10 MB echo round trip at 20 ms RTT, 5 runs each (drop = first 1204 datagram in each
  direction, exactly one drop per direction per run; all passed), min / median / max ms:
  IK none EE 712 / 736 / 914, RR 629 / 658 / 895; IK drop EE 713 / 774 / 883,
  RR 678 / 699 / 1203; PQ none EE 700 / 724 / 1329, RR 607 / 635 / 777; PQ drop
  EE 934 / 957 / 1060, RR 865 / 908 / 1213.

## Guides (notes)

- C port: lingua_brevis branches stp-c-* (latest stp-c-cap15 0108d3c4b).
  Its rows are in private_cōdex/cursus_android/PARITY.md on
  stp-c-cap15: ik-risk c8a4c819f/6c0577bd3, early ACK 304138218, loss-anchor cap
  4c4d7fc3a, pool-gate grant d2b2e83fd, batched pacing 77c3d77df, netwatch 1 ms
  bf79d18c3, rxmod 3cbad672c, ECN 67d5feee1/e64218150, PQ plan 443c97350, PQ wire
  49fd362ce/d176e4d69/ca4e11afa, WH3 C 6bbdff769, cap 15% 0108d3c4b, ACK-only
  exempt from pool window 2680a6faf.
- Rust log 87a5023..7cdbde5 (src, stp_rust/src, PROTOCOL.md): /tmp/stp8_rustlog.txt
  (176 commits). Eight already has: pqIK3 handshake/migration/offer64, hello backlog,
  rescue fairness a762f7f, strict responder cfaf2dd, ack capacity 7a9fe19,
  plaintext removal aa8e2ab, plain range 89e601c, listen 07e470c, receive max 9a8e285.
  IK to port: ik-risk (3492cf2, 6ff9e1f, c37af71, dd47e6c cap 15%, infra 0d8cd07,
  95e8cf2, 947eeba, 79be092, 7a1d3b2), early ACK/first-RTT (C 304138218),
  793532b ACK page, 7754530 loss anchor cap, pool-gate grant idle, batched pacing
  0554cbe/9361d65, ECN/CE, rxmod b85a745/4e1fed8, netwatch 2eda6c0, ff2a99b ACKs
  exempt from pool window, 47d3d9c idle peers, startup retention (e7d4f88, 7871f9f,
  b77a8f3, 7abfb2d).
  PQ to port: wirehair3 K001 (77129d7, 8704c3d; ~6.5k lines Rust; C port of the older
  PQ26 profile in lb-stp-cap15 core/stp/wh3*.c ~6k lines), fec_pq (954fac8...),
  PQ planning (C 443c97350 fec_plan.c), PQ wire/piece trains, TU 448 (8a40158),
  pq pacing 63f642e. Brevis transport_stp has none of the PQ FEC or ik-risk.
- Eight sizes: wirehair/codec.8 7750, connection.8 2437, receive/receiver.8 2340,
  connection_cc.8 2149, endpoint.8 1804, send/queue.8 1160, send/policy.8 1063,
  fec/{adaptive,target,recovery,congestion}.8.
- Parent: import merged to main a6ecd6b. Agent eight-wh3 (branch eight-wh3) ports WHV3K001 to stp/wirehair3/*.8;
  merge it when needed (disjoint files). New toolchain 2026.12.16.d: parent will send path.
- ik-risk guide: C diff saved /tmp/c_ikrisk.diff (lb c8a4c819f, 820 lines). Eight
  map: risk state fec/target.8 (Stp_Target_Risk_State, stp_target_risk_rate :166,
  raw_risk :133, decision_risk :218, risk_admission :237, duplicate_now :250,
  tail_plan :477); planner send/planner.8 (admit_target :73, target_refresh :122);
  connection_cc.8 risk_note :695, delay_quiets_risk :2046.
- ik-risk mapping notes: Rust stp.rs ensure_budget_root :4899 (root_packets), start_fec_group
  :4946 (root_packets = ceil(k*total/len) :4966; per-segment re-admission :5010 when !pq &&
  restart none && offset>0), segmenting start :5399 (root admit with ceil(len/payload)).
  Rust risk model fec.rs: AppEvidence :1776, RiskRatchet :1866, risk_anchor :2034,
  root_send_rate :2427, raw_risk :2445, update_latch :2475, step_hit :2494, P_FLOOR_PQ
  :3077, PQ_DUP_P :3079, pq_p :3090, pq_admission :3112. C current: lb-stp-cap15
  core/stp/fec_plan.c :789-1210 (evidence, ratchet, root_send_rate, admission).
  Eight: admission at new root in send/planner.8 stp_send_admit_target :84-95.
- C risk extract: /tmp/c_risk.c (fec_plan.c 780-1220), /tmp/c_risk.h (structs+consts)
- Plan for ik-risk: new file stp/fec/risk.8 = translation of /tmp/c_risk.c (C structs in
  lb-stp-cap15 core/stp/stp_fec.h :74-152: fec_risk_config, consts PHI 0.15, floor 0.01,
  dup 0.10, N_SUSTAIN 20, N_QUIET 50, RATCHET_SAMPLES 32, SLOW 0.5, APP_ROOT_SLACK 48,
  SEND_HIST 260; fec_app_evidence, fec_ratchet, fec_risk_send, fec_risk). Then wire into
  Eight's Stp_Target_Risk_State users (connection.8 :548, :1246, :1987; planner.8).
- C call sites for risk (lb-stp-cap15 core/stp): cc.c :53 risk_event on congestion,
  :60 note_risk_limited (!data_active||app_limited||outage -> window_clean=false),
  :196-213 risk rate: risk=min(rate,plan_upps); send_rate? min : app{allowed=risk,
  recent=min(recent,risk), tail}; fec_risk_rate(risk, event_rate, mode, rtt, app);
  :248 send meter sent(now, rtt, app_limited||outage) on every data packet;
  :255 app-limited entry -> window_clean=false, send.limited=true;
  :386-394 after growth samples: if sample_span: limited=!window_clean; window_clean=true;
  note_risk_limited; fec_risk_delivery(sample_rate, span, limited); :482 rescale on TU.
  cc_conn.c cc_growth_samples :186: span/rate of the closed fresh window
  (rate = window_pkts*1e15/span, window = fresh.packets + fresh_n before ack).
  Eight: fresh evidence closes at connection_cc.8 :1323-1326 (hook delivery there);
  risk_rate call connection.8 :1987 (risk_rate = pool_plan(rate), 0 if delay quiets);
  stp_connection_cc_sent connection_cc.8 :588.
- ik-risk plan: (1) stp/fec/risk.8 translating /tmp/c_risk.c chunk by chunk;
  (2) extend Stp_Target_Risk_State (fec/target.8) with design, evidence, ratchet, send
  meter, app {allowed,recent,tail[17]}, window_clean, smoothed rtt; (3) admission takes
  root_packets (design branch); (4) hooks: cc_sent -> send meter; fresh evidence close
  connection_cc.8 :1326 -> delivery sample; risk_congestion -> risk_event; TU change ->
  rescale; connection.8 :1987 -> app send/rate.
- Eight syntax refs: fec/target.8 head (imports `#local using #import _ "math"`), struct
  Stp_Target_Risk_State :34, Risk_Admission :39, shipped config :54. u128 helpers
  pool_window.8 stp_pool_u128_mul/add/div (div truncates; saturate by hand: hi>=d).
  C consts: CC_ACK_MAX_DELAY_NS 10 ms. risk.8 written from /tmp/c_risk.c 1-79 first.
- ik-risk ported (commit below): risk.8 + target.8 design branch + CC/connection hooks.
  Unit tests 17/17 (risk_test new), IK interop 100 B-10 MB both directions pass.
- Done so far: ik-risk (2c2d3a0-ish), loss cap 7754530 + ACK rtt_us, pacing batches/pace wake
  0554cbe, ACK-only no poll, netwatch 1 ms (2268f28). Already in Eight at import: early ACK on
  CE/gaps (ack.8), pool ACK exempt ff2a99b, idle peers 47d3d9c, ACK page 793532b.
- Not yet: rx moderation (b85a745 pump part), startup retention (Rust stp.rs :1725-1800 structs,
  :4237-4330 retained FEC, :5281, :6196; Eight send/queue.8 + repair.8 rules a/b/c).
- WH3 API from eight-wh3 b81a944: `#import _ "<rel>/stp/wirehair3/wirehair3"`; wh3_descriptor_new_pq,
  wh3_encoder_with_pq_plan, emit_packet_into/emit_repair_into, Wh3Decoder push_packet/run_solve/
  recover_into, WH3_NEED_MORE/WH3_DECODED, wh3_is_err.
- retention refs: Rust diff /tmp/rust_retain.diff (e7d4f88+b77a8f3+7abfb2d); C WIP /tmp/c_retain_wip.diff (wt-stp-c uncommitted)
- Retention notes (Rust e7d4f88+b77a8f3+7abfb2d, diff in /tmp/rust_retain.diff, C WIP /tmp/c_retain_wip.diff):
  Eight send/queue.8 model: source state 0 free/1 queued/2 active/3 done(refs)/4 releasable; unit state 2 active,3 retained,4 retained+ready;
  policy 4 = P4, u.sealed; source.newer=1 set in stp_send_submit (rule b) -> stp_send_delay_done drops; submit also drops sealed P4 units.
  Plain (kind 1 whole / 2,3 fragments) messages have no retention in Eight yet. u.delivered = receipts count (need + sources count < k for 7abfb2d).
  Rust consts: STALL_LIMIT 1s, ID_WINDOW 768, TOPUP_ROUNDS 8, PLAIN_RESENDS 8, PLAIN_TAG_WHOLE 0 (frag i -> i+1), SWEEP = P4_FORGET_FLOOR/8.
  Retain on by default; env STP_STARTUP_RETAIN=0 turns off; ends at first accepted cc event (startup_active) or 1s cumulative stall (lifts id window).
- Parent: new compiler /tmp/eight-tc-2026.12.16.d/8_compiler/8.exe (base/ beside); README must name 8_compiler 2026.12.16.d from code/8_compiler on Judah's wiki.
- 8_compiler 2026.12.16.d: all 26 tests/peers build unchanged, 17 unit tests ok, IK smoke 100,1000000 loss 0 PASS both directions (Eight srv/Rust cli, Rust srv/Eight cli).
- Open: job 2398 (34 MB @5% loss, both directions) FAILED, but binaries were rebuilt mid-run; rerun clean to see if real.
- 34 MB @5% loss rerun clean with new compiler (job 2566): FAIL both dirs. Eight srv/Rust cli: no output, both timeout (124). Rust srv/Eight cli: Eight client "FAIL disconnected" after 1 MB, srv PASS 3 messages. Next: check old compiler build (/tmp/eight-tc) and commit 2a43e14 to bisect.
- 34 MB@5% failure explained: harness DRAIN too short for 34 MB echo (Rust/Rust fails same; DRAIN=60000 Rust/Rust and Rust srv/Eight cli PASS).
  Eight srv + seed 7 loss 0.05 stalls on message 1: the 100 B echo (one 175 B datagram, s2c at 1 ms) is dropped and the Eight sender never resends it
  (base 2a43e14 same; Eight/Eight same; Rust/Rust PASS). That is the "resend lost single-datagram messages" part of startup retention (e7d4f88).
  ACCEPTANCE TEST for retention: DRAIN=3000 TMO=40 sh tests/interop.sh build/stp_echo_peer $R 100,1000000 0.05 (seed 7). Debug peer: tests/zz_dbg_peer.8 (uncommitted; delete), relay trace /tmp/relay_trace.py.
- Rust retention design read so far (stp_rust/src/stp.rs @7cdbde5):
  * consts 1735-1752; RetainedPlain 1762 {msg,dscp,lease,sent,fragments,fragments_acked(bits),outstanding,queued,resends,last_commit_ns,expires_ns}; cap_may_forget = sent && outstanding==0 && (outage||!queued).
  * StartupRetain {lease, window, detached (rule b passed over it), topups}.
  * plain_acked 3962: ordinal 0 (whole) acked -> release(delivered); fragment i tag i+1 -> bit; all fragments acked & sent -> release.
  * plain_finalized 3980: outstanding--; if lost: (record p4_lost_tags for late ack) if !queued: resends>=8 -> release(unconfirmed) else queued=true and push plain_resend if sent.
  * plain_resend_due 4460: front of plain_resend; need=len+3; due-but-doesn't-fit -> goes first next datagram ahead of new messages; pick 4468: if len+3>payload release; resends++, outstanding++, tag(package,0).
  * startup_work 4447: plain_resend nonempty or startup rescue active/ready -> goes before NEW messages of EVERY queue.
  * reclaim_finished_partial 4720: when plain partial send finishes, plain_retained[pkg].msg=msg, sent=true, expires=now+p4_forget_hold if MAX; if all fragments acked -> release; elif queued -> push resend.
  * startup_retaining = startup_retain && !slipstream && interleave_width==1.
  * startup_admit(len, wire, acquire) 5290: window closed (wire) -> block; elif retaining && quota.fits(len): acquire lease or block. Block -> startup_stall (stalled sticky), message pushed back to front of queue, return false.
  * start_message 5356: whole = len <= payload-3; coded = !whole && fec; admit(len, coded, whole || !may_segment). Then for whole non-FEC: plain_retained insert with lease (fragments etc 0); else unretained++.
  * startup_hold(len) 5332 for FEC unit start: lease = pending or acquire(len) if retaining; window = ids.wire_start(lease.is_some()); fec_units++.
  * FEC unit: p4_delivered_enough (1871): p4_sources>=k, or (ungrouped) p4_delivered >= k+2; grouped: every group deficit 0. Eight u.delivered counts receipts (no sources split yet).
  * startup_topup (1928): if startup && next_id>=n && finalized>=next_id && topups<8 && encoder ok: deficit = (sources>=k ? 0 : k+2-delivered) (grouped: max group deficit); if deficit: topups++, n = round_plan(next_id + deficit*groups).
  * p4_tag_acked 3930: on ack, window entry seen(); if delivered_enough && (sealed || detached) -> forget(Delivered).
  * Eight mapping: "detached" = Eight's source.newer flag passing over a startup unit -> instead of dropping (stp_send_delay_done / submit rule b), keep it while u.startup!=0.
  * p4_forget_expired 4089: cap (c) also applies to plain_retained (cap_may_forget) and to detached startup units (expired = (sealed||detached) && due && cap_may_forget). Sweep every STARTUP_SWEEP_NS when anything kept.
  * retain_fec 4323: root gone & startup -> detached=true, expires=last_commit+hold; startup_topup() before the finalized check (topup_rounds++).
  * Eight already has rule (c) via stp_send_delay_deadline/delay_done using u.expires; reuse it for startup units and for retained plains.
  * IdWindow 666: started (ids on wire: FEC units, segmented roots, chopped plain), unseen set (started ordinal of startup units with no ack), holding; open = lifted || started-oldest_unseen < 768. Allocate refuses when live>=1024; retention_full = live>=1024 && holding!=0 -> stall(id).
  * SendQueues 6170+: startup_service(now, startup) each send tick: !startup -> over; stalled = any q.startup_blocked; accumulate stall_ns; >=1s -> timed_out, over, lift_window; retain = enabled && !over -> q.startup_retain each queue; peak bytes.
- Eight send/queue.8 map (for retention): Stp_Send_Ids {next,live} in send/framing.8:82 (shared per connection, c.ids; tests/rescue_fairness.8:34 inits one).
  source fields line 14; unit fields 35 (delivered = receipts, no sources count -> add `sources` for p4_delivered_enough sources>=k; single group always, see comment 515).
  stp_send_source_unref 429, drop_unit 443 (releases retained bytes, id), forget_hold 489, delay_deadline 498 (expires=last_send+hold), cap_may_forget 520, cap_at 527, cap_due 546,
  delay_done 557 (P4 sealed only: delivered>=k+2 drop; finalized>=sent&&sent>=n drop; source.newer drop [rule b]; gate; cap), rescue_plan_unit 585 (not P4), retain 613 (quota: retained_bytes/limit/slots, evicts oldest sealed), reclaim 686 (unit done -> retain; source done -> state 3/4),
  submit 731 (marks all sources newer; drops all sealed P4 units [rule b]), start 839 (acquires root id).
  Plain frames: policy.8 kind 1 whole (no tag; coded==0), 2/3 chopped fragments.
- send/repair.8 map: Stp_Send_Tag 235 {valid,seq,package,first,count,duplicate,outcomes(bit4 finalized,bit8 counted, 32..63 width),loss_bits}; tag_commit 255(seq,package,ordinal,width); tag_received 309 -> matches unit by u.id==t.package, u.delivered += count, delay_done; tag_finalize 342 -> stp_send_finalize 40 (finalized/lost; P4 demand n=k+base+lost+tail; delay_done; ready requeue; drop if finalized&&!sealed P4).
  close_root 199 seals P4 units (repair.8:222). Plain kind-1 frames are not tagged at all today.
- Retention port plan (Eight): (1) id window in Stp_Send_Ids (unseen ordinals array <=1024 since holding<=live); (2) unit fields startup/detached/topups/unseen/sources;
  (3) rule b exemption for startup units in submit + delay_done (detach: expires=last_send+hold); (4) delivered_enough incl sources>=k; (5) topup; (6) retained plain table per queue (tag kind-1 frames with ordinal 0, fragments i+1), ack/finalize -> release/resend, resends ahead of new messages;
  (7) admission stall (quota/window/id) + per-tick startup_service in connection (end at first accepted cc event; 1s stall limit); (8) STP_STARTUP_RETAIN env (Eight peer: os getenv?).
- Parent: eight-wh3 DONE at 8dad5c6 (stp_eight/WH3.md, EIGHT_OPT=1 for speed). Merge after retention, for fec_pq.
- More Eight map: per-datagram build: send/multi.8 stp_send_multi_packet 123 -> fair pick -> policy.8 stp_send_policy_fragment 791 (finish/reclaim, rescue_peek, admit_target, target_refresh, peek, encode, frame_write, accept, tag_commit only for coded kind>=4 at 900, queued_framed).
  policy_packet 926 (duplicate of datagrams with whole frames at seq+1, tag_duplicate). Receipt: multi_received 290 -> policy_received 1054 -> tag_received; multi_finalized 298 -> tag_finalize.
  owner_committed 996 sets u.last_send. queue.8: plan 861 (non-segmented unit takes s.root id: u.id=s.root, s.root_live=0), peek 957 (plain: kind1 whole if offset0 && len+3<=space; else kind2/3 chop, at most 2 frags since fill_tier only chops if rest fits next datagram), accept 1037, fill_tier 1067, pack_plain 1105 (fec off path).
  Rust startup = state.startup_active() (stp.rs:8165), passed to buf.startup_service(now, startup) at 15720. Rust startup_blocked 5322: bytes && !quota.has_room || window && !window_open || id && retention_full.
- DESIGN for plain retention in Eight: reuse Stp_Send_Unit with policy 5 (plain), state 3 only (never 4 so rescue_peek ignores), u.id = s.root (taken like non-segmented plan), refs source;
  fields plain_frags/plain_acked/outstanding/queued/resends + up to 2 outstanding seq slots {seq, dup(seq+1), lost mask}; plain_received/plain_finalized(q, seq, lost) hooked next to tag_received/tag_finalize; resend whole (len+3) ahead of new messages in policy_fragment.
- Rust RetentionQuota (stp.rs:963): byte_limit=FEC_RETAIN_SOURCE_BYTES/count, slot_limit=FEC_RETAIN_SLOTS/count; acquire fails if bytes>limit-used or slots full; fits(b)=b<=limit&&slots!=0; has_room. Sealed units also lease at 4261 (retain).
  Eight equivalent: q.retained_bytes/retained_limit/retained_slots (send/queue.8 retain 613). Startup lease = count u.len into retained_bytes at admission (unit u.lease=1).
- Eight hooks: connection.8 stp_connection_sender_maintenance ~1638 and send tick ~2062 loop queues calling stp_send_p4_service: add stp_send_startup_service(ids, queues, count, now, cc.startup_done==0) there (connection_cc.8:158 startup_done).
- Rust sealed-unit retention (stp.rs ~4245-4262): expires=last_commit+hold; delivered_enough -> forget; startup unit keeps its lease; else acquire lease, none -> forget(Quota) (NO evict-oldest). Eight retain 613 evicts oldest sealed: check later if that's a parity gap (rule c quota).
- queue.8 line refs (pre-retention edit): Stp_Send_Unit struct 35-67 (last field delivered); retain 613; submit 731 (marks prior sources newer 748; drops sealed P4 units 755-761 = rule b -> skip u.startup!=0 units, set detached).
- IMPL PLAN part 1 (FEC startup units): unit fields startup/detached/topups/unseen/sources; plan(): u.startup=q.startup_retain, q.startup_bytes+=u.len (lease; NOT in retained_bytes/retained_refs);
  drop_unit: startup -> startup_bytes-=len; retain(): startup unit skips quota/refs/evict, never evicted; quota used = retained_bytes+startup_bytes.
  delay_done 557: allow (sealed||detached); newer && startup -> detached=1 not drop; enough = delivered>=k+2 || sources>=k; finalized>=sent&&sent>=n && startup && topups<8 -> topup n=sent+deficit, ready.
  tag_received: sources += ids in [first,first+count) below k.
  Part 2 plain retention (policy 5 units). Part 3 admission stall/id window/startup_service/env.
- PROGRESS part 1 (uncommitted, queue.8): unit fields startup/detached/topups/unseen/sources added; queue fields startup_retain/startup_bytes/startup_blocked/startup_block_bytes/startup_stalled (+init);
  drop_unit releases startup lease + stp_send_window_seen(ids,u) [TODO define]; retain(): startup units skip quota (count in slots; used=retained+startup bytes), never evicted; retain_ready helper;
  plan(): startup=1 if q.startup_retain && policy 4, startup_bytes+=len, stp_send_window_hold(ids,u) [TODO define]; submit rule b -> stp_send_detach for startup; delay_done rewritten (delivered_enough incl sources, topup, detach); stp_send_topup.
  TODO: (u).failed field exists? check; tag_received sources count; owner_committed deadline; window funcs in framing.8; plain retention; startup_service; env.
  window funcs done (framing.8 Stp_Send_Ids grown; queue.8 window_hold/seen wrappers). Next: started++ for non-startup FEC unit starts + chopped plain; tag_received sources+seen; owner_committed deadline for detached.
- PROGRESS part 1 done & compiles (echo peer): framing.8 window funcs (start/drop/open/retention_full, holding); plan() wire_start for all P4 units; repair.8 tag_received counts sources + window seen; policy.8 owner_committed deadline also for detached.
- Part 2 design (plain retention): receipts flow connection.8:531 multi_received(latest,seq) -> per policy tag_received; finalized connection.8:544 multi_finalized(latest,seq,lost) -> tag_finalize per policy (received seqs also get finalized lost=false? CHECK).
  Plain unit policy 5 created in policy_fragment after accept for kind 1 or kind2 offset0 with s.len<=payload-3 while q.startup_retain; kind3 -> slot fragment 1. Slots: plain_seq[2](seq+1), plain_frag[2], plain_dup[2], plain_lost[2]. Dup: policy_packet duplicate_pending -> mark slots seq as dup (copy at seq+1).
  Received(seq) -> acked bit; all frags acked -> drop unit. Finalized lost (both copies if dup) -> if all slots resolved & not acked: resends>=8 drop else queued -> resend whole (len+3) first in policy_fragment. fec-off pack_plain path not covered.
- Part 2 code written at end of send/queue.8 (plain_sent/settle/duplicate/received/finalized/due/resend_peek/resend_accept/expire). TODO hook into policy.8 (fragment after accept, resend before admit; policy_packet duplicate; received/finalized in policy+multi). No cap wake timer for plain yet (Rust STARTUP_SWEEP).
- Parts 2+3 implemented (plain retention hooks in policy/multi; startup_admit in stp_send_start; stp_connection_startup_service in connection.8; cfg.startup_retain_off; ids init). ACCEPTANCE PASS all 3 pairings (seed 7, 5%). Next: unit tests, seed sweep, 34MB DRAIN=60000, env in peer, cap wake/stall deadline, commit.
- Added: cap_due wakes for plain units (queue.8), stall deadline in service_deadline (connection.8), cfg startup_retain_off in context.8 + package.8 config, echo peer reads STP_STARTUP_RETAIN. Unit tests 17/17 ok.
- Sweep seeds 1-9 @5% (100,1000,100000,1000000): all PASS except Eight srv/Rust cli seeds 1, 9 (timeout). 34MB DRAIN=60000 PASS both dirs. Retain=0 smoke PASS.
  Seed 1 trace: Eight srv got 100 & 1000 B, its 1000 B echo never arrives: s2c 1452 passes 7.7ms, s2c 1204 dropped 8.5ms, then no resend (only acks/probes). Investigating (base/retain-off/E-E runs: job 3432).
- Regression bisect seed 1 Eight srv: base 2a43e14 & 6bcec69 pass 2/2; 0f5b3d8 (ik-risk) 1/2, 6e6b3c2 0/2, 2268f28 1/2 -> flaky failure introduced by ik-risk commit. Debugging in /tmp/dbgtree copy with prints.
- FIX: stp_send_has_unsent (send/fair.8) must report a queued plain resend, else no datagram is built (seed 1 fail). The ik-risk 'regression' was just base luck (dups); retention covers it, like Rust.
- Startup retention DONE (commit below): send/queue.8 (unit startup/detached/topups/unseen/sources, plain policy-5 units, admit, topup, detach, info counters), send/framing.8 (Stp_Send_Ids id window + startup state), send/policy.8 + send/multi.8 hooks, send/fair.8 has_unsent, send/repair.8 sources/seen, connection.8 (startup_service, stall deadline, set_startup_retain, stats), statistics.8 Stp_Startup_Retain_Info, context/package config startup_retain_off, echo peer STP_STARTUP_RETAIN.
  Tests: tests/startup_retain_test.8 ok; 18/18 unit ok; IK interop @5% seeds 1,3,7,13 x3 pairings PASS + loss 0 both dirs PASS; earlier seed sweep 1-12 PASS (1 drain-race fail, re-runs PASS).
  Gaps vs Rust: fec-off pack_plain path not retained; per-queue Eight retain() still evicts oldest sealed unit (Rust forgets the new one on quota) - check later; no separate STARTUP_SWEEP timer (cap_due covers plain units).
- PQ interop (STP_PQ=1) fails for messages >=1000 B even at loss 0 and at HEAD before retention: pre-existing, Rust 11 PQ uses WH3 fec_pq -> phase 2b.
- Retention follow-ups: Rust retain_fec has NO quota at retain time; quota/lease only at p4_seal_retained (sealed units: acquire, else forget Quota). Eight retain() checks quota for every unit and evicts oldest sealed. Pre-existing divergence (Rust 7.0.0 too) - fix later.
- 9361d65: docs/comments only (nothing to port).
- rxmod (b85a745 + 4e1fed8): RxModeration{epoch_start,count,gap,busy,last_rx,rtt,prev_rtt}; EPOCH 1ms, BUSY_EPOCHS 2, BATCH 32, MIN=PACE_QUANTUM_MIN_NS, MAX=PACE_QUANTUM_NS, STEADY_GAP 500us, RTT_DIV 8.
  roll(now): span<EPOCH return; prev_rtt=rtt,rtt=None; steady=span<2*EPOCH&&count>0; gap=steady?span/count:MAX; busy=steady&&gap<=STEADY?busy+1:0; count=0; epoch_start=now.
  drained(now,n): n==0 ret; roll; count+=n; last_rx=now.  path(min_rtt): rtt=min (MAX ignored).
  hold_ns(now,cap): roll; busy<2 || now-last_rx>=STEADY -> 0; rtt=min(rtt,prev) or MAX; cap=min(cap,MAX,rtt/8); cap<MIN -> 0; clamp(gap*32, MIN, cap).
  Pump: rx_hold_cap=MAX, per connected conn path(target_min_rtt); active-retry ACK-only branch: rx_hold_cap=min(pace_quantum); hold=min(hold, deadline-now); wait ignores the socket (fd -1) for hold if >0; drained(now, receive_round) after each receive phase.
  needs_active_retry split: active_sending (no ack part) decides 500us include; ACK-only = due at ack timer.
  Eight drivers: package.8 stp_pump_ingest/epoch/wait (echo peer, browser; wait = stp_network_wake_wait(socket) until next_wakeup) and linux/loop.8 (endpoint loop; active retry = blind stp_linux_sleep_for 500us = old pre-0554cbe Rust!).
  Eight frame pump: per-conn service_deadline (connection.8 ~2171 service_active_retry only for data -> ACK-only no poll already). rxmod plan: RxModeration in Stp_Ctx (package.8); drained after stp_pump_ingest (taken); stp_pump_wait computes cap=min pace quantum (stp_connection_pace_quantum_ns) over active peers + path(c.cc.min_rtt_ns) and waits socket -1 for hold. package.8 stp_pump_wait ~1038, ingest ~969.
- rxmod DONE (uncommitted->commit next): stp/pump/rx_moderation.8 (+tests/rx_moderation_test.8 ok, in run_unit.sh), frame.8 stp_frame_pump_rx_cap, platform/wait.8 stp_network_wake_wait_for(readable) (win notify-only wait), package.8 Stp_Ctx.rx_mod, ingest->drained, stp_pump_wait hold. linux/loop.8 NOT changed (still blind 500us sleep, pre-0554cbe). Interop 1k/1M/10M loss0 3 pairings PASS.
  rxmod verified: 20 MB over relay delay 20ms (Rust cli -> Eight srv) PASS 5.5 s, strace: 398 of 9616 ppolls are notify-only 1 ms holds.
- COMMITTED: 936fa38 startup retention; 19dc4c5 rxmod. Unit 19/19 ok. Parent informed of 936fa38 (not yet of 19dc4c5).
- NEXT IK: pool-gate grant idle; retain() quota divergence (Rust: quota only at seal, forget new); linux/loop.8 blind active sleep (pre-0554cbe); then PQ (merge eight-wh3 8dad5c6).
- Remaining IK after 19dc4c5: pool-gate grant idle (C d2b2e83fd), ECN/CE (C 67d5feee1/e64218150) - check if Eight has; retain quota divergence; linux/loop.8.
- pool-gate grant idle: ALREADY in Eight (connection.8:2126 idle = app_limited || gated&&refused).
- ECN: no Rust commits in 87a5023..7cdbde5; Eight has ecn at import. Remaining IK: retain quota, linux/loop.8.
- retain quota: send/queue.8 stp_send_retain no longer evicts the oldest retained unit; a unit over the quota is forgotten (Rust P4Forget::Quota). Granularity still Eight's (source bytes charged once per source at retain, all retained units count as slots; Rust leases per sealed unit at p4_seal_retained). Interop @5% seeds 5,9 PASS.
- linux/loop.8 is not imported by anything (stp, tests, peers); left as is (blind 500 us active sleep = pre-0554cbe). Drivers that matter: package.8 stp_pump_*.
- COMMITTED 52d8c6d retain quota; merged eight-wh3 -> c630361. Parent informed (rxmod, quota, IK done, starting PQ).
## Phase 2b PQ plan
- Rust PQ files: fec_pq.rs 1428 (UNIT_CAP 32MiB, MIN_SYMBOL 576, MAX_SYMBOL 16384, MAX_K 60000, DECODER_EXTRA_ROWS 24, plan cache K<=256 x64, symbol_for_room/payload, piece_plan/range, symbol_loss(_ppm), Encoder/EncodeJob, decoder_charge, Decoder (INLINE_SOLVE_BYTES 256K, INLINE_SYM_MAX 2M), pieces: PIECE_MAX_GAP 15, PIECE_CONT_KIND 0xC0, NONCE_WINDOW 1024, MAX_PIECE_BYTES 604, PieceAssembler, split_symbol_frame), pq_wire.rs 1311 (pre-conn layer), pq3.rs 953; stp.rs ~126 refs to fec_pq/piece.
- Spec: PROTOCOL.md 1265-1470 "PQ FEC (pqIK3 only)" + "PQ symbol pieces" 1371; "PQ repair curve" 2671. PQ connection = magic1 CONNECT_MAGIC1_PQ3: NO Wirehair V1 at all.
- Rust PQ commits to port (87a5023..7cdbde5): 954fac8 fec_pq; 5c51d4d/716a13f/bcf3e0f/683c8fd piece trains; 4f73b03/9779204/ee9ebcf in-place decode; c223ea1 slice planning; 79be092/95e8cf2/4d86b42/0d8cd07 PQ risk; 63f642e copies pacing; b6b03d8/0dedbe2 self-migration; 50a4733 pq_wire; d32ae85 handshake off rx path; 0807ab1 stats.
- PQ FEC wire (PROTOCOL 1265+): S mult of 64 in 576..16384, s_code=S/64-1 (codes 0..7 invalid -> ignore before alloc); symbol_for_room = largest 64-mult fitting after header.
  Kind 4: kind,L[1..3],unit_id[3..11],block_id[11..15],unit_len[15..19],s_code[19],symbol[20..] hdr 20. Kind 6: kind,L,unit_id[3..11],block_id[11..15],s_code[15],root_id[16..24],total[24..28],unit_index[28],symbol[29..] hdr 29. No kind 5 on PQ (ignore).
  kind6 unit_offset=index*C, unit_len=min(C,total-off), ignore off>=total. Units: <=C one kind-4 unit; larger -> kind-6 C-units + remainder; last unit <=S has K=1 repetition (repair = unit zero-padded to S); K=1 invalid for kind4/non-last kind6.
  Threshold: 1 datagram -> kind 1; else FEC if first unit K>=2 at chosen S else plain 2/3. Pieces below TU 618 (k4)/627 (k6). Sender rules: train starts only in empty datagram, continuations first in next data packets with d<=15 else abandon (symbol lost); tags on first piece seq; pieces never duplicated; stats pq_piece_trains/_abandoned.
- Eight PQ state now: association.8 magic1 (STP_MAGIC1_NOISE vs PQ3), a.pq Stp_Pq_Hs, pq_blob; files pq3.8 pq_assoc.8 pq_cache.8 pq_server.8 pq_wire.8 (handshake). Data path (send/, fec/, receive/) has NO PQ branch: PQ conns use Wirehair V1 like IK -> Rust 11 rejects/ignores -> PQ >=1000B fails. Need: per-connection pq flag into send queues + receive, fec_pq module (stp/fec_pq/*.8) on WH3.
- PQ integration map (stp.rs fn@line): read_frame_pq 312, valid_pq 2828, pq_symbol_bytes 2757, pq_piece_train 2767, pq_pieces_per_symbol 2775, connected_payload_admitted 2747, fec_layout 2779, pq_slice_advance/settle 2113/2144, FecEncoderState::start 2500, fec_block_bytes 4803, adaptive_unit_cap 4848, may_segment 4882, segmented_class 4892, start_fec_group 4939, segment_geometry 5492, next_fragment 5714, q.pq set 6223, piece_acked/resolved/abandon/fill_piece 6567-6608, fec_on_packet_finalized 6638, fill_packet_with_dup 6762, pq_frame_len 7019, write_fragment 7037, pq_pieces assembler 7191 + rx 13179, receive limits 9665-9707.
  fec.rs: receive_memory_charge 25, Encoder pq 292/EncodeJob 339, Decoder pq 548-675, LossTracker pieces set_pieces 1335 (p=symbol_loss(mean,pieces)), PQ risk 2389-3214 (risk_config, pq_app_window_ns, risk_admission, pq_slice_symbols, tail_from, plan_at_unit_*, pq_unit_plan, plan_with_loss, pq_p, pq_admission, pq_curve, pq_blend, pq_resolve, pq_reserve, plan_with_policy_max).
  Asked parent (after 52d8c6d) to fan out part A (pure fec_pq.rs module) to another agent; awaiting reply.
- Parent: eight-fecpq (branch eight-fecpq from c630361) does part A in stp/fec_pq/, tests/fec_pq_test.8, FEC_PQ.md. I do B; stay out of stp/fec_pq/; merge when done.
- PQ rx map: wire.8 stp_frame_next (~line 300-357, kind meta 4/5=18, 6=34; f fields id block_id unit_len block_bytes root_id total unit_offset data data_len) + stp_symbol_valid wire.8:359. Callers: receiver.8:431 (reserve wholes), 2294, connection.8:1125 (main rx loop, c.receive_cursor; stp_receive_frame(*c.rx,f,...)), connection.8:2521, send/policy.8:994, multi.8:220 (own-frame scans).
  receiver.8 stp_receive_frame 1919; FEC validity at ~2045 (stp_symbol_valid, kind6 root==id); stp_rx_fec_add(r,s,f,now) results 1 done/2 withhold/3 pending/4 close; kind6 -> stp_rx_root_finish.
  Rust rx: pq_fec = magic1==PQ3; pieces: piece_kind(first byte) -> PieceAssembler.push(nonce,payload) (reservation PIECE_STATE_BYTES from receive budget, else memory_erased) -> Complete(frame) processed as datagram; read_frame_pq: kind 4/6 PQ layout (+dup kinds via target_dup_kind), kind 5/FEC from read_frame -> Unknown; layout=wire_fec_layout_pq(len,S,segment) = fec_pq::block_count(len,S) (valid S, 0<len<=32MiB, K<=60000) and K==1 only for last kind6 unit; valid_fec_symbol: id<K -> block_len exact else ==S; segment.valid_pq: total<=MAX_JUMBO, total>UNIT_CAP, off%CAP==0, off<total, len==min(CAP,total-off).
- PQ B step 1 (uncommitted): wire.8 stp_frame_next_pq + STP_PQ_FEC_HEADER_SIZE 20 / SEGMENT 29 / STP_PQ_UNIT_CAP (f.kind=0 for kind5/bad index, block_bytes=(code+1)*64). Not yet wired into callers.
  Eight receiver stp_receive_frame: kind<2||>6 -> IGNORED; stale checks; kind 2/3 plain; FEC branch later (~1960-2148) ends in stp_rx_fec_add (receive/ fec decode). Next: receive PQ validation (layout_pq, valid_fec_symbol, valid_pq), PQ decoder branch in stp_rx_fec_add (needs eight-fecpq Decoder API), conn flag pq (association magic1 == PQ3) -> connection.8:1125 use _pq parser; pieces assembler before parse.
- PQ B step 2 (uncommitted, compiles): wire.8 stp_symbol_valid_pq; Stp_Receiver.pq (receiver.8) used for validity; connection.8 rx loop (~1125) uses stp_frame_next_pq when association.magic1==STP_PQ3_MAGIC1 and sets c.rx.pq=1.
  Eight rx decode is V1-bound: stp_wh_* (create/decode/recover, async stp_wh_work_*) in receiver.8 1267-1860, fec_async; source-only state (K<=256, source blocks) is codec-free. PQ needs Wh3 decoder branch (Rust MessageDecoder.pq: add -> Push NeedMore/Done, set_deferred for worker, pending(), run(budget)). WAIT for eight-fecpq Decoder API.
- Send map for PQ: send/queue.8 stp_send_plan (~1017): cap=q.unit_cap (rejects >2 MiB!), width=payload-21 (seg: -37) clamp 16383, len-1, >=MIN_SYMBOL; k=ceil(len/width); unit fields set ~1080. Encoding: send/policy.8 encode cache (key.width 394/741, frame width 584), stp_wh_* V1. PQ needs: q.pq; width=fec_pq symbol_for_payload(payload,20|29) (+pieces); unit_len<=S -> no FEC; cap 32MiB; WH3 encoder; PQ frame write (kind4 hdr20, kind6 hdr29 w/ unit_index).
  Rust fec_block_bytes 4803: no FEC if len<=payload-WHOLE_HDR; pq -> pq_symbol_bytes(len,payload,20). may_segment pq: adaptive && len>UNIT_CAP && pq_symbol_bytes(UNIT_CAP,payload,29); segmented_class pq: len>UNIT_CAP; adaptive_unit_cap pq: UNIT_CAP. pq_symbol_bytes(u,payload,hdr): (s,_)=symbol_for_payload; u<=s -> None; layout_pq valid. pq_piece_train(s,payload,hdr): payload<hdr+s && s<=MAX_PIECED_SYMBOL && piece_plan(s,payload-hdr,payload-1).n>=2. pq_pieces_per_symbol(payload)=symbol_for_payload(payload,29).n or 1.
  Eight fec/target.8 already has pq_p (line ~151); risk.8 has pq_app_window_ns. Rust fec.rs PQ risk fns: pq_slice_symbols, plan_at_unit_slices, pq_unit_plan, pq_risk_of, pq_admission, pq_curve, pq_blend, plan_mean, pq_resolve, plan_with_policy, PQ_FULL_SUM_K 12, ln_det, pq_reserve -> check which exist in target.8.
- COMMITTED e074d1e PQ rx parse/validate. IK @5% seed3 PASS after it.
- fec_pq API (eight-fecpq 9d8dd29 compiles; import `using #import _ "<rel>/stp/fec_pq/fec_pq"`): prefix fec_pq_/FecPq/FEC_PQ_. consts UNIT_CAP MIN_SYMBOL MAX_SYMBOL MAX_K MAX_PIECED_SYMBOL PIECE_STATE_BYTES MAX_PIECES INLINE_SOLVE_BYTES INLINE_SYM_MAX_BYTES PIECE_MAX_GAP PIECE_CONT_KIND PIECE_NONCE_WINDOW MAX_PIECE_BYTES.
  math: valid_symbol(s) bool; symbol_code(s) (0 none); symbol_from_code(u8); symbol_for_room; block_count(len,s) (0 none); unit_count; unit_extent(total,i,*off,*len) bool; piece_plan(b,first,cont,*n,*len0) bool; piece_range(n,len0,b,j,*start,*len); symbol_for_payload(payload,hdr,*s,*n) bool; symbol_loss(p,n) f64; symbol_loss_ppm(ppm u32,n) u32.
  Encoder: FecPqEncodeJob j; encode_job_new(*j,msg,msg_len,start,len,s) bool; encode_job_run(*j,*Wh3Budget)->WH3_JOB_PENDING/READY/FAILED; encode_job_finish(*j,*FecPqEncoder) bool; encode_job_free; encoder_block_into(*e,id u32,out,out_len)->len (0 fail); encoder_free. msg borrowed.
  Decoder: FecPqDecoder; decoder_new(*d,len,s) bool; set_deferred(*d,bool); decoder_add(*d,id u32,data,len)->FEC_PQ_NEED_MORE 0/DONE 1/BAD_BLOCK 2/FAILED 3; decoder_pending; decoder_run(*d,*Wh3Budget); is_done; decoder_k; decoder_block_len(len,s,id); recover_into(*d,out,len) bool; decoder_take(*d)[*]u8 (free fec_pq_unit_free(p,len)); decoder_free; decoder_charge(len,s) (0 none).
  Pieces: first_piece_kind(base,n) u8; continuation_kind(gap) (0 none); piece_kind(u8)->FecPqPieceKind{tag FEC_PQ_PIECE_NONE/FIRST/CONTINUATION, base,n,gap}; split_symbol_frame(frame,len,payload,*FecPqSplit{n,first_len,first[..],rest_start[j],rest_len[j]}) bool; FecPqPieceAssembler (zero init; .reservation mine; dropped/evicted) push(*a,nonce,payload,len)->FEC_PQ_PIECE_NOT_PIECE/HELD/COMPLETE/DROPPED; frame via fec_pq_piece_assembler_frame(*a), a.frame_len; held(*a); free.
  Memory: wh3 page maps, no workspace.
- PQ B step 3 (uncommitted): fec/target.8 PQ plan port: plan_with_policy_max_pq (pq_reserve for k>12), ln_det, pq_curve, pq_blend, plan_mean, pq_resolve, pq_reserve, pq_slice_symbols, pq_plan_at_unit_admission, pq_plan_at_unit_slices.
- target.8 PQ plan port VERIFIED vs Rust (probe test in /tmp/rustpq copy): ln_det, pq_curve, pq_reserve x5, pq_resolve, pq_blend identical.
- Rust a3d8208 (outage probe jitter) PORTED: connection_cc.8 stp_connection_cc_outage_probe_sent next = now + step - step/4 + splitmix64(now) % max(step/2,1); stp_connection_cc_splitmix64 (splitmix64(0) checked = 0xe220a8397b1dcdaf). IK @5% seed 4 PASS both dirs.
- PQ B step 4 (uncommitted): queue.8 q.pq, stp_send_pq_symbol, stp_send_fec_wanted, stp_send_plan PQ width/cap, peek PQ header + f.pq; planner.8 PQ cap/width/plan; framing.8 f.pq write; target.8 PQ plan. q.pq not yet set anywhere.
- PQ B step 5 (uncommitted, compiles): q.pq set from association via stp_send_multi_set_pq (connection.8 before both multi_packet calls); policy.8 pq_encode (source copy, repair via fec_pq encode job unlimited budget); receiver.8 pq_fec_add (fec_state 5, slot pq_live/pq_dec, recover into arena buf). PQ loss0 1k-1M PASS Rust srv/Eight cli and Eight/Eight; Eight srv/Rust cli FAILS at 1000: Rust sends 448-B datagrams early (small TU) => PIECES needed (rx first).
- COMMITTED PQ WIP (q.pq, encode, decode, PQ plan) and merged eight-fecpq 5b461d1 (FEC_PQ.md). Next: rx pieces in connection.8 ~1305 (after suppress_wholes=false): piece_kind(plain[0]).tag!=NONE -> push(nonce) -> COMPLETE: receive_plain=frame, len=frame_len; else nothing. Then tx pieces.
- rx pieces DONE (connection.8 pq_pieces assembler; freed in destroy; no receive-budget reservation of PIECE_STATE_BYTES yet). PQ loss0 Eight srv/Rust cli 100..1M PASS.
- TX pieces design (Rust 6200-6900): PieceTrain{first,prev,owner,dscp,rest} in flight; ledger piece_trains[first]{n,first_resolved,resolved,lost,acked}, piece_conts[seq]=first. fill_packet: copy pending first, then fill_piece (cont kind=continuation_kind(seq-prev) and fits, else abandon: resolved(first, rest.len, lost) + abandoned++), then queues. next_fragment offers pieced frame only into empty datagram; len>room -> write frame to temp, split_symbol_frame(frame,payload) -> first piece is datagram's only frame; trains_sent++. acked(seq): piece_acked -> None until all acked, then ack under first. finalized(seq): cont -> resolved(first,1,lost); first (!first_resolved) -> resolved(seq,1,lost); all resolved -> fec_finalize_original(first, lostany). Prune both maps when seq-k >= PACKETS_WAITING_ACK_CAPACITY.
  Eight plan: ledger in Stp_Send_Multi (send/multi.8).
- tx pieces implemented (uncommitted): queue.8 stp_send_pq_piece_train + peek train in empty datagram; repair.8 rescue_peek PQ header/train; policy.8 piece_buf/piece_new (frame written whole when wider); multi.8 Stp_Send_Piece_Train ledger[256], piece_fill/start/abandon/resolved, received/finalized mapping, piece_trains_sent/abandoned.
- COMMIT PQ pieces tx + stats pq_piece_trains(_abandoned). Verified: Eight cli sends piece train (payload 153, n 4) to Rust; unit 20/20; IK @5% s6 PASS; PQ @5% s8 100..10MB PASS both dirs.
- COMMIT: StpFecState.pieces + stp_fec_set_pieces (symbol loss, policy_fragment on PQ), piece assembler PIECE_STATE_BYTES reservation (stp_rx_acquire; released in destroy; no memory_erased signal). PQ @5% s11 both + E/E 10% PASS.
- COMMITTED 95b01df. 63f642e copy pacing ALREADY in Eight (pq_wire.8 spacing 179200/4480000/44800000 = 20/0.8/0.08 Mbit, COPY_GAP 10ms). Migration, hello backlog: already (line 49).
- c223ea1 slice planning design (in progress): Eight unit sent counts sources+repairs; stp_send_accept (queue.8 ~1283) does sent+=1 and offset+=len when sent==n. Admission: planner.8 stp_send_admit_target -> stp_target_pq_plan_at_unit_admission -> stp_send_plan(q,payload,k+proactive,4) (base = n-k). Tail: stp_send_target_refresh applies tail when sent+1==k && n==k or sent>=k -> must skip while slice live. Plan: unit fields slice_live/root_packets/start/end/a/e/p_sources/draw; queue gets pointers to cfg+risk (queue.8 does not import target: target.8 imports risk, math, wire only, so OK); advance+settle in stp_send_accept before the sent==n check; settle sets base=proactive, n=max(n,k+r).
- PQ slice planning (Rust c223ea1) PORTED: queue.8 Stp_Send_Unit slice_* fields, stp_send_pq_slice_advance/settle called from stp_send_accept (before the sent==n offset step); planner.8 admit_target plans none for sliced PQ units (root_packets = mul_div(k, s.len, len, up)); tail skipped while slice live; queue.slice_cfg/slice_risk point at the policy's. Observed: 10 MB at 5% loss settles k 8681 e 1001.6 p 0.115 r 1237. Verified unit 20/20; IK @5% 100..10MB both dirs PASS; PQ @5% E/R, R/E PASS; PQ @10% E/E 4 parallel PASS.
- Harness note: E/E 10 MB at 10% under parallel load "FAIL crc=124" with server PASS is DRAIN too short (server exits during its echo); DRAIN=30000 passes. One earlier run of the PREVIOUS commit (95b01df) had srv exit 139 (segfault) under parallel load: not reproduced since (11 runs); open.
- COMMITTED db58808 (slice planning). Remaining PQ: in-place decode 4f73b03/9779204/ee9ebcf (worker/deferred; Eight decodes synchronously), d32ae85 handshake off rx path (hello backlog already; check sliced Noise/cached static), 0807ab1 stat fec_decode_max_slice_ns, 4d86b42 PQ risk (check). 50a4733 pq_wire already in Eight (pq_wire.8).
- 4d86b42 PQ risk design: ALREADY in Eight (target.8 design path: step_hit design p >= STP_RISK_DUP_P, design admission). Remaining: in-place/deferred decode on worker + 0807ab1 stat, d32ae85 check.
- d32ae85: covered: Eight has rx_path.8 hello backlog (Stp_Rx_Backlog, hello_backlog_full stat) and noise_incremental.8 sliced Noise; cached StaticKey and NEON ChaCha are performance only. REMAINING PQ: deferred/in-place budgeted decode on a worker (4f73b03/9779204/ee9ebcf; Eight decodes PQ units synchronously on rx) + 0807ab1 fec_decode_max_slice_ns; async budgeted PQ encode jobs (Eight encodes synchronously). Both are performance and latency only; the wire is identical.
- PQ worker decode PORTED (27f6cf8): K > 256 units take a decode worker (refused when full, as V1) and a
  deferred fec_pq decoder that decodes in place into the slot buffer (no copy at completion).
  stp_receive_decode_service runs the solve; stp_connection_decode_service gives each pump pass
  (stp_frame_pump_epoch / linux loop iteration) a 250 us budget shared by all connections, with a
  fallback fresh budget after 1 ms for drivers that never begin passes. A finished unit is delivered
  through c.message like a frame-completed one. Stat fec_decode_max_slice_ns: thread stats and
  Stp_Endpoint_Stats.
- PQ budgeted encode PORTED (86922ba): one fec_pq encoder and one EncodeJob per policy. K <= 256
  builds inline on first repair; a larger unit's job starts from stp_send_policy_prewarm when its
  symbols go out (PQ queues no longer run the V1 Wirehair prewarm, which encoded PQ units with the
  wrong codec) and is stepped by stp_send_policy_encode_drive (one wh3 step per call) in the
  connection's STP_FEC_ENCODE_SLICE_NS tick slice. A repair asked for while it builds returns busy;
  pq_waiting then keeps the frame for the next fragment, like encode_ready for V1. The job holds a
  source reference and is cancelled when its unit is gone, on MTU shrink, and at close (which also
  frees the encoder).
- Slice stat, optimized builds, 10/20/30 MB PQ units: at 0% loss Eight 648-674 us, Rust 496-663 us;
  at 5% loss (10 and 30 MB, 5 seeds each) Eight 576-2965 us, Rust 638-3978 us. The budget is 250 us;
  both overshoot it by one solver step.
- Segfault at 95b01df (exit 139): the core of the crashed debug build shows a
  hardware fault, not an Eight bug. rip 0x1457345, fault on instruction fetch; the leaf callee
  (16-bit big-endian load) had just executed `pop rbp; ret`, rsp is 8 above the stack slot, and that
  slot still holds the correct return address 0x457345. The jump target is that address with bit 24
  flipped. No crash in 110 loaded runs: 8 (or 6) parallel Eight-Eight PQ runs at 10% loss,
  100 B-10 MB, DRAIN=30000, debug builds with bounds and null checks (30 on 0e721ee, 80 on this
  branch). The only failures were timeouts where a lost KeyFetch left stp_echo_peer waiting
  without retrying (fixed in 553108f; 40/40 pass after it).
- stp_peer and stp_echo_peer make their messages before connecting (stp_c cpeer 45987f0). Open
  finding: in Eight-Eight PQ runs at 5% loss (optimized), 10 MB round trips are bimodal, about 11 s
  or about 22 s (Rust-Rust: about 9 s). Before the change about half the runs were fast; with
  messages made before connect, 0 of 14 were. Sending right after connect seems to push
  Eight's startup into its slow mode. Not investigated further.
