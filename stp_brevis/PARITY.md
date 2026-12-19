# stp_brevis parity with stp_rust

Reference: stp_rust at main 7cdbde5 (11.0.0). Brevis files are under
`transport_stp/`, tests under `transport_stp/bench/`.

## Audit vs Rust 1f3e2be

Audit of December 2026 against stp_rust at origin/main 1f3e2be (11.0.0) and
PROTOCOL.md at the same commit. Rust changes since the previous reference
7cdbde5 (efbf9bc, 0ce7ee7, 0a8a43f, aa488c4, 0ff7628, 92d7d11, 8385d75, ea76595,
a3d8208) are all doc, test tooling or already ported (rows below).
Status: **same** (behaviour and constants match), **diff** (with both
locations), **missing**. Rust paths are `stp_rust/src/`, Brevis paths
`transport_stp/`.

| PROTOCOL.md section / behaviour | Rust | Brevis | Status |
|---|---|---|---|
| Address text form, magic1 IK and pqIK3 | stp.rs:502 | address_text.lbc, wire.lbc | same |
| magic2 application offer, Crosslink default | stp.rs:51 | wire.lbc:9 | same; see decision D1 (Cursus id) |
| Noise IK handshake, simultaneous connect, tie break, parallel replacement | stp.rs (handshake) | noise.lbc, association.lbc, pump/handshake.lbc | same (Rust peer interop both ways, run_tests IK cases) |
| pqIK3 handshake, KeyFetch, three-copy pacer, 30 s / 1 h migration | pq3.rs:169, pq_wire.rs:84,110 | pq3.lbc:63, pq_wire.lbc:40-55 | same (hs_interop both ways) |
| KeyFetch response limits (local policy) | pq_wire.rs:1107: 64 KiB/s per IP, 4 MiB/s total, 65536 IPs, 4096 flights | pq_wire.lbc:44-56: same rates, 65536 exact IPs (prune full buckets when full), 4096 flights, same check order | **fixed** a4fa4b0: was 64 hashed IPs / 16 flights; tables on demand from the endpoint memory (flight pages of 64 freed when the last flight ends; IP table 256..131072 slots) |
| ClientHello admission (local policy) | hello_backlog.rs:15: 1024 queued hellos, digest dedup, 250 us-2 ms quantum, 3 deferred passes | rx_path.lbc:36-43: 1024 queued hellos behind the RX exceptional FIFO, 16 pages of 64 records allocated by a burst and freed when it drains; pump/handshake.lbc:30: up to 16 handshakes run at once, round-robin quanta, records allocated per handshake | **fixed** 5d6b0c8: the queue was max(exceptional x 16, min(peer slots, 1024)), preallocated (64 at transport_stp defaults). Remaining diff: Rust runs one hello at a time with digest dedup; Brevis runs up to min(16, FIFO) at once and dedups by source (local policy, not wire) |
| Packet crypto, nonce, replay window 262144 | crypto.rs, wire.rs:4 | packet_crypto.lbc, sequence.lbc:6 | same |
| ACK wire format, feedback pages, bitmap | wire.rs:285 | ack.lbc:138 | same (ack_feedback_test) |
| ACK policy (every n / max delay) | wire.rs:268 | ack.lbc:67 | same |
| ACK policy input RTT before first sample | stp.rs:13781 passes stats.rtt_us (0) | connection.lbc:198 passed 6553500 (sentinel) | **fixed** f85d1b1 |
| ACK delay start | wire.rs:240: now + max delay | ack.lbc:126: max(now, last ACK) + max delay | diff, deliberate (backlog batching of stamped arrivals, from the Lingua Brevis import); decision D4 |
| Liveness, keepalive, outage entry 2 s, probes 250 ms..3.9 s, 120 s expiry, 15 s replacement | stp.rs:15426-15431 | connection_cc.lbc:760-830, outage | same |
| Rate CC: allowed flight, delay bound, ack pace | congestion.rs:680-762 | connection_cc.lbc:917-952 | same (read line by line) |
| Pacing quantum/batch/slack | congestion.rs:1845 | fec/congestion.lbc:120-175 | same (per-pass trace: grant = rate x elapsed) |
| Startup seed, 4x growth, delivery bound | stp.rs:8203 | fec/congestion.lbc:103 | same (identical 20 ms ramp bins, Rust vs Brevis sender) |
| Pool window timers | pool_window.rs:201 | pool_window.lbc:102 | same |
| Design-loss risk, FEC sizing | stp.rs:1579 | connection.lbc:921, fec/target.lbc:145 | same (rows in the table below) |
| Retention, P4 repair, tail | stp.rs:703 | send/queue.lbc, send/repair.lbc | same (rows below) |
| TU discovery: 1204 startup trial, 1452 promotion, 1472 probe, 500 ms floor | stp.rs:18086 | fec/recovery.lbc:7,104 | same (relay traces: identical probe times) |
| Receive moderation | stp.rs:2901 | linux/frame.lbc (frame_rx_hold) | same |
| Network watch, source change | netwatch.rs, stp.rs:7205 | pump/linux_netwatch.lbc | same on Linux; Serenum has no netwatch |
| Wirehair V2 (IK) / V3 K001 (PQ) codecs | wirehair.rs, wirehair3.rs | wirehair/, wirehair3/ | same output (codec tests); V3 solver workspace differs (row below) |
| Send window: packets waiting for ACK | stp.rs:1689 PACKETS_WAITING_ACK_CAPACITY 262144, PacketTags pages of 256 allocated on demand (stp.rs:3715-3770) | context.lbc:64 default tags 2048 flat per queue, gates connection.lbc tag_capacity | **fixed** b7ac5c0: default 262144, send/repair.lbc Stp_Send_Tag_Pages 256-tag chunks from the context memory, freed 512 sequences behind the ordered tail |
| Fixed tables: replay history, CC pending/lost bits, send-time bands, RX reorder, SR ids, retain slots, plaintext ranges, CC events, ACK holes, replacements, hello backlog | wire.rs:4, stp.rs:8142, 8665, 1741, 1702, 2740, 1690, 16126 | sequence.lbc:31 [4096]n64, connection_cc.lbc:51, statistics.lbc:136, STP_SR_ID_WINDOW 768, queue.lbc:89 4096, STP_RX_PLAIN_RANGES_MAX 8192, [64] events, [16] holes | same sizes |
| ACK feedback pages | wire.rs:205 VecDeque trimmed to the HISTORY_BITS floor | ack.lbc:52 [276] pages (262144/960 + 2) | same bound |
| Per-peer API queues (units 32, sources 8, message slots 16, ring 64, rx slots 1024) | growable queues, MAX_RECV_QUEUE_BYTES 64 MiB stp.rs:6984 | context.lbc:57-66 defaults, caller configurable | diff, static by design (Serenum memory). They do not limit below Rust: the message size limit is the caller's maximum (Rust max_message_size), capped at STP_MAX_MESSAGE_BYTES 1 GiB (wire.lbc:19) = Rust MAX_JUMBOGRAM_LEN (stp.rs:10794); 32 units x 2 MiB covers the 64 MiB retain limit; 34 MB echoes run at Rust's rate. The one difference: an application that stops reading backs up after message_slots (16) delivered messages and not after 64 MiB (Rust MAX_RECV_QUEUE_BYTES); flow control then holds the sender, and nothing is lost |
| Message ceiling 1 GiB, local maximum (not negotiated) | stp.rs:7603 | wire.lbc:19, context.lbc:95 | same |
| Threading | pump thread plus app thread | one pump per endpoint (single thread) | diff, architectural |

Constants: every `const` in stp_rust/src (non-test) was matched by value
against Brevis `prius` constants (decimal and hex); the remaining unmatched ones
are hello_backlog.rs digest dedup and quantum (D2), API buffer sizes
(MAX_SECRET_KEY_SIZE and friends, not applicable to fixed-size Brevis keys) and
wirehair3 SYM_MAX_WORK (Rust solver heuristic; Brevis output is identical).

### Fixed in this audit

- f85d1b1: ACK policy RTT before the first sample (table above).
- b7ac5c0: send window. The 2048-tag default pinned the sender at 2047
  packets waiting for ACK (traced: about 130 ms of a 34 MB IK echo at 50 ms
  RTT); now 262144 like Rust, paged on demand. IK echo medians of 7 (Brevis
  both ends, old 2048 / new paged / Rust-Rust): 50 ms RTT 34 MB 2191 / 2086 /
  1841 ms, 10 MB 1317 / 1305 / 1259; 20 ms RTT 34 MB 1545 / 1583 / 1161, 10 MB
  663 / 683 / 580 (20 ms: noise level). Tag memory per queue: old 128 KiB
  (2048 x 64 B) reserved per peer; new 48 KiB idle (3 chunks) and 224 KiB peak
  at full rate, 50 ms RTT (14 chunks of 16 KiB).
- 9fada3e (bench): the Rust->Brevis IK "total_ms ~ 40.4 s" was a harness
  artifact: ik_rust_interop.sh timed until the Brevis server exited, and both
  servers (Rust brevis_peer too) linger 40 s after their last echo. Both
  clients now print send-to-echo time and the script reports it both ways.
  brevis_peer gained a pqIK3 mode so PQ can be measured in all four pairings;
  parity_matrix.sh runs the matrix below.
- 7cbdee2, 693f834: pump CPU. Wirehair work quanta 512 -> 16384 bytes; the pacing
  batch wait is computed only when the pacer is not ready (as stp.rs:14964);
  stp_risk_send_tail scans its history once (bit-identical, risk_tail_test). IK
  34 MB at 20 ms, medians of 7: 1490 -> 1469 ms. Remaining CPU gap (server,
  whole echo: 1058 ms Brevis against 684 Rust, of which about 140 ms is Wirehair
  and about 300 ms is spread across the per-packet path) goes to the
  brevis-wh-resumable and brevis-pump-opt branches.
- a4fa4b0: KeyFetch limits at Rust's sizes (D3), pq_kf_limit_test.
- 5d6b0c8: hello backlog always 1024, paged on demand (D2), rx_backlog_test.

### Decision items

- D1 Cursus application id: PROTOCOL.md:102 and Rust MAGIC2_APP_CURSUS use
  0xeb4c_b1b1_136a_9855; the Brevis/C ecosystem (lingua_brevis Cursus,
  hs_interop alias brevis-cursus) uses 0xD664_7F91_5C39_4A7C. The library is
  neutral (Crosslink default); the ecosystem must pick one.
- D2 ClientHello admission: the queue is now Rust's 1024 (5d6b0c8). Left: Rust
  runs one queued hello at a time with a time quantum and digest dedup; Brevis
  runs up to 16 at once (bounded by the RX FIFO) in Noise microquanta. Local
  policy, not wire, and Brevis admits at least as many.
- D3 KeyFetch tables: done (a4fa4b0), Rust's 65536 IPs / 4096 flights, on demand.
- D4 ACK delay start: keep (Brevis services stamped backlogs) or switch to
  Rust's now + max delay.
- D5 IK throughput: see the measurement notes. The gap is CPU, not protocol.

### Echo matrix (baseline)

Send-to-echo ms, median (min-max) of 5, from parity_matrix.sh with Brevis at 1f3e2be (before the fixes above), with other benchmarks running at the same time,
so read pairings within a row only. Percentages against Rust<->Rust.

| path | transfer | Rust<->Rust | Brevis<->Brevis | Brevis client, Rust server | Rust client, Brevis server |
|---|---|---|---|---|---|
| direct | ik10 | 564 (553-596) | 365 (350-448) -35% | 291 (281-329) -48% | 602 (590-633) +7% |
| direct | ik34 | 939 (887-994) | 1310 (1182-1380) +40% | 1126 (1024-1149) +20% | 1208 (1077-1228) +29% |
| direct | pq10 | 575 (459-611) | 294 (272-326) -49% | 247 (221-256) -57% | 541 (493-623) -6% |
| direct | pq34 | 992 (964-1116) | 909 (852-944) -8% | 763 (695-823) -23% | 1116 (1025-1191) +12% |
| rtt20 | ik10 | 582 (553-735) | 701 (671-815) +20% | 614 (608-647) +5% | 664 (603-685) +14% |
| rtt20 | ik34 | 1149 (1103-1227) | 1621 (1595-1784) +41% | 1502 (1435-1631) +31% | 1369 (1352-1421) +19% |
| rtt20 | pq10 | 553 (538-562) | 649 (625-679) +17% | 600 (567-632) +8% | 573 (548-743) +4% |
| rtt20 | pq34 | 1226 (1184-1254) | 1382 (1373-1453) +13% | 1433 (1222-2187) +17% | 1242 (1192-1260) +1% |
| rtt50 | ik10 | 1257 (1252-1263) | 1320 (1316-1334) +5% | 1330 (1314-1463) +6% | 1274 (1253-1285) +1% |
| rtt50 | ik34 | 1845 (1803-1952) | 2220 (2169-2256) +20% | 2047 (2047-2104) +11% | 1983 (1905-2008) +7% |
| rtt50 | pq10 | 1247 (1242-1251) | 1422 (1353-1527) +14% | 1347 (1311-1619) +8% | 1275 (1274-1311) +2% |
| rtt50 | pq34 | 1987 (1949-2103) | 2753 (2541-3200) +39% | 2193 (2161-2222) +10% | 2495 (2383-2842) +26% |
| bneck | ik10 | 7388 (7072-7623) | 6906 (6342-7195) -7% | 7637 (6697-7975) +3% | 6833 (6538-7020) -8% |
| bneck | ik34 | 22255 (21214-22361) | 21603 (20600-22417) -3% | 21817 (21514-22772) -2% | 22037 (21630-22753) -1% |
| bneck | pq10 | 13855 (13733-14086) | 13092 (12859-15151) -6% | 13033 (12942-13227) -6% | 13629 (2517-13901) -2% |
| bneck | pq34 | 10236 (10127-10429) | FAIL x5 | FAIL x5 | FAIL x5 |
| blackout | ik10 | 6198 (4947-6443) | 6085 (4815-6218) -2% | 5142 (4779-5209) -17% | 6008 (4909-6402) -3% |
| blackout | ik34 | 6899 (6612-8430) | 7517 (6654-8091) +9% | 7131 (6552-8195) +3% | 6870 (6791-8160) +0% |
| blackout | pq10 | 8497 (8285-8674) | 10625 (8088-14131) +25% | 9455 (9312-11336) +11% | 8513 (8260-10958) +0% |
| blackout | pq34 | 11994 (11087-12376) | 15913 (13974-16465) +33% | 15122 (13716-19568) +26% | 12047 (11328-12197) +0% |
| drop1204 | ik10 | 608 (593-632) | 695 (674-715) +14% | 644 (607-675) +6% | 676 (611-709) +11% |
| drop1204 | ik34 | 1057 (1043-1159) | 1646 (1628-1940) +56% | 1464 (1353-1514) +39% | 1417 (1321-1478) +34% |
| drop1204 | pq10 | 830 (800-838) | 879 (866-901) +6% | 864 (850-876) +4% | 837 (825-847) +1% |
| drop1204 | pq34 | 1439 (1344-1478) | 1623 (1550-1814) +13% | 1457 (1409-1483) +1% | 1439 (1429-1542) +0% |

bneck pq34 FAIL: every Brevis pairing hit pq_rust_interop's old 40 s deadline,
and the Rust<->Rust 10.2 s was a measurement artifact; see O1 for the honest numbers.

### Open items

- O1 (resolved, not a Brevis defect) PQ 34 MB through the 4 MB/s bottleneck.
  The Rust peer (bench/rust_peer/brevis_peer.rs) silently resent a message not
  echoed after 5 s + 1 us per byte (39 s) and restarted its clock, so Rust<->Rust
  reported only the echo of the resend: 10.2 s. Relay logs show the server echo
  starting about 56 s after the first send. The resend is now opt-in
  (RESEND_SECS), printed when it fires, and the time is taken from the first
  send. pq_rust_interop's sized modes (cz/sz) now get 115 s. Median of 3, ms,
  on the brevis-pq-bneck branch: Rust<->Rust 66871, Brevis<->Brevis 68296 (+2%),
  Brevis client/Rust server 70067 (+5%), Rust client/Brevis server 67097 (+0%).
  The slowness is common to both implementations and follows the spec: the
  first 32 MiB unit (UNIT_CAP) is admitted at TU 1452, so its symbol width is
  about 1344 B (Rust stp.rs:5525, Brevis send/planner.lbc:85). Loopback PMTU
  probing then raises the TU to 9216, and the unit keeps its width while every
  datagram is padded to the current TU (PROTOCOL.md "Application data is always
  padded to the current TU" and "Only a newly admitted unit selects a width").
  Rust, 34 MB at 4 MB/s, client-to-server UDP bytes per message byte: 1.14 at
  MTU 1500 (20.3 s), 6.39 at MTU 9000 (65.4 s), 6.60 on loopback (66.8 s). The
  echo leg, admitted after the TU grew, is 1.15-1.20 everywhere. Unthrottled
  (lo, no rate) the transfer ends before the TU grows: 1.25-1.35. The
  startup geometry hold (PROTOCOL.md) covers only the 448 to 1452 step, and it
  works here: the unit is cut at 1452, not 448. parity_matrix.sh now prints
  wire bytes per message byte for each direction. Whether a jumbo-path TU rise
  should re-cut the unadmitted rest is a spec question, not tracked here.

## Parity table

| Rule | Rust | Brevis | Test |
|---|---|---|---|
| Loss anchor cap: max(closed 1 s buckets, recent feedback-interval windows (SRTT + 10 ms max ACK delay) closed within 6 of their lengths of data-active time); a pause does not age windows, the first window after a pause opens at its first ACK (7754530) | congestion.rs:1076 `recent_acknowledged`, :1101 `loss_cap_upps`; stp.rs:13014, :16621 | cc_delay.lbc:311, :328; connection_cc.lbc:558, :309 | ack_capacity_test (Rust ack_capacity_recent_window_lifts_stale_bucket_cap) |
| Pacing batches: quantum = base RTT/8 in [250 us, 1 ms]; batch = quantum at rate, >= 1 packet, <= 64 KiB; backlogged credit cap = batch + 1 ms slack (>= 4 packets); pacing-limited peer due at its next batch, not the 500 us poll; local-service clip uses the same cap; late grace 1 ms (0554cbe, 9361d65) | congestion.rs:1854 `pace_quantum_ns`, :1893 `grant`, :1138 SERVICE_LATE_GRACE_NS; stp.rs `pace_wake_ns` | fec/congestion.lbc:123-160; connection.lbc:688, :755, :791, :989; connection_cc.lbc:26 | pacing_batch_test; interop |
| ACK-only connection: due at its ACK timer or the next datagram, no 500 us poll (b85a745) | stp.rs needs_active_retry / pump deadlines | connection.lbc:989 | api tests, interop |
| Receive moderation: steady arrivals (>= 2 busy 1 ms epochs, gap <= 500 us) hold the socket for min(32 gaps, cap) within [250 us, min(1 ms, pacing quantum, min RTT/8)] (b85a745, 4e1fed8) | stp.rs:2898 `RxModeration`, :2946 `hold_ns` | linux/frame.lbc:39-95, :237, :285 | api tests, interop (loopback is never held: min RTT/8 < 250 us) |
| Network watcher read at most once per ms (2eda6c0) | stp.rs:10809 NETWORK_WATCH_POLL_NS | pump/linux_netwatch.lbc:22, :234 | api_listen_test |
| Idle-credit grant at the pool gate (C d2b2e83fd) | stp.rs pool gate | already in Brevis (pool_window.lbc) | pool_window_test |
| Early ACK (gap/CE/first packet) and ACK delay from RTT_mean (0 before the first sample) | ship.rs ACK | already in Brevis (ack.lbc) | ack_feedback_test |
| Design-loss risk for IK (3492cf2): p = clamp(max(1 - A/rate, phi * queue ramp), 1%, 15%), risk = (p - 1%)/(15% - 1%), duplicate at p >= 10%, no RAND background; risk anchor A raised by a ratchet (20 SRTT backlogged run, 50 SRTT after the last congestion event) and, not backlogged, by app-limited delivery evidence; risk rate = measured backlogged send rate, else the recent send rate with each root's own packets (root_send_rate); admission at ceil(k total / unit len) root packets, re-admitted per IK segment | fec.rs:1766 `RiskRatchet`, :1805 `AppEvidence`, :2076 `risk_rate`, :2134 `risk_delivery`, :2153 `risk_event`, `pq_p`, `root_send_rate`, :2560 `risk_admission`; stp.rs:14722, :13023, :15918, :16322 `RiskSendRate`, :8339 | fec/target.lbc:28-300; connection.lbc:291, :622, :869-940, :1050; connection_cc.lbc:558; send/planner.lbc:51, :64; send/multi.lbc:127 | risk_design_test (Rust risk_ratchet_tests, smallrisk_root_send_rate, smallrisk_app_evidence_windows, smallrisk_pq_p_rate); interop |
| P4 forget condition (a): all k source symbols acknowledged, or k + 2 receipts (7abfb2d) | stp.rs `p4_delivered_enough`, `p4_count_delivered` | send/queue.lbc `stp_send_unit_delivered`; send/repair.lbc `stp_send_tag_received` | p4_sources_test |
| Startup retention, FEC units (e7d4f88, 7871f9f, b77a8f3): a message started before the first accepted congestion event takes its retention quota at start (waits for room; a message no empty quota could hold starts unretained), its units skip rule (b), are never evicted, and get up to 8 top-up rounds of k + 2 - delivered; over at startup exit or 1 s of stalled starts | stp.rs `startup_service`, `startup_admit`, `startup_topup`, `STARTUP_TOPUP_ROUNDS`, `STARTUP_STALL_LIMIT_NS` | send/queue.lbc `stp_send_sr_*`, `stp_send_delay_done`, `stp_send_retain`, `stp_send_start`; send/fair.lbc `stp_send_has_unsent`; connection.lbc `stp_connection_sr_service` | sr_queue_test; interop |
| Startup retention, single-datagram messages (7abfb2d): a whole or chopped kind-1 message started in startup is kept until every frame is acknowledged, resent whole up to 8 times when unconfirmed, and released (counted unconfirmed) after that | stp.rs `plain_retained`, `plain_resend`, `STARTUP_PLAIN_RESENDS`, `PLAIN_TAG_WHOLE` | send/queue.lbc `stp_send_plain_keep`, `stp_send_plain_release`, `stp_send_plain_framed`, `stp_send_plain_resend_peek` | sr_queue_test |
| Startup retention identity window: no identity starts 768 or more beyond the oldest retained unit with no acknowledged symbol (any queue), until the stall limit; retained work outranks new messages in the queue pick | stp.rs `STARTUP_RETAIN_ID_WINDOW`, `IdWindow`, `startup_work` | send/queue.lbc `stp_send_sr_unseen`, `stp_send_sr_head_blocked`, `stp_send_sr_work`; send/fair.lbc `stp_send_fair_pick`; connection.lbc `stp_connection_sr_service` | sr_queue_test; interop |
| Outage probe jitter (a3d8208): each probe gap is now + step - step/4 + splitmix64(now) % (step/2) | stp.rs `splitmix64`, `OutageState::probe_sent` | connection_cc.lbc `stp_splitmix64`, `stp_connection_cc_outage_probe_sent` | probe_jitter_test |
| PQ send/receive FEC (pqIK3): symbol S from the TU (pq_symbol_bytes), units up to 32 MiB, 20/29-byte kind-4/6 headers, Wirehair V3 encode/decode in the codec workspace | stp.rs fec_layout/new_pq, pq_symbol_bytes, wire headers | fec_pq.lbc, fec_pq_codec.lbc, send/framing.lbc, send/policy.lbc encode_step_pq, receive/ | fec_pq_test, fec_pq_codec_test, pq_rust_interop.sh |
| PQ piece trains: a symbol wider than the TU goes as a first piece plus continuations; receive reassembles them; train ledger for tag finalize and ACK | stp.rs fill_piece, PieceTrain(Ledger), piece assembler | send/multi.lbc, send/policy.lbc, receive/receiver.lbc stp_rx_pq_piece | pq_rust_interop.sh (small TU) |
| pqIK3 initial TU 448 (8a40158): a pqIK3 connection starts at the 448-byte handshake datagram size (IK at 175); 175 stays the floor for small probes, failed probes and recovery; the 1204 startup trial goes out from any initial TU below 1204 | stp.rs `new_connected_with_startup`, `PQ_HANDSHAKE_TU`; wire.rs `upward_plan` (Startup::Candidate) | connection.lbc `stp_connection_protocol_ready`; wire.lbc `STP_PQ_HANDSHAKE_TU`; fec/recovery.lbc `stp_recovery_upward_plan` | pq_api_test; pq_rust_interop.sh |
| PQ startup geometry hold (0ff7628): while the one-shot startup geometry guard is active, a pqIK3 message whose first unit would have K = ceil(min(len,C)/S) > 8 (S = pq_symbol_bytes(min(len,C), payload, len > C ? 29 : 20)) is not started; it stays at the queue head with everything behind it, is not unsent data (application-limited), and is cut once the guard ends (no new timer). One datagram, plain fragments and K <= 8 start at once; IK unaffected | stp.rs `pq_startup_geometry_hold`, `start_message`, `has_unsent`, `set_startup_geometry_guard`; wire.rs `geometry_guard_active` | send/queue.lbc `stp_send_pq_geometry_hold`, `stp_send_start`; send/fair.lbc `stp_send_has_unsent`; connection.lbc send tick (`q.geometry_guard%`); fec/recovery.lbc `stp_recovery_geometry_guard` | bench/pq_geometry.sh (40 ms RTT: 1465 client datagrams vs 2663 before; lost first trial); pq_rust_interop.sh |
| Startup trial retry (0ce7ee7): a first 1204-byte startup trial (min(1204, ceiling)) lost through the ordinary upward-probe loss timeout while Issued goes to Retry: no failed-size bound, no upward failure, the geometry guard stays FirstTrial. In Retry, below 1204, the plan is (1204, max(upward_after, last probe send)): due at once, no 500 ms floor, every other gate; issuing it is RetryIssued. A promoted success goes to Prompt (guard PromptSecond), a loss ends startup with the bound and the failure, an unpromotable positive receipt ends it. Assessment stays unresolved through the retry (PQ geometry hold, IK eight-symbol cap); outage, shrink, downshift or the ceiling cancel to Done. Only the first 1204 is retried | wire.rs `Startup::Retry`/`RetryIssued`, `upward_plan`, `assessment_unresolved`, `upward_issued`, `upward_finished`, `upward_lost`; stp.rs `finish_upward_probe` | fec/recovery.lbc `startup` (Retry 4, RetryIssued 5), `stp_recovery_upward_plan`, `stp_recovery_assessment_unresolved`, `stp_recovery_upward_issued`, `stp_recovery_upward_finished`, `stp_recovery_upward_lost`; connection_cc.lbc `stp_connection_cc_finish_upward` | tu_retry_test; interop against Rust, 20 ms RTT, first 1204 dropped: resent ~52 ms (IK) / ~270 ms (PQ, as Rust) later, then 1452 |
| PQ repair planner: curve p x bytes past 512/p of the root, blended toward the epsilon rule's mean between K 200 and 1000, resolved by the unit draw; pq_reserve for K > the full-sum limit; PQ tail over the tail's bytes | fec.rs pq_curve, pq_blend, pq_resolve, pq_reserve, plan_at_unit_admission(pq), tail_from(pq) | fec/target.lbc:478-640 | pq_plan_vectors.sh (873 vectors, bit-identical with the extracted Rust functions) |
| PQ planning slices: a unit longer than one slice (one SRTT at rate, 64 KiB-1 MiB) plans no repair until its last source, each slice's curve at the p of its start; root admission once per root at ceil(k total / unit len) packets | stp.rs pq_slice_advance, pq_slice_settle, start_fec_group; fec.rs pq_slice_symbols | send/planner.lbc:79 stp_send_admit_pq, :105 stp_send_pq_slices; fec/target.lbc:536 | pq_rust_interop.sh (clean, burst, bottleneck, outage_sh) |
| PQ receive cap: 32 MiB units, the largest decoder charge over every wire symbol size, 2 decode workers per queue (max 8), plus the piece state; taken when the association is PQ. The V3 decoder term is wh3's workspace bound, so the Brevis cap is above Rust's (e.g. 32 MiB, 1 queue: 422831935 vs 294739043 bytes); the worker dimension is identical | stp.rs receive_connection_memory_limit_pq, receive_worker_capacity_dimension_pq, ReceiveLimit::for_magic | receive/receiver.lbc stp_receive_memory_limit_pq, stp_receiver_use_pq; connection.lbc protocol_ready | rx_limit_pq_test |
| TU shrink under a unit in flight: a unit whose symbol frame no longer fits the shrunk TU (and, PQ, cannot go as a piece train) does not end its message. A retained unit (repairs only) is dropped; the unit sending originals restarts over the same extent under a fresh unit ID at the current width; a whole (unsegmented) message restarts from its start under a fresh message ID; only a segmented message the TU can no longer carry a symbol of is abandoned (UNSENDABLE). Brevis used to cancel every such message, which stalled a 34 MB PQ transfer under drop-nth c2s:22000:2000:1 (size recovery briefly at TU 175) | stp.rs next_fragment (needs_restart, segmented restart, start_message), pq_symbol_bytes | connection.lbc:225 stp_connection_tu_recover | tu_shrink_test (200000 B under a 1000 B size black hole); pq_rust_interop drop-nth |

## Progress log

- Import source: lingua_brevis origin/master 931d10165, `cōdex/transport_stp` and the 31
  `cōdex/fulcra` files it includes (closure recomputed from every `#invocā`).
- Not imported: bench/fec_peer, stp_cclient, stp_sink (+ .sh): they need Cursus'
  `private_cōdex/th_rc/cursus_shared.lbc` (Cursus protocol, graphics, lz4, ed25519;
  not STP-only). Board-lab scripts (blast_run, cond_run, echo_run, locked,
  oneshot_suite, quick_suite, txdrop95) hard-code private lab paths.
  association_race_run.sh and association_race_api_old.lbc rebuild an old
  lingua_brevis revision.
- Brevis baseline vs Rust: Rust 9.0.1 (ff2a99b pool window exempts ACKs) plus
  10.0.0 (536c25f 64-slot pqIK3 offer). Not yet ported at import: everything after
  in `git log ff2a99b..7cdbde5` (Wirehair V3 and PQ FEC, risk model IK/PQ, loss
  anchor cap 7754530, pacing batches 0554cbe/9361d65, netwatch once per ms 2eda6c0,
  receive moderation b85a745/4e1fed8, startup retention e7d4f88..7abfb2d, PQ TU 448
  8a40158, WHV3K001 77129d7, early ACK, ECN). All of these have since been ported: see the table
  (PQ TU 448 8a40158 only with the startup geometry hold, 0ff7628; it was missing until then).
- Import fixes: test ports moved into 42000-42999 (api_listen 421xx, pq_api 422xx,
  api_two_identities 42301, association_race 42411/2); build comments rewritten for
  stp_brevis/ as clb root; build.sh (always --ai), run_tests.sh; rust_peer/Cargo.toml
  path-depends on ../../../../stp_rust; pq_rust_interop.sh uses stp_rust/examples/hs_interop
  (HS_MAGIC1=pq HS_APP=brevis-cursus; address built as [::1]:port:b64url(magic1):b64url(key)).
  api_rust_interop: 40 MB max message both sides, optional SIZES list (arg 6), per-echo ms.
- api_two_identities_test fails by design (header: records behaviour); not in run_tests.
- Phase 1 committed 875b612. run_tests 17/17 PASS. IK interop (ik_rust_interop.sh,
  ports 42640+) PASS both ways 100 B..34 MB loopback. pqIK3 vs Rust 11 (pq_rust_interop.sh):
  handshake + 5 B echo OK, 1000 B echo times out both ways (Rust: WH3 PQ FEC, TU 448).
- Brevis gotchas met: campō_adlocā is a stack alloc (use mmap via stp_linux_call(9,..));
  globals are pointers (x%); `x[a:b]` slice did not mean [a,b) in a hand parser — index bytes.
- Tools: build.sh ENTRY OUT [linux|serenum|serenum_isa1]; run_tests.sh [OUT] [TESTS];
  bench/ik_rust_interop.sh RUSTPEER BREVIS PORTBASE SIZES [relay opts];
  bench/pq_rust_interop.sh HS_INTEROP BREVIS [trials] [scenarios].
  IK interop at random loss: relay option `--loss P[:SEED]` (e.g. `--loss 0.05:1`). Both IK
  harnesses (brevis_peer.rs, api_rust_interop.lbc) resend a message whose echo has not come
  back after 5 s and ignore a repeat of an earlier echo: after startup a lost single-datagram
  message is lost for good (rule (b), send once) and a startup-retained plain resend may be
  delivered twice (PROTOCOL.md "Startup retention"); Rust<->Rust needs the same. The servers
  serve 40 s after their last echo so a resent last message is answered.
  Rust peer: bench/rust_peer/target/release/brevis_peer; hs_interop:
  stp_rust/target/release/examples/hs_interop. Guide: the C library's port of the same
  Rust changes (Lingua Brevis tree, Cursus mobile core, "Rust parity" commits).
- IK design-loss risk 3492cf2 ported, with 6ff9e1f (send rate over feedback intervals, lower of two windows), c37af71 (each later IK segment admitted at its own start) and dd47e6c (PHI 15%). Telemetry: ConnectionStats.risk_trace (Rust RiskTraceInfo: roots, quiet/slow/dup roots, risk/ratio/p_eff sums and last values, proactive and tail sums, risk_anchor/ratchet levels and rises/resets/samples, probe/floor time, design-loss and qd/qd_ref time bands, p integral, last p_rate/p_queue) is kept in fec/target.lbc `Stp_Risk_Trace` at the same points as Rust (risk_rate, risk_delivery, risk_event, risk_rescale, trace_root at a root's first admission, trace_proactive, trace_tail); risk_design_test checks the time accounting. ConnectionStats also carries startup_retain (StartupRetainInfo) and pq_piece_trains / pq_piece_trains_abandoned.
- Startup retention stage 1 (FEC units), per-unit leases as Rust (e7d4f88..7abfb2d): every lease of the queue's quota is one unit's (or one plain message's) bytes. A message leases its whole length at start (Rust startup_pending); a one-unit message's unit takes that lease over, a segmented message drops it at its first unit and each unit is admitted at its own start (Rust start_segment: fits and no room, or the identity window shut, blocks it and counts a stall) and leases its own bytes; a P4-retained unit leases its own bytes too, when its root seals (see the P4 seal-time lease entry below). The slot check counts leases (Rust RetentionQuota slots). Difference: the identity window's oldest unseen unit of the other queues is computed once per connection tick, this queue's at each start. STP_STARTUP_RETAIN=0 in the environment turns retention off (the Linux endpoint reads /proc/self/environ once: nolibc); stp_connection_set_startup_retain is Rust SendQueues::set_startup_retain. Exported in ConnectionStats.startup_retain (stalled is any queue's stall count != 0).
- PQ receive cap: the decoder charge is the Brevis Wirehair V3 decoder's workspace bound (wirehair3/codec.lbc wh3_decoder_workspace_bytes), not Rust's `arena_bytes`: for a 32 MiB unit at S = 1408 Brevis charges 155,587,536 bytes against Rust's 106,812,236 (16 MiB: 76.4 M vs 53.5 M), so the cap for 32 MiB and 1 queue is 422,831,935 against 294,739,043. Kept on purpose: the Brevis decoder runs in one fixed arena allocated at that size when the decoder is made, and running out mid-solve fails the unit, so the charge must cover the worst case: the inactivated dense rows (ucap * S) and the tape grown by doubling, which Rust's "rough solver scratch" estimate leaves out because its solver grows Vecs on the heap beyond the charge. Charging Rust's figure would let Brevis allocate more than its cap admits.
- 32 MiB PQ units: a codec slot (16 MiB) holds V3 encoders up to ~6 MB units; a larger unit's encoder (~87 MB for 32 MiB at S = 1408) gets a workspace of its own from the connection's endpoint memory (send/policy.lbc pq_big_select), as Rust and C allocate each encoder. It stays for repairs of that unit and is freed when an encode that fits a slot starts, or when the connection is destroyed. Without it a 32 MiB unit went through only while no repair was needed. Checked against Rust both ways, through udp_loss_relay with and without loss (pq_rust_interop `cz` / `sz` modes, hs_interop HS_MAX=40000000).
- UDP socket buffers (checked against the Eight fix 'Eight left the default 208 KiB receive buffer'): Brevis already matches Rust native_sockets.rs. stp_udp_open (transport_stp/pump/linux_sockets.lbc:48-49) sets 16 MiB with SO_RCVBUFFORCE falling back to SO_RCVBUF, and the same for SNDBUF (strace: both FORCE calls return 0 as root). Udp6RcvbufErrors stayed at 0 over 10 MB IK at 20/50 ms RTT and 34 MB PQ direct. The transport has only a Linux socket driver, so there are no Darwin constants to carry. Serenum: the frame is socketless (serenum/frame.lbc, the app owns the NET port and its ring), so there is no buffer to size.
- Encode slices per pump pass (Rust: one FEC_ENCODE_SLICE_NS slice per pass, then back to recv): stp_connection_tx_build granted a fresh 400 us slice on each visit with a new pass clock, so one epoch could run several slices before the driver flushed TX and ingested ACKs, up to the app's `until`. Now the connection notes each fresh grant (connection.lbc encode_slice_ran), and frame_service ends the epoch after such a visit while encode work is pending (pump/frame.lbc, after stp_endpoint_flush). It fires about 70 (client) / 320 (server) times per 34 MB PQ echo. No measurable change with the benches' 1 ms epochs, nor with 20 ms epochs on 34 MB PQ at 20 ms RTT. Kept as parity.
- P4 seal-time lease (Rust retain_fec / p4_seal_retained): a unit of an unsealed P4 root is retained without a quota charge, and no longer dropped at its original end for want of room (send/queue.lbc stp_send_retain). At the seal (send/repair.lbc stp_send_close_root) a unit that stp_send_delay_done does not forget takes the lease of its own bytes, or is forgotten when the quota has no room. A startup-retained unit keeps the lease it took at its start. Brevis never had the Eight defect (the whole message charged next to the first unit's charge): the start lease is dropped at the first segmented unit. But it charged P4 units at their original end and, with no room and nothing evictable, dropped an unsealed unit (possible when a 32 MiB unit exceeds the queue's 64 MiB / queue_count share).
- Blackout stall (34 MB PQ echo, 300 ms c2s blackout at 0.7 s; 1-2 of 8 Brevis-Brevis runs hung): not a transport stall. The blackout lands at the start of the echo; the loss cut (startup, capped by the ACK capacity of the app-limited request phase, 250-3500 pps) and the linear climb after it are the Rust law (a Rust server in the same spot discovers 1.5-8k pps and climbs the same way), but the pq_rust_interop server closed a fixed 3 s after queuing its echo, mid-transfer, while the Rust hs_interop server lingers 60 s. The server now lingers while stp_send_pending (transport_stp.lbc) reports the echo buffer still held by its send, at most 30 s. Post-merge: Brevis-Brevis 18/20 -> 20/20; both Rust pairings 20/20.
- PQ unit decoded as zeros (34 MB PQ echo, c2s blackout over the end of the upload; about 1 run in 16-60 with a 300 ms blackout at 0.7 s, 4-5 of 12-16 with the blackout started at client datagram 23600-24000): the server reported the message complete with bytes 2^25 to the end all zero, the whole second 32 MiB unit. Cause: wirehair3/codec.lbc ran the EMIT stage of a solve only when dc.in_place was set, and only wh3_decoder_push_in_place set it. When every source block of a unit was lost (unit 2 is ~320 symbols, sent in a few ms, all inside the blackout) the receiver's decoder held no systematic block, so wh3_decoder_run_solve_in_place solved from the rescue's repair blocks, skipped EMIT and returned Decoded over the still zeroed unit buffer; fec_pq_codec.lbc stp_pq_decoder_run then marked the unit done. Rust (wirehair3.rs solve_step: out_mode = OUT_IN_PLACE whenever a msg buffer is passed), C (wh3.c:1358) and Eight (wirehair3.8:1488) key the output on the msg argument and were never affected. Brevis now sets in_place in wh3_decoder_run_solve_in_place. Tests: fec_pq_codec_test (rounds with every source block lost) and wh3_unit_test (in_place with no block pushed) fail before and pass after.
