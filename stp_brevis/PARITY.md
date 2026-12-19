# stp_brevis parity with stp_rust

Reference: stp_rust at main 7cdbde5 (11.0.0). Brevis files are under
`transport_stp/`, tests under `transport_stp/bench/`.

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
| PQ repair planner: curve p x bytes past 512/p of the root, blended toward the epsilon rule's mean between K 200 and 1000, resolved by the unit draw; pq_reserve for K > the full-sum limit; PQ tail over the tail's bytes | fec.rs pq_curve, pq_blend, pq_resolve, pq_reserve, plan_at_unit_admission(pq), tail_from(pq) | fec/target.lbc:478-640 | pq_plan_vectors.sh (873 vectors, bit-identical with the extracted Rust functions) |
| PQ planning slices: a unit longer than one slice (one SRTT at rate, 64 KiB-1 MiB) plans no repair until its last source, each slice's curve at the p of its start; root admission once per root at ceil(k total / unit len) packets | stp.rs pq_slice_advance, pq_slice_settle, start_fec_group; fec.rs pq_slice_symbols | send/planner.lbc:79 stp_send_admit_pq, :105 stp_send_pq_slices; fec/target.lbc:536 | pq_rust_interop.sh (clean, burst, bottleneck, outage_sh) |
| PQ receive cap: 32 MiB units, the largest decoder charge over every wire symbol size, 2 decode workers per queue (max 8), plus the piece state; taken when the association is PQ. The V3 decoder term is wh3's workspace bound, so the Brevis cap is above Rust's (e.g. 32 MiB, 1 queue: 422831935 vs 294739043 bytes); the worker dimension is identical | stp.rs receive_connection_memory_limit_pq, receive_worker_capacity_dimension_pq, ReceiveLimit::for_magic | receive/receiver.lbc stp_receive_memory_limit_pq, stp_receiver_use_pq; connection.lbc protocol_ready | rx_limit_pq_test |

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
- Startup retention stage 1 (FEC units), per-unit leases as Rust (e7d4f88..7abfb2d): every lease of the queue's quota is one unit's (or one plain message's) bytes. A message leases its whole length at start (Rust startup_pending); a one-unit message's unit takes that lease over, a segmented message drops it at its first unit and each unit is admitted at its own start (Rust start_segment: fits and no room, or the identity window shut, blocks it and counts a stall) and leases its own bytes; a P4-retained unit leases its own bytes too. The slot check counts leases (Rust RetentionQuota slots). Difference: the identity window's oldest unseen unit of the other queues is computed once per connection tick, this queue's at each start. STP_STARTUP_RETAIN=0 in the environment turns retention off (the Linux endpoint reads /proc/self/environ once: nolibc); stp_connection_set_startup_retain is Rust SendQueues::set_startup_retain. Exported in ConnectionStats.startup_retain (stalled is any queue's stall count != 0).
- PQ receive cap: the decoder charge is the Brevis Wirehair V3 decoder's workspace bound (wirehair3/codec.lbc wh3_decoder_workspace_bytes), not Rust's `arena_bytes`: for a 32 MiB unit at S = 1408 Brevis charges 155,587,536 bytes against Rust's 106,812,236 (16 MiB: 76.4 M vs 53.5 M), so the cap for 32 MiB and 1 queue is 422,831,935 against 294,739,043. Kept on purpose: the Brevis decoder runs in one fixed arena allocated at that size when the decoder is made, and running out mid-solve fails the unit, so the charge must cover the worst case: the inactivated dense rows (ucap * S) and the tape grown by doubling, which Rust's "rough solver scratch" estimate leaves out because its solver grows Vecs on the heap beyond the charge. Charging Rust's figure would let Brevis allocate more than its cap admits.
- 32 MiB PQ units: a codec slot (16 MiB) holds V3 encoders up to ~6 MB units; a larger unit's encoder (~87 MB for 32 MiB at S = 1408) gets a workspace of its own from the connection's endpoint memory (send/policy.lbc pq_big_select), as Rust and C allocate each encoder. It stays for repairs of that unit and is freed when an encode that fits a slot starts, or when the connection is destroyed. Without it a 32 MiB unit went through only while no repair was needed. Checked against Rust both ways, through udp_loss_relay with and without loss (pq_rust_interop `cz` / `sz` modes, hs_interop HS_MAX=40000000).
