# stp_eight parity with stp_rust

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

## Guides (notes)

- C port: lingua_brevis branches stp-c-* (latest stp-c-cap15 0108d3c4b, worktrees
  /root/dev/lb-stp-*). Its rows are in private_cōdex/cursus_android/PARITY.md on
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
  b77a8f3, 7abfb2d; Rust worktree /root/dev/stp-retain-impl).
  PQ to port: wirehair3 K001 (77129d7, 8704c3d; ~6.5k lines Rust; C port of the older
  PQ26 profile in lb-stp-cap15 core/stp/wh3*.c ~6k lines), fec_pq (954fac8...),
  PQ planning (C 443c97350 fec_plan.c), PQ wire/piece trains, TU 448 (8a40158),
  pq pacing 63f642e. Brevis transport_stp has none of the PQ FEC or ik-risk.
- Eight sizes: wirehair/codec.8 7750, connection.8 2437, receive/receiver.8 2340,
  connection_cc.8 2149, endpoint.8 1804, send/queue.8 1160, send/policy.8 1063,
  fec/{adaptive,target,recovery,congestion}.8.
- Parent: import merged to main a6ecd6b. Agent eight-wh3 (session 388, worktree
  /root/dev/wt-stp-eight-wh3, branch eight-wh3) ports WHV3K001 to stp/wirehair3/*.8;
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
