# stp_eight parity with stp_rust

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
