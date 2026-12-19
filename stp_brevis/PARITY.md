# stp_brevis parity with stp_rust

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
  8a40158, WHV3K001 77129d7, early ACK, ECN).
- Import fixes: test ports moved into 42000-42999 (api_listen 421xx, pq_api 422xx,
  api_two_identities 42301, association_race 42411/2); build comments rewritten for
  stp_brevis/ as clb root; build.sh (always --ai), run_tests.sh; rust_peer/Cargo.toml
  path-depends on ../../../../stp_rust; pq_rust_interop.sh uses stp_rust/examples/hs_interop
  (HS_MAGIC1=pq HS_APP=brevis-cursus; address built as [::1]:port:b64url(magic1):b64url(key)).
  api_rust_interop: 40 MB max message both sides, optional SIZES list (arg 6), per-echo ms.
- api_two_identities_test fails by design (header: records behaviour); not in run_tests.
- Earlier V7 Brevis work notes: /root/night/overnight/stp7/NOTES.md (relay tests/relay.py
  --loss --delay --rate --stall; V7-6 pool window was deferred there, later ported).
