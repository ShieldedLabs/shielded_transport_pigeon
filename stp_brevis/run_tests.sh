#!/bin/sh
# run_tests.sh [OUTDIR] [TEST...]
#   Build (clb --ai, via build.sh) and run the socketless and Linux tests of
#   transport_stp/bench. Linux tests bind UDP ports 42100-42499 on loopback.
#   Prints one PASS/FAIL line per test and exits 1 if any failed.
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
OUT=${1:-${TMPDIR:-/tmp}/stp_brevis_tests}; [ $# -gt 0 ] && shift
mkdir -p "$OUT"
TESTS=${*:-"ack_capacity_test ack_feedback_test api_datagram_test api_listen_test
 association_race_test context_default_test delay_switch_test lazy_zero_test
 pacing_batch_test risk_design_test risk_tail_test p4_sources_test sr_queue_test offer_slots_test plain_range_test pool_window_test pq3_vectors_test pq_api_test pq_kf_limit_test rx_backlog_test
 rescue_fairness_test retire_room_test tail_stall_test tu_shrink_test udp_share_sort_test vdso_clock_test
 wh2_work_test wh3_vectors_test wh3_unit_test wh3_sweep_test fec_pq_test fec_pq_codec_test probe_jitter_test tu_retry_test pq_plan_vectors rx_limit_pq_test"}
pass=0; fail=0
for t in $TESTS; do
   if [ "$t" = pq_plan_vectors ]; then
      # Script test: Rust's PQ planner functions (extracted from ../stp_rust) against fec/target.lbc.
      if PATH=$HOME/.cargo/bin:$PATH "$HERE/transport_stp/bench/pq_plan_vectors.sh" "$OUT/pq_plan_vectors" > "$OUT/$t.log" 2>&1 && grep -q '^PASS' "$OUT/$t.log"; then
         pass=$((pass+1)); echo "PASS $t"
      else fail=$((fail+1)); echo "FAIL $t ($OUT/$t.log)"; fi
      continue
   fi
   if ! "$HERE/build.sh" "transport_stp/bench/$t.lbc" "$OUT/$t" > "$OUT/$t.build" 2>&1; then
      echo "FAIL $t (build, $OUT/$t.build)"; fail=$((fail+1)); continue
   fi
   ok=1
   case $t in
      pool_window_test)
         "$OUT/$t" > "$OUT/$t.log" 2>&1 && cmp -s "$OUT/$t.log" "$HERE/transport_stp/bench/pool_window_ref.txt" || ok=0 ;;
      retire_room_test)
         for c in 1 2 3 4; do timeout 300 "$OUT/$t" $c >> "$OUT/$t.log" 2>&1 || ok=0; done ;;
      pq3_vectors_test)
         (cd "$HERE/transport_stp/bench" && timeout 600 "$OUT/$t") > "$OUT/$t.log" 2>&1 || ok=0 ;;
      wh3_vectors_test)
         (cd "$HERE/../stp_rust/tests/data/wirehair3/golden" && timeout 600 "$OUT/$t" *.txt) > "$OUT/$t.log" 2>&1 || ok=0 ;;
      wh3_unit_test)
         timeout 900 "$OUT/$t" "$HERE/../stp_rust/tests/data/wirehair3" > "$OUT/$t.log" 2>&1 || ok=0
         timeout 900 "$OUT/$t" "$HERE/../stp_rust/tests/data/wirehair3" 2000 portable >> "$OUT/$t.log" 2>&1 || ok=0 ;;
      wh3_sweep_test)
         timeout 900 "$OUT/$t" 2,16,64,128,1000,10000 300 > "$OUT/$t.log" 2>&1 || ok=0
         timeout 900 "$OUT/$t" 60000 40 >> "$OUT/$t.log" 2>&1 || ok=0 ;;
      *)
         timeout 300 "$OUT/$t" > "$OUT/$t.log" 2>&1 || ok=0 ;;
   esac
   grep -q 'FAIL' "$OUT/$t.log" && ok=0
   if [ $ok = 1 ]; then pass=$((pass+1)); echo "PASS $t"; else fail=$((fail+1)); echo "FAIL $t ($OUT/$t.log)"; fi
done
echo "run_tests: $pass passed, $fail failed"
[ $fail -eq 0 ]
