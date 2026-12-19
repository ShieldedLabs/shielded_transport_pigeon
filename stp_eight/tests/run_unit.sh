#!/bin/sh
# run_unit.sh: run the self-contained unit tests built by build.sh, from the
# repository root. association_race binds UDP 43411/43412.
D=$(cd "$(dirname "$0")/../.." && pwd); cd "$D" || exit 1
fail=0
for t in ${*:-ack_capacity_test association_race crypto_vectors min_tu_175 min_tu_175_ack min_tu_175_stage2 offer64_test plain_range_test pool_data_active_test pool_window_test pq_server_test pq_vectors rescue_fairness retire_for_room stp_tail_stall wh_identity risk_test startup_retain_test startup_retry_test startup_exit_test rx_moderation_test fec_pq_test tag_pages_test slot_pages_test queue_tu_test j4t6_test j4t6_path_test}; do
  s=$(date +%s)
  timeout 600 stp_eight/build/$t > stp_eight/build/$t.out 2>&1; rc=$?
  r=ok; [ $rc = 0 ] || { r=FAIL; fail=1; }
  echo "$r $t ($(( $(date +%s) - s ))s) $(tail -1 stp_eight/build/$t.out | cut -c1-100)"
done
exit $fail
