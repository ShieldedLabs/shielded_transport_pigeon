#!/bin/sh
# Local fan-out burst matrix: runs every configuration sequentially through the
# userspace shaper and collects SUMMARY lines. Usage: examples/fanout_burst_matrix.sh [OUTDIR] [DURATION_S]
set -e
cd "$(dirname "$0")/.."
OUT=${1:-fanout_logs/local}
DUR=${2:-30}
cargo build --release --example fanout_burst >/dev/null 2>&1
B=./target/release/examples/fanout_burst
mkdir -p "$OUT"
run() { # label args...
  l=$1; shift
  $B run --duration-s "$DUR" --warmup-s 5 --label "$l" --out "$OUT/$l" "$@" > "$OUT/$l.log" 2>&1
  grep '^SUMMARY' "$OUT/$l.log" | tee -a "$OUT/summary.txt"
}
$B shaper-test > "$OUT/shaper_test.txt" 2>&1
for n in 10 20 40; do
  for s in 300 1000 4000; do
    run "n${n}_s${s}" --n $n --size $s
    run "n${n}_s${s}_spread" --n $n --size $s --spread-ms 1000
  done
done
run n40_s1000_ot400 --n 40 --size 1000 --out-total-pps 400
run n40_s1000_bulk --n 40 --size 1000 --bulk 1
run n40_s1000_bulk_spread --n 40 --size 1000 --bulk 1 --spread-ms 1000
run n0_bulk_only --n 1 --size 24 --interval-ms 1000 --bulk 1
for p in status gossip bft; do
  run "n40_$p" --n 40 --preset $p
  run "n40_${p}_spread" --n 40 --preset $p --spread-ms $( [ $p = bft ] && echo 250 || echo 1000 )
done
run n40_s1000_r10 --n 40 --size 1000 --rate-mbit 10
run n40_s1000_r1 --n 40 --size 1000 --rate-mbit 1
