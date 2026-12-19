#!/bin/sh
# Real-link fan-out run on the hub host (the Pi). Needs ./fanout_burst (aarch64) and
# peers.txt (STP addresses from `fanout_burst peers` on the droplets, interleaved).
# Usage: fanout_burst_pi.sh OUTDIR REPS "label:args" ...
# Before each batch: 20 s no-traffic ping baseline. During each run: ping -i 0.05 to PING_DST.
OUT=$1; REPS=$2; shift 2
PING_DST=${PING_DST:-2604:a880:2:d1:0:1:faf1:1}
DUR=${DUR:-30}
mkdir -p "$OUT"
ping -D -i 0.05 -w 20 "$PING_DST" > "$OUT/baseline_$(date +%s).ping" 2>&1
r=1
while [ $r -le "$REPS" ]; do
  for spec in "$@"; do
    l=${spec%%:*}; a=${spec#*:}
    d="$OUT/${l}_r$r"
    mkdir -p "$d"
    ping -D -i 0.05 "$PING_DST" > "$d/ping.txt" 2>&1 &
    pp=$!
    sleep 2
    ./fanout_burst run --remote peers.txt --duration-s "$DUR" --warmup-s 5 --label "${l}_r$r" --out "$d" $a > "$d/run.log" 2>&1
    sleep 1
    kill $pp
    grep '^SUMMARY' "$d/run.log" | tee -a "$OUT/summary.txt"
    sleep 3
  done
  r=$((r+1))
done
ping -D -i 0.05 -w 20 "$PING_DST" > "$OUT/baseline_end_$(date +%s).ping" 2>&1
