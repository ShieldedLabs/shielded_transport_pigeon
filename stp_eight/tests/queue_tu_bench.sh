#!/bin/bash
# Wire bytes per delivered byte for one large echoed message (queue-TU check, PROTOCOL.md
# "Queue TU"), in a private network namespace: stp_rust/scripts/queue_tu_bench.sh for peers
# with the stp_echo_peer command line (stp_eight/build/stp_echo_peer, the Rust
# stp_eight/build/rust_peer/release/stp_eight_rust_peer).
#   tests/queue_tu_bench.sh SRV CLI MTU RTT_MS SIZE [ik|pq] [RUNS]
# MTU sets lo's MTU; RTT_MS 0 adds no netem. RAISE=SECONDS raises lo's MTU to 65536 that long
# after the client starts: the TU then rises mid-unit. Prints per run the client's wall time
# and lo's tx bytes (both directions, IP+UDP headers included) over the 2*SIZE application
# bytes delivered. Needs root (unshare -n, tc with sch_netem). Ports 61500-61501. No loss.
set -u
SRV=$1 CLI=$2 MTU=$3 RTT=$4 SIZE=$5 MODE=${6:-ik} RUNS=${7:-1}
[ "$(id -u)" = 0 ] || { echo "needs root" >&2; exit 2; }
exec unshare -n bash -c '
set -u
SRV=$1 CLI=$2 MTU=$3 RTT=$4 SIZE=$5 MODE=$6 RUNS=$7 RAISE=$8
ip link set lo mtu "$MTU"
ip link set lo up
[ "$RTT" = 0 ] || tc qdisc add dev lo root netem delay $((RTT / 2))ms limit 1000000 || exit 1
lo_tx() { awk "\$1 == \"lo:\" { print \$10 }" /proc/net/dev; }
lo_txp() { awk "\$1 == \"lo:\" { print \$11 }" /proc/net/dev; }
[ "$MODE" = pq ] && export STP_PQ=1 || unset STP_PQ
log=$(mktemp -d)
for r in $(seq "$RUNS"); do
	ip link set lo mtu "$MTU"
	timeout 200 "$SRV" s 61500 61501 1 3000 >"$log/srv" 2>&1 &
	sp=$!
	sleep 0.4
	b0=$(lo_tx) p0=$(lo_txp) t0=$(date +%s.%N)
	[ -n "$RAISE" ] && { sleep "$RAISE"; ip link set lo mtu 65536; } &
	timeout 190 "$CLI" c 61501 61500 "$SIZE" >"$log/cli" 2>&1
	rc=$?
	t1=$(date +%s.%N) b1=$(lo_tx) p1=$(lo_txp)
	kill $sp 2>/dev/null; wait $sp 2>/dev/null
	wait
	res=$(grep -h "round trip\|FAIL\|TIMEOUT" "$log/cli" | tr "\n" " ")
	echo "run $r $(basename $SRV)<-$(basename $CLI) mtu=$MTU rtt=${RTT}ms size=$SIZE $MODE rc=$rc: $res wall=$(python3 -c "print(round($t1 - $t0, 2))")s wire=$((b1 - b0)) packets=$((p1 - p0)) ratio=$(python3 -c "print(round(($b1 - $b0) / (2 * $SIZE), 3))")"
done
rm -rf "$log"
' queue_tu_bench "$SRV" "$CLI" "$MTU" "$RTT" "$SIZE" "$MODE" "$RUNS" "${RAISE:-}"
