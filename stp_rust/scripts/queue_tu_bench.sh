#!/bin/bash
# Wire bytes per delivered byte for one large echoed message (queue-TU check, PROTOCOL.md "Queue TU"),
# in a private network namespace, built on scripts/bdp_bench.sh.
#   scripts/queue_tu_bench.sh PEER MTU RTT_MS SIZE [ik|pq] [RUNS]
# MTU sets lo's MTU (65536: loopback, TU up to the 9216 local ceiling). RTT_MS 0 adds no netem.
# PEER/SPEER: pq_peer binaries (stp_c/tests/stp_pq/rust_pq_peer.rs built as an example, or C
# cpeer); SPEER (default PEER) is the server. A peer printing "QUEUE_TU ..." has it shown. Prints per run: wall time of the client and lo's tx bytes
# (both directions, IP+UDP headers included) over the 2*SIZE application bytes delivered.
# RAISE=SECONDS raises lo's MTU to 65536 that long after the client starts: the TU then rises
# mid-unit (the case queue TU is for).
# HIST=1 prints per-direction IP length histograms (client->server: dport 61500; needs nft).
# Needs root (unshare -n, tc with sch_netem). Port 61500. No random loss.
set -u
PEER=$1 MTU=$2 RTT=$3 SIZE=$4 MODE=${5:-ik} RUNS=${6:-1}
SPEER=${SPEER:-$PEER}
[ "$(id -u)" = 0 ] || { echo "needs root" >&2; exit 2; }
exec unshare -n bash -c '
set -u
PEER=$1 SPEER=$2 MTU=$3 RTT=$4 SIZE=$5 MODE=$6 RUNS=$7 RAISE=$8 HIST=$9
ip link set lo mtu "$MTU"
ip link set lo up
[ "$RTT" = 0 ] || tc qdisc add dev lo root netem delay $((RTT / 2))ms limit 1000000 || exit 1
# /proc/net/dev is per network namespace (sysfs here would show the host lo)
lo_tx() { awk "\$1 == \"lo:\" { print \$10 }" /proc/net/dev; }
lo_txp() { awk "\$1 == \"lo:\" { print \$11 }" /proc/net/dev; }
seed() { head -c 128 /dev/urandom | od -An -tx1 -v | tr -d " \n"; }
[ "$MODE" = ik ] && export STP_IK=1 || unset STP_IK
export PQ_PEER_MAX=$((SIZE * 2)) CPEER_RECEIVE_MAX=$((SIZE * 3)) PQ_PEER_SECONDS=200 ECHO_SECS=180 \
	RESEND_SECS=180 PQ_PEER_RESEND_SECS=180
log=$(mktemp -d)
for r in $(seq "$RUNS"); do
	ss=$(seed) cs=$(seed)
	"$SPEER" server 61500 "$ss" 200 >"$log/srv" 2>&1 &
	sp=$!
	sleep 0.4
	ip link set lo mtu "$MTU"
	if [ -n "$HIST" ]; then
		nft delete table inet qtu 2>/dev/null
		nft add table inet qtu
		nft add chain inet qtu out "{ type filter hook output priority 0; }"
		for dir in "udp dport 61500" "udp sport 61500"; do
			for len in 0-299 300-1300 1301-1500 1501-8999 9000-9300 9301-65535; do
				nft add rule inet qtu out $dir meta length $len counter
			done
		done
	fi
	b0=$(lo_tx) p0=$(lo_txp)
	[ -n "$RAISE" ] && { sleep "$RAISE"; ip link set lo mtu 65536; } &
	timeout 190 "$PEER" client 61500 "$cs" "$ss" 1 "$SIZE" >"$log/cli" 2>&1
	b1=$(lo_tx) p1=$(lo_txp)
	kill $sp 2>/dev/null; wait $sp 2>/dev/null
	[ -n "$HIST" ] && nft list chain inet qtu out | grep counter | sed "s/^[ \t]*/  /"
	res=$(grep -h "QUEUE_TU\|CLIENT DONE\|FAIL\|TIMEOUT" "$log/cli" | tr "\n" " " || echo "no result")
	echo "run $r mtu=$MTU rtt=${RTT}ms size=$SIZE $MODE: $res wire=$((b1 - b0)) packets=$((p1 - p0)) ratio=$(python3 -c "print(round(($b1 - $b0) / (2 * $SIZE), 3))")"
done
rm -rf "$log"
' queue_tu_bench "$PEER" "$SPEER" "$MTU" "$RTT" "$SIZE" "$MODE" "$RUNS" "${RAISE:-}" "${HIST:-}"
