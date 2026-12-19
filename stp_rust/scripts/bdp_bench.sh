#!/bin/bash
# Manual high bandwidth-delay bench: one large echoed message over a netem-delayed loopback in a
# private network namespace. It guards against hidden fixed-size windows in the sender's ACK and
# startup accounting (regression: startup delivered work was read from the 4096-record PMTU history,
# so past ~3840 packets in flight every ACK delivered 0 bytes and 200 MB at 200 ms RTT took 13.9 s
# instead of ~9 s).
#
# Needs root (unshare -n, tc with sch_netem). Peers speak the stp_c/tests/stp_pq peer protocol:
#   PEER  the Rust pq_peer (stp_c/tests/stp_pq/rust_pq_peer.rs built as an example of this crate)
#         or stp_c's cpeer (tests/stp_pq/cpeer.c). SPEER (default PEER) is the server.
#   scripts/bdp_bench.sh PEER RTT_MS SIZE [ik|pq] [RUNS]
#   e.g.  scripts/bdp_bench.sh /tmp/pq_peer 200 200000000 ik 3
# The Rust peer must honor PQ_PEER_RESEND_SECS (else it resends the whole message every 2 s
# without an echo, which more than doubles the traffic of a multi-second transfer).
# lo is set to MTU 1500 (else STP finds a 64 KiB TU and the packet count, the point of the
# bench, collapses).
# Prints the client's CLIENT DONE line per run. netem delays every datagram on lo by RTT/2, so both
# directions see RTT/2 and a round trip RTT. Port 61500.
set -u
PEER=$1 RTT=$2 SIZE=$3 MODE=${4:-ik} RUNS=${5:-1}
SPEER=${SPEER:-$PEER}
[ "$(id -u)" = 0 ] || { echo "needs root" >&2; exit 2; }
exec unshare -n bash -c '
set -u
PEER=$1 SPEER=$2 RTT=$3 SIZE=$4 MODE=$5 RUNS=$6
ip link set lo mtu 1500
ip link set lo up
tc qdisc add dev lo root netem delay $((RTT / 2))ms limit 1000000 || exit 1
seed() { head -c 128 /dev/urandom | od -An -tx1 -v | tr -d " \n"; }
[ "$MODE" = ik ] && export STP_IK=1 || unset STP_IK
# no application resends inside the run; generous receive limits
export PQ_PEER_MAX=$((SIZE * 2)) CPEER_RECEIVE_MAX=$((SIZE * 3)) PQ_PEER_SECONDS=200 ECHO_SECS=180 \
	RESEND_SECS=180 PQ_PEER_RESEND_SECS=180
log=$(mktemp -d)
for r in $(seq "$RUNS"); do
	ss=$(seed) cs=$(seed)
	"$SPEER" server 61500 "$ss" 200 >"$log/srv" 2>&1 &
	sp=$!
	sleep 0.4
	timeout 190 "$PEER" client 61500 "$cs" "$ss" 1 "$SIZE" >"$log/cli" 2>&1
	kill $sp 2>/dev/null; wait $sp 2>/dev/null
	echo "run $r rtt=${RTT}ms size=$SIZE $MODE: $(grep -h -m1 "CLIENT DONE\|FAIL\|TIMEOUT" "$log/cli" || echo "no result")"
done
rm -rf "$log"
' bdp_bench "$PEER" "$SPEER" "$RTT" "$SIZE" "$MODE" "$RUNS"
