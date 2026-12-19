#!/bin/sh
# The README's worked examples. B = directory of the interop echo peers (built as in
# interop/matrix.sh: rust_peer, c_peer, brevis_peer, eight_peer). Run as root.
#   B=/tmp/stpsim/bin stp_sim/examples.sh [1 2 3 4]
set -u
here=$(cd "$(dirname "$0")" && pwd)
S=$here/stp_sim
B=${B:?set B to the directory of the interop peers}
LINK='rate=150M delay=20ms jitter=10ms queue=10ms'   # 40 ms RTT, 10 ms jitter, shallow queue
for ex in ${*:-1 2 3 4}; do
	case $ex in
	1) echo "== 1: Rust IK echo of 34 MB, 150 Mbit/s, 40 ms RTT, 10 ms jitter, 10 ms queue"
	   $S --link "$LINK" --b-bg "$B/rust_peer s 7001 7002 1 60000" \
	      --a "sleep 0.5; $B/rust_peer c 7002 7001 34000000" ;;
	2) echo "== 2: the same, sharing the link with a TCP bulk flow A->B"
	   $S --link "$LINK" --b-bg "$B/rust_peer s 7001 7002 1 60000" --tcp 'a2b start=0.5s' \
	      --a "sleep 0.5; $B/rust_peer c 7002 7001 34000000" ;;
	3) echo "== 3: two STP connections on the same link"
	   $S --link "$LINK" --b-bg "$B/rust_peer s 7001 7002 1 60000" --b-bg "$B/rust_peer s 7003 7004 1 60000" \
	      --a "sleep 0.5; $B/rust_peer c 7002 7001 34000000" --a "sleep 0.5; $B/rust_peer c 7004 7003 34000000" ;;
	4) echo "== 4: C client to Rust server, link MTU 1280"
	   $S --link "$LINK mtu=1280" --b-bg "$B/rust_peer s 7001 7002 1 60000" \
	      --a "sleep 0.5; $B/c_peer c 7002 7001 34000000" ;;
	esac
done
