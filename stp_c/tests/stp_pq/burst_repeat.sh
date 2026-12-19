#!/bin/sh
# Repeat one small-message burst echo (bench.sh BURST_N) N times through
# lossy_relay with a fixed delay, keeping every run's client, server and
# relay logs, and classify each failure: timeout (client killed or did not
# finish), mismatch (fewer echoes than sent), crash (a peer died on a
# signal), error (anything else).
#
#   CPEER=/path/cpeer RUST_PEER=/path/pq_peer sh burst_repeat.sh [RUNS]
#
# Env: PAIR (cc; server then client, c = C, r = Rust), MODE (ik|pq), BURST_N
# (8000), SIZE (1000), DELAY_MS (10 per direction = 20 ms RTT), ECHO_SECS
# (30), LOGS (/tmp/stp-burst-repeat), PORT (60900; uses PORT..PORT+2, inside
# 60000-60999).
set -eu
RUNS=${1:-50}
PAIR=${PAIR:-cc}
MODE=${MODE:-ik}
BURST_N=${BURST_N:-8000}
SIZE=${SIZE:-1000}
DELAY_MS=${DELAY_MS:-10}
ECHO_SECS=${ECHO_SECS:-30}
LOGS=${LOGS:-/tmp/stp-burst-repeat}
PORT=${PORT:-60900}
HERE=$(cd "$(dirname "$0")" && pwd)
RELAY=${RELAY:-$HERE/../../../stp_eight/tests/lossy_relay.py}
: "${CPEER:?set CPEER}"
[ "$PAIR" = cc ] || : "${RUST_PEER:?set RUST_PEER}"
export BURST=1 ECHO_SECS PQ_PEER_MAX=$((SIZE * 2)) PQ_PEER_SECONDS=$((ECHO_SECS + 30))
if [ "$MODE" = ik ]; then export STP_IK=1; else unset STP_IK; fi

peer() { if [ "$1" = c ]; then echo "$CPEER"; else echo "$RUST_PEER"; fi; }
seed() { head -c 128 /dev/urandom | od -An -tx1 -v | tr -d ' \n'; }
srv=${PAIR%?}
cli=${PAIR#?}
sp=$PORT
rp=$((PORT + 1))
mkdir -p "$LOGS"
ok=0
fails=""
i=0
while [ $i -lt "$RUNS" ]; do
	i=$((i + 1))
	d=$LOGS/run$i
	rm -rf "$d"
	mkdir -p "$d"
	ss=$(seed)
	cs=$(seed)
	T=$((ECHO_SECS + 30))
	if [ "$srv" = c ]; then timeout $((T + 10)) "$CPEER" server $sp "$ss" $T > "$d/srv" 2>&1 &
	else timeout $((T + 10)) "$RUST_PEER" server $sp "$ss" > "$d/srv" 2>&1 & fi
	spid=$!
	timeout $((T + 10)) python3 "$RELAY" $rp 0 $((PORT + 2)) $sp --delay $DELAY_MS --seconds $((T + 5)) > "$d/relay" 2>&1 &
	rpid=$!
	sleep 0.5
	set +e
	timeout $((ECHO_SECS + 20)) "$(peer "$cli")" client $rp "$cs" "$ss" "$BURST_N" "$SIZE" > "$d/cli" 2>&1
	crc=$?
	set -e
	kill $spid $rpid 2>/dev/null || true
	set +e
	wait $spid
	src=$?
	wait $rpid 2>/dev/null
	set -e
	t=$(sed -n "s/^CLIENT DONE echoes $BURST_N\/$BURST_N in \([0-9.]*\) s.*/\1/p" "$d/cli")
	if [ -n "$t" ] && [ $crc -eq 0 ]; then
		ok=$((ok + 1))
		echo "run $i ok $t"
		continue
	fi
	got=$(sed -n 's/^CLIENT DONE echoes \([0-9]*\)\/.*/\1/p' "$d/cli")
	if [ $crc -ge 128 ] && [ $crc -ne 137 ] && [ $crc -ne 143 ] || { [ $src -ge 128 ] && [ $src -ne 143 ] && [ $src -ne 137 ]; }; then
		why=crash
	elif [ $crc -eq 124 ] || [ -z "$got" ]; then
		why=timeout
	elif [ "$got" != "$BURST_N" ]; then
		why=mismatch
	else
		why=error
	fi
	echo "run $i FAIL $why (client rc $crc, server rc $src, echoes ${got:-none}) logs $d"
	fails="$fails $i:$why"
done
echo "burst_repeat $PAIR $MODE ${BURST_N}x$SIZE ${DELAY_MS}ms: $ok/$RUNS ok;${fails:- no failures}"
[ "$ok" -eq "$RUNS" ]
