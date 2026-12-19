#!/bin/sh
# Timing matrix: one SIZE-byte echo (client -> server -> client) per run, C and
# Rust peers in every pairing, over a deterministic relay path (no random loss).
#   RUST_PEER=.../examples/pq_peer sh bench.sh
# Env: CPEER (prebuilt cpeer), PORT (base, default 60600), RUNS (5),
# KEEP_SLOW (seconds: keep a slower run's logs in KEEP_DIR, default /tmp),
# BURST_N (send that many SIZE-byte messages at once and time all their
# echoes, e.g. BURST_N=2000 SIZES=1000), MODES ("ik pq"), SIZES ("10000000 34000000"), PAIRS ("cc cr rc rr", server
# then client), PATHS (names below), ECHO_SECS (60), RELAY (lossy_relay.py).
# Paths: direct (no relay), d20/d50 (RTT 20/50 ms), bneck (20 ms RTT, 4 MB/s,
# 80 kB queue), blackout (20 ms RTT, two 300 ms drop-everything bursts),
# drop1204 (20 ms RTT, the first 1204-byte datagram dropped), outage (20 ms
# RTT, one 3 s drop-everything blackout: the sender enters and leaves outage).
# Prints one line per run: path mode size pair seconds (or FAIL) resends.
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
RUST_PEER=${RUST_PEER:?set RUST_PEER to the Rust pq_peer binary}
RELAY=${RELAY:-$root/../stp_eight/tests/lossy_relay.py}
CC=${CC:-cc}
out=${TMPDIR:-/tmp}/cx_stp_bench.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CPEER=${CPEER:-}
if [ -z "$CPEER" ]; then
	SRC="$(ls "$root"/core/stp/*.c) $root/core/net/j4t6.c $root/core/net/netwatch.c $(ls "$root"/core/crypto/*.c) $(ls "$root"/core/base/*.c) $root/core/platform/posix.c"
	$CC -std=c11 -O2 -I"$root/core/include" -o "$out/cpeer" "$here/cpeer.c" $SRC -lm -pthread || exit 1
	CPEER=$out/cpeer
fi
PORT=${PORT:-60600}
RUNS=${RUNS:-5}
MODES=${MODES:-"ik pq"}
SIZES=${SIZES:-"10000000 34000000"}
PAIRS=${PAIRS:-"cc cr rc rr"}
[ -n "${BURST_N:-}" ] && export BURST=1
PATHS=${PATHS:-"direct d20 d50 bneck blackout drop1204 outage"}
export ECHO_SECS=${ECHO_SECS:-60} RESEND_SECS=${RESEND_SECS:-60}
seed() { head -c 128 /dev/urandom | od -An -tx1 -v | tr -d ' \n'; }
relay_opts() {
	case $1 in
	direct) echo none ;;
	d20) echo "--delay 10" ;;
	d50) echo "--delay 25" ;;
	bneck) echo "--delay 10 --rate 4000000 --queue 80000" ;;
	blackout) echo "--delay 10 --stall 0.2:0.3:drop --stall 0.8:0.3:drop" ;;
	drop1204) echo "--delay 10 --drop-size 1204" ;;
	outage) echo "--delay 10 --stall 0.3:3:drop" ;;
	esac
}
free2() {
	while ! python3 -c "
import socket
for p in ($PORT, $PORT + 1, $PORT + 2):
    for fam, a in ((socket.AF_INET6, '::1'), (socket.AF_INET6, '::'), (socket.AF_INET, '0.0.0.0')):
        s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((a, p)); s.close()
" 2>/dev/null; do PORT=$((PORT + 3)); [ $PORT -gt 60990 ] && PORT=60600; done
}
peer() { if [ "$1" = c ]; then echo "$CPEER"; else echo "$RUST_PEER"; fi; }
one() {
	path=$1 mode=$2 size=$3 pair=$4
	srv=$(echo $pair | cut -c1) cli=$(echo $pair | cut -c2)
	free2
	sp=$PORT cport=$PORT rp=$((PORT + 1)) bp=$((PORT + 2)); PORT=$((PORT + 3)); [ $PORT -gt 60990 ] && PORT=60600
	ss=$(seed) cs=$(seed)
	if [ "$mode" = ik ]; then export STP_IK=1; else unset STP_IK; fi
	T=$((ECHO_SECS + 30)); export PQ_PEER_MAX=$((size * 2)) PQ_PEER_SECONDS=$T
	if [ $srv = c ]; then timeout $((T + 10)) "$CPEER" server $sp "$ss" $T > "$out/srv" 2>&1 &
	else timeout $((T + 10)) "$RUST_PEER" server $sp "$ss" > "$out/srv" 2>&1 & fi
	spid=$! rpid=
	o=$(relay_opts $path)
	if [ "$o" != none ]; then
		cport=$rp
		# the client port is learnt by the relay; CLIENT is unused for that
		timeout $((T + 10)) python3 "$RELAY" $rp 0 $bp $sp $o --seconds $((T + 5)) > "$out/relay" 2>&1 &
		rpid=$!
	fi
	sleep 0.5
	timeout $((ECHO_SECS + 20)) "$(peer $cli)" client $cport "$cs" "$ss" ${BURST_N:-1} $size > "$out/cli" 2>&1
	kill $spid $rpid 2>/dev/null; wait $spid $rpid 2>/dev/null
	n=${BURST_N:-1}; t=$(sed -n "s/^CLIENT DONE echoes $n\/$n in \([0-9.]*\) s.*/\1/p" "$out/cli")
	r=$(sed -n 's/.*(\([0-9][0-9]*\) resends.*/\1/p' "$out/cli")
	printf '%-8s %-2s %-8s %-2s %s %s\n' $path $mode $size $pair "${t:-FAIL}" "${r:--}"
	# KEEP_SLOW=SECS DIR: keep the logs of a run slower than SECS (or failed)
	if [ -n "${KEEP_SLOW:-}" ] && awk -v t="${t:-999}" -v k="$KEEP_SLOW" 'BEGIN { exit !(t > k) }'; then
		d=${KEEP_DIR:-/tmp}/bench.$path.$mode.$size.$pair.$$.$i; mkdir -p "$d"; cp "$out"/* "$d"/ 2>/dev/null
	fi
}
for path in $PATHS; do for mode in $MODES; do for size in $SIZES; do
	i=0; while [ $i -lt $RUNS ]; do
		for pair in $PAIRS; do one $path $mode $size $pair; done
		i=$((i + 1))
	done
done; done; done
