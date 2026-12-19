#!/usr/bin/env bash
# interop/perf.sh: the cross-implementation STP performance gate.
# Runs every client -> server pairing of Rust, C, Brevis and Eight over emulated paths
# with large transfers, RUNS times each, and compares each pairing's median transfer
# time with Rust -> Rust on the same path and protocol. A pairing more than SLOWER_PCT
# percent slower than Rust -> Rust FAILs, as does any functional failure; the script then
# prints a PERF GATE FAILED banner and exits 1. See interop/README.md "Performance gate".
#
# Paths are emulated with tc in a private network namespace (needs root, ip, tc and the
# sch_netem and sch_tbf qdiscs): both peers run on that namespace's loopback (::1, MTU
# 1500), whose root qdisc is netem, so every datagram is delayed in the kernel. No
# userspace relay: interop/relay.py tops out near 57k datagrams/s (README), below what a
# high bandwidth-delay path needs.
#   rtt100      netem delay 50 ms each way (100 ms RTT), no bottleneck: the window binds
#   rtt200      netem delay 100 ms each way (200 ms RTT), no bottleneck
#   bottleneck  netem 20 ms each way (40 ms RTT) feeding tbf 200 Mbit/s with a 1 MB
#               tail-drop queue (one BDP, about 40 ms)
#   startup     netem 10 ms each way (20 ms RTT): startup and the first RTTs dominate
#   rtt400      netem delay 200 ms each way (400 ms RTT): BDP past an 8192-packet ring
# Each run sends SIZES as consecutive messages (each echoed before the next is sent).
# Total time = the sum of the client's per-message round trips (connect excluded,
# startup included); steady time = the same without message 0, so a window cap is not
# hidden behind startup. Both are gated. Mbit/s = echoed payload both ways / time. "inf" = the most packets ever
# queued in the netem delay line (sampled every 20 ms): packets in flight on the path,
# both directions, data and ACKs.
#
# Env (all optional):
#   IMPLS="rust c brevis eight"  PROTOS="ik pq"  PATHS="rtt100 rtt200 rtt400 bottleneck startup"
#   RUNS=3  SLOWER_PCT=15 (the gate)  RUN_TIMEOUT=240
#   SIZES: overrides every path's message sizes (default 4 x 32 MiB; bottleneck 2 x 32 MiB)
#   OUT=${TMPDIR:-/tmp}/stp_perf  BUILD=1 (0: reuse $OUT/bin)  PORT_BASE=64000 (2 ports)
#   SUMMARY_ONLY=1: no runs; print the grid and gate from the logs already in $OUT/runs
#   build env as interop/matrix.sh: CARGO, CARGO_TARGET_DIR, CC, CLB, EIGHT
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
IMPLS=${IMPLS:-"rust c brevis eight"}
PROTOS=${PROTOS:-"ik pq"}
PATHS=${PATHS:-"rtt100 rtt200 rtt400 bottleneck startup"}
RUNS=${RUNS:-3}
SLOWER_PCT=${SLOWER_PCT:-15}
RUN_TIMEOUT=${RUN_TIMEOUT:-240}
OUT=${OUT:-${TMPDIR:-/tmp}/stp_perf}
BUILD=${BUILD:-1}
PORT_BASE=${PORT_BASE:-64000}
SUMMARY_ONLY=${SUMMARY_ONLY:-0}
BIN=$OUT/bin
M32=33554432

[ "$(id -u)" = 0 ] || { echo "perf.sh needs root (network namespaces, tc)" >&2; exit 2; }
for t in ip tc; do command -v $t >/dev/null || { echo "perf.sh needs $t" >&2; exit 2; }; done
case $IMPLS in *rust*) ;; *) echo "IMPLS must include rust (the reference)" >&2; exit 2 ;; esac

path_sizes() {
	if [ -n "${SIZES:-}" ]; then echo "$SIZES"; return; fi
	case $1 in
		bottleneck) echo "$M32,$M32" ;;
		*) echo "$M32,$M32,$M32,$M32" ;;
	esac
}

# path_qdisc NS PATH: the path's qdiscs on NS's loopback
path_qdisc() {
	local x="ip netns exec $1 tc qdisc add dev lo"
	case $2 in
		rtt100) $x root handle 1: netem delay 50ms limit 1000000 ;;
		rtt200) $x root handle 1: netem delay 100ms limit 1000000 ;;
		rtt400) $x root handle 1: netem delay 200ms limit 1000000 ;;
		startup) $x root handle 1: netem delay 10ms limit 1000000 ;;
		bottleneck) $x root handle 1: netem delay 20ms limit 1000000 &&
			$x parent 1:1 handle 10: tbf rate 200mbit burst 64kb limit 1mb ;;
		*) echo "unknown path $2" >&2; return 1 ;;
	esac
}

NSES=""
cleanup() {
	local ns
	for ns in $NSES; do
		ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
		ip netns del "$ns" 2>/dev/null
	done
	NSES=""
}
trap 'cleanup' EXIT
trap 'cleanup; exit 130' INT TERM

if [ "$BUILD" = 1 ] && [ "$SUMMARY_ONLY" != 1 ]; then
	OUT=$OUT BUILD_ONLY=1 "$ROOT/interop/matrix.sh" || exit 1
fi
for p in rust c brevis eight; do
	case " $IMPLS " in *" $p "*) [ -x "$BIN/${p}_peer" ] || { echo "missing $BIN/${p}_peer" >&2; exit 1; } ;; esac
done

# One namespace per path, created once.
[ "$SUMMARY_ONLY" = 1 ] || for path in $PATHS; do
	ns=stpperf_$$_$path
	ip netns add "$ns" || exit 1
	NSES="$NSES $ns"
	ip netns exec "$ns" ip link set lo mtu 1500 || exit 1
	ip netns exec "$ns" ip link set lo up || exit 1
	path_qdisc "$ns" "$path" || { echo "tc failed: is sch_netem (and sch_tbf) available?" >&2; exit 1; }
done

peer() { # as interop/matrix.sh
	local impl=$1 role=$2 proto=$3; shift 3
	local pq=0; [ "$proto" = pq ] && pq=1
	if [ "$impl" = brevis ]; then
		[ $pq = 1 ] && role=${role}p
		exec "$BIN/brevis_peer" "$role" "$@"
	fi
	STP_PQ=$pq exec "$BIN/${impl}_peer" "$role" "$@"
}

# run_one RUN PROTO PATH SERVER CLIENT: writes $d/result: VERDICT MS MAXINF WHY...
run_one() {
	local run=$1 proto=$2 path=$3 srv=$4 cli=$5
	local ns=stpperf_$$_$path sizes; sizes=$(path_sizes "$path")
	local d=$OUT/runs/${proto}_${path}_${cli}_to_${srv}/$run
	rm -rf "$d"; mkdir -p "$d"
	local n; n=$(echo "$sizes" | tr ',' '\n' | wc -l)
	local sp=$PORT_BASE cp=$((PORT_BASE + 1))
	"$BIN/rust_peer" h "$sizes" | awk '{print $2, $4, $NF}' >"$d/reference"
	ip netns exec "$ns" bash -c "$(declare -f peer); BIN='$BIN'; peer $srv s $proto $sp 0 $n $((RUN_TIMEOUT * 1000))" \
		>"$d/server.log" 2>&1 &
	local spid=$! i=0
	while [ $i -lt 200 ] && ! grep -q LISTENING "$d/server.log" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
	ip netns exec "$ns" sh -c 'while :; do tc -s qdisc show dev lo | awk "/^qdisc netem/{f=1;next} /^qdisc/{f=0} f&&/backlog/{sub(\"p\",\"\",\$3); print \$3}"; sleep 0.02; done' \
		>"$d/inflight" 2>/dev/null &
	local mpid=$!
	timeout "$RUN_TIMEOUT" ip netns exec "$ns" bash -c "$(declare -f peer); BIN='$BIN'; peer $cli c $proto $cp $sp $sizes" \
		>"$d/client.log" 2>&1
	local cst=$?
	kill "$mpid" 2>/dev/null; wait "$mpid" 2>/dev/null
	sleep 0.3
	kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
	ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null
	local verdict=PASS why=""
	if [ $cst -ne 0 ] || ! grep -q '^PASS' "$d/client.log"; then
		verdict=FAIL
		why=$(grep -a -m1 'FAIL' "$d/client.log" || true)
		[ -n "$why" ] || why="client exit $cst"
		[ $cst = 124 ] && why="client timeout ${RUN_TIMEOUT}s; $why"
	elif grep -qa 'FAIL' "$d/server.log"; then
		verdict=FAIL; why="server: $(grep -a -m1 FAIL "$d/server.log")"
	elif [ "$(grep -a '^ok message' "$d/client.log" | awk '{print $3, $5, $NF}')" != "$(cat "$d/reference")" ]; then
		verdict=FAIL; why="echo hash mismatch"
	fi
	local ms; ms=$(grep -a '^ok message' "$d/client.log" | awk '{s += $(NF-3)} END{print s + 0}')
	local inf; inf=$(sort -n "$d/inflight" 2>/dev/null | tail -1); inf=${inf:-0}
	echo "$verdict $ms $inf $why" >"$d/result"
	local bytes; bytes=$(echo "$sizes" | tr ',' '\n' | awk '{s += $1} END{print s}')
	printf 'run %s %-3s %-10s %-6s -> %-6s %s %6.2fs %7.1f Mbit/s inf %6s %s\n' "$run" "$proto" "$path" "$cli" "$srv" \
		"$verdict" "$(awk "BEGIN{print $ms / 1000}")" "$(awk "BEGIN{print ($ms > 0) ? 16 * $bytes / $ms / 1000 : 0}")" "$inf" "$why"
}

# Interleave runs (run 1 of every cell, then run 2, ...) so slow drift on the host hits
# the Rust baseline and the pairings alike.
r=1
[ "$SUMMARY_ONLY" = 1 ] && r=$((RUNS + 1))
while [ $r -le "$RUNS" ]; do
	for proto in $PROTOS; do
		for path in $PATHS; do
			for srv in $IMPLS; do
				for cli in $IMPLS; do
					run_one $r "$proto" "$path" "$srv" "$cli"
				done
			done
		done
	done
	r=$((r + 1))
done

# cell PROTO PATH CLIENT SERVER: "NFAIL TOTAL_MS STEADY_MS MAXINF", medians over the runs.
# TOTAL sums every message's round trip; STEADY skips message 0 (startup).
cell() {
	local d
	for d in "$OUT/runs/${1}_${2}_${3}_to_${4}"/*/; do
		[ -f "$d/result" ] || continue
		set -- $(cat "$d/result")
		echo "$1 $3 $(grep -a '^ok message' "$d/client.log" |
			awk '{ t += $(NF-3); if ($3 > 0) s += $(NF-3) } END { print t + 0, s + 0 }')"
	done |
		awk 'function med(a, n,   i, j, x) {
				for (i = 0; i < n; i++) for (j = i + 1; j < n; j++) if (a[j] < a[i]) { x = a[i]; a[i] = a[j]; a[j] = x }
				return (n % 2) ? a[(n - 1) / 2] : (a[n / 2 - 1] + a[n / 2]) / 2 }
			{ if ($1 != "PASS") nf++; if ($2 > inf) inf = $2; t[n + 0] = $3; s[n + 0] = $4; n++ }
			END { if (n == 0) { print "-1 0 0 0"; exit }
				print nf + 0, med(t, n), med(s, n), inf + 0 }'
}

pct() { awk "BEGIN{ if ($2 > 0) printf \"%+d\", 100 * $1 / $2 - 100; else print \"?\" }"; }
slower() { awk "BEGIN{exit !($1 > $2 * (1 + $SLOWER_PCT / 100))}"; }
sec() { awk "BEGIN{printf \"%.2f\", $1 / 1000}"; }

echo
echo "STP performance gate: rows client, columns server; medians of $RUNS runs. A pairing FAILs"
echo "when its total or steady-state time is more than ${SLOWER_PCT}% above rust -> rust on the same"
echo "path, or any run fails. Cell: verdict, total s, Mbit/s, total % / steady % vs rust -> rust"
echo "(steady = messages after the first), max packets in flight (netem delay line, both ways)."
fails=0; faillist=""
for proto in $PROTOS; do
	for path in $PATHS; do
		sizes=$(path_sizes "$path")
		bytes=$(echo "$sizes" | tr ',' '\n' | awk '{s += $1} END{print s}')
		set -- $(cell "$proto" "$path" rust rust)
		basefail=$1 base=$2 sbase=$3
		printf '\n%s / %s (sizes %s; rust -> rust median total %s s, steady %s s)\n%-8s' "$proto" "$path" \
			"$sizes" "$(sec $base)" "$(sec $sbase)" client
		for srv in $IMPLS; do printf '%-40s' "$srv"; done
		echo
		for cli in $IMPLS; do
			printf '%-8s' "$cli"
			for srv in $IMPLS; do
				set -- $(cell "$proto" "$path" "$cli" "$srv")
				nf=$1 med=$2 smed=$3 inf=$4 v=PASS why=""
				if [ "$nf" = -1 ]; then
					v=FAIL; why="no runs"
				elif [ "$nf" -gt 0 ]; then
					v=FAIL; why="$nf of its runs failed"
				elif [ "$basefail" != 0 ] || [ "$base" = 0 ]; then
					v=FAIL; why="no rust -> rust baseline"
				fi
				p=$(pct $med $base) sp=$(pct $smed $sbase)
				if [ $v = PASS ] && slower $med $base; then
					v=FAIL; why="total ${p}% vs rust -> rust"
				fi
				if [ $v = PASS ] && [ "$sbase" != 0 ] && slower $smed $sbase; then
					v=FAIL; why="steady ${sp}% vs rust -> rust"
				fi
				mbit=$(awk "BEGIN{ if ($med > 0) printf \"%.0f\", 16 * $bytes / $med / 1000; else print 0 }")
				printf '%-40s' "$v $(sec $med)s ${mbit}M ${p}%/${sp}% inf $inf"
				if [ $v = FAIL ]; then
					fails=$((fails + 1))
					faillist="$faillist
  $proto $path $cli -> $srv: $why (total $(sec $med) s vs $(sec $base) s, steady $(sec $smed) s vs $(sec $sbase) s, inf $inf)"
				fi
			done
			echo
		done
	done
done
echo
if [ $fails -gt 0 ]; then
	echo "################################################################"
	echo "PERF GATE FAILED: $fails pairing(s) more than ${SLOWER_PCT}% slower than rust -> rust, or failing"
	echo "################################################################"
	echo "$faillist"
	echo
	echo "logs in $OUT/runs/<proto>_<path>_<client>_to_<server>/<run>/"
	exit 1
fi
echo "perf gate PASS: every pairing within ${SLOWER_PCT}% of rust -> rust"
