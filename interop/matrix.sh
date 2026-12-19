#!/usr/bin/env bash
# interop/matrix.sh: the 4x4 cross-implementation STP interop matrix.
# Builds the four echo peers (interop/README.md "Common peer interface"), then runs
# every client -> server pairing of Rust, C, Brevis and Eight for Noise IK and pqIK3,
# over each path, with one message of every size per run. Every echo is compared byte
# for byte by the client and its FNV-1a 64 hash is checked here against the Rust
# reference. Prints a PASS/FAIL grid with times; logs stay in $OUT.
#
# Env (all optional):
#   IMPLS="rust c brevis eight"   PROTOS="ik pq"   PATHS="direct delay drop1204 blackout"
#   SIZES=100,10000,1000000,10000000,34000000   PAR=2 (runs at once)   RUN_TIMEOUT=300
#   OUT=${TMPDIR:-/tmp}/stp_matrix   BUILD=1 (0: reuse $OUT/bin)
#   CARGO (cargo), CARGO_TARGET_DIR ($OUT/rust_target), CC (gcc), CLB (clb on PATH,
#   then ~/.local/bin/clb), EIGHT (the Eight compiler 8.exe, run as "sh $EIGHT")
#   PORT_BASE=63000: UDP ports PORT_BASE .. PORT_BASE+999 (4 per run slot)
#   BUILD_ONLY=1: build the peers into $OUT/bin and exit (interop/perf.sh uses it)
# Paths (relay.py; no random independent loss, PROTOCOL.md "Testing"):
#   direct    client -> server on ::1
#   delay     relay with 10 ms one-way delay (20 ms RTT)
#   drop1204  relay, no delay, dropping the first 1204-byte datagram in each direction
#             (the first startup TU trial)
#   blackout  relay with 20 ms RTT and a 1.5 s blackout in both directions starting
#             1 s after the first data datagram (everything dropped)
# Times are the client's run, from the server's LISTENING to the client's exit.
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
IMPLS=${IMPLS:-"rust c brevis eight"}
PROTOS=${PROTOS:-"ik pq"}
PATHS=${PATHS:-"direct delay drop1204 blackout"}
SIZES=${SIZES:-100,10000,1000000,10000000,34000000}
PAR=${PAR:-2}
RUN_TIMEOUT=${RUN_TIMEOUT:-300}
OUT=${OUT:-${TMPDIR:-/tmp}/stp_matrix}
BUILD=${BUILD:-1}
PORT_BASE=${PORT_BASE:-63000}
BIN=$OUT/bin
mkdir -p "$BIN" "$OUT/runs"

build() {
	echo "building peers into $BIN"
	local cargo=${CARGO:-$(command -v cargo || echo "$HOME/.cargo/bin/cargo")}
	( cd "$ROOT/interop/rust_peer" && CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$OUT/rust_target} \
		"$cargo" build --release -q ) || { echo "BUILD FAILED: rust" >&2; return 1; }
	cp "${CARGO_TARGET_DIR:-$OUT/rust_target}/release/stp_matrix_rust_peer" "$BIN/rust_peer" || return 1
	local c=$ROOT/stp_c/core
	${CC:-gcc} -std=c11 -O2 -I"$c/include" -o "$BIN/c_peer" "$ROOT/interop/c_echo_peer.c" \
		"$c"/stp/*.c "$c/net/i4t6.c" "$c/net/netwatch.c" "$c"/crypto/*.c "$c"/base/*.c \
		"$c/platform/posix.c" -lm -pthread || { echo "BUILD FAILED: c" >&2; return 1; }
	# Brevis: --ai always. clb's exit status is not reliable (stp_brevis/build.sh).
	local clb=${CLB:-$(command -v clb || echo "$HOME/.local/bin/clb")} log=$OUT/clb.log
	rm -f "$BIN/brevis_peer"
	"$clb" "$ROOT/" "$ROOT/interop/brevis_echo_peer.lbc" "$BIN/brevis_peer" -r --ai --target_linux_nolibc >"$log" 2>&1
	sed -i 's/\x1b\[[0-9;]*m//g' "$log"
	if ! grep -q '^ok - wrote' "$log" || grep -q 'Errās' "$log" || [ ! -f "$BIN/brevis_peer" ]; then
		cat "$log" >&2; echo "BUILD FAILED: brevis" >&2; return 1
	fi
	local eight=${EIGHT:-$(command -v 8.exe)}
	[ -n "$eight" ] || { echo "BUILD FAILED: set EIGHT to the Eight compiler 8.exe" >&2; return 1; }
	sh "$eight" "$ROOT/interop/eight_echo_peer.8" -out "$BIN/eight_peer" >"$OUT/eight.log" 2>&1 \
		|| { cat "$OUT/eight.log" >&2; echo "BUILD FAILED: eight" >&2; return 1; }
	echo "built rust_peer c_peer brevis_peer eight_peer"
}

# peer IMPL ROLE(s|c) PROTO ARGS...: run one echo peer of the common interface.
# Brevis has no environment: its pqIK3 modes are sp / cp; the others read STP_PQ=1.
peer() {
	local impl=$1 role=$2 proto=$3; shift 3
	local pq=0; [ "$proto" = pq ] && pq=1
	if [ "$impl" = brevis ]; then
		[ $pq = 1 ] && role=${role}p
		exec "$BIN/brevis_peer" "$role" "$@"
	fi
	STP_PQ=$pq exec "$BIN/${impl}_peer" "$role" "$@"
}

wait_listening() { # wait until server log $1 says LISTENING (up to 20 s)
	local i=0
	while [ $i -lt 200 ]; do
		grep -q LISTENING "$1" 2>/dev/null && return 0
		sleep 0.1; i=$((i + 1))
	done
	return 1
}

wait_bound() { # wait until something listens on UDP port $1 (up to 10 s)
	local i=0
	while [ $i -lt 100 ]; do
		ss -Hlun "sport = :$1" 2>/dev/null | grep -q . && return 0
		sleep 0.1; i=$((i + 1))
	done
	return 1
}

# run_one SLOT PROTO PATH SERVER CLIENT: one run; writes $d/result
run_one() {
	local slot=$1 proto=$2 path=$3 srv=$4 cli=$5
	local d=$OUT/runs/${proto}_${path}_${cli}_to_${srv}
	rm -rf "$d"; mkdir -p "$d"
	local sp=$((PORT_BASE + 4 * slot)) cp=$((PORT_BASE + 4 * slot + 1))
	local fp=$((PORT_BASE + 4 * slot + 2)) bp=$((PORT_BASE + 4 * slot + 3))
	local n; n=$(echo "$SIZES" | tr ',' '\n' | wc -l)
	local relay_pid="" target=$sp ropts=""
	case $path in
		direct) ;;
		delay) ropts="--delay 10" ;;
		drop1204) ropts="--drop-size 1204" ;;
		blackout) ropts="--delay 10 --stall 1:1.5:drop" ;;
		*) echo "unknown path $path" >&2; return 1 ;;
	esac
	( peer "$srv" s "$proto" "$sp" 0 "$n" $((RUN_TIMEOUT * 1000)) ) >"$d/server.log" 2>&1 &
	local spid=$!
	if [ "$path" != direct ]; then
		python3 "$ROOT/interop/relay.py" "$fp" "$cp" "$bp" "$sp" $ropts --seconds "$RUN_TIMEOUT" \
			>"$d/relay.log" 2>&1 &
		relay_pid=$!
		target=$fp
		wait_bound "$fp"
	fi
	wait_listening "$d/server.log" || echo "server not LISTENING after 20 s" >>"$d/notes"
	local t0; t0=$(date +%s.%N)
	timeout "$RUN_TIMEOUT" bash -c "$(declare -f peer); BIN='$BIN'; peer $cli c $proto $cp $target $SIZES" \
		>"$d/client.log" 2>&1
	local cst=$?
	local t1; t1=$(date +%s.%N)
	# The server lingers until it is stopped here: an echo is only queued when the
	# server has received its last message, and the client has it once it exits.
	sleep 0.5
	kill "$spid" 2>/dev/null; wait "$spid" 2>/dev/null
	[ -n "$relay_pid" ] && { kill "$relay_pid" 2>/dev/null; wait "$relay_pid" 2>/dev/null; }
	local verdict=PASS why=""
	if [ $cst -ne 0 ] || ! grep -q '^PASS' "$d/client.log"; then
		verdict=FAIL
		why=$(grep -a -m1 'FAIL' "$d/client.log" || true)
		[ -n "$why" ] || why="client exit $cst"
		[ $cst = 124 ] && why="client timeout ${RUN_TIMEOUT}s; $why"
	elif grep -qa 'FAIL' "$d/server.log"; then
		verdict=FAIL; why="server: $(grep -a -m1 FAIL "$d/server.log")"
	else
		# every echo's hash against the Rust reference
		local got; got=$(grep -a '^ok message' "$d/client.log" | awk '{print $3, $5, $NF}')
		if [ "$got" != "$(cat "$OUT/reference")" ]; then
			verdict=FAIL; why="echo hash mismatch"
		fi
	fi
	local secs; secs=$(awk "BEGIN{print $t1 - $t0}")
	printf '%s %.1f %s\n' "$verdict" "$secs" "$why" >"$d/result"
	printf '%-4s %-9s %-6s -> %-6s %s %.1fs %s\n' "$proto" "$path" "$cli" "$srv" "$verdict" "$secs" "$why"
}

trap 'kill $(jobs -p) 2>/dev/null; pkill -P $$ 2>/dev/null; exit 130' INT TERM
if [ "$BUILD" = 1 ]; then build || exit 1; fi
[ "${BUILD_ONLY:-0}" = 1 ] && exit 0
"$BIN/rust_peer" h "$SIZES" | awk '{print $2, $4, $NF}' >"$OUT/reference"

slot=0
for proto in $PROTOS; do
	for path in $PATHS; do
		for srv in $IMPLS; do
			for cli in $IMPLS; do
				while [ "$(jobs -rp | wc -l)" -ge "$PAR" ]; do sleep 0.2; done
				run_one $((slot % 250)) "$proto" "$path" "$srv" "$cli" &
				slot=$((slot + 1))
				sleep 0.2
			done
		done
	done
done
wait

echo
echo "STP interop matrix: rows client, columns server; sizes $SIZES; seconds per run"
fails=0
for proto in $PROTOS; do
	for path in $PATHS; do
		printf '\n%s / %s\n%-8s' "$proto" "$path" "client"
		for srv in $IMPLS; do printf '%-13s' "$srv"; done
		echo
		for cli in $IMPLS; do
			printf '%-8s' "$cli"
			for srv in $IMPLS; do
				r=$OUT/runs/${proto}_${path}_${cli}_to_${srv}/result
				if [ -f "$r" ]; then
					set -- $(cat "$r")
					[ "$1" = PASS ] || fails=$((fails + 1))
					printf '%-13s' "$1 $2"
				else
					printf '%-13s' "-"; fails=$((fails + 1))
				fi
			done
			echo
		done
	done
done
echo
if [ $fails -gt 0 ]; then
	echo "$fails FAIL; logs in $OUT/runs/<proto>_<path>_<client>_to_<server>/"
	exit 1
fi
echo "all PASS"
