#!/bin/sh
# pqIK3 interop matrix: C core (tests/stp_pq/cpeer.c) against the Rust STP
# reference (a pq_peer example built in a scratch clone of
# shielded_transport_pigeon; source: rust_pq_peer.rs), both directions, cold key cache (KeyFetch),
# direct and through tests/stp_pq/loss_relay.py with random loss.
#   RUST_PEER=/tmp/pqc-rust/target/release/examples/pq_peer sh interop.sh
# Env: CPEER (prebuilt cpeer), PORT (base, default 41700), N (messages, 40),
# LOSS (default "0.05"), MIG_N (messages of the self-migration runs, 400), CC,
# RUN_SECS (client run limit, 90; server and relay live 10-30 s longer),
# ECHO_SECS (per-message echo limit, 20), RESEND_SECS (client: resend after this long without an echo, 2), SIZE (message bytes, 0 = 1 + (i*7919)%60000), LOSSES (default "0 $LOSS"),
# NO_MIG=1 skips the self-migration runs (STP_IK=1 does too), MAXLEN (relay drops datagrams
# longer than this: a path MTU pinning the TU; uses the relay at loss 0 too),
# DELAY_MS (relay holds every datagram this long each way; uses the relay at
# loss 0 too), STP_IK=1 (both peers use Noise IK instead of pqIK3).
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
RUST_PEER=${RUST_PEER:?set RUST_PEER to the Rust pq_peer binary}
CC=${CC:-cc}
out=${TMPDIR:-/tmp}/cx_stp_pq_interop.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CPEER=${CPEER:-}
if [ -z "$CPEER" ]; then
	SRC="$(ls "$root"/core/stp/*.c) $root/core/net/j4t6.c $root/core/net/netwatch.c $(ls "$root"/core/crypto/*.c) $(ls "$root"/core/base/*.c) $root/core/platform/posix.c"
	$CC -std=c11 -O2 -I"$root/core/include" -o "$out/cpeer" "$here/cpeer.c" $SRC -lm -pthread || exit 1
	CPEER=$out/cpeer
fi
PORT=${PORT:-41700}
RUN_SECS=${RUN_SECS:-90}
N=${N:-40}
LOSS=${LOSS:-0.05}
SIZE=${SIZE:-0}
# The Rust peer refuses messages above PQ_PEER_MAX (default 1 MiB): raise it to fit SIZE.
if [ "$SIZE" -gt 524288 ]; then export PQ_PEER_MAX=${PQ_PEER_MAX:-$((SIZE * 2))}; fi
LOSSES=${LOSSES:-"0 $LOSS"}
MAXLEN=${MAXLEN:-}
DELAY_MS=${DELAY_MS:-}
seed() { head -c 128 /dev/urandom | od -An -tx1 -v | tr -d ' \n'; }
# a 2 GiB memory cap where a user systemd is reachable, else none
SCOPE=
systemd-run --user --scope -q -p MemoryMax=2G true 2>/dev/null && SCOPE="systemd-run --user --scope -q -p MemoryMax=2G"
fails=0
# run SERVER(c|rust) CLIENT(c|rust) LOSS [MIGRATE_MS]
# With MIGRATE_MS the client self-migrates at that interval (both peers
# take PQ_MIGRATE_MS) and must report at least 2 migrations.
run() {
	srv=$1 cli=$2 loss=$3 mig=${4:-}
	# two consecutive ports free on [::1] and 0.0.0.0 (the range overlaps the
	# ephemeral ports other programs hold)
	while ! python3 -c "
import socket,sys
for p in ($PORT, $PORT + 1):
    for fam, a in ((socket.AF_INET6, '::1'), (socket.AF_INET6, '::'), (socket.AF_INET, '0.0.0.0')):
        s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((a, p)); s.close()
" 2>/dev/null; do PORT=$((PORT + 2)); done
	sp=$PORT; PORT=$((PORT + 2)); cp_=$sp
	ss=$(seed) cs=$(seed)
	if [ "$srv" = c ]; then
		timeout $((RUN_SECS + 30)) $SCOPE "$CPEER" server $sp "$ss" $((RUN_SECS + 10)) > "$out/srv" 2>/dev/null &
	else
		PQ_PEER_SECONDS=$((RUN_SECS + 10)) timeout $((RUN_SECS + 30)) $SCOPE "$RUST_PEER" server $sp "$ss" > "$out/srv" 2>/dev/null &
	fi
	spid=$!
	rpid=
	if [ "$loss" != 0 ] || [ -n "$MAXLEN" ] || [ -n "$DELAY_MS" ]; then
		cp_=$((sp + 1))
		timeout $((RUN_SECS + 30)) python3 "$here/loss_relay.py" $cp_ $sp "$loss" $((RUN_SECS + 10)) ${MAXLEN:-0} ${DELAY_MS:-0} > "$out/relay" 2>&1 &
		rpid=$!
	fi
	sleep 1
	nmsg=$N
	if [ -n "$mig" ]; then export PQ_MIGRATE_MS=$mig; nmsg=$MIG_N; else unset PQ_MIGRATE_MS; fi
	if [ "$cli" = c ]; then
		timeout $RUN_SECS $SCOPE "$CPEER" client $cp_ "$cs" "$ss" $nmsg "$SIZE" > "$out/cli" 2>/dev/null
	else
		timeout $RUN_SECS $SCOPE "$RUST_PEER" client $cp_ "$cs" "$ss" $nmsg "$SIZE" > "$out/cli" 2>/dev/null
	fi
	rc=$?
	kill $spid $rpid 2>/dev/null; wait $spid $rpid 2>/dev/null
	conn=$(grep -m1 "CONNECTED in" "$out/cli" | sed 's/.*in \([0-9.]*\) s.*/\1/')
	done_=$(grep -m1 "CLIENT DONE" "$out/cli" | sed 's/CLIENT DONE //')
	h1=$(grep -m1 "CONNECTED.*hash" "$out/cli" | sed 's/.*hash //')
	h2=$(grep -m1 "CONNECTED.*hash" "$out/srv" | sed 's/.*hash //')
	hm=no; [ -n "$h1" ] && [ "$h1" = "$h2" ] && hm=yes
	migs=$(echo "$done_" | sed -n 's/.*[(, ]\([0-9][0-9]*\) migrations[),].*/\1/p')
	mok=yes
	if [ -n "$mig" ]; then
		[ "${migs:-0}" -ge 2 ] || mok=no
		# the server saw the same number of replacements
		srep=$(grep -c "DISCONNECTED.*\(Replaced\|reason 4\)" "$out/srv")
		[ "$srep" -eq "${migs:-0}" ] || mok=no
		hm=yes  # the hashes changed with each migration; the echoes authenticate them
	fi
	# At 0% loss nothing may wait RESEND_SECS for an echo: a C client resend
	# there is a stall (once a C client busy filling a 34 MB message held a
	# Rust server's first packet 60 ms unACKed; Rust ended startup by delay
	# at ~160 pps and the echo crawled: 5.9 s against 1.3 s).
	resn=$(echo "$done_" | sed -n 's/.*(\([0-9][0-9]*\) resends.*/\1/p')
	if [ "$loss" = 0 ] && [ -z "$mig" ] && [ "${resn:-0}" -gt 0 ]; then mok=no; fi
	if [ $rc -eq 0 ] && [ $hm = yes ] && [ $mok = yes ]; then r=PASS; else r=FAIL; fails=$((fails + 1)); fi
	lossd=$loss
	[ -n "$mig" ] && lossd="$loss mig ${mig}ms srv-replaced ${srep:-?}"
	printf '%-4s %-5s -> server %-5s loss %-5s connect %6s s  %s  hash-match %s\n' $r "$cli" "$srv" "$lossd" "${conn:-n/a}" "${done_:-$(tail -1 "$out/cli")}" $hm
	[ $r = PASS ] || { echo "--- client"; tail -5 "$out/cli"; echo "--- server"; tail -5 "$out/srv"; [ -f "$out/relay" ] && tail -2 "$out/relay"; }
}
for loss in $LOSSES; do
	run rust c $loss
	run c rust $loss
	run c c $loss
	run rust rust $loss
done
MIG_N=${MIG_N:-400}
[ -n "${NO_MIG:-}" ] && LOSSES=
# self-migration is pqIK3 only (PROTOCOL.md "Hourly self-migration"; Rust
# stp.rs:8111, C pq_client.c): a Noise IK association never migrates
[ "${STP_IK:-}" = 1 ] && LOSSES=
for loss in $LOSSES; do
	run c rust $loss 300
	run rust c $loss 300
	run c c $loss 300
done
echo "interop: $fails failures"
[ $fails -eq 0 ]
