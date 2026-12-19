#!/bin/sh
# Regression: a server whose peer table is full must refuse new associations
# and keep serving the ones it has, never die (Eight traps a failed assert with
# ud2: package.8 asserted a free peer entry on every Connected).
#   peer_table_full_run.sh [STP_PEER_BIN] [EXTRA_CLIENTS]   (KEEP=1 keeps logs)
# Phase 1: an Eight server with 2 endpoint peer slots (p2), 2 long clients, then
# EXTRA more at once: the endpoint refuses their hellos (they time out).
# Phase 2: 6 endpoint slots but a package peer table of 2 (t2, standing in for
# entries stale bookkeeping left behind): the extras complete the handshake and
# the package refuses them (PEERS_REFUSED, disconnect) instead of asserting.
# Both: the long clients keep exchanging messages throughout.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
B=${1:-$HERE/../../../build/tests/stp_peer}
N=${2:-4}
LOG=$(mktemp -d)
SPID=
trap 'kill $SPID 2>/dev/null || true; [ -n "${KEEP:-}" ] || rm -rf "$LOG"' EXIT
status=0
for phase in "p2" "p6 t2"; do
  tag=$(echo "$phase" | tr -d ' ')
  "$B" server 120 1000000000 1 $phase cursus > "$LOG/server-$tag" 2>&1 & SPID=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do grep -q STP_ADDRESS "$LOG/server-$tag" && break; sleep 0.2; done
  PORT=$(awk '/STP_ADDRESS/{print $2}' "$LOG/server-$tag")
  KEY=$(awk '/STP_ADDRESS/{print $3}' "$LOG/server-$tag")
  CPIDS=
  for i in 1 2; do
    timeout 40 "$B" client "$PORT" 30 "k$KEY" hold 16 > "$LOG/long$i-$tag" 2>&1 & CPIDS="$CPIDS $!"
  done
  sleep 3
  for i in $(seq 1 "$N"); do
    timeout 30 "$B" client "$PORT" 12 "k$KEY" hold 4 > "$LOG/extra$i-$tag" 2>&1 & CPIDS="$CPIDS $!"
  done
  for c in $CPIDS; do wait $c || true; done
  for i in 1 2; do
    line=$(grep -a '^HOLD' "$LOG/long$i-$tag" || true)
    echo "$phase long $i: ${line:-no HOLD line}"
    sent=$(echo "$line" | awk '{print $3}')
    ok=$(echo "$line" | awk '{print $5}')
    # Serving continued: one message in flight at a time for 16 s, nearly all ok.
    case "$line" in *"connected true"*) ;; *) status=1 ;; esac
    [ "${ok:-0}" -ge 300 ] && [ $((ok + 2)) -ge "${sent:-0}" ] || status=1
  done
  refused=$(grep -a PEERS_REFUSED "$LOG/server-$tag" | tail -1 | awk '{print $2}')
  echo "$phase extras: $(grep -al '^HOLD' "$LOG"/extra*-"$tag" | wc -l) connected, $(grep -al 'TIMEOUT connect' "$LOG"/extra*-"$tag" | wc -l) timed out; server PEERS_REFUSED ${refused:-0}"
  if grep -aq 'check failed\|assertion failed\|fatal' "$LOG/server-$tag"; then
    grep -a -A8 'check failed\|assertion failed\|fatal' "$LOG/server-$tag" | head -12
    echo "FAIL server crashed"; exit 1
  fi
  kill -0 $SPID 2>/dev/null || { echo "FAIL server exited"; exit 1; }
  # Phase 2 must reach the refusal path for every extra.
  [ "$tag" = "p2" ] || [ "${refused:-0}" -ge "$N" ] || status=1
  kill $SPID 2>/dev/null || true
  wait $SPID 2>/dev/null || true
done
[ $status = 0 ] && echo PASS || echo FAIL
exit $status
