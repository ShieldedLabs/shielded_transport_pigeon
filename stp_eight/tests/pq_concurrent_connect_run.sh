#!/bin/sh
# Regression: pq clients that start together on one host must all connect.
# A pqIK3 KeyFetch request is sent once and a responder answers at most six per
# source address per burst (PROTOCOL.md 3.1: 64 KiB/IP), so the 7th and 8th
# client's fetch goes unanswered. That failure closed the association inside
# stp_association_handshake_due without raising the connection's close event:
# no ConnectFailed ever reached the application and the attempt hung, never
# woken again. Now the client gets ConnectFailed and stp_peer retries.
#   pq_concurrent_connect_run.sh [STP_PEER_BIN] [CLIENTS]   (KEEP=1 keeps logs)
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
B=${1:-$HERE/../../../build/tests/stp_peer}
N=${2:-8}
LOG=$(mktemp -d)
SPID=
trap 'kill $SPID 2>/dev/null || true; [ -n "${KEEP:-}" ] || rm -rf "$LOG"' EXIT
"$B" server 60 1000000000 1 pq p32 cursus > "$LOG/server" 2>&1 & SPID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do grep -q STP_ADDRESS "$LOG/server" && break; sleep 0.2; done
PORT=$(awk '/STP_ADDRESS/{print $2}' "$LOG/server")
KEY=$(awk '/STP_ADDRESS/{print $3}' "$LOG/server")
CPIDS=
for i in $(seq 1 "$N"); do
  timeout 30 "$B" client "$PORT" 15 "k$KEY" pq hold 2 > "$LOG/c$i" 2>&1 & CPIDS="$CPIDS $!"
done
for c in $CPIDS; do wait $c || true; done
ok=0; failed=0
for i in $(seq 1 "$N"); do
  grep -aq '^HOLD.*connected true' "$LOG/c$i" && ok=$((ok + 1))
  grep -aq '^CONNECT_FAILED' "$LOG/c$i" && failed=$((failed + 1))
  grep -aq 'TIMEOUT connect' "$LOG/c$i" && echo "c$i: TIMEOUT connect"
done
echo "$ok/$N connected and held; $failed saw ConnectFailed (KeyFetch over the per-IP budget) and retried"
kill -0 $SPID 2>/dev/null || { echo "FAIL server exited"; exit 1; }
[ "$ok" = "$N" ] && echo PASS || { echo FAIL; exit 1; }
