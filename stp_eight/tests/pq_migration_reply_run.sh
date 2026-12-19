#!/bin/sh
# Regression: an Eight pqIK3 server answering self-migrating clients must survive
# refused reply sends. stp_send_message_queued returns false while a reply lane
# is full or when the reply names a replaced association; stp_peer asserted on
# it and died with SIGILL (Eight traps a failed assert with ud2).
#   pq_migration_reply_run.sh [STP_PEER_BIN] [CLIENTS] [ROUNDS]   (KEEP=1 keeps logs)
# Each round: CLIENTS Eight clients start together and migrate every 300 ms for
# 6 s against one Eight pq cursus server (p200: room for replaced associations).
# Round 2 meets the still-live associations of round 1's exited clients. At the
# default 5 x 2 the unfixed peer crashed in 3 of 3 runs (0 of 3 at 8 x 1).
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
B=${1:-$HERE/../../../build/tests/stp_peer}
N=${2:-5}
ROUNDS=${3:-2}
LOG=$(mktemp -d)
trap 'kill $SPID 2>/dev/null || true; [ -n "${KEEP:-}" ] || rm -rf "$LOG"' EXIT
"$B" server 600 1000000000 1 pq p200 cursus 2>&1 | grep -av --line-buffered '^RECV' > "$LOG/server" & SPID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do grep -q STP_ADDRESS "$LOG/server" && break; sleep 0.2; done
PORT=$(awk '/STP_ADDRESS/{print $2}' "$LOG/server")
KEY=$(awk '/STP_ADDRESS/{print $3}' "$LOG/server")
status=0
good=0
for r in $(seq 1 "$ROUNDS"); do
  CPIDS=
  for i in $(seq 1 "$N"); do
    timeout 30 "$B" client "$PORT" 60 "k$KEY" pq x300 hold 6 > "$LOG/c$i" 2>&1 & CPIDS="$CPIDS $!"
  done
  for c in $CPIDS; do wait $c || true; done
  for i in $(seq 1 "$N"); do
    line=$(grep -a '^HOLD' "$LOG/c$i" || true)
    echo "round $r client $i: ${line:-no HOLD line}"
    case "$line" in
      *"connected true"*"failed 0") good=$((good + 1)) ;;
      "") ;; # a simultaneous-start pq handshake that did not finish in time
      *) status=1 ;;
    esac
  done
  if grep -aq 'check failed\|assertion failed\|fatal' "$LOG/server"; then
    grep -a -A8 'check failed\|assertion failed\|fatal' "$LOG/server" | head -12
    echo "FAIL server crashed"; exit 1
  fi
done
kill -0 $SPID 2>/dev/null || { echo "FAIL server exited"; exit 1; }
echo "server REPLY_DROPPED $(grep -ac REPLY_DROPPED "$LOG/server"), clients completed $good of $((N * ROUNDS))"
# The clients start together so their 300 ms migrations collide (that is what
# fills the reply lanes); a few may not finish the handshake, most must.
[ $((good * 2)) -ge $((N * ROUNDS)) ] || status=1
[ $status = 0 ] && echo PASS || echo FAIL
exit $status
