#!/bin/sh
# Send messages from one stp_peer build to another over loopback and check that the
# receiver got every one intact. With RELAY_MAX set, traffic goes through
# min_tu_relay.py, which passes only datagrams <= RELAY_MAX bytes after the
# handshake (RELAY_LOSS drops a fraction of those, seeded by RELAY_SEED). SENDER_MAX sets the
# sender max_udp_payload.
#   min_tu_175_interop.sh SENDER_BIN RECEIVER_BIN SIZE...
#   RELAY_MAX=175 RELAY_LOSS=0.05 min_tu_175_interop.sh build/tests/stp_peer_s2 build/tests/stp_peer 3300 1500000
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SENDER=$1; RECEIVER=$2; shift 2
SECONDS_MAX=${SECONDS_MAX:-120}
LOG=$(mktemp -d)
trap 'kill $SPID ${RPID:-} 2>/dev/null || true' EXIT
# The receiver lingers (4th server argument) until the sender has exited: the
# sender only releases a message after ACKs for its post-decode tail, so a
# receiver that quits right after delivery strands it (see stp_peer.8).
"$RECEIVER" server "$SECONDS_MAX" $# "$SECONDS_MAX" > "$LOG/server" 2>&1 & SPID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do grep -q STP_ADDRESS "$LOG/server" && break; sleep 0.2; done
PORT=$(awk '/STP_ADDRESS/{print $2}' "$LOG/server")
if [ -n "${RELAY_MAX:-}" ]; then
  python3 "$HERE/min_tu_relay.py" "$PORT" --max "$RELAY_MAX" --loss "${RELAY_LOSS:-0}" --seed "${RELAY_SEED:-175}" --seconds "$((SECONDS_MAX + 30))" > "$LOG/relay" 2>&1 & RPID=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do grep -q RELAY "$LOG/relay" && break; sleep 0.2; done
  PORT=$(awk '/RELAY/{print $2}' "$LOG/relay")
fi
status=0; cstatus=0
timeout "$((SECONDS_MAX + 10))" "$SENDER" client "$PORT" "$SECONDS_MAX" ${SENDER_MAX:+m$SENDER_MAX} "$@" > "$LOG/client" 2>&1 || cstatus=$?
if kill -0 $SPID 2>/dev/null; then kill -TERM $SPID 2>/dev/null || true; wait $SPID || true; else wait $SPID || status=$?; fi
[ -n "${RPID:-}" ] && { kill -TERM $RPID 2>/dev/null || true; wait $RPID || true; }
cat "$LOG/client"; grep -v '^STP_ADDRESS' "$LOG/server" || true; [ -n "${RPID:-}" ] && cat "$LOG/relay"
for size in "$@"; do
  sum=$(awk -v n="$size" '$1=="SEND" && $2==n {print $3; exit}' "$LOG/client")
  grep -q "^RECV $size $sum\$" "$LOG/server" || { echo "MISSING $size"; status=1; }
done
# Delivery is judged at the receiver; a sender that did not see every message
# returned in time is reported, and fails the check with REQUIRE_RETURNED=1.
if [ "$cstatus" != 0 ]; then
  echo "WARN sender exit $cstatus (not every message returned in time)"
  [ "${REQUIRE_RETURNED:-0}" = 1 ] && status=1
fi
rm -rf "$LOG"
if [ "$status" = 0 ]; then echo "INTEROP_OK $*"; else echo "INTEROP_FAIL $*"; fi
exit "$status"
