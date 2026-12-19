#!/bin/sh
# Live J4T6 tests against the published relays (needs IPv4 and native IPv6 here).
#   j4t6_live.sh fwd MY_IPV6 N [SIZES]   N clients forced through the relay (always,
#                                        relay bound first) -> native-IPv6 server here
#   j4t6_live.sh rev N [SIZES]           server behind the relay (pinned hel2,
#                                        persistent token) <- N native-IPv6 clients
#   j4t6_live.sh udp                     plain UDP: hel2 binding <-> hil2 binding
# A host firewall that drops unsolicited inbound IPv6 (ufw default) blocks the fwd
# case; fwd pre-opens conntrack with one UDP datagram from the server's port to each
# client's relay address before the server starts. Prints "K/N clients PASS".
set -u
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
B=${STP_J4T6_PEER:-$HERE/../build/stp_j4t6_peer}
LOG=$(mktemp -d)
KEY="-fCmrBqp:VxR2nRFr92Q2rnS8eT0sMK0ZA8WaxSc4BcfiaYtBDDY"   # server key (bytes 101..132)
trap '[ -n "${KEEP:-}" ] && echo "logs in $LOG" || rm -rf "$LOG"' EXIT

summary() {
  ok=0
  for i in $(seq 1 "$1"); do
    grep -q '^PASS' "$LOG/c$i" && ok=$((ok + 1))
    grep -h 'connected after\|^PASS\|^FAIL' "$LOG/c$i" | tr '\n' ' '; echo
  done
  echo "$ok/$1 clients PASS"
  [ "$ok" = "$1" ]
}

case "${1:-}" in
fwd)
  ME=$2; N=$3; SIZES=${4:-100,10000,1000000}; SPORT=${SPORT:-47140}
  PIDS=
  for i in $(seq 1 "$N"); do
    J4T6_MODE=always J4T6_LISTEN=1 J4T6_PORT=$((41000 + i)) J4T6_DELAY_MS=4000 \
      timeout 120 "$B" c "[$ME]:$SPORT:$KEY" "$SIZES" > "$LOG/c$i" 2>&1 &
    PIDS="$PIDS $!"
  done
  for i in $(seq 1 "$N"); do
    for t in $(seq 1 100); do grep -q CLIENT_RELAY "$LOG/c$i" && break; sleep 0.1; done
  done
  python3 - "$SPORT" "$N" "$LOG" <<'PY'
import re, socket, sys
port, n, log = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(('::', port))
for i in range(1, n + 1):
    m = re.search(r'CLIENT_RELAY \[([0-9a-f:]+)\]:(\d+)', open(f'{log}/c{i}').read())
    if m: s.sendto(b'\0', (m.group(1), int(m.group(2))))
s.close()
PY
  J4T6_MODE=off timeout 130 "$B" s "$SPORT" 120 > "$LOG/server" 2>&1 & SP=$!
  for p in $PIDS; do wait "$p"; done
  kill "$SP" 2>/dev/null
  summary "$N" ;;
rev)
  N=$2; SIZES=${3:-100,10000,1000000}; SPORT=${SPORT:-47131}
  TOKEN=${J4T6_TOKEN:-$LOG/server.token}
  J4T6_MODE=auto J4T6_PIN=0 J4T6_LISTEN=1 J4T6_TOKEN=$TOKEN timeout 130 "$B" s "$SPORT" 120 > "$LOG/server" 2>&1 & SP=$!
  for t in $(seq 1 100); do grep -q '^RELAY ' "$LOG/server" && break; sleep 0.1; done
  A=$(awk '/^RELAY /{print $2}' "$LOG/server")
  echo "server at $A"
  PIDS=
  for i in $(seq 1 "$N"); do
    env -u J4T6_TOKEN -u J4T6_PIN -u J4T6_LISTEN J4T6_MODE=off timeout 120 "$B" c "$A" "$SIZES" > "$LOG/c$i" 2>&1 & PIDS="$PIDS $!"
  done
  for p in $PIDS; do wait "$p"; done
  kill "$SP" 2>/dev/null
  summary "$N" ;;
udp)
  timeout 60 "$B" u ;;
*)
  sed -n 2,10p "$0"; exit 2 ;;
esac
