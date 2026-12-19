#!/bin/sh
# pqIK3 startup geometry hold (PROTOCOL.md "PQ FEC", "Startup geometry hold"; Rust
# stp_rust/tests/pq_geometry.rs), Brevis against Brevis through udp_loss_relay.py (no random
# loss: a fixed delay, or one targeted drop). A 2 MB message is one PQ unit whose S is fixed
# when it is cut; cut at the 448-byte startup TU it is S 768 (K 2605, ~2900 datagrams), cut
# after the 1204/1452 startup trials it is S 1408 (K 1421, ~1700 datagrams).
#   delay     20 ms each way (40 ms RTT): the message waits for the trials; fewer than 2200
#             client->server datagrams, over 90% of them >= 1204 bytes
#   lost      no delay, the first 1204-byte client datagram (the first trial) dropped: the trial
#             is resent once at once (startup Retry) and the hold lasts through the resend; the
#             2 MB echo completes within 10 s
#   pq_geometry.sh BREVIS_PQ_RUST_INTEROP [SCENARIOS]
# Ports 52600-52619 on ::1 (PQ_GEOMETRY_PORT=BASE moves them). Exit status 0 when all passed.
# Build (from stp_brevis/; build.sh always passes --ai):
#   ./build.sh transport_stp/bench/pq_rust_interop.lbc /tmp/pq_rust_interop
brevis=$1; scenarios=${2:-"delay lost"}
here=$(dirname "$0"); relay="$here/udp_loss_relay.py"; log=${TMPDIR:-/tmp}/pq_geometry.$$
mkdir -p "$log"; pass=0; fail=0; port=${PQ_GEOMETRY_PORT:-52600}
for sc in $scenarios; do
   case $sc in delay) opts="--delay 20";; lost) opts="--drop-len 1204";; *) echo "unknown scenario $sc" >&2; exit 2;; esac
   timeout 60 "$brevis" sz $port 1 > "$log/srv.$sc" 2>&1 &
   srv=$!
   timeout 60 python3 "$relay" $((port+2)) $port 45 $opts > "$log/relay.$sc" 2>&1 &
   rl=$!
   sleep 1; key=$(grep keyhex "$log/srv.$sc" | cut -d' ' -f2)
   timeout 50 "$brevis" cz $((port+3)) $((port+2)) "$key" 1 2000000 > "$log/cli.$sc" 2>&1; rc=$?
   kill $rl 2>/dev/null; wait $rl 2>/dev/null; kill $srv 2>/dev/null; wait $srv 2>/dev/null
   counts=$(grep '^relay' "$log/relay.$sc")
   ms=$(sed -n 's/^echo 0 ok 2000000 bytes in \([0-9]*\) ms$/\1/p' "$log/cli.$sc")
   r=$(python3 - "$counts" "$sc" "${ms:-x}" "$rc" <<'EOF'
import sys, ast
c = ast.literal_eval(sys.argv[1][len('relay '):].replace('Counter(', '').rstrip(')')) if sys.argv[1] else {}
sc, ms, rc = sys.argv[2], sys.argv[3], int(sys.argv[4])
up, large = c.get('up_data', 0), c.get('up_large', 0)
ok = rc == 0 and ms != 'x'
if sc == 'delay': ok = ok and 0 < up < 2200 and large * 10 > up * 9
if sc == 'lost': ok = ok and c.get('dropped_len', 0) == 1 and int(ms) < 10000
print('%s %s: %s ms, %d client datagrams >= 440 B (%d >= 1204 B, max %d B), dropped %d' % ('PASS' if ok else 'FAIL', sc, ms, up, large, c.get('up_max', 0), c.get('dropped_len', 0)))
EOF
)
   echo "$r"
   case $r in PASS*) pass=$((pass+1));; *) fail=$((fail+1)); echo "  logs: $log";; esac
   port=$((port+10))
done
echo "pq_geometry: $pass passed, $fail failed"
[ $fail -eq 0 ]
