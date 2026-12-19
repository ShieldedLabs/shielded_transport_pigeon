#!/bin/sh
# Noise IK interop: Brevis api_rust_interop against the Rust reference peer
# (rust_peer/brevis_peer), both directions, optionally through udp_loss_relay.py.
#   ik_rust_interop.sh RUST_BREVIS_PEER BREVIS_API_RUST_INTEROP PORTBASE SIZES [RELAY OPTIONS...]
# SIZES is a comma list (bytes). PORTBASE: 10 ports from it (keep inside 42000-42999).
# Without relay options the peers talk directly; with them (e.g. --pocket 100:5)
# each direction runs through the relay. Prints one PASS/FAIL line per direction
# with the per-message times and exits 0 when both passed.
rust=$1; brevis=$2; port=$3; sizes=$4; shift 4
here=$(dirname "$0"); relay="$here/udp_loss_relay.py"; log=${TMPDIR:-/tmp}/ik_rust_interop.$$
mkdir -p "$log"; n=$(echo "$sizes" | tr ',' '\n' | wc -l); fail=0; secs=300
run() { timeout "$@"; }
# Brevis client -> Rust server
run $secs "$rust" s $port $n > "$log/rs" 2>&1 & s=$!
target=$port; r=
if [ $# -gt 0 ]; then run $secs python3 "$relay" $((port+2)) $port $secs "$@" > "$log/relay1" 2>&1 & r=$!; target=$((port+2)); fi
sleep 1
if run $((secs-10)) "$brevis" c $((port+1)) $target $n - "$sizes" > "$log/bc" 2>&1 && wait $s; then
   echo "PASS brevis->rust $* ms: $(grep -o 'bytes [0-9]* ms' "$log/bc" | awk '{print $2}' | tr '\n' ' ')"
else fail=1; echo "FAIL brevis->rust $* (logs $log)"; fi
kill $s $r 2>/dev/null; wait $s $r 2>/dev/null
# Rust client -> Brevis server
run $secs "$brevis" s $((port+5)) $n > "$log/bs" 2>&1 & s=$!
target=$((port+5)); r=
if [ $# -gt 0 ]; then run $secs python3 "$relay" $((port+7)) $((port+5)) $secs "$@" > "$log/relay2" 2>&1 & r=$!; target=$((port+7)); fi
sleep 1
if run $((secs-10)) "$rust" c $((port+6)) $target "$sizes" > "$log/rc" 2>&1 && wait $s; then
   echo "PASS rust->brevis $* ms: $(grep -o 'bytes [0-9]* ms' "$log/rc" | awk '{print $2}' | tr '\n' ' ')"
else fail=1; echo "FAIL rust->brevis $* (logs $log)"; fi
kill $s $r 2>/dev/null; wait $s $r 2>/dev/null
[ $fail -eq 0 ]
