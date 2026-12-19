#!/bin/sh
# pqIK3 interop matrix: Brevis pq_rust_interop against the Rust reference peer
# (stp_rust/examples/hs_interop.rs with HS_MAGIC1=pq HS_APP=brevis-cursus), both directions, through udp_loss_relay.py with realistic
# loss (no i.i.d. random loss, skill network-loss-testing). SCENARIOS:
#   clean       no loss
#   outage      everything dropped for the first 1500 ms (KeyFetch/ClientHello lost)
#   outage_kf   server->client dropped for the first 1500 ms (KeyFetch answers lost)
#   outage_sh   server->client dropped for 1500 ms from the first ClientHello datagram
#               (the 2nd client datagram, after the 1-datagram KeyFetch request): the
#               ServerHello flight is lost; the client resends, the server re-answers
#   burst       4 consecutive datagrams dropped every 300 ms, each direction
#   bottleneck  2 Mbit/s through a 3 KiB tail-drop queue (a 448-byte flight overflows it)
#   pq_rust_interop.sh RUST_HS_INTEROP BREVIS_PQ_RUST_INTEROP [TRIALS] [SCENARIOS]
# defaults: TRIALS 3, SCENARIOS "clean outage outage_kf outage_sh burst bottleneck". Prints one line per run and a summary;
# exit status 0 when every run passed. Uses ports from 42510 up (10 per trial; the Rust pump also binds PORT+1) on ::1;
# PQ_INTEROP_PORT=BASE moves them to BASE+10 up.
# Build (from stp_brevis/; build.sh always passes --ai):
#   ./build.sh transport_stp/bench/pq_rust_interop.lbc /tmp/pq_rust_interop
#   (cd ../stp_rust && cargo build --release --example hs_interop)   -> stp_rust/target/release/examples/hs_interop
rust=$1; brevis=$2; trials=${3:-3}; losses=${4:-"clean outage outage_kf outage_sh burst bottleneck"}
opts() { case $1 in clean) ;; outage) echo "--outage 0:1500";; outage_kf) echo "--outage 0:1500:down";; outage_sh) echo "--outage @2:1500:down";;
   burst) echo "--burst 300:4";; bottleneck) echo "--rate 2000000 --queue 3072";; *) echo "unknown scenario $1" >&2; exit 2;; esac; }
# hs_interop takes [ip]:port:magic1:key in unpadded base64url; the Brevis side prints the key in hex.
pqaddr() { python3 -c 'import sys,base64; e=lambda b: base64.urlsafe_b64encode(b).decode().rstrip("="); print("[::1]:%s:%s:%s" % (sys.argv[1], e(bytes.fromhex("89bb1d9ac150")), e(bytes.fromhex(sys.argv[2]))))' "$1" "$2"; }
here=$(dirname "$0"); relay="$here/udp_loss_relay.py"; log=${TMPDIR:-/tmp}/pq_rust_interop.$$
mkdir -p "$log"; pass=0; fail=0; port=${PQ_INTEROP_PORT:-42500}
# Cap memory with a systemd user scope where one is available.
if systemd-run --user --scope -q true 2>/dev/null; then run() { systemd-run --user --scope -q -p MemoryMax=2G timeout "$@"; }
else run() { timeout "$@"; }; fi
for loss in $losses; do
   t=0
   while [ $t -lt "$trials" ]; do
      t=$((t+1)); port=$((port+10))
      # Brevis client -> relay -> Rust server
      HS_MAGIC1=pq HS_APP=brevis-cursus run 60 "$rust" serve $port 50 > "$log/rs.$port" 2>&1 &
      rs=$!
      run 60 python3 "$relay" $((port+2)) $port 50 $(opts "$loss") > "$log/relay.$port" 2>&1 &
      rl=$!
      sleep 1.5; key=$(grep keyhex "$log/rs.$port" | cut -d' ' -f2)
      if run 50 "$brevis" c $((port+3)) $((port+2)) "$key" 5 > "$log/bc.$port" 2>&1; then
         pass=$((pass+1)); echo "PASS brevis->rust loss=$loss trial=$t $(grep -o 'after [0-9]* ms' "$log/bc.$port")$(grep -c retry "$log/bc.$port" | sed 's/^0$//; s/^\(.\+\)$/ kf_retries=\1/')"
      else fail=$((fail+1)); echo "FAIL brevis->rust loss=$loss trial=$t (log $log/bc.$port)"; fi
      kill $rs $rl 2>/dev/null; wait $rs $rl 2>/dev/null
      # Rust client -> relay -> Brevis server
      run 60 "$brevis" s $((port+6)) 5 > "$log/bs.$port" 2>&1 &
      bs=$!
      run 60 python3 "$relay" $((port+8)) $((port+6)) 50 $(opts "$loss") > "$log/relay2.$port" 2>&1 &
      rl=$!
      sleep 1.5; key=$(grep keyhex "$log/bs.$port" | cut -d' ' -f2)
      if HS_APP=brevis-cursus run 50 "$rust" connect "$(pqaddr $((port+8)) $key)" 5 1000 > "$log/rc.$port" 2>&1 && wait $bs; then
         pass=$((pass+1)); echo "PASS rust->brevis loss=$loss trial=$t $(grep -o 'connect_max_ms=[0-9.]*' "$log/rc.$port")$(grep -c retry "$log/rc.$port" | sed 's/^0$//; s/^\(.\+\)$/ kf_retries=\1/')"
      else fail=$((fail+1)); echo "FAIL rust->brevis loss=$loss trial=$t (logs $log/rc.$port $log/bs.$port)"; fi
      kill $bs $rl 2>/dev/null; wait $bs $rl 2>/dev/null
   done
done
echo "pq_rust_interop: $pass passed, $fail failed (logs $log)"
[ $fail -eq 0 ]
