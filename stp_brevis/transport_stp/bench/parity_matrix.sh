#!/bin/sh
# parity_matrix.sh OUTFILE RUNS "PATHS" "TRANSFERS" "PAIRINGS"
#   Echo-time matrix, Brevis against the Rust reference. One fresh connection per run: the
#   client connects, sends one message, and the time from send to its echo is recorded
#   (both clients print it). No random independent loss (PROTOCOL.md).
#   PATHS:     direct (no relay), rtt20 rtt50 (relay delay), bneck (4 MB/s, 20 ms RTT, 80 kB queue),
#              blackout (20 ms RTT, 300 ms blackouts both ways at 0.2, 1.2 and 2.2 s),
#              drop1204 (20 ms RTT, the first 1204-byte datagram each way dropped),
#              dropnth (20 ms RTT, c2s data datagrams 22000..21999+2000 dropped)
#   TRANSFERS: ik10 ik34 pq10 pq34 (10 MB / 34 MB)
#   PAIRINGS:  bb br rb rr (client impl then server impl: b Brevis, r Rust)
#   Appends "path transfer pairing run ms wire" lines to OUTFILE (ms = FAIL on failure). wire is
#   c2s/s2c: UDP payload bytes the relay passed each way per message byte (- on direct). A PQ
#   message admitted before the TU grows keeps its symbol width and is padded to the new TU
#   (PROTOCOL.md), so on the jumbo loopback bneck path c2s runs near 6.5 (PARITY.md O1).
#   Runs itself inside a private network namespace (unshare -n). Every path but direct goes
#   through the lossy relay (one Python process, 16 MiB socket buffers), which adds its own
#   service time: compare pairings within a cell, not against a real link.
# Env: BREVIS_IK BREVIS_PQ (api_rust_interop, pq_rust_interop built with build.sh, so --ai;
#      the PQ server must linger until its echo is delivered),
#      RUST_PEER (rust_peer/target/release/brevis_peer), RELAY (stp_eight/tests/lossy_relay.py),
#      PORT (base, default 62100; ports PORT..PORT+3).
set -u
if [ "${PARITY_IN_NS:-}" != 1 ]; then
   PARITY_IN_NS=1 exec unshare -n "$0" "$@"
fi
ip link set lo up
out=$1; runs=$2; paths=$3; transfers=$4; pairings=$5
port=${PORT:-62100}; log=${TMPDIR:-/tmp}/parity_matrix.$$; mkdir -p "$log"
pqaddr() { python3 -c 'import sys,base64; e=lambda b: base64.urlsafe_b64encode(b).decode().rstrip("="); print("[::1]:%s:%s:%s" % (sys.argv[1], e(bytes.fromhex("89bb1d9ac150")), e(bytes.fromhex(sys.argv[2]))))' "$1" "$2"; }
for path in $paths; do
   relay=
   case $path in
      direct) ;;
      rtt20) relay="--delay 10" ;;
      rtt50) relay="--delay 25" ;;
      bneck) relay="--delay 10 --rate 4000000 --queue 80000" ;;
      blackout) relay="--delay 10 --stall 0.2:0.3:drop --stall 1.2:0.3:drop --stall 2.2:0.3:drop" ;;
      dropnth) relay="--delay 10 --drop-nth c2s:22000:2000:1" ;;
      drop1204) relay="--delay 10 --drop-size 1204" ;;
      *) echo "unknown path $path" >&2; exit 2 ;;
   esac
   for tr in $transfers; do
      case $tr in ik*) kind=ik ;; pq*) kind=pq ;; esac
      case $tr in *10) size=10000000 ;; *34) size=34000000 ;; esac
      for pr in $pairings; do
         c=$(echo $pr | cut -c1); s=$(echo $pr | cut -c2)
         r=0
         while [ $r -lt "$runs" ]; do
            r=$((r+1)); sp=$port; cp=$((port+1)); target=$sp; f=$log/$path.$tr.$pr.$r
            if [ $s = r ]; then
               if [ $kind = pq ]; then STP_PQ=1 PEER_LINGER=60 timeout 150 "$RUST_PEER" s $sp 1 > $f.s 2>&1 &
               else PEER_LINGER=60 timeout 150 "$RUST_PEER" s $sp 1 > $f.s 2>&1 & fi
            else
               if [ $kind = pq ]; then timeout 150 "$BREVIS_PQ" sz $sp 1 > $f.s 2>&1 &
               else timeout 150 "$BREVIS_IK" s $sp 1 > $f.s 2>&1 & fi
            fi
            sv=$!; rl=
            if [ -n "$relay" ]; then
               python3 "$RELAY" $((port+2)) $cp $((port+3)) $sp --seconds 150 $relay --log $f.rlog > $f.relay 2>&1 & rl=$!; target=$((port+2))
            fi
            sleep 1
            key=$(grep keyhex $f.s | cut -d' ' -f2)
            if [ $c = r ]; then
               if [ $kind = pq ]; then timeout 120 "$RUST_PEER" c $cp "$(pqaddr $target $key)" $size > $f.c 2>&1
               else timeout 120 "$RUST_PEER" c $cp $target $size > $f.c 2>&1; fi
            else
               if [ $kind = pq ]; then timeout 120 "$BREVIS_PQ" cz $cp $target $key 1 $size > $f.c 2>&1
               else timeout 120 "$BREVIS_IK" c $cp $target 1 - $size > $f.c 2>&1; fi
            fi
            ms=$(grep -o 'echo 0 ok [0-9]* bytes \(in \)\?[0-9]* ms' $f.c | grep -o '[0-9]* ms' | cut -d' ' -f1)
            [ -n "$ms" ] || ms=FAIL
            kill $sv $rl 2>/dev/null; wait $sv $rl 2>/dev/null
            wire=-
            [ -n "$relay" ] && wire=$(awk -v n=$size '$4 == "pass" { b[$2] += $3 } END { printf "%.2f/%.2f", b["c2s"] / n, b["s2c"] / n }' $f.rlog)
            echo "$path $tr $pr $r $ms $wire" >> "$out"
         done
      done
   done
done
echo "logs $log"
