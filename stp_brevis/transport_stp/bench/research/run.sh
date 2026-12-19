#!/bin/sh
# run.sh PEERS N PROFILE PAGE REQUESTS HOLD CONC CLIENT_PROCS [BIN]
# Starts server, samples its VmRSS/VmHWM/CPU at phases, runs CLIENT_PROCS client processes splitting N.
PEERS=$1 N=$2 PROF=$3 PAGE=$4 REQ=$5 HOLD=$6 CONC=$7 CP=$8 BIN=${9:-/tmp/wt-stp-pump-out/stpload}
PORT=$((20000 + $$ % 20000)); OUT=/tmp/wt-stp-pump-out/runs/p${PEERS}_n${N}_pr${PROF}_pg${PAGE}_r${REQ}_$(basename $BIN); rm -rf $OUT; mkdir -p $OUT
TCK=$(getconf CLK_TCK)
BREVIS_NO_SPMD=1 $BIN server $PORT $PEERS $PAGE $PROF > $OUT/server.log 2>&1 & SP=$!
sleep 1
snap() { r=$(awk '/VmRSS/{print $2}' /proc/$SP/status); h=$(awk '/VmHWM/{print $2}' /proc/$SP/status); c=$(awk '{print $14+$15}' /proc/$SP/stat); echo "$1 t=$(date +%s.%N | cut -c1-14) rss_kb=$r hwm_kb=$h cpu_ticks=$c" >> $OUT/snap.txt; }
snap init
per=$(( (N + CP - 1) / CP )); i=0; pids=""
while [ $i -lt $CP ]; do
  n=$per; rem=$((N - i*per)); [ $n -gt $rem ] && n=$rem
  [ $n -le 0 ] && break
  BREVIS_NO_SPMD=1 $BIN client $PORT $n $((i*per + 1)) $REQ $HOLD $CONC > $OUT/client$i.log 2>&1 & pids="$pids $!"
  i=$((i+1))
done
# wait until all clients print done
while :; do d=$(cat $OUT/client*.log 2>/dev/null | grep -c '^done'); [ "$d" -ge "$i" ] && break; sleep 0.2; for p in $pids; do kill -0 $p 2>/dev/null || { grep -q '^done' $OUT/client*.log || true; }; done; done
snap served
cr=0; for p in $pids; do r=$(awk '/VmRSS/{print $2}' /proc/$p/status 2>/dev/null); cr=$((cr + ${r:-0})); done; echo "clients_rss_kb=$cr" >> $OUT/snap.txt
sleep 2; snap idle0
sleep 10; snap idle10
wait $pids
sleep 1; snap clients_gone
kill $SP; wait $SP 2>/dev/null
tail -2 $OUT/server.log >> $OUT/snap.txt; cat $OUT/client*.log | grep '^done' >> $OUT/snap.txt
cat $OUT/snap.txt
