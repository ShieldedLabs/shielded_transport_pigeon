#!/bin/sh
# run_churn.sh PEERS N PROFILE PAGE REQUESTS HOLD CONC CLIENT_PROCS BIN [OUTROOT]
# Server VmRSS/VmHWM at phases: init, served (all N connected+served), idle0/idle10, clients_gone.
# Build BIN with: clb "$PWD/" "$PWD/transport_stp/bench/research/stpload_churn.lbc" BIN -r --ai --target_linux_nolibc
PEERS=$1 N=$2 PROF=$3 PAGE=$4 REQ=$5 HOLD=$6 CONC=$7 CP=$8 BIN=$9 ROOT=${10:-/tmp/stpload-runs}
PORT=$((20000 + $$ % 20000)); OUT=$ROOT/p${PEERS}_n${N}_pr${PROF}_pg${PAGE}_r${REQ}_$(basename $BIN); rm -rf $OUT; mkdir -p $OUT
BREVIS_NO_SPMD=1 $BIN server $PORT $PEERS $PAGE $PROF > $OUT/server.log 2>&1 & SP=$!
sleep 1
snap() { r=$(awk '/VmRSS/{print $2}' /proc/$SP/status); h=$(awk '/VmHWM/{print $2}' /proc/$SP/status); c=$(awk '{print $14+$15}' /proc/$SP/stat); echo "$1 rss_kb=$r hwm_kb=$h cpu_ticks=$c" >> $OUT/snap.txt; }
snap init
per=$(( (N + CP - 1) / CP )); i=0; pids=""
while [ $i -lt $CP ]; do
  n=$per; rem=$((N - i*per)); [ $n -gt $rem ] && n=$rem
  [ $n -le 0 ] && break
  BREVIS_NO_SPMD=1 $BIN client $PORT $n $((i*per + 1)) $REQ $HOLD $CONC > $OUT/client$i.log 2>&1 & pids="$pids $!"
  i=$((i+1))
done
t=0; while :; do d=$(cat $OUT/client*.log 2>/dev/null | grep -c '^done'); [ "$d" -ge "$i" ] && break; sleep 0.2; t=$((t+1)); [ $t -gt 1500 ] && { echo TIMEOUT >> $OUT/snap.txt; break; }; done
snap served
sleep 2; snap idle0
wait $pids
t=0; while [ $t -lt 60 ]; do tail -1 $OUT/server.log | grep -q ' active=0 ' && break; sleep 0.5; t=$((t+1)); done
sleep 1; snap clients_gone
kill $SP; wait $SP 2>/dev/null
tail -1 $OUT/server.log >> $OUT/snap.txt; cat $OUT/client*.log | grep '^done\|^exit' >> $OUT/snap.txt
cat $OUT/snap.txt
