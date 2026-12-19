#!/bin/sh
# churn.sh PEERS N ROUNDS PAGE CLIENT_PROCS BIN [OUTROOT] [KICK_MS]: one server; ROUNDS times N peers
# connect and fetch one PAGE; the server disconnects each peer KICK_MS (60000) after its page is
# delivered, so the population builds up, then leaves. VmRSS when loaded and once active=0.
PEERS=$1 N=$2 R=$3 PAGE=$4 CP=$5 BIN=$6 ROOT=${7:-/tmp/stpload-runs} KICK=${8:-60000}
PORT=$((20000 + $$ % 20000)); OUT=$ROOT/churn_p${PEERS}_n${N}_r${R}_$(basename $BIN); rm -rf $OUT; mkdir -p $OUT
BREVIS_NO_SPMD=1 $BIN server $PORT $PEERS $PAGE 0 $KICK > $OUT/server.log 2>&1 & SP=$!
sleep 1
snap() { r=$(awk '/VmRSS/{print $2}' /proc/$SP/status); h=$(awk '/VmHWM/{print $2}' /proc/$SP/status); echo "$1 rss_kb=$r hwm_kb=$h" >> $OUT/snap.txt; }
snap init; k=0
while [ $k -lt $R ]; do
  per=$(( (N + CP - 1) / CP )); i=0; pids=""
  while [ $i -lt $CP ]; do
    BREVIS_NO_SPMD=1 $BIN client $PORT $per $((k*1000 + i*per + 1)) 1 1 64 > $OUT/client$k.$i.log 2>&1 & pids="$pids $!"; i=$((i+1))
  done
  wait $pids
  snap "round$k.loaded"; tail -1 $OUT/server.log >> $OUT/snap.txt
  t=0; while [ $t -lt 400 ]; do tail -1 $OUT/server.log | grep -q ' active=0 ' && break; sleep 0.5; t=$((t+1)); done
  sleep 1; snap "round$k.gone"; k=$((k+1))
done
kill $SP; wait $SP 2>/dev/null
tail -1 $OUT/server.log >> $OUT/snap.txt; cat $OUT/client*.log | grep '^exit' | sort | uniq -c >> $OUT/snap.txt
cat $OUT/snap.txt
