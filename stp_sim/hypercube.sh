#!/bin/sh
# hypercube.sh: run one stp_sim workload at the 16 corners of the rate x delay x jitter x queue
# hypercube and print a table. Each axis is "LOW HIGH" in stp_sim's units (delay is one way):
#
#   RATE='20M 150M' DELAY='5ms 40ms' JITTER='0ms 10ms' QUEUE='5ms 100ms' \
#   LINK_EXTRA='order=fifo' TAG=a1 stp_sim/hypercube.sh STP_SIM_ARGS...
#
# STP_SIM_ARGS are the workload (--a/--b/--tcp/...), the same at every corner. The table shows
# the result and time of the foreground command TAG (default a1), stp_sim's verdict, and per
# direction the mean throughput and tail drops. Logs: $LOGDIR (default /tmp/stp_hypercube).
set -u
here=$(cd "$(dirname "$0")" && pwd)
SIM=${SIM:-$here/stp_sim}
RATE=${RATE:-20M 150M}
DELAY=${DELAY:-5ms 40ms}
JITTER=${JITTER:-0ms 10ms}
QUEUE=${QUEUE:-5ms 100ms}
LINK_EXTRA=${LINK_EXTRA:-}
TAG=${TAG:-a1}
LOGDIR=${LOGDIR:-/tmp/stp_hypercube}
mkdir -p "$LOGDIR"
printf '%-6s %-6s %-6s %-6s  %-8s %10s  %-6s %12s %12s\n' rate delay jitter queue "$TAG" seconds verdict a2b b2a
n=0
for r in $RATE; do for d in $DELAY; do for j in $JITTER; do for q in $QUEUE; do
	n=$((n + 1))
	log=$LOGDIR/corner$n.log
	"$SIM" --link "rate=$r delay=$d jitter=$j queue=$q $LINK_EXTRA" "$@" >"$log" 2>&1
	res=$(grep '^RESULT' "$log" | tail -1)
	cmd=$(printf '%s\n' "$res" | tr ' ' '\n' | grep "^$TAG=" | cut -d= -f2)
	code=${cmd%%/*}; secs=${cmd#*/}
	verdict=$(printf '%s\n' "$res" | awk '{print $NF}')
	a2b=$(printf '%s\n' "$res" | tr ' ' '\n' | grep '^a->b=' | cut -d= -f2)
	b2a=$(printf '%s\n' "$res" | tr ' ' '\n' | grep '^b->a=' | cut -d= -f2)
	printf '%-6s %-6s %-6s %-6s  %-8s %10s  %-6s %12s %12s\n' "$r" "$d" "$j" "$q" "exit=${code:-?}" "${secs:-?}" "${verdict:-ERROR}" "${a2b:-?}" "${b2a:-?}"
done; done; done; done
echo "logs: $LOGDIR/corner1..$n.log"
