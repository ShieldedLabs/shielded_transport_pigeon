#!/bin/sh
# interop.sh SRV CLI SIZES [LOSS] [SEED] [DELAY_MS]: one echo run between two peers with
# the stp_echo_peer command line (stp_eight/build/stp_echo_peer, the Rust
# stp_eight/build/rust_peer/release/stp_eight_rust_peer). Direct on loopback, or with
# LOSS through tests/lossy_relay.py (seeded loss of non-handshake datagrams).
# Env: STP_PQ=1 pqIK3, PORTBASE (default 43000 + pid-derived, stays in 43000-43999),
# TMO seconds (330), DRAIN server linger ms (5000), VERBOSE=1 prints the logs,
# RELAY_LOG=FILE logs every relayed datagram, RELAY_ARGS adds lossy_relay.py options
# (--delay, --stall, --drop-size, --rate/--queue); LOSS 0 runs the relay without random loss.
# Prints one "RESULT PASS|FAIL ..." line; exit status is the client's.
S=$1; C=$2; SZ=$3; LOSS=${4:-}; SEED=${5:-7}; DELAY=${6:-0}
N=$(echo $SZ | tr , '\n' | wc -l)
P=${PORTBASE:-$((43000 + $$ % 120 * 8))}
R=$(dirname "$0")/lossy_relay.py; T=$(mktemp -d)
if [ -z "$LOSS" ]; then
  timeout ${TMO:-330} $S s $P $((P+1)) $N ${DRAIN:-5000} > $T/s 2>&1 & SP=$!
  sleep 0.4; timeout ${TMO:-330} $C c $((P+1)) $P $SZ $DELAY > $T/c 2>&1; RC=$?
else
  # client P+1 -> relay front P+2; relay back P+3 -> server P
  python3 $R $((P+2)) $((P+1)) $((P+3)) $P --loss $LOSS --seed $SEED --seconds $(( ${TMO:-330} + 10 )) ${RELAY_LOG:+--log $RELAY_LOG} ${RELAY_ARGS:-} > $T/r 2>&1 & RP=$!
  timeout ${TMO:-330} $S s $P $((P+3)) $N ${DRAIN:-5000} > $T/s 2>&1 & SP=$!
  sleep 0.5; timeout ${TMO:-330} $C c $((P+1)) $((P+2)) $SZ $DELAY > $T/c 2>&1; RC=$?
fi
wait $SP; SRC=$?; [ -n "${RP:-}" ] && { kill $RP 2>/dev/null; wait $RP; }
V=FAIL; [ $RC = 0 ] && V=PASS
echo "RESULT $V srv=$(basename $S) cli=$(basename $C) pq=${STP_PQ:-0} sz=$SZ loss=${LOSS:-0} seed=$SEED crc=$RC src=$SRC | $(grep -E 'FAIL|PASS|round trip' $T/c | sed 's/ok message \([0-9]*\) bytes \([0-9]*\) round trip \([0-9]*\) ms/\2:\3ms/' | tr '\n' ' ') | srv: $(grep -E 'FAIL|PASS' $T/s | tr '\n' ' ')$(grep RELAY $T/r 2>/dev/null | sed 's/^/| /')"
[ -n "$VERBOSE" ] && cat $T/c $T/s
rm -rf $T; exit $RC
