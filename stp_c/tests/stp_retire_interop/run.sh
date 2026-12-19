#!/bin/sh
# V7-4 interop: a real connection abandons a segmented message and the
# receiver's 120 s backstop must retire its root, as the Rust reference does
# (../../../stp_rust, stp.rs receiver root backstop).
#
# A Rust sender (rust_hold.patch on this repo's stp_rust, example retire_peer)
# sends message A of 3 MiB (two segmented units: 2 MiB + 1 MiB). For
# STP_TEST_HOLD_S=130 s from the first frame of unit 2 every datagram carrying
# it is corrupted on the wire (receiver drops it as unauthenticated; the
# sender keeps repairing). Unit 1 completes at once, so the root holds 2 MiB
# and then sees nothing for 130 s. After the hold the rest arrives.
#   receiver with the backstop on roots: root reset/retired at 120 s idle,
#     A is never delivered (RESULT A_delivered=false);
#   receiver keeping roots: A delivered at ~131 s (A_delivered=true).
# At 150 s message B (1000 B) checks the connection still works.
#
# usage: run.sh rust PORT          Rust receiver (reference)
#        run.sh brevis SINK PORT   Brevis receiver (a Brevis stp_sink binary)
#        run.sh c PORT             C core receiver (initiator; Rust serves)
# with no arguments: run.sh c 60800.
# env: RUST_TREE (../../../stp_rust), HOLD (130), WAIT (150), BIG (3145728).
# Takes ~3 minutes.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
CORE=$HERE/../..
RUST=${RUST_TREE:-$CORE/../stp_rust}
[ $# -eq 0 ] && set -- c 60800
MODE=$1; shift
WORK=${WORK:-/tmp/stp_c_retire_interop}
mkdir -p $WORK
if [ ! -x $WORK/rust/target/release/examples/retire_peer ]; then
    rm -rf $WORK/rust; mkdir -p $WORK/rust; (cd "$RUST" && tar --exclude=./target -cf - .) | tar -xf - -C $WORK/rust
    (cd $WORK/rust && git apply "$HERE/rust_hold.patch" && cargo build --release --example retire_peer >/dev/null 2>&1)
fi
PEER=$WORK/rust/target/release/examples/retire_peer
HOLD=${HOLD:-130}; WAIT=${WAIT:-150}; BIG=${BIG:-3145728}
OUT=$WORK/$MODE; rm -f $OUT.recv $OUT.send
addr() { for i in $(seq 100); do grep -q '^address' $1 && break; sleep 0.2; done; sed -n 's/^address \(.*\)$/\1/p' $1 | head -1; }
case $MODE in
rust|brevis)
    if [ $MODE = rust ]; then PORT=$1; timeout $((WAIT + 60)) $PEER sink $PORT > $OUT.recv 2>&1 &
    else PORT=$2; timeout $((WAIT + 60)) "$1" ::1 $PORT 1 reply > $OUT.recv 2>&1 & fi
    RP=$!
    A=$(addr $OUT.recv); A=${A#cursus:}; A=${A%/}
    case "$A" in ::1:*) A="[::1]${A#::1}";; esac
    STP_TEST_HOLD_S=$HOLD timeout $((WAIT + 40)) $PEER abandon "$A" $BIG $WAIT > $OUT.send 2>&1 || true
    kill $RP 2>/dev/null || true;;
c)
    PORT=$1
    (cd $CORE && ./build_stp.sh linux >/dev/null)
    ${CC:-cc} -std=c11 -O2 -I$CORE/core/include "$HERE/cpeer.c" $CORE/core/addr/addr.c $CORE/build/stp-linux/libcx_stp.a -lm -pthread -o $WORK/cpeer
    STP_TEST_HOLD_S=$HOLD timeout $((WAIT + 60)) $PEER serve $PORT $BIG $WAIT > $OUT.send 2>&1 &
    SP=$!
    A=$(addr $OUT.send | sed "s/^cursus:\[::1\]/cursus:::1/")
    timeout $((WAIT + 60)) $WORK/cpeer "$A" $((WAIT + 22)) > $OUT.recv 2>&1 &
    CP=$!
    wait $SP || true; kill $CP 2>/dev/null || true;;
*) echo "usage: see header"; exit 2;;
esac
grep -E '^(sent|reply|RESULT)' $OUT.send
grep -E '^msg' $OUT.recv || true
