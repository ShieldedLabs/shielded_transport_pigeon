#!/bin/sh
# interop_matrix.sh [SIZES] [LOSSES]: Eight<->Rust echo interop, both directions,
# Noise IK then pqIK3, direct and through the lossy relay. One RESULT line per run.
# Defaults: SIZES 100,10000,1000000,34000000; LOSSES "none 0" (no random loss: PROTOCOL.md).
D=$(cd "$(dirname "$0")/.." && pwd)
E=$D/build/stp_echo_peer; R=$D/build/rust_peer/release/stp_eight_rust_peer
SZ=${1:-100,10000,1000000,34000000}; LOSSES=${2:-none 0}
fail=0; i=0
for pq in 0 1; do for loss in $LOSSES; do for pair in "$R $E" "$E $R"; do
  l=$loss; [ "$l" = none ] && l=
  STP_PQ=$pq PORTBASE=${PORTBASE:-$((43000 + i * 8))} sh "$D/tests/interop.sh" $pair $SZ $l || fail=1
  i=$((i + 1))
done; done; done
exit $fail
