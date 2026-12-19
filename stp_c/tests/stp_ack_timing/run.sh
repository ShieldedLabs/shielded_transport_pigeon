#!/bin/sh
# ACK deadlines (test_stp_ack_timing.c): early ACKs on CE and sequence gaps,
# the ACK delay before the first RTT sample (Rust wire.rs receive_with_rtt).
# Pass 1 -O1 -g ASan+UBSan, pass 2 -O2. CC=gcc where clang lacks sanitizers.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_ack_timing_test.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include -I$root/core/stp"
SRC="$(ls "$root"/core/stp/*.c) $root/core/net/j4t6.c $root/core/net/netwatch.c $(ls "$root"/core/crypto/*.c) $(ls "$root"/core/base/*.c) $root/core/platform/posix.c"
LIBS="-lm -pthread -Wl,--wrap=stp_seal_send"
echo "== stp_ack_timing: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/t_asan" "$here/test_stp_ack_timing.c" $SRC $LIBS
"$out/t_asan"
echo "== stp_ack_timing: -O2"
$CC $WARN -O2 $INC -o "$out/t_o2" "$here/test_stp_ack_timing.c" $SRC $LIBS
"$out/t_o2"
