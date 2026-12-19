#!/bin/sh
# IP ECN on STP sockets (test_stp_ecn.c): ECT(0)/CE out, ECN bits in, over
# loopback v4 and v6. Pass 1 -O1 -g ASan+UBSan, pass 2 -O2.
# CC=gcc where clang lacks the sanitizer runtimes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_ecn_test.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include -I$root/core/stp"
SRC="$(ls "$root"/core/base/*.c) $(ls "$root"/core/crypto/*.c) $root/core/platform/posix.c $(ls "$root"/core/stp/*.c) $root/core/net/j4t6.c $root/core/net/netwatch.c"
echo "== stp_ecn: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/t_asan" "$here/test_stp_ecn.c" $SRC -lm -pthread
"$out/t_asan"
echo "== stp_ecn: -O2"
$CC $WARN -O2 $INC -o "$out/t_o2" "$here/test_stp_ecn.c" $SRC -lm -pthread
"$out/t_o2"
