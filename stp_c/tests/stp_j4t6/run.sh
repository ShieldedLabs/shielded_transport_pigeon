#!/bin/sh
# J4T6 relay client unit tests (cx_j4t6.h, relay.c policy), fake relays on
# loopback UDP; live tests: live.sh.
#   pass 1: -O1 -g ASan+UBSan, pass 2: -O2.
# CC=gcc where clang lacks the sanitizer runtimes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_j4t6_test.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include"
SRC="$(ls "$root"/core/stp/*.c) $root/core/net/j4t6.c $root/core/net/netwatch.c $(ls "$root"/core/crypto/*.c) $(ls "$root"/core/base/*.c) $root/core/platform/posix.c"
LIBS="-lm -pthread"
echo "== stp_j4t6: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/t_asan" "$here/test_j4t6.c" $SRC $LIBS
"$out/t_asan" 2>"$out/log" || { tail -20 "$out/log"; exit 1; }
echo "== stp_j4t6: -O2"
$CC $WARN -O2 $INC -o "$out/t_o2" "$here/test_j4t6.c" $SRC $LIBS
"$out/t_o2" 2>"$out/log" || { tail -20 "$out/log"; exit 1; }
