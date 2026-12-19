#!/bin/sh
# pqIK3 startup geometry hold (test_stp_pq_geometry.c; Rust tests/pq_geometry.rs)
# over loopback UDP through a delaying relay: pass 1 -O1 -g ASan+UBSan, pass 2 -O2.
# CC=gcc where clang lacks the sanitizer runtimes. STP_TEST_PORT = first port
# (six ports from it).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_pq_geometry_test.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include -I$root/core/stp"
SRC="$(ls "$root"/core/stp/*.c) $root/core/net/i4t6.c $root/core/net/netwatch.c $(ls "$root"/core/crypto/*.c) $(ls "$root"/core/base/*.c) $root/core/platform/posix.c"
LIBS="-lm -pthread"
echo "== stp_pq_geometry: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/t_asan" "$here/test_stp_pq_geometry.c" $SRC $LIBS
"$out/t_asan" 2>"$out/log" || { tail -5 "$out/log"; exit 1; }
echo "== stp_pq_geometry: -O2"
$CC $WARN -O2 $INC -o "$out/t_o2" "$here/test_stp_pq_geometry.c" $SRC $LIBS
"$out/t_o2" 2>"$out/log" || { tail -5 "$out/log"; exit 1; }
