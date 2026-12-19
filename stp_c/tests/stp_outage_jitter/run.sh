#!/bin/sh
# Outage probe jitter (Rust a3d8208), white box over live.c:
# pass 1 -O1 -g ASan+UBSan, pass 2 -O2. CC=gcc where clang
# lacks the sanitizer runtimes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_outage_jitter_test.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include -I$root/core/stp"
SRC="$(ls "$root"/core/stp/*.c | grep -v /live.c) $root/core/net/i4t6.c $root/core/net/netwatch.c $(ls "$root"/core/crypto/*.c "$root"/core/base/*.c) $root/core/platform/posix.c"
LIBS="-lm -pthread"
echo "== stp_outage_jitter: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/t_asan" "$here/test_outage_jitter.c" $SRC $LIBS
"$out/t_asan"
echo "== stp_outage_jitter: -O2"
$CC $WARN -O2 $INC -o "$out/t_o2" "$here/test_outage_jitter.c" $SRC $LIBS
"$out/t_o2"
