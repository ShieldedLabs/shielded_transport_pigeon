#!/bin/sh
# Startup retention (Rust stp.rs startup_retention_* unit tests), white box
# over send.c: pass 1 -O1 -g ASan+UBSan, pass 2 -O2. CC=gcc where clang
# lacks the sanitizer runtimes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_startup_retain_test.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include -I$root/core/stp"
SRC="$(ls "$root"/core/stp/*.c | grep -v /send.c) $root/core/net/j4t6.c $root/core/net/netwatch.c $(ls "$root"/core/crypto/*.c "$root"/core/base/*.c) $root/core/platform/posix.c"
LIBS="-lm -pthread"
echo "== stp_startup_retain: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/t_asan" "$here/test_startup_retain.c" $SRC $LIBS
"$out/t_asan"
echo "== stp_startup_retain: -O2"
$CC $WARN -O2 $INC -o "$out/t_o2" "$here/test_startup_retain.c" $SRC $LIBS
"$out/t_o2"
