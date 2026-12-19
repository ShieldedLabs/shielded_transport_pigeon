#!/bin/sh
# Responder endpoint (cx_stp_server.h) host tests over loopback UDP:
#   pass 1: -O1 -g ASan+UBSan, pass 2: -O2; then 400 idle peers' server CPU.
# CC=gcc where clang lacks the sanitizer runtimes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_server_test.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include"
SRC="$(ls "$root"/core/stp/*.c) $root/core/net/j4t6.c $root/core/net/netwatch.c $(ls "$root"/core/crypto/*.c) $(ls "$root"/core/base/*.c) $root/core/platform/posix.c"
LIBS="-lm -pthread"
echo "== stp_server: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/t_asan" "$here/test_stp_server.c" $SRC $LIBS
"$out/t_asan" 2>"$out/log" || { tail -5 "$out/log"; exit 1; }
echo "== stp_server: -O2"
$CC $WARN -O2 $INC -o "$out/t_o2" "$here/test_stp_server.c" $SRC $LIBS
"$out/t_o2" 2>"$out/log" || { tail -5 "$out/log"; exit 1; }
"$out/t_o2" idle 400 ${IDLE_SECONDS:-10} 2>/dev/null
