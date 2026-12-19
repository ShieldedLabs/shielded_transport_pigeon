#!/bin/sh
# pqIK3 FEC wire rules (core/stp/pqfec.c: S codes, unit extents, piece
# trains and the receiver's piece assembler; the wh3.h codec), mirroring Rust
# b0547a2 fec_pq.rs tests. Pass 1 -O1 -g ASan+UBSan, pass 2 -O2.
# CC=gcc where clang lacks the sanitizer runtimes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_pq_frames.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include -I$root/core/stp"
SRC="$(ls "$root"/core/stp/*.c) $root/core/net/i4t6.c $root/core/net/netwatch.c $(ls "$root"/core/crypto/*.c) $(ls "$root"/core/base/*.c) $root/core/platform/posix.c"
LIBS="-lm -pthread"
echo "== stp_pq_frames: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/t_asan" "$here/test_pq_frames.c" $SRC $LIBS
"$out/t_asan"
echo "== stp_pq_frames: -O2"
$CC $WARN -O2 $INC -o "$out/t_o2" "$here/test_pq_frames.c" $SRC $LIBS
"$out/t_o2"
