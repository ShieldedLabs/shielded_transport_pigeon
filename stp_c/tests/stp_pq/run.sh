#!/bin/sh
# pqIK3 host tests: the cryptography against the Rust/KAT vectors
# (tests/pq3), then C pqIK3 initiators against the C responder over
# loopback UDP (KeyFetch, handshake, cache, failures, many clients at once).
#   pass 1: -O1 -g ASan+UBSan, pass 2: -O2 (and 400 clients at once).
# CC=gcc where clang lacks the sanitizer runtimes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_pq_test.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include"
CRYPTO="$(ls "$root"/core/crypto/*.c)"
SRC="$(ls "$root"/core/stp/*.c) $root/core/net/i4t6.c $root/core/net/netwatch.c $CRYPTO $(ls "$root"/core/base/*.c) $root/core/platform/posix.c"
LIBS="-lm -pthread"
if [ -z "${SKIP_KAT:-}" ]; then
echo "== pq3 crypto: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/k_asan" "$root/tests/pq3/pq3_test.c" $CRYPTO
"$out/k_asan" "$root/tests/pq3"
echo "== pq3 crypto: -O2 (ML-KEM 10000-case accumulated)"
$CC $WARN -O2 $INC -o "$out/k_o2" "$root/tests/pq3/pq3_test.c" $CRYPTO
"$out/k_o2" "$root/tests/pq3" -long
"$out/k_o2" -timing
echo "== pq3 crypto: -O2, HQC with the reference multiply (no carry-less instruction)"
$CC $WARN -O2 -DCX_HQC_NO_CLMUL $INC -o "$out/k_ref" "$root/tests/pq3/pq3_test.c" $CRYPTO
"$out/k_ref" "$root/tests/pq3"
fi
echo "== stp_pq: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/t_asan" "$here/test_stp_pq.c" $SRC $LIBS
"$out/t_asan" 100 2>"$out/log" || { tail -20 "$out/log"; exit 1; }
echo "== stp_pq: -O2"
$CC $WARN -O2 $INC -o "$out/t_o2" "$here/test_stp_pq.c" $SRC $LIBS
"$out/t_o2" 2>"$out/log" || { tail -20 "$out/log"; exit 1; }
"$out/t_o2" many ${PQ_MANY:-400} 2>"$out/log" || { tail -20 "$out/log"; exit 1; }
