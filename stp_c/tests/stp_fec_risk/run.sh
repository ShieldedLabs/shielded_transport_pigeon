#!/bin/sh
# Rust ik-risk fec.rs risk_ratchet_tests + smallrisk_tests ported to the C
# design-loss risk model (fec_plan.c): pass 1 -O1 -g ASan+UBSan, pass 2 -O2.
# CC=gcc where clang lacks the sanitizer runtimes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_fec_risk_test.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include -I$root/core/stp"
SRC="$root/core/stp/fec_plan.c $root/core/stp/cc_curve.c"
LIBS="-lm"
echo "== stp_fec_risk: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/t_asan" "$here/test_stp_fec_risk.c" $SRC $LIBS
"$out/t_asan"
echo "== stp_fec_risk: -O2"
$CC $WARN -O2 $INC -o "$out/t_o2" "$here/test_stp_fec_risk.c" $SRC $LIBS
"$out/t_o2"
