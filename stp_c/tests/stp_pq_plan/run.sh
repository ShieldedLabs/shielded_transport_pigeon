#!/bin/sh
# Rust b0547a2 (cap 15%: dd47e6c) PQ repair planning (fec.rs plan_pq_tests, smallrisk_tests,
# fec_pq symbol_loss; stp.rs pq slices) ported to C fec_plan.c: pass 1
# -O1 -g ASan+UBSan, pass 2 -O2 with the K <= 60000 timing, then the
# C-vs-Rust grid: pq_dump's 60937 lines (float bit patterns) must hash to
# the output of the Rust pq_dump test (rust_pq_dump.rs), pq_rust.sha256.
# If /tmp/pq_rust.txt exists (regenerated from Rust), a diff is shown.
# CC=gcc where clang lacks the sanitizer runtimes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_pq_plan_test.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include -I$root/core/stp"
SRC="$root/core/stp/fec_plan.c $root/core/stp/cc_curve.c"
LIBS="-lm"
echo "== stp_pq_plan: asan+ubsan"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all $INC -o "$out/t_asan" "$here/stp_pq_plan_test.c" $SRC $LIBS
"$out/t_asan"
echo "== stp_pq_plan: -O2 (+ timing)"
$CC $WARN -O2 $INC -o "$out/t_o2" "$here/stp_pq_plan_test.c" $SRC $LIBS
"$out/t_o2" bench
echo "== stp_pq_plan: C vs Rust grid"
for opt in "-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all" "-O2"; do
    $CC $WARN $opt $INC -o "$out/dump" "$here/pq_dump.c" $SRC $LIBS
    "$out/dump" > "$out/pq_c.txt"
    if [ -f /tmp/pq_rust.txt ] && ! cmp -s /tmp/pq_rust.txt "$out/pq_c.txt"; then
        diff /tmp/pq_rust.txt "$out/pq_c.txt" | head -20
    fi
    got=$(sha256sum "$out/pq_c.txt" | cut -d' ' -f1)
    want=$(cat "$here/pq_rust.sha256")
    if [ "$got" != "$want" ]; then
        echo "FAIL grid ($opt): $got != Rust $want"
        exit 1
    fi
    echo "grid ($opt): $(wc -l < "$out/pq_c.txt") lines bit-identical to Rust"
done
