#!/bin/sh
# Wirehair V3 C port (core/stp/wh3*.c), profile WHV3K001: the upstream
# golden vectors of ../stp_rust/tests/data/wirehair3/golden and round trips
# (test_vectors.c); the upstream boundaries, byte-exact packets, decode and
# bad-seed witnesses, pq_vectors.txt and adversarial.txt (test_upstream.c;
# adversarial needs the Rust adv_gen id lists, which rust_peers.sh writes to
# $RUST_WORK/wh3_adv, else WH3_ADV_IDS=dir; skipped without them); then the
# Rust oracle diff (oracle.c against oracle_ref.txt, made by gen_oracle.rs via
# rust_peers.sh dumps): repair hashes, decodes with loss, deferred in-place
# decodes and step counts.
# Pass 1 -O1 -g ASan+UBSan (vectors, oracle up to K = 2048), pass 2 -O2 (all).
# BENCH=1 also runs bench.c (wh3.h encode/decode times at S = 1216).
# CC=gcc where clang lacks the sanitizer runtimes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_wh3.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-clang}
WARN="-std=c11 -Wall -Wextra -Werror"
INC="-I$root/core/include -I$root/core/stp"
SRC="$(ls "$root"/core/stp/*.c) $root/core/net/j4t6.c $root/core/net/netwatch.c $(ls "$root"/core/crypto/*.c) $(ls "$root"/core/base/*.c) $root/core/platform/posix.c"
LIBS="-lm -pthread"
DATA=${WH3_DATA:-$root/../stp_rust/tests/data/wirehair3}
ADV=${WH3_ADV_IDS:-${RUST_WORK:-/tmp/stp_c_rust}/wh3_adv}
[ -d "$ADV" ] || { echo "stp_wh3: no adversarial id lists at $ADV (rust_peers.sh build); adversarial skipped"; ADV=; }
SAN="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all"
echo "== stp_wh3: asan+ubsan"
$CC $WARN $SAN $INC -o "$out/v_asan" "$here/test_vectors.c" $SRC $LIBS
"$out/v_asan" "$DATA/golden"
$CC $WARN $SAN $INC -o "$out/u_asan" "$here/test_upstream.c" $SRC $LIBS
"$out/u_asan" "$DATA" $ADV
$CC $WARN $SAN $INC -o "$out/o_asan" "$here/oracle.c" $SRC $LIBS
"$out/o_asan" 2048 > "$out/o_asan.txt"
n=$(wc -l < "$out/o_asan.txt")
head -n "$n" "$here/oracle_ref.txt" | diff - "$out/o_asan.txt" > /dev/null || { echo "stp_wh3: oracle (asan, K <= 2048) differs from Rust"; exit 1; }
echo "stp_wh3: oracle K <= 2048 == Rust ($n lines)"
echo "== stp_wh3: -O2"
$CC $WARN -O2 $INC -o "$out/v_o2" "$here/test_vectors.c" $SRC $LIBS
"$out/v_o2" "$DATA/golden"
$CC $WARN -O2 $INC -o "$out/u_o2" "$here/test_upstream.c" $SRC $LIBS
"$out/u_o2" "$DATA" $ADV
$CC $WARN -O2 $INC -o "$out/o_o2" "$here/oracle.c" $SRC $LIBS
"$out/o_o2" > "$out/o_o2.txt"
diff "$here/oracle_ref.txt" "$out/o_o2.txt" > /dev/null || { echo "stp_wh3: oracle differs from Rust"; exit 1; }
echo "stp_wh3: oracle == Rust ($(wc -l < "$out/o_o2.txt") lines)"
if [ -n "${BENCH:-}" ]; then
	$CC $WARN -O2 $INC -o "$out/bench" "$here/bench.c" $SRC $LIBS
	"$out/bench"
fi
echo "stp_wh3: all passed"
