#!/bin/sh
# Builds the standalone test programs in tools/ and tests/pq3 against the
# host library (./build_stp.sh first) into build/tools/.
#   ./build_stp.sh && tools/build_tools.sh
# stp_rescue_fairness_test is white box (it includes send.c) and is built
# from the sources instead, with sanitizers.
set -eu
cd "$(dirname "$0")/.."
CC=${CC:-cc}
LIB=build/stp-linux/libcx_stp.a
[ -f "$LIB" ] || { echo "build_tools: $LIB missing; run ./build_stp.sh" >&2; exit 1; }
OUT=build/tools
mkdir -p "$OUT"
FLAGS="-std=c11 -O2 -D_GNU_SOURCE -Icore/include -Icore/stp -Icore/crypto"
for f in tools/stp_test/*.c tools/stp_identity_test.c tools/stp_retire_room_test.c tests/pq3/pq3_test.c; do
    n=$(basename "$f" .c)
    $CC $FLAGS "$f" "$LIB" -lm -pthread -o "$OUT/$n"
    echo "built $OUT/$n"
done
S="$(ls core/stp/*.c | grep -v /send.c) core/net/i4t6.c core/net/netwatch.c $(ls core/crypto/*.c core/base/*.c) core/platform/posix.c"
$CC -std=c11 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
    -Icore/include -Icore/stp tools/stp_rescue_fairness_test.c $S -lm -pthread \
    -o "$OUT/stp_rescue_fairness_test"
echo "built $OUT/stp_rescue_fairness_test"
