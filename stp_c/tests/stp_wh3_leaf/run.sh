#!/bin/sh
# Wirehair V3 leaf modules (wh3_prf, wh3_kernels, wh3_fr) against the Rust
# reference dump ref.txt, plus the kernels.rs unit tests.
#   pass 1: -O1 -g ASan+UBSan with the NEON table emulated (portable PMULL),
#   pass 2: -O2 native selection.
# Regenerating ref.txt from ../stp_rust: tests/rust_peers.sh dumps (it does:
# copy src/wirehair3/{prf,kernels,fr}.rs and kernels/ there, write
# /tmp/wh3ref/src/wirehair3.rs = "pub mod prf; pub mod kernels; pub mod fr;",
# cp gen_ref.rs /tmp/wh3ref/src/main.rs; rustc --edition 2021 -O -o ref main.rs;
# ./ref > ref.txt).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_wh3_leaf_test.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-cc}
WARN="-std=c11 -Wall -Wextra -Werror"
S="$root/core/stp"
SRC="$S/wh3_prf.c $S/wh3_kernels.c $S/wh3_kernels_neon.c $S/wh3_fr.c"
echo "== wh3 leaf: asan+ubsan, NEON emulated"
$CC $WARN -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -DWH3_KERNELS_NEON_EMULATE -I"$S" -o "$out/t_asan" "$here/test_wh3_leaf.c" $SRC
"$out/t_asan" "$here/ref.txt"
echo "== wh3 leaf: -O2"
$CC $WARN -O2 -I"$S" -o "$out/t_o2" "$here/test_wh3_leaf.c" $SRC
"$out/t_o2" "$here/ref.txt"
