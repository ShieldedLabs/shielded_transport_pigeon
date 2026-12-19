#!/bin/sh
# Builds the Rust side of the C <-> Rust checks from this repository's Rust
# reference (../stp_rust) in a scratch copy, so the reference tree stays clean:
#   examples/pq_peer         tests/stp_pq/rust_pq_peer.rs      (interop.sh RUST_PEER)
#   examples/rserver_echo    tests/stp_server/rust/rserver_echo.rs
#   examples/cserver_client  tests/stp_server/rust/cserver_client.rs
#   examples/wh3_oracle      tests/stp_wh3/gen_oracle.rs       (-> stp_wh3/oracle_ref.txt)
#   wh3_leaf_ref             tests/stp_wh3_leaf/gen_ref.rs     (-> stp_wh3_leaf/ref.txt)
#   pq_dump test             tests/stp_pq_plan/rust_pq_dump.rs (-> stp_pq_plan/pq_rust.sha256)
#   adv_gen test             $RUST_WORK/wh3_adv (stp_wh3 adversarial id lists)
# usage: rust_peers.sh [build|dumps]   (default build)
#   build  builds the examples into $RUST_WORK/target/release/examples
#   dumps  also regenerates the three reference dumps in place (then
#          `git diff` shows whether Rust changed)
# env: RUST_TREE (../../stp_rust), RUST_WORK (/tmp/stp_c_rust), cargo on PATH.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
RUST_TREE=${RUST_TREE:-$here/../../stp_rust}
W=${RUST_WORK:-/tmp/stp_c_rust}
mode=${1:-build}
mkdir -p "$W"
# refresh the scratch copy (keep target/ for incremental builds)
find "$W" -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +
(cd "$RUST_TREE" && tar --exclude=./target -cf - .) | tar -xf - -C "$W"
cp "$here/stp_pq/rust_pq_peer.rs" "$W/examples/pq_peer.rs"
cp "$here/stp_server/rust/rserver_echo.rs" "$W/examples/rserver_echo.rs"
cp "$here/stp_server/rust/cserver_client.rs" "$W/examples/cserver_client.rs"
cp "$here/stp_wh3/gen_oracle.rs" "$W/examples/wh3_oracle.rs"
cd "$W"
sed -i "s/^mod wirehair;/pub mod wirehair;/" src/lib.rs   # the oracle drives EncodeBudget directly
cargo build --release --example pq_peer --example rserver_echo --example cserver_client --example wh3_oracle
echo "built: $W/target/release/examples/{pq_peer,rserver_echo,cserver_client,wh3_oracle}"
# Wirehair V3 adversarial scenario id lists for stp_wh3/test_upstream.c (adv.rs adv_gen)
rm -rf "$W/wh3_adv"
WH3_ADV_OUT="$W/wh3_adv" cargo test --release --lib wirehair3::adv::adv_gen -- --ignored --exact
echo "wrote $W/wh3_adv ($(ls "$W/wh3_adv" | wc -l) id lists)"
[ "$mode" = dumps ] || exit 0

# Wirehair V3 oracle
"$W/target/release/examples/wh3_oracle" > "$here/stp_wh3/oracle_ref.txt"
echo "regenerated stp_wh3/oracle_ref.txt ($(wc -l < "$here/stp_wh3/oracle_ref.txt") lines)"

# Wirehair V3 leaf reference: gen_ref.rs as the crate root over src/wirehair3
L="$W/leafref"
rm -rf "$L"; mkdir -p "$L/wirehair3"
cp -r "$W/src/wirehair3/prf.rs" "$W/src/wirehair3/kernels.rs" "$W/src/wirehair3/fr.rs" "$W/src/wirehair3/kernels" "$L/wirehair3/"
echo "pub mod prf; pub mod kernels; pub mod fr;" > "$L/wirehair3.rs"
cp "$here/stp_wh3_leaf/gen_ref.rs" "$L/main.rs"
(cd "$L" && rustc --edition 2021 -O -o ref main.rs)
"$L/ref" > "$here/stp_wh3_leaf/ref.txt"
echo "regenerated stp_wh3_leaf/ref.txt ($(wc -l < "$here/stp_wh3_leaf/ref.txt") lines)"

# PQ planning grid: the dump module goes last inside mod target_validation in src/fec.rs
python3 - "$W/src/fec.rs" "$here/stp_pq_plan/rust_pq_dump.rs" <<'EOF'
import sys
fec, dump = sys.argv[1], sys.argv[2]
s = open(fec).read()
d = ''.join(l for l in open(dump).read().splitlines(True) if not l.startswith('//'))
i = s.index('pub mod target_validation {')
depth = 0
j = s.index('{', i)
for k in range(j, len(s)):
    if s[k] == '{': depth += 1
    elif s[k] == '}':
        depth -= 1
        if depth == 0: break
open(fec, 'w').write(s[:k] + d + s[k:])
EOF
cargo test --release --lib pq_dump -- --nocapture --test-threads=1 > "$W/pq_dump.log" 2>&1 || { tail -20 "$W/pq_dump.log"; exit 1; }
[ -s /tmp/pq_rust.txt ] || { echo "pq_dump did not write /tmp/pq_rust.txt"; exit 1; }
sha256sum /tmp/pq_rust.txt | cut -d' ' -f1 > "$here/stp_pq_plan/pq_rust.sha256"
echo "regenerated stp_pq_plan/pq_rust.sha256 ($(wc -l < /tmp/pq_rust.txt) lines)"
