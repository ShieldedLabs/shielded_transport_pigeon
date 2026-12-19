#!/bin/sh
# PQ planner parity: Rust's pq_reserve / ln_det / pq_curve / pq_blend / pq_resolve (extracted
# verbatim from ../stp_rust/src/fec.rs at run time) against transport_stp/fec/target.lbc.
# Usage: pq_plan_vectors.sh OUTDIR   (builds the Brevis half with --ai through build.sh)
set -eu
here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd); fec="$root/../stp_rust/src/fec.rs"
out=${1:-/tmp/pq_plan_vectors}; mkdir -p "$out"
ext() { n=$(grep -n "$1" "$fec" | head -1 | cut -d: -f1); awk -v s="$n" 'NR>=s{print; if(NR>s && $0 ~ /^    }$/) exit}' "$fec"; }
{
  echo '#![allow(dead_code)]'
  echo '#[derive(Clone, Copy, Debug, Default, PartialEq)] pub struct Plan { pub k: u32, pub proactive: u32, pub lower: u32, pub upper: u32, pub upper_probability: f64, pub mix_threshold: u64, pub mix_draw: u64 }'
  grep -E '^    pub\(crate\) const (PQ_FREE_BYTES_P|PQ_BLEND_K):' "$fec"
  for f in '^    fn delivery(' '^    fn tail_delivery(' '^    fn reserve_upper(' '^    pub(crate) fn pq_curve(' '^    pub(crate) fn pq_blend(' \
           '^    fn plan_mean(' '^    pub(crate) fn pq_resolve(' '^    fn ln_det(' '^    fn pq_reserve('; do ext "$f"; done
  cat "$here/pq_plan_vectors_main.rs"
} > "$out/gen.rs"
rustc -O --edition 2021 "$out/gen.rs" -o "$out/gen"
"$out/gen" > "$out/rust.txt"
"$root/build.sh" transport_stp/bench/pq_plan_vectors.lbc "$out/brevis" >/dev/null
"$out/brevis" > "$out/brevis.txt"
if cmp -s "$out/rust.txt" "$out/brevis.txt"; then echo "PASS pq_plan_vectors $(wc -l < "$out/rust.txt") vectors"; else diff "$out/rust.txt" "$out/brevis.txt" | head -20; echo "FAIL pq_plan_vectors"; exit 1; fi
