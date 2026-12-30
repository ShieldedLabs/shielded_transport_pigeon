# Wirehair V3 oracle

Regenerates `tests/data/wirehair3/*` from the upstream C++ (catid/wirehair e771fd92, profile WHV3K002).

    git clone https://github.com/catid/wirehair /tmp/wh-new && git -C /tmp/wh-new checkout e771fd92
    sh build.sh /tmp/wh-new /tmp/whbuild/new          # core + scalar/SSSE3/AVX2 kernels, no cmake needed
    g++ -O2 -std=c++20 -I/tmp/wh-new/include gen.cpp /tmp/whbuild/new/libwh3.a -o gen -lpthread

Modes:

- `gen golden K S seed len` -> `tests/data/wirehair3/golden/kK_sS_seedSEED_lenLEN.txt`
- `gen ids K S seed len FILE extra` -> per-push result codes for `adversarial.txt` (ids files from
  `WH3_ADV_OUT=dir cargo test --release --lib adv_gen -- --ignored`; line = `K extra name` + this output)
- `gen pq K S len id...` -> `pq_vectors.txt` lines (seed 0)
- `gen boundary K...` -> upstream `golden_boundaries_s64` digests (must equal upstream's JSON)
- `gen seedcheck lo hi` -> encoder BadSeed scan at seed 0
