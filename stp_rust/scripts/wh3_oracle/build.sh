#!/bin/sh
# usage: build.sh <src-root> <outdir>
set -e
R=$1; O=$2; mkdir -p $O
CF="-std=c++20 -O3 -DNDEBUG -fno-exceptions -fno-rtti -fno-lto -I$R/include -I$R/codec/v3 -DWIREHAIR_BUILDING=1 -DWIREHAIR_STATIC=1"
CORE="-DWH3_COMPILED_SSSE3=1 -DWH3_COMPILED_AVX2=1"
pids=""
for f in $R/codec/v3/wh3_*.cpp $R/codec/v3/kernels/wh3_kernels_scalar.cpp; do
  g++ $CF $CORE -c $f -o $O/$(basename $f .cpp).o & pids="$pids $!"
done
g++ $CF -mssse3 -msse4.1 -mpclmul -c $R/codec/v3/kernels/wh3_kernels_ssse3.cpp -o $O/ssse3.o & pids="$pids $!"
g++ $CF -mavx2 -mpclmul -c $R/codec/v3/kernels/wh3_kernels_avx2.cpp -o $O/avx2.o & pids="$pids $!"
for p in $pids; do wait $p; done
rm -f $O/libwh3.a; ar rcs $O/libwh3.a $O/*.o
echo built $O/libwh3.a
