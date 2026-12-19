#!/bin/sh
# build.sh [NAME...]: build the tests and peers into stp_eight/build/ (all by default).
# EIGHT: the Eight compiler (8.exe), run with sh. Exit status 1 if any build fails.
E8=${EIGHT:?set EIGHT to the Eight compiler, e.g. /path/to/toolchain/8.exe}
D=$(cd "$(dirname "$0")/../.." && pwd); cd "$D" || exit 1
mkdir -p stp_eight/build; bad=0
names=${*:-$(cd stp_eight/tests && ls *.8 | sed 's/\.8$//' | grep -v '^association_race_api')}
for n in $names; do
  if sh "$E8" stp_eight/tests/$n.8 -out stp_eight/build/$n > stp_eight/build/$n.log 2>&1; then echo "built $n"
  else echo "FAILED $n (stp_eight/build/$n.log)"; tail -5 stp_eight/build/$n.log; bad=1; fi
done
exit $bad
