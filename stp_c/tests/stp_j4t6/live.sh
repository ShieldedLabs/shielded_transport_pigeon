#!/bin/sh
# Live J4T6 tests against the published relays (live_j4t6.c). Needs IPv4 to
# the relays and a native global IPv6 address; no root. Ports: PORT (default
# 47600) .. +9.
#   1. C STP client, j4t6_mode=2, 1 association -> C echo server on our IPv6
#   2. the same with 4 concurrent associations over one relay client
#   3. C server behind the relay pinned to infra-hel2 with a persistent
#      vault-wrapped token, 2 native-IPv6 client associations; run twice: the
#      second run must get the same relay address (same token file).
# Exit 0 = all pass. Repeated deliveries of a message are reported but are not
# a failure: STP allows duplication and deliberately duplicates small messages
# at startup and under estimated loss, so applications must tolerate them.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
out=${TMPDIR:-/tmp}/cx_stp_j4t6_live.$$
mkdir -p "$out"
trap 'rm -rf "$out"' EXIT
CC=${CC:-gcc}
PORT=${PORT:-47600}
SRC="$(ls "$root"/core/stp/*.c) $root/core/net/j4t6.c $root/core/net/netwatch.c $(ls "$root"/core/crypto/*.c) $(ls "$root"/core/base/*.c) $root/core/platform/posix.c"
$CC -std=c11 -Wall -Wextra -Werror -O2 -I"$root/core/include" -o "$out/live" "$here/live_j4t6.c" $SRC -lm -pthread
me=$(ip -6 route get 2a01:4f9:c012:91d7::1 2>/dev/null | sed -n 's/.* src \([0-9a-f:]*\).*/\1/p')
[ -n "$me" ] || { echo "no native IPv6 source address"; exit 2; }
echo "native IPv6: $me"
rc=0
step() {   # name, command...
    name=$1; shift
    set +e
    "$@" >"$out/log" 2>"$out/err"
    r=$?
    set -e
    grep -v '^\[' "$out/log"
    case $r in
    0) echo "PASS $name" ;;
    *) tail -15 "$out/err"; echo "FAIL $name ($r)"; rc=1 ;;
    esac
}
step "relay client -> native server, 1 association" "$out/live" client "$me" "$PORT" 1
step "relay client -> native servers, 4 associations" "$out/live" client "$me" $((PORT + 2)) 4
mkdir -p "$out/data"
step "native client -> pinned relay server, persistent token (run 1)" "$out/live" server "$out/data" $((PORT + 8)) 2
a1=$(sed -n 's/^RELAYADDR //p' "$out/log")
step "native client -> pinned relay server, persistent token (run 2)" "$out/live" server "$out/data" $((PORT + 9)) 2
a2=$(sed -n 's/^RELAYADDR //p' "$out/log")
if [ -n "$a1" ] && [ "$a1" = "$a2" ]; then
    echo "PASS persistent token: same relay address $a1 in both runs"
else
    echo "FAIL persistent token: '$a1' vs '$a2'"
    rc=1
fi
exit $rc
