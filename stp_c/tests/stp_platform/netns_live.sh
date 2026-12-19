#!/bin/sh
# Live Linux test of netwatch, the path verdict and source pinning in a
# private network namespace (user + net namespace via `unshare -rn`, no
# root, the host's network is never touched). Builds the Linux library
# first if needed.
#   tests/stp_platform/netns_live.sh
set -eu
cd "$(dirname "$0")/../.."
[ -f build/stp-linux/libcx_stp.a ] || ./build_stp.sh linux
OUT=build/stp-linux
CC=${CC:-cc}
$CC -std=c11 -O1 -Wall -Wextra -Icore/include -o $OUT/netns_live tests/stp_platform/netns_live.c $OUT/libcx_stp.a -lm -pthread
$CC -std=c11 -O1 -Wall -Wextra -Icore/include -o $OUT/pin_test tests/stp_platform/pin_test.c $OUT/libcx_stp.a -lm -pthread
unshare -rn sh -c "
	set -e
	$OUT/netns_live
	echo '--- source pinning, two addresses per family on one dummy device'
	ip link add p0 type dummy && ip link set p0 up
	ip addr add 10.20.0.2/24 dev p0 && ip addr add 10.20.0.3/24 dev p0
	ip -6 addr add 2001:db8:20::2/64 dev p0 nodad && ip -6 addr add 2001:db8:20::3/64 dev p0 nodad
	$OUT/pin_test 10.20.0.2 10.20.0.3 2001:db8:20::2 2001:db8:20::3
"
