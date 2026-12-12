#!/bin/sh
# Unattended Linux test of network-change handling (src/netwatch.rs, the per-peer check in src/stp.rs) inside an
# unprivileged network namespace. Needs `unshare -rn` (user namespaces) and iproute2; no root.
#
#   cargo build --release --example netwatch_probe
#   scripts/netwatch_netns.sh [probe binary] > log; grep -E 'step|NETWATCH_SUMMARY' log
#
# Topology: dummy d0 holds the client's source X = fd00::1 (listed first, so it is also the Linux IPv6 send pin)
# and later Y = fd00::2 on the same /64; dummy d1 holds the server's targets fd01::1 and 10.1.0.1. client#0 talks
# IPv6 to fd01::1 from X, client#1 is an IPv4 control association to 10.1.0.1.
# With SAME=1 the IPv6 target is X itself (one address carries both ends), for builds without per-association
# source pinning.
set -eu
probe=${1:-target/release/examples/netwatch_probe}
exec unshare -rn sh -c '
set -eu
probe=$1
target6=fd01::1
[ "${SAME:-0}" = 1 ] && target6=fd00::1
ip link set lo up
ip link add d0 type dummy; ip link set d0 up
ip link add d1 type dummy; ip link set d1 up
ip addr add fd00::1/64 dev d0 nodad
ip addr add fd01::1/64 dev d1 nodad
ip addr add 10.1.0.1/24 dev d1
"$probe" --seconds 34 --target $target6 --target 10.1.0.1 &
pid=$!
step() { sleep "$1"; shift; echo "step: $*"; "$@"; }
step 3 sh -c "ip addr add fd00::99/64 dev d0 nodad; ip addr del fd00::99/64 dev d0"
step 3 ip addr add fd00::2/64 dev d0 nodad
step 3 ip -6 addr change fd00::1/64 dev d0 nodad preferred_lft 0
step 3 sh -c "for i in \$(seq 1 25); do ip addr add fd02::\$i/64 dev d1 nodad; ip addr del fd02::\$i/64 dev d1; done"
step 5 ip addr del fd00::1/64 dev d0
step 3 ip -6 addr show dev d0
wait $pid
' sh "$probe"
