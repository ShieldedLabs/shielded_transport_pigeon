#!/bin/sh
# Unattended Linux test of network-change handling (src/netwatch.rs, the per-peer check in src/stp.rs) inside an
# unprivileged network namespace. Needs `unshare -rn` (user namespaces) and iproute2; no root.
#
#   cargo build --release --example netwatch_probe
#   scripts/netwatch_netns.sh [probe binary] > log; grep -E 'step|NETWATCH_SUMMARY' log
#   DRIVE=1 scripts/netwatch_netns.sh [probe binary] > log; grep -E 'step|check|NETWATCH_DRIVE' log
#
# DRIVE=1 runs the probe's --drive scenario (pinned source survives a new address on its prefix and its own
# deprecation, then gives way when removed) against a server in a nested namespace behind a veth pair, so the
# client reaches it over a real route from the address under test. The server's log goes to stderr.
#
# Without DRIVE, the scenario below exercises the watcher: unrelated changes, a burst, deprecation and removal.
# Topology: dummy d0 holds fd00::1 and later fd00::2 on the same /64; dummy d1 holds the server's targets fd01::1
# and 10.1.0.1. Everything is on one host, so each client's source is its target itself and none of the changes on
# d0 may tear anything down (expect teardowns=0, one check per endpoint per settled burst). With SAME=1 the IPv6
# target is fd00::1, so its removal must tear down exactly client#0.
set -eu
probe=${1:-target/release/examples/netwatch_probe}
if [ "${DRIVE:-0}" = 1 ]; then
exec unshare -rn sh -c '
set -eu
probe=$1
ip link set lo up
ip link add v0 type veth peer name v1
unshare -n sh -c "
  while ! ip link show v1 >/dev/null 2>&1; do sleep 0.05; done
  ip link set lo up; ip link set v1 up
  ip addr add fd00::100/64 dev v1 nodad; ip addr add 10.9.0.100/24 dev v1
  exec \"$probe\" --serve --seconds 60
" >&2 &
server=$!
sleep 0.3
ip link set v1 netns $server
ip link set v0 up
ip addr add 10.9.0.1/24 dev v0
sleep 1
"$probe" --drive v0 --prefix fd00:: --peer fd00::100 --peer 10.9.0.100
kill $server
' sh "$probe"
fi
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
