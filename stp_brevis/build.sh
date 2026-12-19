#!/bin/sh
# build.sh ENTRY OUT [TARGET]
#   Build one Brevis program of this directory with clb. --ai is always passed.
#   ENTRY  path relative to stp_brevis/, e.g. transport_stp/bench/api_datagram_test.lbc
#   OUT    output file
#   TARGET linux (default: --target_linux_nolibc), serenum (--target_serenum_isa2)
#          or serenum_isa1 (--target_serenum_isa1, D1 userspace)
# CLB names the compiler (default: clb on PATH, then ~/.local/bin/clb).
set -e
[ $# -ge 2 ] || { echo "usage: $0 ENTRY OUT [linux|serenum|serenum_isa1]" >&2; exit 2; }
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
ENTRY=$1; OUT=$(realpath -m "$2"); TARGET=${3:-linux}
case $TARGET in
   linux) T=--target_linux_nolibc ;;
   serenum) T=--target_serenum_isa2 ;;
   serenum_isa1) T=--target_serenum_isa1 ;;
   *) echo "unknown target $TARGET" >&2; exit 2 ;;
esac
CLB=${CLB:-$(command -v clb || echo "$HOME/.local/bin/clb")}
LOG=$(mktemp)
trap 'rm -f "$LOG"' EXIT
rm -f "$OUT"
"$CLB" "$HERE/" "$HERE/$ENTRY" "$OUT" -r --ai $T >"$LOG" 2>&1 || true
sed 's/\x1b\[[0-9;]*m//g' "$LOG" > "$LOG.s"; mv "$LOG.s" "$LOG"
# clb's exit status is not reliable: require "ok - wrote", no error marker, and the file.
if grep -q '^ok - wrote' "$LOG" && ! grep -q 'Errās' "$LOG" && [ -f "$OUT" ]; then
   echo "built $OUT"
else
   cat "$LOG" >&2; echo "BUILD FAILED: $ENTRY" >&2; exit 1
fi
