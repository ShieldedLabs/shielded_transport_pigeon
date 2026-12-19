#!/bin/sh
# Build association_race.8 against this tree and against a base revision
# (default 8b71403d, the key/generation-only API, via association_race_api_old.8)
# and run both. Usage: sh stp_eight/tests/association_race_run.sh [base-rev]
# The base revision is in the_browser history (vendor/stp8 before the move to
# shielded_transport_pigeon): set BROWSER_REPO to a the_browser checkout.
set -e
base=${1:-8b71403d}
tests=$(cd "$(dirname "$0")" && pwd)
repo=${BROWSER_REPO:?set BROWSER_REPO to a the_browser checkout}
compiler=${EIGHT_COMPILER:-$HOME/Source/8c/8.exe}
tmp=$(mktemp -d /tmp/association_race.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
"$compiler" "$tests/association_race.8" -out "$tmp/new" >"$tmp/new.log" 2>&1 || { cat "$tmp/new.log"; exit 1; }
mkdir "$tmp/old"
git -C "$repo" archive "$base" vendor/stp8 | tar -x -C "$tmp/old"
cp "$tests/association_race.8" "$tmp/old/vendor/stp8/tests/"
cp "$tests/association_race_api_old.8" "$tmp/old/vendor/stp8/tests/association_race_api.8"
"$compiler" "$tmp/old/vendor/stp8/tests/association_race.8" -out "$tmp/old_bin" >"$tmp/old.log" 2>&1 || { cat "$tmp/old.log"; exit 1; }
echo "== $base (key/generation API)"; "$tmp/old_bin"
echo "== this tree (key + handshake hash)"; "$tmp/new"
