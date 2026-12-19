#!/bin/sh
# Build the standalone C STP library (static lib + headers) for a desktop OS:
#   ./build_stp.sh [linux|macos|windows] [test]
# Output: build/stp-<os>/libcx_stp.a (Windows: also cx_stp.lib, same archive)
# and build/stp-<os>/include/ (cx_stp.h and what it includes, cx_netwatch.h).
# Sources: core/stp, core/crypto, core/net (i4t6 bridge, netwatch),
# core/base/base.c, and the OS layer: core/platform/posix.c (Linux, macOS)
# or core/platform/win32.c (Windows).
#
# Compiler: $CC, else the host's cc for the host OS, else zig cc with the
# matching -target (ZIG=path/to/zig, default `zig` on PATH) for a cross
# build: zig ships the mingw-w64 and macOS libc headers. The macOS default
# target is aarch64-macos (MACOS_TARGET=x86_64-macos for Intel).
#   CC=x86_64-w64-mingw32-gcc ./build_stp.sh windows
#   ZIG=/opt/zig/zig ./build_stp.sh windows
# Link a program against it with:
#   Linux:   -lcx_stp -lm -pthread
#   macOS:   -lcx_stp
#   Windows: -lcx_stp -lws2_32 -liphlpapi -lbcrypt
# `test` also builds and runs the platform tests (tests/stp_platform) for
# that OS; Windows tests run under wine when it is installed.
set -eu
cd "$(dirname "$0")"

host=$(uname -s)
case "$host" in Linux) hos=linux ;; Darwin) hos=macos ;; *) hos=other ;; esac
os=${1:-$hos}
want_test=${2:-}
ZIG=${ZIG:-zig}

case "$os" in
linux)   plat=core/platform/posix.c; libs="-lm -pthread"; ztarget=x86_64-linux-gnu ;;
macos)   plat=core/platform/posix.c; libs=""; ztarget=${MACOS_TARGET:-aarch64-macos} ;;
windows) plat=core/platform/win32.c; libs="-lws2_32 -liphlpapi -lbcrypt"; ztarget=x86_64-windows-gnu ;;
*) echo "usage: $0 [linux|macos|windows] [test]" >&2; exit 2 ;;
esac

if [ -z "${CC:-}" ]; then
	if [ "$os" = "$hos" ]; then CC=cc
	elif [ "$os" = windows ] && command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then CC=x86_64-w64-mingw32-gcc
	else CC="$ZIG cc -target $ztarget"
	fi
fi
AR=${AR:-}
if [ -z "$AR" ]; then
	case "$CC" in *zig*) AR="$ZIG ar" ;; *mingw32-gcc) AR=x86_64-w64-mingw32-ar ;; *) AR=ar ;; esac
fi

OUT=build/stp-$os
CFLAGS="-std=c11 -O2 -Wall -Wextra -Icore/include ${EXTRA_CFLAGS:-}"
SRCS="$(ls core/stp/*.c core/crypto/*.c core/net/*.c) core/base/base.c core/base/chan.c $plat"

rm -rf "$OUT/obj" "$OUT/include"
mkdir -p "$OUT/obj" "$OUT/include"
objs=""
for s in $SRCS; do
	o="$OUT/obj/$(echo "$s" | sed 's|^core/||; s|/|_|g; s|\.c$|.o|')"
	$CC $CFLAGS -c "$s" -o "$o"
	objs="$objs $o"
done
rm -f "$OUT/libcx_stp.a"
$AR rcs "$OUT/libcx_stp.a" $objs
[ "$os" = windows ] && cp "$OUT/libcx_stp.a" "$OUT/cx_stp.lib"
for h in cx_base.h cx_platform.h cx_addr.h cx_stp.h cx_stp_server.h cx_netwatch.h cx_i4t6.h; do
	cp "core/include/$h" "$OUT/include/"
done
echo "built $OUT/libcx_stp.a ($os, $CC)"

[ "$want_test" = test ] || exit 0

# Platform tests: netwatch parsers (every OS), a live watcher + path query
# + source-pinning loopback test (the OS's own API).
exe=""
[ "$os" = windows ] && exe=.exe
for t in netwatch_test pin_test; do
	$CC $CFLAGS -o "$OUT/$t$exe" "tests/stp_platform/$t.c" "$OUT/libcx_stp.a" $libs
done
run() {
	if [ "$os" = "$hos" ]; then "$@"
	elif [ "$os" = windows ] && command -v wine >/dev/null 2>&1; then wine "$@"
	else echo "skip (cannot run $os binaries here): $*"; return 0
	fi
}
run "$OUT/netwatch_test$exe"
run "$OUT/pin_test$exe"
