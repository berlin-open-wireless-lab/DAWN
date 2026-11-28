#!/bin/bash
# Build the host tests, and check that every daemon source compiles with the
# warning flags of the real build.
#
# Usage: host-build.sh [options] [deps dir] [out dir]
#   --san address   AddressSanitizer + UndefinedBehaviorSanitizer (default)
#   --san thread    ThreadSanitizer
#   --san none      no sanitizer
#   --audit         build with DAWN_MEMORY_AUDITING
#   deps dir        output of host-deps.sh (default: <repo>/build/host-deps)
#   out dir         default: <repo>/build/host-tests
set -euo pipefail

SAN=address
AUDIT=
while [ $# -gt 0 ]; do
	case "$1" in
	--san) SAN=$2; shift 2 ;;
	--audit) AUDIT=-DDAWN_MEMORY_AUDITING; shift ;;
	*) break ;;
	esac
done

REPO=$(cd "$(dirname "$0")/../.." && pwd)
SRC=$REPO/src
DEPS=${1:-$REPO/build/host-deps}
OUT=${2:-$REPO/build/host-tests}
PREFIX=$DEPS/prefix

case "$SAN" in
address) SANFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=undefined" ;;
thread) SANFLAGS="-fsanitize=thread" ;;
none) SANFLAGS="" ;;
*) echo "unknown sanitizer $SAN" >&2; exit 2 ;;
esac

# Same warnings as src/CMakeLists.txt.  -Wno-unused-but-set-variable: newer
# host compilers than the OpenWrt SDK's flag a loop counter in dawn_iwinfo.c.
WARN="-Wall -Werror --std=gnu99 -Wmissing-declarations -Wno-format-truncation -Wno-unused-but-set-variable"
CFLAGS="-g -O1 -fno-omit-frame-pointer $SANFLAGS $WARN $AUDIT -I$SRC/include -I$PREFIX/include"
LIBS="-L$PREFIX/lib -l:libblobmsg_json.a -l:libubox.a -ljson-c -lgcrypt -lpthread"

mkdir -p "$OUT"

# Compile check of all daemon sources, including those that need ubus, uci
# and iwinfo at run time
for f in "$SRC"/main.c "$SRC"/*/*.c; do
	case "$f" in */test/*) continue ;; esac
	gcc -fsyntax-only -Os $WARN $AUDIT -I"$SRC/include" -I"$PREFIX/include" "$f"
done

CORE="$SRC/utils/msghandler.c $SRC/storage/datastorage.c $SRC/utils/utils.c $SRC/utils/mac_utils.c
      $SRC/utils/memory_utils.c $SRC/utils/ieee80211_utils.c"
STUBS="$SRC/test/stubs_ubus.c $SRC/test/stubs_uci.c $SRC/test/stubs_iwinfo.c"
NET="$SRC/network/networksocket.c $SRC/network/broadcastsocket.c $SRC/network/multicastsocket.c
     $SRC/network/tcpsocket.c $SRC/crypto/crypto.c"
BASE="$SRC/utils/utils.c $SRC/utils/memory_utils.c $SRC/utils/mac_utils.c"

# test_storage, as in src/CMakeLists.txt
gcc $CFLAGS -o "$OUT/test_storage" "$SRC/test/test_storage.c" "$SRC/utils/utils.c" "$SRC/utils/mac_utils.c" \
	"$SRC/utils/memory_utils.c" "$SRC/storage/datastorage.c" "$SRC/utils/ieee80211_utils.c" -lpthread

gcc $CFLAGS -o "$OUT/test_msg" "$SRC/test/test_msg.c" $CORE $STUBS $LIBS
gcc $CFLAGS -o "$OUT/test_net" "$SRC/test/test_net.c" $NET $BASE $LIBS
gcc $CFLAGS -o "$OUT/test_unit" "$SRC/test/test_unit.c" $CORE $STUBS "$SRC/crypto/crypto.c" $LIBS

# The config tests and the daemon itself, with the real libuci reading a test
# config directory.  dawn_host only lacks nl80211 (stubs_iwinfo.c); without a
# ubusd it stops after start-up.
UCI="$SRC/test/uci_confdir_wrap.c -Wl,--wrap=uci_alloc_context -l:libuci.a"
gcc $CFLAGS -o "$OUT/test_uci" "$SRC/test/test_uci.c" $CORE "$SRC/test/stubs_ubus.c" "$SRC/test/stubs_iwinfo.c" \
	"$SRC/utils/dawn_uci.c" $UCI $LIBS
gcc $CFLAGS -o "$OUT/dawn_host" "$SRC/main.c" "$SRC/utils/ubus.c" "$SRC/utils/dawn_uci.c" $CORE $NET \
	"$SRC/test/stubs_iwinfo.c" -l:libubus.a $UCI $LIBS

echo "Tests built in $OUT ($SAN${AUDIT:+, memory audit})"
