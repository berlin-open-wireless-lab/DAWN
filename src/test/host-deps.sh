#!/bin/bash
# Fetch and build the OpenWrt libraries that the host tests need, at pinned
# commits, so the tests run on a normal Linux machine.
#
# Usage: host-deps.sh [deps dir]     (default: <repo>/build/host-deps)
#
# Needs git, cmake, a C compiler and the json-c development files.  The
# result is <deps dir>/prefix/{include,lib}, which host-build.sh uses.
# libuci and libiwinfo are only needed as headers for the compile check,
# except libuci, which test_uci links.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../.." && pwd)
DEPS=${1:-$REPO/build/host-deps}
PREFIX=$DEPS/prefix

# Pinned upstream commits (openwrt/<name> on GitHub)
PINS="
libubox 184418767364cacbab01525b533a8717d5e117e1
ubus    faa929a7e720815e972768ce1bb04c4e572a1332
uci     74f6277aabffc943d026f406df57c22595134c42
iwinfo  c67b30a5bcc2c57ba2d7c6ade3b45f63a562fe10
"

mkdir -p "$DEPS" "$PREFIX/include/libubox" "$PREFIX/lib"
cd "$DEPS"

echo "$PINS" | while read -r name commit; do
	[ -n "$name" ] || continue
	if [ "$(git -C "$name" rev-parse HEAD 2>/dev/null)" != "$commit" ]; then
		rm -rf "$name"
		git init -q "$name"
		git -C "$name" fetch -q --depth 1 "https://github.com/openwrt/$name.git" "$commit"
		git -C "$name" checkout -q FETCH_HEAD
	fi
	echo "$name $(git -C "$name" rev-parse --short HEAD)"
done

build() {
	local src=$1 target=$2
	shift 2
	cmake -S "$src" -B "$src-build" -DCMAKE_BUILD_TYPE=RelWithDebInfo \
		-DCMAKE_PREFIX_PATH="$PREFIX" -DBUILD_LUA=OFF "$@" > "$src-build.log" 2>&1
	make -C "$src-build" -j"$(nproc)" "$target" >> "$src-build.log" 2>&1
}

build libubox all -DBUILD_EXAMPLES=OFF -DBUILD_STATIC=ON
cp libubox/*.h "$PREFIX/include/libubox/"
cp libubox-build/libubox.a libubox-build/libblobmsg_json.a "$PREFIX/lib/"

build ubus ubus -DBUILD_EXAMPLES=OFF -DBUILD_STATIC=ON
cp ubus/libubus.h ubus/ubusmsg.h ubus/ubus_common.h "$PREFIX/include/"
cp ubus-build/libubus.a "$PREFIX/lib/"

build uci uci-static -DBUILD_STATIC=ON
cp uci/uci.h uci/uci_config.h uci/uci_blob.h "$PREFIX/include/"
cp uci-build/libuci.a "$PREFIX/lib/"

cp -r iwinfo/include/iwinfo.h iwinfo/include/iwinfo "$PREFIX/include/"

echo "Dependencies in $PREFIX"
