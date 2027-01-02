#!/bin/bash
# The ucode the plugin tests run, with its uci module on the real libuci:
# CI builds it once and caches it, keyed by the hash of this file, so that
# a change to a revision or to an option builds it again.
#
#   dev/ci/build-ucode.sh <prefix> <work dir>
#
# Needs git, cmake, pkg-config, a C compiler and json-c's headers. Then
#
#   LD_LIBRARY_PATH=<prefix>/lib UCODE=<prefix>/bin/ucode node --test tests/
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 <prefix> <work dir>" >&2; exit 2; }
PREFIX=$1 WORK=$2

# uci and ucode as OpenWrt 25.12.6 pins them (PKG_SOURCE_VERSION of
# package/system/uci and package/utils/ucode); libubox, here for uci
# alone, as 25.12 did from March 2026. All from their GitHub mirrors
LIBUBOX_REV=815633847cd32ffe6da28943cbeb37edc88265c8
UCI_REV=66127cd76c5d0bd46d5a90302cc6110f53a4e2f8
UCODE_REV=85922056ef7abeace3cca3ab28bc1ac2d88e31b1

build() {
	local name=$1 repo=$2 rev=$3
	shift 3

	git init -q "$WORK/$name"
	git -C "$WORK/$name" fetch -q --depth 1 "https://github.com/$repo.git" "$rev"
	git -C "$WORK/$name" checkout -q FETCH_HEAD
	test "$(git -C "$WORK/$name" rev-parse HEAD)" = "$rev"
	cmake -S "$WORK/$name" -B "$WORK/$name-build" -DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_PREFIX_PATH="$PREFIX" \
		-DCMAKE_C_FLAGS="-Wno-error=discarded-qualifiers -I$PREFIX/include" "$@"
	cmake --build "$WORK/$name-build" -j"$(nproc)"
	cmake --install "$WORK/$name-build"
}

mkdir -p "$WORK"
build libubox openwrt/libubox "$LIBUBOX_REV" -DBUILD_LUA=OFF -DBUILD_EXAMPLES=OFF
build uci openwrt/uci "$UCI_REV" -DBUILD_LUA=OFF
build ucode jow-/ucode "$UCODE_REV" \
	-DUBUS_SUPPORT=OFF -DUCI_SUPPORT=ON -DULOOP_SUPPORT=OFF -DRTNL_SUPPORT=OFF \
	-DNL80211_SUPPORT=OFF -DRESOLV_SUPPORT=OFF -DDIGEST_SUPPORT=OFF \
	-DLOG_SUPPORT=OFF -DSOCKET_SUPPORT=ON -DZLIB_SUPPORT=OFF

LD_LIBRARY_PATH="$PREFIX/lib" "$PREFIX/bin/ucode" -L "$PREFIX/lib/ucode" -e 'import { cursor } from "uci"; cursor();'
