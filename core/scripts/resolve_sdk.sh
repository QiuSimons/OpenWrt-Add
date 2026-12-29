#!/usr/bin/env bash
# 公开源只有一个 SDK 维度。主版本为维护策略，补丁版本以官方稳定发行目录为准。
set -euo pipefail
major=${1:-${OPENWRT_MAJORS:-25}}
[[ $major =~ ^[0-9]+$ ]] || { echo "每个 feed 只能选择一个主版本: $major" >&2; exit 2; }
url=${OPENWRT_RELEASES_URL:-${UPSTREAM_URL:-https://downloads.openwrt.org}/releases/}
version=$(curl -fsSL --retry 2 --max-time 30 "$url" |
    grep -oE "href=\"${major}[.][0-9]+[.][0-9]+/\"" | cut -d '"' -f 2 | tr -d / | sort -Vu | tail -n 1)
[[ $version ]] || exit 1
printf '%s\n' "$version"
