#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# 生成 appdpi-cdn 包的数据文件：下载 nali 的 cdn.yml，转换成引擎读的文本。
#
# 用法：scripts/gen-cdn-data.sh [输出目录]        （默认 .ci-data）
# 产物：<输出目录>/cdn.txt，交给 openwrt/appdpi-cdn/Makefile 的 CDN_PREBUILT。
# 环境变量：CDN_YML_URL 覆盖首选 URL；CDN_YML_FALLBACK 覆盖兜底 URL。
#
# 幂等：文件已存在且行数像样就复用，本地重复跑不重复下载。
set -eu

OUT=${1:-.ci-data}
URL=${CDN_YML_URL:-https://cdn.jsdelivr.net/gh/4ft35t/cdn/src/cdn.yml}
FALLBACK=${CDN_YML_FALLBACK:-https://raw.githubusercontent.com/4ft35t/cdn/master/src/cdn.yml}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUTFILE="$OUT/cdn.txt"

# 300 行是"看起来是完整库"的下限：实测 325 条左右，截断的文件会明显更少。
verify() {
    [ -s "$1" ] || return 1
    [ "$(wc -l <"$1")" -gt 300 ] || return 1
}

mkdir -p "$OUT"
if verify "$OUTFILE"; then
    echo "已就绪：$OUTFILE（$(wc -l <"$OUTFILE") 行）"
    exit 0
fi

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT INT TERM

echo "==> 下载 $URL"
curl -fSL --retry 3 --retry-delay 2 --max-time 120 -o "$TMP" "$URL" || {
    echo "==> 首选源失败，换 $FALLBACK"
    curl -fSL --retry 3 --retry-delay 2 --max-time 120 -o "$TMP" "$FALLBACK"
}

echo "==> 转换成 $OUTFILE"
python3 "$ROOT/tools/cdn_convert.py" "$TMP" -o "$OUTFILE"

verify "$OUTFILE" || {
    echo "转换结果不像完整库（少于 300 行）：$OUTFILE" >&2
    rm -f "$OUTFILE"
    exit 1
}
echo "就绪：$OUTFILE（$(wc -l <"$OUTFILE") 行）"
