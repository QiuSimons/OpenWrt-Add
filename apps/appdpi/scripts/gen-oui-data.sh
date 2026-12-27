#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# 生成 appdpi-oui 包的数据文件：下载 OUI-Master-Database 的 master_oui.tsv，
# 转换成引擎读的文本。
#
# 用法：scripts/gen-oui-data.sh [输出目录]        （默认 .ci-data）
# 产物：<输出目录>/oui.txt，交给 openwrt/appdpi-oui/Makefile 的 OUI_PREBUILT。
# 环境变量：OUI_TSV_URL 覆盖首选 URL；OUI_TSV_FALLBACK 覆盖兜底 URL。
#
# 幂等：文件已存在且行数像样就复用，本地重复跑不重复下载。
set -eu

OUT=${1:-.ci-data}
URL=${OUI_TSV_URL:-https://cdn.jsdelivr.net/gh/Ringmast4r/OUI-Master-Database@master/LISTS/master_oui.tsv}
FALLBACK=${OUI_TSV_FALLBACK:-https://raw.githubusercontent.com/Ringmast4r/OUI-Master-Database/master/LISTS/master_oui.tsv}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUTFILE="$OUT/oui.txt"

# 上游实测约 59769 条；50000 是"看起来是完整库"的下限，截断的文件会明显更少。
verify() {
    [ -s "$1" ] || return 1
    [ "$(wc -l <"$1")" -gt 50000 ] || return 1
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

verify "$TMP" || {
    echo "下载结果不像完整库（少于 50000 行）：$URL" >&2
    exit 1
}

echo "==> 转换成 $OUTFILE"
python3 "$ROOT/tools/oui_convert.py" "$TMP" -o "$OUTFILE"

verify "$OUTFILE" || {
    echo "转换结果不像完整库（少于 50000 行）：$OUTFILE" >&2
    rm -f "$OUTFILE"
    exit 1
}
echo "就绪：$OUTFILE（$(wc -l <"$OUTFILE") 行）"
