#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# 在 runner 上准备「SDK 容器里拿不到」的数据文件，供随后的容器内构建使用。
#
# 三份：zxipv6wry 的地理库、CDN 服务商库与 OUI 厂商库。上游（ip.zxinc.org）只发 7z，而
# OpenWrt 的 SDK 镜像里没有 7z 解压器（host 工具只有 python3 tar unzip wget xz）。给
# 每个矩阵任务在容器里装一遍 p7zip，比在 runner 上解一次贵得多；而且容器里
# 装包还要走容器内的包管理器，与 SDK 的 host 工具链混在一起更难排查。
#
# 用法：scripts/prepare-ci-data.sh [输出目录]      （默认 .ci-data）
#
# 产物：<输出目录>/ipv6wry.db、<输出目录>/cdn.txt 与 <输出目录>/oui.txt，分别由
# 工作流用 ZXIPV6WRY_PREBUILT、CDN_PREBUILT 与 OUI_PREBUILT 传给容器。
#
# 幂等：文件已经在且魔数对得上时直接复用，本地重复跑不重复下载。
set -eu

OUT=${1:-.ci-data}
URL=${ZXIPV6WRY_URL:-https://ip.zxinc.org/ip.7z}
DB=ipv6wry.db

# 只认 zxinc 的库：ip.7z 里同时有十几种语言的示例代码和另一个「只有国家」的
# 库，取错成员打出来的包看着正常、装到设备上地理查询是空的。
verify() {
    [ -s "$1" ] || return 1
    [ "$(head -c 4 "$1" 2>/dev/null)" = "IPDB" ] || return 1
    # 实测 2.6MB；1MB 是明显截断的下限
    [ "$(wc -c <"$1")" -gt 1048576 ] || return 1
}

mkdir -p "$OUT"

# 各数据源互不影响：先把 CDN 与 OUI 交给各自的脚本（幂等），再处理地理库。
# 放在前面是因为它们更快、也更容易失败（外网 CDN），失败时能先看到原因。
"$(dirname "$0")/gen-cdn-data.sh" "$OUT"
"$(dirname "$0")/gen-oui-data.sh" "$OUT"

if verify "$OUT/$DB"; then
    echo "已就绪：$OUT/$DB（$(wc -c <"$OUT/$DB") 字节）"
    exit 0
fi

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT INT TERM

echo "==> 下载 $URL"
# --retry 与超时都要有：ip.zxinc.org 在国内网络里偶发抽风，默认行为是无限等
curl -fSL --retry 3 --retry-delay 2 --max-time 300 -o "$TMP" "$URL"

# 解压器：7z / 7za / 7zr 都试。p7zip-full 装出来的是 7z 与 7za，精简包只有
# 7zr；哪个都不在时才去装（runner 上有 sudo，本地没有就直说）。
EXTRACT=""
for c in 7z 7za 7zr; do
    if command -v "$c" >/dev/null 2>&1; then
        EXTRACT=$c
        break
    fi
done
if [ -z "$EXTRACT" ]; then
    echo "==> 没有 7z，安装 p7zip-full"
    if command -v sudo >/dev/null 2>&1; then
        sudo apt-get update -qq && sudo apt-get install -y -qq p7zip-full
    elif [ "$(id -u)" = 0 ]; then
        apt-get update -qq && apt-get install -y -qq p7zip-full
    else
        echo "没有 7z 也装不了：请先安装 p7zip-full" >&2
        exit 1
    fi
    for c in 7z 7za 7zr; do
        if command -v "$c" >/dev/null 2>&1; then
            EXTRACT=$c
            break
        fi
    done
    [ -n "$EXTRACT" ] || { echo "装了 p7zip-full 仍找不到 7z/7za/7zr" >&2; exit 1; }
fi

echo "==> 用 $EXTRACT 解出 $DB"
# 只取这一个成员：7z 的 e 命令会把成员摊平到输出目录，带 -y 覆盖旧文件
"$EXTRACT" e -y -o"$OUT" "$TMP" "$DB" >/dev/null || {
    echo "解压失败：$URL 里没有 $DB" >&2
    exit 1
}

verify "$OUT/$DB" || {
    echo "解出来的 $OUT/$DB 不是 zxinc 库（魔数/体积不对），后面打出来的包会是空的" >&2
    rm -f "$OUT/$DB"
    exit 1
}
echo "就绪：$OUT/$DB（$(wc -c <"$OUT/$DB") 字节）"
