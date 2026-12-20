#!/bin/sh
# 只出面板包（luci-app-appdpi + luci-i18n-appdpi-zh-cn）的快路径。
#
# 为什么需要它：scripts/build-plugin.sh 每次都清掉引擎的 build_dir 再全量编译，
# 改了面板一行 JS 也要等几分钟。面板包本身只是在 install 阶段拷文件，真正的
# 引擎编译可以跳过（前提是引擎源码没改）。
#
# 用法：scripts/build-luci.sh 24.10.6
# 前提：之前跑过一次 scripts/build-plugin.sh <版本>（SDK、feeds、.config 都就绪）。
# 注意：最终发布产物仍应由 build-plugin.sh 全量构建，这个脚本只用于迭代验证。
set -eu

VER="${1:?用法: $0 <版本[-目标]>，如 24.10.6}"
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SDKDIR="${APPDFI_SDK_DIR:-/home/suling/Workspace/sdk}"
SDK="$SDKDIR/sdk-$VER"
PO="$ROOT/openwrt/luci-app-appdpi/files/luci/po/zh_Hans/appdpi.po"

[ -d "$SDK" ] || { echo "找不到 SDK：$SDK（先跑 scripts/build-plugin.sh $VER）" >&2; exit 1; }

cd "$SDK"
rm -rf package/appdpi
ln -sfn "$ROOT/openwrt" package/appdpi

# 面板包的 install 直接从工作区拷 JS，但 .lmo 是编译阶段生成到 build_dir 的。
# make 看到 .built 会整段跳过 Build/Compile，所以先把 po 单独编一遍放回去。
BUILD=$(ls -d build_dir/target-*/luci-app-appdpi-[0-9]* 2>/dev/null | tail -1)
[ -n "$BUILD" ] || { echo "没有找到 appdpi build_dir，先跑一次全量构建" >&2; exit 1; }
"$SDK/staging_dir/hostpkg/bin/po2lmo" "$PO" "$BUILD/appdpi.zh-cn.lmo"

T0=$(date +%s)
make package/appdpi/luci-app-appdpi/compile -j"$(nproc)" V=w NO_DEPS=1 \
     APPDFI_SRC_DIR="$ROOT" SOURCE=package/appdpi/luci-app-appdpi > "$SDKDIR/build-luci-$VER.log" 2>&1 || {
    echo "面板包编译失败，日志尾部：" >&2
    grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
        "$SDKDIR/build-luci-$VER.log" | tail -20 >&2
    exit 1
}
make package/appdpi/luci-i18n-appdpi-zh-cn/compile -j"$(nproc)" V=w NO_DEPS=1 \
     APPDFI_SRC_DIR="$ROOT" SOURCE=package/appdpi/luci-i18n-appdpi-zh-cn \
     >> "$SDKDIR/build-luci-$VER.log" 2>&1 || {
    echo "中文语言包编译失败，日志尾部：" >&2
    grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
        "$SDKDIR/build-luci-$VER.log" | tail -20 >&2
    exit 1
}
printf '用时 %ss\n' "$(( $(date +%s) - T0 ))"
ls -lt "$SDKDIR"/sdk-"$VER"/bin/packages/*/base/luci-app-appdpi_*.ipk \
       "$SDKDIR"/sdk-"$VER"/bin/packages/*/base/luci-i18n-appdpi-zh-cn_*.ipk 2>/dev/null | head -2
