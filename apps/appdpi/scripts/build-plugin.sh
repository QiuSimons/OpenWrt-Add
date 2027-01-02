#!/bin/sh
# 用 ImmortalWrt SDK 交叉编译插件，验证 ipk 与 apk 两种产物都能出。
#
# 用法：scripts/build-plugin.sh <版本[-目标]> [--skip-geoip]
#   24.10.6        → x86_64, opkg/.ipk
#   25.12.2        → x86_64, apk/.apk
#   24.10.6-armsr  → aarch64, opkg/.ipk
#   25.12.2-armsr  → aarch64, apk/.apk
#   --skip-geoip   → 不重建地理库（只改引擎/面板/规则等包时用，省几分钟）
#
# 压缩包与解出来的目录统一按 "sdk-<参数>.tar.zst" / "sdk-<参数>" 命名，
# 这样同一个脚本能编四个组合。
#
# 这个脚本存在的理由：插件一直是"写了但从没构建过"。包定义里一处路径写错、
# 一个依赖漏声明，只有真跑一遍 SDK 才会暴露，靠读 Makefile 看不出来。
set -eu

# 分阶段计时：这个脚本要跑几分钟，光看"慢"分不出是解包、拉 feeds 还是编译。
# 每段结束打一行耗时，跑一次就知道该优化哪里。
T0=$(date +%s)
step() { printf '    用时 %ss\n' "$(( $(date +%s) - T0 ))"; }

VER="${1:?用法: $0 <版本[-目标]> [--skip-geoip]，如 24.10.6 或 25.12.2-armsr}"
shift
SKIP_GEOIP=0
for arg in "$@"; do
    case "$arg" in
        --skip-geoip) SKIP_GEOIP=1 ;;
        *) echo "未知参数：$arg（可选 --skip-geoip）" >&2; exit 2 ;;
    esac
done
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SDKDIR="${APPDFI_SDK_DIR:-/home/suling/Workspace/sdk}"
TARBALL="$SDKDIR/sdk-$VER.tar.zst"
SDK="$SDKDIR/sdk-$VER"

[ -f "$TARBALL" ] || { echo "找不到 SDK 压缩包：$TARBALL" >&2; exit 1; }

if [ ! -d "$SDK" ]; then
    echo "==> 解包 SDK $VER"
    mkdir -p "$SDKDIR"
    tar --zstd -xf "$TARBALL" -C "$SDKDIR"
    # 解出来的目录名带完整版本与 gcc 串，改成一个稳定的名字
    for d in "$SDKDIR"/immortalwrt-sdk-*; do
        [ -d "$d" ] || continue
        mv "$d" "$SDK"
        break
    done
fi

echo "==> 导出应用清单"
# 面板的「应用树」页读这份文件，不明文解析 300 KB 的 rulepack
python3 "$ROOT/tools/export_apps.py" \
    --rulepack "$ROOT/rules/appdpi.rulepack" \
    --out "$ROOT/openwrt/luci-app-appdpi/files/apps.json" \
    --strip-orphans
grep -qx 'openwrt/luci-app-appdpi/files/apps.json' "$ROOT/.gitignore" 2>/dev/null || \
    echo 'openwrt/luci-app-appdpi/files/apps.json' >> "$ROOT/.gitignore"

echo "==> 挂载包定义"
rm -rf "$SDK/package/appdpi"
ln -sfn "$ROOT/openwrt" "$SDK/package/appdpi"

cd "$SDK"

# ImmortalWrt 的 SDK 是个空壳：feeds 目录是空的，staging 里也没有任何库头文件。
# 所以必须先拉 feeds 再装依赖，否则 DEPENDS 里声明的 +libpcap / +zlib 只会进 IPK
# 的依赖字段，编译期根本找不到 pcap.h / zlib.h。
if [ ! -d feeds/base/net ] && [ ! -d feeds/base/libs ]; then
    echo "==> 拉取 feeds（首次约几分钟）"
    sed -i 's|^src-git-full base|src-git base|' feeds.conf.default
    ./scripts/feeds update -a >/dev/null
fi
# 即使 feeds 已经拉过，也要补装依赖：旧 SDK 环境可能只装过 libpcap / luci-base，
# 新增 zlib 依赖后不会自动出现 zlib 源码包，编译会停在 zlib.h。
./scripts/feeds install libpcap zlib luci-base >/dev/null

echo "==> 准备依赖"
# 幂等：每次都追加会让 .config 越滚越长，defconfig 也要多跑一遍
grep -qx 'CONFIG_PACKAGE_libpcap=y' .config || echo 'CONFIG_PACKAGE_libpcap=y' >> .config
grep -qx 'CONFIG_PACKAGE_zlib=y' .config || echo 'CONFIG_PACKAGE_zlib=y' >> .config
grep -qx 'CONFIG_PACKAGE_luci-base=y' .config || echo 'CONFIG_PACKAGE_luci-base=y' >> .config
# defconfig 只在没有 .config 时跑；它每次要重新解析全部包的依赖，几秒钟
[ -f .config ] || touch .config
make defconfig >/dev/null
step

# OpenWrt 只在 .prepared/.built 标记不存在时才重跑 Prepare，而引擎源码是
# 从工作区复制进 build_dir 的——改了 src/ 它看不出来，于是拿旧 .o 直接链接，
# 打出来的包看着是新的，跑的还是上一次的代码。踩过一次：改完部署，设备上
# 的二进制时间戳比源码还早。每次编译前清干净，代价是二三十秒。
# 目录名带版本号（appdpi-2026.11.20），写死 1.0.0 会漏清、拿旧 .o 直接链接
rm -rf "$SDKDIR"/build_dir/target-*/appdpi-*

# 依赖库单独预编译。appdpi 的 DEPENDS 里有 kmod-sched-* / tc-full 等运行时
# 依赖，直接 make appdpi/compile 会让 OpenWrt 把整条依赖链展开，在 SDK 里
# 连 package/kernel/linux（整个内核）一起编，构建从几十秒变成七分钟。
# 编译期真正需要的只有 libpcap 与 zlib，显式先编好，appdpi 再带 NO_DEPS=1，
# 运行时依赖仍保留在包元数据里，设备安装时由 apk/opkg 拉取。
echo "==> 预编译依赖库"
make package/feeds/base/libpcap/compile -j"$(nproc)" V=w \
     >> "$SDKDIR/build-$VER.log" 2>&1 || {
    echo "libpcap 编译失败，日志尾部：" >&2
    grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
        "$SDKDIR/build-$VER.log" | tail -20 >&2
    exit 1
}
make package/feeds/base/zlib/compile -j"$(nproc)" V=w \
     >> "$SDKDIR/build-$VER.log" 2>&1 || {
    echo "zlib 编译失败，日志尾部：" >&2
    grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
        "$SDKDIR/build-$VER.log" | tail -20 >&2
    exit 1
}

echo "==> 编译（$(nproc) 线程）"
# appdpi 与 appdpi-lite 定义在同一目录的 Makefile 里，编译目录目标会
# 一次产出两个包；不要按子包名构造 make 目标，那不是 OpenWrt 的目录目标。
make package/appdpi/appdpi/compile -j"$(nproc)" V=w NO_DEPS=1 \
     APPDFI_SRC_DIR="$ROOT" SOURCE=package/appdpi/appdpi > "$SDKDIR/build-$VER.log" 2>&1 || {
    echo "编译失败，日志尾部：" >&2
    grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
        "$SDKDIR/build-$VER.log" | tail -20 >&2
    exit 1
}

# 面板与翻译是通用包，已从核心 Makefile 拆到 openwrt/luci-app-appdpi/。
# luci-i18n 的 Build/Compile 需要 luci-base 提供的 host 工具 po2lmo。
echo "==> 编译面板与中文语言包"
make package/feeds/luci/luci-base/compile -j"$(nproc)" V=w \
     >> "$SDKDIR/build-$VER.log" 2>&1 || {
    echo "luci-base 编译失败，日志尾部：" >&2
    grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
        "$SDKDIR/build-$VER.log" | tail -20 >&2
    exit 1
}
# luci-app-appdpi 目录的 Makefile 同时定义 luci-app-appdpi 与
# luci-app-appdpi-lite，编译目录目标会一起产出两个面板包。
for p in luci-app-appdpi luci-i18n-appdpi-zh-cn; do
    make "package/appdpi/$p/clean" >/dev/null 2>&1 || true
    make "package/appdpi/$p/compile" -j"$(nproc)" V=w NO_DEPS=1 \
         APPDFI_SRC_DIR="$ROOT" SOURCE="package/appdpi/$p" \
         >> "$SDKDIR/build-$VER.log" 2>&1 || {
        echo "$p 编译失败，日志尾部：" >&2
        grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
            "$SDKDIR/build-$VER.log" | tail -20 >&2
        exit 1
    }
done

# 规则库是独立包（openwrt/appdpi-rulepack/），上面的 compile 带不出来。本地构建必须
# 一起打：引擎包只声明依赖、不再内置规则库，只装引擎的话设备上引擎起不来。
# 必须先 clean：规则库包的内容是 prepare 阶段从 rules/appdpi.rulepack 拷进去的，
# 而包的版本号是由库文件自己决定的（<数据日期>-r<序号>，如 2026.11.18-r180910），
# 同一天重出时序号不变，build 系统
# 看到 .built 标记就跳过，规则改了也照样产出上一版 ipk——设备上装完规则数不
# 变，而构建输出一切正常。实测：改 12 条规则后重跑 build，ipk 的 mtime 还停在
# 几小时前，设备端"已加载规则"少 12 条。
make package/appdpi/appdpi-rulepack/clean >/dev/null 2>&1
# 引擎与依赖已在上面编完；后面的数据包编译都显式 NO_DEPS=1，避免每个带
# +appdpi 的数据包重新走 appdpi → kernel/linux 依赖链（25.12 会重复全量编内核）。
make package/appdpi/appdpi-rulepack/compile -j"$(nproc)" V=w NO_DEPS=1 \
     APPDFI_SRC_DIR="$ROOT" RULEPACK_PREBUILT="$ROOT/rules/appdpi.rulepack" \
     SOURCE=package/appdpi/appdpi-rulepack \
     >> "$SDKDIR/build-$VER.log" 2>&1 || {
    echo "规则库包编译失败，日志尾部：" >&2
    grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
        "$SDKDIR/build-$VER.log" | tail -20 >&2
    exit 1
}

# 域名库（可选数据包，openwrt/appdpi-urlpack/）。与规则库同理：内容是 prepare
# 阶段从 rules/appdpi.urlpack 拷进去的，版本由库文件自己决定，build 系统看到
# .built 就跳过——不先 clean 的话，重新生成过域名库也会照样产出上一版。
echo "==> 编译域名库"
make package/appdpi/appdpi-urlpack/clean >/dev/null 2>&1
make package/appdpi/appdpi-urlpack/compile -j"$(nproc)" V=w NO_DEPS=1 \
     APPDFI_SRC_DIR="$ROOT" URLPACK_PREBUILT="$ROOT/rules/appdpi.urlpack" \
     SOURCE=package/appdpi/appdpi-urlpack \
     >> "$SDKDIR/build-$VER.log" 2>&1 || {
    echo "域名库包编译失败，日志尾部：" >&2
    grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
        "$SDKDIR/build-$VER.log" | tail -20 >&2
    exit 1
}

# CDN 服务商库（P13.4.2）。数据在容器/本机外生成：下载 nali 的 cdn.yml 再转换，
# 失败就跳过这个包——它是可选增强，不该让整条构建链断掉，但要在输出里说清。
CDN_DIR="$SDKDIR/ci-data"
if "$ROOT/scripts/gen-cdn-data.sh" "$CDN_DIR" >/dev/null 2>&1; then
    echo "==> 编译 CDN 服务商库"
    make package/appdpi/appdpi-cdn/clean >/dev/null 2>&1
    make package/appdpi/appdpi-cdn/compile -j"$(nproc)" V=w NO_DEPS=1 \
         APPDFI_SRC_DIR="$ROOT" CDN_PREBUILT="$CDN_DIR/cdn.txt" \
         SOURCE=package/appdpi/appdpi-cdn \
         >> "$SDKDIR/build-$VER.log" 2>&1 || {
        echo "CDN 包编译失败，日志尾部：" >&2
        grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
            "$SDKDIR/build-$VER.log" | tail -20 >&2
        exit 1
    }
else
    echo "==> 跳过 CDN 服务商库（拿不到 cdn.yml；设备上会沿用已装的版本）"
fi

# OUI 厂商库（与 CDN 同理）：数据在容器/本机外生成，下载 master_oui.tsv 再转换。
# 失败同样只跳过，不让可选增强把整条构建链断掉。
if "$ROOT/scripts/gen-oui-data.sh" "$CDN_DIR" >/dev/null 2>&1; then
    echo "==> 编译 OUI 厂商库"
    make package/appdpi/appdpi-oui/clean >/dev/null 2>&1
    make package/appdpi/appdpi-oui/compile -j"$(nproc)" V=w NO_DEPS=1 \
         APPDFI_SRC_DIR="$ROOT" OUI_PREBUILT="$CDN_DIR/oui.txt" \
         SOURCE=package/appdpi/appdpi-oui \
         >> "$SDKDIR/build-$VER.log" 2>&1 || {
        echo "OUI 包编译失败，日志尾部：" >&2
        grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
            "$SDKDIR/build-$VER.log" | tail -20 >&2
        exit 1
    }
else
    echo "==> 跳过 OUI 厂商库（拿不到 master_oui.tsv；设备上会沿用已装的版本）"
fi

# 地理库（含精简双栈）。与 sdk-build.sh 的循环对齐——此前这里漏了，本地构建只出
# rulepack 与 cdn，geoip 包要么是上一轮残留、要么根本没有，而产物列表
# 看起来"有包"，很容易误判成"全编了"。
# zxipv6wry 的来源是 7z 包，本机没有 7z 时跳过（CI 里由 prepare-ci-data.sh 解开）。
# 地理库数据量大、重编一次几分钟；只改引擎/面板/规则时用 --skip-geoip，
# 别为无关改动反复编它们（设备上会沿用已安装版本）。
if [ "$SKIP_GEOIP" = 1 ]; then
    echo "==> 跳过 geoip 包（--skip-geoip）"
else
    for p in geoip-ip2region-v4 geoip-ip2region-v6 geoip-ip2region-lite \
             geoip-qqwry geoip-zxipv6wry; do
        echo "==> 编译 $p"
        make "package/appdpi/$p/clean" >/dev/null 2>&1 || true
        make "package/appdpi/$p/compile" -j"$(nproc)" V=w NO_DEPS=1 \
             APPDFI_SRC_DIR="$ROOT" \
             ZXIPV6WRY_PREBUILT="${ZXIPV6WRY_PREBUILT:-}" \
             SOURCE="package/appdpi/$p" \
             >> "$SDKDIR/build-$VER.log" 2>&1 || {
            echo "$p 编译失败，日志尾部：" >&2
            grep -vE 'ignoring type|Config-build|WARNING: Makefile' \
                "$SDKDIR/build-$VER.log" | tail -20 >&2
            exit 1
        }
    done
fi

step
echo "==> 产物"
found=0
# 界面在另一个包里（luci-app-appdpi + 它的 i18n 包），名字不以 appdpi 开头，
# 只匹配 appdpi* 会把它从产物列表里漏掉。曾经因此以为「只有引擎包」，
# 结果连续几轮只装引擎、界面改动一个都没到设备上，验证全是假的。
for pat in 'appdpi_*.ipk' 'appdpi-lite_*.ipk' \
           'appdpi-[0-9]*.apk' 'appdpi-lite-[0-9]*.apk' \
           'luci-app-appdpi_*.ipk' 'luci-app-appdpi-lite_*.ipk' \
           'luci-app-appdpi-[0-9]*.apk' 'luci-app-appdpi-lite-[0-9]*.apk' \
           'luci-i18n-appdpi*.ipk' 'luci-i18n-appdpi*.apk'; do
    for f in $(find "$SDK/bin" -name "$pat" 2>/dev/null); do
        printf '%s  %s\n' "$(du -h "$f" | cut -f1)" "$f"
        found=1
    done
done
[ "$found" = 1 ] || { echo "没有产出任何包" >&2; exit 1; }
