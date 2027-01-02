#!/bin/sh
# 在 OpenWrt 官方 SDK 容器里编译插件包。**这个脚本只在 SDK 容器内运行**，
# 由 .github/workflows/build-packages.yml 调用；本地请用 scripts/build-plugin.sh。
#
# 用法：sdk-build.sh <源码根> <产物目录> [common|core|all] [目标架构]
#   源码根  必须已经挂进容器，且路径与宿主一致（APPDFI_SRC_DIR 要用它）
#   产物目录 也必须在挂载范围内，编出来的 .ipk/.apk 会集中拷到这里
#   mode    common=通用包（x86 SDK）；core=核心包（目标平台 SDK）；
#           all=两种都编（本地调试用，CI 分开调用）
#
# 为什么不用 openwrt-gh-action-sdk：它的 PACKAGES 分支只对**当前仓库这个 feed**
# 执行 `feeds install -p <feed> -f <pkg>`，默认 feed 一个都不装。本项目的二进制
# 依赖 libpcap 与 zlib 的头文件，不装这两个源码包就编不过（不是依赖字段写错，
# 是 staging_dir 里没有 pcap.h / zlib.h）。所以这里自己按
# scripts/build-plugin.sh 的顺序来：feeds update → install → 选包 → 编译。
set -eu

SRC="${1:?用法: $0 <源码根> <产物目录> [common|core|all]}"
OUT="${2:?用法: $0 <源码根> <产物目录> [common|core|all]}"
MODE="${3:-all}"
# 可选：目标架构（如 riscv64_generic）。核心包必须保留平台区分，否则 release
# 聚合时同名文件会互相覆盖；APK 的最终文件名统一由包元数据里的 arch 决定，
# 通用包必须落到 <name>-<version>-noarch.apk（如 appdpi-rulepack-<version>-noarch.apk）。
TARGET_ARCH="${4:-}"
# 可选环境变量 DL_CACHE：缓存目录。非空时复用 feeds 与 dl/ 下载缓存，并把
# 本次拉取到的内容写回该目录；为空时保持原有的在线构建流程。
DL_CACHE="${DL_CACHE:-}"
case "$DL_CACHE" in
    ""|/) ;;
    */) DL_CACHE=${DL_CACHE%/} ;;
esac

case "$MODE" in
common|core|all) ;;
*) echo "未知模式：$MODE（可选 common、core、all）" >&2; exit 2 ;;
esac

[ -d "$SRC/openwrt" ] || { echo "源码根下没有 openwrt/：$SRC" >&2; exit 1; }
[ -f ./scripts/feeds ] || { echo "当前目录不是 SDK 根（找不到 ./scripts/feeds）" >&2; exit 1; }

echo "==> 拉取 feeds（$MODE）"
if [ "$MODE" = core ]; then
    FEEDS="base packages"
else
    FEEDS="base packages luci"
fi

feeds_cache_hit=0
if [ -n "$DL_CACHE" ]; then
    feeds_cache_hit=1
    for f in $FEEDS; do
        if [ ! -d "$DL_CACHE/feeds/$f" ]; then
            feeds_cache_hit=0
            break
        fi
    done
fi

# 从 feeds.conf.default 生成使用 GitHub 镜像的 feeds.conf。
# 仅替换官方 feed 仓库的地址前缀，保留行尾的 ^<commit> 或 ;branch 锁定后缀。
generate_github_feeds_conf() {
    sed \
        -e 's|http://git\.openwrt\.org/|https://git.openwrt.org/|g' \
        -e 's|https://git\.openwrt\.org/openwrt/openwrt\.git|https://github.com/openwrt/openwrt.git|g' \
        -e 's|https://git\.openwrt\.org/feed/packages\.git|https://github.com/openwrt/packages.git|g' \
        -e 's|https://git\.openwrt\.org/project/luci\.git|https://github.com/openwrt/luci.git|g' \
        -e 's|https://git\.openwrt\.org/feed/routing\.git|https://github.com/openwrt/routing.git|g' \
        -e 's|https://git\.openwrt\.org/feed/telephony\.git|https://github.com/openwrt/telephony.git|g' \
        "$1" > "$2"
}

# feeds_github_mirror=1 表示当前 feeds.conf 是上面自动生成的 GitHub 镜像配置。
feeds_github_mirror=0
update_feeds() {
    if ./scripts/feeds update "$@"; then
        return 0
    fi
    if [ "$feeds_github_mirror" = 1 ]; then
        echo "    使用 GitHub 镜像更新 feeds 失败，删除自动生成的 feeds.conf 并回退 git.openwrt.org 重试" >&2
        rm -f feeds.conf
        feeds_github_mirror=0
        if ./scripts/feeds update "$@"; then
            return 0
        fi
    fi
    return 1
}

if [ "$feeds_cache_hit" = 1 ]; then
    echo "    命中 feeds 缓存：$DL_CACHE/feeds"
    mkdir -p feeds
    for f in $FEEDS; do
        rm -rf "feeds/$f"
        cp -a "$DL_CACHE/feeds/$f" "feeds/$f"
    done
    ./scripts/feeds update -i
else
    # 在线更新 feeds：优先使用 GitHub 镜像仓库，避免 git.openwrt.org 延迟。
    if [ -f ./feeds.conf.default ] && [ ! -f ./feeds.conf ]; then
        generate_github_feeds_conf ./feeds.conf.default ./feeds.conf
        feeds_github_mirror=1
        echo "    已生成 feeds.conf：feeds 仓库切换至 GitHub 镜像"
    fi
    if [ "$MODE" != core ]; then
        update_feeds base packages luci
    fi
    if [ "$MODE" != common ]; then
        # 核心包只需要 C 编译依赖；不拉 luci-base，core 每个平台少一次 feed/克隆。
        [ "$MODE" = all ] || update_feeds base packages
    fi
    if [ -n "$DL_CACHE" ]; then
        echo "    保存 feeds 缓存：$DL_CACHE/feeds"
        mkdir -p "$DL_CACHE/feeds"
        for f in $FEEDS; do
            # 历史命令里的 base 不一定是真实 feed（SDK 的 base 包不在 feeds 下），
            # 目录不存在时跳过，避免缓存写回失败。
            [ -d "feeds/$f" ] || continue
            dst="$DL_CACHE/feeds/$f"
            tmp="$DL_CACHE/feeds/.$f.tmp.$$"
            rm -rf "$tmp"
            mkdir -p "$tmp"
            cp -a "feeds/$f/." "$tmp/"
            find "$tmp" -name .git -type d -prune -exec rm -rf {} +
            rm -rf "$dst"
            mv "$tmp" "$dst"
        done
    fi
fi

if [ "$MODE" != core ]; then
    ./scripts/feeds install luci-base
fi
if [ "$MODE" != common ]; then
    ./scripts/feeds install libpcap zlib
fi

echo "==> 挂载包定义"
rm -rf package/appdpi
ln -sfn "$SRC/openwrt" package/appdpi

# 显式选上编译期需要的基础库。先判再写：重复追加会让 .config 越滚越长，
# 多次构建时看不出差别。
if [ "$MODE" != common ]; then
    grep -qx 'CONFIG_PACKAGE_libpcap=y' .config 2>/dev/null || \
        echo 'CONFIG_PACKAGE_libpcap=y' >> .config
    grep -qx 'CONFIG_PACKAGE_zlib=y' .config 2>/dev/null || \
        echo 'CONFIG_PACKAGE_zlib=y' >> .config
    # libgcc1 与引擎二进制一起发布，供缺少 libgcc_s 的社区固件离线安装。
    grep -qx 'CONFIG_PACKAGE_libgcc=y' .config 2>/dev/null || \
        echo 'CONFIG_PACKAGE_libgcc=y' >> .config
fi
if [ "$MODE" != core ]; then
    grep -qx 'CONFIG_PACKAGE_luci-base=y' .config 2>/dev/null || \
        echo 'CONFIG_PACKAGE_luci-base=y' >> .config
fi
make defconfig >/dev/null

if [ -n "$DL_CACHE" ] && [ -d "$DL_CACHE/dl" ]; then
    echo "==> 导入 dl 缓存"
    mkdir -p dl
    for f in "$DL_CACHE"/dl/*; do
        [ -e "$f" ] || continue
        cp -a "$f" dl/
    done
fi

build_common() {
    echo "==> 编译通用包（x86 SDK）"
    # LuCI 的 Build/Compile 只生成 .lmo，需要 luci-base 的 host 工具 po2lmo。
    # 单独装并编译 luci-base，不把 appdpi 引擎作为它的依赖带出来。
    make package/feeds/luci/luci-base/compile -j"$(nproc)" || exit 1

    # 数据包都是 PKGARCH:=all；各自独立，不编核心包。
    for p in appdpi-rulepack appdpi-urlpack appdpi-cdn appdpi-oui \
             geoip-ip2region-v4 geoip-ip2region-v6 geoip-ip2region-lite \
             geoip-qqwry geoip-zxipv6wry; do
        echo "    $p"
        make "package/appdpi/$p/clean" >/dev/null 2>&1 || true
        make "package/appdpi/$p/compile" -j"$(nproc)" NO_DEPS=1 APPDFI_SRC_DIR="$SRC" \
            RULEPACK_PREBUILT="$SRC/rules/appdpi.rulepack" \
            URLPACK_PREBUILT="$SRC/rules/appdpi.urlpack" \
            CDN_PREBUILT="${CDN_PREBUILT:-}" \
            OUI_PREBUILT="${OUI_PREBUILT:-}" \
            ZXIPV6WRY_PREBUILT="${ZXIPV6WRY_PREBUILT:-}" \
            SOURCE="package/appdpi/$p" || exit 1
    done

    # 面板与中文语言包共用同一个 PKG_BUILD_DIR，.lmo 在前者 Build/Compile 里
    # 生成；只清一次，不能清第二个包时把刚生成的 .lmo 一起删掉。
    # 依赖字段保留 +appdpi +luci-base，但 NO_DEPS=1 避免通用 runner 把
    # 每个平台的 appdpi 核心重新编一遍。
    # luci-app-appdpi 与 luci-app-appdpi-lite 定义在同一目录的 Makefile 里，
    # 编译目录目标会同时产出两个包；这里只列目录目标，避免为子包名构造不存在的目标。
    make package/appdpi/luci-app-appdpi/clean >/dev/null 2>&1 || true
    for p in luci-app-appdpi luci-i18n-appdpi-zh-cn; do
        echo "    $p"
        make "package/appdpi/$p/compile" -j"$(nproc)" NO_DEPS=1 APPDFI_SRC_DIR="$SRC" \
            SOURCE="package/appdpi/$p" || exit 1
    done
}

build_core() {
    echo "==> 编译核心包（目标平台 SDK）"
    # 核心目标编完整版与精简版；libpcap/zlib 显式预编译，NO_DEPS=1 防止把
    # appdpi-rulepack（通用包）和内核模块依赖再走一遍。
    make package/feeds/base/libpcap/compile -j"$(nproc)" || exit 1
    make package/feeds/base/zlib/compile -j"$(nproc)" || exit 1
    # libgcc1 随 toolchain 包产出，通常落在 bin/targets/*/packages/。
    make package/toolchain/compile -j"$(nproc)" || exit 1
    make package/appdpi/appdpi/clean >/dev/null 2>&1 || true
    # appdpi 与 appdpi-lite 定义在同一目录的 Makefile 里，编译目录目标会
    # 同时产出两个包，collect() 再把两者都收集走。
    make package/appdpi/appdpi/compile -j"$(nproc)" NO_DEPS=1 APPDFI_SRC_DIR="$SRC" \
        SOURCE=package/appdpi/appdpi || exit 1
}

if [ "$MODE" = all ]; then
    build_core
    build_common
elif [ "$MODE" = common ]; then
    build_common
else
    build_core
fi

if [ -n "$DL_CACHE" ]; then
    echo "==> 保存 dl 缓存"
    mkdir -p "$DL_CACHE/dl"
    for f in dl/*; do
        [ -e "$f" ] || continue
        case "$f" in
            *.dl) continue ;;
        esac
        base=$(basename "$f")
        if [ -s "$DL_CACHE/dl/$base" ]; then
            continue
        fi
        tmp="$DL_CACHE/dl/.$base.tmp.$$"
        if cp -f "$f" "$tmp" && mv -f "$tmp" "$DL_CACHE/dl/$base"; then
            :
        else
            rm -f "$tmp"
            echo "保存 dl 缓存失败：$base" >&2
            exit 1
        fi
    done
fi

echo "==> 收集产物"
mkdir -p "$OUT"
n=0

# apk 的已安装体积在包内元数据里；主机工具随 SDK 提供。ipk 的
# Installed-Size 由 release 脚本直接读 control，这里只为 apk 写侧车，
# 避免 GitHub Release runner 没有 apk 工具时无法统计。
APK_BIN=$(find staging_dir -type f -path '*/host/bin/apk' -perm -111 2>/dev/null | head -n 1 || true)

apk_arch_of() {
    info=$("$APK_BIN" adbdump "$1" 2>/dev/null) || return 1
    printf '%s\n' "$info" | sed -n 's/^[[:space:]]*arch:[[:space:]]*//p' | head -n 1
}

# APK 的下载路径由 apk 元数据里的 name/version/arch 拼成；这里按实际 arch
# 补文件名后缀，而不是假设“所有 appdpi- 开头的 apk 都是核心包”。这样通用包
# 会得到 -noarch.apk，核心包会得到自己的平台后缀，已有正确后缀不会重复追加。
normalize_apk_name() {
    base=$(basename "$1")
    case "$base" in
        *.apk) ;;
        *)
            printf '%s\n' "$base"
            return 0
            ;;
    esac
    arch=$(apk_arch_of "$1") || {
        echo "无法读取 APK 元数据：$1" >&2
        exit 1
    }
    [ -n "$arch" ] || {
        echo "APK 元数据缺少 arch：$1" >&2
        exit 1
    }
    if [ "$MODE" = common ] && [ "$arch" != noarch ]; then
        echo "通用包 APK 的架构应为 noarch，实际为 $arch：$1" >&2
        exit 1
    fi
    if [ "$MODE" = core ] && [ -n "$TARGET_ARCH" ] && [ "$arch" != "$TARGET_ARCH" ]; then
        echo "核心包 APK 的架构应为 $TARGET_ARCH，实际为 $arch：$1" >&2
        exit 1
    fi
    case "$base" in
        *-"$arch".apk) printf '%s\n' "$base" ;;
        *) printf '%s\n' "${base%.apk}-${arch}.apk" ;;
    esac
}

write_size_sidecar() {
    src=$1
    name=$2
    case "$name" in
        *.apk)
            [ -n "$APK_BIN" ] || {
                echo "找不到 SDK 的 apk 工具，无法统计 $name 的安装体积" >&2
                exit 1
            }
            info=$("$APK_BIN" adbdump "$src" 2>/dev/null) || {
                echo "无法读取 APK 元数据：$src" >&2
                exit 1
            }
            pkg=$(printf '%s\n' "$info" | sed -n 's/^[[:space:]]*name:[[:space:]]*//p' | head -n 1)
            arch=$(printf '%s\n' "$info" | sed -n 's/^[[:space:]]*arch:[[:space:]]*//p' | head -n 1)
            size=$(printf '%s\n' "$info" | sed -n 's/^[[:space:]]*installed-size:[[:space:]]*//p' | head -n 1)
            if [ -z "$pkg" ] || [ -z "$arch" ] || [ -z "$size" ]; then
                echo "APK 元数据缺少 name/arch/installed-size：$src" >&2
                exit 1
            fi
            printf '%s\t%s\t%s\n' "$pkg" "$arch" "$size" > "$OUT/$name.size"
            ;;
    esac
}

collect() {
    for f in $(find bin/packages -type f \( "$@" \) 2>/dev/null); do
        name=$(normalize_apk_name "$f")
        cp -f "$f" "$OUT/$name"
        write_size_sidecar "$f" "$name"
        printf '    %s  %s\n' "$(du -h "$f" | cut -f1)" "$name"
        n=$((n + 1))
    done
}

# 把 appdpi-lite 与它运行时需要的 4 个包打成一个扁平 zip，供社区固件离线安装。
# 依赖包可能分处 bin/packages（libpcap1、zlib）与 bin/targets/*/packages
# （libgcc1），所以统一从 bin/ 搜索；apk 侧车只给 Release 体积统计用，不进 zip。
package_lite_bundle() {
    lite_pkg=""
    for f in "$OUT"/appdpi-lite_*.ipk "$OUT"/appdpi-lite-[0-9]*.apk; do
        [ -f "$f" ] || continue
        lite_pkg=$f
        break
    done
    [ -n "$lite_pkg" ] || {
        echo "缺少 appdpi-lite 包，无法生成依赖压缩包" >&2
        exit 1
    }

    base=$(basename "$lite_pkg")
    case "$base" in
        *.apk)
            ext=apk
            arch=$(apk_arch_of "$lite_pkg") || {
                echo "无法读取 appdpi-lite 的 APK 架构：$lite_pkg" >&2
                exit 1
            }
            rest=${base#appdpi-lite-}
            suffix="-${arch}.apk"
            case "$rest" in
                *"$suffix") version=${rest%"$suffix"} ;;
                *)
                    echo "无法从文件名解析 appdpi-lite 版本：$base" >&2
                    exit 1
                    ;;
            esac
            ;;
        *.ipk)
            ext=ipk
            rest=${base#appdpi-lite_}
            rest=${rest%.ipk}
            version=${rest%%_*}
            arch=${rest#*_}
            [ -n "$version" ] && [ "$version" != "$rest" ] && [ -n "$arch" ] || {
                echo "无法从文件名解析 appdpi-lite 版本或架构：$base" >&2
                exit 1
            }
            ;;
        *)
            echo "未知的 appdpi-lite 包格式：$base" >&2
            exit 1
            ;;
    esac
    [ -n "$version" ] && [ -n "$arch" ] || {
        echo "无法从包名解析 appdpi-lite 版本或架构：$base" >&2
        exit 1
    }

    find_dep() {
        find bin -type f -name "$1" ! -name '*-dev*' ! -name '*-dbg*' \
            2>/dev/null | LC_ALL=C sort | head -n 1
    }
    libpcap=$(find_dep "libpcap1*.${ext}")
    zlib_pkg=$(find_dep "zlib*.${ext}")
    libgcc=$(find_dep "libgcc1*.${ext}")

    [ -n "$libpcap" ] || {
        echo "缺少运行时依赖包：libpcap1（${ext}）" >&2
        exit 1
    }
    [ -n "$zlib_pkg" ] || {
        echo "缺少运行时依赖包：zlib（${ext}）" >&2
        exit 1
    }
    [ -n "$libgcc" ] || {
        echo "缺少运行时依赖包：libgcc1（${ext}）" >&2
        exit 1
    }

    zip_name="appdpi-lite-${version}-${arch}-${ext}.zip"
    zip_path="$OUT/$zip_name"
    python3 - "$zip_path" "$lite_pkg" "$libpcap" "$zlib_pkg" "$libgcc" <<'PY' || exit 1
import sys
import zipfile
from pathlib import Path

out = Path(sys.argv[1])
inputs = [Path(arg) for arg in sys.argv[2:]]
for path in inputs:
    if not path.is_file():
        raise SystemExit(f"缺少依赖压缩包输入：{path}")

with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
    for path in inputs:
        archive.write(path, arcname=path.name)
PY
    printf '    %s  %s（依赖压缩包）\n' "$(du -h "$zip_path" | cut -f1)" "$zip_name"
}

if [ "$MODE" = common ]; then
    # 通用包必须以 _all 结尾；明确排除 appdpi_ 核心包。APK 文件名由上面的
    # normalize_apk_name() 按元数据补成 <name>-<version>-noarch.apk。
    collect -name 'appdpi-rulepack*.ipk' -o -name 'appdpi-rulepack*.apk' \
        -o -name 'appdpi-urlpack*.ipk' -o -name 'appdpi-urlpack*.apk' \
        -o -name 'appdpi-cdn*.ipk' -o -name 'appdpi-cdn*.apk' \
        -o -name 'appdpi-oui*.ipk' -o -name 'appdpi-oui*.apk' \
        -o -name 'appdpi-geoip-*.ipk' -o -name 'appdpi-geoip-*.apk' \
        -o -name 'luci-app-appdpi_*.ipk' -o -name 'luci-app-appdpi-*.apk' \
        -o -name 'luci-app-appdpi-lite_*.ipk' -o -name 'luci-app-appdpi-lite-*.apk' \
        -o -name 'luci-i18n-appdpi*.ipk' -o -name 'luci-i18n-appdpi*.apk'
elif [ "$MODE" = core ]; then
    # 24.10 (ipk) 与 25.12 (apk) 的核心包文件名不同：apk 用连字符，
    # 且版本号以数字开头；不要用 appdpi-* 以免把通用包也算进来。
    # 完整版与精简版都要收集，并保留各自的架构后缀。
    collect -name 'appdpi_*.ipk' -o -name 'appdpi-lite_*.ipk' \
        -o -name 'appdpi-[0-9]*.apk' -o -name 'appdpi-lite-[0-9]*.apk'
else
    collect -name 'appdpi*.ipk' -o -name 'appdpi*.apk' \
        -o -name 'luci-app-appdpi*.ipk' -o -name 'luci-app-appdpi*.apk' \
        -o -name 'luci-i18n-appdpi*.ipk' -o -name 'luci-i18n-appdpi*.apk'
fi

[ "$n" -gt 0 ] || { echo "没有产出任何包" >&2; exit 1; }
if [ "$MODE" != common ]; then
    echo "==> 打包 appdpi-lite 依赖压缩包"
    package_lite_bundle
fi
echo "    共 $n 个包"
