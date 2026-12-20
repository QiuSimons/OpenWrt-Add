#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# 从 appdpi-data 的 Release 取数据包，交给系统包管理器装上。
#
# 为什么改成装包：CDN 库与地理库现在各自是独立的软件包（appdpi-cdn、
# appdpi-geoip-*），只有走 opkg/apk 安装，包管理器才知道装的是哪个版本、
# 升级时该不该覆盖。脚本直接改文件会让记账与实际内容对不上——升级主包时被
# 旧内容盖回去，或者 remove 之后文件还留在磁盘上。
#
# 本文件被 update-geoip.sh 与 data-update.sh 用 . 引入，不单独执行，所以只
# 定义函数、不留副作用。只用 POSIX sh：OpenWrt 的 /bin/sh 是 busybox ash。

# 发布仓库。资产名是「包名.扩展名」，如 appdpi-geoip-qqwry.ipk。
APPDI_DATA_REPO="${APPDI_DATA_REPO:-appdpi/appdpi-data}"

# 只走一个源（file:// 目录或局域网 http），离线验证用；置空走下面三档。
APPDI_DATA_MIRROR="${APPDI_DATA_MIRROR:-}"

# 包扩展名与包管理器。25.12 起是 apk，24.10 及以前是 opkg/ipk。
# 都允许外部指定，便于在一种系统上验证另一种格式（CI 里也这么用）。
pkg_ext() {
    if [ -n "${APPDI_PKG_EXT:-}" ]; then
        printf '%s\n' "$APPDI_PKG_EXT"
    elif command -v apk >/dev/null 2>&1; then
        printf 'apk\n'
    else
        printf 'ipk\n'
    fi
}

pkg_mgr() {
    if [ -n "${APPDI_PKG_MGR:-}" ]; then
        printf '%s\n' "$APPDI_PKG_MGR"
    elif command -v apk >/dev/null 2>&1; then
        printf 'apk\n'
    else
        printf 'opkg\n'
    fi
}

# 资产地址：两个国内可用的 GitHub 中转折 + 直连，任一成功即停。
# gh-proxy 与 ghfast 都是纯回源中转（直接返回 200/206，不再 302 到
# release-assets.githubusercontent.com），实测比直连稳。
pkg_urls() {
    if [ -n "$APPDI_DATA_MIRROR" ]; then
        printf '%s/%s\n' "$APPDI_DATA_MIRROR" "$1"
        return 0
    fi
    printf 'https://gh-proxy.com/https://github.com/%s/releases/latest/download/%s\n' \
        "$APPDI_DATA_REPO" "$1"
    printf 'https://ghfast.top/https://github.com/%s/releases/latest/download/%s\n' \
        "$APPDI_DATA_REPO" "$1"
    printf 'https://github.com/%s/releases/latest/download/%s\n' \
        "$APPDI_DATA_REPO" "$1"
}

# 下载到目标文件。下载器优先级：curl → GNU wget → busybox wget → uclient-fetch。
# BusyBox 的 wget 不认 --connect-timeout 这类 GNU 长选项，带上就直接报错退出，
# 表现为所有下载源都失败；有 --version 的才是 GNU wget。
pkg_fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --max-time 900 -o "$2" "$1" 2>/dev/null
    elif command -v wget >/dev/null 2>&1; then
        if wget --version >/dev/null 2>&1; then
            wget -q -O "$2" --connect-timeout=15 --read-timeout=600 "$1" 2>/dev/null
        else
            # -T 在这里是连接与读的超时上限；给五分钟，慢网下也够下载一个库
            wget -q -O "$2" -T 300 "$1" 2>/dev/null
        fi
    elif command -v uclient-fetch >/dev/null 2>&1; then
        uclient-fetch -q -T 300 -O "$2" "$1" 2>/dev/null
    else
        printf 'E: 没有可用的下载工具（curl / wget / uclient-fetch）\n' >&2
        return 1
    fi
}

# 包文件里的版本号。取不到就返回空——调用方按「不知道版本」处理，照样装。
pkg_file_version() {
    case "${2:-$(pkg_ext)}" in
    apk)
        # ADB 格式不是 tar，读不了元信息，只能问 apk 自己。老一点的 apk
        # 没有 adbdump 时返回空，调用方退化成「每次都装」。
        command -v apk >/dev/null 2>&1 || return 0
        apk adbdump "$1" 2>/dev/null | sed -n 's/^ *version: *//p' | head -n 1
        ;;
    *)
        # ipk 是 ar 归档，里面是 control.tar.gz。opkg-build 写的成员名带
        # ./ 前缀，自己打的包可能没有，两种都试；control 本身也同理。
        for _m in ./control.tar.gz control.tar.gz; do
            for _c in ./control control; do
                _v=$(tar -xzOf "$1" "$_m" 2>/dev/null |
                    tar -xzO "$_c" 2>/dev/null |
                    sed -n 's/^Version: *//p' | head -n 1)
                [ -n "$_v" ] && {
                    printf '%s\n' "$_v"
                    return 0
                }
            done
        done
        ;;
    esac
}

# 已经装着的版本号；没装则为空。
pkg_installed_version() {
    case "$(pkg_mgr)" in
    apk)
        # apk 3 里带包名调用 apk info 是「描述这个包」，输出的是描述文字，不是
        # 版本；列已装版本要用 apk list -I <名字>（「包名-版本 架构 {…}」）或
        # 不带参数的 apk info -v（每行「包名-版本」）。先试前者，取不到再扫后者。
        # 版本号按已知的包名前缀切——包名本身带连字符，从右边切不靠谱。
        _v=$(apk list -I "$1" 2>/dev/null | awk 'NR == 1 { print $1 }')
        [ -n "$_v" ] ||
            _v=$(apk info -v 2>/dev/null | awk -v n="$1" 'index($0, n "-") == 1' | head -n 1)
        printf '%s\n' "${_v#"$1"-}"
        ;;
    *)
        opkg status "$1" 2>/dev/null | sed -n 's/^Version: *//p' | head -n 1
        ;;
    esac
}

# 数据包版本比较。版本形如 <YYYY.MM.DD>-r<N>（规则见 openwrt/data-version.mk，
# 与 appdpi-data 的 scripts/version.sh 同一套）。
#
#   pkg_version_newer <候选> <已装>   候选比已装新时返回 0
#
# 只判「谁更新」，不判相等：调用方各自决定同版本要不要重装（-f 强制）。
# 认不出的写法（手工装的老包、上游改过名的）一律返回 0——宁可重装一次，
# 也不要因为比较不出来而把新数据挡在外面；重装的代价只是重启一次采集进程。
pkg_version_newer() {
    _cand=$1
    _have=$2

    [ -n "$_cand" ] || return 1
    [ -n "$_have" ] || return 0
    [ "$_cand" = "$_have" ] && return 1

    _cd=${_cand%%-r*}
    _cr=${_cand#*-r}
    [ "$_cr" = "$_cand" ] && _cr=0
    _hd=${_have%%-r*}
    _hr=${_have#*-r}
    [ "$_hr" = "$_have" ] && _hr=0

    case $_cd in
    [0-9][0-9][0-9][0-9].[0-9][0-9].[0-9][0-9]) ;;
    *) return 0 ;;
    esac
    case $_hd in
    [0-9][0-9][0-9][0-9].[0-9][0-9].[0-9][0-9]) ;;
    *) return 0 ;;
    esac

    # 日期先比：去点拼成 20261120 这种整数，天然按大小排
    _cn=$(printf '%s' "$_cd" | tr -d '.')
    _hn=$(printf '%s' "$_hd" | tr -d '.')
    if [ "$_cn" -ne "$_hn" ]; then
        [ "$_cn" -gt "$_hn" ]
        return $?
    fi

    # 同一天再比序号（r9 < r10，按数字比不是按字符串比）
    case $_cr in '' | *[!0-9]*) return 0 ;; esac
    case $_hr in '' | *[!0-9]*) return 0 ;; esac
    [ "$_cr" -gt "$_hr" ]
}

# 装一个本地包文件。$1 包文件，$2 包名。
#   opkg：--force-reinstall 让同版本重装也生效，--force-downgrade 让版本回退
#         也生效（发布仓库按数据日期给版本，正常只会升，回退是手工操作）。
#   apk ：未签名包必须 --allow-untrusted；同版本重装要 --force-reinstall。
#         apk 3 没有 --force-downgrade 这个开关，但 --force-reinstall 本身就接受
#         更低的版本（实测 2099.1.1 → 2026.11.19-r3 直接装进去了），所以回退也
#         走同一条命令，不必先 apk del。
pkg_install() {
    case "$(pkg_mgr)" in
    apk)
        _out=$(apk add --allow-untrusted --force-reinstall "$1" 2>&1) && return 0
        printf '%s\n' "$_out" >&2
        printf 'E: 装 %s 失败（包名 %s）\n' "$1" "$2" >&2
        return 1
        ;;
    *)
        _out=$(opkg install --force-reinstall --force-downgrade "$1" 2>&1) && return 0
        printf '%s\n' "$_out" >&2
        printf 'E: 装 %s 失败\n' "$1" >&2
        return 1
        ;;
    esac
}
