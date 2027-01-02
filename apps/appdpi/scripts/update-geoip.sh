#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# 下载并安装地理库：ip2region v4/v6/精简双栈、纯真 qqwry、ZX IPv6。
#
# 数据来自 appdpi-data 的 Release。每个库是一个独立的数据包
# （appdpi-geoip-ip2region-v4 等），脚本只做三件事：下载包文件、交给
# opkg/apk 安装、装完重启采集进程。
#
# 为什么不直接替换文件：数据文件属于包之后，包管理器才知道装着哪个版本，
# 升级、回滚、remove 才有意义。脚本直接改文件会让记账与实际内容对不上——
# 升级主包时被旧内容盖回去，或者 remove 之后文件还留在磁盘上。
#
# 下载走三档代理（见 pkg-install.sh 的 pkg_urls）：gh-proxy → ghfast → 直连，
# 任一成功即停。包内是已经解好的库文件，所以 zxipv6wry 不再需要设备上装 7z。
#
# 用法：
#   update-geoip.sh [-4|-6] [-a] [-d 目录] [-f] [-q] [-s] [-l] [-o 名称] [-b]
#     -4      只更新 IPv4 库（默认）
#     -6      只更新 IPv6 库
#     -a      更新全部库
#     -d 目录 数据库目录，默认 /etc/appdpi/geoip（只影响校验与 -s 的显示）
#     -f      强制重装（跳过「已是最新」判断）
#     -q      静默，只输出错误
#     -s      只打印数据库状态，不下载
#     -l      列出全部库及其体积，不下载
#     -o 名称 只更新指定库，可逗号分隔（如 -o ip2region_v4,qqwry）
#     -b      后台执行，进度写状态文件（面板用）
#
# 装完会重启采集进程：--geoip 是启动参数，reload 不生效。重启会清零已累积的
# 统计，所以只在真的装了新版本时才重启。
#
# 退出码：0 成功或已是最新；1 下载/安装/校验/重启失败；2 参数错误。
#
# 面板的「地理库」一节只调它的 -l 列清单；库文件本身随 appdpi-geoip-*
# 软件包升级。格式规范与查询实现见 src/geoip.h。

set -u

DB_DIR="/etc/appdpi/geoip"
FORCE=0
QUIET=0
STATUS_ONLY=0
LIST_ONLY=0
BG=0
CHANGED=0
STATE_FILE="${APPDI_GEOIP_STATE:-/var/run/appdpi/geoip-update.state}"
PICK=""   # 空表示用默认集合

# 下载与安装的暂存目录。放 /tmp（tmpfs）：37MB 的包在 overlay 上再留一份
# 拷贝，小 flash 设备会直接写满。
WORK_BASE="${APPDI_GEOIP_TMP:-/tmp}"
WORK=""

# 包的下载、版本判断、安装都在这里，两个更新脚本共用。
_sdir="$(dirname "$0")"
if [ ! -f "$_sdir/pkg-install.sh" ]; then
    printf 'E: 找不到 %s/pkg-install.sh\n' "$_sdir" >&2
    exit 1
fi
# shellcheck source=scripts/pkg-install.sh
. "$_sdir/pkg-install.sh"

# 库清单。顺序即「-l」的显示顺序，也是「-a」的安装顺序。
DB_ALL="ip2region_v4 ip2region_v6 ip2region_lite qqwry zxipv6wry"

db_file() {
    case "$1" in
    ip2region_v4) echo "ip2region_v4.xdb" ;;
    ip2region_v6) echo "ip2region_v6.xdb" ;;
    ip2region_lite) echo "ip2region_lite.aglt" ;;
    qqwry) echo "qqwry.dat" ;;
    zxipv6wry) echo "zxipv6wry.db" ;;
    esac
}

# 库名 → 发布包名。资产名是「包名.扩展名」，扩展名按设备上的包管理器选。
db_pkg() {
    case "$1" in
    ip2region_v4) echo "appdpi-geoip-ip2region-v4" ;;
    ip2region_v6) echo "appdpi-geoip-ip2region-v6" ;;
    ip2region_lite) echo "appdpi-geoip-ip2region-lite" ;;
    qqwry) echo "appdpi-geoip-qqwry" ;;
    zxipv6wry) echo "appdpi-geoip-zxipv6wry" ;;
    esac
}

db_size() {
    case "$1" in
    ip2region_v4) echo "约 11MB" ;;
    ip2region_v6) echo "约 37MB" ;;
    ip2region_lite) echo "约 2.7MB" ;;
    qqwry) echo "约 27MB" ;;
    # 和别的库同口径：只写装好之后占多大。包体积（约 600KB）不写进这一栏——
    # 它是「下载多大」，不是「这个库多大」，混在体积栏里会让用户以为要下 2.6MB，
    # 或者以为只占 600KB。
    zxipv6wry) echo "约 2.6MB" ;;
    esac
}

db_what() {
    case "$1" in
    ip2region_v4) echo "全球 IPv4，中英混合，Apache-2.0" ;;
    ip2region_v6) echo "全球 IPv6，中英混合，Apache-2.0" ;;
    ip2region_lite) echo "全球 IPv4+IPv6 精简版（国内省+运营商，海外国家），Apache-2.0" ;;
    qqwry) echo "国内 IPv4 更细，GBK，免费" ;;
    zxipv6wry) echo "ZX IPv6 库，IPv6 归属最细" ;;
    esac
}

log() {
    [ "$QUIET" -eq 1 ] || printf '%s\n' "$*"
}

die() {
    printf 'E: %s\n' "$*" >&2
    exit 1
}

while getopts "46abd:fqlo:s" opt; do
    case "$opt" in
    4) PICK="${PICK:+$PICK,}ip2region_v4" ;;
    6) PICK="${PICK:+$PICK,}ip2region_v6" ;;
    a) PICK="$DB_ALL" ;;
    b) BG=1 ;;
    d) DB_DIR="$OPTARG" ;;
    f) FORCE=1 ;;
    q) QUIET=1 ;;
    l) LIST_ONLY=1 ;;
    o) PICK="$OPTARG" ;;
    s) STATUS_ONLY=1 ;;
    *) exit 2 ;;
    esac
done

[ -n "$PICK" ] || PICK="ip2region_v4"

# 展开成空格分隔的列表，顺便校验名字。
# 逗号和空格都当分隔符：-o 用逗号分隔用户输入，-a 直接取 DB_ALL 的空格列表。
TARGETS=""
_old_ifs="$IFS"
IFS=", "
for _n in $PICK; do
    IFS="$_old_ifs"
    [ -n "$_n" ] || continue
    _known=0
    for _k in $DB_ALL; do
        [ "$_n" = "$_k" ] && _known=1
    done
    if [ "$_known" -eq 0 ]; then
        printf 'E: 未知的库 "%s"，用 -l 查看可选列表\n' "$_n" >&2
        exit 2
    fi
    TARGETS="$TARGETS $_n"
    IFS=", "
done
IFS="$_old_ifs"
TARGETS="$(printf '%s' "$TARGETS" | sed 's/^ *//')"
[ -n "$TARGETS" ] || {
    printf 'E: 没有指定任何库\n' >&2
    exit 2
}

if [ "$LIST_ONLY" -eq 1 ]; then
    # 用 TAB 分列，不用空格对齐：体积一栏里会出现空格和括号，按宽度补空格的
    # 对齐方式会让调用方切错列——这一栏的内容会整段跑到「说明」里去。
    printf '%s\t%s\t%s\n' "名称" "体积" "说明"
    for _k in $DB_ALL; do
        printf '%s\t%s\t%s\n' "$_k" "$(db_size "$_k")" "$(db_what "$_k")"
    done
    printf '\n默认只装 ip2region_v4。用 -o 名称[,名称] 指定，或 -a 装全部。
每个库是一个数据包（appdpi-geoip-*.<ipk|apk>），更新时下载对应的包并交给
包管理器安装；想一次装齐也可以直接装 appdpi-geoip-* 软件包。\n'
    printf 'OpenWrt 的 flash 通常只有几十 MB 可用，装之前先看一眼 df /overlay。\n'
    exit 0
fi

# appdpi 可执行文件：优先同目录，其次 PATH，最后 OpenWrt 的安装路径。
# 有它就用引擎自己的解析器校验地理库，比只看文件头可信。
APPDFI_BIN=""
find_appdpi() {
    if [ -n "$APPDFI_BIN" ]; then
        return 0
    fi
    # 第一个候选 $(dirname $0)/../appdpi 解析出来正好是 /usr/lib/appdpi 这个
    # 目录本身；目录也带可执行位，只看 -x 会把它当二进制，校验必然失败。
    for c in "$(dirname "$0")/../appdpi" ./appdpi /usr/bin/appdpi /usr/sbin/appdpi; do
        if [ -f "$c" ] && [ -x "$c" ]; then
            APPDFI_BIN="$c"
            return 0
        fi
    done
    if command -v appdpi >/dev/null 2>&1; then
        APPDFI_BIN="$(command -v appdpi)"
        return 0
    fi
    return 1
}

# 校验装好之后的库文件。有 appdpi 时用它的解析器做完整校验，
# 否则退化为头部检查（大小要过最小门槛）。
verify_db() {
    f="$1"
    [ -s "$f" ] || return 1

    if find_appdpi; then
        "$APPDFI_BIN" geoip --db "$f" --info >/dev/null 2>&1
        rc=$?
        # 126/127 是「跑不起来」（缺 libpcap、架构不符、没执行位），不是库坏；
        # 这种机器上退化为看体积，别把装好的包判成失败。
        case $rc in
            0) return 0 ;;
            126 | 127) : ;;
            *) return 1 ;;
        esac
    fi

    size=$(wc -c <"$f" 2>/dev/null || echo 0)
    [ "$size" -ge 524544 ] || return 1
    return 0
}

# 装完重启采集进程：--geoip 是启动参数，reload 不生效。
# 面板那边等的是状态文件，不关心这行日志；定时任务靠它让新库当天生效。
restart_engine() {
    if [ "${APPDI_GEOIP_NO_RESTART:-0}" = 1 ]; then
        log "跳过重启（APPDI_GEOIP_NO_RESTART=1）"
        return 0
    fi
    _init="${APPDI_GEOIP_INIT:-/etc/init.d/appdpi}"
    if [ ! -x "$_init" ]; then
        log "没找到 $_init，跳过重启；新库在下次启动时生效"
        return 0
    fi
    log "重启采集进程…"
    if ! "$_init" restart >/dev/null 2>&1; then
        printf 'E: %s restart 失败，新库要等下次启动才生效\n' "$_init" >&2
        return 1
    fi
    return 0
}

mkdir -p "$DB_DIR" || die "无法创建目录 $DB_DIR"

# 单个库：下载包 → 比版本 → 安装 → 校验装出来的文件。
# 返回 0 表示「装好了」或「已是最新」。
update_one() {
    _name="$1"
    _pkg="$(db_pkg "$_name")"
    _file="$DB_DIR/$(db_file "$_name")"
    _ext="$(pkg_ext)"
    _asset="$_pkg.$_ext"
    _tmp="$WORK/$_asset"

    log "== $_name（包 $_pkg，文件 $_file）"

    _got=0
    for _url in $(pkg_urls "$_asset"); do
        log "  尝试 $_url"
        if pkg_fetch "$_url" "$_tmp" && [ -s "$_tmp" ]; then
            _got=1
            break
        fi
        rm -f "$_tmp"
    done
    if [ "$_got" -ne 1 ]; then
        rm -f "$_tmp"
        printf 'E: %s 的所有下载源都失败，保留现有版本\n' "$_asset" >&2
        return 1
    fi

    _new="$(pkg_file_version "$_tmp" "$_ext")"
    _old="$(pkg_installed_version "$_pkg")"
    # 版本不比已装的新就不动它：重启会清零统计，为一次没有变化的更新、或者
    # 一次降级付这个代价不划算。只比"相不相等"时，线上比设备旧也会装回去。
    # 文件被手工删掉时仍然装回去。
    if [ "$FORCE" -eq 0 ] && [ -s "$_file" ] &&
        ! pkg_version_newer "$_new" "$_old"; then
        if [ -n "$_new" ] && [ "$_new" = "$_old" ]; then
            log "  已是最新（$_new）"
        else
            log "  线上 $_new 不比已装的 ${_old:-无} 新，跳过（-f 可强制重装）"
        fi
        rm -f "$_tmp"
        return 0
    fi
    [ -n "$_new" ] && log "  $_pkg：${_old:-未安装} → $_new"

    if ! pkg_install "$_tmp" "$_pkg"; then
        rm -f "$_tmp"
        return 1
    fi
    rm -f "$_tmp"

    if ! verify_db "$_file"; then
        printf 'E: 装好之后 %s 校验不过（包可能不完整），请重装 %s\n' "$_file" "$_pkg" >&2
        return 1
    fi
    log "  已装 ${_new:-新版本}：$(wc -c <"$_file") 字节"
    CHANGED=1
    return 0
}

# 后台执行：面板通过 LuCI 调外部命令，rpcd 有 30 秒上限，而 IPv6 库接近
# 40 MB，慢网下必然超时被杀，留下半截临时文件。所以开一个脱离会话的副本
# 去下载安装，本体立刻返回，进度落到状态文件上供面板轮询。
if [ "$BG" -eq 1 ]; then
    mkdir -p "$(dirname "$STATE_FILE")" 2>/dev/null || true
    printf 'running %s\n' "$(date +%s)" >"$STATE_FILE"
    _args=""
    [ -n "$PICK" ] && _args="$_args -o $PICK"
    _args="$_args -d $DB_DIR"
    [ "$FORCE" -eq 1 ] && _args="$_args -f"
    _log="$STATE_FILE.log"
    (
        # shellcheck disable=SC2086
        if "$0" $_args -q >"$_log" 2>&1; then
            printf 'ok %s %s\n' "$(date +%s)" "$PICK" >"$STATE_FILE"
        else
            printf 'fail %s %s\n' "$(date +%s)" "$PICK" >"$STATE_FILE"
        fi
    ) </dev/null >/dev/null 2>&1 &
    exit 0
fi

if [ "$STATUS_ONLY" -eq 1 ]; then
    for _name in $TARGETS; do
        _file="$DB_DIR/$(db_file "$_name")"
        _ver="$(pkg_installed_version "$(db_pkg "$_name")")"
        if [ ! -f "$_file" ]; then
            log "$_file  不存在（包 $(db_pkg "$_name") 未装）"
            continue
        fi
        log "$_file  包版本 ${_ver:-未知}"
        if find_appdpi; then
            "$APPDFI_BIN" geoip --db "$_file" --info
        fi
    done
    exit 0
fi

# 连点按钮会起多个后台任务，它们同时往同一个暂存目录里写，谁也校验不过。
# 这里用一把锁把下载与安装串起来，抢不到的那个直接报给前端，不闷头跑。
LOCK_FILE="${STATE_FILE}.lock"
# 状态目录平时由引擎建（/var/run/appdpi），引擎没跑或刚装完时还不存在，
# 不先建出来锁文件就打不开，更新会直接失败。
mkdir -p "$(dirname "$STATE_FILE")" 2>/dev/null || true
if command -v flock >/dev/null 2>&1; then
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        # 抢不到锁说明确实有任务在跑，它收尾时会写状态。这里什么都别写，
        # 否则会把那个任务的 running 覆盖成 fail，前端提前报失败。
        printf 'E: 已经有一个更新任务在跑，等它结束再来\n' >&2
        exit 1
    fi
fi

mkdir -p "$WORK_BASE" 2>/dev/null || true
WORK="$WORK_BASE/.appdpi-geoip.$$"
rm -rf "$WORK"
mkdir -p "$WORK" || die "建不出暂存目录 $WORK"
trap 'rm -rf "$WORK"' EXIT INT TERM

_fail=0
for _name in $TARGETS; do
    update_one "$_name" || _fail=1
done

if [ "$_fail" -ne 0 ]; then
    exit 1
fi

if [ "$CHANGED" -eq 1 ]; then
    restart_engine || exit 1
else
    log "全部已是最新，不重启采集进程"
fi

log "完成。多个库的查询顺序由 --db 的给出次序决定，见 docs/configuration.md。"
exit 0
