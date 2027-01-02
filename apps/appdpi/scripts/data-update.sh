#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# 从数据发布包更新 CDN 库与地理库。
#
# 数据包由 appdpi/appdpi-data 的 CI 发布，资产名是**固定别名**（不带版本号），
# 每次发布覆盖同名资产，所以 latest/download/<别名> 取到的永远是当前版本。
#
# 更新方式是**用包管理器装包**：CDN 库与地理库各自是独立的软件包
# （appdpi-cdn、appdpi-geoip-*），脚本只负责下载包、交给 opkg/apk 安装、重启
# 采集进程。脚本直接替换文件会让包管理器记账与实际内容对不上——升级主包时被
# 旧内容盖回去，或者 remove 之后文件还在磁盘上。下载走三档代理，见
# pkg-install.sh。
#
# 规则库不在这里更新：它是独立的软件包 appdpi-rulepack（openwrt/appdpi-rulepack/），
# 跟着上游 规则库 走自己的版本号，升级/回滚都走包管理器，与引擎分开。
#
# 用法：
#   data-update.sh --versions
#     只列出已安装的 appdpi-* 数据包「包名<TAB>版本号」，供面板展示真实
#     版本号；零网络、零写盘
#   data-update.sh <target> [-b] [-f] [-q]
#     target    cdn       只更新 CDN 库（路径取 appdpi.cdn.file）
#               geoip     只更新地理库（交给 update-geoip.sh -a）
#               all       以上两者
#     -b        后台执行，进度写状态文件供面板轮询，本体立刻返回
#     -f        强制重装（跳过「已是最新」判断）
#     -q        静默，只输出错误
#
# 为什么必须重启：--cdn / --geoip 都是启动参数，SIGHUP 只重载策略、对象与
# 通道，不改启动参数（见 openwrt/appdpi/files/appdpi.init 的 reload_service 注释）。
# 重启会清零已累积的统计，面板上已注明。
#
# 状态文件：<running|ok|fail> <时间戳> <target> <detail>，供面板轮询。
#   ok 的 detail：updated（装过包并重启）/ uptodate（全部已是最新，未重启）
#   fail 的 detail：path / download / verify / install / restart / rules
#
# 退出码：0 成功或已是最新；1 下载/校验/安装/重启失败；2 参数错误。
#
# 门禁见 AGENTS.md；本地离线验证的做法见 docs/install.md 的「更新数据文件」。

set -u

# 快速只读子模式：只输出已安装的 appdpi-* 数据包「包名<TAB>版本号」。
# 面板打开设置页时用它拿数据包真实版本，要求零网络、零写盘，所以放在参数
# 解析最前面，不依赖 pkg-install.sh，也不碰后面任何状态文件。
if [ "${1:-}" = "--versions" ]; then
    if command -v apk >/dev/null 2>&1; then
        # apk list --installed 每行首列形如 appdpi-cdn-2027.01.01-r1，
        # 末尾两段是 <版本>-r<release>，其余是包名（包名本身带连字符）。
        apk list --installed 2>/dev/null | awk '
            $1 ~ /^appdpi-/ {
                n = split($1, f, "-")
                if (n >= 4 && f[n] ~ /^r[0-9]+$/ &&
                    f[n - 1] ~ /^[0-9][0-9.]*$/) {
                    name = f[1]
                    for (i = 2; i <= n - 2; i++)
                        name = name "-" f[i]
                    printf "%s\t%s-%s\n", name, f[n - 1], f[n]
                }
            }'
    elif command -v opkg >/dev/null 2>&1; then
        # opkg list-installed 每行是「包名 - 版本号」。
        opkg list-installed 2>/dev/null | awk '
            /^appdpi-/ && $2 == "-" { printf "%s\t%s\n", $1, $3 }'
    fi
    exit 0
fi

# CDN 包安装到的路径（包内 layout 固定，改它要改 appdpi-data 的包定义）。
CDN_PKG_PATH="/etc/appdpi/cdn.txt"

TARGET=""
FORCE=0
QUIET=0
BG=0
REPLACED=""
REASON="unknown"
DETAIL=""
WORK=""
GEOIP_RAN=0

log() {
    [ "$QUIET" -eq 1 ] || printf '%s\n' "$*"
}

die() {
    printf 'E: %s\n' "$*" >&2
    exit 1
}

usage() {
    printf '用法: data-update.sh <cdn|geoip|all> [-b] [-f] [-q]\n' >&2
}

# 包的下载、版本判断、安装都在这里，与 update-geoip.sh 共用。
_sdir="$(dirname "$0")"
if [ ! -f "$_sdir/pkg-install.sh" ]; then
    printf 'E: 找不到 %s/pkg-install.sh\n' "$_sdir" >&2
    exit 1
fi
# shellcheck source=scripts/pkg-install.sh
. "$_sdir/pkg-install.sh"

# 选项与 target 都手写循环解析：getopts 碰到第一个非选项就停，
# `data-update.sh cdn -b` 这种「target 在前」的写法会解析不到 -b。
for _a in "$@"; do
    case "$_a" in
    -b) BG=1 ;;
    -f) FORCE=1 ;;
    -q) QUIET=1 ;;
    -*) usage; exit 2 ;;
    *)
        [ -z "$TARGET" ] || {
            printf 'E: 只能指定一个 target\n' >&2
            exit 2
        }
        TARGET="$_a"
        ;;
    esac
done

case "$TARGET" in
cdn | geoip) TARGETS="$TARGET" ;;
all) TARGETS="cdn geoip" ;;
*) usage; exit 2 ;;
esac

# 目标路径一律以 UCI 为准：面板上改过的路径才是引擎实际读取的那个，
# 硬编码 /etc/appdpi/... 会在用户改过路径之后往没人读的地方写文件。
# 取不到时用 appdpi.config / appdpi.init 里的同一个默认值。
uci_get() {
    _v=""
    if command -v uci >/dev/null 2>&1; then
        _v=$(uci -q get "$1" 2>/dev/null)
    fi
    [ -n "$_v" ] || _v="$2"
    printf '%s' "$_v"
}

# cdn.file 留空表示「不标 CDN」，此时没有落点，更新直接报错比往默认路径
# 硬写更合适：写进去也没人读，用户却会以为更新成功了。
CDN_FILE="${APPDI_DATA_CDN-$(uci_get appdpi.cdn.file '')}"
STATUS_FILE="${APPDI_DATA_STATUS-$(uci_get appdpi.main.output /var/run/appdpi/status.json)}"
STATE_FILE="${APPDI_DATA_STATE:-/var/run/appdpi/data-update.state}"
LOG_FILE="$STATE_FILE.log"
# 重启后等多久读状态文档。引擎按 --report（默认 5 秒）周期写，8 秒内必有一份。
WAIT_S="${APPDI_DATA_WAIT:-8}"
case "$WAIT_S" in '' | *[!0-9]*) WAIT_S=8 ;; esac
# 重启命令可替换，供离线验证用（本机没有 /etc/init.d/appdpi）
INIT="${APPDI_DATA_INIT:-/etc/init.d/appdpi}"
# 下载与安装的暂存目录。放 /tmp（tmpfs）：37MB 的包在 overlay 上再留一份
# 拷贝，小 flash 设备会直接写满。
WORK_BASE="${APPDI_DATA_TMP:-/tmp}"

# ---- 校验 ----
# CDN 库：至少 300 条「s<TAB>引擎<TAB>后缀」或「r<TAB>引擎<TAB>正则」。
# 现在的库是 325 条；门槛放到 300 是为了容忍上游小幅删条目，同时挡住
# 「装进来的是一份被截断的文件」——那种文件一行有效条目都没有。
verify_cdn() {
    [ -s "$1" ] || return 1
    _n=$(awk -F '\t' '$1 == "s" || $1 == "r" { n++ } END { print n + 0 }' "$1" 2>/dev/null)
    [ "${_n:-0}" -ge 300 ]
}

# 单个数据包：下载 → 比版本 → 安装 → 校验装出来的文件。
# 返回 0 表示「装好了」或「已是最新」（两者由 REPLACED 是否变化区分）。
update_cdn() {
    _pkg="appdpi-cdn"
    _ext="$(pkg_ext)"
    _asset="$_pkg.$_ext"
    _tmp="$WORK/$_asset"
    _dst="$CDN_FILE"

    [ -n "$_dst" ] || {
        printf 'E: cdn.file 为空，引擎不会标 CDN；要更新请先在面板里填路径\n' >&2
        REASON=path
        return 1
    }

    log "== $_asset（目标 $_dst）"

    _ok=""
    for _url in $(pkg_urls "$_asset"); do
        log "  尝试 $_url"
        if pkg_fetch "$_url" "$_tmp" && [ -s "$_tmp" ]; then
            _ok=1
            break
        fi
        rm -f "$_tmp"
    done
    if [ -z "$_ok" ]; then
        printf 'E: %s 的所有下载源都失败，保留现有文件\n' "$_asset" >&2
        REASON=download
        return 1
    fi

    _new="$(pkg_file_version "$_tmp" "$_ext")"
    _old="$(pkg_installed_version "$_pkg")"
    # 按版本号判断要不要装：线上不比已装的新就跳过（重启会清零统计，为一次
    # 没有变化的更新或一次降级付这个代价不划算）。以前只比"相不相等"，
    # 线上比设备旧时照样会装回去。文件被手工删掉时仍然装回去。
    if [ "$FORCE" -eq 0 ] && [ -s "$_dst" ] &&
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

    # 装之前留一份：重启后引擎起不来时靠它回滚（见 rollback）。cdn.txt 只有
    # 十几 KB，留一份不心疼。
    if [ -f "$_dst" ]; then
        cp -f "$_dst" "$_dst.bak" || {
            printf 'E: 无法备份 %s\n' "$_dst" >&2
            REASON=install
            rm -f "$_tmp"
            return 1
        }
    fi

    if ! pkg_install "$_tmp" "$_pkg"; then
        rm -f "$_tmp"
        REASON=install
        return 1
    fi
    rm -f "$_tmp"

    # 用户把 cdn.file 改到别处时，包里的文件仍然落在默认路径：拷过去，
    # 保持「面板上填哪个路径，引擎就读哪个文件」。
    if [ "$_dst" != "$CDN_PKG_PATH" ]; then
        log "  cdn.file 不是默认路径，把 $CDN_PKG_PATH 拷到 $_dst"
        mkdir -p "$(dirname "$_dst")" || {
            REASON=install
            return 1
        }
        cp -f "$CDN_PKG_PATH" "$_dst.new.$$" && mv -f "$_dst.new.$$" "$_dst" || {
            rm -f "$_dst.new.$$"
            printf 'E: 无法写入 %s\n' "$_dst" >&2
            REASON=install
            return 1
        }
    fi

    if ! verify_cdn "$_dst"; then
        printf 'E: %s 校验不过，保留现有文件\n' "$_dst" >&2
        REASON=verify
        return 1
    fi

    REPLACED="$REPLACED $_dst"
    log "  更新完成：$(wc -c <"$_dst") 字节"
    return 0
}

# 地理库交给 update-geoip.sh：四个库、按包安装、各自校验，逻辑不重复一份。
# 这里关掉它的重启（APPDI_GEOIP_NO_RESTART），由本脚本在所有 target 都成功
# 之后统一重启一次——`all` 时不必重启两遍。
run_geoip() {
    _script=""
    for _c in "$(dirname "$0")/update-geoip.sh" /usr/lib/appdpi/update-geoip.sh; do
        if [ -f "$_c" ]; then
            _script="$_c"
            break
        fi
    done
    if [ -z "$_script" ]; then
        printf 'E: 找不到 update-geoip.sh\n' >&2
        REASON=install
        return 1
    fi

    log "== 地理库（交给 update-geoip.sh -a）"
    _args="-a -q"
    [ "$FORCE" -eq 1 ] && _args="$_args -f"
    # shellcheck disable=SC2086
    if ! APPDI_GEOIP_NO_RESTART=1 sh "$_script" $_args; then
        REASON=install
        return 1
    fi
    GEOIP_RAN=1
    return 0
}

# 重启后读状态文档里的规则数。0 或取不到都当 0。
read_rules() {
    if [ ! -f "$STATUS_FILE" ]; then
        echo 0
        return 0
    fi
    if command -v jsonfilter >/dev/null 2>&1; then
        _r=$(jsonfilter -e '@.meta.rules' <"$STATUS_FILE" 2>/dev/null)
        case "${_r:-}" in
        '' | *[!0-9]*) _r=0 ;;
        esac
        echo "$_r"
        return 0
    fi
    # 没有 jsonfilter（非 OpenWrt 环境）时退回文本提取：状态文档是引擎自己
    # 写的固定格式，第一个 "rules" 就是 meta 里的那个。
    _r=$(sed -n 's/.*"rules"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' \
        "$STATUS_FILE" 2>/dev/null | head -n 1)
    echo "${_r:-0}"
}

# 重启并确认引擎真的载出了规则。
#
# cdn 与 geoip 加载失败只打一条告警，不连累采集（src/main.c 里两处都是只记
# 日志），所以正常情况下数据更新不会把引擎搞挂。这条检查留着当兜底：重启后
# meta.rules 为 0 说明引擎整体起不来了（典型原因是规则库文件缺失或损坏——
# 它现在由 appdpi-rulepack 包提供），此时回滚这次换上去的文件并报出来，
# 比留一个「更新成功」的假象好。
restart_and_verify() {
    log "重启采集进程（--cdn / --geoip 都是启动参数，reload 不生效）…"
    if ! "$INIT" restart >/dev/null 2>&1; then
        printf 'E: %s restart 失败\n' "$INIT" >&2
        REASON=restart
        return 1
    fi
    log "  等 ${WAIT_S} 秒后读 $STATUS_FILE 的 meta.rules"
    sleep "$WAIT_S"
    _rules=$(read_rules)
    case "${_rules:-0}" in
    '' | *[!0-9]*) _rules=0 ;;
    esac
    if [ "$_rules" -le 0 ]; then
        printf 'E: 重启后引擎没有载出任何规则（meta.rules=%s）\n' "$_rules" >&2
        REASON=rules
        return 1
    fi
    log "  引擎已载出 $_rules 条规则"
    return 0
}

# 把这次换过的 CDN 库还原成 .bak。安装前不存在的文件（首次装）直接撤掉。
# 地理库不在这里回滚：它是包管理器的文件，删了包就成半装状态；要回退装旧包。
rollback() {
    [ -n "$REPLACED" ] || return 0
    log "回滚：还原这次换过的文件"
    for _f in $REPLACED; do
        if [ -f "$_f.bak" ]; then
            if cp -f "$_f.bak" "$_f.new.$$" && mv -f "$_f.new.$$" "$_f"; then
                log "  已还原 $_f"
            else
                printf 'E: 回滚 %s 失败，需要手工从 %s.bak 恢复\n' "$_f" "$_f" >&2
            fi
        else
            rm -f "$_f"
            log "  已移除 $_f（安装前不存在）"
        fi
    done
    REPLACED=""
}

write_state() {
    mkdir -p "$(dirname "$STATE_FILE")" 2>/dev/null || true
    printf '%s %s %s %s\n' "$1" "$(date +%s)" "$TARGET" "${2:-}" \
        >"$STATE_FILE" 2>/dev/null || true
}

main_work() {
    mkdir -p "$WORK_BASE" 2>/dev/null || true
    WORK="$WORK_BASE/.appdpi-data.$$"
    rm -rf "$WORK"
    mkdir -p "$WORK" || {
        printf 'E: 建不出暂存目录 %s\n' "$WORK" >&2
        REASON=download
        return 1
    }

    _fail=0
    for _t in $TARGETS; do
        case "$_t" in
        cdn) update_cdn || _fail=1 ;;
        geoip) run_geoip || _fail=1 ;;
        esac
    done

    if [ "$_fail" -ne 0 ]; then
        # 已经装好的那几个都是校验过的，留着不动；但不去重启——重启会清零
        # 统计，一次没全成功的更新不值得付这个代价。下次成功时会一起生效。
        log "有 target 没更新成功，未重启采集进程（已装好的在下次重启时生效）"
        return 1
    fi

    if [ -z "$REPLACED" ] && [ "$GEOIP_RAN" -eq 0 ]; then
        log "全部已是最新版本，不重启采集进程"
        DETAIL=uptodate
        return 0
    fi

    if restart_and_verify; then
        DETAIL=updated
        return 0
    fi

    rollback
    log "回滚后重启一次，让采集进程回到更新前的状态"
    "$INIT" restart >/dev/null 2>&1 || printf 'E: 回滚后重启仍失败，检查 logread\n' >&2
    return 1
}

run_job() {
    trap '[ -n "$WORK" ] && rm -rf "$WORK"' EXIT INT TERM
    if main_work; then
        write_state ok "$DETAIL"
        return 0
    fi
    write_state fail "${REASON:-unknown}"
    return 1
}

# 连点按钮会起多个后台任务，它们同时往同一个目标文件里写，谁也校验不过。
# 抢不到锁的立刻把话报给前端，不闷头跑。锁在 -b 模式下由前台这一层拿到，
# fd 跟着后台子进程走（fork 共享同一个打开文件描述），父进程退出不放锁。
LOCK_FILE="${STATE_FILE}.lock"
# 状态目录平时由引擎建（/var/run/appdpi），引擎没跑或刚装完时还不存在，
# 不先建出来锁文件就打不开，更新会直接失败。
mkdir -p "$(dirname "$STATE_FILE")" 2>/dev/null || true
if command -v flock >/dev/null 2>&1; then
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        # 抢不到锁说明确实有任务在跑，它收尾时会写状态。这里不能写 running
        # 或 fail，否则会把那个任务的状态覆盖掉。
        printf 'E: 已经有一个更新任务在跑，等它结束再来\n' >&2
        exit 1
    fi
fi

# 先写 running 再 fork：面板拿到「命令返回 0」之后立刻开始轮询，此时若状态
# 文件还是上一次的 ok，会被当成「瞬间完成」。
write_state running

# 后台执行：rpcd 调外部命令有 30 秒上限，37MB 的库在慢网下必然超时被杀，
# 留下半截临时文件。所以开一个脱离会话的副本去下载安装，本体立刻返回，
# 进度落在状态文件上供面板轮询。
if [ "$BG" -eq 1 ]; then
    ( run_job ) </dev/null >"$LOG_FILE" 2>&1 &
    exit 0
fi

run_job
exit $?
