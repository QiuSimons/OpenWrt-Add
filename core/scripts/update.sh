#!/usr/bin/env bash
# ==============================================================================
# OpenWrt-Add 插件同步主控脚本
#
# 用法:
#   全量同步:  ./core/scripts/update.sh
#   单包测试:  ./core/scripts/update.sh --only <插件名>
#   查看帮助:  ./core/scripts/update.sh --help
# ==============================================================================

set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT" || exit 1

CLR_RESET="\033[0m"
CLR_RED="\033[31m"
CLR_GREEN="\033[32m"
CLR_YELLOW="\033[33m"
CLR_BOLD="\033[1m"

log_info() { echo -e "${CLR_GREEN}[INFO]${CLR_RESET} $*"; }
log_warn() { echo -e "${CLR_YELLOW}[WARN]${CLR_RESET} $*"; }
log_err()  { echo -e "${CLR_RED}[ERROR]${CLR_RESET} $*"; }

START_TIME=$(date +%s)
SUCCESS_COUNT=0
FAIL_COUNT=0
declare -a SUCCESS_PKGS=()
declare -a FAILED_PKGS=()

# 带重试的 git clone
clone_repo() {
    local url="$1"
    local dest="$2"
    local branch="${3:-}"
    local max_retries=3
    local retry_count=0
    local success=0

    rm -rf "$dest"

    while [ $retry_count -lt $max_retries ]; do
        retry_count=$((retry_count + 1))
        local clone_cmd=(git clone --depth 1 --no-tags --single-branch -q)
        [ -n "$branch" ] && clone_cmd+=(-b "$branch")
        clone_cmd+=("$url" "$dest")

        if "${clone_cmd[@]}" 2>/dev/null; then
            success=1
            break
        fi

        log_warn "拉取 $url 失败 (第 $retry_count 次尝试)，等待重试..."
        rm -rf "$dest"
        sleep $((retry_count * 2))
    done

    if [ $success -eq 1 ]; then
        rm -rf "$dest/.git"
        return 0
    else
        log_err "拉取 $url 最终失败 (已重试 $max_retries 次)"
        return 1
    fi
}

# 带重试的稀疏 clone
sparse_clone() {
    local url="$1"
    local dest="$2"
    shift 2
    local subpaths=("$@")

    local max_retries=3
    local retry_count=0
    local success=0

    rm -rf "$dest"

    while [ $retry_count -lt $max_retries ]; do
        retry_count=$((retry_count + 1))

        if git clone --depth 1 --no-tags --single-branch --filter=blob:none --sparse -q "$url" "$dest" 2>/dev/null; then
            if (cd "$dest" && git sparse-checkout set "${subpaths[@]}" 2>/dev/null); then
                success=1
                break
            fi
        fi

        log_warn "稀疏拉取 $url 失败 (第 $retry_count 次)，等待重试..."
        rm -rf "$dest"
        sleep $((retry_count * 2))
    done

    if [ $success -eq 1 ]; then
        rm -rf "$dest/.git"
        return 0
    else
        log_err "稀疏拉取 $url 最终失败"
        return 1
    fi
}

# 预处理只作用于候选树；替换失败时恢复旧目录。
deploy_dir() {
    local src="$1" dest="$2" rel stage next
    rel="${dest#"$REPO_ROOT/"}"
    if [[ ! -d "$src" || "$rel" == "$dest" || "$rel" == *..* || "$rel" != */* ]]; then
        record_failure "$dest"; return 1
    fi
    mkdir -p "${dest%/*}" && stage=$(mktemp -d "${dest%/*}/sync-XXXXXXXX") || {
        record_failure "$dest"; return 1
    }
    next="$stage/new/$rel"
    if mkdir -p "${next%/*}" && mv -T -- "$src" "$next" &&
       run_post_processing "$stage/new" &&
       { [ ! -e "$dest" ] || mv -T -- "$dest" "$stage/old"; } &&
       mv -T -- "$next" "$dest"; then
        rm -rf -- "$stage"
        SUCCESS_PKGS+=("${dest##*/}")
        ((++SUCCESS_COUNT))
        log_info "  -> 成功就绪: $dest"
        return 0
    fi
    if [ -e "$stage/old" ] && ! mv -T -- "$stage/old" "$dest"; then
        log_err "无法回滚 $dest，旧版本保留在 $stage/old，禁止自动提交"
        exit 1
    fi
    rm -rf -- "$stage"
    record_failure "$dest"
    return 1
}

# 记录失败指标并保留旧版本提示
record_failure() {
    local dest="$1"
    local pkg_name
    pkg_name="$(basename "$dest")"

    if [ -d "$dest" ]; then
        log_warn "  ! $dest 同步失败，已安全保留旧版本"
    else
        log_err "  x $dest 同步失败且无旧版本可用"
    fi
    FAILED_PKGS+=("$pkg_name")
    FAIL_COUNT=$((FAIL_COUNT + 1))
    return 1
}

finish_sync() {
    local rc=0
    deploy_dir "$2" "$3" || rc=$?
    rm -rf -- "$1"
    return "$rc"
}

source "$SCRIPT_DIR/custom.sh"

sync_declared_pkg() {
    local rel_path="$1"
    local url="$2"
    local branch="${3:-}"
    local pkg_name
    pkg_name="$(basename "$rel_path")"

    log_info "正在同步: $rel_path ($url)..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "$url" "$tmp_dir/$pkg_name" "$branch"; then
        finish_sync "$tmp_dir" "$tmp_dir/$pkg_name" "$REPO_ROOT/$rel_path"
    else
        record_failure "$REPO_ROOT/$rel_path"
        rm -rf "$tmp_dir"
        return 1
    fi
}

get_packages_conf() {
    if [ -f "$SCRIPT_DIR/packages.conf" ]; then
        echo "$SCRIPT_DIR/packages.conf"
    elif [ -f "$REPO_ROOT/core/assets/packages.conf" ]; then
        echo "$REPO_ROOT/core/assets/packages.conf"
    else
        echo "$SCRIPT_DIR/packages.conf"
    fi
}

sync_all_declared() {
    local conf_file
    conf_file="$(get_packages_conf)"
    if [ ! -f "$conf_file" ]; then
        log_err "未找到配置文件: $conf_file"
        return 1
    fi

    while IFS= read -r line || [ -n "$line" ]; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" =~ ^[[:space:]]*$ ]] && continue

        local rel_path url branch
        IFS="|" read -r rel_path url branch <<< "${line//[[:space:]]/}"
        if [[ -z $rel_path || -z $url ]]; then
            log_err "清单缺少路径或 URL：$line"
            return 1
        fi

        sync_declared_pkg "$rel_path" "$url" "$branch" || continue
    done < "$conf_file"
    return 0
}

run_post_processing() {
    local step
    for step in remove_upx create_acl move_to_services apply_whitelist fix_relative_includes fix_translations patch_singbox_tiny fix_pkg_version; do
        REPO_ROOT="$1" bash "$SCRIPT_DIR/$step.sh" || {
            log_err "$step 失败，取消部署"; return 1
        }
    done
}

print_summary() {
    local end_time=$(date +%s)
    local elapsed=$((end_time - START_TIME))
    local total=$((SUCCESS_COUNT + FAIL_COUNT))

    echo ""
    echo "=================================================================="
    echo -e "${CLR_BOLD}             OpenWrt-Add 插件同步报告汇总              ${CLR_RESET}"
    echo "=================================================================="
    echo "  总计同步任务: $total"
    echo -e "  同步成功:     ${CLR_GREEN}$SUCCESS_COUNT${CLR_RESET}"
    if [ $FAIL_COUNT -gt 0 ]; then
        echo -e "  同步失败(保留旧版): ${CLR_YELLOW}$FAIL_COUNT${CLR_RESET} (${FAILED_PKGS[*]})"
    else
        echo -e "  同步失败:     0"
    fi
    echo "  总计耗时:     $((elapsed / 60)) 分 $((elapsed % 60)) 秒"
    echo "=================================================================="

    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        {
            echo "## OpenWrt-Add 同步结果报告"
            echo ""
            echo "| 统计项 | 结果 |"
            echo "| :--- | :--- |"
            echo "| **总计任务** | $total |"
            echo "| **成功更新** | $SUCCESS_COUNT |"
            echo "| **异常/保留旧版** | $FAIL_COUNT |"
            echo "| **运行耗时** | $((elapsed / 60))m $((elapsed % 60))s |"
            echo ""
            if [ $FAIL_COUNT -gt 0 ]; then
                echo "### 存在异常的插件列表"
                for p in "${FAILED_PKGS[@]}"; do
                    echo "- \`$p\` (已自动保留上一版本，不影响编译)"
                done
            fi
        } >> "$GITHUB_STEP_SUMMARY"
    fi
}

TARGET_ONLY=""

while [ $# -gt 0 ]; do
    case "$1" in
        --only)
            [ -n "${2:-}" ] || { log_err "--only 缺少包名"; exit 2; }
            TARGET_ONLY="$2"
            shift 2
            ;;
        -h|--help)
            echo "用法: $0 [选项]"
            echo ""
            echo "选项:"
            echo "  --only <pkg_name>   仅同步指定的单个插件 (支持相对路径或包名)"
            echo "  -h, --help          显示此帮助信息"
            exit 0
            ;;
        *)
            log_err "未知选项: $1"
            exit 1
            ;;
    esac
done

if [ -n "$TARGET_ONLY" ]; then
    log_info "【单包模式】仅处理: $TARGET_ONLY"

    pkg_base="$(basename "$TARGET_ONLY")"
    target_clean="${pkg_base,,}"
    target_clean="${target_clean//-/_}"
    local_func="sync_${target_clean}"

    rc=0
    if declare -F "$local_func" >/dev/null; then
        "$local_func" || rc=$?
    else
        conf_file=$(get_packages_conf)
        line=$(awk -F'|' -v key="$TARGET_ONLY" '
            /^[[:space:]]*#/ { next }
            { gsub(/[[:space:]]/, "", $1); n=split($1,a,"/") }
            $1 == key || a[n] == key { print $1 "|" $2 "|" $3; matches++ }
            END { if (matches != 1) exit 1 }
        ' "$conf_file") || { log_err "未找到唯一包：$TARGET_ONLY"; exit 1; }
        IFS="|" read -r rel_path url branch <<< "${line//[[:space:]]/}"
        sync_declared_pkg "$rel_path" "$url" "$branch" || rc=$?
    fi
    print_summary
    if ((rc != 0 || FAIL_COUNT != 0 || SUCCESS_COUNT == 0)); then exit 1; fi
    exit 0
fi

log_info "${CLR_BOLD}>>> 开始同步基础插件清单 (packages.conf)...${CLR_RESET}"
sync_all_declared || exit 1

echo ""
log_info "${CLR_BOLD}>>> 开始同步定制插件与大仓子包 (custom.sh)...${CLR_RESET}"
run_all_custom_sync

print_summary
((SUCCESS_COUNT > 0)) || { log_err "没有任何同步成功，停止发布"; exit 1; }
