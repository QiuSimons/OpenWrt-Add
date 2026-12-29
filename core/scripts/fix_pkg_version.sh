#!/usr/bin/env bash
# ==============================================================================
# OpenWrt/Alpine apk-tools 版本号规范化
# ==============================================================================
set -euo pipefail

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
cd "$REPO_ROOT" || exit 1

APK_VALID_REGEX="^[0-9]+(\.[0-9]+)*[a-z]?(_(alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*(~[0-9a-zA-Z.]+)*$"

echo "[Version] 开始执行 OpenWrt/Alpine 版本号合规修复..."

find "$REPO_ROOT" -type f -name "Makefile" ! -path "*/.*/*" ! -path "*/core/*" | while read -r makefile; do
    raw_val=$(grep "^PKG_VERSION:=" "$makefile" 2>/dev/null | awk -F':=' '{print $2}' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' || true)

    # 只规范可无歧义转换的静态值，不改动态表达式、哈希或未知版本。
    if [[ -n "$raw_val" && "$raw_val" != *'$'* && ! "$raw_val" =~ $APK_VALID_REGEX ]]; then
        new_val=$(printf '%s\n' "$raw_val" | sed -E 's/^v([0-9])/\1/;s/\.r([0-9]+)/.\1/g;s/-(alpha|beta|pre|rc)([0-9]*)$/_\1\2/')
        if [[ "$new_val" =~ $APK_VALID_REGEX ]]; then
            sed -i "s|^PKG_VERSION:=.*|PKG_VERSION:=$new_val|" "$makefile"
        else
            echo "[Version] 保留未识别版本: $makefile ($raw_val)" >&2
        fi
    fi

    # 任务 2: 修复 PKG_RELEASE (移除 AUTORELEASE)
    if grep -q "^PKG_RELEASE[[:space:]]*:=[[:space:]]*\$(AUTORELEASE)" "$makefile" 2>/dev/null; then
        sed -i 's/^PKG_RELEASE[[:space:]]*:=[[:space:]]*\$(AUTORELEASE)/PKG_RELEASE:=1/' "$makefile"
        echo "  [修复 Release] $makefile (AUTORELEASE -> 1)"
    fi
done

echo "[Version] 版本号修复完成。"
exit 0
