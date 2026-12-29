#!/usr/bin/env bash
# ==============================================================================
# 清除所有 Makefile 中的 UPX 压缩指令
# ==============================================================================
set -euo pipefail

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
cd "$REPO_ROOT" || exit 1

echo "[UPX] 正在检查并清除 Makefile 中的 UPX 指令..."

# grep 与 sed 共用同一表达式；sed 地址使用 # 分隔，避免 /bin/ 截断正则。
upx_cmd='^[[:space:]]*(\$\([A-Za-z0-9_]+\)/bin/)?upx[[:space:]]'
find "$REPO_ROOT" -type f -name Makefile ! -path "*/.*/*" ! -path "*/core/*" -print0 | while IFS= read -r -d '' makefile; do
    if grep -qE "$upx_cmd" "$makefile"; then
        sed -i -E "\#${upx_cmd}#d" "$makefile"
        echo "  - 已清除 UPX: $makefile"
    else
        [[ $? == 1 ]] || exit 1
    fi
done

echo "[UPX] UPX 清理完成。"
exit 0
