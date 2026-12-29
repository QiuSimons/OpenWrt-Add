#!/usr/bin/env bash
# 本地与 CI 使用同一入口；不联网拉包，不运行路由器部署脚本。
set -euo pipefail
cd "$(dirname "$0")/../.."
export PYTHONDONTWRITEBYTECODE=1
# 故障样例不得向正式发布摘要或后续工作流步骤写入状态。
unset GITHUB_STEP_SUMMARY GITHUB_OUTPUT GITHUB_ENV
for script in core/scripts/*.sh .github/actions/*/*.sh; do bash -n "$script"; done
sh -n apps/system-addon/files/zzz-default-settings
if command -v shellcheck >/dev/null; then
    shellcheck -S error core/scripts/*.sh .github/actions/*/*.sh
fi
python3 -m unittest discover -v -s core/scripts -p 'test_*.py'
