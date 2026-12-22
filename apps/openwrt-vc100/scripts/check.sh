#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

python3 -m py_compile vc100/image.py scripts/*.py
while IFS= read -r -d '' file; do
	node --check "$file"
done < <(find luci-app-vc100/htdocs -name '*.js' -print0)
shellcheck -s dash -e SC1091,SC2034,SC2154 \
	vc100/files/etc/init.d/vc100 \
	vc100-storage/files/vc100-flash \
	vc100/files/etc/uci-defaults/90-vc100 \
	luci-app-vc100/root/usr/libexec/rpcd/vc100
shellcheck scripts/*.sh
for file in scripts/*.sh; do
	bash -n "$file"
done
