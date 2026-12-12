#!/usr/bin/env bash
# Run the full local verification suite (matches CI checks).
# Usage: dev/verify.sh [--e2e]
set -euo pipefail

repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"

run_e2e=0
for arg in "$@"; do
	case $arg in
		--e2e) run_e2e=1 ;;
		-h|--help)
			printf 'Usage: dev/verify.sh [--e2e]\n'
			exit 0 ;;
		*)
			printf 'verify.sh: unknown argument: %s\n' "$arg" >&2
			exit 2 ;;
	esac
done

if [ -z "${UCODE:-}" ] && command -v ucode >/dev/null 2>&1; then
	export UCODE=$(command -v ucode)
fi

printf '==> Unit tests\n'
node --test tests/

printf '==> Translation templates and catalogues\n'
dev/i18n/update.sh --check

printf '==> DOM sink check\n'
node security-tests/check_dom_sinks.js

printf '==> Template security test\n'
node security-tests/test_templates.js

printf '==> ACL policy test\n'
node security-tests/test_acl_policy.js

printf '==> Private address check\n'
mirror=${VANTAGE_MIRROR:-$repo/../vantage-mirror}
if [ -d "$mirror" ]; then
	node security-tests/check_private_addresses.js --require-mirror --mirror "$mirror"
else
	node security-tests/check_private_addresses.js
fi

if [ "$run_e2e" = 1 ]; then
	printf '==> Browser E2E checks\n'
	node dev/e2e/run.js
fi

printf '==> All checks passed\n'
