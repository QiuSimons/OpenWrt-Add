#!/usr/bin/env bash
# Host-side checks only. No feeds, downloads or router services required.
set -euo pipefail
cd "$(dirname "$0")/.."

check_syntax() {
  for file in scripts/*.sh honk/*.sh dae/*.sh .github/actions/sdk-failsafe/{build-official-sdk-image,run-upstream-entrypoint}.sh; do
    bash -n "$file"
  done
  for file in luci-app-daeuniverse/root/{etc/init.d/daeuniverse,etc/hotplug.d/iface/*,etc/uci-defaults/*,usr/share/daeuniverse/*.sh}; do
    sh -n "$file"
  done
  local resources=luci-app-daeuniverse/root/www/luci-static/resources
  for file in "$resources"/{daeuniverse,view/daeuniverse}/*.js "$resources"/daeuniverse/mode/dae/dae.js; do
    node --check "$file"
  done
}

check_api() {
  if command -v ucode >/dev/null; then
    ucode -L "$PWD/luci-app-daeuniverse/root/usr/share/ucode" scripts/test_api.uc
  else
    echo "SKIP: ucode is not installed (API round-trip)"
  fi
}

# One command for local use, individually named steps in Actions.
if (( $# == 0 )); then set -- syntax luci doona core api dns; fi
for check in "$@"; do
  case "$check" in
    syntax) check_syntax ;;
    luci)   node --test scripts/test_luci.js ;;
    doona)  sh scripts/test_doona_release.sh ;;
    core)   bash scripts/test_core_build.sh ;;
    api)    check_api ;;
    dns)    sh scripts/test_resolv_conf.sh ;;
    *)      echo "Unknown check: $check" >&2; exit 2 ;;
  esac
done
