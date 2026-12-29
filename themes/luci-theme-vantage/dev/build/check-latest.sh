#!/usr/bin/env bash
# A queued deploy or a rerun can hold a perfectly signed, older feed.
set -euo pipefail

latest="https://github.com/$GITHUB_REPOSITORY/releases/latest/download"
a=${SDK_APK%.*}
i=${SDK_IPK%.*}
check() {
	curl -fsSL --retry 3 "$latest/$1" | cmp - "site/$2"
}
check SHA256SUMS "$a/SHA256SUMS"
check packages.adb "$a/packages.adb"
check "SHA256SUMS-$i" "$i/SHA256SUMS"
