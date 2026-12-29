#!/usr/bin/env bash
# ==============================================================================
# Generate Signed APK Index (packages.adb) for Each Architecture
#
# Runs inside the SDK container with access to host-built apk tool.
# ==============================================================================
set -euo pipefail
shopt -s nullglob

APK=/builder/staging_dir/host/bin/apk
[ -x "$APK" ] || { echo "::error::apk not found in SDK image"; exit 1; }
"$APK" --version | head -n 1

[ -f /certs/feed-key.pem ] || { echo "::error::Signing key /certs/feed-key.pem not found"; exit 1; }

count=0
for dir in /public/*/; do
  [ -d "$dir" ] || continue
  arch=$(basename "$dir")
  [ "$arch" = keys ] && continue
  files=("$dir"*.apk)
  [ ${#files[@]} -gt 0 ] || { echo "::error::empty feed: $arch"; exit 1; }
  echo "--> indexing $arch (${#files[@]} apk)"
  (cd "$dir" && "$APK" mkndx --allow-untrusted -o packages.adb --sign /certs/feed-key.pem "${files[@]}")
  test -s "$dir/packages.adb"
  ((++count))
done
((count > 0)) || { echo "::error::no signed indexes"; exit 1; }
