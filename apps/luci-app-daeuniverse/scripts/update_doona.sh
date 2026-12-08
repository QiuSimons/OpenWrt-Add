#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET_DIR="${1:-}"

IS_LITE=0
if [ "$TARGET_DIR" = "--lite" ]; then
    IS_LITE=1
    TARGET_DIR="$REPO_DIR/luci-app-daeuniverse/root/etc/daeuniverse/doona-lite"
elif [ -z "$TARGET_DIR" ]; then
    TARGET_DIR="$REPO_DIR/luci-app-daeuniverse/root/etc/daeuniverse/doona"
elif case "$TARGET_DIR" in *lite*) true ;; *) false ;; esac; then
    IS_LITE=1
fi

REPO_REAL="$(cd "$REPO_DIR" && pwd -P)"
TARGET_LEXICAL="$(realpath -ms -- "$TARGET_DIR")"
TARGET_REAL="$(realpath -m -- "$TARGET_DIR")"
if [ "$TARGET_LEXICAL" != "$TARGET_REAL" ]; then
    echo "Error: refusing a symlinked target: ${TARGET_DIR}" >&2
    exit 1
fi
TARGET_DIR="$TARGET_REAL"
case "$TARGET_DIR" in
    "$REPO_REAL"/*) ;;
    *)
        echo "Error: refusing to deploy outside the repository: ${TARGET_DIR}" >&2
        exit 1
        ;;
esac

echo "==> Updating embedded Doona dashboard..."
echo "Target directory: $TARGET_DIR"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

. "$REPO_DIR/luci-app-daeuniverse/root/usr/share/daeuniverse/release_asset.sh"
EDITION=doona
[ "$IS_LITE" -eq 0 ] || EDITION=doona_lite
DOWNLOAD_URL=$(doona_release_url "$EDITION" "" "$TMP_DIR")
ARCHIVE_FILE="$TMP_DIR/doona.tar.gz"
echo "Downloading $DOWNLOAD_URL ..."
curl -fsSL --retry 3 --connect-timeout 15 --max-time 180 "$DOWNLOAD_URL" -o "$ARCHIVE_FILE"
[ -s "$ARCHIVE_FILE" ] || { echo "Error: downloaded archive is empty" >&2; exit 1; }

EXTRACT_DIR="$TMP_DIR/extracted"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_FILE" -C "$EXTRACT_DIR"

DEPLOY_SRC="$EXTRACT_DIR"
if [ ! -f "$DEPLOY_SRC/index.html" ] && [ -f "$EXTRACT_DIR/dist/index.html" ]; then
    DEPLOY_SRC="$EXTRACT_DIR/dist"
fi

[ -f "$DEPLOY_SRC/index.html" ] || { echo "Error: index.html not found in extracted archive." >&2; exit 1; }

# Deploy to target directory
mkdir -p "$TARGET_DIR"
rm -rf "${TARGET_DIR:?}"/* "${TARGET_DIR:?}"/.[!.]* 2>/dev/null || true
cp -rf "$DEPLOY_SRC/"* "$TARGET_DIR/"
rm -rf "$TARGET_DIR"/*.md "$TARGET_DIR"/LICENSE* "$TARGET_DIR"/NOTICE "$TARGET_DIR"/LICENSES 2>/dev/null || true
find "$TARGET_DIR" -type d -exec chmod 755 {} +
find "$TARGET_DIR" -type f -exec chmod 644 {} +

echo "==> Successfully embedded Doona dashboard into $TARGET_DIR"
ls -lh "$TARGET_DIR"
