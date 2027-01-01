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
fi

REPO_REAL="$(cd "$REPO_DIR" && pwd -P)"
TARGET_LEXICAL="$(realpath -ms -- "$TARGET_DIR")"
TARGET_REAL="$(realpath -m -- "$TARGET_DIR")"
if [ "$TARGET_LEXICAL" != "$TARGET_REAL" ]; then
    echo "Error: refusing a symlinked target: ${TARGET_DIR}" >&2
    exit 1
fi
TARGET_DIR="$TARGET_REAL"
[ "${TARGET_DIR##*/}" != doona-lite ] || IS_LITE=1
case "$TARGET_DIR" in
    "$REPO_REAL"/*) ;;
    *)
        echo "Error: refusing to deploy outside the repository: ${TARGET_DIR}" >&2
        exit 1
        ;;
esac

if [ -e "$TARGET_DIR" ] && [ ! -f "$TARGET_DIR/index.html" ]; then
    echo "Error: refusing to replace a directory without a dashboard index: $TARGET_DIR" >&2
    exit 1
fi

echo "==> Updating embedded Doona dashboard..."
echo "Target directory: $TARGET_DIR"

TMP_DIR="$(mktemp -d)"
STAGE_DIR=""
COMMITTED=0
cleanup() {
    local rc=$?
    trap - EXIT
    if [ -n "$STAGE_DIR" ]; then
        if [ "$COMMITTED" -eq 0 ] && [ -d "$STAGE_DIR/old" ]; then
            if [ -e "$TARGET_DIR" ] || [ -L "$TARGET_DIR" ] ||
               ! mv -T "$STAGE_DIR/old" "$TARGET_DIR"; then
                echo "Error: rollback failed; old dashboard retained at $STAGE_DIR/old" >&2
                rc=1
            fi
        fi
        if [ "$COMMITTED" -eq 1 ] || [ ! -d "$STAGE_DIR/old" ]; then
            rm -rf "$STAGE_DIR"
        fi
    fi
    rm -rf "$TMP_DIR"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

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

mkdir -p "$(dirname "$TARGET_DIR")"
STAGE_DIR=$(mktemp -d "$(dirname "$TARGET_DIR")/.doona-update.XXXXXX")
mkdir "$STAGE_DIR/new"
cp -R "$DEPLOY_SRC/." "$STAGE_DIR/new/"
[ -f "$STAGE_DIR/new/index.html" ] || { echo 'Error: staged index.html missing' >&2; exit 1; }
rm -rf "$STAGE_DIR/new"/*.md "$STAGE_DIR/new"/LICENSE* "$STAGE_DIR/new"/NOTICE "$STAGE_DIR/new"/LICENSES
doona_check_update "$DOWNLOAD_URL" "$TARGET_DIR" "$STAGE_DIR/new"
find "$STAGE_DIR/new" -type d -exec chmod 755 {} +
find "$STAGE_DIR/new" -type f -exec chmod 644 {} +
if [ -e "$TARGET_DIR" ]; then
    [ -d "$TARGET_DIR" ] || { echo 'Error: dashboard target is not a directory' >&2; exit 1; }
    mv "$TARGET_DIR" "$STAGE_DIR/old"
fi
mv -T "$STAGE_DIR/new" "$TARGET_DIR"
COMMITTED=1

echo "==> Successfully embedded Doona dashboard into $TARGET_DIR"
ls -lh "$TARGET_DIR"
