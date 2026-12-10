#!/usr/bin/env bash
set -euo pipefail

# Shared updater for Makefile-pinned upstream git cores (honk / dae).
# Usage: update_core_version.sh <makefile> <url_var> <rev_var> <default_repo> <default_branch> [extra args...]
MAKEFILE="${1:?missing makefile}"
URL_VAR="${2:?missing url_var}"
REV_VAR="${3:?missing rev_var}"
UPSTREAM_REPO="${4:?missing default_repo}"
TARGET_BRANCH="${5:?missing default_branch}"
shift 5

while [ $# -gt 0 ]; do
    case "$1" in
        --upstream) UPSTREAM_REPO="$2"; shift 2 ;;
        --branch)   TARGET_BRANCH="$2"; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

TARGET_URL="https://github.com/${UPSTREAM_REPO}.git"
CURRENT_COMMIT="$(grep -E "^${REV_VAR}:=" "$MAKEFILE" | cut -d= -f2)"
CURRENT_URL="$(grep -E "^${URL_VAR}:=" "$MAKEFILE" | cut -d= -f2)"
CURRENT_VERSION="$(grep -E '^PKG_VERSION:=' "$MAKEFILE" | cut -d= -f2)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Resolve both values from the same immutable snapshot, even if the branch moves.
git clone --bare --depth 1 --filter=blob:none -q --single-branch -b "${TARGET_BRANCH}" "$TARGET_URL" "$TMP_DIR"
COMMIT="$(git --git-dir="$TMP_DIR" rev-parse HEAD)"
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || { echo "Error: invalid upstream revision" >&2; exit 1; }
COMMIT_DATE="$(git --git-dir="$TMP_DIR" show -s --date=format:%Y.%m.%d --format="%cd" "$COMMIT")"
[[ "$COMMIT_DATE" =~ ^[0-9]{4}\.[0-9]{2}\.[0-9]{2}$ ]] || { echo "Error: invalid upstream date" >&2; exit 1; }

SHORT_COMMIT="${COMMIT:0:7}"

NEW_VERSION="${COMMIT_DATE}~${SHORT_COMMIT}"

if [ "$COMMIT" = "$CURRENT_COMMIT" ] && [ "$TARGET_URL" = "$CURRENT_URL" ] && [ "$CURRENT_VERSION" = "$NEW_VERSION" ]; then
    echo "$(basename "$(dirname "$MAKEFILE")") is already up-to-date (${SHORT_COMMIT})."
    exit 0
fi

sed -i -E -e "s|^PKG_VERSION:=.*|PKG_VERSION:=${NEW_VERSION}|" \
    -e "s|^${REV_VAR}:=.*|${REV_VAR}:=${COMMIT}|" \
    -e "s|^${URL_VAR}:=.*|${URL_VAR}:=${TARGET_URL}|" "$MAKEFILE"

echo "Updated $(basename "$(dirname "$MAKEFILE")") to ${NEW_VERSION} (${COMMIT})."
