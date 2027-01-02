#!/bin/sh
set -eu

. "$(dirname "$0")/../luci-app-daeuniverse/root/usr/share/daeuniverse/release_asset.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Simulate API pagination, missing uploads and HTML fallback without networking.
curl() {
    while [ "$1" != -D ]; do shift; done
    : > "$2"
    case "$5" in
        */repos/Zakkaus/doona/releases*page=1)
            case "${api:-}" in
                broken) echo "not JSON" > "$4"; return 0 ;;
                ok) ;;
                *) return 1 ;;
            esac
            echo 'Link: <page-2>; rel="next"' > "$2"
            echo '[{"draft":false,"assets":[{"state":"uploaded","browser_download_url":"https://github.com/Zakkaus/doona/releases/download/v1.0.0/doona-1.0.0.tar.gz"}]}]' > "$4" ;;
        */repos/Zakkaus/doona/releases*page=2)
            cat > "$4" <<'JSON'
[
  {"draft":true,"assets":[{"state":"uploaded","browser_download_url":"https://github.com/Zakkaus/doona/releases/download/v9.0.0/doona-9.0.0.tar.gz"}]},
  {"draft":false,"assets":[
    {"state":"starter","browser_download_url":"https://github.com/Zakkaus/doona/releases/download/v3.0.0/doona-3.0.0.tar.gz"},
    {"state":"uploaded","browser_download_url":"https://github.com/Zakkaus/doona/releases/download/v2.0.0/doona-2.0.0.tar.gz"},
    {"state":"uploaded","browser_download_url":"https://github.com/Zakkaus/doona/releases/download/v2.0.0/doona-lite-1.0.0.tar.gz"},
    {"state":"uploaded","browser_download_url":"https://example.org/Zakkaus/doona/releases/download/v5.0.0/doona-5.0.0.tar.gz"}]},
  {"draft":false,"assets":[{"state":"uploaded","browser_download_url":"https://github.com/Zakkaus/doona/releases/download/v1.5.0/doona-lite-1.5.0.tar.gz"}]}
]
JSON
            ;;
        */releases)
            [ "${api:-}" != ok ] || return 1
            fragments "$tags" > "$4"
            if [ -n "${second:-}" ]; then echo '<a rel="next">' >> "$4"; fi ;;
        */releases?page=2) fragments "$second" > "$4" ;;
        */releases/expanded_assets/*)
            tag=${5##*/}
            for name in doona doona-lite doona-fonts doona-precompressed; do
                [ "$tag/$name" != "${missing:-}" ] || continue
                printf '<a href="/Zakkaus/doona/releases/download/%s/%s-%s.tar.gz">\n' "$tag" "$name" "${tag#v}"
            done > "$4" ;;
        *) return 1 ;;
    esac
}

fragments() {
    for item in $1; do
        printf '<include-fragment src="https://github.com/Zakkaus/doona/releases/expanded_assets/%s">\n' "$item"
    done
}

check() {
    tags=$1 expected=$2 edition=${3:-doona} prefix=${4:-}
    url=$(doona_release_url "$edition" "$prefix" "$work")
    want="${prefix}https://github.com/Zakkaus/doona/releases/download/$expected/$edition-${expected#v}.tar.gz"
    [ "$url" = "$want" ] || { echo "Expected $want, got $url" >&2; exit 1; }
}

check "v0.1.0-rc.9 v0.1.0-rc.10 v0.1.0-rc.8" v0.1.0-rc.10
check "v0.1.0-rc.9 v0.1.0-rc.10" v0.1.0-rc.10 doona-lite https://ghproxy.net/
check "v0.1.0-rc.10 v0.1.0 v0.1.0-rc.11" v0.1.0
check "nightly v0.9.9 v0.10.0-beta.2 v0.10.0-rc.1" v0.10.0-rc.1
check "v1.0.10 v1.0.9 v0.99.0" v1.0.10
check "v1.0.0-rc.2 v1.0.0-rc.11+build.3 v1.0.0-rc" v1.0.0-rc.11+build.3
check "v1.0.0-rc.2 v1.0.0-rc.beta v1.0.0-rc.03" v1.0.0-rc.beta
tags="nightly latest invalid/tag"
if doona_release_url doona "" "$work" >/dev/null 2>&1; then
    echo "Expected invalid release tags to be rejected" >&2
    exit 1
fi
check "v0.1.0-rc9 v0.1.0-rc10" v0.1.0-rc10
check "v0.1.0-alpha9 v0.1.0-alpha10" v0.1.0-alpha10
check "0.1.0-beta9 0.1.0-beta20 0.1.0-beta.18" 0.1.0-beta20
check "v0.1.0-rc.100 v0.1.0-rc99" v0.1.0-rc.100
second="v0.1.0-rc.11"
missing="v0.1.0-rc.11/doona-lite"
check "v0.1.0-rc.10" v0.1.0-rc.11
check "v0.1.0-rc.10" v0.1.0-rc.10 doona-lite
api=broken
check "v0.1.0-rc.10" v0.1.0-rc.11 2>/dev/null
if command -v jsonfilter >/dev/null || command -v jq >/dev/null; then
    api=ok
    check "" v2.0.0
    check "" v1.5.0 doona-lite https://ghfast.top/
fi

mkdir -p "$work/old/assets" "$work/new/assets"
echo 'versionText:"v0.1.0-rc.10"' > "$work/old/assets/index-old.js"
install_tag() {
    doona_check_update "https://github.com/Zakkaus/doona/releases/download/$1/doona-${1#v}.tar.gz" "$work/old" "$work/new"
}
if install_tag v0.1.0-rc.9 2>/dev/null; then echo "Allowed downgrade" >&2; exit 1; fi
install_tag v0.1.0-rc.10
[ "$(doona_installed_tag "$work/new")" = v0.1.0-rc.10 ]
if install_tag v0.2.0 2>/dev/null; then echo "Allowed mismatched archive" >&2; exit 1; fi
mkdir "$work/fresh"
doona_check_update "https://github.com/Zakkaus/doona/releases/download/v1.0.0/doona-1.0.0.tar.gz" "$work/new" "$work/fresh"
[ "$(doona_installed_tag "$work/fresh")" = v1.0.0 ]

mkdir -p "$work/compact/assets"
echo 'versionText:"0.1.0-rc10"' > "$work/compact/assets/index-ui.js"
doona_check_update "https://github.com/Zakkaus/doona/releases/download/v0.1.0-rc.10/doona-0.1.0-rc.10.tar.gz" "$work/old" "$work/compact"

# API, pagination and fallback share one deadline.
(
    deadline=75; workdir=$work; prefix=
    doona_now() { echo 72; }
    curl() { while [ "$1" != --max-time ]; do shift; done; [ "$2" -eq 3 ]; }
    doona_fetch https://github.com/Zakkaus/doona/releases
    doona_now() { echo 75; }
    if doona_fetch https://github.com/Zakkaus/doona/releases 2>/dev/null; then exit 1; fi
)
echo "Doona release selection tests passed"
