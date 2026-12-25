#!/bin/sh
# libtest returns success even when an exact filter matches zero tests.
set -eu
[ "$#" -ge 2 ] || { echo "usage: $0 TEST_BINARY NAME..." >&2; exit 2; }
binary=$1
shift
inventory=$("$binary" --list --ignored --format terse)
for name do
    if ! printf '%s\n' "$inventory" | grep -Fxq -- "$name: test"; then
        echo "missing ignored test in $binary: $name" >&2
        exit 1
    fi
done
