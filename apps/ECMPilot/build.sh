#!/bin/sh
set -eu

src=$1
out=$2
version="$(cat "$src/VERSION")-r$(cat "$src/RELEASE")"
export GOOS=linux CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local

mkdir -p "$out"
go -C "$src/packages/ecmp-optimizer" build -trimpath -buildvcs=false \
    -ldflags "-s -w -X main.packageVersion=$version" -o "$out/ecmp-optimizer" .
go -C "$src/packages/luci-app-ecmp-optimizer/rpc" build -trimpath -buildvcs=false \
    -ldflags "-s -w -X main.expectedVersion=$version" -o "$out/luci.ecmp_optimizer" .
