#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/core_build.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
out="$work/test.bin"
case $(uname -m) in
  x86_64) arch=x86-64 ;;
  aarch64) arch="ARM aarch64" ;;
  *) echo "Unsupported host for static ELF test" >&2; exit 1 ;;
esac
(
  core_stage "$out"
  printf 'int main(void) {return 0;}\n' | cc -static -x c - -o "$TMP_BIN"
  core_publish "$out" "revision=first" "$arch"
)
core_cached "$out" "revision=first" "$arch"
if core_cached "$out" "revision=second" "$arch" || core_cached "$out" "revision=first" wrong_arch; then
  echo "Accepted stale or foreign core" >&2; exit 1
fi
echo changed >> "$out"
if core_cached "$out" "revision=first" "$arch"; then echo "Accepted modified binary" >&2; exit 1; fi

git init -q "$work/origin"
git -C "$work/origin" -c user.email=test@example.org -c user.name=test commit -qm fixture --allow-empty
rev=$(git -C "$work/origin" rev-parse HEAD)
src=$(core_checkout "$work/src" "$work/origin" "$rev")
[[ $(git -C "$src" rev-parse HEAD) == "$rev" ]]
[[ $(core_checkout "$work/src" "$work/origin" "$rev") == "$src" ]]
echo "Core cache and checkout tests passed"
