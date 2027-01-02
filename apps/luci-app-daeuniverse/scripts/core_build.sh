#!/usr/bin/env bash
# Sourced by both host builders. Keep compiler and submodule policy in the callers.

core_recipe_hash() {
  sha256sum "$1" "${BASH_SOURCE[0]}" | cut -d' ' -f1 | sha256sum | cut -d' ' -f1
}

validate_binary() {
  local desc expected="$2"
  desc="$(file -b "$1")" || return 1
  case "$desc" in *interpreter*|*dynamically\ linked*) return 1 ;; esac
  case "$desc" in ELF*statically\ linked*|ELF*static-pie\ linked*) ;; *) return 1 ;; esac
  case "$desc" in *"$expected"*) ;; *) return 1 ;; esac
}

artifact_metadata() {
  printf '%s\nsha256=%s\n' "$2" "$(sha256sum "$1" | cut -d' ' -f1)"
}

core_cached() {
  local out=$1 metadata=$2 arch=$3
  [[ -f "$out" && -f "$out.stamp" ]] && \
    [[ "$(<"$out.stamp")" == "$(artifact_metadata "$out" "$metadata")" ]] && \
    validate_binary "$out" "$arch"
}

# Verify the pinned checkout before running any compiler or changing directories.
core_checkout() (
  set -e
  local dir=$1 url=$2 revision=$3 checkout
  if [[ -e $dir ]] && { [[ $(git -C "$dir" rev-parse HEAD 2>/dev/null) != "$revision" ]] ||
      [[ $(git -C "$dir" remote get-url origin 2>/dev/null) != "$url" ]]; }; then
    dir="${dir%/*}/target/sources/$revision"
  fi
  if [[ ! -d $dir ]]; then
    mkdir -p "${dir%/*}"
    checkout=$(mktemp -d "${dir}.XXXXXX")
    trap 'rm -rf "$checkout"' EXIT
    git init -q "$checkout"
    git -C "$checkout" remote add origin "$url"
    git -C "$checkout" fetch --depth 1 origin "$revision"
    git -C "$checkout" checkout -q --detach FETCH_HEAD
    mv -T "$checkout" "$dir"
    trap - EXIT
  fi
  printf '%s\n' "$dir"
)

# Output variables belong to the caller so the EXIT trap covers the build.
core_stage() {
  mkdir -p "$(dirname "$1")"
  TMP_BIN=$(mktemp "$1.tmp.XXXXXX")
  trap 'rm -f "$TMP_BIN" "${TMP_STAMP:-}"' EXIT
  TMP_STAMP=$(mktemp "$1.stamp.tmp.XXXXXX")
}

core_publish() {
  local out=$1 metadata=$2 arch=$3
  validate_binary "$TMP_BIN" "$arch" || { echo "ERROR: invalid static ELF or target architecture" >&2; return 1; }
  chmod +x "$TMP_BIN"
  artifact_metadata "$TMP_BIN" "$metadata" > "$TMP_STAMP"
  mv -f "$TMP_BIN" "$out"
  mv -f "$TMP_STAMP" "$out.stamp"
  trap - EXIT
  echo "==> Build succeeded: $out"
  file -b "$out"
  ls -lh "$out"
}
