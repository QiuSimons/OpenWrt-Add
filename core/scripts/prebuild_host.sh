#!/usr/bin/env bash
# ==============================================================================
# OpenWrt-Add 宿主机预编译器
#
# 在 runner 上交叉编译 Go / Rust 组件，免去 SDK 容器内工具链引导。
# 用法:
#   ./core/scripts/prebuild_host.sh <arch> [outdir]
#   arch: x86_64 | aarch64_generic
# ==============================================================================
set -euo pipefail

ARCH="${1:?usage: prebuild_host.sh <x86_64|aarch64_generic> [outdir]}"
OUT="${2:-prebuilt}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

# 第五列是构建函数，最后一列覆盖包目录外的构建输入。
declare -A sources=() input_roots=() kinds=() recipe_hash=() handlers=()
[[ -s core/assets/prebuilt-packages.conf ]] || { echo "缺少预编译清单" >&2; exit 1; }
builders=()
declare -a mihomo_packages=()
while IFS='|' read -r directory kind name bins handler input; do
  [[ -n "$directory" && "$directory" != "#"* ]] || continue
  handler=${handler:-$name}; input=${input:-$directory}
  [[ $handler =~ ^[a-z0-9_-]+$ && -n $input && -n $kind && -n $bins ]] || { echo "无效预编译定义: $directory" >&2; exit 1; }
  sources[$name]="apps/$directory"
  input_roots[$name]="apps/$input"
  kinds[$name]="$kind"
  handlers[$name]="$handler"
  [[ $handler != mihomo ]] || mihomo_packages+=("$name")
  [[ " ${builders[*]} " == *" $handler "* ]] || builders+=("$handler")
done < <(tr -d ' \t\r' < core/assets/prebuilt-packages.conf)

case "$ARCH" in
  x86_64)          GOARCH=amd64 ; RUST_TARGET=x86_64-unknown-linux-musl ;;
  aarch64_generic) GOARCH=arm64 ; RUST_TARGET=aarch64-unknown-linux-musl ;;
  *) echo "::error::unsupported arch: $ARCH" >&2; exit 1 ;;
esac

export CGO_ENABLED=0 GOOS=linux GOARCH

# sing-box tiny 编译配置 (对齐 Package/sing-box-tiny/config 默认值)
SINGBOX_TAGS="badlinkname,tfogo_checklinkname0,with_clash_api,with_gvisor,with_quic,with_utls,with_wireguard"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

log() {
  if [[ ${PLAN_ONLY:-} != 1 || $1 == MISS* ]]; then printf '[prebuild:%s] %s\n' "$ARCH" "$*"; fi
}
die() { printf '::error::[prebuild:%s] %s\n' "$ARCH" "$*" >&2; exit 1; }

# 解析 Makefile 中的源码信息
resolve_source() {
  local makefile="$1" tmp
  [ -f "$makefile" ] || die "Makefile not found: $makefile"

  tmp="$(mktemp)"
  if ! python3 - "$makefile" > "$tmp" <<'PY'
import re, sys

path = sys.argv[1]
text = open(path, encoding='utf-8').read()

VARS = {}
for m in re.finditer(r'^[ \t]*([A-Z0-9_]+)\s*:?=\s*(.*)$', text, re.M):
    VARS.setdefault(m.group(1), m.group(2).strip())

def expand(value, depth=0):
    if depth > 6 or '$(' not in value:
        return value
    def repl(mo):
        name = mo.group(1)
        if name in VARS:
            return expand(VARS[name], depth + 1)
        return mo.group(0)
    return re.sub(r'\$\(([A-Z0-9_]+)\)', repl, value)

def var(name):
    return expand(VARS.get(name, ''))

version  = var('PKG_VERSION') or var('PKG_UPSTREAM_VERSION')
release  = var('PKG_RELEASE') or '1'
buildver = var('PKG_BUILD_VERSION')
url      = var('PKG_SOURCE_URL')
proto    = var('PKG_SOURCE_PROTO')
srcrev   = var('PKG_SOURCE_VERSION')

if proto == 'git' and url:
    m = re.match(r'https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$', url)
    if m:
        owner, repo = m.group(1), m.group(2)
        url = 'https://codeload.github.com/%s/%s/tar.gz/%s' % (
            owner, repo, srcrev or ('v' + version))

if not url:
    sys.exit('no usable PKG_SOURCE_URL in ' + path)
if not version:
    sys.exit('no PKG_VERSION in ' + path)

# 一行一个值，避免分隔符折叠（mapfile 逐行读取，空值保留为空行）
for value in (version, release, buildver, url.rstrip('?')):
    print(value)
PY
  then
    rm -f "$tmp"
    die "resolve source failed: $makefile"
  fi

  local -a fields=()
  mapfile -t fields < "$tmp"
  rm -f "$tmp"
  [ "${#fields[@]}" -ge 4 ] || die "incomplete source metadata: $makefile"

  SRC_VERSION="${fields[0]}"
  SRC_RELEASE="${fields[1]}"
  SRC_BUILDVER="${fields[2]}"
  SRC_URL="${fields[3]}"
  [ -n "$SRC_URL" ] || die "empty PKG_SOURCE_URL: $makefile"
}

# ------------------------------------------------------------------------------
# 下载并解压源码到 <work>/<name>，同时填充 SRC_* 全局变量
# ------------------------------------------------------------------------------
fetch_source() {
  local name="$1" makefile="$2"
  resolve_source "$makefile"
  log "$name: version=$SRC_VERSION"

  mkdir -p "$WORK/$name"
  curl -fsSL --retry 3 --retry-delay 2 -o "$WORK/$name.tar.gz" "$SRC_URL" \
    || die "download failed: $SRC_URL"
  tar xzf "$WORK/$name.tar.gz" --strip-components=1 -C "$WORK/$name" \
    || die "extract failed: $name"
}

# gobuild <srcdir> <outdir> <pkg-path> [tags] [ldflags]
gobuild() {
  local srcdir="$1" outdir="$2" pkg="$3" tags="${4:-}" ldflags="${5:-}"
  local args=(build -trimpath -buildvcs=false -o "$outdir/")
  [ -n "$tags" ] && args+=(-tags "$tags")
  [ -n "$ldflags" ] && args+=(-ldflags "$ldflags")
  args+=("$pkg")

  ( cd "$srcdir" && GOFLAGS="-mod=mod" go "${args[@]}" ) \
    || die "go build failed: $pkg ($srcdir)"
}

assert_elf() {
  local f="$1" desc
  [ -s "$f" ] || die "empty output: $f"
  desc="$(file -b "$f")"
  case "$desc" in
    *ELF*) log "  -> $(basename "$f"): $(echo "$desc" | cut -d, -f1-2)" ;;
    *) die "not an ELF: $f ($desc)" ;;
  esac
}

# Plan with exactly the same component signatures used for building. No network in plan mode.
declare -A misses=()
stamp() {
  local pkg="$1" sig="$2"
  printf '%s %s %s\n' "$ARCH" "${recipe_hash[$pkg]}" "$sig"
}

is_cached() {
  if valid_cached "$@"; then return 0; fi
  if [[ ${PLAN_ONLY:-} == 1 ]]; then
    local pkg="$1"
    misses[${kinds[$pkg]}]=1
    misses[$pkg]=1
    log "MISS $pkg"
    return 0
  fi
  return 1
}

valid_cached() {
  local pkg="$1" sig="$2"; shift 2
  local stamp_file="$OUT/$pkg/.stamp"

  [ -f "$stamp_file" ] || return 1
  [[ $(<"$stamp_file") == "$(stamp "$pkg" "$sig")" ]] || return 1

  local f
  for f in "$@"; do
    [ -s "$f" ] || return 1
    case "$f" in
      *.txt) ;;
      *)
        file -b "$f" | grep -q 'ELF' || return 1
        ;;
    esac
  done

  return 0
}

write_stamp() {
  local pkg="$1" sig="$2"
  mkdir -p "$OUT/$pkg"
  stamp "$pkg" "$sig" > "$OUT/$pkg/.stamp"
}

# ==============================================================================
# 各包预编译
# ==============================================================================

prebuild_frp() {
  local mk="${sources[frp]}/Makefile"
  [ -f "$mk" ] || { log "SKIP frp (包已移除)"; return 0; }

  resolve_source "$mk"
  local sig="${SRC_VERSION}_${SRC_URL}"
  local out="$OUT/frp/bin"

  if is_cached frp "$sig" "$out/frpc" "$out/frps"; then
    log "SKIP frp (产物已是最新: $SRC_VERSION)"
    return 0
  fi

  local src="$WORK/frp"
  fetch_source frp "$mk"
  rm -f "$OUT/frp/.stamp"
  rm -rf "$out"; mkdir -p "$out"

  local ldflags="-s -w -X github.com/fatedier/frp/pkg/util/version.version=$SRC_VERSION"
  # GO_PKG_BUILD_PKG:=github.com/fatedier/frp/cmd/... -> frpc + frps
  gobuild "$src" "$out" ./cmd/frpc noweb "$ldflags"
  gobuild "$src" "$out" ./cmd/frps noweb "$ldflags"
  assert_elf "$out/frpc"; assert_elf "$out/frps"

  write_stamp frp "$sig"
}

prebuild_mosdns() {
  local mk="${sources[mosdns]}/Makefile"
  [ -f "$mk" ] || { log "SKIP mosdns (包已移除)"; return 0; }

  resolve_source "$mk"
  local sig="${SRC_VERSION}_${SRC_RELEASE}_${SRC_URL}"
  local out="$OUT/mosdns/bin"

  if is_cached mosdns "$sig" "$out/mosdns"; then
    log "SKIP mosdns (产物已是最新: $SRC_VERSION-$SRC_RELEASE)"
    return 0
  fi

  local src="$WORK/mosdns"
  fetch_source mosdns "$mk"
  rm -f "$OUT/mosdns/.stamp"
  rm -rf "$out"; mkdir -p "$out"

  local ldflags="-s -w -X main.version=v$SRC_VERSION-r$SRC_RELEASE"
  # GO_PKG_BUILD_PKG 未设置 -> 构建模块根目录
  gobuild "$src" "$out" . "" "$ldflags"
  assert_elf "$out/mosdns"

  write_stamp mosdns "$sig"
}

prebuild_mihomo() {
  local pkg dir src out ldflags sig
  for pkg in "${mihomo_packages[@]}"; do
    dir="${sources[$pkg]}"
    [ -f "$dir/Makefile" ] || { log "SKIP $pkg (包已移除)"; continue; }

    resolve_source "$dir/Makefile"
    sig="${SRC_VERSION}_${SRC_BUILDVER}_${SRC_URL}"
    out="$OUT/$pkg/bin"

    if is_cached "$pkg" "$sig" "$out/mihomo"; then
      log "SKIP $pkg (产物已是最新: $SRC_BUILDVER)"
      continue
    fi

    src="$WORK/$pkg"
    fetch_source "$pkg" "$dir/Makefile"

    rm -f "$OUT/$pkg/.stamp"
    rm -rf "$OUT/$pkg"; mkdir -p "$out"
    ldflags="-s -w"
    ldflags+=" -X github.com/metacubex/mihomo/constant.Version=$SRC_BUILDVER"
    ldflags+=" -X github.com/metacubex/mihomo/constant.BuildTime=$(date -u -Iseconds)"

    # GO_PKG_TAGS:=with_gvisor
    gobuild "$src" "$out" . with_gvisor "$ldflags"
    assert_elf "$out/mihomo"

    write_stamp "$pkg" "$sig"
  done
}

prebuild_singbox() {
  local mk="${sources[sing-box]}/Makefile"
  [ -f "$mk" ] || { log "SKIP sing-box (包已移除)"; return 0; }

  resolve_source "$mk"
  local sig="${SRC_VERSION}_${SRC_URL}_${SINGBOX_TAGS}"
  local out="$OUT/sing-box/bin"

  if is_cached sing-box "$sig" "$out/sing-box" "$OUT/sing-box/features.txt"; then
    log "SKIP sing-box (产物已是最新: $SRC_VERSION)"
    return 0
  fi

  local src="$WORK/sing-box"
  fetch_source sing-box "$mk"
  rm -f "$OUT/sing-box/.stamp"
  rm -rf "$out"; mkdir -p "$out"

  local tags="$SINGBOX_TAGS"
  local ldflags="-s -w -checklinkname=0"
  ldflags+=" -X github.com/sagernet/sing-box/constant.Version=$SRC_VERSION"
  ldflags+=" -X runtime.godebugDefault=multipathtcp=0,tlssha1=1"

  gobuild "$src" "$out" ./cmd/sing-box "$tags" "$ldflags"
  assert_elf "$out/sing-box"

  # 导出特性列表供容器校验
  local features
  features=$(echo "$SINGBOX_TAGS" | tr ',' '\n' | sed -n 's/^with_//p' | tr 'a-z' 'A-Z')
  [ -n "$features" ] || die "sing-box: 未能推导特性名"
  printf '%s\n' $features > "$OUT/sing-box/features.txt"

  write_stamp sing-box "$sig"
}

prebuild_einat() {
  local mk="${sources[einat-ebpf]}/Makefile"
  [ -f "$mk" ] || { log "SKIP einat-ebpf (包已移除)"; return 0; }

  resolve_source "$mk"
  local sig="${SRC_VERSION}_${SRC_URL}"
  local out="$OUT/einat-ebpf/bin"

  if is_cached einat-ebpf "$sig" "$out/einat"; then
    log "SKIP einat-ebpf (产物已是最新: $SRC_VERSION)"
    return 0
  fi

  local src="$WORK/einat-ebpf"
  fetch_source einat-ebpf "$mk"
  rm -f "$OUT/einat-ebpf/.stamp"
  rm -rf "$out"; mkdir -p "$out"

  # 获取 libbpf 头文件供 build.rs 编译 BPF
  local inc="$WORK/libbpf-inc"
  curl -fsSL --retry 3 -o "$WORK/libbpf.tar.gz" \
    "https://github.com/libbpf/libbpf/archive/refs/tags/v1.7.0.tar.gz" \
    || die "download libbpf headers failed"
  tar xzf "$WORK/libbpf.tar.gz" -C "$WORK"
  mkdir -p "$inc/bpf"
  cp -f "$WORK"/libbpf-1.7.0/src/*.h "$inc/bpf/"

  command -v clang >/dev/null || die "clang is required for einat-ebpf bpf build"
  command -v llvm-strip >/dev/null || die "llvm-strip is required for einat-ebpf bpf build"

  ( cd "$src" && EINAT_BPF_CFLAGS="-I$inc" \
      cargo build --release --locked --target "$RUST_TARGET" \
        --no-default-features --features aya,ipv6 ) \
    || die "cargo build failed: einat-ebpf"

  cp "$src/target/$RUST_TARGET/release/einat" "$out/einat"
  assert_elf "$out/einat"

  write_stamp einat-ebpf "$sig"
}

flowcone_sig() {
  (
    cd "$REPO_ROOT"
    git ls-files -s "${input_roots[flowcone]}" 2>/dev/null || find "${input_roots[flowcone]}" -type f -exec sha256sum {} +
    git status --porcelain "${input_roots[flowcone]}" 2>/dev/null || true
  ) | sha256sum | awk '{print $1}'
}

prebuild_flowcone() {
  local dir="$REPO_ROOT/${input_roots[flowcone]}" out="$OUT/flowcone/bin"
  [ -d "$dir/crates/flowcone-daemon" ] || { log "SKIP flowcone (包已移除)"; return 0; }

  local sig
  sig="$(flowcone_sig)"

  if is_cached flowcone "$sig" "$out/flowcone"; then
    log "SKIP flowcone (产物已是最新: $sig)"
    return 0
  fi

  rm -f "$OUT/flowcone/.stamp"
  rm -rf "$OUT/flowcone"; mkdir -p "$out"

  # 使用 flowcone 已签入的 ebpf 产物
  ( cd "$dir" && cargo build --release --locked -p flowcone-daemon --target "$RUST_TARGET" ) \
    || die "cargo build failed: flowcone"

  cp "$dir/target/$RUST_TARGET/release/flowcone" "$out/flowcone"
  assert_elf "$out/flowcone"

  write_stamp flowcone "$sig"
}

prebuild_honk() {
  local mk="${sources[honk]}/Makefile"
  [ -f "$mk" ] || { log "SKIP honk (包已移除)"; return 0; }

  local script="$REPO_ROOT/${sources[honk]}/build_honk_core.sh"
  local toolchain="$REPO_ROOT/${sources[honk]}/honk_toolchain.sh"
  [ -x "$script" ] || die "honk prebuild script not found: $script"

  local src_ver
  src_ver="$(sed -n 's/^HONK_SRC_VERSION:=[[:space:]]*//p' "$mk" | tr -d ' \r\n')"
  [ -n "$src_ver" ] || die "HONK_SRC_VERSION not found in $mk"

  local script_hash
  script_hash="$(sha256sum "$script" "$toolchain" | cut -d' ' -f1 | sha256sum | awk '{print $1}')"
  local sig="${src_ver}_${script_hash}"
  local out="$OUT/honk/bin"

  if is_cached honk "$sig" "$out/honk-core"; then
    log "SKIP honk (产物已是最新: $src_ver)"
    return 0
  fi

  rm -f "$OUT/honk/.stamp"
  rm -rf "$out"; mkdir -p "$out"

  "$script" "$ARCH" "$out/honk-core" || die "honk prebuild failed via build_honk_core.sh"

  assert_elf "$out/honk-core"

  write_stamp honk "$sig"

  # 源码与 target 只在本次构建需要，清掉给后面的 Rust 包腾磁盘
  rm -rf "${sources[honk]}/honk-src"
}

prebuild_ecmpilot() {
  local dir="$REPO_ROOT/${sources[ecmpilot]}" out="$OUT/ecmpilot/bin" sig
  [ -f "$dir/Makefile" ] || return 0
  sig="$(cd "$dir" && find src build.sh -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)"
  if is_cached ecmpilot "$sig" "$out/ecmp-optimizer" "$out/luci.ecmp_optimizer"; then
    log "SKIP ECMPilot (产物已是最新)"
    return 0
  fi
  rm -f "$OUT/ecmpilot/.stamp"
  sh "$dir/build.sh" "$dir/src" "$out"
  assert_elf "$out/ecmp-optimizer"
  assert_elf "$out/luci.ecmp_optimizer"
  write_stamp ecmpilot "$sig"
}

prebuild_dae() {
  local dir="$REPO_ROOT/${sources[dae]}"
  local mk="$dir/Makefile"
  [ -f "$mk" ] || { log "SKIP dae (包已移除)"; return 0; }

  local script="$dir/build_dae_core.sh"
  [ -x "$script" ] || die "dae prebuild script not found: $script"

  local src_ver
  src_ver="$(sed -n 's/^DAE_SRC_VERSION:=[[:space:]]*//p' "$mk" | tr -d ' \r\n')"
  [ -n "$src_ver" ] || die "DAE_SRC_VERSION not found in $mk"

  local pgo_hash="" script_hash
  if [ -f "$dir/pprof/default.pgo" ]; then
    pgo_hash="$(sha256sum "$dir/pprof/default.pgo" | awk '{print $1}')"
  fi
  script_hash="$(sha256sum "$script" | awk '{print $1}')"
  local sig="${src_ver}_${pgo_hash}_${script_hash}"
  local out="$OUT/dae/bin"

  if is_cached dae "$sig" "$out/dae"; then
    log "SKIP dae (产物已是最新: $src_ver)"
    return 0
  fi

  rm -f "$OUT/dae/.stamp"
  rm -rf "$out"; mkdir -p "$out"

  "$script" "$ARCH" "$out/dae" || die "dae prebuild failed via build_dae_core.sh"

  # 构建脚本会在产物旁留一份目标架构戳；Go 预编译注入整目录拷贝 bin/*，
  # 这里只保留 ELF 本体，避免把 stamp 装进 /usr/bin。
  rm -f "$out/dae.stamp"
  assert_elf "$out/dae"

  write_stamp dae "$sig"

  # 源码与 eBPF 产物只在本次构建需要，清掉腾磁盘
  rm -rf "$dir/dae-src"
}

# ==============================================================================
ONLY=",${PREBUILD_ONLY:-},"
want() {
  [ "$ONLY" = ",," ] && return 0
  case "$ONLY" in *",$1,"*) return 0 ;; *) return 1 ;; esac
}

main() {
  log "repo=$REPO_ROOT out=$OUT goarch=$GOARCH rust_target=$RUST_TARGET"

  local handler fn pkg toolchain recipe dir kind
  for pkg in "${!sources[@]}"; do
    handler=${handlers[$pkg]}
    want "$handler" || continue
    [[ -f "${sources[$pkg]}/Makefile" ]] || continue
    fn="prebuild_${handler//-/}"
    declare -F "$fn" >/dev/null || die "缺少构建函数: $fn"
    case "${kinds[$pkg]}" in
      go) toolchain=$(go env GOVERSION); recipe=$(declare -f gobuild) ;;
      rust) toolchain=$(rustc -V); recipe="$RUST_TARGET" ;;
      *) die "不支持的构建类型: ${kinds[$pkg]}" ;;
    esac
    recipe_hash[$pkg]=$( {
      printf '%s\n' "$toolchain" "$recipe" "$GOARCH" "$CGO_ENABLED"
      declare -f "$fn"
      case "$handler" in frp|mosdns|mihomo|sing-box|einat) declare -f resolve_source fetch_source ;; esac
    } | sha256sum | cut -d' ' -f1)
  done
  for handler in "${builders[@]}"; do
    want "$handler" || continue
    fn="prebuild_${handler//-/}"
    "$fn"
  done
  if [[ ${PLAN_ONLY:-} == 1 ]]; then
    for kind in go rust honk; do
      echo "$kind=${misses[$kind]:-0}" >> "${GITHUB_OUTPUT:?}"
    done
    return 0
  fi
  if [[ -z ${PREBUILD_ONLY:-} ]]; then
    for dir in "$OUT"/*/; do
      [[ -f "$dir/.stamp" && ! -L "${dir%/}" ]] || continue
      pkg=$(basename "$dir")
      if [[ -z ${sources[$pkg]:-} || ! -f ${sources[$pkg]}/Makefile ]]; then rm -rf -- "$dir"; fi
    done
  fi

  ( cd "$OUT" && find . -type f ! -name 'manifest.txt' ! -name '.*' ! -name '*.stamp*' | sed 's|^\./||' | sort ) > "$OUT/manifest.txt"
  log "产物清单:"
  sed 's/^/    /' "$OUT/manifest.txt"

  log "全部预编译完成"
}

main "$@"
