#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# 从 OpenWrt SDK 构建产物生成 GitHub Release 用的签名软件源。
#
# 用法（在已执行 setup.sh 的 OpenWrt 25.12 SDK 根目录运行）：
#   sh scripts/build-feed.sh <dist-dir> <keys-dir> <out-dir>
#
# 输入：
#   dist-dir  本次 Release 的平铺目录，里面有 .ipk 与 .apk；其他文件（例如
#             .size 侧车）会被忽略。
#   keys-dir  必须包含以下四个文件，私钥只从 Actions Secrets 解码到临时目录：
#               appdpi-ipk.sec  usign 私钥
#               appdpi-ipk.pub  usign 公钥
#               appdpi-apk.key  EC P-256 私钥（PEM）
#               appdpi-apk.pem  对应公钥（PEM）
#   out-dir   输出目录；对应 Release 的平铺目录。脚本只在全部索引生成并验证
#             成功后才替换其中的软件源文件，失败时不会留下半成品。
#
# 产物：
#   Packages.gz、Packages.sig
#   packages-<arch>.adb（每个 25.12 核心架构一个）
#   appdpi-ipk.pub、appdpi-apk.pem
#
# 约束（本地 SDK/rootfs 已实测）：
#   - IPK 一个合并索引即可，其他架构由 opkg 忽略；Packages.sig 签的是解压后的
#     Packages，必须先过滤字段、必要时补换行，再签名，最后才 gzip。
#   - APK 必须一架构一个索引；每个索引包含该架构的核心包和全部 noarch 包。
#     apk 3.x 默认包路径是 ${name}-${version}.apk，必须用 pkgname-spec 对齐
#     ${name}-${version}-${arch}.apk，否则包下载 URL 会拼错。
#   - 25.12 的架构集合由 SDK 构建矩阵（scripts/ci-matrix.py）给出，再从 APK
#     元数据确认本次实际带了哪些核心包；缺一个架构就拒绝发布，避免更新
#     releases/latest 后某些设备找不到自己的索引。
#   - 公钥必须与私钥成对；签名生成后分别用 usign 和 apk verify 校验。APK
#     校验时使用只含公钥的临时目录，不能把私钥目录直接交给 apk verify。
set -eu

if [ "$#" -ne 3 ]; then
    echo "用法: $0 <dist-dir> <keys-dir> <out-dir>" >&2
    exit 2
fi

DIST=$1
KEYS=$2
OUT=$3

fail() {
    echo "build-feed: $*" >&2
    exit 1
}

[ -d "$DIST" ] || fail "dist-dir 不存在：$DIST"
[ -d "$KEYS" ] || fail "keys-dir 不存在：$KEYS"

REPO_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P) || fail "无法定位仓库根目录"
SDK_DIR=${SDK_DIR:-$(pwd -P)}
APK_BIN=${APK_BIN:-"$SDK_DIR/staging_dir/host/bin/apk"}
USIGN=${USIGN:-"$SDK_DIR/staging_dir/host/bin/usign"}
MKHASH=${MKHASH:-"$SDK_DIR/staging_dir/host/bin/mkhash"}
IPKG_INDEX=${IPKG_INDEX:-"$SDK_DIR/scripts/ipkg-make-index.sh"}
PYTHON=${PYTHON:-python3}

for tool in "$APK_BIN" "$USIGN" "$MKHASH" "$IPKG_INDEX"; do
    [ -e "$tool" ] || fail "缺少 SDK 工具：$tool"
done
[ -x "$APK_BIN" ] || fail "apk 不可执行：$APK_BIN"
[ -x "$USIGN" ] || fail "usign 不可执行：$USIGN"
[ -x "$MKHASH" ] || fail "mkhash 不可执行：$MKHASH"
command -v "$PYTHON" >/dev/null 2>&1 || fail "需要 python3（用于解析 SDK 架构矩阵与包元数据）"
command -v gzip >/dev/null 2>&1 || fail "需要 gzip"
command -v mktemp >/dev/null 2>&1 || fail "需要 mktemp"

case "$("$APK_BIN" --version 2>&1)" in
    apk-tools\ 3.*) ;;
    *) fail "必须是 OpenWrt 25.12 SDK 的 apk-tools 3.x：$APK_BIN" ;;
esac

IPK_SEC=$KEYS/appdpi-ipk.sec
IPK_PUB=$KEYS/appdpi-ipk.pub
APK_KEY=$KEYS/appdpi-apk.key
APK_PUB=$KEYS/appdpi-apk.pem
for key in "$IPK_SEC" "$IPK_PUB" "$APK_KEY" "$APK_PUB"; do
    [ -s "$key" ] || fail "缺少或空的密钥文件：$key"
done

umask 022
WORK=$(mktemp -d "${TMPDIR:-/tmp}/appdpi-feed.XXXXXX") || fail "无法创建临时目录"
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

mkdir -p "$WORK/ipk" "$WORK/pub-apk"

# APK 校验只放公钥；私钥只作为 mkndx 的签名参数读取。
cp "$APK_PUB" "$WORK/pub-apk/appdpi.pem"

# 只接受平铺的包文件。Release 资产是平铺下载的；如果误传了子目录，索引里的
# Filename 会与实际下载路径对不上，宁可直接失败。
if [ -n "$(find "$DIST" -mindepth 2 -type f \( -name '*.ipk' -o -name '*.apk' \) -print -quit)" ]; then
    fail "dist-dir 里的 .ipk/.apk 必须位于同一层（Release 软件源是平铺布局）"
fi

find "$DIST" -maxdepth 1 -type f -name '*.ipk' -print | sort > "$WORK/ipk-list"
find "$DIST" -maxdepth 1 -type f -name '*.apk' -print | sort > "$WORK/apk-list"
IPK_COUNT=$(wc -l < "$WORK/ipk-list" | tr -d ' ')
APK_COUNT=$(wc -l < "$WORK/apk-list" | tr -d ' ')
[ "$IPK_COUNT" -gt 0 ] || fail "dist-dir 里没有 .ipk，拒绝发布空 IPK 索引"
[ "$APK_COUNT" -gt 0 ] || fail "dist-dir 里没有 .apk，拒绝发布空 APK 索引"

# 以仓库 CI 的架构矩阵作为完整集合；再从 APK 核心包元数据确认本次实际存在
# 哪些架构。两边必须完全一致，避免 releases/latest 丢掉某个架构的索引。
matrix_arches() {
    "$PYTHON" "$REPO_DIR/scripts/ci-matrix.py" --mode core --arch all --sdk "$1" |
        "$PYTHON" -c 'import json,sys; d=json.load(sys.stdin); print(" ".join(x["arch"] for x in d["include"]))'
}
EXPECTED_APK_ARCHES=$(matrix_arches openwrt-25.12) || fail "无法取得 25.12 架构矩阵"
EXPECTED_IPK_ARCHES=$(matrix_arches openwrt-24.10) || fail "无法取得 24.10 架构矩阵"
[ -n "$EXPECTED_APK_ARCHES" ] || fail "25.12 架构矩阵为空"
[ -n "$EXPECTED_IPK_ARCHES" ] || fail "24.10 架构矩阵为空"

# ---- APK：用包元数据建立 name/version/arch/文件名 对应表 ----
: > "$WORK/apk-meta.tsv"
while IFS= read -r file; do
    base=${file##*/}
    if ! dump=$("$APK_BIN" adbdump "$file" 2>/dev/null); then
        fail "无法解析 APK 元数据：$base"
    fi
    name=$(printf '%s\n' "$dump" | sed -n 's/^  name: //p' | head -n 1)
    version=$(printf '%s\n' "$dump" | sed -n 's/^  version: //p' | head -n 1)
    arch=$(printf '%s\n' "$dump" | sed -n 's/^  arch: //p' | head -n 1)
    [ -n "$name" ] && [ -n "$version" ] && [ -n "$arch" ] ||
        fail "APK 元数据缺少 name/version/arch：$base"
    expected="$name-$version-$arch.apk"
    [ "$base" = "$expected" ] ||
        fail "APK 文件名必须是 <name>-<version>-<arch>.apk：$base 应为 $expected"
    printf '%s\t%s\t%s\t%s\n' "$base" "$name" "$version" "$arch" >> "$WORK/apk-meta.tsv"
done < "$WORK/apk-list"

"$PYTHON" - "$WORK/apk-meta.tsv" "$EXPECTED_APK_ARCHES" <<'PY'
import sys
from pathlib import Path

meta, expected_text = Path(sys.argv[1]), sys.argv[2]
expected = set(expected_text.split())
rows = []
for line in meta.read_text(encoding="utf-8").splitlines():
    parts = line.split("\t")
    if len(parts) != 4:
        raise SystemExit(f"build-feed: APK 元数据格式错误：{line!r}")
    rows.append(parts)

seen = set()
for _, name, _, arch in rows:
    key = (name, arch)
    if key in seen:
        raise SystemExit(f"build-feed: APK 中同一 name+arch 出现多次：{name} / {arch}")
    seen.add(key)
    if arch != "noarch" and arch not in expected:
        raise SystemExit(f"build-feed: APK 含未知架构 {arch}（{name}）")

core_arches = {arch for _, name, _, arch in rows if name == "appdpi" and arch != "noarch"}
if not core_arches:
    raise SystemExit("build-feed: 没有带架构的 appdpi 核心 APK")
missing = sorted(expected - core_arches)
extra = sorted(core_arches - expected)
if missing or extra:
    detail = []
    if missing:
        detail.append("缺少 " + " ".join(missing))
    if extra:
        detail.append("多出 " + " ".join(extra))
    raise SystemExit("build-feed: APK 核心架构与 25.12 矩阵不一致：" + "；".join(detail))
PY

# ---- APK：每个架构一个索引 ----
for arch in $EXPECTED_APK_ARCHES; do
    file_list=$WORK/apk-files-$arch
    awk -F '\t' -v a="$arch" '$4 == a || $4 == "noarch" { print $1 }' \
        "$WORK/apk-meta.tsv" > "$file_list"
    [ -s "$file_list" ] || fail "架构 $arch 没有 APK 包"

    # 该架构必须有核心包；没有核心包索引就不能作为该架构的可用源。
    if ! awk -F '\t' -v a="$arch" '$2 == "appdpi" && $4 == a { found = 1 } END { exit !found }' \
        "$WORK/apk-meta.tsv"; then
        fail "架构 $arch 缺少 appdpi 核心包"
    fi

    # 在 dist-dir 里就地传包名，避免 mkndx 把输入路径写进索引。
    (
        cd "$DIST" || exit 1
        set --
        while IFS= read -r name; do
            set -- "$@" "$name"
        done < "$file_list"
        "$APK_BIN" --keys-dir "$WORK/pub-apk" mkndx \
            --allow-untrusted \
            --pkgname-spec '${name}-${version}-${arch}.apk' \
            --sign-key "$APK_KEY" \
            --output "$WORK/packages-$arch.adb" \
            "$@"
    ) || fail "生成 APK 索引失败：$arch"

    "$APK_BIN" verify --keys-dir "$WORK/pub-apk" \
        "$WORK/packages-$arch.adb" >/dev/null 2>&1 ||
        fail "APK 索引签名校验失败：$arch"

    "$APK_BIN" adbdump --format json "$WORK/packages-$arch.adb" \
        > "$WORK/index-$arch.json" 2>/dev/null ||
        fail "无法解析生成的 APK 索引：$arch"

    "$PYTHON" - "$WORK/apk-meta.tsv" "$arch" "$WORK/index-$arch.json" "$DIST" <<'PY'
import json
import sys
from pathlib import Path

meta, target_arch, index_path, dist = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4])
expected = set()
for line in meta.read_text(encoding="utf-8").splitlines():
    filename, name, version, arch = line.split("\t")
    if arch == target_arch or arch == "noarch":
        expected.add((name, version, arch))
        if not (dist / filename).is_file():
            raise SystemExit(f"build-feed: APK 索引引用了不存在的文件：{filename}")

data = json.loads(index_path.read_text(encoding="utf-8"))
if data.get("pkgname-spec") != "${name}-${version}-${arch}.apk":
    raise SystemExit(f"build-feed: APK 索引 pkgname-spec 不正确：{target_arch}")
got = set()
for pkg in data.get("packages", []):
    got.add((pkg.get("name"), pkg.get("version"), pkg.get("arch")))
    if pkg.get("arch") not in (target_arch, "noarch"):
        raise SystemExit(f"build-feed: APK 索引 {target_arch} 混入其他架构：{pkg.get('name')} / {pkg.get('arch')}")
if got != expected:
    raise SystemExit(f"build-feed: APK 索引 {target_arch} 包集合与元数据不一致")
PY
done

# ---- IPK：合并索引，先过滤字段，补 usign 长度 bug 的换行，再签名、压缩 ----
while IFS= read -r file; do
    cp "$file" "$WORK/ipk/${file##*/}" || fail "复制 IPK 失败：$file"
done < "$WORK/ipk-list"

(
    cd "$WORK/ipk" || exit 1
    MKHASH="$MKHASH" "$IPKG_INDEX" . > "$WORK/Packages.manifest" 2> "$WORK/ipkg-index.log"
) || {
    cat "$WORK/ipkg-index.log" >&2
    fail "生成 IPK 索引失败"
}

LC_ALL=C grep -vE '^(Maintainer|LicenseFiles|Source|SourceName|Require|SourceDateEpoch)' \
    "$WORK/Packages.manifest" > "$WORK/ipk/Packages" ||
    fail "过滤 IPK 索引字段失败"
[ -s "$WORK/ipk/Packages" ] || fail "生成的 IPK 索引为空"

"$PYTHON" - "$WORK/ipk/Packages" "$DIST" "$EXPECTED_IPK_ARCHES" <<'PY'
import sys
from pathlib import Path

packages_path, dist, expected_text = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
expected_ipk_arches = set(expected_text.split())
entries = []
current = {}
last_key = None
for line in packages_path.read_text(encoding="utf-8").splitlines() + [""]:
    if not line.strip():
        if current:
            entries.append(current)
            current = {}
            last_key = None
        continue
    if line[:1] in (" ", "\t") and last_key:
        current[last_key] += "\n" + line
        continue
    if ":" not in line:
        continue
    key, value = line.split(":", 1)
    current[key.strip()] = value.strip()
    last_key = key.strip()

filenames = set()
core_arches = []
for entry in entries:
    pkg = entry.get("Package")
    arch = entry.get("Architecture")
    filename = entry.get("Filename")
    if not pkg or not arch or not filename:
        raise SystemExit("build-feed: IPK 索引条目缺少 Package/Architecture/Filename")
    if "/" in filename or filename != Path(filename).name:
        raise SystemExit(f"build-feed: IPK Filename 必须是平铺文件名：{filename}")
    if not (dist / filename).is_file():
        raise SystemExit(f"build-feed: IPK 索引引用了不存在的文件：{filename}")
    if filename in filenames:
        raise SystemExit(f"build-feed: IPK 索引重复引用文件：{filename}")
    filenames.add(filename)
    if pkg == "appdpi":
        core_arches.append(arch)

actual_files = {p.name for p in dist.glob("*.ipk")}
if filenames != actual_files:
    missing = sorted(actual_files - filenames)
    extra = sorted(filenames - actual_files)
    raise SystemExit(f"build-feed: IPK 索引文件集合不完整：缺少 {missing}，多出 {extra}")
if len(core_arches) != len(set(core_arches)):
    raise SystemExit("build-feed: IPK 索引中同一架构的 appdpi 核心包出现多次")
actual_arches = set(core_arches)
missing = sorted(expected_ipk_arches - actual_arches)
extra = sorted(actual_arches - expected_ipk_arches)
if missing or extra:
    raise SystemExit(f"build-feed: IPK 核心架构与 24.10 矩阵不一致：缺少 {missing}，多出 {extra}")
PY

# OpenWrt usign 的 SHA-512 长度补丁：在字段过滤之后、签名之前补换行。
pkg_size=$(wc -c < "$WORK/ipk/Packages" | tr -d ' ')
case $(( (64 + pkg_size) % 128 )) in
    110|111)
        printf '\n\n' >> "$WORK/ipk/Packages"
        ;;
esac

(
    cd "$WORK/ipk" || exit 1
    "$USIGN" -S -m Packages -s "$IPK_SEC" -x Packages.sig
) || fail "IPK 索引签名失败"
"$USIGN" -V -p "$IPK_PUB" -m "$WORK/ipk/Packages" -x "$WORK/ipk/Packages.sig" \
    >/dev/null 2>&1 || fail "IPK 索引签名校验失败"
gzip -9nc "$WORK/ipk/Packages" > "$WORK/Packages.gz" ||
    fail "压缩 IPK 索引失败"
gzip -t "$WORK/Packages.gz" || fail "IPK 索引 gzip 校验失败"

# ---- 全部生成并验证成功后再发布到 out-dir，避免半成品 ----
mkdir -p "$OUT" || fail "无法创建 out-dir：$OUT"

rm -f "$OUT/Packages.gz" "$OUT/Packages.sig" "$OUT/appdpi-ipk.pub" "$OUT/appdpi-apk.pem" ||
    fail "无法清理 out-dir 中的旧软件源文件"
for old in "$OUT"/packages-*.adb; do
    if [ -e "$old" ]; then
        rm -f "$old" || fail "无法清理旧 APK 索引：$old"
    fi
done

cp "$WORK/Packages.gz" "$OUT/Packages.gz"
cp "$WORK/ipk/Packages.sig" "$OUT/Packages.sig"
cp "$IPK_PUB" "$OUT/appdpi-ipk.pub"
cp "$APK_PUB" "$OUT/appdpi-apk.pem"
for arch in $EXPECTED_APK_ARCHES; do
    cp "$WORK/packages-$arch.adb" "$OUT/packages-$arch.adb"
done

[ -s "$OUT/Packages.gz" ] && [ -s "$OUT/Packages.sig" ] &&
    [ -s "$OUT/appdpi-ipk.pub" ] && [ -s "$OUT/appdpi-apk.pem" ] ||
    fail "发布后的软件源文件不完整"

echo "build-feed: IPK 索引已生成（${IPK_COUNT} 个包，$(echo $EXPECTED_IPK_ARCHES | wc -w | tr -d ' ') 个核心架构）"
echo "build-feed: APK 索引已生成（${APK_COUNT} 个包，$(echo $EXPECTED_APK_ARCHES | wc -w | tr -d ' ') 个架构）"
echo "build-feed: 输出目录：$OUT"
