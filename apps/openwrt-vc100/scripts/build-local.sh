#!/bin/bash
# Build against an existing configured SDK/build tree, restoring its configuration.
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
sdk=$(realpath "${1:?Usage: scripts/build-local.sh /path/to/configured-sdk [jobs]}")
jobs=${2:-2}
[[ "$jobs" =~ ^[1-9][0-9]*$ ]] || { echo "Invalid job count" >&2; exit 2; }
test -f "$sdk/.config" && test -f "$sdk/rules.mk" && test -f "$sdk/feeds/luci/luci.mk"
exec 9>"$sdk/.vc100-build.lock"
flock -n 9 || { echo "Another VC100 local build is active" >&2; exit 1; }
backup=$(mktemp -d)
cp -p "$sdk/.config" "$backup/config"
if [ -f "$sdk/.config.old" ]; then cp -p "$sdk/.config.old" "$backup/config.old"; fi
restore() {
  result=$?
  trap - EXIT
  for package in vc100 luci-app-vc100; do
    if [ -f "$backup/$package.link-created" ]; then
      if [ "$(readlink "$sdk/package/$package" 2>/dev/null || true)" = "$src/$package" ]; then rm "$sdk/package/$package"; fi
    fi
  done
  cp -p "$backup/config" "$sdk/.config"
  if [ -f "$backup/config.old" ]; then cp -p "$backup/config.old" "$sdk/.config.old"; else rm -f "$sdk/.config.old"; fi
  rm -rf "$backup"
  printf "Local SDK exit: %s; original configuration restored.\n" "$result"
  exit "$result"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
for package in vc100 luci-app-vc100; do
  if [ "$(readlink "$sdk/package/$package" 2>/dev/null || true)" = "$src/$package" ]; then continue; fi
  if [ -e "$sdk/package/$package" ] || [ -L "$sdk/package/$package" ]; then
    echo "Refusing to replace existing package: $sdk/package/$package" >&2; exit 1
  fi
  ln -s "$src/$package" "$sdk/package/$package"
  touch "$backup/$package.link-created"
done
mkdir -p "$sdk/dl/vc100"
if [ -d "$src/.cache/binaries" ]; then
  find "$src/.cache/binaries" -maxdepth 1 -name "*.bin" -exec cp {} "$sdk/dl/vc100/" \;
fi
cd "$sdk"
printf "\nCONFIG_PACKAGE_vc100=m\nCONFIG_PACKAGE_luci-app-vc100=m\nCONFIG_LUCI_LANG_zh_Hans=y\n" >> .config
make defconfig
make -j"$jobs" package/vc100/compile V=s
make -j"$jobs" package/luci-app-vc100/compile V=s
python3 - "$src" "$sdk" <<'PY'
import hashlib, pathlib, re, shutil, sys
src, sdk = map(pathlib.Path, sys.argv[1:])
sys.path.insert(0, str(src / "scripts"))
from artifacts import current_artifacts, remove_stale
config = (sdk / ".config").read_text()
arch = re.search(r'^CONFIG_TARGET_ARCH_PACKAGES="([a-zA-Z0-9_-]+)"$', config, re.M).group(1)
fmt = "apk" if "CONFIG_USE_APK=y" in config else "ipk"
out = src / "dist" / ("local-" + arch + "-" + fmt)
out.mkdir(parents=True, exist_ok=True)
artifacts = current_artifacts(src, sdk, fmt)
remove_stale(out)
copied = []
for path in artifacts:
    shutil.copy2(path, out / path.name)
    copied.append(path.name)
shutil.copy2(src / "vc100/upstream.json", out / "upstream.json")
with (out / "sha256sums").open("w") as sums:
    for path in sorted(out.iterdir()):
        if path.is_file() and path.name != "sha256sums":
            print(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name, file=sums)
print("Built packages: " + ", ".join(sorted(set(copied))))
print("Output: " + str(out))
PY
