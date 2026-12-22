#!/bin/bash
# Restore the build tree configuration even when compilation fails.
set -euo pipefail

src=$(cd "$(dirname "$0")/.." && pwd)
sdk=$(realpath "${1:?Usage: scripts/build-local.sh /path/to/configured-sdk [jobs]}")
jobs=${2:-2}
if [[ ! "$jobs" =~ ^[1-9][0-9]*$ ]]; then
	echo "Invalid job count: $jobs" >&2
	exit 2
fi
for file in .config rules.mk feeds/luci/luci.mk; do
	if [ ! -f "$sdk/$file" ]; then
		echo "Missing $sdk/$file" >&2
		exit 1
	fi
done

exec 9>"$sdk/.vc100-build.lock"
if ! flock -n 9; then
	echo "Another VC100 local build is active" >&2
	exit 1
fi
backup=$(mktemp -d)
cp -p "$sdk/.config" "$backup/config"
if [ -f "$sdk/.config.old" ]; then
	cp -p "$sdk/.config.old" "$backup/config.old"
fi

restore() {
	result=$?
	trap - EXIT
	for package in vc100 vc100-storage luci-app-vc100; do
		if [ -f "$backup/$package.link-created" ] &&
		   [ "$(readlink "$sdk/package/$package")" = "$src/$package" ]; then
			rm "$sdk/package/$package" || result=1
		fi
	done
	cp -p "$backup/config" "$sdk/.config" || result=1
	if [ -f "$backup/config.old" ]; then
		cp -p "$backup/config.old" "$sdk/.config.old" || result=1
	else
		rm -f "$sdk/.config.old" || result=1
	fi
	rm -rf "$backup" || result=1
	exit "$result"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for package in vc100 vc100-storage luci-app-vc100; do
	if [ "$(readlink "$sdk/package/$package" 2>/dev/null)" = "$src/$package" ]; then
		continue
	fi
	if [ -e "$sdk/package/$package" ] || [ -L "$sdk/package/$package" ]; then
		echo "Refusing to replace existing package: $sdk/package/$package" >&2
		exit 1
	fi
	ln -s "$src/$package" "$sdk/package/$package"
	touch "$backup/$package.link-created"
done
mkdir -p "$sdk/dl/vc100"
if [ -d "$src/.cache/binaries" ]; then
	find "$src/.cache/binaries" -maxdepth 1 -name "*.bin" -exec cp {} "$sdk/dl/vc100/" \;
fi
cd "$sdk"
printf "\nCONFIG_PACKAGE_vc100=m\nCONFIG_PACKAGE_vc100-storage=m\nCONFIG_PACKAGE_luci-app-vc100=m\nCONFIG_LUCI_LANG_zh_Hans=y\n" >> .config
make defconfig
make -j"$jobs" package/vc100/compile V=s
make -j"$jobs" package/vc100-storage/compile V=s
make -j"$jobs" package/luci-app-vc100/compile V=s
python3 "$src/scripts/artifacts.py" "$sdk"
