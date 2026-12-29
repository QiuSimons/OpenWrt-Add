#!/usr/bin/env bash
set -e

apt_updated=false
install_tools() {
    if command -v apt-get >/dev/null 2>&1; then
        if [ -f /etc/debian_version ] && grep -q "^11" /etc/debian_version; then
            printf "deb [check-valid-until=no trusted=yes] http://archive.debian.org/debian/ bullseye main\ndeb [check-valid-until=no trusted=yes] http://archive.debian.org/debian-security/ bullseye-security main\n" > /etc/apt/sources.list
            rm -rf /etc/apt/sources.list.d/*
        fi
        if ! $apt_updated; then
            apt-get update -o Acquire::Check-Valid-Until=false || apt-get update || return 1
            apt_updated=true
        fi
        apt-get install -y --no-install-recommends "$@"
    elif command -v apk >/dev/null; then
        apk add --no-cache "$@"
    else
        return 1
    fi
}

if [ -d /feed/vmlinux-btf ] && ! command -v pahole >/dev/null; then
    install_tools dwarves llvm || install_tools pahole llvm
fi

# ZX 改由上游自行下载时，SDK 必须能解开 7z；有快照时不安装。
if [ -f /feed/appdpi/openwrt/geoip-zxipv6wry/Makefile ] &&
   [ ! -s /feed/appdpi/openwrt/geoip-zxipv6wry/ipv6wry.db ] &&
   ! command -v 7z && ! command -v 7za && ! command -v 7zr; then
    install_tools p7zip-full || install_tools 7zip
fi

if [ -d /ccache ]; then
    chown -R buildbot /ccache
    if [ ! -x staging_dir/host/bin/ccache ]; then
        # OpenWrt 的 CMake launcher 使用固定路径。
        if command -v ccache >/dev/null || install_tools ccache; then
            ln -sf "$(command -v ccache)" staging_dir/host/bin/ccache
        else
            echo "::warning::ccache unavailable, building without it"
        fi
    fi
fi
if $apt_updated; then rm -rf /var/lib/apt/lists/*; fi

pahole_bin="$(command -v pahole || which pahole || true)"
if [ -n "$pahole_bin" ] && [ -x "$pahole_bin" ]; then
    mkdir -p /builder/staging_dir/host/bin
    ln -sf "$pahole_bin" /builder/staging_dir/host/bin/pahole
    echo "Using pahole binary: $pahole_bin ($("$pahole_bin" --version 2>/dev/null || true))"
fi

llvm_objcopy_bin="$(command -v llvm-objcopy || find /usr/bin -name 'llvm-objcopy*' 2>/dev/null | head -n 1 || true)"
if [ -n "$llvm_objcopy_bin" ]; then
    mkdir -p /builder/staging_dir/host/bin
    ln -sf "$llvm_objcopy_bin" /builder/staging_dir/host/bin/llvm-objcopy
    echo "Using llvm-objcopy: $llvm_objcopy_bin"
fi

chown -R 1000:1000 /builder /artifacts /cached_apks 2>/dev/null || true

cat > /tmp/inner.sh <<'INNER_EOF'
set -e

# Clear CI environment variables
export CI=""
export GITHUB_ACTIONS=""
export UPSTREAM_URL="${UPSTREAM_URL:-https://downloads.openwrt.org}"

# appdpi 版本固定为刷新日；仅在有 ZX 快照时指定预解压文件。
if [ -d /feed/appdpi ]; then
    export APPDFI_SRC_DIR=/feed/appdpi
    data_version="$(cat /feed/appdpi/openwrt/.data-refresh-date 2>/dev/null || true)"
    case "$data_version" in
        [0-9][0-9][0-9][0-9].[0-9][0-9].[0-9][0-9]) export DATA_VERSION="$data_version" ;;
    esac
    if [ -f /feed/appdpi/openwrt/geoip-zxipv6wry/ipv6wry.db ]; then
        export ZXIPV6WRY_PREBUILT=/feed/appdpi/openwrt/geoip-zxipv6wry/ipv6wry.db
    fi
fi

cat << 'WGETRC_EOF' > ~/.wgetrc
dns_timeout = 15
connect_timeout = 15
read_timeout = 60
tries = 5
waitretry = 5
retry_connrefused = on
retry_on_host_error = on
retry_on_http_error = 429,500,502,503,504
continue = on
WGETRC_EOF

if [ -f setup.sh ]; then
    mkdir -p /artifacts/logs
    set -o pipefail
    bash setup.sh 2>&1 | tee /artifacts/logs/00-sdk-setup.log
fi

[ -f feeds.conf.default ] || { echo "feeds.conf.default missing"; exit 1; }
cp feeds.conf.default feeds.conf
sed -i -e 's,https://git.openwrt.org/feed/,https://github.com/openwrt/,' -e 's,https://git.openwrt.org/openwrt/,https://github.com/openwrt/,' -e 's,https://git.openwrt.org/project/,https://github.com/openwrt/,' feeds.conf
# custom feed takes highest priority
sed -i '1i src-link custom /feed' feeds.conf

# Update base feed for OpenWrt 25.x SDK core dependencies
./scripts/feeds update custom base packages luci

# Install custom feed first to establish symlinks
./scripts/feeds install -f -a -p custom

# Install remaining feeds for dependencies
./scripts/feeds install -a

# Remove conflicting upstream package directories
rm -rf package/feeds/packages/sing-box package/feeds/packages/frp package/feeds/base/r8168 package/kernel/r8168
if [ -e package/feeds/packages/sing-box ]; then
    echo "::error::upstream sing-box remained in build tree"
    exit 1
fi

# Replace source node with prebuilt node
if [ -d /node_prebuilt ] && [ -f /node_prebuilt/Makefile ]; then
    rm -rf feeds/packages/lang/node
    cp -rf /node_prebuilt feeds/packages/lang/node
fi

[ -f feeds/packages/lang/golang/golang-package.mk ] || {
    echo "feeds/packages missing after feeds update"; exit 1; }

# Collect custom feed package list and populate .config
pkgs=$(./scripts/feeds list -r custom | grep -v '^TARGET:' | awk 'NF {print $1}' | sort -u)
[ -n "$pkgs" ] || { echo "::error::no packages found in custom feed"; exit 1; }
echo "packages in custom feed: $(echo "$pkgs" | wc -l)"
for p in $pkgs; do
    echo "CONFIG_PACKAGE_$p=m" >> .config
done
echo "CONFIG_PACKAGE_node=m" >> .config

# Disable AUTOREMOVE to keep SDK kernel headers and toolchains intact
echo "# CONFIG_AUTOREMOVE is not set" >> .config

# Disable LuCI host tools that lack source in SDK
for opt in LUCI_CSSTIDY LUCI_UTMIN LUCI_SRCDIET; do
    echo "# CONFIG_$opt is not set" >> .config
done

mkdir -p /artifacts/manifest

if ! make defconfig > /tmp/defconfig.log 2>&1; then
    cat /tmp/defconfig.log
    echo "---------- context ----------"
    for n in $(grep -oE '.config-package.in:[0-9]+' /tmp/defconfig.log | cut -d: -f2 | sort -un); do
        echo "== around $n =="
        sed -n "$((n - 4)),$((n + 4))p" tmp/.config-package.in 2>/dev/null || true
    done
    exit 1
fi

# Record custom packages enabled by defconfig
: > /artifacts/manifest/expected.txt
for p in $pkgs; do
    if grep -qxE "CONFIG_PACKAGE_$p=[ym]" .config; then
        echo "$p" >> /artifacts/manifest/expected.txt
    else
        echo "not enabled by defconfig (skipped): $p"
    fi
done
echo "manifest expects $(wc -l < /artifacts/manifest/expected.txt) package(s)"

contract_fail=0
# Verify no sing-box full variant remains in tmp/.packageinfo
if [ ! -f tmp/.packageinfo ]; then
    echo "::error::tmp/.packageinfo missing, unable to verify sing-box variant"
    contract_fail=1
elif grep -q '^Package: sing-box$' tmp/.packageinfo; then
    echo '--- who selects it ---'
    grep -n 'PACKAGE_sing-box' tmp/.config-package.in 2>/dev/null | head -n 20 || true
    echo "::error::sing-box full package still present in build tree"
    contract_fail=1
elif grep -qE '^CONFIG_PACKAGE_sing-box=[ym]$' .config; then
    echo "note: CONFIG_PACKAGE_sing-box provided by tiny PROVIDES, full will not build"
fi
for c in EINAT_EBPF_BACKEND_LIBBPF EINAT_EBPF_BINDGEN EINAT_EBPF_STATIC; do
    if grep -qE "^CONFIG_${c}=y$" .config; then
        echo "::error::${c} enabled but host prebuilt einat lacks this feature"
        contract_fail=1
    fi
done
# Verify enabled sing-box tiny features match prebuilt features.txt
if grep -qE '^CONFIG_PACKAGE_sing-box-tiny=[ym]$' .config; then
    if [ ! -f /prebuilt/sing-box/features.txt ]; then
        echo "::error::sing-box tiny enabled but /prebuilt/sing-box/features.txt missing"
        contract_fail=1
    else
        for c in $(grep -oE '^CONFIG_SING_BOX_TINY_BUILD_[A-Z0-9_]+=y$' .config \
                     | sed 's/^CONFIG_SING_BOX_TINY_BUILD_//; s/=y$//'); do
            grep -qx "$c" /prebuilt/sing-box/features.txt \
                || { echo "::error::sing-box tiny feature $c enabled but not in prebuilt"; contract_fail=1; }
        done
    fi
fi

if [ "$contract_fail" -ne 0 ]; then
    echo "::error::prebuilt contract verification failed, aborting"
    exit 1
fi

# Plan incremental build targets
mkdir -p /artifacts/bin
targets=""

if [ -f /core/scripts/incremental_build.py ] && [ -d /cached_apks ]; then
    echo "=== Running incremental build planner ==="
    python3 /core/scripts/incremental_build.py plan \
        --package-dir package/feeds/custom \
        --packageinfo tmp/.packageinfo \
        --manifest /artifacts/manifest/expected.txt \
        --cache-dir /cached_apks \
        --artifacts-bin /artifacts/bin \
        --output-targets /tmp/targets.txt

    if [ -f /tmp/targets.txt ]; then
        targets=$(cat /tmp/targets.txt)
    fi
else
    for d in package/feeds/custom/*; do
        [ -e "$d" ] || continue
        targets="$targets package/feeds/custom/$(basename "$d")/compile"
    done
fi

mkdir -p /artifacts/logs

if [ -n "$targets" ]; then
    echo "build targets: $(echo $targets | wc -w) package dir(s) need compile"
    cache_opts=()
    if [ -w /ccache ] && [ -x staging_dir/host/bin/ccache ]; then
        export CCACHE_DIR=/ccache CCACHE_MAXSIZE=512M CCACHE_COMPILERCHECK=content
        if staging_dir/host/bin/ccache -z; then
            cache_opts=(CONFIG_CCACHE=y CONFIG_CCACHE_DIR=/ccache)
        fi
    fi
    # shellcheck disable=SC2086
    IGNORE_ERRORS=1 make -k -j"$(( $(nproc) + 1 ))" "${cache_opts[@]}" $targets 2>&1 | tee /tmp/build.log || true

    # Re-run failed packages individually with verbose logging
    grep -oE 'ERROR: package/[^ ]+ .*failed to build' /tmp/build.log 2>/dev/null \
        | awk '{print $2}' | sort -u > /tmp/failed.txt || true
    if [ -s /tmp/failed.txt ]; then
        echo "failed packages:"
        sed 's/^/  /' /tmp/failed.txt
        while IFS= read -r tgt; do
            [ -n "$tgt" ] || continue
            out="/artifacts/logs/$(echo "$tgt" | sed 's|^package/||; s|/|_|g').log"
            echo "=== re-running $tgt/compile V=s -> $out ==="
            make "${cache_opts[@]}" "$tgt/compile" V=s 2>&1 | tee "$out" || true
        done < /tmp/failed.txt
    fi
    if [ "${#cache_opts[@]}" -gt 0 ]; then
        staging_dir/host/bin/ccache -s | tee /artifacts/logs/ccache.log || echo "::warning::ccache stats unavailable"
        if staging_dir/host/bin/ccache --print-stats | grep -E '^cache_miss[[:space:]]+[1-9]'; then
            touch /artifacts/ccache-updated
        fi
    fi
else
    echo "=== [INCREMENTAL] All packages cached, skip compile ==="
    touch /tmp/build.log
fi

cp /tmp/build.log /artifacts/logs/00-build.log

# Collect built APKs into /artifacts/bin
# 1. 收集 custom feed 下的应用和主题包
find bin/packages/ -path '*/custom/*' -name '*.apk' -exec cp {} /artifacts/bin/ \; 2>/dev/null || true
# 2. 从 bin/ 中收集尚未收集的目标包 (如 bin/targets/ 下的内核模块)
if [ -f /artifacts/manifest/expected.txt ]; then
    while IFS= read -r pkg || [ -n "$pkg" ]; do
        [ -n "$pkg" ] || continue
        compgen -G "/artifacts/bin/${pkg}-[0-9]*.apk" >/dev/null 2>&1 && continue
        find bin/ -type f -name "${pkg}-[0-9]*.apk" -exec cp -u {} /artifacts/bin/ \; 2>/dev/null || true
    done < /artifacts/manifest/expected.txt
fi

# Update incremental build cache
if [ -f /core/scripts/incremental_build.py ] && [ -d /cached_apks ]; then
    echo "=== Updating incremental package cache ==="
    python3 /core/scripts/incremental_build.py save \
        --package-dir package/feeds/custom \
        --packageinfo tmp/.packageinfo \
        --manifest /artifacts/manifest/expected.txt \
        --cache-dir /cached_apks \
        --artifacts-bin /artifacts/bin
fi
INNER_EOF

chmod 755 /tmp/inner.sh
su -s /bin/bash buildbot -c "UPSTREAM_URL='${UPSTREAM_URL:-https://downloads.openwrt.org}' bash /tmp/inner.sh"
