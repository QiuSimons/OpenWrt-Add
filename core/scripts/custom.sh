#!/usr/bin/env bash
# ==============================================================================
# 特殊插件同步与补丁处理模块
# ==============================================================================

REPO_ROOT="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
PATCH_DIR="$REPO_ROOT/core/patches"
ASSET_DIR="$REPO_ROOT/core/assets"

if ! type log_info >/dev/null 2>&1; then
    log_info() { echo -e "\033[32m[INFO]\033[0m $*"; }
    log_warn() { echo -e "\033[33m[WARN]\033[0m $*"; }
    log_err()  { echo -e "\033[31m[ERROR]\033[0m $*"; }
fi

# 先精确匹配，最多忽略两行外围上下文。反向试套也用于确认已应用，避免重复插入。
apply_patch_checked() {
    local dir="$1" patch_file="$PATCH_DIR/$2" strip="${3:-1}" fuzz
    local -a opts=(-d "$dir" -p"$strip" -l --no-backup-if-mismatch -i "$patch_file")
    [ -s "$patch_file" ] || { log_err "补丁缺失: $2"; return 1; }
    for fuzz in 0 1 2; do
        if patch "${opts[@]}" --fuzz="$fuzz" --dry-run -R -f -s >/dev/null; then
            log_info "上游已包含 $2 (fuzz=$fuzz)"
            return 0
        fi
        if patch "${opts[@]}" --fuzz="$fuzz" --dry-run --batch -N -s >/dev/null; then
            if (( fuzz > 0 )); then log_warn "$2 上下文漂移，使用 fuzz=$fuzz"; fi
            patch "${opts[@]}" --fuzz="$fuzz" --batch -N || return 1
            patch "${opts[@]}" --fuzz="$fuzz" --dry-run -R -f -s || {
                log_err "补丁应用后校验失败: $2"; return 1
            }
            return 0
        fi
    done
    log_err "补丁不适用: $2"; return 1
}

reject_sync() {
    rm -rf -- "$1"
    record_failure "$REPO_ROOT/$2"
}

# ------------------------------------------------------------------------------
# OpenAppFilter
# ------------------------------------------------------------------------------
sync_openappfilter() {
    local target="legacy/OpenAppFilter"
    log_info "正在同步: $target (sbwml/OpenAppFilter:v6)..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "https://github.com/sbwml/OpenAppFilter" "$tmp_dir/OpenAppFilter" "v6"; then
        sed -i 's/\r$//' "$tmp_dir/OpenAppFilter/open-app-filter/src/appfilter_ubus.c" 2>/dev/null || true
        apply_patch_checked "$tmp_dir" OpenAppFilter-disable-auto-load-engine.patch 0 || { reject_sync "$tmp_dir" "$target"; return 1; }
        finish_sync "$tmp_dir" "$tmp_dir/OpenAppFilter" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# openwrt_helloworld
# ------------------------------------------------------------------------------
sync_helloworld() {
    local target="legacy/openwrt_helloworld"
    log_info "正在同步: $target (聚合插件)..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "https://github.com/sbwml/openwrt_helloworld" "$tmp_dir/openwrt_helloworld"; then
        if [ -f "$PATCH_DIR/dns2socks-Makefile" ]; then
            mkdir -p "$tmp_dir/openwrt_helloworld/dns2socks"
            cp -f "$PATCH_DIR/dns2socks-Makefile" "$tmp_dir/openwrt_helloworld/dns2socks/Makefile" || { reject_sync "$tmp_dir" "$target"; return 1; }
        fi

        rm -rf "$tmp_dir/openwrt_helloworld"/{luci-app-ssr-plus,luci-app-passwall,simple-obfs,lua-neturl,sing-box,luci-app-mihomo,mihomo,luci-app-nikki,nikki,luci-app-homeproxy,luci-app-openclash,luci-app-daed,daed,luci-app-dae,dae,v2ray-geodata}

        if clone_repo "https://github.com/fw876/helloworld" "$tmp_dir/fw_helloworld"; then
            cp -rf "$tmp_dir/fw_helloworld/lua-neturl" "$tmp_dir/openwrt_helloworld/" || { reject_sync "$tmp_dir" "$target"; return 1; }
            cp -rf "$tmp_dir/fw_helloworld/simple-obfs" "$tmp_dir/openwrt_helloworld/" || { reject_sync "$tmp_dir" "$target"; return 1; }
            cp -rf "$tmp_dir/fw_helloworld/luci-app-ssr-plus" "$tmp_dir/openwrt_helloworld/" || { reject_sync "$tmp_dir" "$target"; return 1; }
            sed -i 's/result.insecure = "0"/result.insecure = "1"/g' "$tmp_dir/openwrt_helloworld/luci-app-ssr-plus/root/usr/share/shadowsocksr/subscribe.lua" 2>/dev/null || true
        else
            reject_sync "$tmp_dir" "$target"; return 1
        fi

        if clone_repo "https://github.com/Openwrt-Passwall/openwrt-passwall" "$tmp_dir/passwall"; then
            cp -rf "$tmp_dir/passwall/luci-app-passwall" "$tmp_dir/openwrt_helloworld/" || { reject_sync "$tmp_dir" "$target"; return 1; }
            sed -i '/select PACKAGE_trojan-plus/{N;s/default y/default n/;}' "$tmp_dir/openwrt_helloworld/luci-app-passwall/Makefile" 2>/dev/null || true
        else
            reject_sync "$tmp_dir" "$target"; return 1
        fi

        finish_sync "$tmp_dir" "$tmp_dir/openwrt_helloworld" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# openwrt_pkgs
# ------------------------------------------------------------------------------
sync_openwrt_pkgs() {
    local target="legacy/openwrt_pkgs"
    log_info "正在同步: $target..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "https://github.com/sbwml/openwrt_pkgs" "$tmp_dir/openwrt_pkgs"; then
        rm -rf "$tmp_dir/openwrt_pkgs/luci-app-ramfree" "$tmp_dir/openwrt_pkgs/luci-app-zerotier"
        finish_sync "$tmp_dir" "$tmp_dir/openwrt_pkgs" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# OpenClash
# ------------------------------------------------------------------------------
sync_openclash() {
    local target="legacy/OpenClash"
    log_info "正在同步: $target..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "https://github.com/vernesong/OpenClash" "$tmp_dir/OpenClash"; then
        rm -rf "$tmp_dir/OpenClash/luci-app-openclash/root/etc/openclash/GeoSite.dat"
        finish_sync "$tmp_dir" "$tmp_dir/OpenClash" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}


# ------------------------------------------------------------------------------
# MentoHUST-OpenWrt-ipk (打补丁修复 GCC 14 类型错误)
# ------------------------------------------------------------------------------
sync_mentohust_openwrt_ipk() {
    local target="apps/MentoHUST-OpenWrt-ipk"
    log_info "正在同步: $target (KyleRicardo/MentoHUST-OpenWrt-ipk + gcc14 patch)..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "https://github.com/KyleRicardo/MentoHUST-OpenWrt-ipk" "$tmp_dir/MentoHUST-OpenWrt-ipk"; then
        apply_patch_checked "$tmp_dir/MentoHUST-OpenWrt-ipk" mentohust-gcc14-size_t.patch || { reject_sync "$tmp_dir" "$target"; return 1; }

        finish_sync "$tmp_dir" "$tmp_dir/MentoHUST-OpenWrt-ipk" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# openwrt-einat-ebpf
# ------------------------------------------------------------------------------
sync_einat_ebpf() {
    local target="apps/openwrt-einat-ebpf"
    log_info "正在同步: $target..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "https://github.com/muink/openwrt-einat-ebpf" "$tmp_dir/openwrt-einat-ebpf"; then
        apply_patch_checked "$tmp_dir/openwrt-einat-ebpf" einat-ebpf-nat66-1.patch || { reject_sync "$tmp_dir" "$target"; return 1; }
        apply_patch_checked "$tmp_dir/openwrt-einat-ebpf" einat-ebpf-nat66-2.patch || { reject_sync "$tmp_dir" "$target"; return 1; }
        sed -i 's/=60/=99/g' "$tmp_dir/openwrt-einat-ebpf/files/einat.init" || { reject_sync "$tmp_dir" "$target"; return 1; }
        finish_sync "$tmp_dir" "$tmp_dir/openwrt-einat-ebpf" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# luci-app-einat
# ------------------------------------------------------------------------------
sync_luci_einat() {
    local target="apps/luci-app-einat"
    log_info "正在同步: $target..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "https://github.com/muink/luci-app-einat" "$tmp_dir/luci-app-einat"; then
        apply_patch_checked "$tmp_dir/luci-app-einat" luci-app-einat-nat66.patch || { reject_sync "$tmp_dir" "$target"; return 1; }
        finish_sync "$tmp_dir" "$tmp_dir/luci-app-einat" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# openwrt-bandix
# ------------------------------------------------------------------------------
sync_openwrt_bandix() {
    local target="apps/openwrt-bandix"
    log_info "正在同步: $target..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "https://github.com/timsaya/openwrt-bandix" "$tmp_dir/openwrt-bandix"; then
        finish_sync "$tmp_dir" "$tmp_dir/openwrt-bandix" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
sync_ecmpilot() {
    local target="$REPO_ROOT/apps/ECMPilot/src" tmp src ui release=1
    tmp="$(mktemp -d)" || return 1
    src="$tmp/src"
    ui="$src/packages/luci-app-ecmp-optimizer-next"
    log_info "正在同步: ECMPilot (nxtrace/ECMPilot)..."

    if clone_repo https://github.com/nxtrace/ECMPilot "$tmp/repo" main &&
       mkdir -p "$src/packaging" &&
       mv "$tmp/repo"/{packages,licenses,LICENSE,NOTICE.md,VERSION} "$src/" &&
       cp "$tmp/repo"/packaging/{core-stop,luci-reload} "$src/packaging/" &&
       [ -s "$src/packages/ecmp-optimizer/go.mod" ] &&
       [ -s "$src/packages/luci-app-ecmp-optimizer/rpc/go.mod" ] &&
       (cd "$ui" && npm ci --ignore-scripts --no-audit --no-fund && node build.mjs) &&
       rm -rf "$ui/node_modules" &&
       [ -s "$ui/dist/www/luci-static/resources/view/ecmp-optimizer.js" ]; then
        if [ -f "$target/RELEASE" ] && cmp -s "$target/VERSION" "$src/VERSION"; then
            release=$(<"$target/RELEASE")
            diff -qr -x RELEASE "$target" "$src" >/dev/null || release=$((release + 1))
        fi
        if echo "$release" > "$src/RELEASE"; then
            finish_sync "$tmp" "$src" "$target"
            return $?
        fi
    fi
    rm -rf "$tmp"
    record_failure "$target"
}

# ------------------------------------------------------------------------------
# appdpi (引擎、LuCI 面板、数据包与可选地理库)
# ------------------------------------------------------------------------------
sync_appdpi() {
    local target="apps/appdpi"
    log_info "正在同步: $target (appdpi/appdpi)..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1
    local src="$tmp_dir/appdpi"
    local openwrt="$src/openwrt"

    if clone_repo "https://github.com/appdpi/appdpi" "$src" "main"; then
        # 数据准备只修改暂存副本；上游的 Makefile、脚本和其他文件始终用最新版。
        rm -f "$src/.gitignore"
        if python3 "$REPO_ROOT/core/scripts/appdpi_data.py" "$src" "$REPO_ROOT/$target" &&
           python3 "$src/tools/export_apps.py" --rulepack "$src/rules/appdpi.rulepack" \
                --out "$openwrt/luci-app-appdpi/files/apps.json" --strip-orphans; then
            # 包目录外的源码用快照摘要失效；数据包按刷新日单独打标。
            local tree_hash="" recipe pkg
            local -a excludes=() sources=()
            for recipe in "$openwrt"/*/Makefile; do
                [ -f "$recipe" ] || continue
                pkg="${recipe%/Makefile}"
                if [ -f "$pkg/.upstream-source-hash" ]; then
                    # 数据包由 appdpi_data.py 打标，周刷新不应触发引擎重编。
                    excludes+=( ! -path "openwrt/${pkg##*/}/*" )
                else
                    sources+=("$pkg")
                fi
            done
            tree_hash="$(cd "$src" && find Makefile src scripts rules tools openwrt -type f \
                "${excludes[@]}" \
                ! -path 'openwrt/.data-refresh-date' -print0 |
                LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)" || tree_hash=""
            if [ -n "$tree_hash" ]; then
                for pkg in "${sources[@]}"; do
                    printf '%s\n' "$tree_hash" > "$pkg/.upstream-source-hash" || { reject_sync "$tmp_dir" "$target"; return 1; }
                done
                finish_sync "$tmp_dir" "$src" "$REPO_ROOT/$target"
                return $?
            fi
        fi
        log_warn "appdpi 数据准备失败，保留旧版本"
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# luci-theme-argon
# ------------------------------------------------------------------------------
sync_argon_theme() {
    local target="themes/luci-theme-argon"
    log_info "正在同步: $target (master)..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "https://github.com/jerrykuku/luci-theme-argon" "$tmp_dir/luci-theme-argon" "master"; then
        local css="$tmp_dir/luci-theme-argon/htdocs/luci-static/argon/css/cascade.css"
        if [ -f "$css" ]; then
            sed -i 's/26rem/30rem/g' "$css" 2>/dev/null || true
            sed -i 's/\.login-page \.login-container{margin-left:0rem !important;width:100%}/.login-page .login-container{margin-left:0rem !important;width:100%;height:auto!important;position:fixed;top:0;bottom:0;overflow-y:auto}/' "$css" 2>/dev/null || true
        fi
        finish_sync "$tmp_dir" "$tmp_dir/luci-theme-argon" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# luci-app-unblockneteasemusic
# ------------------------------------------------------------------------------
sync_unblockmusic() {
    local target="apps/luci-app-unblockneteasemusic"
    log_info "正在同步: $target..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "https://github.com/UnblockNeteaseMusic/luci-app-unblockneteasemusic" "$tmp_dir/luci-app-unblockneteasemusic"; then
        sed -i 's, +node,,g' "$tmp_dir/luci-app-unblockneteasemusic/Makefile" 2>/dev/null || true
        apply_patch_checked "$tmp_dir/luci-app-unblockneteasemusic" luci-app-unblockneteasemusic-node.patch || { reject_sync "$tmp_dir" "$target"; return 1; }
        finish_sync "$tmp_dir" "$tmp_dir/luci-app-unblockneteasemusic" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# luci-app-taskplan
# ------------------------------------------------------------------------------
sync_taskplan() {
    local target="apps/luci-app-taskplan"
    log_info "正在同步: $target..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if clone_repo "https://github.com/sirpdboy/luci-app-taskplan" "$tmp_dir/luci-app-taskplan"; then
        local menu_file="$tmp_dir/luci-app-taskplan/luci-app-taskplan/root/usr/share/luci/menu.d/luci-app-taskplan.json"
        if [ -f "$menu_file" ]; then
            sed -i 's/admin\/control\/taskplan/admin\/system\/taskplan/g' "$menu_file" 2>/dev/null || true
        fi
        finish_sync "$tmp_dir" "$tmp_dir/luci-app-taskplan" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# uugamebooster
# ------------------------------------------------------------------------------
sync_uugamebooster() {
    log_info "正在同步: uugamebooster 与 luci-app-uugamebooster (按需提取)..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1
    local fail=0

    if sparse_clone "https://github.com/coolsnowwolf/luci" "$tmp_dir/luci" "applications/luci-app-uugamebooster"; then
        if [ -d "$tmp_dir/luci/applications/luci-app-uugamebooster" ]; then
            local ui="$tmp_dir/luci/applications/luci-app-uugamebooster"
            if sed -i 's|\.\./\.\.|$(TOPDIR)/feeds/luci|g' "$ui/Makefile"; then
                deploy_dir "$ui" "$REPO_ROOT/apps/luci-app-uugamebooster" || fail=1
            else
                record_failure "$REPO_ROOT/apps/luci-app-uugamebooster"
                fail=1
            fi
        else
            record_failure "$REPO_ROOT/apps/luci-app-uugamebooster"
            fail=1
        fi
    else
        record_failure "$REPO_ROOT/apps/luci-app-uugamebooster"
        fail=1
    fi

    if sparse_clone "https://github.com/coolsnowwolf/packages" "$tmp_dir/packages" "net/uugamebooster"; then
        if [ -d "$tmp_dir/packages/net/uugamebooster" ]; then
            deploy_dir "$tmp_dir/packages/net/uugamebooster" "$REPO_ROOT/apps/uugamebooster" || fail=1
        else
            record_failure "$REPO_ROOT/apps/uugamebooster"
            fail=1
        fi
    else
        record_failure "$REPO_ROOT/apps/uugamebooster"
        fail=1
    fi

    rm -rf "$tmp_dir"
    return "$fail"
}

# ------------------------------------------------------------------------------
# luci-app-ap-modem
# ------------------------------------------------------------------------------
sync_ap_modem() {
    local target="apps/luci-app-ap-modem"
    log_info "正在同步: $target..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    if sparse_clone "https://github.com/linkease/openwrt-app-actions" "$tmp_dir/upstream" "applications/luci-app-ap-modem"; then
        if [ -d "$tmp_dir/upstream/applications/luci-app-ap-modem" ]; then
            finish_sync "$tmp_dir" "$tmp_dir/upstream/applications/luci-app-ap-modem" "$REPO_ROOT/$target"
            return $?
        fi
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# immortalwrt/luci (ramfree, arpbind, zerotier, 3cat)
# ------------------------------------------------------------------------------
sync_immortalwrt_luci() {
    log_info "正在同步: immortalwrt LuCI 模块 (ramfree, arpbind, zerotier, 3cat)..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    local subpaths=(
        "applications/luci-app-ramfree"
        "applications/luci-app-arpbind"
        "applications/luci-app-zerotier"
        "applications/luci-app-3cat"
    )

    if sparse_clone "https://github.com/immortalwrt/luci" "$tmp_dir/upstream" "${subpaths[@]}"; then
        for path in "${subpaths[@]}"; do
            local app_name="$(basename "$path")"
            if [ -d "$tmp_dir/upstream/$path" ]; then
                local makefile="$tmp_dir/upstream/$path/Makefile"
                [ -f "$makefile" ] && sed -i 's|\.\./\.\.|$(TOPDIR)/feeds/luci|g' "$makefile" 2>/dev/null || true
                deploy_dir "$tmp_dir/upstream/$path" "$REPO_ROOT/apps/$app_name"
            else
                record_failure "$REPO_ROOT/apps/$app_name"
            fi
        done
        rm -rf "$tmp_dir"
        return 0
    fi
    for path in "${subpaths[@]}"; do
        record_failure "$REPO_ROOT/apps/$(basename "$path")"
    done
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# lede_pkg (fullconenat-nft, r8168)
# ------------------------------------------------------------------------------
sync_lede_pkg() {
    log_info "正在同步: lede_pkg (r8168, fullconenat-nft)..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    local subpaths=(
        "package/network/services/fullconenat-nft"
        "package/kernel/r8168"
    )

    if sparse_clone "https://github.com/coolsnowwolf/lede" "$tmp_dir/upstream" "${subpaths[@]}"; then
        deploy_dir "$tmp_dir/upstream/package/network/services/fullconenat-nft" "$REPO_ROOT/invasive/fullconenat-nft"
        deploy_dir "$tmp_dir/upstream/package/kernel/r8168" "$REPO_ROOT/apps/lede_pkg/r8168"

        rm -rf "$tmp_dir"
        return 0
    fi
    record_failure "$REPO_ROOT/invasive/fullconenat-nft"
    record_failure "$REPO_ROOT/apps/lede_pkg/r8168"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# imm_pkg (sing-box, frp, cpulimit 等)
# ------------------------------------------------------------------------------
sync_imm_pkg() {
    local target="apps/imm_pkg"
    log_info "正在同步: $target (sing-box, frp, cpulimit 及核心依赖)..."
    local tmp_dir
    tmp_dir="$(mktemp -d)" || return 1

    local subpaths=(
        "utils/cpulimit"
        "net/3proxy"
        "net/subconverter"
        "net/zerotier"
        "libs/jpcre2"
        "libs/rapidjson"
        "libs/libcron"
        "libs/quickjspp"
        "libs/toml11"
        "net/sing-box"
        "net/frp"
    )

    if sparse_clone "https://github.com/immortalwrt/packages" "$tmp_dir/upstream" "${subpaths[@]}"; then
        mkdir -p "$tmp_dir/$target"
        for sub in "${subpaths[@]}"; do
            local dir_name="$(basename "$sub")"
            cp -a "$tmp_dir/upstream/$sub" "$tmp_dir/$target/$dir_name" || { reject_sync "$tmp_dir" "$target"; return 1; }
        done

        local sing_mk="$tmp_dir/$target/sing-box/Makefile"
        sed -i 's|\.\./\.\./|$(TOPDIR)/feeds/packages/|' "$sing_mk" || { reject_sync "$tmp_dir" "$target"; return 1; }

        local frp_mk="$tmp_dir/$target/frp/Makefile"
        sed -i '/etc/d' "$frp_mk" &&
            sed -i '/defaults/{N;d;}' "$frp_mk" &&
            sed -i 's|\.\./\.\.|$(TOPDIR)/feeds/packages|g' "$frp_mk" &&
            sed -i 's/ node\/host//;/Build\/Compile/,/endef/d' "$frp_mk" &&
            sed -i '/golang-package.mk/i GO_PKG_TAGS:=noweb' "$frp_mk" || { reject_sync "$tmp_dir" "$target"; return 1; }

        finish_sync "$tmp_dir" "$tmp_dir/$target" "$REPO_ROOT/$target"
        return $?
    fi
    record_failure "$REPO_ROOT/$target"
    rm -rf "$tmp_dir"
    return 1
}

# ------------------------------------------------------------------------------
# 同名包 release 对齐：同步完成后跑一次，保证树内版本不落后于上游
# ------------------------------------------------------------------------------
align_colliding_releases() {
    local script="$REPO_ROOT/core/scripts/fix_colliding_release.sh"
    [ -f "$script" ] || return 0

    local versions="${OPENWRT_VERSIONS:-}"
    if [ -z "$versions" ]; then
        versions="$(bash "$REPO_ROOT/core/scripts/resolve_sdk.sh")" || versions=""
    fi
    if [ -z "$versions" ]; then
        log_warn "release 对齐跳过：无法解析上游 release"
        return 0
    fi

    log_info "release 对齐: $versions"
    REPO_ROOT="$REPO_ROOT" OPENWRT_VERSIONS="$versions" ARCH="$ARCH" \
        bash "$script" || log_warn "release 对齐失败，已跳过"
}

# ------------------------------------------------------------------------------
# 批量执行定制同步
# ------------------------------------------------------------------------------
run_all_custom_sync() {
    local -a handlers=(
        sync_openappfilter
        sync_helloworld
        sync_openwrt_pkgs
        sync_openclash
        sync_mentohust_openwrt_ipk
        sync_einat_ebpf
        sync_luci_einat
        sync_openwrt_bandix
        sync_ecmpilot
        sync_appdpi
        sync_argon_theme
        sync_unblockmusic
        sync_taskplan
        sync_uugamebooster
        sync_ap_modem
        sync_immortalwrt_luci
        sync_lede_pkg
        sync_imm_pkg
    )

    for handler in "${handlers[@]}"; do
        $handler || log_warn "$handler 执行遇到警告/错误，已保留安全旧版"
    done

    align_colliding_releases
}

# 真实包目录名称别名 (支持 --only <包名> 快速定位)
sync_ecmp_optimizer()               { sync_ecmpilot "$@"; }
sync_luci_app_ecmp_optimizer()      { sync_ecmpilot "$@"; }
sync_luci_theme_argon()             { sync_argon_theme "$@"; }
sync_luci_app_openclash()           { sync_openclash "$@"; }
sync_openwrt_einat_ebpf()           { sync_einat_ebpf "$@"; }
sync_luci_app_einat()               { sync_luci_einat "$@"; }
sync_luci_app_unblockneteasemusic() { sync_unblockmusic "$@"; }
sync_luci_app_taskplan()            { sync_taskplan "$@"; }
sync_luci_app_uugamebooster()       { sync_uugamebooster "$@"; }
sync_luci_app_ap_modem()            { sync_ap_modem "$@"; }
