#!/bin/sh
# 在 OpenWrt SDK 容器里准备 /builder：优先从缓存解压 SDK，未命中时通过
# wget 包装脚本优先走 curl 下载，并暂存官方 SDK 压缩包供下次复用。
#
# 用法：sdk-setup.sh <sdk_cache_dir>
#   在 OpenWrt SDK 容器 /builder 目录中运行；<sdk_cache_dir> 是宿主挂载的
#   缓存目录，会写入 sdk.tar.zst 或 sdk.tar.xz。
set -eu

CACHE_DIR="${1:?用法: $0 <sdk_cache_dir>}"

# 相对路径在切换目录前按调用方当前目录解析。
case "$CACHE_DIR" in
    /*) ;;
    *) CACHE_DIR="$(pwd)/$CACHE_DIR" ;;
esac

cd /builder
mkdir -p "$CACHE_DIR"

WRAPPER_DIR=/tmp/appdpi-fastbin
ARCHIVE_DIR=/tmp/appdpi-sdk-archive

echo "==> 检查 SDK 缓存"
CACHE_TARBALL=""
if [ -s "$CACHE_DIR/sdk.tar.zst" ]; then
    CACHE_TARBALL="$CACHE_DIR/sdk.tar.zst"
elif [ -s "$CACHE_DIR/sdk.tar.xz" ]; then
    CACHE_TARBALL="$CACHE_DIR/sdk.tar.xz"
fi

if [ -n "$CACHE_TARBALL" ]; then
    echo "    尝试解压缓存：$CACHE_TARBALL"
    extract_ok=0
    case "$CACHE_TARBALL" in
        *.tar.zst)
            if tar --zstd -xf "$CACHE_TARBALL" --strip-components=1 -C /builder; then
                extract_ok=1
            fi
            ;;
        *.tar.xz)
            if tar -xJf "$CACHE_TARBALL" --strip-components=1 -C /builder; then
                extract_ok=1
            fi
            ;;
    esac
    if [ "$extract_ok" = 1 ] && [ -e /builder/scripts/feeds ]; then
        echo "==> 命中 SDK 缓存：$CACHE_TARBALL"
        exit 0
    fi
    if [ "$extract_ok" = 1 ]; then
        echo "SDK 缓存解压后缺少 /builder/scripts/feeds，视为无效：$CACHE_TARBALL" >&2
    else
        echo "SDK 缓存解压失败，删除损坏缓存：$CACHE_TARBALL" >&2
    fi
    rm -f "$CACHE_TARBALL"
fi

echo "==> 未命中 SDK 缓存，开始冷启动下载"

# 先定位真实 wget，避免把下面生成的包装脚本本身当成 wget。
REAL_WGET=/usr/bin/wget
if [ ! -x "$REAL_WGET" ]; then
    REAL_WGET=$(command -v wget || true)
fi
if [ -z "$REAL_WGET" ]; then
    echo "找不到真实 wget，无法准备 SDK" >&2
    exit 1
fi

rm -rf "$WRAPPER_DIR" "$ARCHIVE_DIR"
mkdir -p "$WRAPPER_DIR" "$ARCHIVE_DIR"

cat > "$WRAPPER_DIR/wget.tpl" <<'WRAPPER_EOF'
#!/bin/sh
# 由 sdk-setup.sh 生成：SDK 压缩包优先用 curl 下载，单个镜像失败 5 次后
# 自动切换下一个 OpenWrt 镜像；校验文件等非 SDK 下载同样支持镜像回退。
set -eu

REAL_WGET='@REAL_WGET@'
ARCHIVE_DIR=/tmp/appdpi-sdk-archive
MIRROR_TRIES=5

# 以下 9 个镜像源均已验证对 OpenWrt 24.10.6 与 25.12.2 返回 200 OK。
# GitHub Actions runner 实测欧洲高校镜像最快，放最前面；官方源作为备用，
# 避免官方 CDN 长时间卡住冷启动。
MIRRORS="
https://ftp.snt.utwente.nl/pub/software/openwrt
https://ftp.halifax.rwth-aachen.de/openwrt
https://mirror.hashy0917.net/openwrt
https://downloads.cdn.openwrt.org
https://downloads.openwrt.org
https://mirrors.cloud.tencent.com/openwrt
https://mirrors.tuna.tsinghua.edu.cn/openwrt
https://mirrors.ustc.edu.cn/openwrt
https://mirror.sjtu.edu.cn/openwrt
"

url_host() {
    _uh_rest=${1#*://}
    printf '%s\n' "${_uh_rest%%/*}"
}

# 提取主机名之后的路径后缀（如 /releases/... 或 /snapshots/...）。
url_suffix() {
    _us_rest=${1#*://}
    case "$_us_rest" in
        */*) printf '/%s\n' "${_us_rest#*/}" ;;
        *) printf '/\n' ;;
    esac
}

is_mirror_url() {
    _im_host=$(url_host "$1")
    for _im_mirror in $MIRRORS; do
        _im_mhost=${_im_mirror#*://}
        _im_mhost=${_im_mhost%%/*}
        if [ "$_im_host" = "$_im_mhost" ]; then
            return 0
        fi
    done
    return 1
}

# 生成 SDK/校验文件的镜像尝试顺序：直接按 MIRRORS 顺序尝试全部镜像，
# 不强制把原始 URL 放在第一位。
mirror_targets() {
    _mt_suffix=$1
    for _mt_mirror in $MIRRORS; do
        printf '%s%s\n' "$_mt_mirror" "$_mt_suffix"
    done
}

run_real_wget_replacing() {
    old=$1
    new=$2
    shift 2
    count=$#
    i=0
    while [ "$i" -lt "$count" ]; do
        arg=$1
        shift
        if [ "$arg" = "$old" ]; then
            set -- "$@" "$new"
        else
            set -- "$@" "$arg"
        fi
        i=$((i + 1))
    done
    "$REAL_WGET" --tries=5 --timeout=20 --read-timeout=25 "$@"
}

# 找出最后一个 http(s) URL 以及 -O 指定的输出文件。
url=""
out=""
want_out=0
for arg in "$@"; do
    if [ "$want_out" = 1 ]; then
        out=$arg
        want_out=0
        continue
    fi
    case "$arg" in
        -O)
            want_out=1
            ;;
        -O*)
            out=${arg#-O}
            ;;
        --output-document=*)
            out=${arg#--output-document=}
            ;;
        --output-document)
            want_out=1
            ;;
        http://*|https://*)
            url=$arg
            ;;
    esac
done

if [ -z "$url" ]; then
    exec "$REAL_WGET" "$@"
fi

case "$url" in
    *openwrt-sdk-*)
        clean_url=${url%%\?*}
        if [ -n "$out" ]; then
            out_file=$out
        else
            out_file=$(basename "$clean_url")
        fi

        curl_bin=""
        if command -v curl >/dev/null 2>&1; then
            curl_bin=$(command -v curl)
        fi

        # 在单个镜像内最多尝试 MIRROR_TRIES 次；已有非空 out_file 时
        # 优先用 curl -C - 续传，无 curl 时回退到真实 wget -c。
        download_sdk_from_mirror() {
            _ds_target=$1
            _ds_tries=0
            while [ "$_ds_tries" -lt "$MIRROR_TRIES" ]; do
                _ds_tries=$((_ds_tries + 1))
                _ds_resume=0
                if [ -n "$curl_bin" ]; then
                    if [ -s "$out_file" ]; then
                        _ds_resume=1
                        if "$curl_bin" --fail --location -C - \
                            --connect-timeout 15 --speed-time 30 --speed-limit 51200 \
                            -o "$out_file" "$_ds_target"; then
                            _ds_rc=0
                        else
                            _ds_rc=$?
                        fi
                    else
                        if "$curl_bin" --fail --location \
                            --connect-timeout 15 --speed-time 30 --speed-limit 51200 \
                            -o "$out_file" "$_ds_target"; then
                            _ds_rc=0
                        else
                            _ds_rc=$?
                        fi
                    fi
                else
                    if "$REAL_WGET" --tries=1 -c --timeout=25 --read-timeout=30 \
                        --dns-timeout=15 -O "$out_file" "$_ds_target"; then
                        _ds_rc=0
                    else
                        _ds_rc=$?
                    fi
                fi

                if [ "$_ds_rc" -eq 0 ]; then
                    return 0
                fi

                # curl -C - 遇到不支持 Range 或 HTTP 错误时，删除残留文件
                # 以便下一次尝试重新完整下载。
                case "$_ds_resume:$_ds_rc" in
                    1:33|1:22)
                        rm -f "$out_file"
                        echo "wget: $_ds_target 不支持断点续传或 Range 错误（curl 退出码 $_ds_rc），已删除残留文件" >&2
                        ;;
                esac
                echo "wget: 从 $_ds_target 下载 SDK 失败（第 $_ds_tries/$MIRROR_TRIES 次，退出码 $_ds_rc）" >&2
            done
            return 1
        }

        _suffix=""
        if is_mirror_url "$url"; then
            _suffix=$(url_suffix "$clean_url")
        fi

        _downloaded=0
        if [ -n "$_suffix" ]; then
            for _target in $(mirror_targets "$_suffix"); do
                echo "wget: 尝试 SDK 镜像 $_target" >&2
                if download_sdk_from_mirror "$_target"; then
                    _downloaded=1
                    break
                fi
                echo "wget: 镜像 $_target 已失败 $MIRROR_TRIES 次，切换下一个镜像源" >&2
                rm -f "$out_file"
            done
        else
            if download_sdk_from_mirror "$url"; then
                _downloaded=1
            fi
        fi

        if [ "$_downloaded" != 1 ]; then
            rm -f "$out_file"
            echo "wget: 所有镜像均无法下载 SDK：$url" >&2
            exit 1
        fi

        mkdir -p "$ARCHIVE_DIR"
        archive_name=$(basename "$clean_url")
        cp -f "$out_file" "$ARCHIVE_DIR/$archive_name" || \
            echo "wget: 暂存 SDK 压缩包失败：$out_file" >&2
        exit 0
        ;;
esac

# sha256sums、sha256sums.asc 等校验文件始终用真实 wget，但同样在
# 9 个镜像之间依次回退。
if is_mirror_url "$url"; then
    clean_url=${url%%\?*}
    _suffix=$(url_suffix "$clean_url")
    for _target in $(mirror_targets "$_suffix"); do
        echo "wget: 尝试下载 $_target" >&2
        if run_real_wget_replacing "$url" "$_target" "$@"; then
            exit 0
        fi
    done
    exit 1
fi
"$REAL_WGET" --tries=5 --timeout=20 --read-timeout=25 "$@" || exit $?
WRAPPER_EOF

sed "s|@REAL_WGET@|$REAL_WGET|g" "$WRAPPER_DIR/wget.tpl" > "$WRAPPER_DIR/wget"
rm -f "$WRAPPER_DIR/wget.tpl"
chmod +x "$WRAPPER_DIR/wget"

PATH="$WRAPPER_DIR:$PATH"
export PATH

cleanup() {
    rm -rf "$WRAPPER_DIR" "$ARCHIVE_DIR"
}
trap cleanup 0

echo "==> 运行官方 setup.sh 下载并校验 SDK"
bash /builder/setup.sh

echo "==> 写入 SDK 缓存"

save_cache() {
    src=$1
    dst=$2
    tmp="$dst.tmp.$$"
    rm -f "$tmp"
    if cp -f "$src" "$tmp" && mv -f "$tmp" "$dst"; then
        return 0
    fi
    rm -f "$tmp"
    return 1
}

saved=0
for suffix in zst xz; do
    src=""
    for f in "$ARCHIVE_DIR"/openwrt-sdk-*.tar."$suffix"; do
        if [ -s "$f" ]; then
            src=$f
            break
        fi
    done
    if [ -n "$src" ]; then
        if save_cache "$src" "$CACHE_DIR/sdk.tar.$suffix"; then
            echo "==> 已保存 SDK 缓存：$CACHE_DIR/sdk.tar.$suffix"
            saved=1
        else
            echo "保存 SDK 缓存失败：$CACHE_DIR/sdk.tar.$suffix" >&2
        fi
        break
    fi
done

if [ "$saved" = 0 ]; then
    echo "未找到可缓存的 SDK 压缩包（setup.sh 可能未通过 wget 下载 SDK）" >&2
fi
