# Shared by the throughput and lifecycle tests. Source from Bash with set -euo pipefail.
tests=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
fixtures=$tests/fixtures
pin=c5c557584175b5fed8939bf91ec249aed158597d
kernel_hash=164dc9d1f6c93c61a15e1f071c48379b467f2b17c469cce7223471968208ed03

prepare() {
    local mode=$1 target=linux
    arch=um
    if [[ $mode == smp ]]; then arch=x86_64; target=bzImage; fi
    if [[ -n ${BBR_SOURCE:-} ]]; then
        upstream=$(realpath -e "$BBR_SOURCE")
        git -C "$upstream" cat-file -e "$pin^{commit}"
    else
        archive=$(realpath -e "${BBR_TAR:?set BBR_SOURCE or BBR_TAR; see tests/README.md}")
        echo "39a0d341fa62829311dc3813e5f4adc782de169ca2137a5beed48abec0a8ddd7  $archive" | sha256sum -c -
    fi
    if [[ -n ${CANDIDATE:-} ]]; then CANDIDATE=$(realpath -e "$CANDIDATE"); fi
    if [[ -n ${KERNEL_DIR:-} ]]; then
        kernel=$(realpath -e "$KERNEL_DIR")
    else
        tarball=$(realpath -e "${LINUX_TAR:?set LINUX_TAR or KERNEL_DIR}")
        echo "$kernel_hash  $tarball" | sha256sum -c -
    fi
    work=$(mktemp -d)
    echo "Work directory: $work"
    cd "$work"
    if [[ -z ${KERNEL_DIR:-} ]]; then
        tar xf "$tarball"
        kernel=$work/linux-6.12.112
        cp "$fixtures/$mode.config" "$kernel/.config"
        make -s -C "$kernel" ARCH="$arch" olddefconfig
        make -s -C "$kernel" ARCH="$arch" -j"${BUILD_JOBS:-8}" "$target" modules
    fi
    test -s "$kernel/$target" || [[ $arch == x86_64 && -s $kernel/arch/x86/boot/bzImage ]]
    mkdir -p fs/{bin,sys,dev,tmp,proc,run,lib,lib64,etc}
    touch fs/init
    local program lib
    for program in /usr/bin/{dash,mount,cat,sleep,unshare} /usr/sbin/ip "${@:2}"; do
        cp -L "$program" fs/bin/
        while read -r lib; do
            cp --parents -L "$lib" fs/
        done < <(ldd "$program" | awk '/=> \// {print $3} $1 ~ /^\// {print $1}')
    done
    cp -L /lib64/ld-linux-x86-64.so.2 fs/lib64/
    ln -s dash fs/bin/sh
}

# Only the candidate follows the package. Baselines keep the original adapter.
build_module() {
    local name=$1 file
    shift
    mkdir "$name"
    if [[ -n ${BBR_SOURCE:-} ]]; then
        git -C "$upstream" archive "$pin" | tar xf - -C "$name"
    else
        tar --zstd -xf "$archive" --strip-components=1 -C "$name"
    fi
    if [[ $name == current ]]; then
        if [[ -n ${CANDIDATE:-} ]]; then
            set -- "$tests"/../patches/001-*.patch "$CANDIDATE"
        else
            set -- "$tests"/../patches/*.patch
        fi
    else
        set -- "$fixtures/compat.diff" "$@"
    fi
    for file in "$@"; do
        patch --batch --fuzz=0 -d "$name" -p1 < "$file"
    done
    make -s -C "$kernel" ARCH="$arch" M="$work/$name" modules
    cp "$name/tcp_bbr3.ko" "fs/$name.ko"
}
