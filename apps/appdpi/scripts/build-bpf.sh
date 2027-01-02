#!/bin/sh
# 编译 TC 分类器与统计旁路内核程序并打印字节码摘要。
#
# 为什么要预编译入库：OpenWrt SDK 里没有 clang，发布路径（build-plugin.sh →
# openwrt/appdpi/Makefile）无法现场编译 BPF。BPF 字节码与 CPU 架构无关，一份 .o
# 可以给所有目标用。
#
# 用法：scripts/build-bpf.sh [--check]
#   --check  只比对入库的 .o 与现场重编结果是否一致（有 clang 时进 CI 门禁），
#            不一致返回 1。没有 clang 时跳过并返回 0。
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CHECK=0
[ "${1:-}" = "--check" ] && CHECK=1

if ! command -v clang >/dev/null 2>&1; then
    if [ "$CHECK" = 1 ]; then
        echo "没有 clang，跳过 .o 校验"
        exit 0
    fi
    echo "没有 clang：无法编译 BPF，沿用入库的 src/bpf/*.o" >&2
    exit 0
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
NAMES="appdpi_tc appdpi_acct"
for name in $NAMES; do
    # -g 是**必须**的：appdpi_tc.c 的 bpf_loop 回调函数指针要靠 .BTF/.BTF.ext
    # 里的 func_info 让内核校验函数原型，不带 -g 的对象加载时报
    # "missing btf func_info"。统计旁路也统一带 -g：只有一条编译命令，
    # 不会出现以后一个对象需要 BTF、另一个却漏掉参数的漂移。
    clang -O2 -g -target bpf -c "$ROOT/src/bpf/$name.c" -o "$TMP/$name.o"
done

if [ "$CHECK" = 1 ]; then
    for name in $NAMES; do
        obj="$ROOT/src/bpf/$name.o"
        if [ ! -f "$obj" ]; then
            echo "入库的 $obj 不存在：先跑 scripts/build-bpf.sh 并提交它" >&2
            exit 1
        fi
        a=$(sha256sum < "$TMP/$name.o" | cut -d' ' -f1)
        b=$(sha256sum < "$obj" | cut -d' ' -f1)
        if [ "$a" != "$b" ]; then
            echo "入库的 BPF 字节码与源码不一致：$name.o" >&2
            echo "  现场重编 $a" >&2
            echo "  入库     $b" >&2
            echo "改过 src/bpf/*.c 后要重跑 scripts/build-bpf.sh 并提交 .o" >&2
            exit 1
        fi
        echo "$name.o 与源码一致（sha256 $a）"
    done
    exit 0
fi

for name in $NAMES; do
    obj="$ROOT/src/bpf/$name.o"
    cp "$TMP/$name.o" "$obj"
    printf '已生成 %s\n' "${obj#"$ROOT"/}"
    sha256sum "$obj" | awk '{print "sha256 " $1}'
    ls -l "$obj" | awk '{print "大小 " $5 " 字节"}'
done
