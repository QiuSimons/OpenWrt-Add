#!/bin/sh
# 编译 TC 分类器并打印字节码摘要。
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
SRC="$ROOT/src/bpf/appdpi_tc.c"
OBJ="$ROOT/src/bpf/appdpi_tc.o"
CHECK=0
[ "${1:-}" = "--check" ] && CHECK=1

if ! command -v clang >/dev/null 2>&1; then
    if [ "$CHECK" = 1 ]; then
        echo "没有 clang，跳过 .o 校验"
        exit 0
    fi
    echo "没有 clang：无法编译 BPF，沿用入库的 src/bpf/appdpi_tc.o" >&2
    exit 0
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
# -g 是**必须**的：bpf_loop 的回调函数指针要靠 .BTF/.BTF.ext 里的
# func_info 让内核校验函数原型，不带 -g 的对象加载时报
# "missing btf func_info"。debug 段会一起变大（本对象约 150 KB），
# 加载器只读 .maps/.BTF/.BTF.ext 与程序段，其余忽略。
clang -O2 -g -target bpf -c "$SRC" -o "$TMP/appdpi_tc.o"

if [ "$CHECK" = 1 ]; then
    if [ ! -f "$OBJ" ]; then
        echo "入库的 $OBJ 不存在：先跑 scripts/build-bpf.sh 并提交它" >&2
        exit 1
    fi
    a=$(sha256sum < "$TMP/appdpi_tc.o" | cut -d' ' -f1)
    b=$(sha256sum < "$OBJ" | cut -d' ' -f1)
    if [ "$a" != "$b" ]; then
        echo "入库的 BPF 字节码与源码不一致：" >&2
        echo "  现场重编 $a" >&2
        echo "  入库     $b" >&2
        echo "改过 src/bpf/*.c 后要重跑 scripts/build-bpf.sh 并提交 .o" >&2
        exit 1
    fi
    echo "BPF 字节码与源码一致（sha256 ${a%%????????????????????????????????????????????????????????????}…）"
    exit 0
fi

cp "$TMP/appdpi_tc.o" "$OBJ"
printf '已生成 %s\n' "${OBJ#"$ROOT"/}"
sha256sum "$OBJ" | awk '{print "sha256 " $1}'
ls -l "$OBJ" | awk '{print "大小 " $5 " 字节"}'
