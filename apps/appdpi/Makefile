# appdpi — 设备级应用识别与流量统计（纯 C 引擎）

CC      ?= cc
CFLAGS  ?= -O2 -g -std=c11 -Wall -Wextra -MMD -MP
# _GNU_SOURCE 属于预处理宏，放在 CPPFLAGS 而不是 CFLAGS：
# OpenWrt 打包时用 TARGET_CFLAGS 整体覆盖 CFLAGS，但 CPPFLAGS 仍取这里的定义。
CPPFLAGS += -D_GNU_SOURCE -Isrc

# 构建标识：优先使用外部注入（OpenWrt / CI），否则取 git 短 hash；没有 git 时为 unknown。
APPDPI_BUILD ?= $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo unknown)
ifneq ($(APPDFI_BUILD),)
APPDPI_BUILD := $(APPDFI_BUILD)
endif
ifeq ($(strip $(APPDPI_BUILD)),)
APPDPI_BUILD := unknown
endif
CPPFLAGS += -DAPPDFI_BUILD_ID='"$(APPDPI_BUILD)"'

LDLIBS  += -lpcap -lz

# 构建变体：
#   完整版（默认）  目标 appdpi     目标文件 src/*.o
#   精简版 LITE=1   目标 appdpi-lite 目标文件 src/*.lite.o，追加 -DAPPDFI_LITE
# 两个变体用各自的目标文件，切换变体时不会把另一份编译产物拿去链接。
# TARGET_BIN / OBJ_SUFFIX 可由调用方覆盖（OpenWrt 包定义就用这两个变量）。
ifeq ($(LITE),1)
CPPFLAGS += -DAPPDFI_LITE
TARGET_BIN ?= appdpi-lite
OBJ_SUFFIX ?= .lite
else
TARGET_BIN ?= appdpi
OBJ_SUFFIX ?=
endif

BIN     := $(TARGET_BIN)
SRCS    := src/main.c src/collect.c src/stats.c src/facts.c src/netseg.c src/pkt.c \
           src/flow.c src/rules.c src/classify.c src/md5.c src/sha256.c src/aes.c src/quic.c \
           src/rate.c src/ipmap.c src/matcher.c src/geoip.c src/gbk_table.c \
           src/hostinfo.c src/series.c src/objects.c src/policy.c src/trafficlog.c src/exec.c \
           src/channel.c src/logx.c src/cdn.c src/jsonq.c src/bpf_load.c src/ac.c \
           src/devrow.c src/storage.c src/urlpack.c src/ctl.c src/oui.c \
           src/bpf_acct.c
OBJS    := $(SRCS:.c=$(OBJ_SUFFIX).o)
DEPS    := $(OBJS:.o=.d)

# clean 要同时清掉两种变体的产物，不看当前选中了哪一个。
FULL_OBJS := $(SRCS:.c=.o)
FULL_DEPS := $(FULL_OBJS:.o=.d)
LITE_OBJS := $(SRCS:.c=.lite.o)
LITE_DEPS := $(LITE_OBJS:.o=.d)

.PHONY: all clean
ifneq ($(LITE),1)
.PHONY: appdpi-lite
endif

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) -pthread -o $@ $(OBJS) $(LDLIBS)

$(OBJS): %$(OBJ_SUFFIX).o: %.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

-include $(DEPS)

# 独立目标：不带 LITE=1 也能直接 `make appdpi-lite`。内部转成 LITE=1 的子构建，
# 走 .lite.o 与 -DAPPDFI_LITE，不碰完整版的 .o。
ifneq ($(LITE),1)
appdpi-lite:
	$(MAKE) LITE=1 TARGET_BIN=appdpi-lite OBJ_SUFFIX=.lite all
endif

clean:
	rm -f $(FULL_OBJS) $(FULL_DEPS) $(LITE_OBJS) $(LITE_DEPS) \
		$(OBJS) $(DEPS) appdpi appdpi-lite $(BIN)
