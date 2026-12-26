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

BIN     := appdpi
SRCS    := src/main.c src/collect.c src/stats.c src/facts.c src/netseg.c src/pkt.c \
           src/flow.c src/rules.c src/classify.c src/md5.c src/sha256.c src/aes.c src/quic.c \
           src/rate.c src/ipmap.c src/matcher.c src/geoip.c src/gbk_table.c \
           src/hostinfo.c src/series.c src/objects.c src/policy.c src/trafficlog.c src/exec.c \
           src/channel.c src/logx.c src/cdn.c src/jsonq.c src/bpf_load.c src/ac.c \
           src/devrow.c src/storage.c src/urlpack.c src/ctl.c src/identity.c
OBJS    := $(SRCS:.c=.o)
DEPS    := $(OBJS:.o=.d)

.PHONY: all clean

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) -pthread -o $@ $(OBJS) $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

-include $(DEPS)

clean:
	rm -f $(OBJS) $(DEPS) $(BIN)
