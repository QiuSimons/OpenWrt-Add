# SPDX-License-Identifier: GPL-2.0-only
#
# 数据包版本规则（appdpi-rulepack / appdpi-cdn / appdpi-geoip-*）
#
#   版本 = <数据日期 YYYY.MM.DD>-r<当天第几次发布>
#
# 与 appdpi-data 仓库的 scripts/version.sh 是同一条规则、同一个写法。两个仓库
# 都会产出同名的数据包（appdpi-cdn、appdpi-geoip-*）：版本规则不一致时，opkg
# 会认为「新发布的包比设备上装的旧」，升级被静默挡掉，或者反过来悄悄降级。
#
# 三条约定：
#   1. 日期取**数据自己的日期**，不取构建日期。数据没变、只是重编译，版本不该跳。
#      规则库的日期来自上游 source_version（20261118.180910 → 2026.11.18）；
#      CDN 与地理库取数据抓取那天，CI 用 DATA_VERSION 显式传入。
#   2. 同一天再发一版就把 DATA_RELEASE 加一。本地填写为验证而编的包默认 r1。
#   3. 序号只用数字，且单调递增：opkg 与 apk 都按「日期三段 + 数字序号」比较，
#      2026.11.20-r10 > 2026.11.20-r9 > 2026.11.20 都成立。
#
# 上游身份（规则库的 source_version、地理库的上游发布日期）写进包描述，不进
# 版本号——版本号只回答"谁更新"。

# 日期按北京日期算，与 appdpi-data 的版本对齐（它用 TZ=Asia/Shanghai）。
# 容器里没有时区库时 date 会退回 UTC，最多差一天，不影响单调递增。
DATA_VERSION ?= $(shell TZ=Asia/Shanghai date +%Y.%m.%d 2>/dev/null || date -u +%Y.%m.%d)
DATA_RELEASE ?= 1

# 写错成 2026-11-20 或 20261120 时当场停下：这种版本进了包，比较结果会变成
# 「昨天比今天新」，而且只有装到设备上才会发现。
ifeq ($(shell printf '%s' '$(DATA_VERSION)' | grep -Eq '^[0-9]{4}\.[0-9]{2}\.[0-9]{2}$$' && echo ok),)
$(error DATA_VERSION 必须形如 YYYY.MM.DD，当前：$(DATA_VERSION))
endif
ifeq ($(shell printf '%s' '$(DATA_RELEASE)' | grep -Eq '^[1-9][0-9]*$$' && echo ok),)
$(error DATA_RELEASE 必须是正整数，当前：$(DATA_RELEASE))
endif
