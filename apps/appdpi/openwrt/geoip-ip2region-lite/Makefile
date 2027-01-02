# SPDX-License-Identifier: GPL-2.0-only
#
# ip2region 精简双栈（v4+v6，约 2.7MB）：由 scripts/build-geoip-lite.py 从
# v4/v6 xdb 生成 AGLT 库。地理库单独成包：不用地理信息的人不该为几十 MB
# flash 买单，用的人一条 opkg/apk 装完即用，不必再跑脚本下载。
#
# 数据文件每天更新，所以不锁哈希——锁了就变成「上游一更新 CI 就红」。
# 可复现的是格式与读取实现，不是数据内容本身。

include $(TOPDIR)/rules.mk

# 数据包版本规则见 openwrt/data-version.mk（与 appdpi-data 同一套）
include $(realpath $(dir $(firstword $(MAKEFILE_LIST)))/../data-version.mk)

PKG_NAME:=appdpi-geoip-ip2region-lite
PKG_VERSION:=$(DATA_VERSION)
PKG_RELEASE:=$(DATA_RELEASE)
PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=appdpi

include $(INCLUDE_DIR)/package.mk

GEOIP_DIR:=/etc/appdpi/geoip
GEOIP_FILE:=ip2region_lite.aglt

GEOIP_V4_URL:=https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region/data/ip2region_v4.xdb
GEOIP_V4_URL_FALLBACK:=https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb
GEOIP_V6_URL:=https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region/data/ip2region_v6.xdb
GEOIP_V6_URL_FALLBACK:=https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb

# 生成脚本：优先用调用方传入的源码根（SDK 容器里包定义是软链），
# 否则按包目录上两级解析到仓库根。
LITE_BUILDER:=$(if $(APPDFI_SRC_DIR),$(APPDFI_SRC_DIR)/scripts/build-geoip-lite.py,$(realpath $(dir $(firstword $(MAKEFILE_LIST)))/../..)/scripts/build-geoip-lite.py)

define Package/$(PKG_NAME)
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Traffic Control
  TITLE:=appdpi 地理库 - ip2region 精简双栈
  URL:=https://github.com/lionsoul2014/ip2region
  DEPENDS:=@(PACKAGE_appdpi||PACKAGE_appdpi-lite)
  PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
ip2region 的 IPv4+IPv6 精简地理位置库（约 2.7MB）。
 装到 /etc/appdpi/geoip/ip2region_lite.aglt，保留国内省与运营商、海外国家。
 由 build-geoip-lite.py 从 v4/v6 xdb 生成，体积小，适合小 ROM 设备。
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(STAGING_DIR_HOST)/bin/wget -q --tries=3 -O $(PKG_BUILD_DIR)/ip2region_v4.xdb "$(GEOIP_V4_URL)" || \
		$(STAGING_DIR_HOST)/bin/wget -q --tries=3 -O $(PKG_BUILD_DIR)/ip2region_v4.xdb "$(GEOIP_V4_URL_FALLBACK)"
	$(STAGING_DIR_HOST)/bin/wget -q --tries=3 -O $(PKG_BUILD_DIR)/ip2region_v6.xdb "$(GEOIP_V6_URL)" || \
		$(STAGING_DIR_HOST)/bin/wget -q --tries=3 -O $(PKG_BUILD_DIR)/ip2region_v6.xdb "$(GEOIP_V6_URL_FALLBACK)"
endef

define Build/Compile
	python3 "$(LITE_BUILDER)" --v4 "$(PKG_BUILD_DIR)/ip2region_v4.xdb" --v6 "$(PKG_BUILD_DIR)/ip2region_v6.xdb" --out "$(PKG_BUILD_DIR)/$(GEOIP_FILE)"
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)$(GEOIP_DIR)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/$(GEOIP_FILE) $(1)$(GEOIP_DIR)/$(GEOIP_FILE)
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
