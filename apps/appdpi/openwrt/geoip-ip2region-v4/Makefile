# SPDX-License-Identifier: GPL-2.0-only
#
# ip2region IPv4（约 11MB）。地理库单独成包：不用地理信息的人不该为几十 MB
# flash 买单，用的人一条 opkg/apk 装完即用，不必再跑脚本下载。
#
# 数据文件每天更新，所以不锁哈希——锁了就变成「上游一更新 CI 就红」。
# 可复现的是格式与读取实现，不是数据内容本身。

include $(TOPDIR)/rules.mk

# 数据包版本规则见 openwrt/data-version.mk（与 appdpi-data 同一套）
include $(realpath $(dir $(firstword $(MAKEFILE_LIST)))/../data-version.mk)

PKG_NAME:=appdpi-geoip-ip2region-v4
PKG_VERSION:=$(DATA_VERSION)
PKG_RELEASE:=$(DATA_RELEASE)
PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=appdpi

include $(INCLUDE_DIR)/package.mk

GEOIP_DIR:=/etc/appdpi/geoip
GEOIP_FILE:=ip2region_v4.xdb
GEOIP_URL:=https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region/data/ip2region_v4.xdb
GEOIP_URL_FALLBACK:=https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb


define Package/$(PKG_NAME)
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Traffic Control
  TITLE:=appdpi 地理库 - ip2region IPv4
  URL:=https://github.com/lionsoul2014/ip2region
  DEPENDS:=@(PACKAGE_appdpi||PACKAGE_appdpi-lite)
  PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
ip2region 的 IPv4 地址库。
 装到 /etc/appdpi/geoip/ip2region_v4.xdb，按对端 IP 标注省市。
 装好后在 appdpi 的「地理库」页启用即可，不需要再下载。
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(STAGING_DIR_HOST)/bin/wget -q --tries=3 -O $(PKG_BUILD_DIR)/$(GEOIP_FILE) "$(GEOIP_URL)" || \
		$(STAGING_DIR_HOST)/bin/wget -q --tries=3 -O $(PKG_BUILD_DIR)/$(GEOIP_FILE) "$(GEOIP_URL_FALLBACK)"
endef

define Build/Compile
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)$(GEOIP_DIR)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/$(GEOIP_FILE) $(1)$(GEOIP_DIR)/$(GEOIP_FILE)
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
