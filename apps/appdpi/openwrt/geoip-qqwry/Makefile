# SPDX-License-Identifier: GPL-2.0-only
#
# 纯真 qqwry（约 27MB）。地理库单独成包：不用地理信息的人不该为几十 MB
# flash 买单，用的人一条 opkg/apk 装完即用，不必再跑脚本下载。
#
# 源在 github.com：实测很多网络到这个域名 TCP 超时，release 资产还会跳到
# release-assets.githubusercontent.com，一样不可达。所以先走能直接回源的镜像，
# 原地址留作兜底。数据每天更新，不锁哈希。

include $(TOPDIR)/rules.mk

# 数据包版本规则见 openwrt/data-version.mk（与 appdpi-data 同一套）
include $(realpath $(dir $(firstword $(MAKEFILE_LIST)))/../data-version.mk)

PKG_NAME:=appdpi-geoip-qqwry
# 数据包的版本是数据自己的日期，release 固定 1：主仓库与 appdpi-data 的每日
# 构建产的是同一个包名，谁后发谁版本大，靠日期比较（P13.4.3 / §6.1）。
PKG_VERSION:=$(DATA_VERSION)
PKG_RELEASE:=$(DATA_RELEASE)
PKG_LICENSE:=Free
PKG_MAINTAINER:=appdpi

include $(INCLUDE_DIR)/package.mk

GEOIP_DIR:=/etc/appdpi/geoip
GEOIP_FILE:=qqwry.dat
GEOIP_URL:=https://gh-proxy.com/https://github.com/metowolf/qqwry.dat/releases/latest/download/qqwry.dat
GEOIP_URL_FALLBACK:=https://github.com/metowolf/qqwry.dat/releases/latest/download/qqwry.dat

define Package/$(PKG_NAME)
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Traffic Control
  TITLE:=appdpi 地理库 - 纯真 qqwry
  URL:=https://github.com/metowolf/qqwry.dat
  DEPENDS:=@(PACKAGE_appdpi||PACKAGE_appdpi-lite)
  PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
纯真 IP 库。
 装到 /etc/appdpi/geoip/qqwry.dat，国内地址比 ip2region 细；
 装了它之后地理查询默认以它为准（文本覆盖表除外）。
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
