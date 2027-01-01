# SPDX-License-Identifier: GPL-2.0-only
#
# 0x 的 zxipv6wry（ZX IPv6 库，约 2.6MB）。和另外三个地理库一样单独成包：
# 不用 IPv6 地理信息的人不必为它买单。
#
# 官方分发只有一个 7z 包（https://ip.zxinc.org/ip.7z），里面除了 ipv6wry.db
# 还塞了十几种语言的示例代码和另一个「只有国家」的库。OpenWrt 的 SDK 容器里
# 没有 7z，所以这里两条路：
#   - 构建机有 7z（本地开发、GitHub Actions 的 runner）就地解包；
#   - 没有 7z 时用 ZXIPV6WRY_PREBUILT 指一个已经解开的 ipv6wry.db
#     （CI 在容器外先解好再传进来）。两条都不成立就明确报错，不要产出一个
#     装上去没有数据的空包。
#
# 数据每天更新，不锁哈希。

include $(TOPDIR)/rules.mk

# 数据包版本规则见 openwrt/data-version.mk（与 appdpi-data 同一套）
include $(realpath $(dir $(firstword $(MAKEFILE_LIST)))/../data-version.mk)

PKG_NAME:=appdpi-geoip-zxipv6wry
# 数据包的版本是数据自己的日期，release 固定 1：主仓库与 appdpi-data 的每日
# 构建产的是同一个包名，谁后发谁版本大，靠日期比较（P13.4.3 / §6.1）。
PKG_VERSION:=$(DATA_VERSION)
PKG_RELEASE:=$(DATA_RELEASE)
PKG_LICENSE:=Free
PKG_MAINTAINER:=appdpi

include $(INCLUDE_DIR)/package.mk

GEOIP_DIR:=/etc/appdpi/geoip
GEOIP_FILE:=zxipv6wry.db
GEOIP_URL:=https://ip.zxinc.org/ip.7z

define Package/$(PKG_NAME)
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Traffic Control
  TITLE:=appdpi 地理库 - ZX IPv6（zxipv6wry）
  URL:=https://ip.zxinc.org/
  DEPENDS:=@(PACKAGE_appdpi||PACKAGE_appdpi-lite)
  PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
ZX 的 IPv6 地址库。
 装到 /etc/appdpi/geoip/zxipv6wry.db，IPv6 的地理位置主要靠它
 （ip2region_v6 覆盖更粗），默认排在 ip2region_v6 前面。
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	if [ -n "$(ZXIPV6WRY_PREBUILT)" ] && [ -f "$(ZXIPV6WRY_PREBUILT)" ]; then \
		cp -f "$(ZXIPV6WRY_PREBUILT)" $(PKG_BUILD_DIR)/$(GEOIP_FILE); \
	else \
		$(STAGING_DIR_HOST)/bin/wget -q --tries=3 -O $(PKG_BUILD_DIR)/ip.7z "$(GEOIP_URL)" || \
			{ echo "下载 $(GEOIP_URL) 失败" >&2; exit 1; }; \
		if command -v 7z >/dev/null 2>&1; then \
			7z e -y -o$(PKG_BUILD_DIR) $(PKG_BUILD_DIR)/ip.7z ipv6wry.db >/dev/null; \
		elif command -v 7za >/dev/null 2>&1; then \
			7za e -y -o$(PKG_BUILD_DIR) $(PKG_BUILD_DIR)/ip.7z ipv6wry.db >/dev/null; \
		elif command -v 7zr >/dev/null 2>&1; then \
			7zr e -y -o$(PKG_BUILD_DIR) $(PKG_BUILD_DIR)/ip.7z ipv6wry.db >/dev/null; \
		else \
			echo "构建机没有 7z：装一个 p7zip，或用 ZXIPV6WRY_PREBUILT=<解开的 ipv6wry.db> 指定现成文件" >&2; \
			exit 1; \
		fi; \
		[ -f $(PKG_BUILD_DIR)/ipv6wry.db ] || { echo "从 ip.7z 里取 ipv6wry.db 失败" >&2; exit 1; }; \
		mv -f $(PKG_BUILD_DIR)/ipv6wry.db $(PKG_BUILD_DIR)/$(GEOIP_FILE); \
		rm -f $(PKG_BUILD_DIR)/ip.7z; \
	fi
	@head -c 4 $(PKG_BUILD_DIR)/$(GEOIP_FILE) | grep -q IPDB || \
		{ echo "取出来的不是 zxinc 库（文件头不是 IPDB）" >&2; exit 1; }
endef

define Build/Compile
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)$(GEOIP_DIR)
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/$(GEOIP_FILE) $(1)$(GEOIP_DIR)/$(GEOIP_FILE)
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
