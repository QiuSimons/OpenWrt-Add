# SPDX-License-Identifier: GPL-2.0-only
#
# APPDPI 的 OUI 厂商库（/etc/appdpi/oui.txt）。
#
# 单独成包的理由与规则库、CDN 库一致：数据有自己的版本节奏（每日构建），
# 引擎不依赖它，装不装只是"MAC 前缀能不能查到厂商"。文件必须由本包独占——
# 主包再装一份会让 opkg/apk 以「文件已被别的包提供」拒绝更新。
#
# 数据不在源码树里，也不在 SDK 容器里下载：由调用方先跑
# scripts/gen-oui-data.sh 生成，再用 OUI_PREBUILT 把路径传进来。这样容器内
# 不需要网络、不需要 python，构建可复现（同一份输入出同一个包）。

include $(TOPDIR)/rules.mk

# 数据包版本规则见 openwrt/data-version.mk（与 appdpi-data 同一套）
include $(realpath $(dir $(firstword $(MAKEFILE_LIST)))/../data-version.mk)

PKG_NAME:=appdpi-oui
# 版本是数据日期、release 固定 1（docs/architecture.md §6.1）：主仓库与
# appdpi-data 的每日构建产的是同一个包名，靠日期比较大小。
PKG_VERSION:=$(DATA_VERSION)
PKG_RELEASE:=$(DATA_RELEASE)
PKG_LICENSE:=GPL-2.0-only
PKG_MAINTAINER:=appdpi

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk

# Source 用 feed 内相对位置（不写构建机绝对路径）。这个值在 BuildPackage 的
# eval 里会被 package-defaults.mk 重新赋值，写在文件里盖不住，由构建脚本从
# 命令行传：SOURCE=package/appdpi/appdpi-oui。

define Package/$(PKG_NAME)
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Traffic Control
  TITLE:=appdpi OUI 厂商库
  URL:=https://github.com/Ringmast4r/OUI-Master-Database
  DEPENDS:=@(PACKAGE_appdpi||PACKAGE_appdpi-lite)
  PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
appdpi 的 OUI 厂商库。
 由 OUI-Master-Database 的 master_oui.tsv（Ringmast4r/OUI-Master-Database）
 转换而来，装到 /etc/appdpi/oui.txt，引擎据此按 MAC 前缀标注设备厂商。
 版本号即数据日期。
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	if [ -n "$(OUI_PREBUILT)" ] && [ -f "$(OUI_PREBUILT)" ]; then \
		$(INSTALL_DATA) "$(OUI_PREBUILT)" $(PKG_BUILD_DIR)/oui.txt; \
	elif [ -f "$(CURDIR)/files/oui.txt" ]; then \
		$(INSTALL_DATA) "$(CURDIR)/files/oui.txt" $(PKG_BUILD_DIR)/oui.txt; \
	else \
		echo "appdpi-oui: 没有 OUI 数据（OUI_PREBUILT 未传，files/oui.txt 也不存在）" >&2; \
		echo "  先跑 scripts/gen-oui-data.sh <目录>，再传 OUI_PREBUILT=<目录>/oui.txt" >&2; \
		exit 1; \
	fi
endef

define Build/Compile
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/etc/appdpi
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/oui.txt $(1)/etc/appdpi/oui.txt
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
