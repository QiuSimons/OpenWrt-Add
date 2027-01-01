# SPDX-License-Identifier: GPL-2.0-only
#
# APPDPI 的 CDN 服务商库（/etc/appdpi/cdn.txt）。
#
# 单独成包的理由与规则库、地理库一致：数据有自己的版本节奏（每日构建），
# 引擎不依赖它，装不装只是"域名旁边有没有 CDN 归属"。文件必须由本包独占——
# 主包再装一份会让 opkg/apk 以「文件已被别的包提供」拒绝更新。
#
# 数据不在源码树里，也不在 SDK 容器里下载：由调用方先跑
# scripts/gen-cdn-data.sh 生成，再用 CDN_PREBUILT 把路径传进来。这样容器内
# 不需要网络、不需要 python，构建可复现（同一份输入出同一个包）。

include $(TOPDIR)/rules.mk

# 数据包版本规则见 openwrt/data-version.mk（与 appdpi-data 同一套）
include $(realpath $(dir $(firstword $(MAKEFILE_LIST)))/../data-version.mk)

PKG_NAME:=appdpi-cdn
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
# 命令行传：SOURCE=package/appdpi/appdpi-cdn（P13.4.4）。

define Package/$(PKG_NAME)
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Traffic Control
  TITLE:=appdpi CDN 服务商库
  URL:=https://github.com/4ft35t/cdn
  DEPENDS:=@(PACKAGE_appdpi||PACKAGE_appdpi-lite)
  PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
appdpi 的 CDN 服务商库。
 由 nali 的 cdn.yml（4ft35t/cdn）转换而来，装到 /etc/appdpi/cdn.txt，
 引擎据此给域名标上所属 CDN。版本号即数据日期。
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	if [ -n "$(CDN_PREBUILT)" ] && [ -f "$(CDN_PREBUILT)" ]; then \
		$(INSTALL_DATA) "$(CDN_PREBUILT)" $(PKG_BUILD_DIR)/cdn.txt; \
	elif [ -f "$(CURDIR)/files/cdn.txt" ]; then \
		$(INSTALL_DATA) "$(CURDIR)/files/cdn.txt" $(PKG_BUILD_DIR)/cdn.txt; \
	else \
		echo "appdpi-cdn: 没有 CDN 数据（CDN_PREBUILT 未传，files/cdn.txt 也不存在）" >&2; \
		echo "  先跑 scripts/gen-cdn-data.sh <目录>，再传 CDN_PREBUILT=<目录>/cdn.txt" >&2; \
		exit 1; \
	fi
endef

define Build/Compile
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/etc/appdpi
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/cdn.txt $(1)/etc/appdpi/cdn.txt
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
