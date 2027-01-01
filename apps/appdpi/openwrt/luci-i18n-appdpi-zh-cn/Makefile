# appdpi 的简体中文语言包
#
# 与面板包分开成独立目录：OpenWrt 的 multi-package Makefile 目录里，子包不能
# 用同名目录目标单独构建；拆开后通用 runner 可以只编译语言包自身。

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-i18n-appdpi-zh-cn
APPDPI_VERSION:=$(shell git -C $(CURDIR)/../.. log -1 --date=format:%Y.%m.%d --format=%cd 2>/dev/null)
APPDPI_RELEASE:=$(shell git -C $(CURDIR)/../.. rev-list --count HEAD 2>/dev/null)
ifeq ($(strip $(APPDPI_VERSION)),)
APPDPI_VERSION:=$(shell date -u +%Y.%m.%d)
endif
ifeq ($(strip $(APPDPI_RELEASE)),)
APPDPI_RELEASE:=1
endif
PKG_VERSION:=$(APPDPI_VERSION)
PKG_RELEASE:=$(APPDPI_RELEASE)
PKG_LICENSE:=MIT
PKG_MAINTAINER:=appdpi

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/appdpi/appdpi.git
PKG_SOURCE_VERSION:=HEAD
PKG_MIRROR_HASH:=skip

# 本地与 CI 直接使用工作区；只需要一个空的 build_dir 放 .lmo。
ifneq ($(APPDFI_SRC_DIR),)
  PKG_SOURCE_PROTO:=
  PKG_SOURCE_URL:=
  PKG_SOURCE_VERSION:=
  define Build/Prepare
	rm -rf $(PKG_BUILD_DIR)
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
  endef
endif

include $(INCLUDE_DIR)/package.mk

# po2lmo 来自 luci-base/host；CI common runner 会先编译 luci-base。
define Build/Compile
	$(STAGING_DIR_HOSTPKG)/bin/po2lmo \
		$(CURDIR)/../luci-app-appdpi/files/luci/po/zh_Hans/appdpi.po \
		$(PKG_BUILD_DIR)/appdpi.zh-cn.lmo
endef

define Package/luci-i18n-appdpi-zh-cn
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=31. Translations
  TITLE:=Chinese (Simplified) translation for appdpi
  URL:=https://github.com/appdpi/appdpi
  DEPENDS:=@(PACKAGE_luci-app-appdpi||PACKAGE_luci-app-appdpi-lite) +luci-base
  PKGARCH:=all
endef

define Package/luci-i18n-appdpi-zh-cn/description
appdpi 控制面板的简体中文翻译。
 主包界面默认英文，装了这个包才显示中文。
endef

define Package/luci-i18n-appdpi-zh-cn/install
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/appdpi.zh-cn.lmo \
		$(1)/usr/lib/lua/luci/i18n/appdpi.zh-cn.lmo
endef

$(eval $(call BuildPackage,luci-i18n-appdpi-zh-cn))
