# appdpi 的 LuCI 面板与中文语言包
#
# 面板和翻译都是 PKGARCH:=all，可由任意平台的 SDK 构建。CI 统一只在 x86_64
# SDK 里构建它们，避免每个目标架构重复构建同一份文件。
#
# 用法（在 OpenWrt 源码树里）：
#   ln -s /path/to/appdpi/openwrt package/appdpi
#   make package/appdpi/luci-app-appdpi/compile V=s
#   make package/appdpi/luci-i18n-appdpi-zh-cn/compile V=s
#
# 或作为独立 feed 使用，见 docs/install.md。

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-appdpi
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

# 本地与 CI 直接使用工作区，不走 git 拉取；只需要一个空的 build_dir 放 .lmo。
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

define Build/Compile
endef

define Package/luci-app-appdpi
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=appdpi 应用识别面板
  URL:=https://github.com/appdpi/appdpi
  DEPENDS:=+appdpi +luci-base
  # 互斥声明只写在 luci-app-appdpi-lite 一侧，避免 Kconfig 递归依赖。
  PKGARCH:=all
endef

define Package/luci-app-appdpi/description
appdpi 的控制面板。
 全局流量概况、应用与域名分布、对端分布；单台设备的流量概况、连接信息、
 对端概况与应用分布；以及策略组、规则、时段、带宽通道与阻断日志的只读展示。
 页面只读状态文件与状态目录，不执行命令。
endef

define Package/luci-app-appdpi/install
	# 六个视图共用的公共件（格式化与刷新控制）
	$(INSTALL_DIR) $(1)/www/luci-static/resources/appdpi
	# 与视图同理：通配符安装。自定义模块（ui.js、geoipdb.js…）会随功能增加，
	# 逐个列文件时漏一行，包照样构建成功、装到设备上却 404。
	$(INSTALL_DATA) ./files/luci/htdocs/luci-static/resources/appdpi/*.js \
		$(1)/www/luci-static/resources/appdpi/
	# 静态资源版本号按包版本注入：升级后 CSS 的 ?v= 跟着变，浏览器
	# 立即取新样式，不再靠每次整页加载换时间戳。
	sed -i "s/const ASSET_VER = '[^']*'/const ASSET_VER = '$(PKG_VERSION)-$(PKG_RELEASE)'/" $(1)/www/luci-static/resources/appdpi/ui.js
	$(INSTALL_DATA) ./files/luci/htdocs/luci-static/resources/appdpi/*.css \
		$(1)/www/luci-static/resources/appdpi/
	# 通配符安装而不是逐个列文件：新增页面时漏写一行，包会照常构建成功、
	# 装到设备上却少一个视图，只有点进去才会发现。这个错已经犯过一次。
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/appdpi
	$(INSTALL_DATA) ./files/luci/view/appdpi/*.js \
		$(1)/www/luci-static/resources/view/appdpi/
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./files/luci/menu.d/luci-app-appdpi.json \
		$(1)/usr/share/luci/menu.d/luci-app-appdpi.json
	# tools/export_apps.py 从规则包导出的应用清单，供「应用树」页读取
	$(INSTALL_DIR) $(1)/usr/share/appdpi
	if [ -f ./files/apps.json ]; then \
		$(INSTALL_DATA) ./files/apps.json $(1)/usr/share/appdpi/apps.json; \
	fi
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./files/luci/acl.d/luci-app-appdpi.json \
		$(1)/usr/share/rpcd/acl.d/luci-app-appdpi.json
endef

# ACL 由 rpcd 在启动时读取：升级面板包之后新增/改动过的 ACL 条目要等 rpcd
# 重启才生效。不重启的话，页面会以为命令被拒绝（面板侧按"没有域名库"隐藏），
# 用户只能重启路由器才发现。重启一次 rpcd 的代价是当前登录会话失效。
define Package/luci-app-appdpi/postinst
#!/bin/sh
[ -x /etc/init.d/rpcd ] || exit 0
/etc/init.d/rpcd restart >/dev/null 2>&1
exit 0
endef

define Package/luci-app-appdpi-lite
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=appdpi 应用识别面板（精简监控版）
  URL:=https://github.com/appdpi/appdpi
  DEPENDS:=+appdpi-lite +luci-base
  CONFLICTS:=luci-app-appdpi
  PKGARCH:=all
endef

define Package/luci-app-appdpi-lite/description
appdpi 的精简监控面板。
 保留全局流量概况、在线设备、流量详情、历史趋势、规则库、日志外发与设置；
 不提供策略与通道、流量日志等依赖执行层或完整版引擎的页面。
endef

define Package/luci-app-appdpi-lite/install
	$(INSTALL_DIR) $(1)/www/luci-static/resources/appdpi
	$(INSTALL_DATA) ./files/luci/htdocs/luci-static/resources/appdpi/*.js \
		$(1)/www/luci-static/resources/appdpi/
	# 精简版也从源码安装 ui.js，缓存版本号同样按包版本注入。
	sed -i "s/const ASSET_VER = '[^']*'/const ASSET_VER = '$(PKG_VERSION)-$(PKG_RELEASE)'/" $(1)/www/luci-static/resources/appdpi/ui.js
	$(INSTALL_DATA) ./files/luci/htdocs/luci-static/resources/appdpi/*.css \
		$(1)/www/luci-static/resources/appdpi/
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/appdpi
	# 精简版不安装策略与流量日志视图，其余页面全部交付。
	$(INSTALL_DATA) $(filter-out ./files/luci/view/appdpi/policy.js ./files/luci/view/appdpi/trafficlog.js,$(wildcard ./files/luci/view/appdpi/*.js)) \
		$(1)/www/luci-static/resources/view/appdpi/
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./files/luci/menu.d/luci-app-appdpi-lite.json \
		$(1)/usr/share/luci/menu.d/luci-app-appdpi-lite.json
	$(INSTALL_DIR) $(1)/usr/share/appdpi
	if [ -f ./files/apps.json ]; then \
		$(INSTALL_DATA) ./files/apps.json $(1)/usr/share/appdpi/apps.json; \
	fi
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./files/luci/acl.d/luci-app-appdpi-lite.json \
		$(1)/usr/share/rpcd/acl.d/luci-app-appdpi-lite.json
endef

# 与完整版一致：ACL 更新后重启 rpcd 才生效。
define Package/luci-app-appdpi-lite/postinst
#!/bin/sh
[ -x /etc/init.d/rpcd ] || exit 0
/etc/init.d/rpcd restart >/dev/null 2>&1
exit 0
endef

$(eval $(call BuildPackage,luci-app-appdpi))
$(eval $(call BuildPackage,luci-app-appdpi-lite))
