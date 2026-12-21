# SPDX-License-Identifier: GPL-3.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=ecmp-optimizer
PKG_VERSION:=$(file <src/VERSION)
PKG_RELEASE:=$(file <src/RELEASE)
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_BUILD_DEPENDS:=golang/host

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-values.mk

RSTRIP:=:

define Package/ecmp-optimizer
  SECTION:=net
  CATEGORY:=Network
  TITLE:=ECMPilot - ECMP-aware TCP source port selection
  URL:=https://github.com/nxtrace/ECMPilot
  DEPENDS:=@(x86_64||aarch64) +firewall4 +nftables-json +conntrack +uci +ubus \
    +ucode +ucode-mod-ubus +ucode-mod-uloop +ucode-mod-fs +procd +kmod-nft-core +kmod-nft-nat
endef

define Package/luci-app-ecmp-optimizer
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI support for ECMPilot
  DEPENDS:=@(x86_64||aarch64) +ecmp-optimizer +luci-base +rpcd
endef

define Package/ecmp-optimizer/conffiles
/etc/config/ecmp_optimizer
endef

define Build/Compile
	PATH="$(STAGING_DIR_HOSTPKG)/lib/go-$(GO_HOST_VERSION)/bin:$(PATH)" \
		GOARCH=$(GO_ARCH) GOCACHE="$(GO_BUILD_CACHE_DIR)" \
		$(SHELL) ./build.sh $(PKG_BUILD_DIR) $(PKG_INSTALL_DIR)/bin
endef

define InstallLicenses
	$(INSTALL_DIR) $(1)/usr/share/doc/$(2)
	$(INSTALL_DATA) ./src/LICENSE ./src/licenses/Go-* $(1)/usr/share/doc/$(2)/
endef

define Package/ecmp-optimizer/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/usr/sbin $(1)/usr/libexec
	$(INSTALL_CONF) ./src/packages/ecmp-optimizer/files/etc/config/ecmp_optimizer $(1)/etc/config/
	$(INSTALL_BIN) ./src/packages/ecmp-optimizer/files/etc/init.d/ecmp-optimizer $(1)/etc/init.d/
	$(INSTALL_DATA) ./src/packages/ecmp-optimizer/files/usr/libexec/ecmp-status.uc $(1)/usr/libexec/
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/ecmp-optimizer $(1)/usr/sbin/
	$(call InstallLicenses,$(1),ecmp-optimizer)
endef

define Package/luci-app-ecmp-optimizer/install
	$(CP) ./src/packages/luci-app-ecmp-optimizer/files/. $(1)/
	$(CP) ./src/packages/luci-app-ecmp-optimizer-next/dist/www $(1)/
	find $(1)/www $(1)/usr/share -type f -exec chmod 0644 {} +
	$(INSTALL_DIR) $(1)/usr/libexec/rpcd
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/luci.ecmp_optimizer $(1)/usr/libexec/rpcd/
	$(call InstallLicenses,$(1),luci-app-ecmp-optimizer)
endef

ifdef CONFIG_USE_APK
define Package/ecmp-optimizer/preinst
#!/bin/sh
[ "$$PKG_UPGRADE" = 1 ] || exit 0
$(file <src/packaging/core-stop)
endef
endif

Package/ecmp-optimizer/prerm=$(file <src/packaging/core-stop)
Package/luci-app-ecmp-optimizer/postinst=$(file <src/packaging/luci-reload)
Package/luci-app-ecmp-optimizer/postrm=$(file <src/packaging/luci-reload)

$(eval $(call BuildPackage,ecmp-optimizer))
$(eval $(call BuildPackage,luci-app-ecmp-optimizer))
