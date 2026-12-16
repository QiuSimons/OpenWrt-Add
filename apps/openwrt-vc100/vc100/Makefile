include $(TOPDIR)/rules.mk

PKG_NAME:=vc100
include $(CURDIR)/version.mk
PKG_VERSION:=$(VC100_VERSION)
PKG_RELEASE:=1
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
PKG_LICENSE:=Proprietary
PKG_FLAGS:=nonshared
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

# Keep local checkout paths out of package metadata.
override __pkg_source_makefile:=$(TOPDIR)/package/$(PKG_NAME)

# Keep the upstream Go executable intact.
RSTRIP:=:

define Package/vc100
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Wireless
  TITLE:=VC100 wireless controller (upstream binary)
  URL:=https://hub.docker.com/r/joaoeraphaela624/vc100
  DEPENDS:=@(aarch64||x86_64) +ca-bundle
  USERID:=vc100:vc100
endef

define Package/vc100/description
  Standalone VC100 controller with embedded Web UI and SQLite storage.
  Uses the digest-pinned upstream static binary; Docker is not needed on the router.
endef

define Package/vc100/conffiles
/etc/config/vc100
endef

define Build/Prepare
	mkdir -p "$(PKG_BUILD_DIR)"
	python3 "$(CURDIR)/image.py" extract --lock "$(CURDIR)/upstream.json" \
		--arch "$(ARCH)" --cache "$(DL_DIR)/vc100" --output "$(PKG_BUILD_DIR)/vc100"
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/vc100/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/share/vc100
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/vc100 $(1)/usr/bin/vc100
	$(CP) ./files/* $(1)/
	$(INSTALL_BIN) ./files/etc/init.d/vc100 $(1)/etc/init.d/vc100
	$(INSTALL_BIN) ./files/etc/uci-defaults/90-vc100 $(1)/etc/uci-defaults/90-vc100
	$(INSTALL_CONF) ./files/etc/config/vc100 $(1)/etc/config/vc100
	$(INSTALL_DATA) ./upstream.json $(1)/usr/share/vc100/upstream.json
endef

$(eval $(call BuildPackage,vc100))
