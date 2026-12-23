include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-vc100
PKG_VERSION:=0.1.0
PKG_RELEASE:=18
PKG_LICENSE:=MIT
PKG_PO_VERSION:=$(PKG_VERSION).$(PKG_RELEASE)

LUCI_TITLE:=LuCI support for VC100
LUCI_PKGARCH:=all
LUCI_DEPENDS:=@(aarch64||x86_64) +vc100 +vc100-storage +luci-base +rpcd +jsonfilter +jshn

# Keep source paths out of application and translation package metadata.
override __pkg_source_makefile:=$(TOPDIR)/package/$(PKG_NAME)

define PrepareRPC
	chmod 0755 $(PKG_BUILD_DIR)/root/usr/libexec/rpcd/vc100
endef
Hooks/Prepare/Post += PrepareRPC

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - required by the OpenWrt package scanner
