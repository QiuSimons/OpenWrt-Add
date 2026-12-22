include $(TOPDIR)/rules.mk

PKG_NAME:=vc100-storage
PKG_VERSION:=1.0.0
PKG_RELEASE:=8
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/vc100-storage
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Wireless
  TITLE:=VC100 flash protection
  DEPENDS:=+vc100
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/vc100-db.c $(PKG_BUILD_DIR)/
	$(CP) ./src/sqlite3.c ./src/sqlite3.h $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra \
		-DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DEFAULT_MEMSTATUS=0 \
		-o $(PKG_BUILD_DIR)/vc100-db $(PKG_BUILD_DIR)/vc100-db.c $(PKG_BUILD_DIR)/sqlite3.c $(TARGET_LDFLAGS)
endef

define Package/vc100-storage/install
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/vc100-db $(1)/usr/libexec/
	$(INSTALL_BIN) ./files/vc100-flash $(1)/usr/libexec/
endef

$(eval $(call BuildPackage,vc100-storage))
