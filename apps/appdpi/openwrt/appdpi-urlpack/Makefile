# SPDX-License-Identifier: GPL-2.0-only
#
# appdpi 域名库（约 850KB 文本）。可选数据包，单独成包：
#
#   - 它是可选数据。主包不依赖本包：文件不存在时引擎、面板都不出现任何域名库
#     相关内容（docs/architecture.md §5），装了才多一层「按主域名归属」。
#     这和规则库正好相反——规则库缺失引擎起不来，所以那边是引擎 DEPENDS 它。
#   - 版本节奏不同。内容跟着 v2fly 数据快照日期走（20261129），与引擎的
#     1.0.0-rN、规则库的上游 source_version 都不是一回事。
#   - 升级与回滚走包管理器一条命令，不需要动引擎。
#
# 版本号取自 urlpack 自己的 [meta] version（8 位日期），输出成 2026.11.17-r1：
# 数据包统一按「日期三段 + 序号」比较（openwrt/data-version.mk），8 位紧凑写法
# 在 opkg/apk 眼里没有可比性。

# 域名库路径：默认取仓库里的 rules/appdpi.urlpack。
# 这个 Makefile 在 SDK 里通过 package/appdpi 符号链接被读到，所以用 realpath
# 把链接解开再回到仓库根——直接拼 ../rules 会因为符号链接多绕一层。
# 打包脚本另有 URLPACK_PREBUILT 可以显式指定（CI 里用，省掉路径推导）。
#
# 必须在 include rules.mk **之前**取本文件路径：rules.mk 会把 include/*.mk
# 追加进 MAKEFILE_LIST，之后 lastword 拿到的是 verbose.mk，realpath 出来是
# 空串（规则库那个 Makefile 踩过）。firstword 是自己，相对/绝对都能用。
URLPACK_MK:=$(realpath $(firstword $(MAKEFILE_LIST)))
URLPACK_FILE:=$(if $(URLPACK_PREBUILT),$(URLPACK_PREBUILT),$(realpath $(dir $(URLPACK_MK))../../rules/appdpi.urlpack))

# [meta] 段是 TSV：第一列是键。只取第一处 version。
URLPACK_VERSION:=$(shell awk -F'\t' '$$1 == "version" { print $$2; exit }' "$(URLPACK_FILE)" 2>/dev/null)
# 20261117 -> 2026.11.17；不是 8 位日期就当场报错，不猜。
URLPACK_PKG_VERSION:=$(shell printf '%s' '$(URLPACK_VERSION)' | sed -E 's/^([0-9]{4})([0-9]{2})([0-9]{2})$$/\1.\2.\3/')

# 体积在解析期就算好：Build/Prepare 里的 $(...) 会被 OpenWrt 的 eval 多展开
# 一层，写成 `$$(wc -c <文件)` 到 shell 手上时已经被展开成空串（规则库那个
# Makefile 踩过，报的是「只有 字节」）。
URLPACK_SIZE:=$(shell stat -c %s "$(URLPACK_FILE)" 2>/dev/null || echo 0)

ifeq ($(URLPACK_VERSION),)
$(error 取不到域名库版本：$(URLPACK_FILE) 不存在，或它的 [meta] 段没有 version)
endif

ifeq ($(shell printf '%s' '$(URLPACK_PKG_VERSION)' | grep -Eq '^[0-9]{4}\.[0-9]{2}\.[0-9]{2}$$' && echo ok),)
$(error 域名库版本不是 8 位日期（YYYYMMDD），当前：$(URLPACK_VERSION))
endif

include $(TOPDIR)/rules.mk

PKG_NAME:=appdpi-urlpack
PKG_VERSION:=$(URLPACK_PKG_VERSION)
# 内容变了但库日期没变时必须升序号：apk 按 (包名, 版本) 判重，同版本直接跳过，
# 装了等于没装。数据源从「+ v2fly」改为「只用 v2fly」后升到 r3。
PKG_RELEASE:=4
PKG_LICENSE:=Free
PKG_MAINTAINER:=appdpi

include $(INCLUDE_DIR)/package.mk

define Package/$(PKG_NAME)
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Traffic Control
  TITLE:=appdpi 域名库（可选数据包）
  URL:=https://github.com/appdpi/appdpi
  # 不依赖 appdpi：本包只是数据，引擎有没有它都能跑；装了才启用域名归属
  PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
appdpi 的可选域名库数据包（v2fly 站点集合转换产物）。
 装到 /etc/appdpi/appdpi.urlpack，特征是「主域名 -> 域名库条目」。
 规则库判不出应用时，引擎按主域名再补一层归属；面板的「规则库 -> 域名库」
 页签也读这份文件。
 不装或文件缺失时，引擎、面板都不出现任何域名库相关内容，其余功能不受影响。
 版本号取自域名库自身的 [meta] version（库日期），与引擎、规则库版本无关。
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(URLPACK_FILE) $(PKG_BUILD_DIR)/appdpi.urlpack
	# 编译期就把坏文件挡下来：这是文本数据，损坏不会在构建时报错，只会让
	# 设备上的面板空着（引擎把 url_lib 记成 bad，其它功能照常，日志里没有
	# 任何提示）。魔数与段名对不上就直接失败。
	head -n 1 $(PKG_BUILD_DIR)/appdpi.urlpack > $(PKG_BUILD_DIR)/.magic
	grep -qx '#!appdpi-urlpack v1' $(PKG_BUILD_DIR)/.magic || \
		{ echo "appdpi-urlpack: $(URLPACK_FILE) 缺少 #!appdpi-urlpack v1 魔数行" >&2; exit 1; }
	grep -qx '\[urls\]' $(PKG_BUILD_DIR)/appdpi.urlpack || \
		{ echo "appdpi-urlpack: $(URLPACK_FILE) 没有 [urls] 段" >&2; exit 1; }
	# 空文件/被截断的库体积会明显偏小，直接判死；128KB 是实测值（现约 850KB）
	# 的一半余量
	[ "$(URLPACK_SIZE)" -gt 131072 ] || \
		{ echo "appdpi-urlpack: $(URLPACK_FILE) 只有 $(URLPACK_SIZE) 字节，像是截断了" >&2; exit 1; }
endef

define Build/Compile
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/etc/appdpi
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/appdpi.urlpack $(1)/etc/appdpi/appdpi.urlpack
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
