# SPDX-License-Identifier: GPL-2.0-only
#
# appdpi 规则库（约 1.3MB 文本）。单独成包，不再打进引擎包里：
#
#   - 版本节奏不同。引擎改动是 1.0.0-rN，规则库跟着上游 规则库 走
#     （20261118.180910 这种）。塞在一个包里，每换一次规则库都要把引擎
#     重发一遍，升级日志里也看不出到底升的是哪一半。
#   - 装法不同。规则库可以独立升级/回滚（包管理器一条命令），而引擎要重启
#     才生效——两者本来就该分开操作。
#   - 引擎启动时读不到规则库会直接退出（src/main.c 的 rules_load_rulepack
#     失败分支），所以引擎包用 DEPENDS 依赖本包，保证装上引擎就有一份可用的
#     规则库。反过来本包不依赖引擎：它只是数据，单独装、单独删都成立。
#
# 版本号取自规则库自己的 [meta] source_version，不跟引擎的 1.0.0-rN 走：
# 规则库与引擎的版本没有对应关系，硬凑成一套只会误导人。

# 规则库路径：默认取仓库里的 rules/appdpi.rulepack。
# 这个 Makefile 在 SDK 里通过 package/appdpi 符号链接被读到，所以用 realpath
# 把链接解开再回到仓库根——直接拼 ../rules 会因为符号链接多绕一层。
# 打包脚本另有 RULEPACK_PREBUILT 可以显式指定（CI 里用，省掉路径推导）。
#
# 必须在 include rules.mk **之前**取本文件路径：rules.mk 会把 include/*.mk
# 追加进 MAKEFILE_LIST，之后 lastword 拿到的是 verbose.mk，realpath 出来是
# 空串，报「取不到规则库版本」（踩过）。firstword 是自己，相对/绝对都能用。
RULEPACK_MK:=$(realpath $(firstword $(MAKEFILE_LIST)))
RULEPACK_FILE:=$(if $(RULEPACK_PREBUILT),$(RULEPACK_PREBUILT),$(realpath $(dir $(RULEPACK_MK))../../rules/appdpi.rulepack))

# [meta] 段是 TSV：第一列是键。只取第一处 source_version。
RULEPACK_VERSION:=$(shell awk -F'\t' '$$1 == "source_version" { print $$2; exit }' "$(RULEPACK_FILE)" 2>/dev/null)

# 规则库的版本号直接取上游 source_version（20261118.180910 这种）。它与 CDN 库、
# 地理库同属「数据包」，都按「数据日期 + 序号」递增，只是写法不同：上游给的是
# 紧凑戳（YYYYMMDD.HHMMSS），CDN 与地理库是日历日期加点（YYYY.MM.DD-rN）。
#
# 为什么不去点、跟那两个包写成一样：换了写法之后，已经在跑的设备上装的是
# 20261118.180910-r1，新写法 2026.11.18-r180910 在 opkg 眼里**更小**（首段
# 2026 < 20261118），手工 opkg install 会被当降级拒绝（真机上用
# opkg compare-versions 验过）。升级路径被静默挡掉，正是这条规则要避免的事。
# 体积在解析期就算好：Build/Prepare 里的 $(...) 会被 OpenWrt 的 eval 多展开
# 一层，写成 `$$(wc -c <文件)` 到 shell 手上时已经被展开成空串（踩过，报的是
# 「只有 字节」）。
RULEPACK_SIZE:=$(shell stat -c %s "$(RULEPACK_FILE)" 2>/dev/null || echo 0)

ifeq ($(RULEPACK_VERSION),)
$(error 取不到规则库版本：$(RULEPACK_FILE) 不存在，或它的 [meta] 段没有 source_version)
endif

include $(TOPDIR)/rules.mk

PKG_NAME:=appdpi-rulepack
PKG_VERSION:=$(RULEPACK_VERSION)
PKG_RELEASE:=1
PKG_LICENSE:=Free
PKG_MAINTAINER:=appdpi

include $(INCLUDE_DIR)/package.mk

define Package/$(PKG_NAME)
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Traffic Control
  TITLE:=appdpi 规则库（内置规则包）
  URL:=https://github.com/appdpi/appdpi
  # 不依赖 appdpi：本包只是数据，引擎反过来依赖它，写双向依赖就成环了
  PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
由 规则库转换而来的规则包。
 版本号 = 上游 source_version（数据日期 + 当天时刻），换一次规则库就换一次版本。
 装到 /etc/appdpi/appdpi.rulepack，引擎启动时加载；升级与回滚走包管理器。
 缺失时引擎会直接退出（引擎包已把它列为依赖）。
 版本号取自规则包自身的 source_version，与引擎版本无关。
endef

# 打包时去掉「无静态判据且无任何段引用」的应用。
#
# 仓库里的 rules/appdpi.rulepack 保留全部应用：它是规则库的完整快照，换一版
# 规则库时能看出哪些应用是新增的、哪些消失了。但装到设备上的那份不该带孤儿
# ——它们在面板上只能显示「无静态特征」，对用户是噪音（协议栈伪应用 ARP/OSPF/
# GRE 由内核直接赋值，长尾应用引擎自身也没有覆盖）。
#
# 有引用的必须保留：删掉会让那些记录变成孤儿规则（app_id 不在 [apps] 里），
# 引擎加载时会报错或静默丢弃。这类应用在面板上仍然显示「无静态特征」——它
# 确实没有静态判据，只是被别的段引用着。
#
# 用 SDK 自带的 python3（CI 容器里是 /opt/venv/bin/python3，3.9）。脚本只用
# 3.9 就有的语法，不用 match、不用 X | Y 类型标注。
RULEPACK_STRIP:=$(realpath $(dir $(RULEPACK_MK))../../tools/strip_orphan_apps.py)

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(RULEPACK_FILE) $(PKG_BUILD_DIR)/appdpi.rulepack
	# 过滤在拷贝之后、校验之前：校验要看的是最终装进包里的那份
	python3 $(RULEPACK_STRIP) --in $(PKG_BUILD_DIR)/appdpi.rulepack \
		--out $(PKG_BUILD_DIR)/appdpi.rulepack.stripped
	mv $(PKG_BUILD_DIR)/appdpi.rulepack.stripped $(PKG_BUILD_DIR)/appdpi.rulepack
	# 编译期就把坏文件挡下来：这是文本数据，损坏不会在构建时报错，只会让
	# 设备上的引擎起不来（procd 反复重启，日志里一句「规则包加载失败」）。
	# 魔数接受 v1/v3：引擎加载器认这两种，规则包当前是 v3。
	# v2 独立文件已下线，不再接受。
	head -n 1 $(PKG_BUILD_DIR)/appdpi.rulepack > $(PKG_BUILD_DIR)/.magic
	grep -qx '#!appdpi-rulepack v1' $(PKG_BUILD_DIR)/.magic || \
	grep -qx '#!appdpi-rulepack v3' $(PKG_BUILD_DIR)/.magic || \
		{ echo "appdpi-rulepack: $(RULEPACK_FILE) 缺少 #!appdpi-rulepack v1/v3 魔数行" >&2; exit 1; }
	grep -qx '\[rules\]' $(PKG_BUILD_DIR)/appdpi.rulepack || \
		{ echo "appdpi-rulepack: $(RULEPACK_FILE) 没有 [rules] 段" >&2; exit 1; }
	# 空文件/被截断的包体积会明显偏小，直接判死；1MB 是实测值的一半余量
	[ "$(RULEPACK_SIZE)" -gt 524288 ] || \
		{ echo "appdpi-rulepack: $(RULEPACK_FILE) 只有 $(RULEPACK_SIZE) 字节，像是截断了" >&2; exit 1; }
endef

define Build/Compile
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/etc/appdpi
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/appdpi.rulepack $(1)/etc/appdpi/appdpi.rulepack
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
