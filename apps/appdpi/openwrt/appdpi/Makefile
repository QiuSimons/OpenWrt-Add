# appdpi 的 OpenWrt 包定义
#
# 用法（在 OpenWrt 源码树里）：
#   ln -s /path/to/appdpi/openwrt package/appdpi
#   make menuconfig   # Network -> Traffic Control -> appdpi
#   make package/appdpi/appdpi/compile V=s
#   make package/appdpi/appdpi-rulepack/compile V=s
#
# 或作为独立 feed 使用，见 docs/install.md。

include $(TOPDIR)/rules.mk

PKG_NAME:=appdpi
# 版本号三档（P13.4.3）：引擎与面板跟提交走——版本是提交日期、release 是提交
# 计数，于是"同一天两次构建"也能比较大小（1 个提交 = 1 个 release）。
# 没有 git（SDK 容器里只挂了工作区）时退化成构建当天日期 + r1，仍然可比较。
# 数据包（rulepack / cdn / geoip）不跟提交走：它们的版本是数据自己的日期。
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

# 源码即本仓库根目录，包定义在 openwrt/ 下
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/appdpi/appdpi.git
PKG_SOURCE_VERSION:=HEAD
PKG_MIRROR_HASH:=skip

# 本地调试时直接指定工作区，跳过 git 拉取：
#   make package/appdpi/compile APPDFI_SRC_DIR=/path/to/appdpi
# 不指定时按上面的 git 源拉取，保证 CI 与发布构建走同一条路径。
ifneq ($(APPDFI_SRC_DIR),)
  PKG_SOURCE_PROTO:=
  PKG_SOURCE_URL:=
  PKG_SOURCE_VERSION:=
endif

include $(INCLUDE_DIR)/package.mk

# 元数据里的 Source 字段取 SOURCE，OpenWrt 在 package-defaults.mk 里按包的
# **构建目录**赋值。本仓库把 openwrt/ 符号链接进源码树，构建目录因此是
# /home/<用户>/…/openwrt 这种绝对路径——装到设备上既没法看也没法查。
# 这个值在 BuildPackage 的 eval 里会被重新赋值，写在这里盖不住，所以由构建
# 脚本从命令行传（command-line 变量优先级最高）：SOURCE=package/appdpi。
# 见 scripts/build-plugin.sh 与 scripts/sdk-build.sh（P13.4.4）。

ifneq ($(APPDFI_SRC_DIR),)
  define Build/Prepare
	rm -rf $(PKG_BUILD_DIR)
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) $(APPDFI_SRC_DIR)/src $(PKG_BUILD_DIR)/
	$(CP) $(APPDFI_SRC_DIR)/Makefile $(PKG_BUILD_DIR)/
	$(CP) $(APPDFI_SRC_DIR)/rules $(PKG_BUILD_DIR)/
	$(CP) $(APPDFI_SRC_DIR)/scripts $(PKG_BUILD_DIR)/
	# 工作区里可能留着宿主机编译的 .o（glibc 编的），拷进来会让 make 认为
	# 不需要重编，直接拿它们去链接目标平台的 libc，符号对不上。
	# 唯一的例外是 TC 分类器与统计旁路的字节码：它们本来就是预编译入库的
	# 产物，与宿主机 libc 无关（BPF 指令集与 CPU 架构无关），删了设备上就
	# 没有可加载的程序，eBPF 打标/旁路统计会静默退回 nft/pcap
	-find $(PKG_BUILD_DIR) -name '*.o' -not -path '*/bpf/appdpi_tc.o' \
		-not -path '*/bpf/appdpi_acct.o' -delete
	-find $(PKG_BUILD_DIR) -name '*.d' -delete
	-rm -f $(PKG_BUILD_DIR)/$(PKG_NAME)
  endef
endif

define Package/appdpi
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Traffic Control
  TITLE:=设备级应用识别与流量统计
  URL:=https://github.com/appdpi/appdpi
  # libgcc1 必须显式声明：二进制链了 libgcc_s.so.1，构建系统不会替我们
  # 把它写进依赖。缺了它程序在目标机上直接起不来，而不是功能降级。
  # ca-bundle 给地理库下载用（脚本走 https）。下载器按 curl → wget →
  # uclient-fetch 的顺序挑，uclient-fetch 是 OpenWrt 自带的最小实现，
  # 显式依赖它，免得干净系统上三个都没有。
  # kmod-sched-bpf 提供 cls_bpf.ko（与 act_bpf.ko），是 tc 上挂 eBPF 分类器
  # 的唯一内核前提：打标要在 egress 上按五元组给 skb 写 mark，而 nft 的
  # prerouting 在 flowtable 硬件/软件卸载之后就被绕过了（见
  # docs/architecture.md §2），只有 tc egress 还在包里。
  # sch_ingress（clsact 用的 qdisc）、sch_htb 与 cls_fw（限速按 mark 分流）
  # 都在 kmod-sched-core 里。tc-full 已经依赖它，这里仍显式声明：限速与
  # clsact 是主功能，不能靠另一个包的传递依赖保证——tc-full 换变体或改依赖
  # 时，缺了它表现为「tc 命令在、qdisc 建不出来」，面板只报一句建树失败。
  # 叶子队列 fq_codel 不需要额外 kmod：OpenWrt 内核把它编成内置（=y），
  # 设备上既没有 sch_fq_codel.ko 也不出现在 lsmod，但 `tc qdisc add ...
  # fq_codel` 直接成功（实测 rc=0）。所以不要为它加 kmod-sched-fq_codel。
  # 内核把 CONFIG_NET_CLS_BPF 编成内置（=y）时这个 kmod 包是空的，装它无害；
  # 若是自制固件根本不生成该包，安装会失败——此时引擎探测不到 cls_bpf 会自动
  # 降级到 nft 打标，面板会显示「eBPF 打标：未加载（原因）」，不会静默失效。
  # appdpi-rulepack 是硬依赖：引擎启动时读不到规则库会直接退出
  # （src/main.c 的 rules_load_rulepack 失败分支），不是功能降级。
  # 地理库与 CDN 服务商库都是可选增强，引擎不依赖它们：没有地理库就不标位置，
  # 没有 CDN 库就不标 CDN（init 还会在没有地理库时干脆不传 --cdn）。
  # 因此这里只声明硬依赖 rulepack。两个数据包仍各自由自己的包独占文件——
  # 主包不装 cdn.txt / geoip/*.xdb，装了会与它们撞文件，opkg/apk 直接拒装。
  # 从文件安装时想要的软包要和主包一起给，见 docs/install.md §3。
  # nftables 与 conntrack 都**不**写进 DEPENDS：
  #   nftables —— 阻断与限速的下发靠 `nft -f -`，但 OpenWrt 上它由 fw4 带进来，
  #     而 nftables 有 nojson/json 两个变体（CONFLICTS 互斥）。硬依赖其中一个
  #     会让用另一个变体的系统装不上，代价大于收益。缺 nft 时引擎降级并在
  #     面板报「nftables 规则链建立失败」，不是静默失效。
  #   conntrack —— 只服务「删除会话」这一个运维动作，代码里 have_conntrack()
  #     先探一次，缺了直接提示 `opkg install conntrack` 并退出，不影响识别、
  #     阻断与限速。属于推荐包，见 docs/install.md §1。
  #   kmod-ifb —— 只有 `channel script --in-dev` 那条入向整口限速的路要它
  #     （channel.c 里 `modprobe ifb` + `ip link add ... type ifb`）。init 脚本
  #     不传 --in-dev，默认路径不走；而且 docs/architecture.md §1
  #     已经否掉 ingress+IFB（会让该方向 offload 永久失效），按流的下行限速
  #     走 LAN 口出向。为一个默认不走、且已被设计否决的路径给所有用户装 kmod
  #     不划算，所以只列为推荐包。
  DEPENDS:=+libpcap +zlib +libgcc1 +tc-full +kmod-sched-core +kmod-sched-bpf \
           +ca-bundle +uclient-fetch +appdpi-rulepack
  # 互斥声明只写在 appdpi-lite 一侧：OpenWrt 会把它翻成 Kconfig 的
  # depends on，两侧都写会生成递归依赖，defconfig 直接报错。
endef

define Package/appdpi/description
设备级应用识别与流量统计引擎。
 复用内置 规则库识别应用；按源 IP 统计应用与域名分布，
 支持单设备限速，可选按对端 IP 标注地理位置（数据来自 ip2region）。
endef

# state 目录里的文件由使用者维护（策略、通道、时段），升级时不能被覆盖。
# 它们不是 conffiles——conffiles 是随包发布的配置，而这里是运行时数据，
# 只能保证"升级不删"，内容完全由使用者决定
define Package/appdpi/conffiles
/etc/config/appdpi
endef

# 装完即用：启用开机自启并（重新）启动采集进程。
# 升级时 apk/opkg 只换文件，正在跑的进程还握着旧的可执行映射——面板正常、
# 数据也在动，只有 status.json 的 build 字段露馅。所以这里用 restart 兜住
# 升级路径（procd 的 restart 在进程没跑时等价于 start）。
# 任何一步失败都 exit 0：安装期不能因为环境问题把包卡成半装状态。
define Package/appdpi/postinst
#!/bin/sh
# 配置是 conffile，升级不会自动覆盖。旧版默认把规则库/域名库放在别的
# 文件名下，重命名后配置里的路径可能已不存在，新引擎会报"规则库不存在"
# 并停在未启动状态——真机升级时实际踩到过。这里只在这一种情况下，到原
# 目录里找同扩展名的文件并把配置指过去；用户自定义且仍然有效的路径不动。
if command -v uci >/dev/null 2>&1; then
	for key in rulepack urlpack; do
		old=$$(uci -q get appdpi.main.$$key 2>/dev/null) || old=""
		[ -n "$$old" ] || continue
		[ -f "$$old" ] && continue
		dir=$${old%/*}
		suffix=$${old##*.}
		new=""
		for f in "$$dir"/*."$$suffix"; do
			[ -f "$$f" ] && new="$$f" && break
		done
		[ -n "$$new" ] && uci set "appdpi.main.$$key=$$new"
	done
	if [ -n "$$(uci changes appdpi 2>/dev/null)" ]; then
		uci commit appdpi >/dev/null 2>&1 || true
	fi
fi
# 地理库改为随软件包升级：清掉旧版本留下的每日自动更新任务与脚本，
# 免得升级后还在后台下载、覆盖软件包提供的库文件。
rm -f /usr/lib/appdpi/geoip-cron.sh /usr/lib/appdpi/geoip-auto.sh
if [ -f /etc/crontabs/root ] && grep -q '# appdpi-geoip' /etc/crontabs/root; then
	grep -v '# appdpi-geoip' /etc/crontabs/root > /etc/crontabs/root.tmp 2>/dev/null
	mv /etc/crontabs/root.tmp /etc/crontabs/root
	chmod 600 /etc/crontabs/root
	/etc/init.d/cron reload >/dev/null 2>&1 || /etc/init.d/cron restart >/dev/null 2>&1
fi
[ -x /etc/init.d/appdpi ] || exit 0
/etc/init.d/appdpi enable >/dev/null 2>&1
/etc/init.d/appdpi restart >/dev/null 2>&1 || /etc/init.d/appdpi start >/dev/null 2>&1
exit 0
endef

# 仓库根目录的 Makefile 已经用 CC/CFLAGS/LDLIBS 变量，直接传交叉编译工具链即可。
# 显式清掉 Makefile 里的 -g，OpenWrt 的固件体积不允许调试符号。
# 构建标识要从 SDK 外面算：PKG_BUILD_DIR 是拷贝出来的目录，不在 git 仓库里，
# 主 Makefile 在那儿 `git rev-parse` 只会得到 unknown。所以在 openwrt/ 这里
# 算好，通过编译参数传进去。
#
# 环境变量优先：CI 从外面注入 APPDFI_BUILD（docker run -e），容器里没有 .git，
# 自己算只能得到 unknown——产物就永远对不上提交（P13.4.1）。
APPDPI_BUILD?=$(shell git -C $(CURDIR)/../.. rev-parse --short=7 HEAD 2>/dev/null || echo unknown)
# CI 注入用 APPDFI_BUILD（历史拼写），内部统一用 APPDPI_BUILD
ifneq ($(APPDFI_BUILD),)
APPDPI_BUILD:=$(APPDFI_BUILD)
endif
ifeq ($(strip $(APPDPI_BUILD)),)
APPDPI_BUILD:=unknown
endif
# 不追加 -dirty：本地开发时工作区几乎总是有未提交改动，标出来的 -dirty 反而
# 成了常态，看不出任何信息；而它想回答的问题（"设备上跑的是不是仓库里那个
# 提交"）由 scripts/deploy.sh 直接比对 hash 回答，不需要二进制自己带标记。

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) \
		$(TARGET_CONFIGURE_OPTS) \
		CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) $(TARGET_CPPFLAGS) -O2" \
		APPDPI_BUILD="$(APPDPI_BUILD)" \
		LDLIBS="-lpcap -lz"
	$(MAKE) -C $(PKG_BUILD_DIR) \
		$(TARGET_CONFIGURE_OPTS) \
		CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) $(TARGET_CPPFLAGS) -O2" \
		APPDPI_BUILD="$(APPDPI_BUILD)" \
		LDLIBS="-lpcap -lz" \
		LITE=1 TARGET_BIN=appdpi-lite OBJ_SUFFIX=.lite
endef

define Package/appdpi/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/appdpi $(1)/usr/bin/appdpi
	$(INSTALL_DIR) $(1)/etc/appdpi
	# 规则库不在这个包里：它跟着上游 规则库 走自己的版本号，由
	# openwrt/appdpi-rulepack/ 单独打包，主包只声明依赖（见 DEPENDS 的注释）。
	# CDN 服务商库同理，由 appdpi-cdn 包提供——主包再装一份会与它撞文件，
	# 面板上的「更新」就没法用包管理器装了。
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/appdpi.init $(1)/etc/init.d/appdpi
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/appdpi.config $(1)/etc/config/appdpi
	$(INSTALL_DIR) $(1)/usr/lib/appdpi
	# eBPF 分类器与统计旁路字节码。引擎按固定路径加载（src/bpf_load.h 的
	# APPDFI_BPF_OBJ），换路径要两处一起改。旁路程序只装完整版，精简版不装
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/src/bpf/appdpi_tc.o $(1)/usr/lib/appdpi/appdpi_tc.o
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/src/bpf/appdpi_acct.o $(1)/usr/lib/appdpi/appdpi_acct.o
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/scripts/update-geoip.sh $(1)/usr/lib/appdpi/update-geoip.sh
	# 数据文件（地理库、CDN、规则包）都随软件包升级，页面不再提供下载；
	# 这里只装清单/迁移脚本。下载与安装的公共部分在 pkg-install.sh，
	# update-geoip.sh 用 . 引它，所以它不是可执行脚本，装成 0644。
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/scripts/pkg-install.sh $(1)/usr/lib/appdpi/pkg-install.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/scripts/data-update.sh $(1)/usr/lib/appdpi/data-update.sh
	$(INSTALL_DIR) $(1)/etc/appdpi/geoip
	# 策略、通道、调度时段、阻断日志、历史流量都落在这个目录下。
	# 放在 /etc 才是持久的（/var 是 tmpfs），并在 conffiles 之外——
	# 它装的是运行时数据，升级不能覆盖
	$(INSTALL_DIR) $(1)/etc/appdpi/state
endef

define Package/appdpi-lite
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Traffic Control
  TITLE:=设备级应用识别与流量统计（精简监控版，无内核模块依赖）
  URL:=https://github.com/appdpi/appdpi
  # 与完整版不同，精简版只保留识别、统计与日志能力，不依赖 tc / nft /
  # 内核模块；规则库仍是启动硬依赖，缺了引擎会直接退出。
  DEPENDS:=+libpcap +zlib +libgcc1 +appdpi-rulepack
  CONFLICTS:=appdpi
endef

define Package/appdpi-lite/description
设备级应用识别与流量统计精简监控版，只做应用识别、统计与日志外发，
不包含限速与阻断功能，也不依赖任何内核模块。
endef

define Package/appdpi-lite/conffiles
/etc/config/appdpi
endef

define Package/appdpi-lite/postinst
#!/bin/sh
# 配置是 conffile，升级不会自动覆盖。旧版默认把规则库/域名库放在别的
# 文件名下，重命名后配置里的路径可能已不存在，新引擎会报"规则库不存在"
# 并停在未启动状态——真机升级时实际踩到过。这里只在这一种情况下，到原
# 目录里找同扩展名的文件并把配置指过去；用户自定义且仍然有效的路径不动。
if command -v uci >/dev/null 2>&1; then
	for key in rulepack urlpack; do
		old=$$(uci -q get appdpi.main.$$key 2>/dev/null) || old=""
		[ -n "$$old" ] || continue
		[ -f "$$old" ] && continue
		dir=$${old%/*}
		suffix=$${old##*.}
		new=""
		for f in "$$dir"/*."$$suffix"; do
			[ -f "$$f" ] && new="$$f" && break
		done
		[ -n "$$new" ] && uci set "appdpi.main.$$key=$$new"
	done
	if [ -n "$$(uci changes appdpi 2>/dev/null)" ]; then
		uci commit appdpi >/dev/null 2>&1 || true
	fi
fi
# 地理库改为随软件包升级：清掉旧版本留下的每日自动更新任务与脚本，
# 免得升级后还在后台下载、覆盖软件包提供的库文件。
rm -f /usr/lib/appdpi/geoip-cron.sh /usr/lib/appdpi/geoip-auto.sh
if [ -f /etc/crontabs/root ] && grep -q '# appdpi-geoip' /etc/crontabs/root; then
	grep -v '# appdpi-geoip' /etc/crontabs/root > /etc/crontabs/root.tmp 2>/dev/null
	mv /etc/crontabs/root.tmp /etc/crontabs/root
	chmod 600 /etc/crontabs/root
	/etc/init.d/cron reload >/dev/null 2>&1 || /etc/init.d/cron restart >/dev/null 2>&1
fi
[ -x /etc/init.d/appdpi ] || exit 0
/etc/init.d/appdpi enable >/dev/null 2>&1
/etc/init.d/appdpi restart >/dev/null 2>&1 || /etc/init.d/appdpi start >/dev/null 2>&1
exit 0
endef

define Package/appdpi-lite/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/appdpi-lite $(1)/usr/bin/appdpi
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/appdpi.init $(1)/etc/init.d/appdpi
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/appdpi.config $(1)/etc/config/appdpi
	$(INSTALL_DIR) $(1)/etc/appdpi/geoip
	$(INSTALL_DIR) $(1)/etc/appdpi/state
	# 精简版不含 tc/eBPF，不装 appdpi_tc.o/appdpi_acct.o，但 LuCI「设置 - IP 地理库」
	# 依赖这几个辅助脚本读取清单与安装数据包。
	$(INSTALL_DIR) $(1)/usr/lib/appdpi
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/scripts/update-geoip.sh $(1)/usr/lib/appdpi/update-geoip.sh
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/scripts/pkg-install.sh $(1)/usr/lib/appdpi/pkg-install.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/scripts/data-update.sh $(1)/usr/lib/appdpi/data-update.sh
endef

$(eval $(call BuildPackage,appdpi))
$(eval $(call BuildPackage,appdpi-lite))
