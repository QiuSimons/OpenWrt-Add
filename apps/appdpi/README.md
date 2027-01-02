# appdpi

`appdpi` 是一个面向 Linux 与 OpenWrt 的应用识别与流量统计引擎。核心采用纯 C 实现，提供命令行工具、OpenWrt 软件包、LuCI 管理面板以及文本格式的规则库和域名库。

- 应用识别：域名、TLS SNI、HTTP Host、URL、User-Agent、Referer、TLS 证书、JA3/JA3S、QUIC、载荷特征、IP/端口、协议特征与自定义规则；可选中置信特征（`[hookers_medium]`，默认关闭），并通过中置信特征多流投票门控（默认开启）降低偶发误判
- 流量统计：按设备、应用、域名、对端聚合，支持历史趋势与流量日志
- 实时状态与历史明细：在线采集通过 `ctl.sock` 按需提供 `appdpi snapshot` 状态快照与 `appdpi facts query` 事实明细；事实集按关系聚合、按应用公平淘汰
- 策略与限速：策略规则、时段、对象组、带宽通道与 tc/HTB 限速
- 控制能力：nftables 阻断、eBPF/tc 分类器、DNS/连接日志外发（syslog、JSON Lines、HTTP 批量投递）；日志字段按已安装的地理库、OUI 与域名库动态裁剪
- 数据面：完整版支持 TCX 只读 eBPF 统计旁路（`appdpi_acct.o`），与 `dae`、`honk`、`FlowCone` 共存，环境不支持时自动回退 `libpcap`；在线抓包采用 `poll` + `eventfd` 事件驱动低功耗采集，空闲时不轮询
- 数据增强：可选 CDN 服务商库、OUI MAC 厂商库（`appdpi-oui`）、地理库（ip2region、纯真库、IPv6 库等），以及约 2.7MB 的双栈精简地理库 `appdpi-geoip-ip2region-lite`（国内省+运营商、海外中文国家名、内网段标注，适合小 ROM 设备）
- 管理界面：LuCI 只读面板，展示流量概况、应用、域名、设备、策略与日志；在线用户支持简洁/详细视图切换（详细视图显示握手时延等列，并可按列排序），流量详情与单设备内页提供筛选框；未安装可选库时自动隐藏对应区域、列与标签；设备支持自定义备注名（UCI `alias` 段，MAC 优先、IP 兜底），流量详情弹窗支持搜索与 CSV 导出，自定义应用支持 JSON 导入导出，后台标签页自动暂停轮询
- 发行变体：完整版（`appdpi` + `luci-app-appdpi`）提供全部控制面与数据面能力；精简监控版（`appdpi-lite` + `luci-app-appdpi-lite`）零内核模块依赖，发布产物提供包含 `libpcap1`、`zlib`、`libgcc1` 的离线依赖压缩包；`luci-i18n-appdpi-zh-cn` 由完整版与精简版共用

## 快速开始

### 本地编译

依赖：C 编译器、`make`、`libpcap` 开发包与 `zlib` 开发包。

```sh
make
./appdpi version
```

产物为当前目录下的 `./appdpi`。

用仓库自带的规则库离线回放一个 pcap：

```sh
./appdpi capture --pcap capture.pcap --rulepack rules/appdpi.rulepack
```

在线抓包：

```sh
./appdpi capture --iface eth0 --rulepack rules/appdpi.rulepack \
    --persist /tmp/appdpi-state --json
```

在线状态下可通过按需快照查看实时统计：

```sh
./appdpi snapshot
./appdpi snapshot --section meta
```

## 精简监控版

除完整版外，仓库还提供精简监控版：

- `appdpi-lite`：保留应用识别、统计、历史趋势与日志外发，不包含策略、通道、限速与阻断控制面，也不加载 eBPF 分类器与统计旁路，零内核模块依赖。
- `luci-app-appdpi-lite`：精简面板，与 `luci-app-appdpi` 互斥。
- Release 产物同时提供 `appdpi-lite-<version>-<arch>-<fmt>.zip` 离线依赖压缩包，内含同架构同 SDK 的 `appdpi-lite`、`libpcap1`、`zlib` 与 `libgcc1`，解压后即可离线安装。
- `luci-i18n-appdpi-zh-cn` 由 `luci-app-appdpi` 与 `luci-app-appdpi-lite` 共用。

## OpenWrt 安装

本节分为三个部分，详细步骤见对应的 `docs/` 文档。

### 1. 在 GitHub Action 里手动编译

通过 GitHub Actions 手动触发工作流，选择目标平台、SDK 版本以及是否发布 Release，构建引擎、LuCI 面板、规则库和可选数据包。详见 [docs/openwrt-action.md](docs/openwrt-action.md)。

### 2. 软件包与依赖

列出核心软件包、硬依赖与可选增强包，并说明依赖安装、批量或逐个安装、安装后验证以及 OpenWrt 24.10 与 25.12 的差异。详见 [docs/openwrt-packages.md](docs/openwrt-packages.md)。

也可以把项目的 GitHub Release 配置成 opkg / apk 签名软件源，让设备直接发现和下载更新；配置方法见 [docs/feed.md](docs/feed.md)。

### 3. 编译进 OpenWrt 固件

介绍如何将本仓库作为本地软件包接入 OpenWrt 源码树、生成 LuCI 应用清单、在 menuconfig 中选为内置软件包并编译固件。详见 [docs/openwrt-firmware.md](docs/openwrt-firmware.md)。

注意：编译固件时需要保留本仓库的完整目录结构，使 `openwrt/`、`rules/`、`scripts/`、`tools/` 等目录保持同级；不要只复制 `openwrt/` 子目录，因为规则库、域名库和辅助脚本会通过相对路径查找仓库根目录。

## 界面截图

LuCI 管理面板的界面截图见 [screenshots/](screenshots/)。

## 数据外发至 applog

`appdpi` 可以将设备、应用、域名、对端、连接与 DNS 等日志通过 HTTP 批量投递发送到自托管日志平台 [applog](https://github.com/appdpi/applog)。applog 的部署、入库令牌获取、appdpi LuCI 设置、spool 队列与验证方式见 [docs/applog.md](docs/applog.md)。

## 仓库结构

```text
src/            引擎源代码（纯 C）
openwrt/        OpenWrt 软件包与 LuCI 面板
rules/          随仓库提供的规则库与域名库文本数据
scripts/        构建、CI 数据准备与运行期数据更新脚本
tools/          构建辅助脚本（应用清单导出、CDN/OUI 数据生成与规则裁剪）
docs/            面向用户与开发者的文档
screenshots/    LuCI 面板界面截图
.github/        GitHub Actions 工作流
```

## 文档

- [文档索引](docs/README.md)
- [项目概览](docs/overview.md)
- [安装与打包](docs/install.md)
- [在 GitHub Action 里手动编译](docs/openwrt-action.md)
- [软件包与依赖](docs/openwrt-packages.md)
- [GitHub Release 签名软件源](docs/feed.md)
- [编译进 OpenWrt 固件](docs/openwrt-firmware.md)
- [配置说明](docs/configuration.md)
- [使用指南](docs/usage.md)
- [规则库与域名库格式](docs/rulepack.md)
- [架构说明](docs/architecture.md)
- [开发说明](docs/development.md)
- [数据外发至 applog](docs/applog.md)

## 许可

本仓库代码与文档采用 [MIT](LICENSE)。

### 规则数据许可

- `rules/appdpi.rulepack`：由互联网公开信息收集、提取、汇总而来，其许可协议保留原协议。
- `rules/appdpi.urlpack`：由 [v2fly/domain-list-community](https://github.com/v2fly/domain-list-community) 的公开信息汇总而来，其协议为 MIT。
