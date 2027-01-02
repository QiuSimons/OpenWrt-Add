# 项目概览

`appdpi` 是一个设备级应用识别与流量统计引擎，主要面向 OpenWrt 路由器与 Linux 主机。它由纯 C 引擎、OpenWrt 软件包、LuCI 面板以及文本规则数据组成，提供完整版（`appdpi` + `luci-app-appdpi`）与精简监控版（`appdpi-lite` + `luci-app-appdpi-lite`）两种发行变体。精简版零内核模块依赖，并在 Release 中提供包含 `libpcap1`、`zlib`、`libgcc1` 的离线依赖压缩包；中文语言包 `luci-i18n-appdpi-zh-cn` 由两个变体共用。

## 能做什么

- **应用识别**：支持域名、TLS SNI、HTTP Host、URL 后缀、User-Agent、Referer、TLS 证书名、JA3/JA3S、QUIC、载荷特征、IP 与端口规则，以及内置协议特征；可选中置信特征（`[hookers_medium]`），并以中置信特征多流投票门控降低偶发误判。
- **设备统计**：按局域网设备聚合应用分布、域名分布、对端分布、连接与握手时延等指标；设备支持自定义备注名（UCI `alias` 段，MAC 优先、IP 兜底）。
- **流量管理**：提供策略规则、时段生效控制、对象组、带宽通道、按设备/通道限速与阻断。
- **内核协同**：通过 nftables 下发阻断规则；通过 eBPF/tc 分类器在数据面完成打标与限速分类。完整版还支持 TCX 只读 eBPF 统计旁路（`appdpi_acct.o`），挂在 LAN 口 TCX 链首，只读并返回 `TCX_NEXT`，与 `dae`、`honk`、`FlowCone` 共存，不支持或加载失败时自动回退 `libpcap`。
- **日志与持久化**：支持历史趋势、流量日志，以及 DNS/连接/应用等日志的 syslog、JSON Lines 与 HTTP 批量外发。在线采集不再定时写入状态文件，实时状态由本地控制套接字 `ctl.sock` 按需提供 `appdpi snapshot` 快照与 `appdpi facts query` 事实明细。
- **数据增强**：可选 CDN 服务商库、OUI MAC 厂商库（`appdpi-oui`）与地理库，为域名和 IP 补充归属信息。
- **管理界面**：LuCI 面板提供流量概况、应用与域名、设备、策略、通道、日志和设置等页面；支持弹窗搜索与 CSV 导出、自定义应用 JSON 导入导出，后台标签页自动暂停轮询。

## 组件

| 组件 | 位置 | 说明 |
|---|---|---|
| C 引擎 | `src/` | 抓包、解析、流表、匹配、统计、策略执行与持久化 |
| 命令行 | `src/main.c` | `appdpi` 命令，包含采集、规则查询、策略、通道、自定义应用与存储管理 |
| OpenWrt 包定义 | `openwrt/` | 完整版与精简版引擎包、LuCI 面板、规则库、域名库、CDN/OUI 库和地理库包 |
| LuCI 页面 | `openwrt/luci-app-appdpi/files/luci/` | 前端视图、资源与中文翻译 |
| 规则数据 | `rules/appdpi.rulepack` | 应用分类与识别规则文本库 |
| 域名数据 | `rules/appdpi.urlpack` | 域名后缀到应用/分类的映射库 |
| 运行期脚本 | `scripts/` | 数据准备、CI 构建与设备端数据更新 |
| 构建辅助 | `tools/` | 应用清单导出、CDN/OUI 数据生成与规则裁剪 |

## 工作方式

1. 引擎从网卡、TCX 统计旁路或 pcap 读取报文。
2. 解析五元组、TCP 状态与协议载荷，维护流表。
3. 对新流或需要复判的流执行规则匹配，得到应用归属。
4. 持续累计设备、应用、域名、对端与会话质量统计。
5. 持久化趋势与流量日志；策略命中时下发阻断或限速动作。
6. LuCI 与 CLI 经 `/var/run/appdpi/ctl.sock` 按需调用 `appdpi snapshot` 与 `appdpi facts query` 获取实时状态与事实明细，不再依赖定时写盘的状态文件。

## 软件包

一次构建通常产出以下包：

| 包 | 内容 |
|---|---|
| `appdpi` | 完整版引擎、服务脚本、配置、命令行与 eBPF TCX 统计旁路 |
| `luci-app-appdpi` | 完整版 LuCI 面板 |
| `appdpi-lite` | 精简监控版引擎（零内核模块依赖，不含策略/通道/限速与阻断控制面） |
| `luci-app-appdpi-lite` | 精简版 LuCI 面板（与完整版面板互斥） |
| `luci-i18n-appdpi-zh-cn` | 中文翻译（完整版与精简版共用） |
| `appdpi-rulepack` | 规则库数据 |
| `appdpi-urlpack` | 域名库数据（可选） |
| `appdpi-cdn` | CDN 服务商库（可选） |
| `appdpi-oui` | OUI MAC 厂商库（可选） |
| `appdpi-geoip-*` / `geoip-*` | 各类地理库（可选） |

具体包名与依赖以 `openwrt/` 下各 `Makefile` 为准。
