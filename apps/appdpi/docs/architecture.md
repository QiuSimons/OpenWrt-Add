# 架构说明

## 总体结构

```text
TCX 统计旁路 ─┐
抓包/回放 ────┴─▶ 解析与流表 ──▶ 规则匹配 ──▶ 统计聚合 ──▶ ctl.sock 按需快照 / 查询
                                              │
                                              ├─▶ 策略与时段 ──▶ nftables 阻断
                                              ├─▶ 通道与限速 ──▶ eBPF/tc 分类与限速
                                              └─▶ 持久历史 / 日志外发
```

代码按职责分布在 `src/` 下：

| 模块 | 文件 | 职责 |
|---|---|---|
| 入口与命令 | `main.c` | 命令行入口、配置解析、采集与子命令 |
| 采集 | `collect.c`、`pkt.c`、`netseg.c` | 事件驱动抓包、报文解析、时间戳、设备地址识别与输出快照 |
| 流表 | `flow.c` | 流状态维护、老化、TCP 阶段判断 |
| 匹配 | `matcher.c`、`rules.c`、`classify.c`、`quic.c` | 规则索引、匹配链、协议解析与识别 |
| 统计 | `stats.c`、`devrow.c`、`series.c`、`hostinfo.c` | 设备/应用/域名/对端聚合与趋势 |
| 策略与执行 | `policy.c`、`objects.c`、`exec.c`、`channel.c`、`rate.c` | 策略、对象组、阻断、通道与限速 |
| 持久化与日志 | `storage.c`、`trafficlog.c`、`logx.c` | 状态落盘、流量日志、日志外发 |
| 辅助 | `ipmap.c`、`geoip.c`、`cdn.c`、`urlpack.c`、`md5.c`、`sha256.c`、`aes.c`、`jsonq.c`、`gbk_table.c` | IP 映射、地理与 CDN 查询、域名库、摘要/加密与 JSON 处理 |
| 数据面 | `bpf_load.c`、`ac.c`、`src/bpf/` | 加载 eBPF 分类器与 TCX 统计旁路、下发 map 与 tc 程序 |

## 采集与事件驱动

- **在线抓包**：采用 `poll` + `eventfd` 事件驱动主循环，消除空闲轮询；每批最多处理 512 个包。无流量或仅有控制请求时线程保持阻塞，不产生周期性唤醒。
- **控制套接字**：`ctl.sock` 查询线程在无请求时无限阻塞等待，空闲阶段零唤醒；LuCI 与 CLI 的实时状态、事实明细查询均经此通道完成。
- **地址归属缓存**：GeoIP 查询使用 512 槽热门 IP 内存缓存，避免对常见对端地址重复查库。
- **IPv6 邻居与租约**：同时读取 `odhcpd` 的两条租约路径 `/tmp/odhcpd.leases` 与 `/tmp/hosts/odhcpd`，并通过 netlink NDP 获取邻居地址，避免仅依赖其中一路导致设备地址缺失。

## 匹配流程

1. 新流到达后，根据协议与端口构建扫描上下文。
2. 按匹配器链依次执行：
   - 域名类：TLS SNI、HTTP Host、DNS 应答
   - 载荷类：首字节/偏移特征、hooker 规则、URL 路径、User-Agent、Referer
   - 证书与指纹类：TLS 证书名、JA3/JA3S
   - IP/端口与协议类：IP:端口联合规则、常见协议特征、URL 扩展名
3. 首次命中即确定应用归属；未命中时可使用域名库按主域名补判。
4. 流结束时累计到设备、应用、域名、对端与 QoE 统计。

二进制判据（首字节/偏移钩子与代码内字面量）另有一层协议互斥门控：对 TLS、HTTP、DNS、DHCP 以及未见过 SYN/SYN+ACK 的中流 TCP 让路，归属交给对应的专用匹配器。扫描按每个方向的包序号独立计数：TCP 每方向最多检查 7 个包，UDP 每方向最多检查 8 个包。识别结果写入 IP 关联缓存及由缓存继承归属时按应用开关控制，缓存继承只对 TCP/UDP 生效；未开启缓存的应用不参与写入与继承。

匹配顺序与规则索引在 `src/matcher.c` 与 `src/rules.c` 中实现；规则库格式见 [rulepack.md](rulepack.md)。

## 数据分层

流量展示分为五层，避免把有限窗口临时拼成累计数：

- **事实集**（`src/facts.c`）：活跃流按 `flow_id` 精确投影，流结算后按 `(ipver, dev, app_id, domain, peer)` 聚合，同一关系只保留一行；容量满时按应用公平淘汰，每个曾出现的应用保底最近 2 条已结算关系。用于关系明细弹窗与设备页域名库应用行，容量由 `fact_cap` 控制，重启清空；只保留在内存，不写快照文件。
- **实时集**：当前活跃流、设备在线状态、速率与活跃连接数，只回答“现在”。
- **累计集**：`app_stat`、`domain_stat`、`peer_stat`、`dev_app_stat` 以及端口、域名设备关系等累计表，启动以来累计；总表的流量、流数和最近活动从这里直接输出，不由事实集反算。
- **持久历史**：`series` 趋势、流量日志与 applog spool，保持既有格式；跨重启保存。
- **静态规则数据**：规则库、`apps.json`、配置、GeoIP/CDN/URL 库；不是流量统计。

流量详情总表每类最多 `total_max` 行，按最近活动排序；弹窗按 `detail_max` 行截断，并在弹窗内显示匹配总数。快照文档的 `traffic_*` 小节（含 `traffic_dev_apps`、`traffic_urls`）是设备详情、在线用户、规则库域名列表与流量详情的唯一状态来源。

applog 的六类日志字段与触发算法不因数据分层改变；日志序列化仍由累计集供给，格式保持兼容。

## 快照与查询路径

在线 `capture` 模式不写 `status.json`、`devices.json` 与 `ips.json`。LuCI 与 CLI 统一经 `/var/run/appdpi/ctl.sock` 按需调用 `appdpi snapshot [--section all|meta]` 获取状态快照、调用 `appdpi facts query` 获取完整事实集；查询线程空闲时无限阻塞，不引入定时唤醒或磁盘写入。仅离线 `--pcap` 回放使用 `--out` 落盘输出。事实集仅保留在内存，不写入快照文件（控制套接字仅在在线抓包且 `--report > 0` 时启动，权限 0600）。

快照 `meta` 同时报告可选库的加载状态：`url_lib`、`oui_lib`、`cdn_lib`（`ok` / `absent` 及条目数）与 `geoip`、`geo_rules`，面板据此隐藏未安装数据对应的列、标签与设置项。

## 流表与统计

- 流表容量可由 `max_flows` 指定，`0` 表示按系统可用内存自动估算。
- TCP 连接按握手、建立、关闭等阶段选择老化时间；UDP/ICMP 使用独立默认值。
- 设备统计包含地址、应用分布、域名分布、对端分布、握手时延与重传样本。
- 应用与域名的关联由 `app_doms` 哈希集合按 `(app_id, 域名槽)` 去重；同一关系重复出现只计一次，`app_stat.dom_count` 与快照 `traffic_apps[].domains` 输出的是去重后的关联域名总数。
- 历史趋势按天存储采样点，可配置采样间隔与保留天数。`series_sample` 在每次采样时按与「在线用户」页相同的在线判定重新统计在线设备数，写入 `devs` 与 `devs4`/`devs6`，不依赖设备段是否输出。

## 地理库

`src/geoip.c` 只读打开并自动识别 xdb、纯真、ZX 与 `AGLT` 等格式。`AGLT` 是面向小 ROM 设备的紧凑双栈格式：24 字节头、字符串偏移表、去重字符串池、IPv4 表（6 字节/项，`/32` 起点 + 字符串索引）与 IPv6 表（10 字节/项，`/64` 起点 + 字符串索引），全部小端、mmap 只读，按文件魔数 `AGLT` 识别。

`scripts/build-geoip-lite.py` 从 ip2region v4/v6 xdb 生成 `ip2region_lite.aglt`（约 2.7MB）：国内保留省与运营商，海外保留中文国家名，并为内网、回环、链路本地、CGNAT、组播等网段写入标注。

## 策略、阻断与限速

- 策略规则支持源/目的地址、端口、应用、域名、时段、动作与阻断时长。
- 对象组包括 IP 表与域名组，可供规则引用。
- `block.mode=nft` 时通过 nftables 集合下发丢包规则；`none` 仅判定不丢弃。
- 限速可通过带宽通道与 tc/HTB 下发；`qos.enabled=1` 时保存配置后自动应用。
- eBPF/tc 分类器对象位于 `src/bpf/appdpi_tc.o`，由 `bpf_load.c` 加载。

### 完整版 TCX 只读统计旁路

完整版另提供只读 eBPF 统计旁路 `appdpi_acct.o`：

- 旁路程序挂在 LAN 口的 TCX 链首（`BPF_F_BEFORE`），以只读方式观察报文；始终返回 `TCX_NEXT`，不修改 `skb->mark`，不干扰既有数据面程序。
- 已识别流由 `acct_map` 在内核态累计字节数，避免逐包上送用户态；未识别流、每流首包以及 FIN/RST 报文经 RingBuf 交付用户态，用于建立或结束流归属。
- 与 `dae`、`honk`、`FlowCone` 等使用 TCX/tc 的数据面程序共存，不改变其分类与转发行为。
- 当内核、架构或加载环境不支持 TCX，或旁路程序加载失败时，自动回退到 `libpcap` 采集路径，上层统计与查询接口保持不变。

## 日志外发

- 日志类别：IP 快照、应用使用、域名排行、对端概况、连接结束、DNS 记录。
- 输出目标：syslog（UDP）、JSON Lines 目录、HTTP 批量投递。
- HTTP 投递采用本地 spool 队列、2xx 确认与失败重试；支持 gzip 与 Bearer token。
- 每类日志可独立设置开关与批量间隔。

## 配置与状态

- 引擎读取 UCI 配置（由 `/etc/init.d/appdpi` 转为命令行参数）或直接使用命令行参数。
- 实时状态由采集进程保存在内存；LuCI 与 CLI 经 `/var/run/appdpi/ctl.sock` 按需请求 `appdpi snapshot [--section all|meta]`。仅离线 `--pcap` 回放使用 `--out` 落盘输出。
- 持久化目录默认 `/etc/appdpi/state`，可按配置拆分趋势目录与流量日志目录。

## LuCI 面板

`openwrt/luci-app-appdpi/files/luci/` 包含：

- `view/appdpi/`：各页面视图
- `htdocs/luci-static/resources/appdpi/`：公共脚本、样式与图表组件
- `po/zh_Hans/appdpi.po`：中文翻译

面板通过 `/var/run/appdpi/ctl.sock` 按需请求状态快照与事实明细，读取持久化数据，并通过 rpcd ACL 允许的脚本/命令执行数据更新和配置操作。

## 精简监控版裁剪边界

`appdpi-lite` 与 `luci-app-appdpi-lite` 构成精简监控版，与完整版共享应用识别、统计聚合、历史趋势与日志外发能力，裁剪边界如下：

- 不包含策略、时段、对象组、带宽通道、限速与阻断控制面，不加载 eBPF/tc 分类器。
- 不包含完整版的 TCX 只读 eBPF 统计旁路（`appdpi_acct.o`），采集固定走 `libpcap` 事件驱动路径，因此零内核模块依赖。
- `luci-app-appdpi-lite` 与 `luci-app-appdpi` 互斥；中文语言包 `luci-i18n-appdpi-zh-cn` 由两者共用。
- 发布产物额外提供 `appdpi-lite-<version>-<arch>-<fmt>.zip` 离线依赖压缩包，内含同架构同 SDK 的 `appdpi-lite`、`libpcap1`、`zlib` 与 `libgcc1`。
