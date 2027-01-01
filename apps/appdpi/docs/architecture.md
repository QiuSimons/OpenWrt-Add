# 架构说明

## 总体结构

```text
抓包/回放 ──▶ 解析与流表 ──▶ 规则匹配 ──▶ 统计聚合 ──▶ 状态输出 / 持久化
                                  │                │
                                  ├─▶ 策略与时段 ──┼─▶ nftables 阻断
                                  └─▶ 通道与限速 ──┴─▶ eBPF/tc 分类与限速
```

代码按职责分布在 `src/` 下：

| 模块 | 文件 | 职责 |
|---|---|---|
| 入口与命令 | `main.c` | 命令行入口、配置解析、采集与子命令 |
| 采集 | `collect.c`、`pkt.c`、`netseg.c` | 抓包、报文解析、时间戳与输出快照 |
| 流表 | `flow.c` | 流状态维护、老化、TCP 阶段判断 |
| 匹配 | `matcher.c`、`rules.c`、`classify.c`、`quic.c` | 规则索引、匹配链、协议解析与识别 |
| 统计 | `stats.c`、`devrow.c`、`series.c`、`hostinfo.c` | 设备/应用/域名/对端聚合与趋势 |
| 策略与执行 | `policy.c`、`objects.c`、`exec.c`、`channel.c`、`rate.c` | 策略、对象组、阻断、通道与限速 |
| 持久化与日志 | `storage.c`、`trafficlog.c`、`logx.c` | 状态落盘、流量日志、日志外发 |
| 辅助 | `ipmap.c`、`geoip.c`、`cdn.c`、`urlpack.c`、`md5.c`、`sha256.c`、`aes.c`、`jsonq.c`、`gbk_table.c` | IP 映射、地理与 CDN 查询、域名库、摘要/加密与 JSON 处理 |
| 数据面 | `bpf_load.c`、`ac.c`、`src/bpf/` | 加载 eBPF 分类器、下发 map 与 tc 程序 |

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

流量详情总表每类最多 `total_max` 行，按最近活动排序；弹窗按 `detail_max` 行截断，并在弹窗内显示匹配总数。`status.json` 的 `traffic_*` 小节（含 `traffic_dev_apps`、`traffic_urls`）是设备详情、在线用户、规则库域名列表与流量详情的唯一状态来源；不再输出旧 `apps`/`app_detail`/`domains`/`url`/`peers`/`flows`/`live_flows`/`port_stat`/`cc_stat`/`isp_stat` 段。完整事实集由同目录 `ctl.sock` 上的 `appdpi facts query` 按需查询，不写入快照文件（仅在线抓包且 `--report > 0` 时启动，权限 0600）。

applog 的六类日志字段与触发算法不因数据分层改变；日志序列化仍由累计集供给，格式保持兼容。

## 流表与统计

- 流表容量可由 `max_flows` 指定，`0` 表示按系统可用内存自动估算。
- TCP 连接按握手、建立、关闭等阶段选择老化时间；UDP/ICMP 使用独立默认值。
- 设备统计包含地址、应用分布、域名分布、对端分布、握手时延与重传样本。
- 历史趋势按天存储采样点，可配置采样间隔与保留天数。

## 策略、阻断与限速

- 策略规则支持源/目的地址、端口、应用、域名、时段、动作与阻断时长。
- 对象组包括 IP 表与域名组，可供规则引用。
- `block.mode=nft` 时通过 nftables 集合下发丢包规则；`none` 仅判定不丢弃。
- 限速可通过带宽通道与 tc/HTB 下发；`qos.enabled=1` 时保存配置后自动应用。
- eBPF/tc 分类器对象位于 `src/bpf/appdpi_tc.o`，由 `bpf_load.c` 加载。

## 日志外发

- 日志类别：IP 快照、应用使用、域名排行、对端概况、连接结束、DNS 记录。
- 输出目标：syslog（UDP）、JSON Lines 目录、HTTP 批量投递。
- HTTP 投递采用本地 spool 队列、2xx 确认与失败重试；支持 gzip 与 Bearer token。
- 每类日志可独立设置开关与批量间隔。

## 配置与状态

- 引擎读取 UCI 配置（由 `/etc/init.d/appdpi` 转为命令行参数）或直接使用命令行参数。
- `/var/run/appdpi/status.json` 由采集进程原子替换更新。
- 持久化目录默认 `/etc/appdpi/state`，可按配置拆分趋势目录与流量日志目录。

## LuCI 面板

`openwrt/luci-app-appdpi/files/luci/` 包含：

- `view/appdpi/`：各页面视图
- `htdocs/luci-static/resources/appdpi/`：公共脚本、样式与图表组件
- `po/zh_Hans/appdpi.po`：中文翻译

面板读取状态文件与持久化数据，并通过 rpcd ACL 允许的脚本/命令执行数据更新和配置操作。
