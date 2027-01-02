# 使用指南

## 命令行概览

```sh
appdpi --help
appdpi version
```

主要子命令：

| 子命令 | 用途 |
|---|---|
| `capture` | 实时抓包或回放 pcap，输出识别与统计结果 |
| `snapshot` | 在线获取实时状态快照（JSON） |
| `series` | 查询历史趋势数据 |
| `cdn` | 查询 CDN 服务商库 |
| `geoip` | 查询 IP 地理信息 |
| `policy` | 管理策略规则 |
| `sched` | 管理生效时段 |
| `channel` | 管理带宽通道 |
| `object` | 管理 IP 表与域名组 |
| `rate` | 管理按 IP 限速 |
| `trafficlog` | 查询与管理流量日志 |
| `storage` | 持久化数据统计、校验与清理 |
| `rules` | 按应用号查看规则库中的规则 |
| `custom` | 管理用户自定义应用 |
| `urlpack` | 查看域名库内容 |
| `facts` | 通过本地 Unix 域套接字按需查询历史关系明细 |

`appdpi-lite` 禁用以下控制面子命令：`policy`、`sched`、`channel`、`object`、`rate`、`trafficlog`、`flow`。

## 离线回放

```sh
./appdpi capture --pcap capture.pcap \
    --rulepack rules/appdpi.rulepack \
    --urlpack rules/appdpi.urlpack \
    --json
```

`--out` 在离线 `--pcap` 回放时写出完整结果文件：

```sh
./appdpi capture --pcap capture.pcap \
    --rulepack rules/appdpi.rulepack \
    --out /tmp/status.json
```

查看某个视图：

```sh
./appdpi capture --pcap capture.pcap --rulepack rules/appdpi.rulepack \
    --show devices
```

`--show` 可取 `devices`、`apps`、`domains`、`url`、`peers`、`flows`、`ports` 或 `all`；这些过滤器映射到 `traffic_*` 输出小节。

## 在线抓包

```sh
./appdpi capture --iface br-lan \
    --rulepack /etc/appdpi/appdpi.rulepack \
    --out /var/run/appdpi/status.json \
    --report 5
```

常用附加选项：

- `--duration <秒>`：运行时长，`0` 表示持续运行直到中断
- `--persist <目录>`：启用历史趋势与流量日志持久化
- `--geoip <文件>`：附加地理位置
- `--cdn <文件>`：附加 CDN 归属
- `--block-mode nft|none`：阻断模式
- `--log-dir <目录>`、`--log-http <地址>`、`--log-syslog <地址>`：日志外发目标
- `--ebpf-acct[=0|1]`：仅完整版，启用 LAN 口 TCX 只读 eBPF 统计旁路（默认 `1`）；设为 `0` 强制走 `libpcap`，不支持自动回退；`appdpi-lite` 忽略
- `--medium-consensus[=0|1]`：启用中置信特征多流投票防误判（默认 `1`）

在线模式下 `--out` 仅用于推导 `ctl.sock` 所在目录（默认 `/var/run/appdpi/ctl.sock`），不会写出状态文件；离线 `--pcap` 回放时 `--out` 写出完整结果文件。

## 实时状态快照

```sh
appdpi snapshot [--output /var/run/appdpi/status.json] [--section all|meta]
```

`appdpi snapshot` 是在线排障以及脚本/agent 获取实时状态的推荐接口：通过本地控制套接字在毫秒级返回统一 JSON，包含 `meta`、`devices`、`ips` 与所有 `traffic_*` 表。`--section meta` 只返回元信息。完整版与 `appdpi-lite` 均支持该命令。

`--output` 默认 `/var/run/appdpi/status.json`，仅用于推导 `ctl.sock` 所在运行目录（默认 `/var/run/appdpi/ctl.sock`）。

## 配置文件

`capture` 支持用 `--config <路径>` 从配置文件读取启动参数：

```sh
./appdpi capture --config /etc/appdpi/appdpi.conf
```

配置文件每行一项，格式为 `key = value`；`key` 是去掉 `--` 的选项名，也可直接用 `--选项名`，其中的 `_` 会按 `-` 处理。空行与 `#` 开头的注释行会被忽略，值首尾可用一对 `"` 或 `'` 包裹。布尔开关（如 `linklocal`、`medium-hookers`、`json`）写 `1`/`true`/`yes`/`on` 开启，写 `0`/`false`/`no`/`off` 关闭；可重复的 `geoip` 写成多行。配置文件内不能再写 `config`。

命令行参数优先于配置文件：两者可同时使用，同一个选项以命令行上的值为准。OpenWrt 服务由 `/etc/init.d/appdpi` 将启动参数写入 `/var/run/appdpi/appdpi.conf`（权限 `0600`），再仅以 `--config` 启动引擎。

## 事实明细查询

在线抓包且启用周期报告（`--report > 0`）时，引擎在 `--out` 同目录监听本地 Unix 域套接字 `ctl.sock`（权限 `0600`，退出时清理）。事实集只保留在引擎内存，明细统一通过 `facts query` 按需查询：

```sh
appdpi facts query --output /var/run/appdpi/status.json \
    --app 5 --domain example.com --limit 100
```

`--output` 默认 `/var/run/appdpi/status.json`，并据此推导 `ctl.sock` 路径。支持的过滤参数包括 `--app`、`--domain`、`--peer`、`--dev`、`--port`、`--proto`、`--url`、`--region`、`--isp`，均可选，过滤条件为精确匹配；`--limit` 默认 `256`，上限 `2048`。命令把服务端返回的 JSONL 原样写到标准输出，与服务端通信超时为 2 秒，正常查询在 20 ms 内完成。没有周期报告（`--report 0`）或离线 `--pcap` 回放模式不启动套接字。

## 规则查询

```sh
appdpi rules --rulepack rules/appdpi.rulepack --app 5
appdpi rules --rulepack rules/appdpi.rulepack --app 5 --json
```

## 策略、时段与通道

策略规则示例：

```sh
appdpi policy list --persist /etc/appdpi/state
appdpi policy check --persist /etc/appdpi/state --src 192.168.1.10 --dst 1.1.1.1
```

生效时段：

```sh
appdpi sched list --persist /etc/appdpi/state
appdpi sched add --persist /etc/appdpi/state --name 夜间 --time '22:00-07:00'
```

带宽通道：

```sh
appdpi channel list --persist /etc/appdpi/state
appdpi channel script --persist /etc/appdpi/state --dev br-lan --link 1000000
```

在设备上实际下发需具备相应网络权限；可在 LuCI 面板或通过 `/etc/config/appdpi` 的 `qos` 配置自动下发。

## 日志与存储

```sh
appdpi trafficlog list --persist /etc/appdpi/state --hours 24
appdpi storage --persist /etc/appdpi/state
appdpi series --persist /etc/appdpi/state --hours 24 --json
```

日志格式、保留时间与 HTTP 投递配置见 [configuration.md](configuration.md)。

## LuCI 面板

安装 `luci-app-appdpi` 与中文语言包后，LuCI 中会出现应用识别相关菜单，通常包括：

- **概览**：全局流量、在线设备、应用与域名概况
- **在线用户**：只列当前在线设备，默认按实时速率排序；可在简洁/详细视图间切换，详细视图显示握手时延（RTT 与客户端段、MSS、重传、TTL）、累计流量与在线时长，并支持按列排序；支持按 IP、主机名、MAC 与厂商筛选
- **流量详情**：应用、域名、对端、区域、归属、端口与连接排名，切换标签后在同一页筛选；未安装地理库时区域与归属标签不显示
- **历史趋势**：流量、连接、在线用户等历史曲线
- **规则库**：应用库、域名库与自定义应用/特征；未安装域名库时域名库标签不显示
- **策略与通道**：策略规则、时段、带宽通道与限速下发
- **流量日志**：阻断日志与流量日志查询
- **日志外发**：日志外发目标、记录类型与 HTTP 送达统计
- **设置**：引擎、采集、日志、存储、地理库与 CDN 配置；未安装任何地理库时地理库列表显示空态提示
- **单设备内页**：不单独占用一级菜单；在概览、在线用户或流量详情中点击设备地址进入，页内提供应用、对端与连接筛选框

面板通过 `ctl.sock` 按需请求状态快照与事实明细，读取持久化目录，并通过 rpcd 执行受控操作。未安装可选库时，面板按 `meta` 中的可用性自动隐藏对应列、标签与设置项：OUI 未安装时隐藏制造商列，地理库未安装时隐藏地理列与「区域 / 归属」标签，CDN 未安装时隐藏 CDN 列，域名库未安装时隐藏「域名库」标签与设置项。

精简版面板 `luci-app-appdpi-lite` 保留概览、在线用户、流量详情、历史趋势、规则库、日志外发与设置，以及单设备内页；不包含策略与通道、流量日志。
