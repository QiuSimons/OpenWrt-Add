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

## 离线回放

```sh
./appdpi capture --pcap capture.pcap \
    --rulepack rules/appdpi.rulepack \
    --urlpack rules/appdpi.urlpack \
    --json
```

输出状态到文件：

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

`--show` 可取 `devices`、`apps`、`domains`、`url`、`peers`、`flows`、`ports` 或 `all`；这些过滤器映射到新的 `traffic_*` 输出小节。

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

- **概览**：全局流量、应用与设备概况
- **应用与域名**：应用树、域名库与自定义应用
- **设备**：局域网设备列表与单设备详情
- **页面/对端/连接**：按域名、对端与连接查看流量
- **策略与时段**：规则、策略组、调度时段
- **通道与限速**：带宽通道与限速下发
- **日志**：阻断日志、流量日志与日志外发
- **设置**：引擎、采集、日志、存储、地理库与 CDN 配置

面板主要读取引擎状态文件与状态目录，并通过 rpcd 执行受控操作。
