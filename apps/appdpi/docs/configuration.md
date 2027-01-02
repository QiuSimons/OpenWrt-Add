# 配置说明

## 配置文件

OpenWrt 下引擎由 `/etc/config/appdpi` 配置，修改后执行：

```sh
/etc/init.d/appdpi restart
```

配置分为 `main`、`log`、`persist`、`block`、`geoip`、`cdn`、`qos`、`oui` 与 `alias` 等节。

### main

| 选项 | 默认值 | 说明 |
|---|---|---|
| `enabled` | `1` | 服务总开关 |
| `iface` | `auto` | 采集网卡；`auto` 自动探测 LAN 接口 |
| `ebpf_acct` | `1` | 仅完整版：启用 LAN 口 TCX 只读 eBPF 统计旁路；不支持自动回退 `libpcap`。设为 `0` 强制走 `libpcap`；`appdpi-lite` 忽略该选项 |
| `rulepack` | `/etc/appdpi/appdpi.rulepack` | 规则库路径 |
| `userpack` | `/etc/appdpi/user.rulepack` | 用户自定义应用包 |
| `urlpack` | `/etc/appdpi/appdpi.urlpack` | 域名库路径 |
| `url_lib` | `1` | 是否启用域名库补判 |
| `traffic_max` | `20000` | 流量日志条数上限，`0` 不限 |
| `async_ctl` | `1` | 控制面在独立线程执行报告与下发 |
| `idle` | `0` | 流空闲老化秒数；`0` 按协议默认值（TCP 1200 / UDP 200） |
| `output` | `/var/run/appdpi/status.json` | 在线模式仅用于推导 `ctl.sock` 所在运行目录（默认 `/var/run/appdpi/ctl.sock`）；实时状态通过 `ctl.sock` 按需获取，不写状态文件 |
| `fact_cap` | `4096` | 事实集容量，范围 256–65536；结算期按关系聚合，容量满时按应用公平淘汰（每个应用保底 2 条已结算关系）；影响关系明细弹窗与设备页域名库应用行可取的历史关系，不是显示上限。明细统一通过 `appdpi facts query` 按需查询 |
| `total_max` | `200` | 流量详情每张总表最多显示行数，范围 1–1000 |
| `memory_max` | `0` | 内存软上限（MB），0=关闭；用于自动流表容量，超限时回收 GeoIP 文件页缓存与闲置重组块，不丢活跃流或规则 |
| `log_level` | `0` | 控制台/syslog 日志级别：`0` 仅错误（默认），`1` 警告，`2` 信息，`3` 调试 |
| `detail_max` | `32` | 流量详情弹窗每个子表最多显示行数，范围 1–1000 |
| `report` | `5` | 状态快照刷新间隔（秒） |
| `max_flows` | `0` | 流表容量上限；`0` 自动按内存计算 |
| `panel_rows` | `10` | 面板表格默认展示行数 |
| `snaplen` | `2048` | 抓包截断长度（字节） |
| `linklocal` | `0` | 是否显示 `fe80::` 链路本地地址 |
| `medium_hookers` | `0` | 是否加载规则包 `[hookers_medium]` 段的中置信判据。开启后更多应用可被识别，但低置信判据可能把流量归到错误应用，按应用的阻断/限速可能波及正常流量；部分原本计入 PCDN 行为检测的流量会被命名而移出该统计。保存/重载后生效 |
| `medium_consensus` | `1` | 启用中置信特征多流投票防误判：120 秒内同一对端、同一端口的多条流命中才采纳；LuCI 设置页仅在勾选 `medium_hookers` 时联动显示 |

### log

日志外发开关与间隔分开设置；间隔为 `0` 时按类别使用默认节奏，`-1` 表示关闭该类别。

| 选项 | 说明 |
|---|---|
| `ip_enabled` / `ip` | IP 快照外发 |
| `app_enabled` / `app` | 按设备应用使用外发 |
| `domain_enabled` / `domain` | 域名排行外发 |
| `peer_enabled` / `peer` | 对端概况外发 |
| `flow_enabled` / `flow` | 连接结束记录外发 |
| `dns_enabled` / `dns` | DNS 记录外发 |
| `syslog` | syslog 目标，如 `10.0.0.5:514`；留空不发送 |
| `dir` | 额外 JSON Lines 落盘目录；留空只走 syslog |
| `http` | HTTP 批量投递地址 `host[:port][/path]` |
| `spool` | HTTP 投递本地队列目录 |
| `token` | HTTP Bearer 令牌 |
| `gzip` | HTTP 投递是否压缩 |
| `spool_max_mb` | spool 磁盘上限（MB） |
| `spool_merge_mb` | 积压时按类别合并的单个文件上限（MB） |

### persist

| 选项 | 默认值 | 说明 |
|---|---|---|
| `dir` | `/etc/appdpi/state` | 持久化根目录 |
| `series_dir` | 空 | 趋势数据目录，空则用 `<dir>/series` |
| `traffic_dir` | 空 | 流量日志目录，空则用 `<dir>/traffic` |
| `traffic_keep` | `7` | 流量日志保留天数 |
| `series_keep` | `5` | 趋势数据保留天数 |
| `series_interval` | `60` | 趋势采样间隔（秒），最小 60 |

### block

| 选项 | 默认值 | 说明 |
|---|---|---|
| `mode` | `none` | `none` 只判定；`nft` 下发真实丢包规则 |
| `timeout` | `60` | 阻断元素在 nft 集合中的保持时间（秒） |
| `table` | `appdpi` | nft 表名 |

### geoip

| 选项 | 说明 |
|---|---|
| `enabled` | 是否附加地理位置 |
| `db` | 地理库路径，可空格分隔多个；顺序即查询优先级 |
| `override` | 覆盖表路径，可留空 |

示例：

```sh
uci set appdpi.geoip.enabled=1
uci set appdpi.geoip.db='/etc/appdpi/geoip/qqwry.dat /etc/appdpi/geoip/ip2region_v4.xdb'
uci commit appdpi
/etc/init.d/appdpi restart
```

`ip2region_lite.aglt` 是 `AGLT` 紧凑双栈格式，同一个文件即可查询 IPv4 与 IPv6；它由 `scripts/build-geoip-lite.py` 从 ip2region v4/v6 xdb 生成，约 2.7MB，国内保留省与运营商，海外保留中文国家名，并标注内网、回环、链路本地、CGNAT 与组播等网段，适合小 ROM 设备。只使用该库时可直接启用：

```sh
uci set appdpi.geoip.enabled=1
uci set appdpi.geoip.db='/etc/appdpi/geoip/ip2region_lite.aglt'
uci commit appdpi
/etc/init.d/appdpi restart
```

多个库按 `db` 中路径的顺序逐个查询，命中即止。

地理库可通过脚本查看和更新：

```sh
/usr/lib/appdpi/update-geoip.sh -l
/usr/lib/appdpi/update-geoip.sh -d /etc/appdpi/geoip
```

### cdn

| 选项 | 默认值 | 说明 |
|---|---|---|
| `file` | `/etc/appdpi/cdn.txt` | CDN 服务商库文件 |

### qos

| 选项 | 说明 |
|---|---|
| `enabled` | 保存限速策略后是否自动下发 |
| `lan_iface` | 下行限速接口；留空跟随采集接口 |
| `link_mbps` | 该接口线路总带宽（Mbps）；`0` 表示不自动下发 |
| `wan_iface` | 可选上行接口 |
| `wan_mbps` | 上行接口带宽（Mbps） |

### oui

| 选项 | 默认值 | 说明 |
|---|---|---|
| `file` | `/etc/appdpi/oui.txt` | OUI 厂商库文件；配合 `appdpi-oui` 数据包展示设备制造商，未安装时不显示 |

```sh
config oui 'oui'
    option file '/etc/appdpi/oui.txt'
```

### alias

设备自定义备注名，可定义多个 `alias` 节。`key` 优先绑定 MAC，无 MAC 时回退 IP；`name` 为备注名；修改即时生效，无需重启引擎。

| 选项 | 说明 |
|---|---|
| `key` | 设备标识：优先匹配 MAC，无 MAC 时回退 IP |
| `name` | 设备备注名 |

```sh
config alias
    option key 'aa:bb:cc:dd:ee:ff'
    option name '客厅电视'
```

## 命令行常用选项

运行 `./appdpi` 或 `./appdpi capture` 可查看完整选项。常用参数：

```text
--rulepack <路径>      规则库（appdpi-rulepack v3）
--userpack <路径>      用户自定义应用包
--urlpack <路径>       域名库
--pcap <文件>          离线回放 pcap
--iface <网卡>         在线抓包
--persist <目录>       持久化目录
--out <文件>           离线回放输出结果；在线模式仅用于推导 ctl.sock 目录
--json                 输出 JSON Lines
--geoip <文件>         地理库
--cdn <文件>           CDN 服务商库
--log-dir <目录>       日志落盘目录
--log-http <地址>      HTTP 批量外发
```

日志外发到 applog 的完整配置见 [applog.md](applog.md)。

## 自定义应用包

自定义应用由 `appdpi custom` 命令或 LuCI 面板维护，默认写入 `/etc/appdpi/user.rulepack`。该文件独立于规则库，升级规则库不会覆盖用户定义。

```sh
appdpi custom list
appdpi custom add --name 我的应用 --cat 其它
appdpi custom rm --id 3000
```

修改后需要重启引擎：

```sh
/etc/init.d/appdpi restart
```

## 状态与持久化文件

- `/var/run/appdpi/`：在线模式包含 `appdpi.conf`（`0600`）与 `ctl.sock`（`0600`）。
- `/etc/appdpi/state/`：策略、通道、对象组、时段与运行期日志。
- `<persist>/series/`：按天存储的趋势采样点。
- `<persist>/traffic/`：按天存储的流量日志 JSON Lines。

设备重启后 `/var/run` 下的内容会清空；需要跨重启保留的数据应放在 `/etc/appdpi/state/`。
