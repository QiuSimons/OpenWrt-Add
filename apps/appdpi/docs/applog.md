# 数据外发至 applog

`appdpi` 可以把采集到的设备、应用、域名、对端、连接和 DNS 日志通过 HTTP 批量投递到自托管日志平台 [applog](https://github.com/appdpi/applog)。传输使用 NDJSON，支持 gzip 压缩与 Bearer 入库令牌；网络中断时先写入本地 spool，恢复后自动补发。

## 1. 工作方式

```text
appdpi 采集进程
  → 按类别聚合日志
  → 写入本地 spool（*.ndjson，原子落盘）
  → gzip 压缩
  → POST /v1/ingest
  → applog 返回 2xx 后删除 spool 文件
```

- 投递地址：`/v1/ingest`。
- 请求体：每行一条 JSON（`Content-Type: application/x-ndjson`）。
- 压缩：`Content-Encoding: gzip`（可在「日志外发 → HTTP 压缩」中选择）。
- 鉴权：`Authorization: Bearer <APPLOG_INGEST_TOKEN>`。
- 失败处理：连接失败或非 2xx 响应时保留 spool 文件并重试；「Spool 磁盘上限（MB）」限制磁盘占用，超限时按最旧文件淘汰。
- 协议限制：appdpi 的 HTTP 外发只支持 `http://`，不支持 `https://`。applog 也只提供 HTTP；如果必须使用 TLS，请在 applog 前放置反向代理，并让 appdpi 连接到可访问的 HTTP 入口（注意不要在不可信网络中明文传输令牌）。

## 2. 部署 applog 并获取入库信息

applog 使用 Docker Compose 部署，完整说明见其 [部署指南](https://github.com/appdpi/applog/blob/main/deploy/README.md)。

```sh
git clone https://github.com/appdpi/applog.git
cd applog/deploy
./init-env.sh
docker compose up -d --build --wait
docker compose ps
```

启动后：

- Web 管理界面：`http://<applog 主机 IP>:8080/`
- 日志入库地址：`http://<applog 主机 IP>:8080/v1/ingest`

获取入库令牌：

```sh
cd /path/to/applog/deploy
grep '^APPLOG_INGEST_TOKEN=' .env
```

也可以在 applog 管理界面的「接入与数据源」页面查看全局入库令牌，或为单个发送端创建独立令牌。`APPLOG_INGEST_TOKEN` 是全局令牌，appdpi「日志外发」页面的「Bearer 令牌」必须使用与之匹配的值。

## 3. 在 LuCI 中配置 appdpi

1. 登录 LuCI，进入「应用识别 → 日志外发」（页面路径：`/cgi-bin/luci/admin/status/appdpi/logexport`）。
2. 在「投递」区域设置以下字段：

   | 字段 | 填写内容 |
   |---|---|
   | `HTTP 目标` | `http://<applog 主机 IP>:8080/v1/ingest` |
   | `Bearer 令牌` | applog 的 `<APPLOG_INGEST_TOKEN>` |
   | `HTTP 压缩` | `gzip` |
   | `Spool 队列目录` | `/etc/appdpi/state/log-spool` |
   | `Spool 磁盘上限（MB）` | 例如 `256` |
   | `合并文件大小上限（MB）` | 例如 `1` |

   `SYSLOG 目标` 与 `落盘目录` 按需填写；只发送到 applog 时留空即可。设置 `HTTP 目标` 后，它优先于 SYSLOG。

3. 在「记录类型与间隔」区域勾选需要发送的日志类型，并按需调整间隔：

   | 记录类型 | 内容 |
   |---|---|
   | 内网 IP 快照 | 按设备汇总的流量 |
   | 会话日志 | 每条连接结束记录 |
   | 应用使用 | 按设备的应用流量 |
   | 域名排行 | 按设备的域名访问 |
   | 对端概况 | 按设备的外部对端 |
   | DNS 查询 | 单条 DNS 请求 |

4. 点击「保存并应用」。LuCI 会保存配置并自动重启采集进程。

说明：

- `HTTP 目标` 建议填写完整的 `http://` URL；未写路径时默认使用 `/v1/ingest`。
- 六类记录可独立启用。周期快照与事件记录的间隔以秒为单位，留空或填 `0` 时使用默认节奏；关闭某类记录请取消勾选，而不是把间隔改为 `0`。
- 建议将 `Spool 队列目录` 放在持久目录 `/etc/appdpi/state/log-spool`；留空时会退到 `/tmp/appdpi-log-spool`，设备重启后可能丢失尚未发送的队列。
- `Bearer 令牌` 以密码输入框保存，请勿在截图或公开终端中展示；不要将令牌粘贴到公开日志中。
- appdpi 自动为记录添加 `sender` 标识：优先使用 `/etc/appdpi/device-id`，否则使用硬件序列号或生成随机 ID。applog 按该标识区分采集端；多台设备应保持各自 ID 唯一，重刷固件前可备份此文件。
- 安装 `appdpi-oui` 且 MAC 非随机并命中 OUI 厂商库时，设备相关外发记录会附带 `manufacturer` 字段（OUI 厂商名称）；未安装或未命中时不输出。

### 记录字段与能力声明

`meta` 记录除 schema、引擎版本与各类型间隔外，还声明当前可提供的字段：

- `capabilities`：IP 记录的可用字段清单（保留给旧收集端）。
- `capabilities_by_type`：按 `ip`、`app`、`domain`、`peer`、`flow`、`dns`、`traffic` 分组的字段清单对象。

记录字段按实际安装并加载的可选库动态裁剪，上述清单与实际发送的字段保持一致：

- 未安装地理库时，`country`、`province`、`city`、`district`、`isp`、`geo_iso`、`geo_source` 等地理字段不声明、不发送。
- 未安装 OUI 厂商库时，`manufacturer`、`src_mfg`、`src_mfg_raw` 等厂商字段不声明、不发送。
- 未安装域名库时，`domain.url_live` 不声明、不发送。

收集端应以字段清单为准，把未声明的字段视为「没有数据源」，不要按 `0` 统计；安装对应可选库并重启引擎后，字段声明与记录内容会自动恢复。

## 4. 验证与排查

保存并应用后，在 LuCI 的「日志外发」页面查看各类别状态；也可以读取状态快照：

```sh
appdpi snapshot | jsonfilter -e '@.log.http'
```

`log.http` 中的 `sent` 表示已收到 2xx 确认的批次数，`failed` 表示失败次数，`spool_files` 表示尚未发送的队列文件数。

在 applog 侧：

1. 打开 `http://<applog 主机 IP>:8080/`；
2. 进入「接入与数据源」查看已接入的发送端；
3. 在流量总览、会话、DNS 等页面确认数据出现（需要等待一个或多个快照/批量周期）。

常见问题：

| 现象 | 排查方向 |
|---|---|
| appdpi 日志显示生效，但 applog 没有数据 | 检查六类记录是否已在「记录类型与间隔」中勾选、applog `8080` 是否可达 |
| applog 返回 401 | 「Bearer 令牌」与 applog 的 `APPLOG_INGEST_TOKEN` 不一致，或使用了未匹配的发送端独立令牌 |
| `failed` 持续增加 | 用 `curl http://<applog 主机 IP>:8080/healthz` 检查 applog；确认端口/防火墙和路由 |
| `spool_files` 不断增长 | 投递目标长期不可达；恢复后会自动重试，必要时增大「Spool 磁盘上限（MB）」并检查对端状态 |
| 多个设备被合并为同一发送端 | 检查是否复制了相同的 `/etc/appdpi/device-id`；为每台设备保留独立 ID |
| 无法使用 `https://` | appdpi 当前只支持 HTTP；使用内网 HTTP、VPN，或在本机可访问的代理入口后转发 |

## 5. 相关配置

- applog 的部署、令牌和保留策略：参见 [applog 项目](https://github.com/appdpi/applog)。
- appdpi 日志外发页面：`/cgi-bin/luci/admin/status/appdpi/logexport`。
