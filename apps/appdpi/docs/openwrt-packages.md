# 软件包与依赖

一次构建产出 3 个核心包：

| 包 | 内容 | 依赖 |
|---|---|---|
| `appdpi` | 引擎 + 采集服务 + 命令行 | 见下 |
| `luci-app-appdpi` | LuCI 面板（10 个页面） | `luci-base`、`appdpi` |
| `luci-i18n-appdpi-zh-cn` | 中文翻译 | `luci-app-appdpi` |

`appdpi` 的硬依赖：

```text
libpcap  zlib  libgcc1  tc-full  kmod-sched-core  ca-bundle  uclient-fetch  kmod-sched-bpf  appdpi-rulepack
```

| 依赖 | 为什么需要 |
|---|---|
| `libpcap` | 抓包 |
| `zlib` | 日志 HTTP 外发的 gzip 压缩 |
| `libgcc1` | 二进制链了 `libgcc_s.so.1`，构建系统不会自动补 |
| `tc-full` | 限速用 `tc`（含 `sch_htb`、`sch_ingress`） |
| `kmod-sched-core` | 提供 `sch_htb` 等调度器，tc/HTB 限速需要 |
| `kmod-sched-bpf` | 提供 `cls_bpf.ko`，tc 上挂 eBPF 分类器 |
| `ca-bundle` + `uclient-fetch` | 面板里「更新数据」要 HTTPS 下载 |
| `appdpi-rulepack` | 规则库，**硬依赖**——没有它引擎不启动 |

**可选增强**（不装也能跑，只是不标 CDN / 不标位置）：

| 包 | 作用 |
|---|---|
| `appdpi-urlpack` | 域名库：规则库判不出应用时按主域名补充归属 |
| `appdpi-cdn` | CDN 服务商归属 |
| `appdpi-geoip-ip2region-v4` | IPv4 地理位置（ip2region 格式） |
| `appdpi-geoip-ip2region-v6` | IPv6 地理位置 |
| `appdpi-geoip-qqwry` | IPv4 地理位置（纯真格式） |
| `appdpi-geoip-zxipv6wry` | IPv6 地理位置（ZX 格式） |

## 提前安装依赖

如果设备上缺依赖，先手动装（**24.10 用 opkg，25.12 用 apk**）：

```sh
# OpenWrt 24.10（opkg）
opkg update
opkg install libpcap zlib libgcc1 tc-full kmod-sched-core ca-bundle uclient-fetch kmod-sched-bpf

# OpenWrt 25.12（apk）
apk update
apk add libpcap zlib libgcc1 tc-full kmod-sched-core ca-bundle uclient-fetch kmod-sched-bpf
```

> **注意**：`appdpi-rulepack` 不在官方源里，它随本项目的产物一起提供。
> 如果先装依赖，**不要**把 `appdpi-rulepack` 写进上面这条命令——它需要从
> 本项目的产物里装（见下文「一次性传入并快速安装」）。

## 一次性传入并快速安装

把 Action 产物全部传到路由器（`scp` 或 LuCI 上传），然后一条命令装完：

```sh
# 先进入下载并解压后的产物目录，再传到设备
scp ./*.ipk root@192.168.1.1:/tmp/        # 24.10
scp ./*.apk root@192.168.1.1:/tmp/        # 25.12

# 在设备上装（24.10）
cd /tmp && opkg install ./*.ipk

# 在设备上装（25.12）
cd /tmp && apk add --allow-untrusted ./*.apk
```

包管理器会按依赖关系自动排序，**不需要手工指定顺序**。

> 不想每次手工传包，也可以把本项目 Release 配置成签名软件源，让 `opkg` / `apk`
> 直接发现和下载更新；配置方法见 [feed.md](feed.md)。

> **25.12 的 `--allow-untrusted`**：自编译的包没有 apk 签名，不加这个参数会被拒。
> 24.10 的 opkg 默认允许未签名包，不需要额外参数。

## 逐个安装的顺序

如果必须一个个装（比如空间不足、或想分步验证），按依赖关系从底向上：

```sh
# 第 1 步：系统依赖（官方源）
opkg install libpcap zlib libgcc1 tc-full kmod-sched-core ca-bundle uclient-fetch kmod-sched-bpf
# 25.12: apk add libpcap zlib libgcc1 tc-full kmod-sched-core ca-bundle uclient-fetch kmod-sched-bpf

# 第 2 步：规则库（引擎的硬依赖，必须先装）
opkg install appdpi-rulepack_*.ipk
# 25.12: apk add --allow-untrusted appdpi-rulepack-*-noarch.apk

# 第 3 步：引擎本体
opkg install appdpi_*.ipk
# 25.12: apk add --allow-untrusted appdpi-[0-9]*-*.apk

# 第 4 步：面板（依赖 luci-base + appdpi）
opkg install luci-app-appdpi_*.ipk
# 25.12: apk add --allow-untrusted luci-app-appdpi-*-noarch.apk

# 第 5 步：中文翻译（依赖 luci-app-appdpi）
opkg install luci-i18n-appdpi-zh-cn_*.ipk
# 25.12: apk add --allow-untrusted luci-i18n-appdpi-zh-cn-*-noarch.apk

# 可选：数据包（都依赖 appdpi，装完引擎后任意顺序）
opkg install appdpi-urlpack_*.ipk appdpi-cdn_*.ipk appdpi-geoip-*.ipk
# 25.12: apk add --allow-untrusted appdpi-urlpack-*-noarch.apk appdpi-cdn-*-noarch.apk appdpi-geoip-*-noarch.apk
```

**顺序依据**：

```text
系统依赖（libpcap 等）
    ↓
appdpi-rulepack          ← 引擎硬依赖
    ↓
appdpi                   ← 引擎本体
    ↓
luci-app-appdpi          ← 依赖 luci-base + appdpi
    ↓
luci-i18n-appdpi-zh-cn   ← 依赖 luci-app-appdpi
    ↓
appdpi-urlpack / appdpi-cdn / appdpi-geoip-*   ← 都依赖 appdpi，可并行
```

## 装完验证

```sh
# 服务状态
/etc/init.d/appdpi status

# 规则加载情况（应显示 应用 1658 / 已加载规则 5870）
appdpi capture --pcap /dev/null --rulepack /etc/appdpi/appdpi.rulepack 2>&1 | head -3

# 面板
# 浏览器打开 http://<路由器IP>/cgi-bin/luci/admin/services/appdpi
```

## 24.10 与 25.12 的差异速查

| 项 | OpenWrt 24.10 | OpenWrt 25.12 |
|---|---|---|
| 包管理器 | `opkg` | `apk` |
| 包格式 | `.ipk` | `.apk` |
| 安装命令 | `opkg install x.ipk` | `apk add --allow-untrusted x.apk` |
| 更新索引 | `opkg update` | `apk update` |
| 卸载 | `opkg remove appdpi` | `apk del appdpi` |
| 已装列表 | `opkg list-installed` | `apk list --installed` |
| 签名 | 手工包默认允许未签名；软件源校验 `Packages.sig` | 手工包**必须** `--allow-untrusted`；软件源校验 `.adb` 签名 |
