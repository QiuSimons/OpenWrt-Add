# 软件包与依赖

一次构建同时产出完整版与精简版：

| 包 | 内容 | 依赖与互斥 |
|---|---|---|
| `appdpi` | 完整版：引擎 + 采集服务 + 命令行 | 硬依赖见下；与 `appdpi-lite` 互斥 |
| `appdpi-lite` | 精简版：零内核模块依赖 | 与 `appdpi` 互斥 |
| `luci-app-appdpi` | 完整版 LuCI 面板（9 个菜单页与单设备内页） | `luci-base`、`appdpi`；与 `luci-app-appdpi-lite` 互斥 |
| `luci-app-appdpi-lite` | 精简版 LuCI 面板（7 个菜单页与单设备内页） | `luci-base`、`appdpi-lite`；与 `luci-app-appdpi` 互斥 |
| `luci-i18n-appdpi-zh-cn` | 中文翻译 | `luci-app-appdpi` 与 `luci-app-appdpi-lite` 共用 |

> `appdpi` 与 `appdpi-lite` 互斥，`luci-app-appdpi` 与 `luci-app-appdpi-lite` 互斥；
> 面板需与引擎版本对应。`luci-i18n-appdpi-zh-cn` 两版面板共用，安装任一版面板后
> 都可以安装这一份中文翻译。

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

`appdpi-lite` 不引入 `tc-full`、`kmod-sched-core`、`kmod-sched-bpf` 等内核模块相关
依赖，适合不便加载内核模块的设备。

Release 除单独发布的 `.ipk` / `.apk` 外，还提供精简版离线依赖压缩包：

- `appdpi-lite-<ver>-<arch>-ipk.zip`（OpenWrt 24.10）
- `appdpi-lite-<ver>-<arch>-apk.zip`（OpenWrt 25.12）

压缩包内包含 `appdpi-lite` + `libpcap1` + `zlib` + `libgcc1`，可一次传齐离线安装；
规则库 `appdpi-rulepack` 仍需按上文单独安装。

**可选增强**（不装也能跑，只是不标 CDN / OUI 厂商 / 位置）：

| 包 | 作用 |
|---|---|
| `appdpi-urlpack` | 域名库：规则库判不出应用时按主域名补充归属 |
| `appdpi-cdn` | CDN 服务商归属 |
| `appdpi-oui` | OUI MAC 厂商库：按 MAC 前缀标注设备厂商 |
| `appdpi-geoip-ip2region-v4` | IPv4 地理位置（ip2region 格式） |
| `appdpi-geoip-ip2region-v6` | IPv6 地理位置 |
| `appdpi-geoip-ip2region-lite` | IPv4+IPv6 精简地理位置（约 2.7MB，国内省+运营商、海外中文国家名、内网段标注），兼容 `appdpi` 与 `appdpi-lite`，适合小 ROM 设备 |
| `appdpi-geoip-qqwry` | IPv4 地理位置（纯真格式） |
| `appdpi-geoip-zxipv6wry` | IPv6 地理位置（ZX 格式） |

`appdpi-cdn`、`appdpi-oui` 与 5 个 `appdpi-geoip-*` 共 7 个可选数据包不依赖具体引擎版本，完整版与 `appdpi-lite` 均可直接安装。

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

> `appdpi-lite` 零内核模块依赖，不需要安装 `tc-full`、`kmod-sched-core`、
> `kmod-sched-bpf`；其余基础依赖可按上述命令准备，或直接使用 Release 提供的
> 精简版离线依赖压缩包。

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

精简版离线依赖压缩包的使用方式（压缩包内是引擎与依赖库，规则库仍需单独安装）：

```sh
# 24.10
unzip appdpi-lite-<ver>-<arch>-ipk.zip -d /tmp/appdpi-lite
cd /tmp/appdpi-lite && opkg install ./*.ipk

# 25.12
unzip appdpi-lite-<ver>-<arch>-apk.zip -d /tmp/appdpi-lite
cd /tmp/appdpi-lite && apk add --allow-untrusted ./*.apk
```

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

# 第 3 步：引擎本体（完整版与精简版二选一）
opkg install appdpi_*.ipk
# 精简版: opkg install appdpi-lite_*.ipk
# 25.12: apk add --allow-untrusted appdpi-[0-9]*-*.apk
# 25.12 精简版: apk add --allow-untrusted appdpi-lite-*-*.apk

# 第 4 步：面板（与引擎版本对应，二选一）
opkg install luci-app-appdpi_*.ipk
# 精简版: opkg install luci-app-appdpi-lite_*.ipk
# 25.12: apk add --allow-untrusted luci-app-appdpi-*-noarch.apk
# 25.12 精简版: apk add --allow-untrusted luci-app-appdpi-lite-*-noarch.apk

# 第 5 步：中文翻译（两版面板共用）
opkg install luci-i18n-appdpi-zh-cn_*.ipk
# 25.12: apk add --allow-untrusted luci-i18n-appdpi-zh-cn-*-noarch.apk

# 可选：数据包
opkg install appdpi-urlpack_*.ipk appdpi-oui_*.ipk appdpi-cdn_*.ipk appdpi-geoip-*.ipk
# 25.12: apk add --allow-untrusted appdpi-urlpack-*-noarch.apk appdpi-oui-*-noarch.apk appdpi-cdn-*-noarch.apk appdpi-geoip-*-noarch.apk
```

**顺序依据**：

```text
系统依赖（完整版含 tc-full / kmod-sched-*；精简版无需内核模块相关依赖）
    ↓
appdpi-rulepack          ← 引擎硬依赖
    ↓
appdpi 或 appdpi-lite    ← 二选一
    ↓
luci-app-appdpi 或 luci-app-appdpi-lite   ← 与引擎版本对应，二选一
    ↓
luci-i18n-appdpi-zh-cn   ← 两版面板共用
    ↓
appdpi-cdn / appdpi-oui / appdpi-geoip-*  ← 可选数据包，不依赖具体引擎版本，完整版与 lite 均可直接安装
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
