# OpenWrt-Add

自用的 OpenWrt 第三方软件包与 LuCI 插件源，每天通过 GitHub Actions 自动从各上游拉取最新源码，统一处理依赖冲突、菜单层级、ACL 权限及版本号规范。

## 添加到固件编译

### 方法一：作为 Feed 源（推荐）

在 OpenWrt 源码根目录的 `feeds.conf.default` 中加入：

```text
src-git custom https://github.com/QiuSimons/OpenWrt-Add.git
```

更新并安装：

```bash
./scripts/feeds update custom
./scripts/feeds install -a -p custom
```

### 方法二：直接克隆到 package 目录

```bash
git clone https://github.com/QiuSimons/OpenWrt-Add.git package/custom
```

---

## 目录结构

```text
OpenWrt-Add/
├── .github/workflows/
│   ├── Update_PKG.yml        # 定时同步上游源码 (每天 04:23 UTC+8 / 20:23 UTC)
│   ├── periodic-maintenance.yml # 周期维护：v2ray-geodata 与 AppDPI
│   ├── cleanup-caches.yml    # 构建完成（含失败、取消）后回收旧缓存
│   └── build-feed.yml        # 回归、编译、验证与签名发布
├── core/                     # 管理总目录 (构建脚本、离线补丁、规则与工具)
│   ├── scripts/              # 自动化同步主控及后处理脚本
│   │   ├── update.sh         # 主同步脚本 (支持全量与单包同步)
│   │   ├── packages.conf     # 普通插件清单 (按分类填写)
│   │   ├── custom.sh         # 需打补丁或从大仓提取子目录的特殊包
│   │   ├── fix_pkg_version.sh# Makefile 版本号规范化 (兼容 Alpine/apk 规范)
│   │   ├── move_to_services.sh # 统一将 VPN 菜单归入 Services
│   │   ├── create_acl.sh     # 自动补全缺少的 LuCI rpcd ACL 配置
│   │   ├── remove_upx.sh     # 清除 Makefile 中的 upx 指令
│   │   ├── apply_whitelist.sh# MosDNS / Passwall 直连白名单追加
│   │   ├── fix_relative_includes.sh # 修复 Makefile 相对 include 路径
│   │   ├── patch_singbox_tiny.sh # 配置 sing-box 默认编译变体为 tiny
│   │   ├── check.sh          # 本地与 CI 共用的回归入口
│   │   ├── resolve_sdk.sh    # 按主版本选取最新稳定版
│   │   ├── appdpi_data.py    # 数据来源、复用和自下载验证
│   │   ├── build_in_container.sh # SDK 容器内: feeds、defconfig 与 package/compile
│   │   ├── prebuild_host.sh  # runner 上交叉编译 Go/Rust 组件，免容器工具链引导
│   │   ├── apply_prebuilt.sh # 把预编译二进制注入 feed 的包 Makefile
│   │   ├── smart_fanout.py   # 产物按架构分发
│   │   └── verify_manifest.py# 包清单闸门：单包失败只告警，不阻塞其它插件更新
│   ├── patches/              # 离线补丁文件
│   ├── assets/               # 静态文件 (直连域名、闸门 allowlist、变体摘除清单)
│   └── tools/                # 路由器端独立运维工具 (clean-overlay.sh 等)
├── themes/                   # 主题与外观配置
├── apps/                     # 独立应用、驱动与后台服务
├── legacy/                   # 基于 luasrc/cbi 的旧版应用
└── invasive/                 # 需修改 OpenWrt 源码或内核的组件
```

---

## 日常维护

### 1. 新增普通插件
打开 `core/scripts/packages.conf`，在对应分类下添加一行：
```text
分类/目录名 | Git仓库地址 | 分支名(可选，默认留空)
```
例如：
```text
apps/luci-app-demo | https://github.com/example/luci-app-demo
```

### 2. 删除/禁用插件
注释 `core/scripts/packages.conf` 中的行只会**停止同步**。要从 feed 删除，还要删除原目录，并检查预编译清单及依赖。

### 3. 需要定制的插件
需要打 patch、改 Makefile、或者只从上游大仓库提取指定子目录的包（如 `imm_pkg`、`lede_pkg`、`OpenAppFilter`、`openwrt_helloworld` 等），处理函数写在 `core/scripts/custom.sh` 中。补丁文件统一放在 `core/patches/` 目录。

### 4. 本地测试

单包模式按包名或相对路径匹配；聚合包以处理函数为单位。只在新候选树中执行标准化，不扫描或修改无关包。
```bash
./core/scripts/update.sh --only luci-app-mosdns
```

运行完整同步：
```bash
./core/scripts/update.sh
```
单包失败返回非零。全量同步允许部分失败，逐包保留旧版并在摘要列出。部署时先把候选树放到同一文件系统，再备份、切换、检查结果。回滚失败立即停止并输出备份路径；不要提交遗留的 `sync-*`，请先恢复。不要并发运行两个本地同步进程。

### 5. 提交前检查

```bash
bash core/scripts/check.sh
```

需要 Linux、Bash、Python 3.9+、Go 1.22+、Git、patch 和常用 GNU 工具。安装 ShellCheck 时也会检查脚本。常规检查使用临时样例，不运行路由器部署逻辑。额外验证真实 SDK 时设置 `APPDPI_SDK_ARCHIVE` 和 `APPDPI_SDK_SHA256`（官方 x86_64 主机 SDK 归档及其发布摘要）。`ADD_TEST_APK` 可指定 SDK 的 apk 绝对路径。未提供的集成环境会明确跳过。

普通插件只改 `packages.conf`；特殊同步在 `custom.sh`。新预编译组件在 `core/assets/prebuilt-packages.conf` 登记输入和输出，在 `prebuild_host.sh` 写对应构建函数。清单同时驱动组件规划、构建顺序和注入，二进制内容计入 APK 指纹。

---

## 运维脚本

- `core/tools/clean-overlay.sh`：原根目录清理脚本。用于在 **OpenWrt 路由器** 上清理 `/overlay` 分区空间并保留关键配置。**切勿在电脑或开发环境上运行。**

---

## 二进制 APK 软件源与 ImageBuilder 使用

公开源使用稳定的架构目录，一次只允许一个 OpenWrt 主版本（默认 25）。手动输入 `openwrt_majors` 时填单个整数。正式构建和原生数据验证使用 `resolve_sdk.sh` 解析稳定版，下载 SDK 归档时校验发行摘要。

构建管线要点：

- 预编译组件由清单驱动，按架构在 runner 上构建。注入只修改临时 feed，不回写仓库。
- [ECMPilot](https://github.com/nxtrace/ECMPilot) 提供 `ecmp-optimizer` 和 `luci-app-ecmp-optimizer`，服务默认关闭。上游正式支持 x86_64，aarch64 为实验性支持。
  软件源安装只需选 `luci-app-ecmp-optimizer`，自动依赖核心，面板内置中英文。
  `bash core/scripts/update.sh --only ECMPilot` 用 Node.js 和 npm 构建面板，快照存放在 `apps/ECMPilot/src`。编译固件不需要 Node.js，CI 预编译核心和 LuCI RPC。
- `Periodic Maintenance` 每周一北京时间 02:37 统一维护 `v2ray-geodata` 发布号和 AppDPI 数据，手动可选 `all`、`v2ray-geodata` 或 `appdpi`。只合并成功项的变更，推送一次后派发一次 feed 构建；无变化不构建，部分失败仍标记为失败。
- appdpi 由 custom.sh 同步到 apps/appdpi，每天跟随上游源码与规则重生成 apps.json；容器内用 APPDFI_SRC_DIR=/feed/appdpi 编译快照，不再拉取上游。
  同步时按 `openwrt/*/Makefile` 中以 `$(DATA_VERSION)` 或 `${DATA_VERSION}` 开头的 `PKG_VERSION` 识别数据包，不依赖目录名。上游自行下载、生成或内置的同类包自动跟随整批刷新。打包副本还跟踪配方直接引用的 `scripts/`、`tools/` 文件和 `data-version.mk`，这些文件变化会使相关数据包的 APK 缓存失效。
  OUI、CDN、ZX 另需校验和留存数据，分别识别上游内置文件、脚本产物或已验证的原生下载。仅复用文件，不用旧目录覆盖新规则。生成脚本非零退出视为故障；脚本缺失或未提供某项时用独立 SDK 构建并检查该 APK。只有需要额外准备或校验载荷的包才需维护 `appdpi_data.py` 的 `PACKAGES` 和对应校验规则。
  `.data-refresh-date` 表示整批刷新日，数据包的 `.upstream-source-hash` 记录来源和各自版本日期，仅在打包副本设置 `DATA_VERSION`。单库补齐不抬高其他库版本。
- 其余包（含依赖目标内核 BTF 的 vmlinux-btf）在 OpenWrt SDK 容器内正常编译。
- SDK 使用 OpenWrt 原生 `CONFIG_CCACHE`，按架构和 SDK 版本复用插件及依赖的 C/C++ 编译结果，每组上限 512 MB。APK 全部命中时跳过编译；仅访问时间或 ccache 计数变化不触发上传。
- 验收分为正常、降级、拒绝三类。允许个别缺包并优先回填历史包；`core/assets/build-allow-missing.conf` 只豁免明确的缺失项。有效的指纹命中算当前产物，故障回填不算。清单为空、没有任何当前产物、损坏、未知架构、混入多个 SDK 或签名索引失败时拒绝发布。
- 分发读取 SDK 的 APK 元数据，不按目录猜架构。`all` / `noarch` 在同一 SDK 的多个架构重复构建时，按来源路径排序选择第一份；专用包不得覆盖已有产物。

### 缓存生命周期

- 预编译先恢复对应架构最近的二进制，再按每个组件的来源、构建函数及工具链版本判断是否重建。Go 和 Rust 只在对应组件缺失时恢复依赖，honk 命中时不启动 Zig。
- 两架构共享 Go 模块下载和 Cargo 的 `.crate` 归档，不合并解压树、可变索引或 Git 工作目录。两个 runner 只交付新增文件；单一合并任务按相对路径和内容去重，基线不一致或同名不同内容时不覆盖共享缓存。冷启动时并行 runner 仍可能同时下载同一缺失依赖。
- Zig 安装包由 setup-zig 共享；Zig 编译目录按目标架构和 `zig version` 返回的实际版本隔离。OpenWrt 的 `dl` 可能含同名不同内容的归档，和 APK、ccache 一样保持 SDK + 架构隔离。
- GitHub 缓存不可原地修改。用前缀恢复，在本地增量更新，内容未变不上传；变化时保存完整新快照，旧代暂时保留。`Clean build caches` 仅由本仓库 master 的编译工作流结束事件触发，没有定时任务。按创建时间保留每个已知兼容族最新一份非空缓存，不动其他分支和未知键。
- 只读试算：已配置 `GH_TOKEN` 后运行 `python3 core/scripts/prune_actions_cache.py --repo QiuSimons/OpenWrt-Add --ref refs/heads/master`，默认不执行删除。

### 1. 路由器在线安装

在运行新版 OpenWrt（使用 apk 包管理器）的路由器上执行：

```bash
# 导入源公钥
wget -qO /etc/apk/keys/custom-feed.rsa.pub https://qiusimons.github.io/OpenWrt-Add/keys/custom-feed.rsa.pub

# 添加源配置 (自动匹配当前硬件架构目录)
echo "https://qiusimons.github.io/OpenWrt-Add/$(apk --print-arch)" > /etc/apk/repositories.d/custom-feed.list

# aarch64 cortex 设备启用通用源（一次性）
grep -qx aarch64_generic /etc/apk/arch 2>/dev/null || echo aarch64_generic >> /etc/apk/arch
echo "https://qiusimons.github.io/OpenWrt-Add/aarch64_generic" >> /etc/apk/repositories.d/custom-feed.list

# 更新并安装
apk update
apk add <包名>
```

> [!TIP]
> - 若全新路由器提示 SSL/TLS 证书错误，可先安装基础证书库：`apk add --allow-untrusted ca-bundle`，或使用 `wget --no-check-certificate`。
> - 浏览器亦可直接访问 [https://qiusimons.github.io/OpenWrt-Add/](https://qiusimons.github.io/OpenWrt-Add/) 查看各架构包清单及索引状态。

### 2. ImageBuilder 离线打包

前往 [Releases 页面](https://github.com/QiuSimons/OpenWrt-Add/releases/tag/latest-packages) 下载 [`openwrt-add-apks-bundle.tar.gz`](https://github.com/QiuSimons/OpenWrt-Add/releases/download/latest-packages/openwrt-add-apks-bundle.tar.gz)：

```bash
# 解压至 ImageBuilder 的 packages 目录
tar -xzf openwrt-add-apks-bundle.tar.gz -C packages/

# 打包固件时直接在 PACKAGES 参数中填入包名
make image PROFILE="<目标设备Profile>" PACKAGES="<插件名1> <插件名2>"
```
