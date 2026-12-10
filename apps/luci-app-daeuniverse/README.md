# luci-app-daeuniverse

OpenWrt 透明代理 LuCI 插件，包含两个核心包：**honk**（`honk-core`，默认）与 **dae**（`olicesx/dae` 的 `kdae` 分支）。两者共用一套 UCI 配置，内置 Doona 面板。

## 软件包

| 包 | 内容 |
| --- | --- |
| `luci-app-daeuniverse` | LuCI 界面、服务脚本、热插拔、RPCD、默认配置与 Doona 面板 |
| `honk` | 从 `daeuniverse/honk` `main` 指定 commit 编译的 `/usr/bin/honk-core` |
| `dae` | 从 `olicesx/dae` `kdae` 指定 commit 编译的 `/usr/bin/dae` |

支持 `x86_64` 与 `aarch64_generic`。包版本为 `YYYY.MM.DD~<commit>`，两个核心的二进制版本号取上游 7 位短 commit。

## 配置文件结构

两个核心共用 UCI 配置 `/etc/config/daeuniverse`、服务 `/etc/init.d/daeuniverse` 与日志 `/var/log/daeuniverse/daeuniverse.log`，各自使用一套原生配置目录：

```text
/etc/daeuniverse/
├── doona/                        # Doona 面板静态资源（两个核心共用）
├── honk/                         # honk 配置
│   ├── config.dae                # 主配置（global、data_dir、assets、include）
│   ├── config.d/
│   │   ├── node.dae              # 节点、订阅与分组（默认 policy: score）
│   │   ├── route.dae             # 分流规则
│   │   ├── dns.dae               # DNS（client_subnet: auto）
│   │   └── api.dae               # experimental.native_api
│   └── state/                    # 运行状态与 honk.db
└── dae/                          # dae (kdae) 配置
    ├── config.dae                # 入口文件（include config.d/*.dae + api.dae）
    ├── api.dae                   # 根段 api { ... }
    └── config.d/
        ├── global.dae
        ├── subscription.dae
        ├── node.dae
        ├── group.dae
        ├── routing.dae
        └── dns.dae
```

## 内核需求

- **honk** 运行依赖：`kmod-sched-core`、`kmod-sched-bpf`、`kmod-veth`、`kmod-nft-queue`、`v2ray-geoip`、`v2ray-geosite`、`ca-bundle`，以及内核 BTF（或 `vmlinux-btf`）。
- **dae (kdae)** 运行依赖：`kmod-sched-core`、`kmod-sched-bpf`、`kmod-veth`、`v2ray-geoip`、`v2ray-geosite`、`ca-bundle`，以及内核 BTF（或 `vmlinux-btf`）；不需要 AF_XDP 或 `kmod-nft-queue`。
- 自编译 OpenWrt 固件内核建议开启：`CONFIG_KERNEL_CGROUP_BPF=y`、`CONFIG_KERNEL_BPF_EVENTS=y`、`CONFIG_KERNEL_KPROBES=y`、`CONFIG_KERNEL_KPROBE_EVENTS=y`、`CONFIG_KERNEL_DEBUG_INFO_BTF=y`。

## 编译

### 1. 预编译 `honk-core`

需要 Rust、`zig`、`bpf-linker`、`cargo-zigbuild`、`clang`、`llvm` 与 `file`。`honk/honk_toolchain.sh` 按 honk 的 commit 读取 bpf-linker 版本和校验和，CI 使用最新版 Zig。

```bash
./honk/build_honk_core.sh x86_64
./honk/build_honk_core.sh aarch64_generic
```

### 2. 预编译 `dae`（kdae）

需要 Go `1.26.10+`（或 `GOTOOLCHAIN=auto`）、`clang`、`llvm-strip` 与 `file`：

```bash
./dae/build_dae_core.sh x86_64
./dae/build_dae_core.sh aarch64_generic
```

两个核心包均使用预编译二进制。复用产物时须保留对应 `.stamp`；脚本核对源码、架构、构建参数、脚本摘要与二进制 SHA-256，并检查静态 ELF。校验不通过时重新构建，需要上述工具链和网络。
从源码编固件时，先预编译所需核心；也可直接安装 release 提供的 `.ipk` / `.apk`。

### 3. 编译 OpenWrt 包

```bash
git clone https://github.com/QiuSimons/luci-app-daeuniverse package/daeuniverse
make menuconfig   # Network -> Web Servers/Proxies -> luci-app-daeuniverse
make package/honk/compile V=s
make package/dae/compile V=s
make package/luci-app-daeuniverse/compile V=s
```

在 `menuconfig` 中取消 `DAEU_WITH_HONK` 或 `DAEU_WITH_DAE` 可只打包一个核心。仅安装 dae 时，首次启用前在全局设置中选择 dae。每个核心的默认预编译输出只保留最后一次构建的架构；需要同时保存两个架构时，用第二个参数指定不同输出路径。

## CI 缓存

CI 按目标架构分别保存 Zig 编译缓存，每组只保留创建时间最新的一份；Zig 编译器下载包按宿主架构保留最新一份。SDK 的下载、签名与校验和验证、解压在 Docker 构建阶段完成，初始化后的镜像由上游 Action 的 GitHub Actions 缓存复用，运行时不再重复初始化。

SDK 按目标架构和 OpenWrt 大版本分组（24 与 25 分开），每组只保留最新的一份缓存索引；镜像引用的共享数据层需要一起保留。旧版 SDK 的数据层由 GitHub 按未访问时间淘汰。清理在所有缓存生产任务及其 post 步骤完成后执行，新缓存上传失败时保留原有最新项。同一 ref 的工作流串行执行；其他 ref 和未识别的缓存不会删除。旧的共享 Zig 缓存保留最新一份，直到两个架构都已保存对应版本的新缓存后移除。

手动检查或清理（需要带 Actions 缓存权限的 `GH_TOKEN`）：

```bash
python3 scripts/prune_ci_caches.py --repo QiuSimons/luci-app-daeuniverse --ref refs/heads/master
# 确认预览后应用；不传 --apply 只预览
python3 scripts/prune_ci_caches.py --repo QiuSimons/luci-app-daeuniverse --ref refs/heads/master --apply
```

GitHub 会淘汰超过 7 天未访问的缓存；仓库额度不足时也可能提前淘汰，命中缓存不会永久占用空间。

## Honk 配置布局

全局设置支持“合并配置”和“拆分配置”，`config.d/api.dae` 始终独立。

- 合并：其他生效配置写入主文件，隐藏 DNS、节点和路由编辑页。
- 拆分：DNS 写入 `dns.dae`，节点、订阅和分组写入 `node.dae`，路由写入 `route.dae`，其余段落留在主文件，并恢复对应编辑页。

段落顺序保留，不按名称去重；转换生成的非 API 文件会统一为四空格缩进，行内内容不变。操作前先保存或撤销页面修改；转换后点击“重载并刷新”。写入失败会回滚，重载失败会保留错误和备份路径。

备份最多 3 份、合计 16 MiB，超限时删除最早的备份，包括失败转换的备份。单份备份超限或清理失败时停止转换。

仅支持默认路径下的 Honk 文件配置，不支持数据库模式、外部或嵌套 include；无法转换时会报错。

## Doona 控制面板

![Doona 控制面板](PIC/PIC.jpg)

Doona 静态资源随 `luci-app-daeuniverse` 安装到 `/etc/daeuniverse/doona`，两个核心的原生 API 默认指向该目录。

两个核心默认监听 `0.0.0.0:9527`，固定 secret 为 `dae114514`。

在 LuCI 的「控制面板」页选择面板类型。全局设置提供同一页面的入口。

面板下载依赖 `curl` 和 InfoZIP `unzip`，通过公开 release 页面读取实际资源链接。

DAE 托管编辑要求入口仅包含 `config.d/*.dae` 和 `api.dae` 两个相对 include；其他布局请使用核心原生管理方式。Honk 没有离线完整配置校验命令，插件只校验 API 字段。重载后请检查服务日志，确认核心接受了新配置。

## 更新上游版本

在开发主机运行以下脚本更新核心版本和面板资源：

```bash
./scripts/update_honk_version.sh
./scripts/update_dae_version.sh
./scripts/update_doona.sh
```
