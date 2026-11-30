# luci-app-daeuniverse

OpenWrt 透明代理 LuCI 插件，包含两个核心包：**honk**（`honk-core`，默认）与 **dae**（`olicesx/dae` 的 `kdae` 分支）。两者共用一套 UCI 配置，内置 Doona 面板。

## 软件包

| 包 | 内容 |
| --- | --- |
| `luci-app-daeuniverse` | LuCI 界面、`/etc/init.d/daeuniverse` 服务脚本、`98-daeuniverse` 热插拔、RPCD 服务、`honk`/`dae` 默认配置与 Doona 面板（`DAEU_WITH_HONK` / `DAEU_WITH_DAE` 条件依赖，默认启用） |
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

需要 Rust、`zig`、`bpf-linker`、`cargo-zigbuild`、`clang`、`llvm` 与 `file`。`honk/honk_toolchain.sh` 按 honk 的 commit 读取工具链版本。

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

`dae/Makefile` 与 honk 一样打包 `dae/files/dae.bin`：文件存在时直接使用，CI 与 release 走这条路径；不存在时由 `build_dae_core.sh` 在构建主机上编译，需要上面的工具链和网络。旧的 `bpf-headers` 源码路径已删除，选中 `dae` 时不依赖构建树的 LLVM 工具链。
从裸仓库编固件时，先执行上面的命令生成 `dae/files/dae.bin`，或直接安装 release 里的 `.ipk` / `.apk`。

### 3. 编译 OpenWrt 包

```bash
git clone https://github.com/QiuSimons/luci-app-daeuniverse package/daeuniverse
make menuconfig   # Network -> Web Servers/Proxies -> luci-app-daeuniverse
make package/honk/compile V=s
make package/dae/compile V=s
make package/luci-app-daeuniverse/compile V=s
```

在 `menuconfig` 中取消 `DAEU_WITH_HONK` 或 `DAEU_WITH_DAE` 可只打包一个核心。

## Doona 控制面板

![Doona 控制面板](PIC/PIC.jpg)

Doona 静态资源随 `luci-app-daeuniverse` 安装到 `/etc/daeuniverse/doona`，两个核心的原生 API 默认指向该目录。

## 更新上游版本

```bash
./scripts/update_honk_version.sh
./scripts/update_dae_version.sh
./scripts/update_doona.sh
```
