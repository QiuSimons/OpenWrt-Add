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
│   │   ├── dns.dae               # DNS（Tier 2 管线，client_subnet: auto）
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

## Honk DNS（Tier 2）

Honk 默认 DNS 使用上游新版 Tier 2 管线（`cache {}`、`resolver {}` 与平铺 `routing {}`）；`dae (kdae)` 仍使用其兼容的 Tier 0 写法，两套 `dns.dae` 相互独立，不能把 Tier 2 语法直接抄到 dae。

默认行为：

- `qtype(https, svcb)` 返回 `NODATA`；`geosite: gfw` 直接交给 `remote`；`geosite: private` 直接交给本机 `local`（`127.0.0.1:53`，跳过代理）。其余域名走 `smart_cn: fallback(local, remote, accept: resp_ip(geoip: cn))`：先查本地，只有应答包含 `geoip: cn` 地址才接受，否则回退 `remote` 重新解析。
- 相比旧版 `request`/`response` 两级规则，本地返回 `NXDOMAIN`、`SERVFAIL` 等不可用应答时也会回退 `remote`，因此对本地污染或临时失败更稳；代价是真正的本地否定应答会多一次远端查询。
- `cache` 显式保留旧配置的隐式默认：`size: 50000`（修改有效容量需重启）与 `ttl: 600`（固定 TTL 600 秒）。新版 `cache {}` 默认 `ttl: 0`，即遵循上游报文 TTL；若更看重 CDN 就近与地址新鲜度，可改为 `ttl: 0`，代价是上游查询量可能增加。
- `client_subnet: auto` 保持不变：只有最终走直连的解析尝试才追加 ECS，经代理的尝试不注入；客户端自带的 ECS 不会被覆盖。
- SVCB 与 HTTPS 一同拦截是相对旧模板的有意收紧，用于减少客户端借服务绑定/ECH 记录绕过地址分流；若需完全复刻旧行为，可将该行改回 `qtype(https) -> reject(nodata)`。

可选调优（默认不启用，按线路实测取舍）：

- 抗干扰与连接复用：将 `remote` 改为 `remote: 'https://dns.google/dns-query' -> proxy`（上游推荐的 DoH 写法），可避免明文 53 端口并复用 HTTP/2 连接；会增加 TLS 开销，且要求代理组名为 `proxy`、出口能正常访问 Google。
- 降低长尾延迟：可在 `fallback` 中给国内解析增加 `wait: 150ms` 的备用上游，或使用 `parallel` 对冲；会增加额外查询，且公共 DNS 看不到 dnsmasq 的本地记录/自定义转发，因此默认仍只把 `local` 作为国内入口。

`dns.dae` 在包的 conffiles 中，升级包不会覆盖设备上已有的自定义配置；已有设备需要手动同步新配置并重载服务（改动 `cache.size` 或 `dns.bind` 时需重启）。

## 内核需求

- **honk** 运行依赖：`kmod-sched-core`、`kmod-sched-bpf`、`kmod-veth`、`kmod-tun`、`kmod-nft-queue`、`v2ray-geoip`、`v2ray-geosite`、`ca-bundle`，以及内核 BTF（或 `vmlinux-btf`）。
- **dae (kdae)** 运行依赖：`kmod-sched-core`、`kmod-sched-bpf`、`kmod-veth`、`v2ray-geoip`、`v2ray-geosite`、`ca-bundle`，以及内核 BTF（或 `vmlinux-btf`）；不需要 AF_XDP 或 `kmod-nft-queue`。
- 自编译 OpenWrt 固件内核建议开启：`CONFIG_KERNEL_CGROUP_BPF=y`、`CONFIG_KERNEL_BPF_EVENTS=y`、`CONFIG_KERNEL_KPROBES=y`、`CONFIG_KERNEL_KPROBE_EVENTS=y`、`CONFIG_KERNEL_DEBUG_INFO_BTF=y`。

### honk TUN 端点模式

预编译的 `honk-core` 已包含 `ebpf` 功能集和 TUN 数据路径，但 TUN 是独立的 L3 端点模式，不是给现有 TC 配置加一个开关：

- **不要沿用 TC 的网卡配置。** 去掉所有 include 中的 `global.lan_interface`、`global.wan_interface`，显式设置 `global.nfqueue_enable: false`，再配置 `datapath { tun { ... } }`。TUN 不捕获 LAN 转发流量，也不使用 `dae0`/`daens`。字段与路由要求以上游的 [全局与数据路径配置参考](https://github.com/daeuniverse/honk/blob/main/doc/zh/reference/global.md#linux-tun-endpoint) 为准。
- **内核与 sysctl。** `/dev/net/tun` 由本包的 `kmod-tun` 依赖提供。启用 IPv4 TUN 前，操作者须将 `net.ipv4.conf.all.rp_filter` 设为 `0` 或 `2`；honk 不会写入这个全局值，严格模式 `1` 会拒绝启动。
- **进程名规则。** 路由中的 `pname(...)` 在 TUN 下要求 `host_facts: true` 和 `queues: 1`（`ebpf` 构建已带 `packet-ebpf`）；`host_facts` 还要求内核时间命名空间可用，自编译固件请开启 `CONFIG_KERNEL_TIME_NS=y`。上游当前版本会检查时间命名空间和单调时钟偏移；接口缺失时同样报 `Host requires zero current monotonic offset`。无法使用 `host_facts` 的主机须先移除 `pname(...)` 规则，`mac(...)` 和非零路由 mark 在 TUN 下不可用。
- **路由拓扑预检。** 上游对现有 RPDB 规则和 main/local 路由有严格限制，不满足时会在创建 TUN 前退出。常见原因包括额外策略规则（例如其他组网软件的 IPv6 规则）、经未支持的虚拟接口的 main 路由，以及缺少可用默认路由/源地址。对应日志为 `TUN resource preflight`，不要把它误判为二进制缺少 TUN 支持。切换后检查服务日志中的 `TUN datapath ready`，不能仅凭进程存在判断已就绪。

## 编译

### 1. 预编译 `honk-core`

需要 Rust、`zig`、`bpf-linker`、`cargo-zigbuild`、`clang`、`llvm` 与 `file`。`honk/honk_toolchain.sh` 按 honk 的 commit 读取 bpf-linker 版本和校验和，CI 固定使用最近验证过的 Zig 0.17.1。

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

### 4. 本地回归检查

在 Linux 仓库根目录运行 `bash scripts/check.sh`，需要 Bash、Node.js 18+、Git、静态 C 编译环境、`file` 和可创建独立挂载命名空间的 `unshare`。有 `ucode` 时也会运行 API 重建测试。DNS 测试只操作隔离命名空间中的临时挂载，不操作主机的 DNS。

两个构建脚本都需要仓库中的 `scripts/core_build.sh`，请保留完整的仓库目录结构。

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

面板下载依赖 `curl` 和 InfoZIP `unzip`。Doona 自动更新优先使用 GitHub Releases API（OpenWrt 使用自带的 `jsonfilter`，开发主机可用 `jq`），不可用时回退到发布网页。两条路径最多各读取 3 页，按版本号选择有对应安装包的最高版本，包含预发布版。标准版和 Lite 分开选择。

自动更新会拒绝低于已识别本地版本的安装包。旧面板从入口 JS 识别版本；无法识别时首次更新以发布标签为准。需要主动回退时，请在 LuCI 手动指定压缩包地址。

DAE 托管编辑要求入口仅包含 `config.d/*.dae` 和 `api.dae` 两个相对 include；其他布局请使用核心原生管理方式。Honk 没有离线完整配置校验命令，插件只校验 API 字段。重载后请检查服务日志，确认核心接受了新配置。

## 更新上游版本

在开发主机运行以下脚本更新核心版本和面板资源：

```bash
./scripts/update_honk_version.sh
./scripts/update_dae_version.sh
./scripts/update_doona.sh
```
