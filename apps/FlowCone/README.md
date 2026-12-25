# FlowCone

基于 eBPF TCX 的 Linux / OpenWrt 双栈 UDP Full-Cone NAT。

## 概述

FlowCone 在 WAN 接口的 TCX 入站和出站链执行 UDP 地址转换，提供 RFC 4787 定义的端点无关映射与过滤（EIM/EIF）。数据面使用 `aya-ebpf`，守护进程使用 `aya`。

支持独立运行和 OpenWrt 包安装；OpenWrt 使用 procd 管理服务，提供 LuCI 配置页面。

## 功能

- **UDP Full-Cone NAT**：
  - **EIM (Endpoint-Independent Mapping)**：同一内网 IP:Port 在映射有效期内使用相同的公网端口。
  - **EIF (Endpoint-Independent Filtering)**：映射接受任意外部端点的 UDP 报文；转发仍受防火墙规则限制。
  - **端口保持**：优先使用内网源端口；该端口不可用时优先选择相同奇偶性的空闲端口。
  - **ICMP / ICMPv6 差错翻译**：翻译引用 UDP 报文的 ICMP 差错，支持 UDP traceroute 和路径 MTU 发现。
- **双栈支持**：
  - IPv4 Full-Cone NAT（默认启用）。
  - IPv6（默认关闭）：默认仅对 ULA（`fc00::/7`）执行 NAT66，原生 GUA 直通。确认系统已有覆盖当前 WAN 全部 UDP 源的 IPv6 masquerade 规则后，自动对 GUA 执行 NAT66；无法确认时维持 ULA 模式。
- **防火墙与路由协议栈兼容**：
  - **Software Flowtable**：TC Ingress 执行 DNAT、TC Egress 执行 SNAT，出入 Netfilter 协议栈呈现对称五元组，支持内核软件流表加速。
  - **防火墙集成**：OpenWrt 环境自动注入 `table inet fw4` 并在 `/usr/share/nftables.d/chain-pre/` 与 `/etc/nftables.d/flowcone.nft` 持久化；通用 Linux 自动探测注入 `nat` 与 `filter` 链。
  - **失效回退**：守护进程定期续期防火墙规则；退出或异常终止后恢复系统 Masquerade。
- **链路类型**：支持裸 Ethernet、802.1Q/802.1ad VLAN、PPPoE 及 RAWIP/TUN/WireGuard 接口。其他 ARPHRD 类型（如 SIT/GRE/IPIP 隧道）保持 NAT 关闭，日志会打印实际 type。
- **与其他 BPF 程序共存**：挂载于 TCX 链尾并定期检查挂载状态，保留已有报文标记；可用 `--bypass-mark` 排除指定标记的流量。

## 数据流向

```text
入站 (WAN Ingress):
  外部报文 (dst: WAN_IP:Port)
    └─► TCX Ingress (EIF 查表 DNAT -> LAN_IP:Port, 标记 mark 0x00800000)
          └─► Netfilter / Software Flowtable / 路由
                └─► 发往 LAN 主机

出站 (WAN Egress):
  LAN 报文 (src: LAN_IP:Port)
    └─► 路由 / Netfilter / Software Flowtable
          └─► TCX Egress (EIM 查表/建表 SNAT -> WAN_IP:Port)
                └─► 物理网卡发往 WAN
```

## 系统要求

- **体系结构**：64 位 Linux，支持 `x86_64`、`aarch64` 和 `riscv64`。
- **内核版本**：Linux 6.6 或更新版本，推荐 6.12+。优先使用 TCX；TCX 不可用时回退到 clsact。
- **内核配置**：
  - `CONFIG_BPF=y`
  - `CONFIG_BPF_SYSCALL=y`
  - `CONFIG_NET_CLS_ACT=y`
  - （仅加载 CO-RE 程序时需要）内核 BTF (`CONFIG_DEBUG_INFO_BTF=y`) 或通过 `--btf` 指定外挂 BTF；当前数据面不需要内核 BTF。
- **系统工具**：`nftables`。

## 编译与安装

### 1. 宿主机环境准备 (Ubuntu / Debian)

```bash
# 安装基础编译工具与 musl
sudo apt-get update
sudo apt-get install -y build-essential musl-tools

# 安装 Rust 与目标工具链
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup target add x86_64-unknown-linux-musl
rustup target add aarch64-unknown-linux-musl

# （可选）若需重新编译 eBPF 数据面：
sudo apt-get install -y llvm
rustup toolchain install nightly
rustup component add rust-src --toolchain nightly
cargo install bpf-linker
```

仓库包含预编译 eBPF 程序。未修改数据面时，用稳定版 Rust 编译守护进程即可。

### 2. 独立编译守护进程与 eBPF 数据面

```bash
# 修改数据面后，先更新嵌入的 eBPF 程序
cargo xtask build-ebpf --release

# 编译 x86_64 静态二进制
cargo build --release --locked -p flowcone-daemon --target x86_64-unknown-linux-musl

# 使用 aarch64 musl 交叉工具链
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-gcc \
cargo build --release --locked -p flowcone-daemon --target aarch64-unknown-linux-musl
```

编译产物位于 `target/<target-triple>/release/flowcone`。

### 3. OpenWrt 源码树打包

将源码目录复制到 OpenWrt 包目录（`luci-app-flowcone` 依赖 `flowcone` 与 `nat6`）：

```bash
cp -r openwrt/flowcone package/flowcone
cp -r openwrt/nat6 package/nat6
cp -r openwrt/luci-app-flowcone package/luci-app-flowcone

make menuconfig
# Network -> Routing and Redirection -> <M> flowcone
# Network -> <M> nat6
# LuCI -> Applications -> <M> luci-app-flowcone

make package/flowcone/compile V=s
make package/nat6/compile V=s
make package/luci-app-flowcone/compile V=s
```

*注：OpenWrt 24.x 产物为 `.ipk`（通过 `opkg install` 安装），OpenWrt 25.x 产物为 `.apk`（通过 `apk add --allow-untrusted` 安装）。*

## 配置与运行

### 命令行参数

```text
FlowCone — Dual-Stack UDP Full-Cone NAT for Linux
Usage: flowcone [OPTIONS]

Options:
  -i, --iface <IFACE>        WAN interface (default: wan)
  -b, --btf <PATH>           Path to vmlinux BTF (optional, if CO-RE is used)
      --enable-v4 <1|0>      Enable IPv4 Full-Cone NAT (default: 1)
      --enable-v6 <1|0>      Enable IPv6 Full-Cone NAT (auto-adaptive, default: 0)
      --min-port <PORT>      Port pool start (default: 1024)
      --max-port <PORT>      Port pool end (default: 65535)
      --timeout <SEC>        Binding timeout in seconds (120..604800, default: 120)
      --interval <SEC>       Expiry scheduler tick in seconds (default: 5)
      --bypass-mark <VAL[/MASK]> Mark filter to bypass FlowCone (e.g. 0x1/0x1)
      --mark <VAL>           Inbound DNAT mark (default: 0x00800000)
      --manage-nft <1|0>     Manage firewall nftables rules automatically (default: 1)
  -v, --verbose              Verbose output
  -V, --version              Show version
  -h, --help                 Show help
```

`--iface` 按 Linux 接口名约束校验，长度最多 15 字节，支持 `wan+1`、UTF-8 名称和字面 `*`。受 nftables 文本格式限制，当前拒绝含双引号的名称，以及同时包含反斜线且以 `*` 结尾的名称；其余反斜线按字面匹配。

### OpenWrt 服务配置

配置文件位于 `/etc/config/flowcone`：

```uci
config flowcone 'config'
	option enable_v4 '1'
	option enable_v6 '0'
	option interface 'wan'
	option advanced '0'
	# 当 option advanced '1' 时，以下高级选项生效：
	# option min_port '1024'
	# option max_port '65535'
	# option timeout '120'
	# option interval '5'
	# option manage_nft '1'
	# option bypass_mark '0x1'
	# option mark '0x00800000'
```

服务管理命令：

```bash
/etc/init.d/flowcone start      # 启动服务
/etc/init.d/flowcone stop       # 停止服务并清理规则
/etc/init.d/flowcone restart    # 重启服务
/etc/init.d/flowcone enable     # 设置开机自启
```

安装 `luci-app-flowcone` 后，可在 OpenWrt Web 界面通过 **网络 -> FlowCone** 配置服务并查看状态。

## 注意事项与已知限制

- **协议覆盖范围**：FlowCone 转换 UDP 及引用 UDP 的 ICMP/ICMPv6 差错报文（RFC 5508）。TCP 和普通 ICMP 请求由系统 Netfilter/fw4 处理。
- **硬件流表卸载（PPE）**：自动管理 nft 时，FlowCone 会把 OpenWrt 默认的 TCP/UDP 混合卸载规则在原位置收窄为 TCP，并重建流表以清除已有 UDP 硬件流。正常停止会恢复原规则；fw4 重载会重新应用分流；事务失败时暂时停用 UDP 翻译并重试。只接管标准规则且无额外流表引用的情况，无法确认时保持保护。强制终止可能让 TCP-only 规则留到下次 fw4 重载。尚无 PPE 真机实测，欢迎[反馈](https://github.com/QiuSimons/FlowCone/issues)。
- **Hairpin NAT**：当前未在 LAN 侧网络接口配置 TC 入口，未实现 RFC 4787 REQ-9 要求的局域网回流（Hairpin）。从局域网内直接访问本路由器 WAN 口公网 IP 及映射端口不会经过 FlowCone 转换。
- **IP 分片**：每个方向、每个协议族最多缓存 4096 个分片映射。缓存满时，新分片映射可能建立失败。没有有效缓存时，先于首片到达的后续分片无法转换，不满足 RFC 4787 REQ-14 的乱序分片要求。
- **映射容量**：默认端口池为 1024–65535，每个协议族最多提供 64,512 个候选 UDP 端口，实际可用数量还需扣除本地保留端口。普通 GC 不暂停其他新映射的创建；回收中的端口暂不可用，端口池或分片缓存耗尽时会丢弃无法建立映射的报文。

## 开发与回归

修改映射、GC 或防火墙前，请查看[状态归属、关键不变量与分层测试入口](docs/invariants.md)。

## 许可证

[GPL-3.0-or-later](LICENSE)。
