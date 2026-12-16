# OpenWrt VC100

VC100 核心包和 LuCI 管理界面。使用上游 [Docker 镜像](https://hub.docker.com/r/joaoeraphaela624/vc100) 中的静态 Go 程序，路由器无需 Docker。

支持 `x86_64` 和 `aarch64`。CI 默认使用最新稳定的 OpenWrt 25.x，为 `x86_64`、`aarch64_generic` 构建安装包；其他 ARM64 子架构可使用对应设备的 SDK 本地构建。核心不含源码，封装代码采用 MIT 许可证，上游二进制的再分发许可尚未明确。

## 构建

已有配置好的 SDK 或 OpenWrt 构建树：

```sh
bash scripts/build-local.sh /path/to/openwrt 2
```

脚本复用现有工具链、依赖和 LuCI feed，退出时恢复 `.config`、`.config.old` 并移除临时包链接。产物位于 `dist/local-<架构>-<格式>/`。

下载官方 SDK 构建：

```sh
python3 scripts/build-sdk.py --arch x86_64
python3 scripts/build-sdk.py --arch aarch64_generic
```

需要 Linux x86-64 主机及 OpenWrt SDK 构建依赖（编译工具链、Git、Python 3、rsync、unzip、zstd 等）。默认选择最新稳定的 25.x，也可用 `--major 24` 选择 24.x，或用 `--sdk 25.12.6` 指定版本。SDK 下载后校验 SHA256，产物位于 `dist/<架构>-openwrt-<版本>/`。24.x 生成 IPK，25.x 生成 APK。

手动集成时，将 `vc100/`、`luci-app-vc100/` 放入 OpenWrt 的 `package/`，安装 LuCI feed 后选择并编译：

```sh
make menuconfig
make package/vc100/compile V=s
make package/luci-app-vc100/compile V=s
```

构建主机需要 Python 3；路由器不需要。核心包从固定镜像 digest 提取程序，下载缓存位于 SDK 的 `dl/vc100/`。

## 使用

安装与固件版本、包架构匹配的核心包、LuCI 包和可选中文包，在「服务 → VC100」启用并保存应用。点击「查看管理员令牌」登录控制台，AP、SSID、漫游等设置在原版界面完成。

日志页每 3 秒刷新；“清空日志”清除本次查看的历史内容，后续新日志继续显示，不删除系统日志。

服务默认关闭，以独立 `vc100` 用户运行。默认监听 `0.0.0.0`，管理端口为 TCP `36431`，AP 通信端口为 UDP `5246`。按网络需要配置防火墙；跨网段发现可使用 DHCP Option 138 指定控制器 IPv4。

接入的路由器可能自动切换瘦模式并关闭 DHCP，请勿直接用主路由测试。

HTTP LuCI 可直接内嵌控制台，HTTPS LuCI 需要 HTTPS 面板地址。反向代理建议使用独立域名，从 `/` 代理页面和 API，保留 gzip 请求、响应头并允许 LuCI 嵌入。通过端口转发访问时，面板端口也需可达。

## 数据与令牌

默认数据目录为 `/etc/vc100/data`，保存 SQLite、证书和自动生成的令牌。修改目录不会迁移旧数据，已有文件需允许 `vc100` 用户读写。历史采样会持续写盘，空间有限时建议使用外部持久存储。

管理员令牌留空时由程序自动生成；也可在设置中指定至少 8 个字符的令牌。配置文件权限为 `0600`，数据目录为 `0700`。自定义令牌属于 UCI 配置，拥有该配置读取权限的 LuCI 账号也能读取；自动生成的令牌通过需要写权限的 RPC 获取。密码输入框只遮挡显示，不隔离权限。

`/etc/config/vc100` 在包升级时保留，`/etc/vc100/` 加入 sysupgrade 备份列表。备份前停服，保存完整数据目录与 UCI 配置；自定义目录需另行备份。备份包含令牌、证书和网络配置，应按敏感文件保管。回退时恢复对应版本的数据。

## 自动更新

```sh
python3 scripts/update-image.py --check  # 有更新时退出 2
python3 scripts/update-image.py          # 验证两个架构后更新版本记录
```

版本记录位于 `vc100/upstream.json`、`vc100/version.mk`。检查依据为 `latest` 的镜像索引 digest，提取使用固定平台 manifest，校验镜像层、程序 SHA256、CPU 架构及静态 Go 构建信息。版本号使用检测时间（UTC）。

本目录应作为 GitHub 仓库根目录，保留 `.github/`。推送至默认分支后构建并发布 GitHub Release；Actions 手动运行时可通过 `openwrt_majors` 选择版本，默认 `25`，也支持 `24 25`。

CI 与 FlowCone、luci-app-honk 一样使用官方 `openwrt/gh-action-sdk` 和 `docker.io/openwrt/sdk:<架构>-<版本>` 容器，由官方 action 初始化 feeds、安装依赖并编译，不使用本地下载 SDK 脚本。发布前校验当前版本的核心包、LuCI 包和中文包均已生成。

Release 按封装包版本命名，例如 `VC100 0.1.0-r6`，标签为 `vc100_0.1.0-r6`。安装包名附带架构和实际 OpenWrt 版本；LuCI 和中文包与架构无关，每个 OpenWrt 版本只发布一份。Release 同时提供 `SHA256SUMS` 和 `upstream.json`。核心包版本保留镜像记录时间，用于升级比较。

定时任务每 6 小时检查镜像；有更新时递增封装包修订号，两架构构建成功后提交版本记录并发布 Release。Actions 需要仓库 contents 写权限；受保护分支需允许自动更新提交。

已通过 x86-64 APK 构建、OpenWrt 25.12.6 部署及启动/API/RPC 检查，以及两架构的程序提取校验；真实 AP 接入、ARM64 安装包和完整 CI 矩阵尚待验证。
