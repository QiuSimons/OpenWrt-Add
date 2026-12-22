# OpenWrt VC100

VC100 核心包和 LuCI 管理界面，支持 `x86_64`、`aarch64`。核心程序取自[上游 Docker 镜像](https://hub.docker.com/r/joaoeraphaela624/vc100)，路由器无需安装 Docker 或 Python。

本仓库的封装代码采用 [MIT 许可证](LICENSE)，不包含上游核心源码，也不授予上游二进制的使用或再分发权利。

## 安装与使用

从 [Releases](https://github.com/QiuSimons/openwrt-vc100/releases) 下载与 OpenWrt 版本、包架构匹配的核心包 `vc100`、存储扩展 `vc100-storage` 和 LuCI 包 `luci-app-vc100`；中文包 `luci-i18n-vc100-zh-cn` 可选。OpenWrt 24.10 使用 IPK，25.12 使用 APK。

安装后进入「服务 → VC100」，启用控制器并保存应用。在控制台页点击「查看管理员令牌」，用令牌登录；AP、SSID、漫游等设置在控制台中完成。

服务默认关闭，以 `vc100` 用户运行。默认监听所有 IPv4 接口，管理端口为 TCP `36431`，AP 通信端口为 UDP `5246`。按实际网络配置防火墙。接入的路由器可能切换瘦模式并关闭 DHCP，请先用备用设备测试。

HTTPS LuCI 需要 HTTPS 控制台地址，可在设置中填写反向代理地址。代理应从域名根路径 `/` 转发，保留 gzip 响应头并允许 LuCI 嵌入。使用端口转发时，浏览器也需能访问控制台端口。

日志页在可见时每 3 秒刷新，显示最近 150 行 VC100 日志。「清空日志」只清除当前页面显示，不删除系统日志。

## 导入原厂配置

在原厂 AC 后台导出配置备份，上传为路由器上的 `/root/config.bin`。仅支持空数据目录或尚未写入业务配置的初始数据库，不会覆盖或合并已有配置。

以 root 登录 OpenWrt，停止服务并导入。以下使用默认数据目录：

```sh
/etc/init.d/vc100 stop
chmod 600 /root/config.bin
/usr/bin/vc100 import-stock --file /root/config.bin --data-dir /etc/vc100/data
```

确认导入成功后，修正数据权限并启动：

```sh
chown -R vc100:vc100 /etc/vc100/data
chmod 755 /etc/vc100
chmod 700 /etc/vc100/data
/etc/init.d/vc100 start
```

导入仅包含原厂第一组 AP 及支持的关联配置；部分认证、射频和终端设置会跳过或使用默认值，具体见[上游说明](https://hub.docker.com/r/joaoeraphaela624/vc100)。核对导入摘要和控制台配置后，再逐台点击「开始下发」。导入的 AP 初始为「仅观察」状态，首次下发可能造成终端重连。备份含无线密码，导入后请妥善保管。

## 数据与令牌

默认数据目录为 `/etc/vc100/data`，保存数据库、证书和自动生成的令牌。更改目录不会迁移数据；迁移时先停服，复制数据并确保 `vc100` 用户有读写权限。历史采样会持续写盘，空间有限时可使用外部持久存储。

管理员令牌留空时由核心程序生成，也可指定至少 8 个字符的令牌。配置文件权限为 `0600`，数据目录为 `0700`。有 UCI 读取权限的 LuCI 账号可以读取自定义令牌；「查看管理员令牌」需要该应用的写权限。

包升级会保留 `/etc/config/vc100`，`/etc/vc100/` 已加入 sysupgrade 备份列表。备份前先停服，保存数据目录和 UCI 配置；自定义数据目录需另行备份。备份中包含令牌、证书和网络配置。

## 闪存保护

默认启用闪存保护：控制器运行时数据放在系统 `/tmp`，只把精简快照写入闪存，适合 NAND 设备减少写入。该功能需要 `vc100-storage`；安装 LuCI 时会自动带入该扩展。只安装核心包的用户请先安装扩展，或在 UCI 中显式将 `storage` 设为 `direct`。控制器服务本身仍默认关闭，需手动启用。

1. 备份原数据目录和 UCI 配置。确认系统 `/tmp` 有足够空间容纳现有数据库、WAL 和控制器进程。
2. 新安装默认已勾选「启用闪存保护」；在「服务 → VC100 → 存储」确认并保存应用即可。首次启动把原目录复制到系统 `/tmp/vc100/data`，原目录保留但不再写入；自定义目录须提前挂载并对 `vc100` 可读。

- 每 5 分钟只读检查一次配置；只有检测到变化时才等待 2 分钟稳定后保存。静默时不会写入快照。也可手动保存，正常停机时会再保存。
- 数据库上限是软目标：占用不超过上限（100%）时不清理；超过上限后，分批删除最早采样、事件和漫游历史，并压缩数据库，目标回到上限的 75% 以下。每 24 小时只检查一次占用，保存快照前也检查；未超限时只读检查，不删历史也不压缩。配置数据本身过大时不会删除配置来凑上限，并会报错。
- 精简快照保留配置和控制器身份，不含已知历史记录，保存到 `/etc/vc100/flash`，校验后保留两代。两代都损坏时拒绝启动；快照未加密。
- 重启服务保留 `/tmp` 中的完整数据；重启系统或断电只恢复最近一次有效快照，未保存设置及未持久化历史会丢失。
- 原目录和快照都可能进入 sysupgrade 备份，升级前请另存完整备份。

### 退出闪存保护或降级

确认状态为「已同步」后停服：

1. 将 `/tmp/vc100/data`（含 WAL）复制到新的空持久目录，所有者设为 `vc100:vc100`，权限 `0700`。
2. 移出 `/etc/vc100/flash`，把 UCI 的 `data_dir` 指向新目录、`storage` 改为 `direct`，再启动服务。
3. 再次启用闪存保护前重启设备，清空 `/tmp` 中的运行数据。

已有快照时不能直接取消勾选。降级后旧核心不一定能读取新版数据库。

## 本地构建

以下命令在仓库根目录运行。

已有配置好目标架构、packages feed（含 libsqlite3）和 LuCI feed 的 SDK 或 OpenWrt 构建树：

```sh
bash scripts/build-local.sh /path/to/openwrt
```

将 `/path/to/openwrt` 替换为实际路径。可选的第二个参数是并行任务数，默认 `2`。脚本退出时恢复原有 `.config`、`.config.old`，移除本次创建的包链接。产物位于 `dist/local-<架构>-<格式>/`。

也可以下载官方 SDK 构建。Debian/Ubuntu x86-64 主机先安装依赖：

```sh
sudo apt-get update
sudo apt-get install -y build-essential clang flex bison g++ gawk gcc-multilib \
  gettext git libncurses-dev libssl-dev python3 python3-setuptools rsync swig \
  unzip zlib1g-dev file wget zstd
```

按目标架构选择一条命令：

```sh
python3 scripts/build-sdk.py --arch x86_64
python3 scripts/build-sdk.py --arch aarch64_generic
```

默认使用最新稳定的 OpenWrt 25.x。用 `--major 24` 选择 24.x，或用 `--sdk 25.12.6` 指定版本；`--jobs` 设置并行任务数，默认 `2`。SDK 下载后校验 SHA256，产物位于 `dist/<架构>-openwrt-<版本>/`。其他 ARM64 子架构需使用对应设备的 SDK，通过本地构建脚本编译。

手动集成时，将 `vc100/`、`vc100-storage/`、`luci-app-vc100/` 放入构建树的 `package/`，安装 packages 和 LuCI feed，然后执行：

```sh
make menuconfig
make package/vc100/compile V=s
make package/vc100-storage/compile V=s
make package/luci-app-vc100/compile V=s
```

在菜单中选中上述包；需要中文包时同时选择简体中文翻译。构建会从固定的镜像版本提取核心程序，缓存位于构建树的 `dl/vc100/`。

## 上游更新与发布

以下命令用于更新仓库中的镜像版本记录，不会更新路由器上已安装的软件。

只检查上游是否有新镜像：

```sh
python3 scripts/update-image.py --check
```

检查正常完成时，无更新的退出码为 `0`，有更新为 `2`；此模式不修改文件。下载或校验失败会报错并以非零状态退出。

验证两个架构的程序并更新版本记录：

```sh
python3 scripts/update-image.py
```

脚本更新 `vc100/upstream.json`、`vc100/version.mk` 和 `luci-app-vc100/Makefile`。核心包版本使用检测时间（UTC），LuCI 包修订号递增。镜像和程序使用 SHA256 校验，并检查 CPU 架构及静态链接格式。

GitHub Actions 使用官方 `openwrt/gh-action-sdk` 和 SDK 容器构建 `x86_64`、`aarch64_generic` 安装包。默认选择最新稳定的 25.x，手动运行时可通过 `openwrt_majors` 选择 `25` 或 `24 25`。

默认分支上影响包、构建脚本或工作流的推送会触发构建，成功后发布 Release。定时任务每 6 小时检查上游，仅在镜像变化时构建；两架构构建成功后提交版本记录并发布。自动提交需要默认分支允许 GitHub Actions 写入。

Release 按 LuCI 包版本命名。核心及存储扩展按架构提供，LuCI 和中文包每个 OpenWrt 版本各提供一份。

提交前可运行 `bash scripts/check.sh`，需要 Python 3、Node.js 和 ShellCheck。
