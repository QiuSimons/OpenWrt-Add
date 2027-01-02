# 把 GitHub Release 当作签名软件源

项目在每个完整 Release 中同时发布包文件和签名索引。设备加上本项目源后，可以用
OpenWrt 自带的包管理器发现并安装/升级 appdpi；包下载地址始终是
`https://github.com/appdpi/appdpi/releases/latest/download/<文件名>`。

> 只有完整发布（`release=true` 且 `arch=all`、`sdk=all`）才会更新这个软件源。
> 原因是 `releases/latest/download/` 是仓库级地址，一次局部发布若更新了
> latest，会让其他架构设备的索引地址失效。只验证一个平台时请使用
> `release=false`，产物仍从 Actions Artifacts 下载。

## Release 里有哪些文件

| 文件 | 使用方 | 作用 |
|---|---|---|
| `Packages.gz`、`Packages.sig` | OpenWrt 24.10 / opkg | 合并的 IPK 索引及其 usign 签名（签名对象是解压后的 `Packages`） |
| `appdpi-ipk.pub` | OpenWrt 24.10 / opkg | 校验 `Packages.sig` 的公钥 |
| `packages-<arch>.adb` | OpenWrt 25.12 / apk | 每个架构一份的 APK 索引，例如 `packages-x86_64.adb` |
| `appdpi-apk.pem` | OpenWrt 25.12 / apk | 校验 `.adb` 带内签名的公钥 |
| `*.ipk`、`*.apk` | 包管理器 | 实际安装的包；仍可直接下载手工安装 |

24.10 与 25.12 的索引格式互不通用，设备只需要使用与自己系统对应的那一组文件。
APK 的包路径统一为 `<name>-<version>-<arch>.apk`，通用包使用 `noarch`，例如
`appdpi-rulepack-20261211.210508-r1-noarch.apk`。

## 完整版与精简版

`appdpi` 与 `appdpi-lite` 互斥，`luci-app-appdpi` 与 `luci-app-appdpi-lite` 互斥，
面板需与引擎版本对应；`luci-i18n-appdpi-zh-cn` 为两版面板共用。

`appdpi-oui`、`appdpi-cdn` 与 4 个 `appdpi-geoip-*` 共 6 个可选数据包已移除对
`appdpi` 的运行时强依赖，完整版与 `appdpi-lite` 均可直接安装。

## OpenWrt 24.10（opkg）

以下命令在路由器上以 root 执行。先导入公钥，再添加源并更新索引：

```sh
wget -O /tmp/appdpi-ipk.pub \
  https://github.com/appdpi/appdpi/releases/latest/download/appdpi-ipk.pub
opkg-key add /tmp/appdpi-ipk.pub

grep -qxF 'src/gz appdpi https://github.com/appdpi/appdpi/releases/latest/download' \
  /etc/opkg/customfeeds.conf 2>/dev/null || \
  echo 'src/gz appdpi https://github.com/appdpi/appdpi/releases/latest/download' \
    >> /etc/opkg/customfeeds.conf

opkg update
# 完整版
opkg install appdpi
# 精简版（与 appdpi 互斥，二选一）
opkg install appdpi-lite

# 面板与中文翻译（与引擎版本对应，二选一；翻译两版共用）
opkg install luci-app-appdpi luci-i18n-appdpi-zh-cn
# 或
opkg install luci-app-appdpi-lite luci-i18n-appdpi-zh-cn

# 可选数据包
opkg install appdpi-oui
```

`opkg-key add` 会把公钥写进 `/etc/opkg/keys/`。如果设备上已有 `appdpi` 或
`appdpi-lite` 包，可用 `opkg update && opkg upgrade appdpi`（精简版换成
`appdpi-lite`）或 LuCI 的软件包页面触发升级；软件源本身不会在后台自动升级。

> 24.10 使用一个合并索引，里面包含各架构的 `appdpi`。`opkg` 在读取索引时会对
> 非本机架构的条目打印 `has no valid architecture, ignoring`，这是预期行为；只要
> `opkg info appdpi` 显示的 `Architecture` 是本机架构即可。

## OpenWrt 25.12（apk）

OpenWrt 25.12 的 apk 从 `/etc/apk/repositories.d/` 读取仓库地址，每个架构使用
自己的索引文件：

```sh
mkdir -p /etc/apk/keys /etc/apk/repositories.d
wget -O /etc/apk/keys/appdpi.pem \
  https://github.com/appdpi/appdpi/releases/latest/download/appdpi-apk.pem

echo "https://github.com/appdpi/appdpi/releases/latest/download/packages-$(cat /etc/apk/arch).adb" \
  > /etc/apk/repositories.d/appdpi.list

apk update
# 完整版
apk add appdpi
# 精简版（与 appdpi 互斥，二选一）
apk add appdpi-lite

# 面板与中文翻译（与引擎版本对应，二选一；翻译两版共用）
apk add luci-app-appdpi luci-i18n-appdpi-zh-cn
# 或
apk add luci-app-appdpi-lite luci-i18n-appdpi-zh-cn

# 可选数据包
apk add appdpi-oui
```

如果已安装，可用 `apk update && apk upgrade appdpi`（精简版换成 `appdpi-lite`）
或 LuCI 的软件包页面触发升级。这里的 `<arch>` 必须与设备的 `/etc/apk/arch` 一致；例如 `x86_64` 设备会
使用 `packages-x86_64.adb`，不会把其他架构的包当成自己的包。

## sysupgrade 后保留配置

`/etc` 下的自定义文件通常会被 sysupgrade 保留，但公钥目录、仓库配置和
`customfeeds.conf` 不一定在保留清单中。确认以下路径在 `/etc/sysupgrade.conf`
中（每行一个路径）：

```text
/etc/opkg/customfeeds.conf
/etc/opkg/keys
/etc/apk/keys/appdpi.pem
/etc/apk/repositories.d/appdpi.list
```

只用其中一种系统时，只添加对应系统的路径即可。

## 与手工安装的区别

手工下载 `.ipk` / `.apk` 后用 `opkg install` / `apk add --allow-untrusted` 安装
仍然可用，适合离线或首次部署。加入软件源后：

- 不需要再传 `--allow-untrusted`；包管理器会先校验索引签名，再按索引里的
  SHA-256 校验下载的包。
- 安装、升级和依赖解析仍由包管理器或 LuCI 触发，本项目不提供后台自动升级。
- Release 中的包本身没有单独签名；APK 的索引签名和 IPK 的 `Packages.sig`
  才是信任入口。

如果 `opkg update` 报签名错误，重新确认 `/etc/opkg/keys/` 中是当前的
`appdpi-ipk.pub`；如果 `apk update` 报 `UNTRUSTED signature`，确认
`/etc/apk/keys/appdpi.pem` 来自同一个 Release，并确认使用了
`packages-$(cat /etc/apk/arch).adb` 而不是其他架构的索引。

## 发布流程

完整 Release 会运行 `scripts/build-feed.sh` 生成并校验索引，然后才收集并上传
Release 资产。发布前会要求 `arch=all` 且 `sdk=all`，并检查 24.10 的合并索引和
25.12 的全部架构索引；缺少任一架构会失败，不会把不完整的索引推到 `latest`。

签名私钥只从 GitHub Actions Secrets 解码到临时目录，构建完成后删除。如果
Secrets 尚未配置，工作流仍会发布编译出的 `.ipk` / `.apk`，但会跳过软件源索引
和公钥的上传（并给出 warning）；此时请继续使用手工安装，或配置 Secrets 后重新
执行一次完整发布。密钥维护见 [keys/README.md](../keys/README.md)。
