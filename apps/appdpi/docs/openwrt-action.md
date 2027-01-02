# 在 GitHub Action 里手动编译

软件包由 GitHub Actions 手动触发构建。产物会上传到该次运行的 **Artifacts**；触发时也可以选择是否在编译完成后同步发布 Release。当前工作流同时构建完整版（`appdpi` / `luci-app-appdpi`）与精简版（`appdpi-lite` / `luci-app-appdpi-lite` 及离线依赖压缩包 `.zip`），并包含 `appdpi-oui` 等通用包。

1. 打开仓库的 **Actions** 页 → 左侧选 **「编译插件包」**
2. 点 **Run workflow**，三个下拉框决定这一次编什么：

| 下拉框 | 可选值 | 说明 |
|---|---|---|
| `arch` | `all` 或任一目标平台（见下拉框） | 目标平台；`all` 为各 SDK 支持的全部平台 |
| `sdk` | `all` / `openwrt-24.10` / `openwrt-25.12` | SDK 版本，**决定包格式** |
| `release` | `false` / `true` | 是否在编译完成后创建或更新 GitHub Release；默认 `false` 只保留 Actions 产物 |

工作流把构建拆成两类 runner：

- **common**：固定使用 x86_64 SDK，每个选中的 SDK 版本跑一次，编译 `geoip-*`、`rulepack`、`urlpack`、`cdn`、`oui`、`luci-app-appdpi`、`luci-app-appdpi-lite`、`luci-i18n-appdpi-zh-cn` 等 `PKGARCH=all` 的通用包。
- **core**：按选中的“平台 × SDK”各跑一次，编译对应的 `appdpi`、`appdpi-lite` 核心包，以及精简版离线依赖压缩包（内含 `appdpi-lite` + `libpcap1` + `zlib` + `libgcc1`）。

默认 `all` 会为本次选中的 SDK 编出该 SDK 支持的全部平台，并额外编一份 common 通用包；如果只验一个平台/SDK，可以选择对应项，common 仍只跑一次。24.10 与 25.12 支持的平台集合略有差异，脚本会按 SDK 过滤。

3. 跑完后在该次运行的 **Artifacts** 区下载：通用包在 `appdpi-common-<sdk>`，核心包在 `appdpi-core-<arch>-<sdk>`。24.10 的通用 ipk 后缀为 `_all`，25.12 的通用 apk 带 `-noarch` 后缀（例如 `appdpi-rulepack-<version>-noarch.apk`）；核心包都会带目标平台名。包体格式为 `.ipk`（24.10）或 `.apk`（25.12），精简版还包含 `.zip` 离线依赖包。
   如果选择了 `release=true`，工作流末尾还会把全部矩阵产物发布到同一版本的 GitHub Release。Release 说明会自动统计每个包的安装体积和总大小（多平台时以 x86_64 核心包为基准），并附带空间与内存建议。

Release 说明中的资产清单分为两张表：

- **通用包（附 apk/ipk 直链）**：列出 `appdpi-rulepack`、`appdpi-urlpack`、`appdpi-cdn`、`appdpi-oui`、`appdpi-geoip-*`、`luci-app-appdpi`、`luci-app-appdpi-lite`、`luci-i18n-appdpi-zh-cn` 等通用包的 `.apk` / `.ipk` 直链。
- **平台核心包（appdpi 与 appdpi-lite 压缩包直链）**：按平台列出 `appdpi` 与 `appdpi-lite` 的压缩包直链；精简版的压缩包即包含 `libpcap1`、`zlib`、`libgcc1` 的离线依赖压缩包。

> `release=true` 要求同时选择 `arch=all` 与 `sdk=all`：`releases/latest/download/` 是仓库级地址，局部发布会让其他架构设备的索引失效。只验证单个平台/SDK 时请保持 `release=false`，从 Artifacts 下载。

完整发布时，除 `.ipk` / `.apk` 外还会额外发布 `Packages.gz`、`Packages.sig`、每个架构的 `packages-<arch>.adb`，以及 `appdpi-ipk.pub`、`appdpi-apk.pem`。设备如何把 Release 配置成 OpenWrt 软件源，见 [feed.md](feed.md)。

如果仓库的 Actions Secrets 中没有同时配置 `APPDPI_IPK_KEY_B64` 与 `APPDPI_APK_KEY_B64`，Release job 会给出 warning 并跳过索引/公钥生成，但**仍会正常发布 `.ipk` / `.apk` 包**；软件源要等下一次配置了 Secrets 的完整发布才会出现。

**包格式由 SDK 决定**：24.10 分支用 `opkg`，产物是 `.ipk`；25.12 起用 `apk`，产物是 `.apk`。同一份包定义编两种格式。通用包的 Release 资产直接是 `.ipk` / `.apk` 文件，不需要解压；平台核心包与精简版离线依赖以 `.zip` 压缩包形式提供，使用前先解压。

## 构建缓存与镜像源

- 工作流使用 `actions/cache@v4` 缓存 OpenWrt SDK 压缩包与 `feeds/dl` 下载目录，减少重复构建时的下载开销。
- SDK 与软件包下载配置了 9 个镜像源并自动故障切换：单个镜像连续失败 5 次后自动切换到下一个镜像。
- OpenWrt GitHub feeds 通过镜像加速拉取。

本地也可以使用 SDK 脚本构建：

```sh
sh scripts/sdk-build.sh <源码根> <产物目录> [common|core|all]
```

本地构建与软件包安装说明见 [openwrt-packages.md](openwrt-packages.md)，软件源用法见 [feed.md](feed.md)。
