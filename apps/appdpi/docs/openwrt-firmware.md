# 编译进 OpenWrt 固件

如果希望 `appdpi` 随 OpenWrt 固件一起编译并内置到 rootfs，而不是单独安装 `.ipk` / `.apk`，可以把它作为本地软件包接入 OpenWrt 源码树。

### 1. 准备 OpenWrt 源码与包定义

在 OpenWrt 源码根目录执行：

```sh
cd /path/to/openwrt
./scripts/feeds update -a
./scripts/feeds install -a
ln -s /path/to/appdpi/openwrt package/appdpi
```

注意：编译固件时需要保留本仓库的完整目录结构，使 `openwrt/`、`rules/`、`scripts/`、`tools/` 等目录保持同级；不要只复制 `openwrt/` 子目录，因为规则库、域名库和辅助脚本会通过相对路径查找仓库根目录。

### 2. 生成 LuCI 应用清单

`openwrt/luci-app-appdpi/files/apps.json` 不随仓库提交，需要在编译前生成，否则面板的「应用库」页会缺少应用树：

```sh
cd /path/to/appdpi
python3 tools/export_apps.py --rulepack rules/appdpi.rulepack \
    --out openwrt/luci-app-appdpi/files/apps.json --strip-orphans
```

### 3. 在 menuconfig 中选择内置软件包

```sh
cd /path/to/openwrt
make menuconfig
```

将需要使用的内容选为 `*`（编进固件镜像），而不是 `M`（只生成可安装包）：

| 菜单项 | 选择 | 说明 |
|---|---|---|
| `Network -> Traffic Control -> appdpi` | `*` | 完整版引擎、服务与命令行 |
| `Network -> Traffic Control -> appdpi-lite` | `*` | 精简版引擎，零内核模块依赖；与 `appdpi` 互斥 |
| `Network -> Traffic Control -> appdpi-rulepack` | `*` | 规则库，引擎硬依赖 |
| `Network -> Traffic Control -> appdpi-urlpack` | 可选 `*` | 域名库 |
| `Network -> Traffic Control -> appdpi-oui` | 可选 `*` | OUI MAC 厂商库 |
| `Network -> Traffic Control -> appdpi-cdn` | 可选 `*` | CDN 服务商库 |
| `Network -> Traffic Control -> appdpi-geoip-ip2region-lite` | 可选 `*` | 双栈精简地理库（约 2.7MB），适合小 ROM 设备 |
| `Network -> Traffic Control -> appdpi-geoip-*` | 可选 `*` | 其余地理库 |
| `LuCI -> Applications -> luci-app-appdpi` | `*` | 完整版 LuCI 管理面板；与 `luci-app-appdpi-lite` 互斥 |
| `LuCI -> Applications -> luci-app-appdpi-lite` | `*` | 精简版 LuCI 管理面板；与 `luci-app-appdpi` 互斥 |
| `LuCI -> Translations -> luci-i18n-appdpi-zh-cn` | `*` | 中文翻译，两版面板共用 |

`appdpi` 与 `appdpi-lite` 只能二选一，`luci-app-appdpi` 与 `luci-app-appdpi-lite`
同样只能二选一，且面板需与引擎版本对应。`luci-i18n-appdpi-zh-cn` 为两版面板共用。

两版都需确保 `libpcap`、`zlib`、`luci-base` 被随固件选中；完整版还需
`tc-full`、`kmod-sched-core`、`kmod-sched-bpf` 等内核模块相关依赖，精简版不需要。

### 4. 指定本地源码并编译固件

`openwrt/appdpi/Makefile` 默认从 `https://github.com/appdpi/appdpi.git` 拉取源码；如果直接编译当前本地工作区，需要传入 `APPDFI_SRC_DIR`：

```sh
cd /path/to/openwrt
make -j"$(nproc)" APPDFI_SRC_DIR=/path/to/appdpi V=s
```

修改源码或包定义后重新编译时，建议先清理对应包再编译，避免 OpenWrt 沿用 `build_dir` 中的旧产物：

```sh
make package/appdpi/appdpi/clean V=s
make package/appdpi/appdpi-rulepack/clean V=s
```

只验证包编译而不生成完整固件时：

```sh
make package/appdpi/appdpi/compile APPDFI_SRC_DIR=/path/to/appdpi V=s
make package/appdpi/appdpi-rulepack/compile V=s
```

编译完成后，在常规固件产物目录 `bin/targets/<target>/<subtarget>/` 下得到固件镜像，`appdpi` 已包含在 rootfs 中。

### 5. 可选数据包说明

- `appdpi-rulepack`、`appdpi-urlpack` 直接读取仓库中的 `rules/` 文件，选为 `*` 即可随固件编译。
- `appdpi-cdn` 需要先生成 CDN 数据，再通过 `CDN_PREBUILT` 传入；不选该包则无需处理：

```sh
sh /path/to/appdpi/scripts/gen-cdn-data.sh /tmp/appdpi-cdn
make -j"$(nproc)" APPDFI_SRC_DIR=/path/to/appdpi \
    CDN_PREBUILT=/tmp/appdpi-cdn/cdn.txt V=s
```

- 地理库包在编译阶段下载数据，需要构建机可访问网络；`appdpi-geoip-ip2region-lite` 由 `scripts/build-geoip-lite.py` 从 v4/v6 xdb 生成约 2.7MB 的 `ip2region_lite.aglt`，适合小 ROM 设备。`appdpi-geoip-zxipv6wry` 还需要 `7z`（或通过 `ZXIPV6WRY_PREBUILT=<ipv6wry.db 路径>` 提供已解开的库）。不需要地理位置时可全部不选。

首次刷入固件后，如服务未自动启动，可在设备上执行：

```sh
/etc/init.d/appdpi enable
/etc/init.d/appdpi restart
```
