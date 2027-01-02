# 开发说明

## 环境要求

- Linux（构建 OpenWrt 包时建议使用官方 SDK 或容器）
- C11 编译器、`make`
- `libpcap` 与 `zlib` 开发包
- `clang`（仅修改 `src/bpf/*.c` 时需要）
- Python 3（构建辅助脚本与 CI 矩阵）

## 仓库布局

```text
src/                引擎源码
openwrt/            OpenWrt 包定义、配置、服务脚本与 LuCI 面板
rules/              规则库与域名库
scripts/            构建、CI 与运行期脚本
tools/              构建辅助工具
docs/                用户与开发者文档
.github/workflows/  GitHub Actions 工作流
private/            本地私有资料（已忽略，不提交）
```

## 本地构建与检查

```sh
make                    # 完整版
make appdpi-lite        # 精简版
sh scripts/build-bpf.sh --check
sh -n scripts/*.sh
python3 scripts/ci-matrix.py --mode core --arch all --sdk all
python3 scripts/ci-matrix.py --mode common --sdk all
```

修改 `src/bpf/*.c` 后重建对象：

```sh
sh scripts/build-bpf.sh
```

`scripts/build-bpf.sh` 会同时编译 `appdpi_tc.o` 与 `appdpi_acct.o` 两个对象（分别用于
TC 分类器与统计旁路），`--check` 用于校验预编译对象是否与源码一致。

## 构建辅助工具

| 工具 | 用途 |
|---|---|
| `tools/export_apps.py` | 从规则库导出 LuCI 应用清单 `apps.json` |
| `tools/strip_orphan_apps.py` | 打包规则库时移除没有规则覆盖的应用 |
| `tools/cdn_convert.py` | 将 CDN 服务商数据转换为 `cdn.txt` |

## 脚本

| 脚本 | 用途 |
|---|---|
| `scripts/ci-matrix.py` | 生成 common / core 构建矩阵 |
| `scripts/prepare-ci-data.sh` | 准备地理库与 CDN 数据 |
| `scripts/gen-cdn-data.sh` | 生成 CDN 服务商库 |
| `scripts/gen-oui-data.sh` | 生成 OUI MAC 厂商库数据 |
| `scripts/sdk-setup.sh` | 准备 OpenWrt SDK 构建环境 |
| `scripts/sdk-build.sh` | 在 OpenWrt SDK 中构建通用包或核心包 |
| `scripts/build-feed.sh` | 从 Release 产物生成并校验 opkg / apk 签名软件源 |
| `scripts/build-plugin.sh` | 本地 SDK 全量构建 |
| `scripts/build-luci.sh` | 仅重建 LuCI 相关包 |
| `scripts/build-bpf.sh` | 编译/校验 eBPF 分类器与统计旁路对象 |
| `scripts/data-update.sh`、`scripts/update-geoip.sh`、`scripts/pkg-install.sh` | 设备端数据包更新与安装辅助 |

## 数据与工作流

构建工作流会准备 `.ci-data/`，生成 `.ci-dist/` 并上传软件包产物。这些目录均已在 `.gitignore` 中忽略。

规则库与域名库属于仓库数据文件，修改时必须保持 TSV 列结构与块语法完整，并同步检查 `openwrt/appdpi-rulepack/` 与 `openwrt/appdpi-urlpack/` 的版本提取逻辑。

## 代码风格

- 注释、文档与用户可见输出使用中文；协议字段、标识符与命令保持原样。
- 网络输入按不可信数据处理，检查边界与长度。
- 热路径避免分配、打印与阻塞 IO。
- 修改配置项时同步更新 `openwrt/appdpi/files/appdpi.config`、`openwrt/appdpi/files/appdpi.init` 与本目录文档。
