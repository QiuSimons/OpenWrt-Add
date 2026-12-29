# 参与 appdpi 开发

本文件面向在本仓库工作的贡献者与自动化代理。

## 仓库范围

公开仓库只保留构建项目与 GitHub Actions 工作流所必需的内容：

```text
src/            引擎源码
openwrt/        OpenWrt 包定义、LuCI 页面与配置
rules/          规则库与域名库
scripts/        构建、数据准备与运行期脚本
tools/          构建辅助工具
docs/            公开文档
.github/        工作流
```

本地研究资料、测试夹具或临时文件放在 `private/`（已在 `.gitignore` 中忽略，不提交）。不要将私人路径、凭据、二进制样本或临时导出文件写入公开目录。

## 构建

```sh
make                    # 构建 ./appdpi
sh scripts/build-bpf.sh # 修改 src/bpf/*.c 后重建预编译 BPF 对象（需要 clang）
```

依赖 C11 编译器、`make`、`libpcap` 与 `zlib`。OpenWrt 交叉编译通过 `scripts/sdk-build.sh` 或 CI 工作流完成，包定义在 `openwrt/` 下。

提交前至少确认：

- `make` 零警告、零错误
- 修改 `src/bpf/*.c` 时，`sh scripts/build-bpf.sh --check` 通过（没有 clang 时可跳过）
- shell 脚本语法检查：`sh -n scripts/*.sh`
- 工作流文件 YAML 语法有效，矩阵生成命令可运行：`python3 scripts/ci-matrix.py --mode core --arch all --sdk all` 与 `python3 scripts/ci-matrix.py --mode common --sdk all`

## 代码约定

- 注释与文档使用中文；协议字段、命令与标识符保持原文。
- 网络输入一律视为不可信数据：检查长度、偏移与边界，避免无界分配和越界访问。
- 热路径避免动态内存分配、标准输出与阻塞式文件 IO。
- 新增配置项必须同时更新 `openwrt/appdpi/files/appdpi.config`、初始化脚本与相关文档。
- 修改规则库时保持分段格式完整，不要手工破坏 TSV 列或 `[hookers]` 块结构。
- 尽量保持行为变更与构建/文档更新在同一个逻辑提交内。

## 文档

文档入口为 [docs/README.md](docs/README.md)。新增或修改用户可见功能时，同步更新：

- `README.md`（功能概览）
- `docs/` 下对应页面
- `openwrt/` 中的包描述与默认配置注释

## 工作流

`.github/workflows/build-packages.yml` 使用 `scripts/ci-matrix.py` 生成 common / core 两个矩阵：通用包固定用 x86_64 SDK 每个 SDK 版本编一次，核心包按所选平台 × SDK 分别编译；手动触发时可通过 `release` 下拉框选择是否在所有 runner 完成后统一发布 GitHub Release。构建前会执行：

```sh
python3 tools/export_apps.py --rulepack rules/appdpi.rulepack \
    --out openwrt/luci-app-appdpi/files/apps.json --strip-orphans
```

随后由 `scripts/prepare-ci-data.sh` 准备 CI 数据，并在 SDK 容器中分别执行 `scripts/sdk-build.sh ... common` 与 `scripts/sdk-build.sh ... core`。修改这些脚本或包定义后，请确认工作流仍然可运行且路径一致。
