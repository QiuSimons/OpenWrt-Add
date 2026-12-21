# appdpi 文档

`appdpi` 是面向 Linux / OpenWrt 的应用识别与流量统计引擎。以下文档面向使用者与二次开发者。

| 文档 | 内容 |
|---|---|
| [overview.md](overview.md) | 项目能力、组件与数据流概览 |
| [install.md](install.md) | 安装与打包文档入口 |
| [openwrt-action.md](openwrt-action.md) | 在 GitHub Actions 中手动编译与发布 Release |
| [openwrt-packages.md](openwrt-packages.md) | 软件包、依赖、安装与验证 |
| [feed.md](feed.md) | 把 GitHub Release 配置成 opkg / apk 签名软件源 |
| [openwrt-firmware.md](openwrt-firmware.md) | 将 appdpi 编入 OpenWrt 固件 |
| [configuration.md](configuration.md) | UCI 配置、命令行选项与日志外发 |
| [usage.md](usage.md) | 命令行用法与 LuCI 面板说明 |
| [rulepack.md](rulepack.md) | 规则库与域名库文本格式 |
| [architecture.md](architecture.md) | 引擎模块、匹配流程与数据面说明 |
| [development.md](development.md) | 开发、构建脚本与工作流 |
| [applog.md](applog.md) | 将 appdpi 数据外发至 applog |

## 阅读顺序建议

- 第一次接触项目：先读 [overview.md](overview.md)，再按需查看 [install.md](install.md)。
- 准备部署到路由器：重点阅读 [openwrt-action.md](openwrt-action.md)、[openwrt-packages.md](openwrt-packages.md)、[feed.md](feed.md) 与 [configuration.md](configuration.md)。
- 需要将数据集中分析：阅读 [applog.md](applog.md)。
- 需要编写自定义应用或规则：阅读 [rulepack.md](rulepack.md) 与 [usage.md](usage.md)。
- 参与开发或排查性能问题：阅读 [architecture.md](architecture.md) 与 [development.md](development.md)。

文档内容与代码不一致时，以当前仓库代码与可复现的实际行为为准。
