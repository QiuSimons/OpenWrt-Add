# 安装与打包

本页是 OpenWrt 构建、安装与固件集成的文档入口：

| 主题 | 内容 | 文档 |
|---|---|---|
| 手动编译 | 在 GitHub Actions 中触发构建、选择架构/SDK/Release 选项、下载产物 | [openwrt-action.md](openwrt-action.md) |
| 软件包与依赖 | 包内容、硬依赖、可选数据包、批量或逐个安装、验证与版本差异 | [openwrt-packages.md](openwrt-packages.md) |
| 签名软件源 | 把 GitHub Release 配成 opkg / apk 源并安装、更新 | [feed.md](feed.md) |
| 编入固件 | 作为本地软件包接入 OpenWrt 源码树、生成应用清单、menuconfig 选择与编译 | [openwrt-firmware.md](openwrt-firmware.md) |

本地直接编译引擎见根目录 [README](../README.md) 的「快速开始」。日志转发至 applog 见 [applog.md](applog.md)。
