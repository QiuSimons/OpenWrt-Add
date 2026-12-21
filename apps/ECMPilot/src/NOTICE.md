# Licensing and corresponding source

Copyright © 2026 ECMPilot contributors.

ECMPilot's original code, build scripts and documentation are free software under the [GNU General Public License, version 3 only](LICENSE) (SPDX `GPL-3.0-only`). You may redistribute and modify them under those terms. There is no warranty, including for merchantability or fitness for a particular purpose. The project graphics accompany the source under the same terms to the extent copyright applies. The brand mark was created with an image generation tool. Dashboard screenshots use synthetic data.

## Components distributed with packages

- The binaries use Go's standard library, including Go-distributed DNS code. Keep [Go-LICENSE](licenses/Go-LICENSE) and [Go-PATENTS](licenses/Go-PATENTS). Each package installs them alongside the project license in `/usr/share/doc/<package>/`.
- Vue, Naive UI and their bundled libraries retain their original permissive licenses. Lucide icons retain their ISC and applicable Feather MIT notices. The UI build generates `/www/luci-static/resources/ecmp-optimizer/next-licenses.txt` for the dashboard. [Build logic](packages/luci-app-ecmp-optimizer-next/build.mjs) collects the modules present in the compiled output. [Supplemental notices](packages/luci-app-ecmp-optimizer-next/notices/sources.json) record sources and checksums for license texts omitted or abbreviated in package distributions.
- The registry identifies vdirs 0.1.8 as MIT and names 07akioni as author. The published archive lacks a separate dated license file. The [supplement](packages/luci-app-ecmp-optimizer-next/notices/vdirs-MIT.txt) records that attribution and the standard MIT grant and disclaimer.
- The [lockfile](packages/luci-app-ecmp-optimizer-next/package-lock.json) records exact versions and integrity digests. Build-only dependencies retain their own terms. The native esbuild executable, Go toolchain, apk-tools, usign and the router firmware are external tools or system components. They are not included in the installed application.

## Website

The handbook builds separately from the OpenWrt packages using the [site lockfile](package-lock.json). Its [dependency notices](https://ecmpilot.nxtrace.org/assets/dependencies.md) cover the bundled site code. The GitHub mark is used to identify a link to GitHub. The independent LuCI update includes a corresponding source archive with the panel revision in its name.

## Obtaining and redistributing source

Every binary release provides `ECMPilot-v<version>-source.tar.gz` beside the packages. It contains the preferred editable project sources, both user interfaces, package scripts, notices, lockfile and exact npm library distributions. The repository's automatically generated source snapshots omit the additional npm archives. [Build and installation information](docs/build.md) explains how to create a working pair with your own signing keys. Any project release key is replaceable during installation.

When distributing modified binaries, preserve the applicable notices, identify changes and their dates, and make the complete corresponding source available under the applicable terms. Keep the source downloadable alongside the corresponding binaries. Never distribute private signing keys.

## 中文

ECMPilot 自研代码、构建脚本及文档使用 [GPL-3.0-only](LICENSE)，不提供担保。第三方组件保留各自许可。项目标志通过图像生成工具制作，截图使用模拟数据。两个安装包均附带项目与 Go 许可，面板另附打包依赖声明。

发行页提供与二进制配套的完整源码包，含两套面板源文件、构建及安装脚本、锁文件和对应 npm 库归档。自动生成的仓库快照不含附加依赖归档。按[构建说明](docs/zh/build.md)可以使用自己的密钥构建和安装。再发行修改版时请保留许可及声明，标注修改与日期，并提供对应的完整源码。
