# tcp-bbr3 测试

以下命令从 `apps/tcp-bbr3` 目录执行。测试只在开发机上运行，不随 APK 安装。只改算法时先跑回归和 `smoke`；比较吞吐时再跑 `all`。

## 快速开始

在 x86_64 Linux 上准备 Git、Bash、Python 3.10+、GCC（含静态 libc）、patch、make、bc、flex、bison、libelf、OpenSSL、xz、iproute2 和 util-linux。下面的命令把下载和构建放在仓库外。首次需要编译 Linux，后续可以复用内核树。

```bash
export BBR_LAB=$(mktemp -d)
export BBR_SOURCE="$BBR_LAB/upstream"
git clone https://github.com/hrimfaxi/tcp_bbr_modules.git "$BBR_SOURCE"
git -C "$BBR_SOURCE" checkout --detach c5c557584175b5fed8939bf91ec249aed158597d
python3 tests/run-regressions.py --upstream "$BBR_SOURCE"

export LINUX_TAR="$BBR_LAB/linux-6.12.112.tar.xz"
curl -fL https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.112.tar.xz -o "$LINUX_TAR"
bash tests/throughput/replay.sh smoke
```

`valid 6 of 6` 表示六个版本都能加载并传输数据，`smoke` 不做排名。程序会打印临时目录，日志和结果保留在那里。若想复用首次编译的 UML，把 `KERNEL_DIR` 设为该目录下 `linux-6.12.112` 的绝对路径。不复用时执行 `unset KERNEL_DIR`。切换普通 UML、KASAN 和 x86 多核测试时需使用各自的内核，不能混用。

已有 SDK 源包时，内核实验也可用 `BBR_TAR` 指向 `dl/tcp-bbr3-1.0.0.tar.zst`（需要 zstd）。优先使用 `BBR_SOURCE`。脚本会核验固定 Git 提交或归档散列。若压缩包哈希不同，请使用上面的 Git 方式。

## 吞吐对照

```bash
bash tests/throughput/replay.sh vWan
JOBS=2 bash tests/throughput/replay.sh all
```

| 参数 | 场景 |
| --- | --- |
| `vLan` | 千兆局域网 |
| `vDom` | 国内跨运营商模拟，FQ-CoDel |
| `vWan` | 跨国随机、突发和高丢包 |
| `vGeo` | 卫星长 RTT 模拟 |
| `vLow` | 100 Mbps 限速、CUBIC 竞争、容量切换 |
| `all` | 九类场景 × 六个版本 × 五个种子，共 270 次 |

`JOBS` 控制同时运行的 UML 数量，默认 2；内存有限时设为 1。`BUILD_JOBS` 控制内核编译并发，默认 8。每条记录启动独立的 UML 和网络命名空间。所有链路均为模拟，固定 netem 种子并不能消除内核调度和探测时机的波动。

`rc` 默认按顺序应用当前包的 [patches](../patches/)；设置 `CANDIDATE` 时只应用 001 和指定的完整替代补丁，不再自动应用 002、003。测试 R8 请取消设置该变量。其余五组使用 [fixtures](fixtures/) 中的固定输入：`stock` 为上游 OOT，`r5` 为 R5，`on` 为启用抖动学习的 R6，`u` 和 `old` 分别为 U1、U2。更换上游时还要更新固定提交、测试替身和历史适配补丁。

结果目录中的 `data.csv` 存每次运行的测量值，`pairs.csv` 存同种子对照，`throughput.csv` 存判定结果。只比较本流 TCP 确认字节增量除以实际时长。每个场景对每个基线都须满足：吞吐中位数更高、配对增幅中位数超过 0.5%、超过半数配对胜出。脚本成功退出表示数据有效，是否领先看 `pass` 列。0.5% 是持平带，不是置信区间。

[R7 验收摘要](records/throughput.csv) 和 [逐对数据](records/pairs.csv) 对应提交 `5851cf62`，不是本次运行的结果。

## 连接生命周期

```bash
unset KERNEL_DIR
bash tests/lifecycle/run.sh normal
bash tests/lifecycle/run.sh kasan
bash tests/lifecycle/run.sh smp
```

前两项使用 UML，最后一项使用 `qemu-system-x86_64` 的四核 TCG。测试从 R5 切到当前版，反复切换拥塞算法、读取诊断、验证双向数据、卸载，再回滚到 R5。成功时打印 `ROLLBACK_OK` 和 `FINISH:0`。

## 固件升级与回滚

另需 `qemu-system-x86_64` 和 e2fsprogs。准备 [OpenWrt 25.12.6 x86/64 官方镜像](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/) 中的 `openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz`，以及同一内核 ABI 的 R5 包和待测包。R5 可从仓库提交 `9cd4683f` 构建。

```bash
IMAGE=/path/to/openwrt-25.12.6-x86-64-generic-ext4-combined.img.gz \
R5_APK=/path/to/baseline.apk NEW_APK=/path/to/candidate.apk \
bash tests/firmware/run.sh
```

脚本核验镜像哈希，在磁盘副本上断网启动六次，检查升级、重启生效、卸包、回滚和全新安装。仅使用可信的本地 APK。镜像偏移量与此版本绑定，不要绕过校验换用其他固件。`rc-test`、`guest-init` 和 `boot` 仅供来宾系统使用，切勿直接在宿主机执行。
