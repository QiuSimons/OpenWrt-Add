# tcp-bbr3

R8 在 STARTUP 中检查重传反馈是否足以再次计入带宽平台，不引入新参数。主要针对丢包和 ACK 抖动下的异常早退，并不保证每条连接提速。该源码包未在目标路由器部署。

OpenWrt 内核模块 `kmod-tcp-bbr3`，注册的 TCP 拥塞控制算法名为 `bbr3`。基于 [hrimfaxi/tcp_bbr_modules](https://github.com/hrimfaxi/tcp_bbr_modules/tree/c5c557584175b5fed8939bf91ec249aed158597d)。

仅影响本机发送的 TCP 数据，包括本机代理建立的连接。纯路由、NAT 转发和 QUIC 不受影响。下载方向的拥塞控制由远端发送方决定。

## 安装与升级

只安装与固件架构、内核版本和 ABI 一致的包。安装脚本加载模块并将 `net.ipv4.tcp_congestion_control` 设为 `bbr3`。新默认值适用于之后建立且未自行指定算法的连接。

**从旧版升级需要重启。** 安装新包不会替换内存里已经加载的模块。升级前请清理自定义的模块参数和 sysctl 设置：

- 模块参数：`lfn_loss_thresh_pct`、`lfn_min_rtt_fresh_ms` 和实验版的 `lfn_jitter`。
- sysctl：`net.ipv4.tcp_bbr_lfn_loss_thresh_pct`、`net.ipv4.tcp_bbr_lfn_min_rtt_fresh_ms`。

新版移除了这些接口，不再按 RTT 区间学习丢包豁免。旧参数没有对应的新值。若仍依赖手动丢包上限，请保留旧版。原有 `ecn_low` 加载参数不变，默认关闭。

重启后检查：

```sh
apk info -v kmod-tcp-bbr3
cat /proc/sys/net/ipv4/tcp_available_congestion_control
cat /proc/sys/net/ipv4/tcp_congestion_control
cat /sys/module/tcp_bbr3/parameters/ecn_low
```

## 停用与回滚

先确认 `cubic` 可用，然后切换新连接并卸载软件包：

```sh
sysctl -w net.ipv4.tcp_congestion_control=cubic
apk del kmod-tcp-bbr3
```

已有连接或监听套接字可能继续引用原模块，不要强制卸载。重启并确认旧模块已退出后，再安装与当前固件 ABI 匹配的回退包。若只想临时切换算法，执行第一条命令即可；包内的 sysctl 配置会在下次启动时重新生效。

## 开发与测试

见[实现说明](DEVELOPMENT.md)和[测试工具使用指南](tests/README.md)。从源码拉取后可直接在包内运行回归、六版吞吐对照、内核压力和固件升级测试。
