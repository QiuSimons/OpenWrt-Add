# tcp-bbr3

OpenWrt 的 BBRv3 外置内核模块，算法名为 `bbr3`，附带按连接学习丢包基线的 LFN 补丁。上游为 [hrimfaxi/tcp_bbr_modules](https://github.com/hrimfaxi/tcp_bbr_modules/tree/c5c557584175b5fed8939bf91ec249aed158597d)。

## 适用范围

拥塞控制作用于本机发送的 TCP，包括代理建立的 TCP 连接。纯路由/NAT 转发和 QUIC 不受影响。下载方向由远端发送方的拥塞算法控制。

LFN 使用 RTT、排队时延和探测期丢包变化决定是否放宽丢包响应。RTT 分级不对应固定的地理位置或运营商；浅缓冲和 policer 丢包仍可能被误判为背景丢包。

| 最小 RTT | STARTUP 丢包豁免 | 自动模式稳态上限 | 在途豁免上限 |
| --- | --- | --- | --- |
| < 20ms | 关闭 | 关闭 | 原有 BBR 模型 |
| ≥ 20ms 且 < 80ms | 关闭 | min(3%, 基线 + 0.5%) | 1.15× BDP，PROBE_UP 为 1.30× |
| ≥ 80ms | 自动上限 5%，手动模式使用所设上限 | min(5%, 基线 + 1.0%) | 1.30× BDP |

自动模式要求至少 4 个合格巡航轮，且学得的丢包基线 > 2.0%。学习和长 RTT STARTUP 豁免要求本轮最大排队时延 ≤ 2ms；稳态豁免要求 ≤ 5ms。

探测丢包明显高于巡航时，自动和手动稳态豁免都会暂停。恢复需要 4 个合格学习轮，或在 2–5ms 轻微排队下用 8 个合格巡航轮复核旧基线。60 秒没有合格学习样本，或 TCP 进入 Loss 状态时，丢弃旧基线。完整条件见[实现与测试](DEVELOPMENT.md)。

## 安装与使用

内核模块包必须与固件的架构和 kernel ABI 匹配。安装脚本加载模块后将默认 TCP 算法设为 `bbr3`；加载或设置失败会返回错误。新默认值适用于随后创建、且未自行指定算法的连接。

```sh
cat /proc/sys/net/ipv4/tcp_available_congestion_control
cat /proc/sys/net/ipv4/tcp_congestion_control
ss -ti
```

卸载模块前，先切换默认算法，再关闭仍使用 `bbr3` 的连接。

## 参数

| sysctl（`net.ipv4.` 前缀） | 默认值 | 取值 |
| --- | --- | --- |
| `tcp_bbr_lfn_loss_thresh_pct` | 1 | 0：关闭；1：自动；2–5：手动丢包上限（%） |
| `tcp_bbr_lfn_min_rtt_fresh_ms` | 15000 | RTT 基线有效年龄（ms）；0：不检查；最大 60000 |

手动上限仍受 RTT 分级、排队和样本检查约束。修改百分比后，活跃连接在下一次采样时清除旧学习状态；写入 0 后停止丢包豁免。

```sh
sysctl -w net.ipv4.tcp_bbr_lfn_loss_thresh_pct=1
sysctl -w net.ipv4.tcp_bbr_lfn_min_rtt_fresh_ms=15000
```

模块参数 `lfn_loss_thresh_pct` 和 `lfn_min_rtt_fresh_ms` 设置各网络命名空间的初始值，在加载时校验，加载后只读。运行时使用 sysctl 调整。 若某个命名空间无法注册 LFN 参数，该空间沿用模块初始值，内核会限频记录警告。

## 开发与验证

[回归脚本](tests/run-regressions.py)用于开发机测试，不参与模块构建或路由器运行。构建记录、实现细节和网络测试方法见[实现与测试](DEVELOPMENT.md)。
