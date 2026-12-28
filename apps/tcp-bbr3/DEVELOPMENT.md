# 实现与测试

## 主线 TCP 适配

主线内核的 `rate_sample.losses` 是本次 ACK 新标记的丢包数。模块按 packet-timed loss round 累计 `round_lost` 和 `round_acked`，在 `loss_round_start` 标记的轮次边界检查累计丢包，比较门槛保留 `5/256` 的整数边界。PROBE_UP 的轮内 ACK 继续采样，不用尚未完成的轮次判定过量丢包；ECN 仍逐 ACK 检查。LFN 关闭、低 RTT、应用受限和缺少速率采样时仍累计这些计数。

交付和标记丢包可能跨轮，重传、误判丢包及 SACK reneging 也会影响计数。`prior_in_flight` 是处理 ACK 前的在途量，不能完全还原 Google BBR 树的发送时 `tx_in_flight`。本模块未包含那些 TCP 栈扩展。

兼容层使用内核版本宏选择 API。厂商内核的 backport 可能需要单独调整这些判断。

## LFN 统计与条件

排队时延取当前 RTT 与该 ACK 处理前的 RTT 基线之差，最低为零。2ms/5ms 为启发式门槛，其中 5ms 参考 fq_codel 默认 target；远端瓶颈可能使用不同的队列策略。

- 本轮至少有一个有效的非应用受限、非 delayed-ACK RTT 样本，才能学习或豁免。
- 本轮样本总数至少为 8 包。丢包百分比向上取整至 0.1%。
- 应用受限样本仍记录丢包、交付、在途峰值、探测阶段及排队/CE 迹象。
- 记录本轮是否有可用 RTT 样本及最大排队时延。学习要求最大值 ≤ 2ms，稳态豁免要求最大值 ≤ 5ms。
- 任一有效样本超过 5ms，当前轮停止豁免并清零巡航置信计数。较小的后续样本不会覆盖本轮最大值。
- CE 信号、轮内百分比配置变化、缺少有效 RTT 或样本不足时，不提供豁免。采样只使用当前轮数据。
- 巡航基线只在纯巡航轮更新。要求 RTT 基线新鲜、峰值在途量 ≥ 0.5 × 有效 BDP，且不超过 `max(1.05 × BDP, BDP + 2 包)`。有效 BDP 使用受 `bw_lo` 限制的带宽，巡航上限使用最大带宽。自动模式要求累计 4 个合格巡航轮且丢包基线 > 2.0%。
- 探测丢包统计和下述慢恢复均要求无 CE、无应用受限样本、RTT 基线新鲜、排队 ≤ 5ms、峰值在途量 ≥ 0.5 × 有效 BDP，且确认数与丢包数之和 ≥ `max(52, ceil(有效 BDP / 2))`。52 包时单次丢包占比低于 5/256。探测不受巡航在途上限约束。样本不足不改变 BBR 的正常拥塞响应。
- 有 4 轮巡航置信后，探测丢包 EWMA 超过巡航值 1 个百分点时置 `slope_bad`，清零置信计数并暂停自动和手动稳态豁免。再积累 4 个合格学习轮可恢复。
- 慢恢复只复核旧基线。最大排队在 (2, 5] ms 时，需累计 8 个符合上述要求的纯巡航轮，在途量不超过巡航上限，丢包率不高于旧基线和路径上限。超出排队限制、CE、无效轮或丢包率超过基线会清零慢恢复进度。慢恢复不更新基线或续期。
- 丢包基线与 `min_rtt` 分别计时。距上次合格学习满 60 秒后，在下一次采样时丢弃历史。进入 `TCP_CA_Loss` 同样丢弃历史。`undo_cwnd` 只作废当前轮的 LFN 样本，不回滚已经结束的轮次，也不恢复已经丢弃的历史。

长 RTT STARTUP 使用独立丢包上限，不依赖巡航基线。超过上限或不满足采样、排队条件时，撤销 LFN 豁免，交由已有的 STARTUP 检查处理。带宽平台检测和 ECN 退出条件仍然有效。

快速恢复仅用于最小 RTT ≥ 80ms 或已学得基线 > 2% 的连接。排队引起在途上限削减后，后续轮次需满足最大排队 ≤ 2ms、丢包为零或不高于基线、无 CE/恶化斜率、配置未变且 RTT 基线新鲜，才将低于 1× BDP 的在途上限恢复。该 BDP 来自带宽估计，带宽骤降后可能偏高。

## 状态与诊断

完整 BBR 状态使用堆内存，`icsk_ca_priv` 保存状态指针和内联诊断快照。发送路径在 socket 序列化保护下更新快照；`get_info()` 通过 `READ_ONCE` 读取快照，不解引用堆状态指针。

并发切换拥塞算法时，诊断字段可能是旧值或来自不同 ACK。内联存储用于避免诊断读取与堆状态释放之间的生命周期竞争，不提供多个字段的一致性快照。

状态访问器将克隆处理和分配重试放在独立的慢路径中，正常访问只检查指针与所属 socket。诊断带宽换算缓存原始带宽和 MSS；输入不变时复用结果，RTT 和增益仍逐次更新。初始化会使缓存失效。轮末的两种带宽估计相同时复用一次 BDP 计算，排队采样直接使用已取得状态中的 RTT 基线。

在 x86_64 / Linux 6.12.112 SDK 中，堆状态为 192 字节，内联私有数据为 40 字节，均未超过原有分配档位或 socket 私有区容量。代码体积和算术调用次数可通过编译结果、回归断言检查；实际 CPU 收益需用目标设备上的流量测试测量。

## 回归测试

依赖 Python 3、Git、patch 和本机 C 编译器。在上游 checkout 中检出固定提交，然后从本仓库根目录运行：

```sh
python3 apps/tcp-bbr3/tests/run-regressions.py --upstream /path/to/tcp_bbr_modules
```

脚本通过 `git show` 读取固定提交，在临时目录以零 fuzz 应用全部补丁，提取实际 C 函数并编译运行断言。输入 checkout 保持不变，临时文件在退出时删除。可通过 `CC` 环境变量指定编译器可执行文件。

测试覆盖丢包门槛、轮内与轮末的 PROBE_UP 判断、交付标记跨轮、配置开关、STARTUP 上限、排队增长、样本缺失、应用受限、CE、基线学习与过期、探测样本筛选、两种恢复门槛、Loss 和 undo 回调、sysctl 注册失败、快速路径、状态分配重试、诊断缓存失效和诊断读取。内核依赖使用替身，测试结果不包含真实 TCP 栈的并发时序或网络性能。函数提取依赖当前上游的代码格式；上游结构变化时需同步维护脚本。

构建验证环境为 x86_64、OpenWrt SDK、Linux 6.12.112、GCC 14.3.0。回归断言和完整 APK 构建已通过；实机吞吐、公平性及 KASAN/KCSAN 压力测试尚未执行。

## 网络测试

在隔离中间节点设置 netem，对比 `pct=0` 和 `pct=1`，记录吞吐、重传率、RTT 分位数及竞争流吞吐。单侧 egress 的 delay 是该方向附加时延，实际最小 RTT 需另行测量。

以下为独立案例，`TEST_IF` 替换为测试出口：

```sh
# 随机丢包
tc qdisc replace dev TEST_IF root netem delay 5ms loss random 1%
tc qdisc replace dev TEST_IF root netem delay 40ms loss random 2.5%
tc qdisc replace dev TEST_IF root netem delay 180ms loss random 3%

# TBF 排队限速
tc qdisc replace dev TEST_IF root handle 1: tbf rate 20mbit burst 32k latency 50ms
tc qdisc add dev TEST_IF parent 1:1 handle 10: netem delay 40ms

# Policer 超速丢弃
tc qdisc replace dev TEST_IF root netem delay 40ms
tc qdisc add dev TEST_IF clsact
tc filter add dev TEST_IF egress protocol all pref 100 matchall action police rate 20mbit burst 32k conform-exceed drop

# 清理本例创建的配置
tc filter del dev TEST_IF egress protocol all pref 100
tc qdisc del dev TEST_IF clsact
tc qdisc del dev TEST_IF root
```

还需测试带宽骤降、反向 ACK 拥塞、短连接、小 BDP、多个 CUBIC/BBR 竞争流，以及并行执行 `ss -ti` 和 socket 算法切换。生命周期压力测试使用匹配内核并启用 KASAN/KCSAN。
