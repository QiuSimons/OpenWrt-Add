# FlowCone 变更验收

## 谁决定映射是否有效

配置从 CLI 或 OpenWrt 服务进入守护进程。守护进程管理接口、TCX 挂载、配置发布和防火墙续期；TC 程序处理报文、建立和刷新映射。回收由用户态调度，内核程序核对条目后执行。`flowcone-common` 定义两端共用的布局和操作码。

| 变更边界 | 必须维持的行为 | 最小复核入口 |
| --- | --- | --- |
| 映射发布与查找 | 有效期内同一内部端点发往不同对端使用同一外部映射。回包允许不同对端，但不绕过防火墙。正反向索引必须对应同一代、同一端点，不能仅凭端口命中。 | `arena_model_tests`、`preserved_ports_remain_endpoint_independent`、`concurrent_allocator_stress` |
| 端口分配 | 位图是查找提示，不是端口所有权证明。修复提示不能覆盖并发发布的归属。 | `bitmap_model_tests`、`reconcile_repairs_false_free_and_false_occupied_hints` |
| 租约与回收 | 到期队列只决定检查顺序。旧快照不得删除刚续期的映射，旧代回收不得释放新代；退休不等于可立即复用。 | `lease_model_tests`、`embedded_bpf_gc_batch_regressions`、`gc_flush_uses_shared_batch_and_releases_exact_slots` |
| 数据面 | 双栈分开验证；地址或槽位换代后校验和仍须与独立构造的报文相符。跳过的流量不能被改写。 | `checksum-regressions.sh`、`kernel-network-fixtures.sh` |
| 防火墙 | 先验证能写入，再测缺表失败；四个集合续期前后实际走 live 规则，过期时走 fallback。无法读取规则不能当作空规则集。 | `firewall::netlink::tests`、`test_retry_query_failure_never_appends_over_live_rules` |

槽位从 `FREE` 经 `INITIALIZING` 发布为 `ACTIVE`，退休后进入 `RETIRED`。撤销索引后，旧 TC 调用仍可能持有读引用。只有成功等待宽限期，才允许对相应代执行释放；等待失败必须保留隔离状态。参见 [屏障实现](../crates/flowcone-daemon/src/quiescence.rs) 和 [回收程序](../crates/flowcone-ebpf/src/collection.rs)。更换内核时应复核 array-of-maps 更新的等待语义，它不是 UAPI 保证。

## 如何判断测试真的执行了

从仓库根目录运行。默认测试只覆盖非特权路径；模型反例不能替代真实内核回归。

```sh
cargo test --locked --workspace
cargo test --locked -p flowcone-daemon --bin flowcone -- --ignored --list
cargo test --locked -p flowcone-daemon --bin flowcone --release --no-run
```

将最后一条命令输出的测试可执行文件路径设为 `TEST_BINARY`，不要传入普通守护进程或 `netlink_dump` 集成测试。只在一次性 Linux 测试机内以足够权限运行下列命令。复制脚本时保留同目录的 `check-ignored.sh`，它检查用例清单，不是一次实际执行。

```sh
sh scripts/kernel-regressions.sh "$TEST_BINARY"
sh scripts/kernel-network-fixtures.sh "$TEST_BINARY"
sh scripts/checksum-regressions.sh "$TEST_BINARY"
```

第一组排除了成本基准、超长 IPv6 扩展头和套接字校验和用例；第二组提供后两项需要的 veth 环境；第三组是部分重叠的定向回归。不要把三组相加当作唯一用例数。支持非特权用户命名空间的 Linux 可单独验证防火墙和地址转储，不代表具备 BPF 加载能力：

```sh
unshare -Urnm --propagation private "$TEST_BINARY" --ignored firewall::netlink::tests:: --test-threads=1
unshare -Urn python3 crates/flowcone-daemon/tests/netlink_dump_fixture.py
```

记录提交、内核、架构、实际用例名、运行数及结果。`PASS` 要求目标用例确实运行且断言通过；显式执行失败记 `FAIL`，因环境或筛选跳过记 `SKIP`，未测记 `UNVERIFIED`。零匹配不算通过。

性能对照须固定内核、CPU、负载和构建配置。分别记录测试二进制、编译时嵌入的 ELF 与运行时传入 ELF 的哈希：`measure-costs.sh` 只有报文和分配基准使用外部 ELF。JIT 大小和微基准不能替代真实设备的吞吐、尾延迟和硬件卸载验证。
