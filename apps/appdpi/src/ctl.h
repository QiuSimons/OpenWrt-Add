/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 控制面线程与三个交接点（快照 / 执行队列 / 重载握手）。
 *
 * 设计见 docs/architecture.md 与。这里只放**通用
 * 并发原语**，不放业务逻辑：report 写什么、exec 怎么下发都留在 main.c，
 * 通过 struct ctl_ops 注入。所以本模块可以脱离引擎单独编译、单独验证
 * （tests/test_ctl），M1 阶段先不接线。
 *
 * 三条不能破的约束：
 *   - 跨线程状态一律用 C11 原子（<stdatomic.h>），**禁止拿裸 volatile 当同步**：
 *     x86 上裸 volatile 碰巧能跑，ARM 上既不保证顺序也不保证可见性；
 *   - 热路径零分配：影子表、执行队列、meta/cnt 缓冲全部在 ctl_start 时一次
 *     建好，运行期只做 memcpy；
 *   - 快照只允许"拷贝后发布"，控制线程永远不直接读采集线程的 live 表——那样
 *     会在设备行/域名行上读到半写状态（dev_get 的开放寻址、dom_hist 的环形
 *     覆盖、rate_advance 的 memset 都会撕裂），表现为速率锯齿与 top 应用跳变，
 *     而且是静默的。
 */
#ifndef APPDFI_CTL_H
#define APPDFI_CTL_H

#include <stddef.h>
#include <stdint.h>

/* 统计表由 stats.h 定义，ctl 只持有指针，不需要它的布局 */
struct stats;

/* 执行队列：容量 4096 条，单条请求字节上限 512。
 *
 * 4096 是"一次策略风暴里可能要下发的五元组条数"量级；单条 512 装得下
 * struct exec_key（40 B）与 struct exec_mark（44 B）并留了余量。
 * 队列按槽位 calloc，没用到的槽不会被触碰（calloc 的页是惰性的），实际
 * 常驻内存约等于"队列里的条数 x 512 B"，不是标称的 2 MiB。 */
/* 控制线程每轮最多排空多少条。取 64：一批下发摊一次 exec_flush，而一轮
 * 拖太久会把 report 的节拍挤后——面板宁可晚半拍，不能晚好几拍。 */
#define CTL_EXEC_BATCH 64

/* 快照附带的元信息与计数器上限。真实的两份结构是 main.c 的 doc_meta
 * （约 88 B）与 collect.h 的 collect_counters（80 B），这里给 256 B 留出
 * 加字段的余量；超限由 ctl_publish_snapshot 直接报错，不静默截断。 */
#define CTL_META_MAX 256
#define CTL_CNT_MAX  256

/* 控制线程要跑的四件事。全部可传 NULL（测试只验其中一条路径时用）。
 *
 * clone/clear 操作的是影子 stats：真实实现是 stats_clone_live /
 * stats_clear_live（M2 落地），本节点用假实现即可验证交接逻辑，因此
 * 不把 ctl 与 stats.c 的克隆函数硬绑在一起。 */
struct ctl_ops {
    /* dst <- src 的活表拷贝。返回非 0 表示拷贝失败，本轮不发布 */
    int  (*clone)(struct stats *dst, const struct stats *src);
    /* 把上一轮的活跃槽清零 */
    void (*clear)(struct stats *dst);
    /* 控制线程里跑一次 report：snap 是影子表（只读），meta/cnt 是发布时
     * 拷进来的字节块，长度由发布方给定 */
    void (*report)(void *ud, const struct stats *snap,
                   const void *meta, size_t meta_len,
                   const void *cnt, size_t cnt_len);
    /* 排空执行队列：最多取 max 条（max <= CTL_EXEC_BATCH） */
    void (*exec_drain)(void *ud, int max);
    /* 读盘构建一份新配置（控制线程）。返回前必须调 ctl_reload_ready 或
     * ctl_reload_abort，否则请求会一直停在 POSTED，后续 SIGHUP 全被拒 */
    void (*reload_build)(void *ud);
};

/* 启动：建影子 stats（与 live 同 dev_cap）、SPSC 环、控制线程。失败返回 NULL。
 * live 只记下来做非 NULL 校验与后续接线用，ctl 内部不读写它——拷贝源以
 * ctl_publish_snapshot 每次传入的为准。 */
struct ctl *ctl_start(struct stats *live, uint32_t dev_cap,
                      const struct ctl_ops *ops, void *ud);

/* 停：置停止位 → 唤醒（控制线程可能正阻塞在 condvar 上）→ join → 释放。
 * 返回时 c 已失效，不能再被引用。 */
void ctl_stop(struct ctl *c);

/* 快照发布（采集线程在 report 节拍调用）。
 *   0 = 发布成功
 *   1 = 上一份还没被控制线程消费完，本轮跳过（面板看到稍旧的快照，口径不变）
 *  -1 = 参数非法（meta/cnt 超限或指针为空）或 clone 失败，本轮不发布
 * 成功发布时内部顺序是：clear → clone → 拷 meta/cnt → 置 busy → seq++（release）。 */
int  ctl_publish_snapshot(struct ctl *c, const struct stats *live,
                          const void *meta, size_t meta_len,
                          const void *cnt, size_t cnt_len);

/* 控制线程侧对影子表的只读视图（不做等待，指向的缓冲在下次发布时才可能被改写，
 * 而只要上一份没消费完发布就会被跳过，所以控制线程读它的期间内容稳定）。 */
const struct stats *ctl_snapshot_stats(const struct ctl *c);

/* 重载握手（只做状态机，不碰策略对象）：
 *   ctl_post_reload  控制线程构建新对象前发布请求，0 成功 / -1 上一次还没走完
 *   ctl_take_reload  采集线程每轮取一次，1 = 该切换了；同一请求只会返回一次 1
 *   ctl_reload_done  采集线程切换完成（已换指针、已补判流），控制线程可以释放旧对象
 */
int  ctl_post_reload(struct ctl *c);
/* 控制线程构建完成 / 构建失败。ready 置位后采集线程才能 take */
void ctl_reload_ready(struct ctl *c);
void ctl_reload_abort(struct ctl *c);
int  ctl_take_reload(struct ctl *c);
void ctl_reload_done(struct ctl *c);

/* 等控制线程把当前这一份快照跑完（退出前收尾用）。返回 0 = 已空闲，
 * -1 = 超时。不是热路径，内部按 200 µs 轮询 busy 位。 */
int  ctl_wait_idle(struct ctl *c, int timeout_ms);

/* 让控制线程立刻跑一轮（SIGHUP 之后 / 退出前 flush）。可传 NULL。 */
void ctl_wake(struct ctl *c);

#endif
