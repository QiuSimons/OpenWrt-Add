/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 控制面线程：快照发布/消费、执行队列、重载握手。
 *
 * 线程拓扑见 docs/architecture.md，交接点语义见，
 * 快照技巧见。这个文件里没有业务：report 与 exec 都由 struct ctl_ops
 * 注入，ctl 只负责"什么时候让谁跑"以及两边的数据怎么安全地递过去。
 *
 * 为什么是三个交接点而不是一把锁：数据面（流表/时间轮/stats/ipmap/重组池）
 * 全部保持线程私有、零加锁。跨线程只在这三处，每处各自单向、各自有明确的
 * 生产/消费方，读代码时能一眼看出谁写谁读。
 */
#include "ctl.h"

#include "stats.h"

#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

/* 重载握手的状态。三个状态就是"谁欠谁一步"：
 *   IDLE   —— 没人欠
 *   POSTED —— 控制线程欠采集线程一次切换（请求已发布，等它取）
 *   TAKEN  —— 采集线程欠控制线程一次 ACK（已取走、正在切换；旧对象还不能 free） */
enum {
    CTL_RELOAD_IDLE = 0,
    CTL_RELOAD_POSTED,
    CTL_RELOAD_TAKEN
};

struct ctl {
    /* 启动期就固定下来的东西 */
    struct stats *live;     /* 采集线程的活表，ctl 只持有指针、不读写 */
    struct stats *snap;     /* 影子统计表，与 live 同 dev_cap */
    struct ctl_ops ops;
    void *ud;

    /* ---- 交接点 1：统计快照（采集线程 → 控制线程，单向） ----
     * snap_seq 是发布序号，只在发布成功时 +1；snap_busy 表示"这一份还没被
     * 控制线程消费完"。两者都是原子：控制线程靠 seq 判断有没有新快照，
     * 采集线程靠 busy 判断能不能改写影子表。 */
    _Atomic uint32_t snap_seq;
    _Atomic int      snap_busy;
    /* 元信息与计数器在发布那一刻拷进来。定长内联数组，热路径零分配 */
    size_t  snap_meta_len;
    size_t  snap_cnt_len;
    uint8_t snap_meta[CTL_META_MAX];
    uint8_t snap_cnt[CTL_CNT_MAX];

    /* ---- 交接点 3：重载握手（控制线程发布 → 采集线程切换 → 采集线程 ACK） ---- */
    _Atomic int reload;
    /* 控制线程构建完成的标志：POSTED 之后先由构建方置 1，采集线程才允许
     * take。只有 POSTED 没有 ready 时 take 必须返回 0，否则会切换一份
     * 还没写完的配置 */
    _Atomic int reload_ready;

    /* ---- 线程与唤醒 ----
     * stop 与 wake_pending 都受 lock 保护：阻塞点在 condvar 上，顺序由
     * mutex+cond 建立，不需要 volatile；用 volatile 反而会让人误以为它自己
     * 就够了。wake_pending 是"有人要我跑一轮"的边沿信号——没有它，
     * "现在没事但请你醒一下"（退出前 flush、ACK 到达）就无处表达。 */
    pthread_mutex_t lock;
    pthread_cond_t  cond;
    int stop;
    int wake_pending;
    pthread_t th;
};

int ctl_wait_idle(struct ctl *c, int timeout_ms)
{
    if (!c)
        return 0;
    /* 收尾路径专用：控制线程跑完一份报告就把 busy 清掉，这里等它清。
     * 不用 condvar 是因为消费完成的一方目前没有发广播，为一处收尾
     * 去改控制线程的主循环不划算；200 µs 轮询在退出时只跑几轮。 */
    for (int waited = 0;; waited += 1) {
        if (!atomic_load_explicit(&c->snap_busy, memory_order_acquire))
            return 0;
        if (waited * 200 >= timeout_ms * 1000)
            return -1;
        usleep(200);
    }
}

void ctl_wake(struct ctl *c)
{
    if (!c)
        return;
    /* 拿锁再置位再广播：消费者在锁内判"有活没活"然后 cond_wait（原子地放锁），
     * 所以不会出现"它刚判完没活、信号已经过去"的丢唤醒。信号本身只是提示，
     * 状态量才是真相——醒来发现没活就继续睡 */
    pthread_mutex_lock(&c->lock);
    c->wake_pending = 1;
    pthread_cond_broadcast(&c->cond);
    pthread_mutex_unlock(&c->lock);
}


int ctl_publish_snapshot(struct ctl *c, const struct stats *live,
                         const void *meta, size_t meta_len,
                         const void *cnt, size_t cnt_len)
{
    if (!c)
        return -1;
    if (meta_len > CTL_META_MAX || cnt_len > CTL_CNT_MAX)
        return -1;      /* 超限宁可不发，也不静默截断半份元信息 */
    if ((meta_len && !meta) || (cnt_len && !cnt))
        return -1;

    /* 上一份还没被控制线程消费完：本轮跳过。面板看到的是稍旧一拍的数据，
     * 统计口径不受影响；在这里等反而会把采集线程的 report 节拍拖后，
     * 那正是这次解耦要消掉的东西。 */
    if (atomic_load_explicit(&c->snap_busy, memory_order_acquire))
        return 1;

    if (c->ops.clear)
        c->ops.clear(c->snap);
    if (c->ops.clone && live && c->ops.clone(c->snap, live) != 0)
        return -1;      /* 拷贝失败不发布半份数据，下一轮重来 */

    if (meta_len)
        memcpy(c->snap_meta, meta, meta_len);
    if (cnt_len)
        memcpy(c->snap_cnt, cnt, cnt_len);
    c->snap_meta_len = meta_len;
    c->snap_cnt_len = cnt_len;

    /* 先置 busy 再抬 seq，顺序不能反：控制线程只会在"看见新 seq"之后才清
     * busy，所以这里置的 busy 不可能被它顺手清掉；反过来写（先 seq 后 busy）
     * 就可能出现控制线程已经消费完并清位、这边再把它置回 1 —— 影子表从此
     * 永久锁死，谁也不再发布，而现场毫无报错。 */
    atomic_store_explicit(&c->snap_busy, 1, memory_order_release);
    /* release 发布：seq 之前的 clear/clone/memcpy 必须对拿到新 seq 的读者可见 */
    atomic_fetch_add_explicit(&c->snap_seq, 1, memory_order_release);
    ctl_wake(c);
    return 0;
}

const struct stats *ctl_snapshot_stats(const struct ctl *c)
{
    return c ? c->snap : NULL;
}

int ctl_post_reload(struct ctl *c)
{
    if (!c)
        return -1;
    int expect = CTL_RELOAD_IDLE;
    /* 上一次重载还没走完就拒掉：两次构建叠在一起，旧对象的释放顺序就没法
     * 只靠"等 ACK"保证了。调用方据此跳过本轮，SIGHUP 由主线程下一轮再试 */
    if (!atomic_compare_exchange_strong_explicit(&c->reload, &expect,
                                                 CTL_RELOAD_POSTED,
                                                 memory_order_acq_rel,
                                                 memory_order_acquire))
        return -1;
    atomic_store_explicit(&c->reload_ready, 0, memory_order_release);
    return 0;
}

void ctl_reload_ready(struct ctl *c)
{
    if (!c)
        return;
    atomic_store_explicit(&c->reload_ready, 1, memory_order_release);
    ctl_wake(c);
}

void ctl_reload_abort(struct ctl *c)
{
    if (!c)
        return;
    /* 失败时把状态清回 IDLE：否则这一次失败会把之后的 SIGHUP 永久挡在
     * "上一次还没走完"上，重载彻底失效而日志里只有一句失败 */
    atomic_store_explicit(&c->reload_ready, 0, memory_order_release);
    atomic_store_explicit(&c->reload, CTL_RELOAD_IDLE, memory_order_release);
    ctl_wake(c);
}

int ctl_take_reload(struct ctl *c)
{
    if (!c)
        return 0;
    if (!atomic_load_explicit(&c->reload_ready, memory_order_acquire))
        return 0;
    int expect = CTL_RELOAD_POSTED;
    /* 采集线程每轮都会问一次，所以这里必须是 CAS 而不是 load+store：
     * 同一个请求只能被取走一次，否则会切换两遍并 free 两次旧对象 */
    return atomic_compare_exchange_strong_explicit(&c->reload, &expect,
                                                   CTL_RELOAD_TAKEN,
                                                   memory_order_acq_rel,
                                                   memory_order_acquire) ? 1 : 0;
}

void ctl_reload_done(struct ctl *c)
{
    if (!c)
        return;
    atomic_store_explicit(&c->reload_ready, 0, memory_order_release);
    atomic_store_explicit(&c->reload, CTL_RELOAD_IDLE, memory_order_release);
    /* 控制线程还在等这次 ACK（收到才 free 旧对象），所以必须叫醒它 */
    ctl_wake(c);
}

/* 控制线程的一轮：先排空执行队列，再看有没有新快照要报。
 *
 * 顺序是刻意的——阻断比统计要紧。让 report 的落盘先跑，一条该拦的五元组
 * 就要多等一个节拍。 */
static void ctl_round(struct ctl *c, uint32_t *reported)
{
    /* 每轮都调一次 exec_drain。执行请求走执行层自己的 SPSC 环
     * （exec_enqueue_*），ctl 这里不维护副本：早先那套字节环没有任何
     * 生产者，按它的深度决定排不排空，结果元素一直排到退出才下发
     * （实测 6 条阻断全卡在队列里，直到"收尾补发"才出现）。
     * 空队列时 exec_drain 立即返回，代价是一次函数调用。 */
    if (c->ops.exec_drain)
        c->ops.exec_drain(c->ud, CTL_EXEC_BATCH);

    /* 重载：有请求、还没构建过就让控制线程读盘。构建完由回调置 ready，
     * 采集线程下一轮 loop 里 take。这里每次只调一次，不在这里循环等 */
    if (c->ops.reload_build &&
        atomic_load_explicit(&c->reload, memory_order_acquire) == CTL_RELOAD_POSTED &&
        !atomic_load_explicit(&c->reload_ready, memory_order_acquire))
        c->ops.reload_build(c->ud);

    uint32_t seq = atomic_load_explicit(&c->snap_seq, memory_order_acquire);
    if (seq == *reported)
        return;
    *reported = seq;
    if (c->ops.report)
        c->ops.report(c->ud, c->snap, c->snap_meta, c->snap_meta_len,
                      c->snap_cnt, c->snap_cnt_len);
    /* 消费完才放行下一次发布。放在 report 返回之后：report 里读的正是
     * c->snap，早一步放行就等于允许采集线程改写一块正在被读的内存 */
    atomic_store_explicit(&c->snap_busy, 0, memory_order_release);
}

static void *ctl_main(void *arg)
{
    struct ctl *c = arg;

    /* 线程名：htop 打开"Show threads"时每个线程占一行，两行都叫 appdpi、
     * RSS 又是同一个地址空间的数，看起来就像"两个进程各占 100 多兆"。
     * 起个能分辨的名字，一眼就知道这是同一个进程里的控制面线程。 */
    pthread_setname_np(pthread_self(), "appdpi-ctl");
    /* 从 0 起算而不是读当前值：ctl_start 返回之后才发布的快照才算数，
     * 用"已消费到 0"表示一份都还没消费。写成"读当前 seq"会让启动瞬间
     * 发布的那一份永远不被 report，而它的 busy 位也没人清 —— 之后每次
     * 发布都返回"上轮未消费"，快照从此停摆 */
    uint32_t reported = 0;
    uint32_t loop_seq = 0;

    pthread_mutex_lock(&c->lock);
    for (;;) {
        /* 唤醒条件全是状态量：要停 / 有人叫醒 / 有新快照。
         * 醒来发现没活干就继续等，所以丢一次广播不会丢工作 */
        for (;;) {
            if (c->stop || c->wake_pending)
                break;
            if (atomic_load_explicit(&c->snap_seq, memory_order_acquire) != loop_seq)
                break;
            pthread_cond_wait(&c->cond, &c->lock);
        }
        if (c->stop)
            break;
        c->wake_pending = 0;
        loop_seq = atomic_load_explicit(&c->snap_seq, memory_order_acquire);
        /* 跑一轮时放锁：report 里要写文件、exec_drain 里要 fork nft，
         * 拿着锁做这些会把发布方与采集线程一起堵住 */
        pthread_mutex_unlock(&c->lock);
        ctl_round(c, &reported);
        pthread_mutex_lock(&c->lock);
    }
    pthread_mutex_unlock(&c->lock);
    return NULL;
}

struct ctl *ctl_start(struct stats *live, uint32_t dev_cap,
                      const struct ctl_ops *ops, void *ud)
{
    struct ctl *c = calloc(1, sizeof(*c));

    if (!c)
        return NULL;
    c->live = live;
    if (ops)
        c->ops = *ops;
    c->ud = ud;

    /* 影子表与 live 同 dev_cap：容量对不上时，超过的那部分设备在快照里
     * 会写到另一批槽位，面板上表现为"设备名和流量对不上" */
    c->snap = stats_new(dev_cap);
    if (!c->snap)
        goto fail;

    if (pthread_mutex_init(&c->lock, NULL) != 0)
        goto fail;
    if (pthread_cond_init(&c->cond, NULL) != 0)
        goto fail_lock;
    if (pthread_create(&c->th, NULL, ctl_main, c) != 0)
        goto fail_cond;
    return c;

fail_cond:
    pthread_cond_destroy(&c->cond);
fail_lock:
    pthread_mutex_destroy(&c->lock);
fail:
    stats_free(c->snap);
    free(c);
    return NULL;
}

void ctl_stop(struct ctl *c)
{
    if (!c)
        return;

    pthread_mutex_lock(&c->lock);
    c->stop = 1;
    /* 控制线程此刻多半正阻塞在 cond_wait 上：只置标志不广播的话，它就永远
     * 醒不过来，ctl_stop 卡在 join 上——现场看起来只是"退不出去"，最难查 */
    pthread_cond_broadcast(&c->cond);
    pthread_mutex_unlock(&c->lock);

    pthread_join(c->th, NULL);

    /* join 之后只剩调用方一个线程，可以安全拆掉。返回后 c 已失效 */
    pthread_cond_destroy(&c->cond);
    pthread_mutex_destroy(&c->lock);
    stats_free(c->snap);
    free(c);
}
