/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_CHANNEL_H
#define APPDFI_CHANNEL_H

/*
 * 数据通道（带宽容器）。
 *
 * 对应  `系统管理接口 policy addbwo/setbwo/listbwo`。实现说明见
 * docs/architecture.md 与 docs/architecture.md：
 *
 *   - 通道上限 192 个（MAX_BWO）
 *   - 每个通道有：通道带宽、保证带宽、最大带宽、当日限额（0 = 不限）
 *   - 通道内部再分 16 级优先级（MAX_PRIORITY），每级各有保证带宽，
 *     各级保证带宽之和不得超过通道带宽
 *   - 调度是 16 级严格优先级 + 每级独立令牌桶，不是 HTB 的借带宽树
 *
 * 我们落到 Linux 的 tc HTB：HTB 的 class 树能力是 引擎那套固定
 * 16 级严格优先级的超集，所以这里只做"能表达"的部分，不假装
 * 严格优先级（HTB 允许低优先级借空闲带宽，这是行为差异，写进文档）。
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define CHN_NAME_MAX 32
#define CHN_DESC_MAX 64
#define CHN_PRI_MAX 16
#define CHN_MAX 192

/* classid 从 1:10 起，1:1 留给根 class，1:99 留给未分类。
 *
 * 1:99 是保留号：通道 89 及以后的 classid 整体后移一位（见 chn_classid），
 * 否则第 89 条通道会与默认 class 撞号，被默认 class 的定义盖掉。 */
#define CHN_CLASS_BASE 10
#define CHN_CLASS_DEFAULT 99

/* 通道内部的 16 级优先级各占一个 class，接在通道 class 之后另起一段。
 *
 * 为什么不让通道 id 直接左移腾出低位：1:10..1:202 这一段已经被 md5 校验过、
 * 被 test-channel-e2e 钉住的 classid，动它会连带改掉已经验证过的东西。新开
 * 一段互不相交的号段，改动面只在增量上。
 *
 * 编码：1:(256 + (通道 << 4 | 优先级))，最大 256 + (192<<4|15) = 3343。 */
#define CHN_CLASS_PRI_BASE 256

/* 级 >0 的 mark 槽位：通道号占满 1..192，剩下 193..255 共 63 个槽给分级 */
#define CHN_MARK_SLOT_BASE 193
#define CHN_MARK_SLOT_MAX 255
#define CHN_MARK_SLOTS (CHN_MARK_SLOT_MAX - CHN_MARK_SLOT_BASE + 1)

/* mark 的低 8 位是我们的全部空间：honk 占 bit31/30 与 bit27、dae 占
 * 0x100、FlowCone 占 bit26..12、mwan3 占 内部位置，只剩 bit0..7。
 *
 * 这 8 位要同时表达"哪条通道"和"通道里第几级"，所以：
 *   级 0      → mark = 通道号本身（1..192，与不分级时的历史行为一致）
 *   级 1..15  → mark = 193 + 槽位序号，槽位按通道表顺序分配，最多 63 个
 *
 * 为什么不用 skb->priority：HTB 的 classify 确实先看 priority，但实测
 * 6.6 内核上 clsact egress 里的 BPF 写 skb->priority 不生效——同一个钩子
 * 里 tc 的 skbedit 写能进目标 class，BPF 写同一个值却照旧落默认 class
 * （详见 docs/architecture.md 的实测记录）。mark 这一路是实测可用的。 */

struct channel {
    int id;
    char name[CHN_NAME_MAX];
    char desc[CHN_DESC_MAX];
    uint32_t total_kbps;      /* 通道带宽 */
    uint32_t guaranteed_kbps; /* 保证带宽 */
    uint32_t max_kbps;        /* 最大带宽 */
    uint64_t daily_quota_mb;  /* 当日限额，0 = 不限 */
    uint32_t pri_kbps[CHN_PRI_MAX]; /* 每级保证带宽 */
    int enable;

    /* 当日已用字节。used_date 是本地日期（YYYYMMDD），跨天由 chn_usage_sync
     * 清零重算；它跟着 used_bytes 一起落盘——只放内存的话，重启一次就把
     * 当天用量刷掉，"当日限额"变成"每次重启重置的限额"。
     *
     * last_total 是 tc class 计数器的上次读数，只在内存里：class 树重建
     * （改带宽、重启）后计数器归零，落盘的下一次读必然倒挂。 */
    uint64_t used_bytes;
    int64_t  used_date;
    uint64_t last_total;
    int      last_valid;
    /* 下次读到计数时只重建基线、不累加。跨天用：class 计数器不跟着日历
     * 归零，直接求差会把昨天的量算进今天 */
    int      baseline_reset;

    /* 最近一次 chn_usage_sync 读到的 **tc 原始计数**，只用于 status.json
     * 观测，不参与当日限额：
     *
     *   sent_bytes          通道 class 1:(10+id) 的 Sent，含其分级子类
     *   sent_pkts           同一条 `Sent N bytes M pkt` 里的 M（包数）
     *   pri_sent_bytes[pri] 级 class 的 Sent
     *   pri_overlimits[pri] 级 class 的 overlimits（被限速的包数）
     *
     * 它们与 used_bytes 的区别是"不跟日历走、也不跨重启保留"：class 树
     * 重建后计数器从 0 开始，这里读到的就是重建后的量。BPF 的 bpf_marked
     * 是"写进 chn_map 的五元组条数"，既不是字节也不是包，不能与这些值比。 */
    uint64_t sent_bytes;
    uint64_t sent_pkts;
    uint64_t pri_sent_bytes[CHN_PRI_MAX];
    uint64_t pri_overlimits[CHN_PRI_MAX];

    /* 相邻两次采样的差速基线，同样只用于观测、不参与限额（与上面一组
     * 同一个口径，used_bytes 一概不碰）：
     *
     *   sent_ms         本次读数的采样时刻（realtime ms）。0 = 这一拍没读到
     *                   这条通道的 class（树在重建，或通道刚建还没下发），
     *                   此时读数不进基线
     *   prev_sent_bytes / prev_sent_ms  上一次**有效**读数的值与时刻；
     *                   prev_sent_ms 为 0 表示还没有基线（首次采样），
     *                   速率按 0 报，不猜
     *
     * 速率由 chn_rate_bps(prev, cur, prev_ms, cur_ms) 现算，不在这里存：
     * status.json 每秒写一次，只有它知道"本拍"的时刻。读数倒挂（class 树
     * 重建，比上次小）时该函数返回 0，而下一次采样已经把基线挪到本拍读数
     * 上——不能出现负速率，也不能拿重建前的旧读数去减重建后的新读数凑出
     * 一个天文数字。 */
    uint64_t prev_sent_bytes;
    int64_t  prev_sent_ms;
    int64_t  sent_ms;
};

struct chn_store {
    char dir[256];
    struct channel *items;
    int n;
    int cap;
};

struct chn_store *chn_load(const char *dir);
void chn_free(struct chn_store *s);
int chn_save(struct chn_store *s);

struct channel *chn_find(struct chn_store *s, int id);
struct channel *chn_find_name(struct chn_store *s, const char *name);

/* 新建通道，返回 id；重名或超上限返回 -1 */
int chn_add(struct chn_store *s, const char *name);
int chn_remove(struct chn_store *s, int id);

/* 读每个通道的 tc class 字节计数，累计到当日用量；跨天自动清零。
 * dev 传限速所在的接口（init 里下发通道脚本的那个）。返回 0 表示读完，
 * 读不到 tc 的通道保持原值——读失败不能把用量清零，那等于白送一次额度。
 * now_ms 是这次采样的时刻（realtime ms），状态文档的速率基线用它算差分：
 * 并且它必须与 chn_stats_json 的 sample_ms 是同一个数，否则两次采样之间
 * 的时间差对不上，算出来的速率是错的。 */
int chn_usage_sync(struct chn_store *s, const char *dev, int64_t now_ms);

/* 相邻两次采样的字节差 / 时间差 → 当前速率（bit/s）。纯函数，单测直接喂数。
 *
 * 三种情况一律返回 0，不编造值：
 *   - prev_ms <= 0：还没有上一次采样（首次采样，或被重置过的基线）
 *   - cur_ms <= prev_ms：时间没有往前走，除零或负间隔
 *   - cur_bytes < prev_bytes：读数倒挂。class 树被重建过（改带宽、重启），
 *     或者上一次读到的是一条已经不存在的 class。此时差值是负的，拿它算
 *     速率不是负数就是天文数字，只报 0；调用方在下一拍把基线挪到当前读数，
 *     从那里重新起算。
 */
uint64_t chn_rate_bps(uint64_t prev_bytes, uint64_t cur_bytes, int64_t prev_ms,
                      int64_t cur_ms);

/* 从 tc -s class show 的一行里取包数：`Sent N bytes M pkt` 里的 M。
 * 返回 1 = 这一行带着包数，0 = 没有（同一行里找不到 pkt，或数字被折到了
 * 下一行——那一拍按"没读到"处理，不猜）。纯函数，单测用可控输入。 */
int chn_parse_sent_pkts(const char *line, uint64_t *pkts);

/* 当日限额是否已经用完。0 = 不限（quota 为 0）或还有余量 */
int chn_over_quota(const struct channel *c);

/* 当日余量（字节）。quota 为 0 时返回 0，调用方据此显示"不限" */
uint64_t chn_left_bytes(const struct channel *c);

/* 校验：保证 ≤ 总带宽、最大 ≥ 保证、各级保证之和 ≤ 总带宽。
 * 返回 0 通过，<0 失败，错误原因写进 err */
int chn_check(const struct channel *c, char *err, size_t errcap);

/* 通道序号 → nft mark */
uint32_t chn_mark(const struct channel *c);

/* 通道 + 优先级 → 优先级 class 的 classid。pri 为 0（不分级）时返回通道
 * class 本身，调用方据此决定要不要写 skb->priority */
int chn_pri_classid(const struct channel *c, int pri);

/* 通道 + 优先级 → BPF map 里的值：低 8 位通道号，bits 8..11 优先级。
 * 高 8 位放优先级是因为 nft 打标（mark）只能用低 8 位，而 BPF map 是
 * 我们自己的表，没有那个约束。 */
/* (通道, 级) → mark 低 8 位。级 0 返回通道号；级 >0 返回 193..255 的槽位。
 * 槽位按通道表顺序分配，所以分类器与 tc 脚本必须用同一张表算，签名里带
 * store 就是为了保证这一点。级没配保证带宽（或槽位用尽）时退回通道号，
 * 让流量至少还留在通道级限速上。 */
uint32_t chn_pri_mark(const struct chn_store *s, const struct channel *c,
                      int pri);

/* 该 (通道, 级) 是否拿到了独立 mark 槽位。级 0 永远走通道号（不是槽位），
 * 级 >0 没配保证带宽、或 193..255 已用尽时返回 0——此时 mark 退回通道号，
 * 流量仍由通道的 0 级 class 按通道带宽兜住（判据见 chn_pri_mark）。 */
int chn_pri_has_slot(const struct chn_store *s, const struct channel *c,
                     int pri);

/* 分级槽位的用量。used 是已占用的槽位数（0..63），overflow 是因槽位用尽
 * 而退回通道号的分级档数（>=0）。两者都只数 enable && total_kbps>0 的通道，
 * 与 emit_htb/chn_pri_mark 的判据一致。 */
void chn_grade_slot_usage(const struct chn_store *s, int *used, int *overflow);

/* 槽位用尽时的非静默告警。脚本生成、配置重载、启动三处调用；没有溢出时
 * 不输出任何东西。 */
void chn_warn_overflow(const struct chn_store *s);

/* 把通道/分级计量渲染成 status.json 里 `channels` 的值（不含键名）。
 *
 * sample_ms 是最近一次 chn_usage_sync 的采样时刻（realtime ms），0 表示
 * 还没采过；now_ms 只用来算 age_ms。这里只渲染缓存值，**绝不 fork tc**：
 * 采样挂在引擎已有的 30 秒节拍（quota_tick）上，每写一次 status.json 都
 * 读一遍 tc 会把 fork 摊到秒级。interval_ms 是采样周期，由调用方给。
 *
 * `sent_pkts` 与 `sent_bytes` 来自同一次读数；`rate_bps` 由 sample_ms 与
 * 各通道记下的上一条有效读数现算（见 chn_rate_bps），不是另存一份。
 */
int chn_stats_json(FILE *f, const struct chn_store *s, int64_t sample_ms,
                   int64_t now_ms, int interval_ms);
/* 通道序号 → tc classid 的小节号（1:<n> 里的 n） */
int chn_classid(const struct channel *c);

/* ---- tc 脚本生成（纯函数，单测直接比字符串）---- */

/* 每个 class 下面挂的叶子队列（AQM）。
 *
 * HTB 只做带宽分配，不管理队列深度：class 下面默认是 pfifo，队列一深延迟
 * 就上去了。fq_codel 在 OpenWrt 上是编进内核的（不用装包），cake 要
 * kmod-sched-cake。CHN_AQM_NONE 保持旧脚本行为。 */
/* 生成 tc 脚本的参数。
 *
 * 上/下行是两套独立的排队：Linux 的 egress 可以直接在接口上建 HTB，而
 * ingress 没有真正的队列，必须先 redirect 到一个 IFB 设备再在它上面整形。
 *  iprate 就是分上/下行两个字段的（+0x4c / +0x50），所以入向
 * 不是可选项而是对齐项。 */
struct chn_tc_opts {
    const char *dev;         /* 出向接口（必填） */
    uint32_t link_kbps;      /* 链路总速率（必填） */
    const char *in_dev;      /* 入向接口（WAN），NULL = 不做入向 */
    const char *in_ifb;      /* 承载入向整形的 IFB 名，NULL 时用 ifb0 */
};

/* 建 HTB 树：根 qdisc、根 class、每个通道一个 class、每个通道一条 fw filter，
 * 再给每个 class 挂 fq_codel 叶子；给了 in_dev 时再生成入向 redirect 与
 * IFB 上的同一套树。 */
int chn_build_tc_script(const struct chn_store *s,
                        const struct chn_tc_opts *o, char *out, size_t cap,
                        char *err, size_t errcap);

/* 上面那份脚本要多大的缓冲区。按 store 里实际的通道数与级配置算，两个方向
 * 都算进去。**调用方不要写死常量**——写死 16 KiB 时第 30 条通道就生成失败，
 * 而文档写的容量是 192。 */
size_t chn_tc_script_cap(const struct chn_store *s);

/* 清掉我们下发的东西：egress 上的 bpf filter、我们建的 htb 1: 根 qdisc、
 * BPF pin 目录、nft 表。bpf_dir / nft_table 传 NULL 表示不碰那一项。
 * 停机与卸载插件时调用——留着 root qdisc 会让后装的 sqm 之类建不起树。 */
int chn_build_tc_teardown(const char *dev, const char *bpf_dir,
                          const char *nft_table, char *out, size_t cap);

/* 只撤 tc 树：保留 clsact 上的 bpf 过滤器（它同时承担通道打标与地址级
 * 阻断判据，运行时删掉会连带把首包阻断关掉）以及 nft 表与 pin。
 * 面板的「清除限速」走这个；停机/卸载的完整拆除仍用 teardown。 */
int chn_build_tc_clear(const char *dev, char *out, size_t cap);

/* 读回内核里的 class 统计，给面板与 CLI 用 */
int chn_read_stats(const char *dev, int classid, uint64_t *bytes,
                   uint64_t *pkts);

#endif
