/* SPDX-License-Identifier: GPL-2.0-only */
#include "exec.h"
#include "bpf_load.h"
#include "ac.h"
#include "pkt.h"
#include "rules.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define EXEC_BATCH_MAX 64
#define EXEC_TABLE_DEF "appdpi"
#define EXEC_SET4 "blk4"
#define EXEC_SET6 "blk6"
#define EXEC_CHAIN "blkchain"
/* ICMP 没有端口。硬塞进 blk4/blk6 是能写进去的（集合里 inet_service 收 0），
 * 但链上的规则只匹配 tcp/udp/sctp，永远匹配不上——元素白写，包照样过，
 * 日志却报"已丢包"。所以给无端口协议单开一对集合，元组去掉端口。 */
#define EXEC_SET4_NP "blk4np"
/* 目的地址 + 目的端口。
 *
 * 五元组集合只能丢"已经被判定过的那条连接"。现代 HTTPS 大多是几十毫秒的
 * 短连接：SYN 先过去，等引擎从 ClientHello 认出应用、把五元组写进集合时，
 * 连接已经做完并关了——下一次又是新源端口，照样放行。实测一个 B 站首页
 * 请求 79 毫秒结束，日志里明明记着 enforce，页面却毫无影响。
 *
 * 所以 deny 命中时把「源地址 + 对端地址 + 对端端口」记进来：之后同一台
 * 客户端到同一地址端口的新连接，第一个包就被丢，不必再等识别。
 *
 * **源地址必须在键里**。早期版本只写「对端地址 + 端口」，等于「任何源访问
 * 这个对端都丢」——人工加一条规则时误伤范围还能看见，当日限额那种一次写
 * 几十条的路径就会把全网劈掉（docs/architecture.md 复盘过）。
 * 带源地址之后短连接照样拦得住：同一台客户端新建的连接源地址相同、源端口
 * 不同，键仍然命中。 */
#define EXEC_SET4_HOST "blkh4"
#define EXEC_SET6_HOST "blkh6"
#define EXEC_SET6_NP "blk6np"

/* 加锁版本的内部实现（见文件末尾的公共包装） */
static int exec_block_locked(struct exec *e, const struct exec_key *k);
static int exec_mark_locked(struct exec *e, const struct exec_mark *m);
static int exec_flush_locked(struct exec *e);
static void exec_flush_blocks_locked(struct exec *e);

/* 队列元素的两种身份。一个环装两种任务而不是各开一个环：断流与打标在同一
 * 条判定路径上产生，分成两个环就要两个 head/tail、两套满判定，调用方还得
 * 在两个环之间挑"这次哪个满了"，退化路径跟着翻倍。 */
enum exec_qtag {
    EXEC_Q_BLOCK = 1,   /* struct exec_key：一条待阻断的五元组（exec_block 补反向键） */
    EXEC_Q_MARK  = 2    /* struct exec_mark：一条「五元组 → 通道」打标 */
};

struct exec_qent {
    uint8_t tag;
    union {
        struct exec_key k;
        struct exec_mark m;
    } u;
};

struct exec {
    enum exec_mode mode;
    /* 表名的定长存储。上限在 exec.h（EXEC_TABLE_MAX），超长时 exec_new
     * 直接拒绝——脚本里写的名字必须与实际表名一致，截断会建出一张没人
     * 用的表，且 status.json 里报的还是完整名字 */
    char table[EXEC_TABLE_MAX + 1];
    int timeout_s;
    int active;
    const char *degraded;

    struct exec_key batch[EXEC_BATCH_MAX];
    int n_batch;
    /* 地址级批次：填 saddr/daddr/dport/ipver，源端口留 0 */
    struct exec_key host_batch[EXEC_BATCH_MAX];
    int n_host;

    struct exec_mark mark_batch[EXEC_BATCH_MAX];
    int n_mark;

    uint64_t blocked_total;
    uint64_t failed_total;
    uint64_t marked_total;

    /* 执行队列（容量与语义见 exec.h）。生产者只写 q_head、消费者只写 q_tail，
     * 两个都是 C11 原子；环里的元素只在「索引已经发布」之后才被对方读到，
     * 所以槽位内容本身不需要原子 */
    struct exec_qent q[EXEC_QUEUE_CAP];
    atomic_uint q_head;
    atomic_uint q_tail;

    /* 批次与下发路径的互斥。
     *
     * 打开 --async-ctl 之后有两个线程会碰这一层：控制线程排空队列，
     * 采集线程在队列满时退化同步执行。两边都会改 batch[] 并 fork nft，
     * 不加锁就是 data race，而且两份 nft 事务交错还会让集合元素互相覆盖。
     * 锁只在「入队之后真正下发」这一段持有，入队路径不加锁（那是纯 SPSC
     * 环，靠原子索引就够）。未启用异步时锁始终无竞争，代价可以忽略。 */
    pthread_mutex_t lock;

    /* eBPF 分类器：加载成功才能把流写进 map。失败只影响 eBPF 打标这一路，
     * nft 的集合照旧工作，所以不算降级，只把原因留给面板 */
    int bpf_ok;
    char bpf_err[160];
    uint64_t bpf_marked;
    uint64_t bpf_blocked;
    uint64_t bpf_failed;
    uint64_t bpf_verify_failed;
};

const char *exec_mode_name(enum exec_mode m)
{
    return m == EXEC_NFT ? "nft" : "none";
}

/* 五元组里协议的名字。nft 的 inet_proto 接受名字也接受数字，
 * 用名字生成出来的脚本人能直接读 */
static const char *proto_name(uint8_t p)
{
    switch (p) {
    case 6:   return "tcp";
    case 17:  return "udp";
    case 1:   return "icmp";
    case 58:  return "ipv6-icmp";
    case 132: return "sctp";
    default:  return NULL;
    }
}

static int addr_str(const struct exec_key *k, int src, char *out, size_t cap)
{
    const void *p = src ? k->saddr : k->daddr;
    return inet_ntop(k->ipver == 6 ? AF_INET6 : AF_INET, p, out, (socklen_t)cap)
               ? 0 : -1;
}

/* ---- 生成脚本 ---- */

int exec_build_init_script(const char *table, char *out, size_t cap)
{
    const char *t = table && *table ? table : EXEC_TABLE_DEF;
    int n = snprintf(out, cap,
        /* 先把表建起来（空声明，已存在时是 no-op）。destroy 虽然对不存在
         * 的链/表项是幂等的，但**表本身不存在时会报 No such file or
         * directory**，整个脚本就失败了——首次安装和"表被清掉"的场景都会
         * 撞上，表现为执行层静默降级。 */
        "table inet %s { }\n"
        /* 升级路径：旧版的 pipe4/pipe6 声明成 `: mark`，与现在的 `: verdict`
         * 类型冲突，nft 不允许同名 map 换类型；而被规则引用的 map 又删不掉
         * （Device or resource busy）。所以先删掉引用它的 markchain——destroy
         * 对不存在的链不报错——再删 map。集合里的阻断元素不受影响。 */
        "destroy chain inet %s markchain\n"
        "destroy map inet %s pipe4\n"
        "destroy map inet %s pipe6\n"
        /* 地址级集合要换成带源地址的类型，nft 不允许同名 set 换类型；而被
         * blkchain 的规则引用着时 set 也删不掉（Device or resource busy）。
         * 所以按「先摘引用、再删集合」的顺序来，其余集合与它们的元素不动。
         * 代价是升级那一下已有的地址级键会清空——它们本来就带 timeout。 */
        "destroy chain inet %s %s\n"
        "destroy set inet %s %s\n"
        "destroy set inet %s %s\n"
        "table inet %s {\n"
        "    set %s {\n"
        "        type ipv4_addr . inet_proto . inet_service . ipv4_addr . inet_service\n"
        "        flags timeout\n"
        "    }\n"
        "    set %s {\n"
        "        type ipv6_addr . inet_proto . inet_service . ipv6_addr . inet_service\n"
        "        flags timeout\n"
        "    }\n"
        "    set %s {\n"
        "        type ipv4_addr . inet_proto . ipv4_addr\n"
        "        flags timeout\n"
        "    }\n"
        "    set %s {\n"
        "        type ipv6_addr . inet_proto . ipv6_addr\n"
        "        flags timeout\n"
        "    }\n"
        "    set %s {\n"
        /* 源地址在前：规则按 saddr . daddr . dport 求值，元素顺序必须一致 */
        "        type ipv4_addr . ipv4_addr . inet_service\n"
        "        flags timeout\n"
        "    }\n"
        "    set %s {\n"
        "        type ipv6_addr . ipv6_addr . inet_service\n"
        "        flags timeout\n"
        "    }\n"
        /* verdict 而不是 mark：打标必须保留 mark 高位（honk 占 bit31/30 与
         * bit27、dae 占 0x100、FlowCone 占 bit26..12、mwan3 占 内部位置），
         * 而 nft 不允许「掩码写 + map 查值」写进同一条语句。改成跳到一条
         * 常量写的小链，由那条链自己做 `mark & 内部位置 | 通道号`。 */
        "    map pipe4 {\n"
        "        type ipv4_addr . inet_proto . inet_service . ipv4_addr . "
        "inet_service : verdict\n"
        "    }\n"
        "    map pipe6 {\n"
        "        type ipv6_addr . inet_proto . inet_service . ipv6_addr . "
        "inet_service : verdict\n"
        "    }\n"
        "    chain %s {\n"
        "        type filter hook forward priority -150 ; policy accept ;\n"
        /* 协议字段一律用 meta l4proto：IPv6 那边没有 ip6 protocol 这种写法
         * （报错 expected saddr/daddr/version/...），而且扩展头存在时
         * ip6 nexthdr 会指到扩展头而不是传输层，meta l4proto 已经穿过去了 */
        "        meta l4proto { tcp, udp, sctp } ip saddr . meta l4proto . th sport . "
        "ip daddr . th dport @%s drop\n"
        "        meta l4proto { tcp, udp, sctp } ip6 saddr . meta l4proto . th sport . "
        "ip6 daddr . th dport @%s drop\n"
        /* 无端口协议（ICMP）走独立集合。链上必须真的有一条规则去匹配它，
         * 否则集合里的元素永远不会被求值 */
        "        meta l4proto icmp ip saddr . meta l4proto . ip daddr @%s drop\n"
        "        meta l4proto ipv6-icmp ip6 saddr . meta l4proto . ip6 daddr "
        "@%s drop\n"
        /* 地址级：新连接的首包就被丢，不等识别。带 ip saddr 是关键——只写
         * 目的地址的话，一台客户端被断等于全网的该对端被断 */
        "        meta l4proto { tcp, udp, sctp } ip saddr . ip daddr . th dport "
        "@%s drop\n"
        "        meta l4proto { tcp, udp, sctp } ip6 saddr . ip6 daddr . th dport "
        "@%s drop\n"
        "    }\n"
        /* 打标规则由 reset 脚本重建：init 只保证链存在，避免"建表时顺手
         * 追加一遍规则、reset 时再追加一遍"越长越多 */
        "    chain markchain {\n"
        "        type filter hook forward priority -145 ; policy accept ;\n"
        "    }\n"
        "}\n",
        t, t, t, t, t, EXEC_CHAIN, t, EXEC_SET4_HOST, t, EXEC_SET6_HOST, t,
        EXEC_SET4, EXEC_SET6, EXEC_SET4_NP, EXEC_SET6_NP,
        EXEC_SET4_HOST, EXEC_SET6_HOST, EXEC_CHAIN,
        EXEC_SET4, EXEC_SET6, EXEC_SET4_NP, EXEC_SET6_NP,
        EXEC_SET4_HOST, EXEC_SET6_HOST);

    /* cap 为 0 是"只量长度"：snprintf 不写任何字节（out 可以为 NULL），
     * 返回所需的字节数。exec_new 靠它按实际长度分配，不再猜固定缓冲 */
    if (n < 0 || (cap > 0 && (size_t)n >= cap))
        return -1;
    return n;
}

/* 上面的脚本是幂等的，但规则会被重复追加：每次把链清空再重建规则，
 * 集合与其中的元素不受影响。这一步单独发，避免与建表脚本混在一起
 * 导致"表刚建好就把规则刷掉"的中间态。 */
int exec_build_rule_reset_script(const char *table, char *out, size_t cap)
{
    const char *t = table && *table ? table : EXEC_TABLE_DEF;
    int n = snprintf(out, cap,
        "flush chain inet %s %s\n"
        "add rule inet %s %s meta l4proto { tcp, udp, sctp } "
        "ip saddr . meta l4proto . th sport . ip daddr . th dport @%s drop\n"
        "add rule inet %s %s meta l4proto { tcp, udp, sctp } "
        "ip6 saddr . meta l4proto . th sport . ip6 daddr . th dport @%s drop\n"
        "add rule inet %s %s meta l4proto icmp "
        "ip saddr . meta l4proto . ip daddr @%s drop\n"
        "add rule inet %s %s meta l4proto ipv6-icmp "
        "ip6 saddr . meta l4proto . ip6 daddr @%s drop\n"
        "add rule inet %s %s meta l4proto { tcp, udp, sctp } "
        "ip saddr . ip daddr . th dport @%s drop\n"
        "add rule inet %s %s meta l4proto { tcp, udp, sctp } "
        "ip6 saddr . ip6 daddr . th dport @%s drop\n"
        /* vmap（不是 map）：跳到通道自己那条常量写的链，别的链不动 mark 高位 */
        "flush chain inet %s markchain\n"
        "add rule inet %s markchain meta l4proto { tcp, udp, sctp } "
        "ip saddr . meta l4proto . th sport . ip daddr . th dport vmap @pipe4\n"
        "add rule inet %s markchain meta l4proto { tcp, udp, sctp } "
        "ip6 saddr . meta l4proto . th sport . ip6 daddr . th dport vmap @pipe6\n",
        t, EXEC_CHAIN, t, EXEC_CHAIN, EXEC_SET4, t, EXEC_CHAIN, EXEC_SET6,
        t, EXEC_CHAIN, EXEC_SET4_NP, t, EXEC_CHAIN, EXEC_SET6_NP,
        t, EXEC_CHAIN, EXEC_SET4_HOST, t, EXEC_CHAIN, EXEC_SET6_HOST,
        t, t, t);

    /* 同 init：cap 为 0 只量长度。这一段在长表名下最容易溢出——表名出现
     * 10 次，`appdpi` 渲染 1006 字节，`appdpi_e2e_12345` 就是 1106 字节，
     * 旧的 1024 字节缓冲差 82 字节，于是整条阻断静默降级成预演 */
    if (n < 0 || (cap > 0 && (size_t)n >= cap))
        return -1;
    return n;
}

/* 通道链：verdict map 只能跳到链，所以每个通道一条只做常量写的小链。
 *
 * 必须掩码写而不是直接赋值——mark 低 8 位归我们（通道号 1..192），高位是
 * 别人的：honk 用 bit31/30 与 bit27、dae 用 0x100、FlowCone 用 bit26..12、
 * mwan3 用 内部位置。直接 `meta mark set <id>` 会把这些位清掉。
 *
 * 幂等靠 destroy（对不存在的链不报错）。但被 vmap 元素引用的链删不掉，
 * 所以调用方必须先把 map 清空——顺序在 exec_new 里。 */
int exec_build_chain_script(const char *table, const unsigned char *ids, int n,
                            char *out, size_t cap)
{
    const char *t = table && *table ? table : EXEC_TABLE_DEF;
    size_t used = 0;

    if (!out || cap == 0 || !ids)
        return -1;
    if (n < 0)
        n = 0;
    for (int i = 0; i < n; i++) {
        if (!ids[i])
            continue;
        int w = snprintf(out + used, cap - used,
            "destroy chain inet %s chn%u\n"
            "add chain inet %s chn%u\n"
            "add rule inet %s chn%u meta mark set meta mark & 0xffffff00 | 0x%x\n",
            t, ids[i], t, ids[i], t, ids[i], ids[i]);
        if (w < 0 || (size_t)w >= cap - used)
            return -1;
        used += (size_t)w;
    }
    return (int)used;
}

/* 地址级阻断：只写「目的地址 + 目的端口」。同一个对端端口写一次就够，
 * 不必跟源端口走——这正是让新连接首包被丢的关键。 */
int exec_build_host_script(const char *table, const struct exec_key *keys,
                           int n, int timeout_s, char *out, size_t cap)
{
    const char *t = table && *table ? table : EXEC_TABLE_DEF;
    size_t used = 0;
    int written = 0;

    if (!keys || n <= 0 || timeout_s <= 0)
        return -1;
    if (n > EXEC_BATCH_MAX)
        n = EXEC_BATCH_MAX;

    for (int i = 0; i < n; i++) {
        char sa[64], da[64];
        const char *set = keys[i].ipver == 6 ? EXEC_SET6_HOST : EXEC_SET4_HOST;

        /* 源地址缺失就没法写：不带源的键等于「任何源」，正是这个集合要
         * 避免的误伤，宁可少封一条。全 0 也跳过——nft 里 0.0.0.0 不匹配
         * 任何报文，写进去等于「以为封了其实没封」，比不封更糟 */
        if (addr_str(&keys[i], 1, sa, sizeof(sa)) != 0)
            continue;
        {
            size_t alen = keys[i].ipver == 6 ? 16 : 4;
            size_t z;
            for (z = 0; z < alen && keys[i].saddr[z] == 0; z++)
                ;
            if (z == alen)
                continue;
        }
        if (addr_str(&keys[i], 0, da, sizeof(da)) != 0)
            continue;
        /* 地址级键的寿命必须跟着规则走：规则的 --ttl 只作用在五元组键上时，
         * 五元组 4 分钟过期而地址级键留 10 分钟，"临时封 4 分钟"会变成
         * 10 分钟——同一条策略的两半在两个时刻失效，很难解释 */
        int tmo = keys[i].ttl > 0 ? keys[i].ttl : timeout_s;

        int w = snprintf(out + used, cap - used,
                         "add element inet %s %s { %s . %s . %u timeout %ds }\n",
                         t, set, sa, da, keys[i].dport, tmo);
        if (w < 0 || (size_t)w >= cap - used)
            return written > 0 ? written : -1;
        used += (size_t)w;
        written++;
    }
    return written;
}

int exec_build_mark_script(const char *table, const struct exec_mark *marks,
                           int n, char *out, size_t cap)
{
    const char *t = table && *table ? table : EXEC_TABLE_DEF;
    size_t used = 0;
    int written = 0;

    if (!marks || n <= 0)
        return -1;
    if (n > EXEC_BATCH_MAX)
        n = EXEC_BATCH_MAX;

    for (int i = 0; i < n; i++) {
        const struct exec_key *k = &marks[i].key;
        char sa[64], da[64];
        const char *pn = proto_name(k->proto);
        const char *map = k->ipver == 6 ? "pipe6" : "pipe4";

        if (!pn || !marks[i].mark)
            continue;
        if (addr_str(k, 1, sa, sizeof(sa)) != 0)
            continue;
        if (addr_str(k, 0, da, sizeof(da)) != 0)
            continue;

        int w = snprintf(out + used, cap - used,
                         "add element inet %s %s { %s . %s . %u . %s . %u : "
                         "jump chn%u }\n",
                         t, map, sa, pn, k->sport, da, k->dport, marks[i].mark);
        if (w < 0 || (size_t)w >= cap - used)
            return written > 0 ? written : -1;
        used += (size_t)w;
        written++;
    }
    return written;
}

/* 清空全部阻断集合。
 *
 * 用途只有一个：策略改了（删规则、停用规则、改对象表）之后把上一次下发
 * 的阻断撤掉。阻断元素写进内核时带的是 timeout，引擎不回收——删掉规则只
 * 是撤掉"判定依据"，已经拦下的流量还要按每条元素各自的 timeout 继续被丢，
 * 默认 600 秒。用户看到的是"规则都删了还在拦"。
 *
 * 为什么整份清而不是按规则清：集合里的元素不记规则号，五元组键只说明
 * "这条连接被判过"，说不出是哪一条规则判的。要么全清，要么一条都不清。
 * 清空之后仍在传输的流会被重判（reload_rejudge_flows），该拦的很快重新
 * 写回来，代价只是那一下的瞬时放行。 */
int exec_build_block_flush_script(const char *table, char *out, size_t cap)
{
    const char *t = table && *table ? table : EXEC_TABLE_DEF;
    int n = snprintf(out, cap,
        "flush set inet %s %s\n"
        "flush set inet %s %s\n"
        "flush set inet %s %s\n"
        "flush set inet %s %s\n"
        "flush set inet %s %s\n"
        "flush set inet %s %s\n",
        t, EXEC_SET4, t, EXEC_SET6, t, EXEC_SET4_NP, t, EXEC_SET6_NP,
        t, EXEC_SET4_HOST, t, EXEC_SET6_HOST);

    if (n < 0 || (cap > 0 && (size_t)n >= cap))
        return -1;
    return n;
}

int exec_build_map_flush_script(const char *table, char *out, size_t cap)
{
    const char *t = table && *table ? table : EXEC_TABLE_DEF;
    int n = snprintf(out, cap,
        "flush map inet %s pipe4\n"
        "flush map inet %s pipe6\n",
        t, t);

    if (n < 0 || (cap > 0 && (size_t)n >= cap))
        return -1;
    return n;
}

int exec_build_block_script(const char *table, const struct exec_key *keys,
                            int n, int timeout_s, char *out, size_t cap)
{
    const char *t = table && *table ? table : EXEC_TABLE_DEF;
    size_t used = 0;
    int written = 0;

    if (!keys || n <= 0 || timeout_s <= 0)
        return -1;
    if (n > EXEC_BATCH_MAX)
        n = EXEC_BATCH_MAX;

    for (int i = 0; i < n; i++) {
        char sa[64], da[64];
        const char *pn = proto_name(keys[i].proto);

        /* 不认识的协议直接跳过：nft 的集合里没有它的位置，
         * 硬塞会整段脚本语法错，连带把这一批全废掉 */
        if (!pn)
            continue;
        if (addr_str(&keys[i], 1, sa, sizeof(sa)) != 0)
            continue;
        if (addr_str(&keys[i], 0, da, sizeof(da)) != 0)
            continue;

        /* ICMP 没有端口，走去掉端口那一对集合。塞进 blk4/blk6 也能成功，
         * 但链上没有规则会去匹配它，元素等于没写 */
        /* 按条目给超时：规则自己写了 ttl 就用它，否则用全局值 */
        int to = keys[i].ttl > 0 ? keys[i].ttl : timeout_s;

        int w;
        if (keys[i].proto == 1 || keys[i].proto == 58) {
            const char *set = keys[i].ipver == 6 ? EXEC_SET6_NP : EXEC_SET4_NP;
            w = snprintf(out + used, cap - used,
                         "add element inet %s %s { %s . %s . %s timeout %ds }\n",
                         t, set, sa, pn, da, to);
        } else {
            const char *set = keys[i].ipver == 6 ? EXEC_SET6 : EXEC_SET4;
            w = snprintf(out + used, cap - used,
                         "add element inet %s %s { %s . %s . %u . %s . %u timeout %ds }\n",
                         t, set, sa, pn, keys[i].sport, da, keys[i].dport,
                         to);
        }
        if (w < 0 || (size_t)w >= cap - used)
            return written > 0 ? written : -1;
        used += (size_t)w;
        written++;
    }
    return written;
}

long exec_parse_conntrack_deleted(const char *line)
{
    const char *mark;

    if (!line)
        return 0;
    mark = strstr(line, "flow entries have been deleted");
    if (!mark)
        return 0;
    /* 从 "flow" 往左跳过空格，再吃连续数字。这样版本号里的数字不会被误取：
     * "conntrack v1.4.8 (conntrack-tools): 3 flow entries..." 取 3 而不是 1 */
    const char *end = mark;
    while (end > line && (end[-1] == ' ' || end[-1] == '\t'))
        end--;
    const char *num_end = end;
    while (end > line && end[-1] >= '0' && end[-1] <= '9')
        end--;
    if (end == num_end)
        return 0;
    return strtol(end, NULL, 10);
}

int exec_build_teardown_script(const char *table, char *out, size_t cap)
{
    const char *t = table && *table ? table : EXEC_TABLE_DEF;
    int n = snprintf(out, cap, "delete table inet %s\n", t);

    if (n < 0 || (size_t)n >= cap)
        return -1;
    return n;
}

/* ---- 下发 ---- */

/* 把一段脚本喂给 nft。用子进程而不是 libnftables：OpenWrt 上 nft 一定
 * 存在（fw4 依赖它），但开发库不一定装；一次批量下发只付一次 fork 成本。 */
static int run_nft(const char *script)
{
    FILE *p = popen("nft -f - 2>/dev/null", "w");
    int rc;

    if (!p)
        return -1;
    if (fputs(script, p) == EOF) {
        pclose(p);
        return -1;
    }
    rc = pclose(p);
    if (rc == -1)
        return -1;
    return rc == 0 ? 0 : -1;
}

typedef int (*exec_render_fn)(const char *table, char *out, size_t cap);

/* 按实际长度分配一段脚本。
 *
 * 这几段脚本的长度随表名线性增长（建表脚本里表名出现 18 次、reset 脚本里
 * 10 次）。原来给 reset 的固定缓冲是 1024 字节，表名 `appdpi` 渲染 1006 字节
 * （余量只剩 18），`appdpi_e2e_12345` 要 1106 字节——溢出后 exec_new 只把
 * mode 改成 EXEC_NONE 并留一句"生成 nft 脚本失败"，于是"看起来在跑、其实
 * 只是在预演"（`make test-pcap` 那一项红就是这么来的）。
 *
 * 所以这里先量再分配：cap=0 调一次拿到确切长度（snprintf 语义，不写字节），
 * 按它分配，再渲染一次并断言长度一致——不相等说明格式串里混进了随环境变化
 * 的东西，宁可失败也不下发半截脚本。
 *
 * 返回 NULL 表示内存不足或渲染自检失败，调用方必须当成硬失败处理。 */
static char *exec_render_alloc(exec_render_fn fn, const char *table)
{
    char *out;
    int need = fn(table, NULL, 0);

    if (need <= 0)
        return NULL;
    out = malloc((size_t)need + 1);
    if (!out)
        return NULL;
    if (fn(table, out, (size_t)need + 1) != need) {
        free(out);
        return NULL;
    }
    return out;
}

struct exec *exec_new(enum exec_mode mode, const char *table, int timeout_s,
                      const unsigned char *chn_ids, int n_chn)
{
    struct exec *e = calloc(1, sizeof(*e));
    const char *t = table && *table ? table : EXEC_TABLE_DEF;

    if (!e)
        return NULL;

    /* 表名先查长度，超长就明确拒绝启动执行层：不截断、也不"降级成预演了事"。
     * 截断的后果是 nft 里建出一张名字短一截的表，脚本与 status.json 报的名字
     * 对不上，而日志里只有一句含糊的失败——名字越长越难对账。 */
    if (strlen(t) > EXEC_TABLE_MAX) {
        LOGE("nft 表名过长：%zu 字节，上限 %d 字节；拒绝启动执行层（阻断不会生效）",
             strlen(t), (int)EXEC_TABLE_MAX);
        free(e);
        return NULL;
    }

    if (pthread_mutex_init(&e->lock, NULL) != 0) {
        free(e);
        return NULL;
    }
    e->mode = mode;
    e->timeout_s = timeout_s > 0 ? timeout_s : 60;
    memcpy(e->table, t, strlen(t) + 1);

    if (mode == EXEC_NONE)
        return e;

    char *init = exec_render_alloc(exec_build_init_script, e->table);
    char *reset = exec_render_alloc(exec_build_rule_reset_script, e->table);
    if (!init || !reset) {
        /* 走到这里只剩两条路：内存不足，或渲染自检不一致。长度是按实际
         * 需要算出来的，"缓冲太小"已经不是可能的原因了——这点必须写清楚，
         * 否则排障时又会被当成表名问题 */
        LOGE("生成 nft 脚本失败（表名 %s）：拒绝启动执行层", e->table);
        free(init);
        free(reset);
        e->mode = EXEC_NONE;
        e->degraded = "生成 nft 脚本失败（内存不足）";
        return e;
    }

    /* 先建表与集合，再重置规则链。顺序反了会在表还不存在时 flush 报错 */
    int rc = run_nft(init);
    free(init);
    if (rc != 0) {
        free(reset);
        e->mode = EXEC_NONE;
        e->degraded = "无法写入 nftables（需要 root 与 CAP_NET_ADMIN）";
        return e;
    }
    rc = run_nft(reset);
    free(reset);
    if (rc != 0) {
        e->mode = EXEC_NONE;
        e->degraded = "nftables 规则链建立失败";
        return e;
    }

    /* 启动时清掉上次残留的 map：五元组会复用，不清的话新流可能沿用
     * 上一次的分类结果。集合（阻断）不清，元素本来就有 timeout */
    char *flush = exec_render_alloc(exec_build_map_flush_script, e->table);
    if (flush) {
        run_nft(flush);
        free(flush);
    } else {
        LOGW("生成清 map 脚本失败：上次残留的通道映射未清理");
    }

    /* 通道链必须在清空 map 之后建：被元素引用的链删不掉（Device or
     * resource busy），而 nft 的 destroy 是幂等的，所以只要顺序对就行 */
    if (n_chn > 0 && chn_ids) {
        size_t cap = (size_t)n_chn * 160 + 64;
        char *scr = malloc(cap);
        if (!scr) {
            e->degraded = "内存不足，通道链未建立";
        } else {
            int len = exec_build_chain_script(e->table, chn_ids, n_chn, scr, cap);
            if (len < 0) {
                e->degraded = "生成通道链脚本失败";
            } else if (len > 0 && run_nft(scr) != 0) {
                /* 只影响打标：阻断走的是另一组集合，仍然可用 */
                e->degraded = "nftables 通道链建立失败，通道限速不会生效";
            }
            free(scr);
        }
    }

    e->active = 1;

    /* eBPF 分类器。flowtable 把报文从 netfilter 里卸载走之后 nft 的 mark 与
     * drop 都静默失效，这一路才是最终形态；加载不上就退回纯 nft，并在
     * status 里把原因写出去，不静默 */
    const char *obj = getenv("APPDFI_TC_OBJ");
    if (!obj || !*obj)
        obj = APPDFI_BPF_OBJ;
    char berr[160] = "";
    if (bpf_load_if_needed(obj, berr, sizeof(berr)) == 0) {
        e->bpf_ok = 1;
    } else {
        snprintf(e->bpf_err, sizeof(e->bpf_err), "%s", berr);
        LOGW("eBPF 打标不可用：%s", berr);
    }
    return e;
}

/* 主动删掉一张遗留的表。
 *
 * 为什么需要它：执行层是按需创建的（--block-mode nft 或配了限速通道才建），
 * 两者都为假时进程根本不碰 nft，于是**上一次运行建的表会跨重启留在内核里**，
 * 连同 blkchain 上的 drop 规则。集合为空时看不出问题，但之前拦过的地址会被
 * 一直拦下去——用户明明已经把开关关了。
 *
 * 建表脚本用的是声明式 `table inet X { ... }`，nft 对已存在的表是合并语义，
 * 清不掉旧集合，所以这里必须显式 delete。表不存在时 nft 返回非零，忽略即可。
 */
int exec_drop_table(const char *table)
{
    char scr[256];

    if (exec_build_teardown_script(table, scr, sizeof(scr)) < 0)
        return -1;
    return run_nft(scr);
}

/* 表还在不在内核里。
 *
 * 需要它的原因：执行层是"建完就一直用"的，重载时只要 g_exec 非空就直接返回。
 * 但表可能已经被别人删掉——`nft flush ruleset`、防火墙重载、或者用户照着
 * 排障文档里那句「清残留要连表一起删」手工敲了 `nft delete table inet appdpi`。
 * 表没了，之后的阻断全都写进一个不存在的集合：nft 每次报错（被 2>/dev/null
 * 吞掉），日志里命中在涨、内核里一条规则都没有，阻断静默失效。
 *
 * 代价是每次重载多一次 fork，重载本来就是低频动作。
 */
int exec_table_alive(const char *table)
{
    char cmd[256];
    const char *t = table && *table ? table : EXEC_TABLE_DEF;

    snprintf(cmd, sizeof(cmd), "nft list table inet %s >/dev/null 2>&1", t);
    return system(cmd) == 0;
}

void exec_free(struct exec *e)
{
    if (!e)
        return;
    /* 阻断元素带 timeout，会自己过期；但 mark 的 map 没有超时，
     * 残留下来会让复用同一五元组的新流沿用上次的通道，所以收尾时清掉 */
    /* 退出时不清 map：tc 的 class 树不随进程消失，清了分类等于把还在跑的
     * 流量全打回默认通道。残留由下次启动时的初始化脚本清掉。 */
    pthread_mutex_destroy(&e->lock);
    free(e);
}

int exec_is_active(const struct exec *e)
{
    return e && e->active;
}

const char *exec_degraded_reason(const struct exec *e)
{
    /* exec_new 现在会因为表名超长返回 NULL。调用方拿这个返回值拼
     * 「阻断未启用：%s」，给 NULL 会被 printf 打成 (null)，等于把原因吃掉 */
    return e ? e->degraded : "执行层未建立";
}

/* 组播与广播不进阻断。
 *
 * mDNS、SSDP、DHCP、路由发现全靠组播，这些包本身不属于"某个应用的流量"，
 * 被识别成什么都不该丢：丢掉 224.0.0.251 上的 mDNS，整片设备发现就哑了；
 * 丢掉 DHCP 的广播，新设备直接入不了网。而它们又特别容易被应用规则误认，
 * 比如 DNS-SD 里带着一串应用域名。 */
static int addr_is_multicast(int ipver, const void *addr)
{
    const uint8_t *p = addr;
    if (ipver == 4)
        return p[0] >= 224 && p[0] <= 239;
    return p[0] == 0xff;
}

int exec_block_skip(int ipver, const void *daddr, uint16_t dport)
{
    (void)dport;
    /* 只挡组播。DNS/NTP 与内网地址交给策略层判——那里能看出这条规则是
     * "用户显式按端口写的"还是"按应用匹配顺带命中的"，两者该区别对待：
     * 显式写 --outport 53 的人就是想断 DNS，替他跳过等于让配置失效。 */
    return addr_is_multicast(ipver, daddr);
}

static int exec_block_locked(struct exec *e, const struct exec_key *k)
{
    if (!e || !k)
        return -1;
    if (!e->active)
        return 0;   /* 降级模式下收下但什么也不做，由调用方记日志 */

    /* 组播整条放过。它必须在写批之前：mDNS/SSDP/DHCP 的包一进集合，
     * 整片设备发现就哑了，而这些包被认成哪个应用都不该丢。 */
    if (exec_block_skip(k->ipver, k->daddr, k->dport))
        return 0;

    /* 一条流要断两个方向：nft 的规则是对报文方向求值的，只加正向的话
     * 回程包照样出得去（阻断就成了半通）。反向键由这里补齐。 */
    struct exec_key pair[2];
    pair[0] = *k;
    pair[1] = *k;
    pair[1].sport = k->dport;
    pair[1].dport = k->sport;
    pair[1].ttl = k->ttl;   /* 正反两个方向的元素要一起过期，否则回程留着 */
    memcpy(pair[1].saddr, k->daddr, 16);
    memcpy(pair[1].daddr, k->saddr, 16);

    for (int i = 0; i < 2; i++) {
        if (e->n_batch >= EXEC_BATCH_MAX) {
            /* 必须调 _locked：这里已经拿着 e->lock，走公开版 exec_flush
             * 会二次加锁，非递归互斥量把自己锁死。同步路径（--async-ctl 0）
             * 攒到一整批时 100% 挂在这行上 */
            if (exec_flush_locked(e) != 0)
                e->failed_total++;
        }
        e->batch[e->n_batch++] = pair[i];
    }

    /* 只有正向那条的对端才写进地址级集合：反向的对端是内网终端本身，
     * 把它写进去会把整台设备的出向流量都封掉，那是另一回事。
     *
     * 组播在入口处已经放过（exec_block_skip）。DNS/NTP 不在这里挡：显式写了
     * --outport 53 的规则就是要断 DNS，替它跳过等于让配置失效。顺带命中的
     * 路径（当日限额）在调用方自己判断该不该跳，见 main.c 的 quota_block_one */
    if (e->n_host >= EXEC_BATCH_MAX) {
        if (exec_flush_locked(e) != 0)
            e->failed_total++;
        if (e->n_host >= EXEC_BATCH_MAX)
            e->n_host = 0;
    }
    struct exec_key hk;
    memset(&hk, 0, sizeof(hk));
    hk.ipver = k->ipver;
    hk.proto = k->proto;
    hk.dport = k->dport;
    hk.ttl = k->ttl;          /* 与五元组键同一个过期时刻 */
    /* 源地址一定要带：只写对端的话，一台客户端被断就等于全网访问该对端
     * 全断（docs/architecture.md）。源端口留 0——新连接的源端口
     * 每次都变，带上反而一条都命中不了 */
    memcpy(hk.saddr, k->saddr, 16);
    memcpy(hk.daddr, k->daddr, 16);
    e->host_batch[e->n_host++] = hk;
    return 0;
}

/* exec_key → BPF 键。两者语义相同，只是地址宽度固定 16 字节、family 单独放 */
static void bpf_key_of(const struct exec_key *k, struct appdpi_key *out)
{
    memset(out, 0, sizeof(*out));
    memcpy(out->saddr, k->saddr, APPDFI_ADDR_LEN);
    memcpy(out->daddr, k->daddr, APPDFI_ADDR_LEN);
    out->sport = k->sport;
    out->dport = k->dport;
    out->proto = k->proto;
    out->family = k->ipver;
}

static void bpf_key_rev(const struct appdpi_key *k, struct appdpi_key *out)
{
    *out = *k;
    memcpy(out->saddr, k->daddr, APPDFI_ADDR_LEN);
    memcpy(out->daddr, k->saddr, APPDFI_ADDR_LEN);
    out->sport = k->dport;
    out->dport = k->sport;
}

/* 分类器只看报文自己的五元组，下行报文的方向是反的，所以一个流要写两份键。
 * nft 那边只写了正向（下行打不上 mark，见 docs/architecture.md），
 * 这一路顺手把既有缺陷补掉 */
static void bpf_put_pair(const char *map, const struct appdpi_key *k, unsigned val,
                         uint64_t *ok_cnt, uint64_t *fail_cnt)
{
    struct appdpi_key rev;
    bpf_key_rev(k, &rev);
    if (bpf_map_update(map, k, val) == 0)
        (*ok_cnt)++;
    else
        (*fail_cnt)++;
    if (bpf_map_update(map, &rev, val) == 0)
        (*ok_cnt)++;
    else
        (*fail_cnt)++;
}

static int exec_mark_locked(struct exec *e, const struct exec_mark *m)
{
    if (!e || !m)
        return -1;
    if (!e->active)
        return 0;

    if (e->bpf_ok) {
        struct appdpi_key bk;
        bpf_key_of(&m->key, &bk);
        /* 值就是 mark 低 8 位的槽位：分类器只把它写进 skb->mark，HTB 的 fw
         * 过滤器按这个值选 class。级的信息已经在 m->mark 里编码好了
         * （级 0 = 通道号，级 >0 = 193..255 槽位），这里不再另带一份 */
        uint32_t val = m->mark & 0xffu;
        bpf_put_pair(APPDFI_MAP_CHN, &bk, val, &e->bpf_marked, &e->bpf_failed);
        /* 写完立刻读回来：写了但查不到说明键的填充与分类器不一致，
         * 分类器永远命中不了，而 status.json 只会显示"打了标"，
         * 看着完全正常。这条计数专门用来把这种情况暴露出来 */
        {
            unsigned got = 0;
            if (bpf_map_lookup(APPDFI_MAP_CHN, &bk, &got) != 0 || got != val)
                e->bpf_verify_failed++;
        }
    }

    if (e->n_mark >= EXEC_BATCH_MAX) {
        if (exec_flush_locked(e) != 0)
            e->failed_total++;
    }
    e->mark_batch[e->n_mark++] = *m;
    return 0;
}

/* 地址级键写进 BPF：nft 的 blkh4 在 flowtable 下会被绕过，而短连接恰恰
 * 只有这条路径拦得住。键里源地址与源端口清零——只写对端的话，一台客户端
 * 被断就等于全网访问该对端全断（docs/architecture.md）。 */
static void bpf_flush_hosts(struct exec *e)
{
    if (!e->bpf_ok || e->n_host == 0)
        return;
    for (int i = 0; i < e->n_host; i++) {
        struct appdpi_key hk;

        bpf_key_of(&e->host_batch[i], &hk);
        memset(hk.saddr, 0, APPDFI_ADDR_LEN);
        hk.sport = 0;
        int ttl = e->host_batch[i].ttl > 0 ? e->host_batch[i].ttl
                                           : e->timeout_s;
        if (bpf_map_block(APPDFI_MAP_BLK, &hk, ttl) == 0)
            e->bpf_blocked++;
        else
            e->bpf_failed++;
    }
}

static void exec_flush_blocks_locked(struct exec *e)
{
    if (!e || !e->active)
        return;
    char *flush = exec_render_alloc(exec_build_block_flush_script, e->table);
    if (!flush) {
        LOGW("生成清阻断集合脚本失败：已下发的阻断会继续存活到各自超时");
        return;
    }
    run_nft(flush);
    free(flush);
}

static int exec_flush_locked(struct exec *e)
{
    /* 三类脚本拼进同一份缓冲，只 fork 一次 nft。
     *
     * 打标、地址封禁、五元组阻断原来是三次独立的 popen("nft -f -")：在
     * OpenWrt 那种小内存设备上，一次 fork+exec 要复制页表、拉起解释器，
     * 而这三份脚本本来就是同一批、同一时刻要下发的东西。
     *
     * 失败记账仍然按类分开：脚本是一起交的，但"哪一类没下去"要能看出来，
     * 否则排障时只知道"有一批失败了"。 */
    static char script[EXEC_BATCH_MAX * 512];
    size_t used = 0;
    int nm = 0, nh = 0, nb = 0;

    if (!e)
        return 0;
    if (!e->active) {
        e->n_mark = 0;
        e->n_host = 0;
        e->n_batch = 0;
        return 0;
    }

    /* 地址级键走 eBPF：与 nft 脚本无关，先写 */
    bpf_flush_hosts(e);

    if (e->n_mark > 0) {
        script[used] = '\0';
        int w = exec_build_mark_script(e->table, e->mark_batch, e->n_mark,
                                       script + used, sizeof(script) - used);
        if (w <= 0) {
            e->failed_total += (uint64_t)e->n_mark;
            e->n_mark = 0;
        } else {
            nm = w;
            used += strlen(script + used);
        }
    }

    if (e->n_host > 0) {
        script[used] = '\0';
        int w = exec_build_host_script(e->table, e->host_batch, e->n_host,
                                       e->timeout_s, script + used,
                                       sizeof(script) - used);
        if (w <= 0) {
            e->failed_total += (uint64_t)e->n_host;
            e->n_host = 0;
        } else {
            nh = w;
            used += strlen(script + used);
        }
    }
    (void)nh;

    if (e->n_batch > 0) {
        script[used] = '\0';
        int w = exec_build_block_script(e->table, e->batch, e->n_batch,
                                        e->timeout_s, script + used,
                                        sizeof(script) - used);
        if (w <= 0) {
            e->failed_total += (uint64_t)e->n_batch;
            e->n_batch = 0;
        } else {
            nb = w;
            used += strlen(script + used);
        }
    }

    if (used == 0)
        return 0;

    if (run_nft(script) != 0) {
        e->failed_total += (uint64_t)(nm + nh + nb);
        e->n_mark = 0;
        e->n_host = 0;
        e->n_batch = 0;
        return -1;
    }

    e->marked_total += (uint64_t)nm;
    /* 地址封禁不单独计数，与原来的口径一致（这些键同时也是阻断键，
     * 在 bpf_blocked 里已经记过一次） */
    e->blocked_total += (uint64_t)nb;
    e->n_mark = 0;
    e->n_host = 0;
    e->n_batch = 0;
    return 0;
}

/* ---- 执行队列：采集线程（生产者）→ 控制线程（消费者） ------------------
 *
 * 索引用「一直往上加的无符号计数」而不是「取模后的下标」：回绕是模 2^32 的
 * 无符号运算，空（head == tail）与满（head - tail >= EXEC_QUEUE_CAP）两个判定
 * 都不会因为回绕出错，也就省掉了"留一个槽位当哨兵"的写法。
 *
 * 内存序是本文件里唯一跟体系结构有关的地方，写在这里一次说清：
 *   生产者：先把元素写进槽位，再 release 发布 head。消费者 acquire 读到
 *           head 之后才去读槽位，于是「索引涨了、元素还是旧的」不可能发生。
 *   消费者：先读完槽位，再 release 推进 tail。生产者 acquire 读到 tail 之后
 *           才复用那个槽位。
 * x86 上这两处即使省掉也看不出问题，ARM/MIPS 上会真的乱序——所以不能省。 */
static int queue_push(struct exec *e, const struct exec_qent *ent)
{
    unsigned head = atomic_load_explicit(&e->q_head, memory_order_relaxed);
    unsigned tail = atomic_load_explicit(&e->q_tail, memory_order_acquire);

    if (head - tail >= EXEC_QUEUE_CAP)
        return -1;   /* 满：调用方退化同步执行，绝不在这里丢元素 */
    e->q[head % EXEC_QUEUE_CAP] = *ent;
    atomic_store_explicit(&e->q_head, head + 1, memory_order_release);
    return 0;
}

static int queue_pop(struct exec *e, struct exec_qent *ent)
{
    unsigned tail = atomic_load_explicit(&e->q_tail, memory_order_relaxed);
    unsigned head = atomic_load_explicit(&e->q_head, memory_order_acquire);

    if (head == tail)
        return -1;   /* 空 */
    *ent = e->q[tail % EXEC_QUEUE_CAP];
    atomic_store_explicit(&e->q_tail, tail + 1, memory_order_release);
    return 0;
}

int exec_enqueue_block(struct exec *e, const struct exec_key *k)
{
    struct exec_qent ent;

    if (!e || !k)
        return -1;
    memset(&ent, 0, sizeof(ent));
    ent.tag = EXEC_Q_BLOCK;
    ent.u.k = *k;
    return queue_push(e, &ent);
}

int exec_enqueue_mark(struct exec *e, const struct exec_mark *m)
{
    struct exec_qent ent;

    if (!e || !m)
        return -1;
    memset(&ent, 0, sizeof(ent));
    ent.tag = EXEC_Q_MARK;
    ent.u.m = *m;
    return queue_push(e, &ent);
}

/* 参数不是 const：C11 的 atomic_load 只接受非 const 指针（按 volatile 语义
 * 读）。这里只读两个索引、不写任何东西；也不能改成读普通字段——那两个字段
 * 可能正被生产者改着，普通读在 32 位 ARM 上会被拆成两次。 */
int exec_queue_depth(struct exec *e)
{
    unsigned head, tail;

    if (!e)
        return 0;
    head = atomic_load_explicit(&e->q_head, memory_order_acquire);
    tail = atomic_load_explicit(&e->q_tail, memory_order_acquire);
    return (int)(head - tail);
}

int exec_apply(struct exec *e, int max)
{
    int n = 0;

    if (!e || max <= 0)
        return 0;

    /* 一次 apply 只取一次锁：整批下发要么都在，要么都不在。退化成同步
     * 执行的采集线程会在 exec_block 的入口拿同一把锁，于是两条路径不会
     * 同时改 batch[]，也不会同时 fork nft */
    pthread_mutex_lock(&e->lock);
    for (; n < max; n++) {
        struct exec_qent ent;

        if (queue_pop(e, &ent) != 0)
            break;
        /* 逐条走同步版，而不是在这里自己拼批次：一条 block 的正向键与反向键
         * 由 exec_block 一起补，拆到两次 apply 里就会留下"只封了半通"的中间
         * 态，回程包在那个窗口里是通的。执行层的语义只有这一份，不复制 */
        if (ent.tag == EXEC_Q_BLOCK)
            exec_block_locked(e, &ent.u.k);
        else if (ent.tag == EXEC_Q_MARK)
            exec_mark_locked(e, &ent.u.m);

        /* 批次攒满就下发一次。不下发的话元素只是躺在这个结构体里，内核里
         * 一条都没有：看起来"处理了 4096 条"，实际上一条也没生效。
         * 地址级批次（n_host）由 exec_block 自己管，它进不了 exec_pending */
        if (exec_pending(e) >= EXEC_BATCH_MAX)
            (void)exec_flush_locked(e);   /* 失败已在 exec_flush 内计入 failed_total */
    }

    /* 尾巴也要下发：队列里常常只有几条（远不到 EXEC_BATCH_MAX），攒着就是
     * 「拦了但没生效」，而这个窗口正是用户看到"点了阻断还在通"的那几秒。
     * exec_apply 只在控制线程调用，多一次 fork 不影响采集，也没有 sleep */
    if (n > 0 && exec_pending(e) > 0)
        (void)exec_flush_locked(e);
    pthread_mutex_unlock(&e->lock);
    return n;
}

void exec_flush_blocks(struct exec *e)
{
    if (!e)
        return;
    pthread_mutex_lock(&e->lock);
    exec_flush_blocks_locked(e);
    pthread_mutex_unlock(&e->lock);
}

int exec_flush(struct exec *e)
{
    if (!e)
        return -1;
    pthread_mutex_lock(&e->lock);
    int rc = exec_flush_locked(e);
    pthread_mutex_unlock(&e->lock);
    return rc;
}

int exec_block(struct exec *e, const struct exec_key *k)
{
    if (!e)
        return -1;
    pthread_mutex_lock(&e->lock);
    int rc = exec_block_locked(e, k);
    pthread_mutex_unlock(&e->lock);
    return rc;
}

int exec_mark(struct exec *e, const struct exec_mark *m)
{
    if (!e)
        return -1;
    pthread_mutex_lock(&e->lock);
    int rc = exec_mark_locked(e, m);
    pthread_mutex_unlock(&e->lock);
    return rc;
}

int exec_pending(const struct exec *e)
{
    return e ? e->n_batch + e->n_mark : 0;
}

uint64_t exec_marked_total(const struct exec *e)
{
    return e ? e->marked_total : 0;
}

uint64_t exec_blocked_total(const struct exec *e)
{
    return e ? e->blocked_total : 0;
}

/* 防火墙的流量分载开关。
 *
 * 为什么执行层要关心：flowtable 把已建立的连接从 netfilter 里卸载走之后，
 * nft 的 mark 与 drop 都静默失效。这时如果打标还走 nft，面板上一切正常、
 * 限速却根本没生效——这是最难查的一类故障，所以要在状态里显式暴露。
 *
 * 只读配置文件，不引 libuci：引擎是单文件 C 程序，为一个布尔值链上 libuci
 * 不划算，而 /etc/config/firewall 是 OpenWrt 的稳定接口。读不到返回 -1，
 * 与"确定关着"区分开——面板按未知处理，不吓人。 */
int exec_fw_offloading(const char *path)
{
    if (!path || !*path)
        path = "/etc/config/firewall";
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    char line[512];
    int val = 0;
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (strncmp(p, "option", 6) != 0)
            continue;
        p += 6;
        while (*p == ' ' || *p == '\t')
            p++;
        if (strncmp(p, "flow_offloading", 15) != 0)
            continue;
        p += 15;
        while (*p == ' ' || *p == '\t')
            p++;
        /* 值可能是 '1' / 'on' / 'yes'（fw4 写 '1'） */
        if (*p == '\'')
            p++;
        val = (*p == '1' || *p == 'o' || *p == 'y');
        break;
    }
    fclose(f);
    return val ? 1 : 0;
}

int exec_flow_offloading(void) { return exec_fw_offloading("/etc/config/firewall"); }

int exec_bpf_ok(const struct exec *e) { return e ? e->bpf_ok : 0; }

/* ---- 首包判定：把「被阻断应用的域名」灌进数据面的域名表 ----------------
 *
 * 为什么需要这一步：数据面只认 64 位域名哈希，它不认识应用、也不认识策略。
 * 策略（哪些应用要封）在用户态，域名规则（哪个应用有哪些域名）也在用户态，
 * 两者的交集只能由这里算出来灌进去。
 *
 * 只收 suffix 与 exact：
 *   suffix  直接可用——数据面从右往左滚，滚到标签边界时手里的哈希就是这个
 *           后缀的哈希；
 *   exact   用 bit2 标记，只认完整域名；
 *   contains / prefix 表达不成后缀哈希。规则库里这两类域名规则当前有
 *           500 多条（active 口径），它们仍然只能在用户态命中，首包拿不到。
 *           这是 P10 的已知边界，P11 把子串族搬进数据面才补上。
 *
 * 应用过滤是必须的：规则库里三千多条域名规则，把全部灌进去等于"按域名表
 * 无差别丢弃"，那是另一个功能。只灌被 deny 的应用。 */
/* 位图容量在 BPF 侧是 APPDFI_BLKAPP_MAX（数据面 ABI），用户态是
 * APPDFI_MAX_APPS。两者不一致时"被封应用"会被静默截断，所以这里钉死 */
_Static_assert(APPDFI_BLKAPP_MAX == APPDFI_MAX_APPS,
               "blkapp_map 容量与用户态应用上限必须一致");

int exec_dom_collect(const struct rule_set *rs, const unsigned short *apps,
                     int n_apps, struct exec_dom_ent *out, int cap)
{
    unsigned char want[APPDFI_MAX_APPS / 8];
    int n = 0;

    if (!rs || !out || cap <= 0)
        return 0;

    memset(want, 0, sizeof(want));
    for (int i = 0; i < n_apps; i++) {
        if (apps[i] < APPDFI_MAX_APPS)
            want[apps[i] >> 3] |= (unsigned char)(1u << (apps[i] & 7));
    }

    for (uint32_t i = 0; i < rs->n_rules && n < cap; i++) {
        const struct rule *r = &rs->rules[i];
        const char *pat = r->pattern;
        struct exec_dom_ent *e;
        unsigned bits;
        size_t len;

        if (r->type != RULE_DOMAIN || r->app_id >= APPDFI_MAX_APPS)
            continue;
        if (!(want[r->app_id >> 3] & (1u << (r->app_id & 7))))
            continue;

        if (r->kind == MATCH_EXACT)
            bits = APPDFI_DOM_BIT_EXACT;
        else if (r->kind == MATCH_SUFFIX)
            bits = APPDFI_DOM_BIT_ANY;
        else
            continue;
        /* hostkey 里的前导点表示「必须是子域名」，数据面用 bit1 区分。
         * 前导点必须先剥掉再算哈希：表里存的是 kktv8.com，哈希也必须按
         * 剥离后的串算，否则永远对不上数据面滚出来的后缀哈希。 */
        if (pat[0] == '.') {
            bits = (r->kind == MATCH_EXACT) ? APPDFI_DOM_BIT_EXACT
                                            : APPDFI_DOM_BIT_SUB;
            pat++;
        }
        len = strlen(pat);
        if (len == 0 || len > APPDFI_DOM_MAX)
            continue;   /* 数据面的栈缓冲放不下，只能在用户态拦 */

        e = &out[n++];
        e->hash = appdpi_dom_hash(pat, (unsigned int)len);
        e->bits = bits;
        /* 前向哈希只服务明文 HTTP 的 Host，那是完整主机名精确匹配。
         * 带前导点的规则（只封子域名）表达不了，留 0 表示"不进前向表"；
         * 后缀规则进前向表只覆盖它自己那一层，子域名仍由 TLS 那条路管。 */
        e->fwd = (bits == APPDFI_DOM_BIT_SUB)
                     ? 0ULL
                     : appdpi_fwd_hash(pat, (unsigned int)len);
    }

    /* 第二遍：子键主域名要带 APPDFI_DOM_BIT_SK。
     *
     * 两种情形，都不能漏：
     *   1. 主域名**已经**因为某个被封应用的域名规则进了表（839 的
     *      `.bdimg.com` 就是这种）。这一条命中时数据面原本直接丢，于是
     *      挂在下面的 2058 子键一起被封（多封）。这里在同一个 hash 上把
     *      SK 位叠进去，判定改由子键链做。
     *   2. 应用只有子键、没有域名规则（2058 这类）：如果它被封，主域名
     *      本身进不了表，子键命中了也没人问。这种情况下补一条 SUB|SK。
     *
     * 最低语义是 SUB：子键只挂在主域名的子域名上（窗口非空），ANY 会把
     * 主域名本身也拦掉，比现状多封一层。 */
    for (uint32_t i = 0; i < rs->n_subkeys; i++) {
        const struct subkey *k = &rs->subkeys[i];
        int blocked_app;
        const char *md;
        unsigned long long h;
        size_t len;
        int j;

        if (!k->main_domain[0])
            continue;
        md = k->main_domain;
        if (md[0] == '#' || md[0] == '^')
            md++;
        if (md[0] == '.')
            md++;
        len = strlen(md);
        if (len == 0 || len > APPDFI_DOM_MAX)
            continue;
        h = appdpi_dom_hash(md, (unsigned int)len);
        for (j = 0; j < n; j++) {
            if (out[j].hash == h) {
                out[j].bits |= APPDFI_DOM_BIT_SK;
                break;
            }
        }
        if (j < n)
            continue;   /* 情形 1：叠位即可，不新增条目 */
        blocked_app = k->app_id < APPDFI_MAX_APPS &&
                      (want[k->app_id >> 3] & (1u << (k->app_id & 7)));
        if (!blocked_app || n >= cap)
            continue;   /* 情形 2 只给被封应用补 */
        {
            struct exec_dom_ent *ge = &out[n++];

            ge->hash = h;
            ge->bits = APPDFI_DOM_BIT_SUB | APPDFI_DOM_BIT_SK;
            ge->fwd = 0ULL;   /* 前向表表达不了"任意子域名" */
        }
    }
    return n;
}

/* ---- P5：子键（`[subkeys]`）编进数据面 ---------------------------------
 *
 * 数据面只认两样东西：「主域名哈希 → 组号」和「组内一串定长模式」。两样都
 * 得由这里按规则包算出来——数据面不认识字符串，也不该在热路径上算哈希。
 *
 * 三条约束，每条都会改变"封多少"：
 *   1. 组号必须**稳定**：按主域名哈希升序编号（哈希只取决于域名本身），
 *      不随"哪些应用被 deny"变化。否则策略改一次就要重写整张表，重写期间
 *      数据面看到的是半套。
 *   2. 组内顺序 = 规则包行序。数据面首个命中即返回，顺序一换结论就换
 *      （Q35 的 `.weixin.qq.com`：`work` 排在 `meeting.work` 前面，
 *      窗口 "meeting.work" 才归 637）。
 *   3. contains 不进表（要滚动哈希，是上一版顶到 1000001 条指令的原因），
 *      但要计数、要打日志——"少了几十条规则"在数据面上看不出来，只表现
 *      为"某几个子域名封不住"。
 *
 * 窗口语义见 rules_match_subkey()（= 规则库的 匹配逻辑）：
 * 比较对象是主域名左边的窗口；主域名带 `#`/`^` 标记或前导点时（规则包
 * 110 个主域名全是这两种之一），窗口还要吃掉紧邻边界的那一个点，所以
 * skgrp_map 的值里带 APPDFI_SUBKEY_DOT。 */
struct exec_subkey_grp {
    unsigned long long key;   /* 主域名剥标记后的右滚动哈希 */
    unsigned int flags;       /* APPDFI_SUBKEY_DOT 或 0 */
    unsigned int group;       /* 1 起；0 = 超限没进表 */
    unsigned int n;           /* 已装的非 contains 条数 */
    unsigned int ncont;       /* 已装的 contains 条数（数据面另走一张表） */
    char name[96];            /* 剥掉标记与前导点的规范化域名，用于去重 */
};

/* contains 一条的编译结果：哈希与幂在用户态算好，数据面只做 O(1) 比较 */
struct exec_subkey_hash_ent {
    unsigned int group;
    unsigned int idx;
    struct appdpi_subkey_hash h;
};

struct exec_subkey_ent {
    unsigned int group;
    unsigned int idx;
    struct appdpi_subkey_pat pat;
};

/* 主域名 → 规范化串（剥 `#`/`^` 标记，再剥前导点）。返回值指向 s 内部，
 * *dot 置 1 表示窗口要吃掉边界那个点。 */
static const char *subkey_norm(const char *md, int *dot)
{
    if (md[0] == '#' || md[0] == '^') {
        *dot = 1;
        md++;
    }
    if (md[0] == '.') {
        *dot = 1;
        md++;
    }
    return md;
}

/* 模式 → 5 个 u64 块（小端），顺手折成小写：数据面把窗口也折成小写之后
 * 直接按字节比，等价于 rules_match_subkey 的 strncasecmp。 */
static void subkey_pack(const char *pat, size_t pl, struct appdpi_subkey_pat *p)
{
    memset(p, 0, sizeof(*p));
    p->len = (unsigned char)pl;
    for (int k = 0; k < 5; k++) {
        unsigned long long v = 0;

        for (int j = 0; j < 8; j++) {
            size_t at = (size_t)k * 8 + (size_t)j;
            unsigned char c;

            if (at >= pl)
                break;
            c = (unsigned char)pat[at];
            if (c >= 'A' && c <= 'Z')
                c = (unsigned char)(c + 32);
            v |= (unsigned long long)c << (j * 8);
        }
        /* blk[k] 是 8 字节数组：按小端写进去，数据面用 memcpy 当 u64 读 */
        for (int b = 0; b < 8; b++)
            p->blk[k][b] = (unsigned char)(v >> (b * 8));
    }
}

static int subkey_grp_cmp(const void *a, const void *b)
{
    const struct exec_subkey_grp *x = a, *y = b;

    if (x->key != y->key)
        return x->key < y->key ? -1 : 1;
    /* 哈希相同时按域名定序，保证同一份规则包每次编出来的组号一致 */
    return strcmp(x->name, y->name);
}

/* contains 模式的滚动哈希与幂。口径与数据面 sub_hash_hit 完全一致：
 *   hash = Σ fold(pat[k]) * P^(plen-1-k)，pow = P^(plen-1)，P = 内部位置
 * 折叠 = 大写转小写；窗口在数据面已经折过一遍，比较时不再处理字符。 */
static void subkey_poly_hash(const char *pat, size_t plen,
                            unsigned long long *hash, unsigned long long *pow)
{
    unsigned long long h = 0, p = 1;

    for (size_t i = 0; i < plen; i++) {
        unsigned char c = (unsigned char)pat[i];

        if (c >= 'A' && c <= 'Z')
            c = (unsigned char)(c + 32);
        h = h * APPDFI_DOM_HASH_P + c;
    }
    for (size_t i = 1; i < plen; i++)
        p *= APPDFI_DOM_HASH_P;
    *hash = h;
    *pow = p;
}

/* 纯函数：把 rs->subkeys 编成「组表 + 组内条目 + contains 哈希条目」，单测与
 * 验证工具直接用结果，不碰内核。返回进表的非 contains 条目数。 */
static int exec_subkey_collect(const struct rule_set *rs,
                               struct exec_subkey_grp *grps, int grp_cap,
                               int *n_grp,
                               struct exec_subkey_ent *ents, int ent_cap,
                               int *n_ent,
                               struct exec_subkey_hash_ent *hents, int hcap,
                               int *n_hent,
                               unsigned int *skipped_contains,
                               unsigned int *pat_dropped,
                               unsigned int *grp_dropped)
{
    int ng = 0, ne = 0, nh = 0;
    unsigned int skip = 0, pdrop = 0, gdrop = 0;

    if (skipped_contains)
        *skipped_contains = 0;
    if (pat_dropped)
        *pat_dropped = 0;
    if (grp_dropped)
        *grp_dropped = 0;
    if (!rs || !grps || grp_cap <= 0 || ent_cap < 0)
        return 0;

    /* 第一遍：去重主域名、算出哈希与 dot 位。contains 行的主域名也要建组：
     * 它们的模式进另一张表，但组号与窗口边界是共用的。 */
    for (uint32_t i = 0; i < rs->n_subkeys; i++) {
        const struct subkey *k = &rs->subkeys[i];
        const char *md;
        int dot = 0, found = 0;
        size_t len;

        if (!k->main_domain[0])
            continue;
        md = subkey_norm(k->main_domain, &dot);
        len = strlen(md);
        if (len == 0 || len > APPDFI_DOM_MAX)
            continue;
        for (int g = 0; g < ng; g++) {
            if (!strcmp(grps[g].name, md)) {
                /* 同一个规范化域名出现两种边界语义（如既有 `#a.com` 又有
                 * `a.com`）：数据面一个组只能有一种窗口。取先出现的那个，
                 * 后面那种的子键会被丢弃——不静默，计入 dropped。 */
                if (grps[g].flags != (unsigned int)(dot ? APPDFI_SUBKEY_DOT : 0))
                    gdrop++;
                found = 1;
                break;
            }
        }
        if (found)
            continue;
        if (ng >= grp_cap) {
            /* 超限：这一组的子键全部进不了表，计数由第二遍补上 */
            gdrop++;
            continue;
        }
        memset(&grps[ng], 0, sizeof(grps[ng]));
        snprintf(grps[ng].name, sizeof(grps[ng].name), "%s", md);
        grps[ng].key = appdpi_dom_hash(md, (unsigned int)len);
        grps[ng].flags = dot ? APPDFI_SUBKEY_DOT : 0;
        ng++;
    }

    /* 组号按哈希升序稳定分配。1 起，0 留给"这个主域名没有子键" */
    qsort(grps, (size_t)ng, sizeof(grps[0]), subkey_grp_cmp);
    for (int g = 0; g < ng; g++)
        grps[g].group = (unsigned int)g + 1;

    /* 第二遍：按规则包行序把条目分到各组。组内顺序 = 行序，数据面首个
     * 命中即返回，所以这里不能重排。 */
    for (uint32_t i = 0; i < rs->n_subkeys; i++) {
        const struct subkey *k = &rs->subkeys[i];
        struct appdpi_subkey_pat pat;
        const char *md;
        size_t pl;
        unsigned char kind;
        int dot = 0, g;

        if (k->kind == MATCH_CONTAINS) {
            /* contains 走另一张表：窗口里滑一遍就行，不需要子键表那套边界
             * 规则。槽位与子键条目分开编号，rank 仍用全局行号——两套表的
             * 命中结果按 rank 比大小，等价于用户态的数组序。 */
            unsigned long long hh, pw;

            md = subkey_norm(k->main_domain, &dot);
            for (g = 0; g < ng; g++)
                if (!strcmp(grps[g].name, md))
                    break;
            if (g >= ng)
                continue;   /* 组超限：这个主域名第一遍就没进表 */
            pl = strlen(k->pattern);
            if (pl == 0 || pl > APPDFI_SUBKEY_WIN || i > 65534 ||
                grps[g].ncont >= APPDFI_SUBKEY_CONT_K || nh >= hcap) {
                skip++;
                continue;
            }
            subkey_poly_hash(k->pattern, pl, &hh, &pw);
            hents[nh].group = grps[g].group;
            hents[nh].idx = grps[g].ncont;
            hents[nh].h.plen = (unsigned int)pl;
            hents[nh].h.app_id = k->app_id;
            hents[nh].h.rank = (unsigned int)i;
            hents[nh].h.pad = 0;
            hents[nh].h.hash = hh;
            hents[nh].h.pow = pw;
            grps[g].ncont++;
            nh++;
            continue;
        }
        md = subkey_norm(k->main_domain, &dot);
        for (g = 0; g < ng; g++)
            if (!strcmp(grps[g].name, md))
                break;
        if (g >= ng) {
            pdrop++;    /* 组超限，或这条命中不了任何组 */
            continue;
        }
        /* kind 的映射：规则包的 match 列 → 数据面 ABI。
         * MATCH_PREFIX/MATCH_SUFFIX/MATCH_DOT_SUFFIX 是 rules.c 的三种方式，
         * 与flags>>1 的 1/2/3 一一对应（contains 是 0，不进表）。
         * 注意先打包再填 kind/app_id：subkey_pack 会整块清零。 */
        switch (k->kind) {
        case MATCH_PREFIX:
            kind = APPDFI_SK_PREFIX;
            break;
        case MATCH_SUFFIX:
            kind = APPDFI_SK_SUFFIX;
            break;
        case MATCH_DOT_SUFFIX:
            kind = APPDFI_SK_DOT_SUFFIX;
            break;
        default:
            pdrop++;
            continue;
        }
        pl = strlen(k->pattern);
        if (pl == 0 || pl > APPDFI_SUBKEY_PAT_MAX) {
            pdrop++;
            continue;
        }
        if (grps[g].n >= APPDFI_SUBKEY_K) {
            pdrop++;
            continue;
        }
        /* rank 必须能塞进 (rank + 1) 的 16 位：规则包 [subkeys] 段实际 502 行，
         * 这里只是把 ABI 的上界挡在装载侧，不让它静默回绕成别的顺序 */
        if (i > 65534) {
            pdrop++;
            continue;
        }
        subkey_pack(k->pattern, pl, &pat);
        pat.kind = kind;
        pat.app_id = k->app_id;
        pat.rank = (unsigned short)i;
        if (ne >= ent_cap) {
            pdrop++;
            continue;
        }
        ents[ne].group = grps[g].group;
        ents[ne].idx = grps[g].n;
        ents[ne].pat = pat;
        grps[g].n++;
        ne++;
    }

    if (n_hent)
        *n_hent = nh;
    if (skipped_contains)
        *skipped_contains = skip;
    if (pat_dropped)
        *pat_dropped = pdrop;
    if (grp_dropped)
        *grp_dropped = gdrop;
    if (n_grp)
        *n_grp = ng;
    if (n_ent)
        *n_ent = ne;
    return ne;
}

/* 一个主机名最多会命中几层嵌套主域名组：对每个组名，数它自己是哪些组名的
 * 点边界后缀（含自己）。数据面每次 SNI 只收 APPDFI_SUBKEY_CANDS 个候选，
 * 超过时按扫描顺序丢掉更靠后的边界；这里算出来告警，不静默。 */
static int subkey_max_depth(const struct exec_subkey_grp *grps, int ng)
{
    int max = 0;

    for (int a = 0; a < ng; a++) {
        size_t la = strlen(grps[a].name);
        int d = 1;

        for (int b = 0; b < ng; b++) {
            size_t lb;

            if (a == b)
                continue;
            lb = strlen(grps[b].name);
            if (la > lb && grps[a].name[la - lb - 1] == '.' &&
                !strcmp(grps[a].name + la - lb, grps[b].name))
                d++;
        }
        if (d > max)
            max = d;
    }
    return max;
}

/* 把编译结果灌进数据面。begin → 组表 → 组内条目（每组末尾一个 len==0 的
 * 结束标记）→ commit 记账。失败时返回 -1，调用方只记日志（数据面判定的
 * 结论不受影响：没有组表时主域名命中照样丢）。 */
static int exec_subkey_sync(struct exec *e, const struct rule_set *rs)
{
    struct exec_subkey_grp *grps;
    struct exec_subkey_ent *ents;
    struct exec_subkey_hash_ent *hents;
    struct appdpi_subkey_pat end;
    unsigned int skip = 0, pdrop = 0, gdrop = 0;
    int ng = 0, ne = 0, nh = 0, pushed = 0, gcap;

    if (!e || !exec_bpf_ok(e) || !rs)
        return -1;
    /* 子键程序加载失败（例如 6.12 verifier 上限）时这一整套表没有任何读者：
     * 写了只是每次重载 900 多次 map 更新 + 一串"已就绪"的假日志。 */
    if (!bpf_subkey_ok()) {
        LOGI("子键程序未加载（降级），跳过子键表同步");
        return -1;
    }
    gcap = (int)(rs->n_subkeys + 1);
    grps = calloc((size_t)gcap, sizeof(*grps));
    ents = calloc((size_t)rs->n_subkeys + 1, sizeof(*ents));
    hents = calloc((size_t)rs->n_subkeys + 1, sizeof(*hents));
    if (!grps || !ents || !hents) {
        free(grps);
        free(ents);
        free(hents);
        return -1;
    }
    memset(&end, 0, sizeof(end));
    exec_subkey_collect(rs, grps, gcap, &ng, ents, (int)rs->n_subkeys, &ne,
                        hents, (int)rs->n_subkeys, &nh, &skip, &pdrop, &gdrop);
    {
        int depth = subkey_max_depth(grps, ng);

        if (depth > APPDFI_SUBKEY_CANDS)
            LOGW("子键嵌套深度 %d 超过数据面候选上限 %d：更深的那几层边界匹配不到",
                 depth, APPDFI_SUBKEY_CANDS);
    }

    bpf_subkey_begin();
    for (int g = 0; g < ng; g++) {
        if (grps[g].group == 0)
            continue;
        if (bpf_subkey_add_group(grps[g].key, grps[g].group, grps[g].flags,
                                 grps[g].ncont) == 0)
            pushed++;
    }
    for (int i = 0; i < nh; i++) {
        if (bpf_subkey_add_hash(hents[i].group, hents[i].idx, &hents[i].h) == 0)
            pushed++;
        else
            pdrop++;
    }
    for (int i = 0; i < ne; i++) {
        if (bpf_subkey_add_pat(ents[i].group, ents[i].idx, &ents[i].pat) == 0)
            pushed++;
        else
            pdrop++;
    }
    /* 每组末尾的结束标记：数据面读到 len==0 就早退，旧条目一律不可达。
     * 它也是"写进数据面"的一项——不计数的话 pushed 恒比总数少 ng，
     * 每次重载都会报一条假的"有 N 项没写进数据面"。 */
    for (int g = 0; g < ng; g++) {
        if (bpf_subkey_add_pat(grps[g].group, grps[g].n, &end) == 0)
            pushed++;
        else
            pdrop++;
    }
    bpf_subkey_commit(skip, pdrop, gdrop);

    LOGI("子键已就绪：%d 组 / %d 条 + %d 条 contains 进数据面（按主域名哈希排序分配组号）",
         ng, ne, nh);
    if (skip)
        LOGW("[subkeys] %u 条 contains 装不下被丢（超槽位或模式过长）", skip);
    if (pdrop || gdrop)
        LOGW("子键有 %u 条装不下被丢（超限或模式过长），%u 个主域名超过组数上限 %d",
             pdrop, gdrop, APPDFI_SUBKEY_GROUPS);
    if (pushed < ng + ne + nh + ng)
        LOGW("子键表有 %d 项没写进数据面（共 %d 项）",
             ng + ne + nh + ng - pushed, ng + ne + nh + ng);
    free(grps);
    free(ents);
    free(hents);
    return ne;
}

int exec_dom_sync(struct exec *e, const struct rule_set *rs,
                  const unsigned short *apps, int n_apps)
{
    /* TLS 记录头只可能出现在这些端口上。8443 一并放进来几乎没有代价：
     * 端口没配上时分类器直接早退，配上了也只是多一次 9 字节的记录头检查
     * （首字节不是 0x16 就返回）。 */
    static const unsigned short tls_ports[] = { 443, 8443 };
    /* 明文 HTTP 的端口。8000/8080 常见于家用设备的 Web 服务与管理页；
     * 53 不放——DNS 走 TCP 时载荷是二进制长度前缀，不是 HTTP */
    static const unsigned short http_ports[] = { 80, 8080, 8000 };
    struct exec_dom_ent *ents;
    int fd, fdx, n, cap, pushed = 0, pushedx = 0;

    /* 数据面没起来时把开关关掉：表可能还在（上次进程 pin 的），
     * 开着却没人维护的话，里面的旧域名会一直生效 */
    if (!e || !exec_bpf_ok(e) || !rs) {
        bpf_domcfg_set(0, NULL, 0, NULL, 0, 0);
        return -1;
    }

    /* 子键表跟域名表同一个通道下发：数据面只有"主域名命中"之后才会用到它，
     * 所以生命周期与域名表一致。组号与策略无关，失败也只记日志——没有组表
     * 时主域名命中照样丢，结论不变。 */
    exec_subkey_sync(e, rs);

    /* 规则数三千多，域名规则两千多，一次算完再写 map：边算边写会让
     * BPF_OBJ_GET 那一次打开失去意义，也让"先清后灌"的窗口变长。 */
    /* 域名规则之外还要给"被封应用的子键主域名"留位置（规则包实测 110 个
     * 去重主域名），否则最后那几条会被 cap 截掉 */
    cap = (int)rs->n_rules + APPDFI_SUBKEY_GROUPS;
    ents = calloc((size_t)cap + 1, sizeof(*ents));
    if (!ents)
        return -1;
    n = exec_dom_collect(rs, apps, n_apps, ents, cap);

    /* 被封应用位图：子键链末端按它判"命中的应用封不封"。与域名表同一次
     * 重载里下发，两边口径必须一致——位图空了会把带 SK 的流全放行。 */
    bpf_blkapp_clear();
    for (int i = 0; i < n_apps; i++) {
        if (apps[i] < APPDFI_MAX_APPS)
            bpf_blkapp_set(apps[i]);
    }

    /* 先清后灌。策略里删掉一条规则之后旧域名必须从表里消失，否则"关掉
     * 阻断"会变成"关掉界面上的开关、内核里照旧丢包"。中间有一个表为空的
     * 窗口，长度是几千次 map update（毫秒级），只在启动与 SIGHUP 时出现。 */
    bpf_dom_clear();
    bpf_domx_clear();
    fd = bpf_dom_open();
    fdx = bpf_domx_open();
    if (fd < 0) {
        if (fdx >= 0)
            close(fdx);
        free(ents);
        return -1;
    }
    for (int i = 0; i < n; i++) {
        if (bpf_dom_or(fd, ents[i].hash, ents[i].bits) == 0)
            pushed++;
        /* 前向表里一律标 APPDFI_DOM_BIT_ANY：Host 是完整主机名，命中即拦 */
        if (fdx >= 0 && ents[i].fwd &&
            bpf_dom_or(fdx, ents[i].fwd, APPDFI_DOM_BIT_ANY) == 0)
            pushedx++;
    }
    close(fd);
    if (fdx >= 0)
        close(fdx);
    free(ents);

    if (pushed > 0 || pushedx > 0)
        bpf_domcfg_set(1, tls_ports,
                       (int)(sizeof(tls_ports) / sizeof(tls_ports[0])),
                       http_ports,
                       (int)(sizeof(http_ports) / sizeof(http_ports[0])), 0);
    else
        bpf_domcfg_set(0, NULL, 0, NULL, 0, 0);  /* 没有要拦的，让数据面早退 */
    return pushed;
}


/* 把"被阻断应用的 contains 规则"收进自动机。抽出来是为了能单测：这一步
 * 决定哪些模式会进数据面，选错的后果是漏拦或多拦，而它在 BPF 里看不见。 */
int exec_ac_collect(const struct rule_set *rs, const unsigned short *apps,
                    int n_apps, struct ac *ac)
{
    unsigned char want[APPDFI_MAX_APPS / 8];
    int n = 0;

    if (!rs || !ac || !apps || n_apps <= 0)
        return 0;
    memset(want, 0, sizeof(want));
    for (int i = 0; i < n_apps; i++) {
        if (apps[i] < APPDFI_MAX_APPS)
            want[apps[i] >> 3] |= (unsigned char)(1u << (apps[i] & 7));
    }
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        const struct rule *r = &rs->rules[i];

        if (!r->app_id || r->kind != MATCH_CONTAINS)
            continue;
        /* 只有这五类是把模式当"任意位置出现"的子串用；其余类型即使 kind
         * 标着 contains，语义也不是子串，混进来会误命中 */
        if (r->type != RULE_DOMAIN && r->type != RULE_UA && r->type != RULE_URL &&
            r->type != RULE_REFER && r->type != RULE_PAYLOAD)
            continue;
        if (r->app_id >= APPDFI_MAX_APPS)
            continue;
        if (!(want[r->app_id >> 3] & (1u << (r->app_id & 7))))
            continue;
        if (ac_add(ac, r->pattern, (int)strlen(r->pattern)) == 0)
            n++;
    }
    return n;
}

/* ---- P11.3：子串族（contains）进数据面 ----
 * 这一类是"任意位置出现"，表达不成域名后缀哈希，也表达不成定偏移比较，
 * 只能编成自动机。用户态建好表，数据面每字节查一次（见 src/ac.h）。
 *
 * 只收 app_id 在被封集合里的规则：688 条 contains 模式里绝大多数属于别的
 * 应用，全灌进去等于按载荷片段无差别丢弃，误伤 CDN 的代价太大。
 *
 * 只在开关打开时才占用内存：没配这类规则时 bpf_domcfg_ac_set(0)，数据面
 * 连一次查表都不做。 */
int exec_ac_sync(struct exec *e, const struct rule_set *rs,
                 const unsigned short *apps, int n_apps)
{
    struct ac *ac;
    unsigned int epoch;
    int pushed = 0;

    (void)e;
    if (!rs || !apps || n_apps <= 0) {
        bpf_domcfg_ac_set(0);
        return 0;
    }
    ac = ac_new();
    if (!ac)
        return -1;
    exec_ac_collect(rs, apps, n_apps, ac);
    if (ac_patterns(ac) == 0) {
        ac_free(ac);
        bpf_domcfg_ac_set(0);
        return 0;
    }
    if (ac_build(ac) != 0) {
        ac_free(ac);
        return -1;
    }

    epoch = (unsigned int)bpf_ac_begin();
    if ((int)epoch < 0) {
        ac_free(ac);
        return -1;
    }
    for (int i = 0; i < ac_transitions(ac); i++) {
        unsigned int key, val, next, accept;

        if (ac_transition_at(ac, i, &key, &val) != 0)
            break;
        next = val >> 1;
        accept = val & 1u;
        if (bpf_ac_put(epoch, key, next, accept) == 0)
            pushed++;
    }
    bpf_domcfg_ac_set(pushed > 0 ? 1u : 0u);
    LOGI("子串族已就绪：%d 条模式 → %d 个状态、%d 条转移（%d 条下发成功）",
         ac_patterns(ac), ac_states(ac), ac_transitions(ac), pushed);
    ac_free(ac);
    return pushed;
}

/* ---- P11.1：把「被阻断应用的 IP 段与端口」灌进数据面 ----------------
 *
 * 与域名表同一套思路：数据面不认识应用也不认识策略，只能由这里把
 * 「策略要封的应用」与「规则库里属于这些应用的 ip/port 规则」求交集。
 *
 * 三条取舍，每条都会改变"封多少"：
 *   1. 只收 IP_SCOPE_ANY 的 ip 规则。另外三种（QUIC/STUN/DoH）在原程序里
 *      绑在各自协议的处理函数上，要带载荷判定才能用；数据面无条件匹配会
 *      把共用 IP 的别的协议一起封掉——CDN 场景下这是误封而不是多封。
 *   2. ip 规则自带的端口后缀（`a.b.c.d/24:8080`）一并带下去，见
 *      APPDFI_SEC_PORT_MASK 那段说明。
 *   3. port 规则按 proto + 区间整条下沉。这类规则的语义就是"这个端口属于
 *      这个应用"，用户态也是这么判的（rules.c 的 port 匹配）。 */
int exec_sec_collect_ip(const struct rule_set *rs, const unsigned short *apps,
                        int n_apps, struct exec_sec_ip *out, int cap)
{
    unsigned char want[APPDFI_MAX_APPS / 8];
    int n = 0;

    if (!rs || !out || cap <= 0)
        return 0;
    memset(want, 0, sizeof(want));
    for (int i = 0; i < n_apps; i++) {
        if (apps[i] < APPDFI_MAX_APPS)
            want[apps[i] >> 3] |= (unsigned char)(1u << (apps[i] & 7));
    }
    for (uint32_t i = 0; i < rs->n_rules && n < cap; i++) {
        const struct rule *r = &rs->rules[i];

        if (r->type != RULE_IPV4 || r->app_id >= APPDFI_MAX_APPS)
            continue;
        if (!(want[r->app_id >> 3] & (1u << (r->app_id & 7))))
            continue;
        if (r->ip_scope != IP_SCOPE_ANY)
            continue;
        memset(&out[n], 0, sizeof(out[n]));
        memcpy(out[n].addr, r->ipv4, 4);
        out[n].prefix = r->prefix;
        out[n].lo = r->port_lo;
        out[n].hi = r->port_hi;
        n++;
    }
    return n;
}

int exec_sec_collect_port(const struct rule_set *rs, const unsigned short *apps,
                          int n_apps, struct appdpi_secport *out, int cap)
{
    unsigned char want[APPDFI_MAX_APPS / 8];
    int n = 0;

    if (!rs || !out || cap <= 0)
        return 0;
    memset(want, 0, sizeof(want));
    for (int i = 0; i < n_apps; i++) {
        if (apps[i] < APPDFI_MAX_APPS)
            want[apps[i] >> 3] |= (unsigned char)(1u << (apps[i] & 7));
    }
    for (uint32_t i = 0; i < rs->n_rules && n < cap; i++) {
        const struct rule *r = &rs->rules[i];

        if (r->type != RULE_PORT || r->app_id >= APPDFI_MAX_APPS)
            continue;
        if (!(want[r->app_id >> 3] & (1u << (r->app_id & 7))))
            continue;
        if (r->port_lo > r->port_hi)
            continue;
        out[n].proto = r->proto;
        out[n].lo = r->port_lo;
        out[n].hi = r->port_hi;
        n++;
    }
    return n;
}

/* hookers 正向规则：首字节 + 至多两个（偏移/宽度/值）条件 + 长度约束。
 * 数据面按首字节分桶，桶内是定长数组，所以这里按桶计数由调用方检查容量。
 * 只收 app_id 在被封集合里的那些——193 条里绝大多数属于别的应用，全灌进去
 * 等于按载荷特征无差别丢弃。 */
/* 宽度 → 掩码：数据面统一读 4 字节再掩码，掩码在用户态算好，省掉数据面
 * 每包一次的"宽度是几"分支 */
static unsigned int mask_of(unsigned int width)
{
    return width == 4 ? 0xffffffffu : width == 2 ? 0xffffu : 0xffu;
}

int exec_sec_collect_hook(const struct rule_set *rs, const unsigned short *apps,
                          int n_apps, struct exec_sec_hook *out, int cap)
{
    unsigned char want[APPDFI_MAX_APPS / 8];
    int n = 0;

    if (!rs || !out || cap <= 0)
        return 0;
    memset(want, 0, sizeof(want));
    for (int i = 0; i < n_apps; i++) {
        if (apps[i] < APPDFI_MAX_APPS)
            want[apps[i] >> 3] |= (unsigned char)(1u << (apps[i] & 7));
    }
    for (uint32_t i = 0; i < rs->n_hookers && n < cap; i++) {
        const struct hooker *h = &rs->hookers[i];
        int bad = 0;

        if (h->app_id >= APPDFI_MAX_APPS)
            continue;
        if (!(want[h->app_id >> 3] & (1u << (h->app_id & 7))))
            continue;
        /* 没有首字节就没法分桶；这种规则库面表达不了，留给用户态 */
        if (h->n_first == 0 || h->cond_count == 0 || h->cond_count > 2)
            continue;
        /* 扫描型判据数据面表达不了（BPF 没有"先找 needle 再比"的指令），
         * 只留用户态。 */
        if (h->scan_len)
            continue;
        memset(&out[n], 0, sizeof(out[n]));
        out[n].first = h->first[0];
        /* 只支持 1/2/4 字节：数据面统一读 4 字节再掩码，别的宽度既表达不了
         * （原程序也只有这三种）也不该猜。**每个条件都要查**，只查第一个会
         * 把「第一个合法、第二个非法」的规则放进来。 */
        for (int c = 0; c < h->cond_count; c++) {
            unsigned int w = h->cond[c].width;

            if (w != 1 && w != 2 && w != 4) {
                bad = 1;
                break;
            }
            out[n].e.cond[c].off = h->cond[c].offset;
            out[n].e.cond[c].val = h->cond[c].value;
            out[n].e.cond[c].mask = w == 4 ? 0xffffffffu : w == 2 ? 0xffffu : 0xffu;
        }
        if (bad)
            continue;
        {
            unsigned int lo = 0, hi = 0xffffu;

            if (h->len_eq) {
                lo = h->len_eq;
                hi = h->len_eq;
            } else {
                if (h->len_gt)
                    lo = (unsigned int)h->len_gt + 1;
                if (h->len_lt)
                    hi = (unsigned int)h->len_lt - 1;
            }
            /* 数据面固定读 4 字节，所以下界还要抬到能覆盖每一个条件的读；
             * 抬完超过上界就说明这条规则在原语义下本来就不可能命中——丢掉
             * 而不是放宽，放宽会变成误拦 */
            for (int c = 0; c < h->cond_count; c++) {
                unsigned int need = (unsigned int)h->cond[c].offset + 4;

                if (need > lo)
                    lo = need;
            }
            if (lo > hi)
                continue;
            out[n].e.len_lo = (unsigned short)lo;
            out[n].e.len_hi = (unsigned short)hi;
        }
        out[n].e.ncond = 2;
        out[n].app_id = h->app_id;
        n++;
    }

    /* payload 定偏移/前缀规则：没有首字节白名单，只能进通配桶。实测规则库
     * 里只有 5 条（长度 4 或 6），都能用最多两个条件表达。
     *
     * 条件宽度只支持 1/2/4（数据面统一读 4 字节再掩码），所以一分为二时
     * 余数不是这三种长度的规则表达不了，宁可不收也不收窄——收窄会把规则
     * 改宽，变成误拦。 */
    for (uint32_t i = 0; i < rs->n_rules && n < cap; i++) {
        const struct rule *r = &rs->rules[i];
        unsigned int len, base;
        struct exec_sec_hook *o;
        int dup = 0;

        if (!r->app_id || r->type != RULE_PAYLOAD)
            continue;
        if (r->kind != MATCH_OFFSET && r->kind != MATCH_PREFIX)
            continue;
        if (r->app_id >= APPDFI_MAX_APPS)
            continue;
        if (!(want[r->app_id >> 3] & (1u << (r->app_id & 7))))
            continue;
        if (r->frame_len)
            continue;   /* 还要求整段载荷等长，钩子结构表达不了 */
        len = r->payload_len;
        if (len < 1 || len > 8)
            continue;
        if (len > 4 && len - 4 != 1 && len - 4 != 2 && len - 4 != 4)
            continue;
        base = r->kind == MATCH_PREFIX ? 0u : (unsigned int)r->payload_off;

        memset(&out[n], 0, sizeof(out[n]));
        o = &out[n];
        o->first = APPDFI_HOOK_WILD;
        o->app_id = r->app_id;
        o->e.ncond = 2;
        o->e.cond[0].off = (unsigned short)base;
        o->e.cond[0].mask = len > 4 ? 0xffffffffu : mask_of(len);
        o->e.cond[0].val = (unsigned int)r->payload[0] |
                           ((unsigned int)r->payload[1] << 8) |
                           ((unsigned int)r->payload[2] << 16) |
                           ((unsigned int)r->payload[3] << 24);
        if (len > 4) {
            o->e.cond[1].off = (unsigned short)(base + 4);
            o->e.cond[1].mask = mask_of(len - 4);
            o->e.cond[1].val = (unsigned int)r->payload[4] |
                               ((unsigned int)r->payload[5] << 8) |
                               ((unsigned int)r->payload[6] << 16) |
                               ((unsigned int)r->payload[7] << 24);
        }
        /* 长度区间：数据面读 4 字节，所以下界要覆盖到 base+8 */
        o->e.len_lo = (unsigned short)(base + (len > 4 ? 8 : 4));
        o->e.len_hi = 0xffff;
        /* 同一个模式在规则库里重复出现（实测 app 362 有两条一模一样的），
         * 桶是定长数组，重复条目白占位 */
        for (int j = 0; j < n && !dup; j++) {
            if (out[j].first != o->first || out[j].e.ncond != o->e.ncond)
                continue;
            if (!memcmp(out[j].e.cond, o->e.cond, sizeof(o->e.cond)))
                dup = 1;
        }
        if (!dup)
            n++;
    }
    return n;
}

int exec_sec_sync(struct exec *e, const struct rule_set *rs,
                  const unsigned short *apps, int n_apps)
{
    struct exec_sec_ip *ips;
    struct appdpi_secport *ports;
    struct exec_sec_hook *hooks;
    int n_ip = 0, n_port = 0, n_hook = 0, pushed = 0;

    /* 数据面没起来就清空：表可能还在（上次进程灌的），留着会继续按旧策略
     * 丢包，表现为"策略里已经放开了、网还是不通" */
    if (!e || !exec_bpf_ok(e) || !rs) {
        bpf_sec_begin();
        return -1;
    }
    ips = calloc((size_t)rs->n_rules + 1, sizeof(*ips));
    ports = calloc(APPDFI_SEC_PORTS, sizeof(*ports));
    hooks = calloc((size_t)rs->n_hookers + 1, sizeof(*hooks));
    if (!ips || !ports || !hooks) {
        free(ips);
        free(ports);
        free(hooks);
        return -1;
    }
    bpf_sec_begin();
    n_ip = exec_sec_collect_ip(rs, apps, n_apps, ips, (int)rs->n_rules);
    n_port = exec_sec_collect_port(rs, apps, n_apps, ports, APPDFI_SEC_PORTS);
    for (int i = 0; i < n_ip; i++) {
        unsigned char addr[16];
        int rc;

        memset(addr, 0, sizeof(addr));
        memcpy(addr, ips[i].addr, 4);
        rc = bpf_sec_add4(addr, ips[i].prefix, ips[i].lo, ips[i].hi);
        if (rc == 0)
            pushed++;
    }
    for (int i = 0; i < n_port; i++) {
        if (bpf_sec_add_port(ports[i].proto, ports[i].lo, ports[i].hi) == 0)
            pushed++;
    }
    n_hook = exec_sec_collect_hook(rs, apps, n_apps, hooks, (int)rs->n_hookers);
    for (int i = 0; i < n_hook; i++) {
        if (bpf_sec_add_hook(hooks[i].first, &hooks[i].e) == 0)
            pushed++;
    }
    bpf_sec_commit();
    /* 写了却没进去是最难发现的一类：策略显示生效、包照样通。表满、map 尺寸
     * 变了（升级后 pin 还是旧的）都会走到这里，必须出声 */
    if (pushed < n_ip + n_port + n_hook)
        LOGW("首包判定有 %d 条规则没进数据面（共 %d 条：IP %d、端口 %d、钩子 %d）",
             n_ip + n_port + n_hook - pushed, n_ip + n_port + n_hook, n_ip, n_port,
             n_hook);
    free(ips);
    free(ports);
    free(hooks);
    return pushed;
}

const char *exec_bpf_error(const struct exec *e) { return e ? e->bpf_err : ""; }

uint64_t exec_bpf_marked_total(const struct exec *e) { return e ? e->bpf_marked : 0; }
uint64_t exec_bpf_failed_total(const struct exec *e) { return e ? e->bpf_failed : 0; }
uint64_t exec_bpf_verify_failed_total(const struct exec *e)
{
    return e ? e->bpf_verify_failed : 0;
}

uint64_t exec_bpf_blocked_total(const struct exec *e) { return e ? e->bpf_blocked : 0; }

uint64_t exec_failed_total(const struct exec *e)
{
    return e ? e->failed_total : 0;
}
