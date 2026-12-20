/* appdpi 的 TC 分类器：按五元组查 map，命中通道就打 mark，命中阻断就丢包。
 *
 * 为什么是 tc 而不是 nft：flowtable 卸载会在 NF_INET_INGRESS 就把报文从
 * netfilter 里偷走，prerouting 再也看不到它，nft 的 mark 与 drop 一起静默
 * 失效；qdisc 这一层仍在包路径上。详见 docs/architecture.md。
 *
 * 不用 CO-RE、不引 libbpf：报文结构在这里自己定义，只有 __sk_buff 的
 * data/data_end/mark 三个字段被用到，它们的偏移在所有支持 BPF 的
 * 内核上都一样。
 *
 * 内存布局的约束（实测）：写 skb->mark 必须整 4 字节读改写。clang 会把
 * `mark = (mark & ~0xff) | ch` 优化成单字节写，而 verifier 不接受
 * 1 字节的 ctx 写（invalid bpf_context access size=1）。volatile 指针
 * 强制生成 32 位 load/store。
 */
#define SEC(n) __attribute__((section(n), used))

/* BPF 侧强制定制内联策略，见 appdpi_bpf.h 里的说明 */
#define APPDFI_INLINE static __attribute__((always_inline)) inline
#include "appdpi_bpf.h"

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;

#include <linux/bpf.h>
#include <linux/pkt_cls.h>

/* 报文 → 五元组键的解析放在共享头里：上行打标器与分类器必须用同一份，
 * 用户态单测也钉这一份（src/bpf/appdpi_pkt.h） */
#include "appdpi_pkt.h"

/* 老式 map 定义（非 BTF）：加载器是我们自己的，直接读 .maps 段里的
 * 5 个 u32。用 BTF 定义的话加载器就得解析 BTF，白白多一层。 */
struct bpf_map_def {
    __u32 type, key_size, value_size, max_entries, map_flags;
};

/* helper 原型。不引 libbpf 的 bpf_helpers.h：它的头会连带拖进一堆
 * CO-RE 宏，而这里的加载器只认 5 个老式段。函数指针常量初始化后，
 * clang 的 BPF 后端会直接生成 call <helper id>。 */
static unsigned long long (*bpf_ktime_get_ns)(void) =
    (void *)BPF_FUNC_ktime_get_ns;

struct bpf_map_def chn_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_LRU_HASH,
    .key_size = sizeof(struct appdpi_key),
    .value_size = 4,
    .max_entries = 16384,
};

/* 上行打标器登记过的入口接口。egress 侧靠它区分"低字节是我们写的"与
 * "别人留下的"，见 appdpi_bpf.h 的 APPDFI_MAP_UPIF。8 条足够：内网口
 * 通常只有一个，多网段设备也就两三个。 */
struct bpf_map_def upif_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = 4,
    .value_size = 4,
    .max_entries = 8,
};

struct bpf_map_def blk_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_LRU_HASH,
    .key_size = sizeof(struct appdpi_key),
    .value_size = sizeof(struct appdpi_blk),
    .max_entries = 4096,
};

/* 首包判定的域名表。键是 64 位右滚动哈希，值 u32（bit0 = 阻断）。
 * 默认空表：用户态没下发之前，SNI 路径一次也不会命中，分类器行为与
 * 没有这段代码时完全一致。 */
#define SNI_MAX APPDFI_DOM_MAX /* 域名长度上界，与用户态写表时用同一个常量 */
#define SNI_MAX_EXTS 12   /* ClientHello 扩展遍历条数上界 */
#define SNI_MAX_REL 4096  /* 变长游标上界：超过它的指针 verifier 不记 range */

struct bpf_map_def dom_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = 8,
    .value_size = 4,
    .max_entries = 65536,
};

/* 前向哈希的域名表：键是 appdpi_fwd_hash 的结果，值是 APPDFI_DOM_BIT_ANY。
 * 只服务明文 HTTP 的 Host（完整主机名精确匹配），与 dom_map 分开存，
 * 因为两张表的键是不同的哈希函数，混在一起会撞。 */
struct bpf_map_def domx_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = 8,
    .value_size = 4,
    .max_entries = 65536,
};

/* 子串族自动机：key = (state << 8) | byte，value = (next << 1) | accept。
 * 只存非零转移，漏掉的项当回状态 0。懒分配——没配子串族规则时一个桶都不占 */
struct bpf_map_def ac_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = 4,
    .value_size = 4,
    .max_entries = 262144,
    .map_flags = 1,
};

/* P11.1：IP 前缀树。两张表分开是因为 v4/v6 的键长不同，LPM trie 不认
 * "同一张表里混两种地址族"。值只要存在就代表命中（与域名表一样，只装
 * 被 deny 的应用的网段）。 */
struct bpf_map_def sec4_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_LPM_TRIE,
    .key_size = sizeof(struct appdpi_sec4),
    .value_size = 4,
    .max_entries = 16384,
    .map_flags = 1,          /* BPF_F_NO_PREALLOC */
};

struct bpf_map_def sec6_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_LPM_TRIE,
    .key_size = sizeof(struct appdpi_sec6),
    .value_size = 4,
    .max_entries = 4096,
    .map_flags = 1,
};

/* 开关 + 端口表塞在一张 ARRAY 里：每个包只需一次查询就能知道"要不要查
 * 前缀树"和"端口表长什么样"，而不是两次。 */
struct bpf_map_def sec_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_ARRAY,
    .key_size = 4,
    .value_size = sizeof(struct appdpi_sec),
    .max_entries = 1,
};

/* hookers 正向规则表：257 个桶（0..255 按首字节，256 是不看首字节的通配桶）。
 * 桶内是定长数组（实测最大 19 条，留一格余量），数据面用一个常量上界的循环
 * 遍历，verifier 才能剪枝。 */
struct bpf_map_def hook_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_ARRAY,
    .key_size = 4,
    .value_size = sizeof(struct appdpi_hookbucket),
    .max_entries = APPDFI_HOOK_BUCKETS,
};

/* 上行槽位的"线上键"表（见 appdpi_bpf.h 的开头说明）：入口在 NAT 之前登记，
 * dae 把它在 pppoe-wan egress 抹掉之后，出口按线上键把槽位取回来。
 * LRU：流结束时不必显式清理，端口被新流复用那一步会覆盖或撤销。 */
struct bpf_map_def chnnat_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_LRU_HASH,
    .key_size = sizeof(struct appdpi_nat_key),
    .value_size = sizeof(struct appdpi_nat_val),
    .max_entries = APPDFI_NAT_MAX,
};

/* 前缀树键的落脚点。v6 的键最长 20 字节，这里给 24 字节，
 * v4 只用到前 8 字节（两种长度的键共用一块缓冲） */
struct bpf_map_def seckey_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_PERCPU_ARRAY,
    .key_size = 4,
    .value_size = 24,
    .max_entries = 1,
};

struct bpf_map_def secstat_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_PERCPU_ARRAY,
    .key_size = 4,
    .value_size = sizeof(struct appdpi_secstats),
    .max_entries = 1,
};

/* 尾调用参数：主分类器只判端口，把 L4 偏移与目的端口放下就走 */
struct bpf_map_def l7arg_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_PERCPU_ARRAY,
    .key_size = 4,
    .value_size = sizeof(struct appdpi_l7arg),
    .max_entries = 1,
};

/* 尾调用槽位：0 = L7 解析，1 = 子键组程序（P5）。两个被尾调用的程序各占
 * 一份 verifier 预算，互不相加——这是 6.6 上唯一能同时放下它们的形状 */
struct bpf_map_def progs_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_PROG_ARRAY,
    .key_size = 4,
    .value_size = 4,
    /* 0 = L7 解析、1 = 子键组、2 = 候选收集、3 = contains 扫描。槽位与
     * bpf.h 的 *_IDX 一一对应，少一个槽位的表现是 update 报 E2BIG */
    .max_entries = 4,
};

struct bpf_map_def domcfg_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_ARRAY,
    .key_size = 4,
    .value_size = sizeof(struct appdpi_domcfg),
    .max_entries = 1,
};

struct bpf_map_def domstats_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_PERCPU_ARRAY,
    .key_size = 4,
    .value_size = sizeof(struct appdpi_domstats),
    .max_entries = 1,
};

/* ---- P5：子键（[subkeys]）四张表 ------------------------------------
 *
 * skgrp_map：键与 dom_map 同一个右滚动哈希（主域名剥掉 `#`/`^` 标记与前导点
 * 之后的后缀），值是组号 + APPDFI_SUBKEY_DOT。只在这些主域名命中之后才查。
 *
 * subkey_pat：定长数组，key = 组号 * 32 + 组内序号。组内顺序就是规则包行序
 * （与 rules_match_subkey 的数组序一致，首个命中即返回才等价）。
 *
 * subkey_win / subkey_stats：per-CPU 单元素，前者是中转窗口（尾调用读不到
 * 调用者的栈），后者是计数。 */
struct bpf_map_def skgrp_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = 8,
    .value_size = 4,
    .max_entries = 512,
};

struct bpf_map_def subkey_pat SEC(".maps") = {
    .type = BPF_MAP_TYPE_ARRAY,
    .key_size = 4,
    .value_size = sizeof(struct appdpi_subkey_pat),
    .max_entries = APPDFI_SUBKEY_GROUPS * APPDFI_SUBKEY_K,
};

/* contains 单独一张定长表：键 = 组号 * CONT_K + 槽位。与 subkey_pat 分开是
 * 量出来的硬约束——同一个窗口循环里放两条 contains 就顶到
 * processed 1000001，一条一个程序才装得下。 */
struct bpf_map_def subkey_hash SEC(".maps") = {
    .type = BPF_MAP_TYPE_ARRAY,
    .key_size = 4,
    .value_size = sizeof(struct appdpi_subkey_hash),
    .max_entries = APPDFI_SUBKEY_GROUPS * APPDFI_SUBKEY_CONT_K,
};

struct bpf_map_def subkey_win SEC(".maps") = {
    .type = BPF_MAP_TYPE_PERCPU_ARRAY,
    .key_size = 4,
    .value_size = sizeof(struct appdpi_subkey_win),
    .max_entries = 1,
};

struct bpf_map_def subkey_stats SEC(".maps") = {
    .type = BPF_MAP_TYPE_PERCPU_ARRAY,
    .key_size = 4,
    .value_size = sizeof(struct appdpi_subkey_stats),
    .max_entries = 1,
};

/* 被封应用位图：key = 应用号，value = 1/0。子键链末端用它决定"命中子键的
 * 应用到底封不封"，是判定粒度从主域名下沉到应用的最后一跳。 */
struct bpf_map_def blkapp_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_ARRAY,
    .key_size = 4,
    .value_size = 1,
    .max_entries = APPDFI_BLKAPP_MAX,
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_skb_load_bytes)(const void *skb, __u32 off, void *to, __u32 len) = (void *)26;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static long (*bpf_tail_call)(void *ctx, void *map, __u32 index) = (void *)12;
/* bpf_loop：把"组内 64 槽逐条比"从主程序的展开循环搬到回调子程序里。
 * 主程序里那个循环在 6.12 上会被 verifier 按每条路径展开，实测顶到
 * 1M 条 processed；回调只验证一次，成本与槽位数无关。helper 号 181 是
 * 内核 ABI（5.17+），24.10 的 6.6 与 25.12 的 6.12 都有。 */
static long (*bpf_loop)(__u32 n, void *fn, void *ctx,
                        unsigned long long flags) = (void *)181;

static __u32 ntohs16(__u16 v) { return ((__u32)v >> 8) | ((__u32)(v & 0xff) << 8); }

/* 一条键是否处于阻断状态。到期就放行：表项本身不删——删要再走一次
 * helper，而 LRU 会自己淘汰；一条过期键只占 40+16 字节。
 *
 * 过期时刻由用户态写进值里（单调时钟毫秒，与 bpf_ktime_get_ns 同源），
 * 数据面自己判。nft 侧的元素带 timeout、到点内核清；两侧不这么对齐的话，
 * 规则写了 --ttl，nft 到点放行而 BPF 照旧丢，"临时封禁"就变永久了。 */
/* 必须强制内联：一旦被拆成独立函数，字节码里就是 BPF-to-BPF 调用，而
 * 零依赖加载器只认 map 符号，遇到 .text 段的重定位会报"未知符号"（符号名
 * 还是空的，很难看出是这件事）。P11.1 加了一次调用之后它就被拆出去过一次。 */
static __attribute__((always_inline)) inline int blocked(const struct appdpi_key *k)
{
    struct appdpi_blk *b = bpf_map_lookup_elem(&blk_map, k);

    if (!b || !b->on)
        return 0;
    if (b->deadline_ms != 0 && bpf_ktime_get_ns() / 1000000ULL >= b->deadline_ms)
        return 0;
    return 1;
}

/* ---- 首包判定：TLS ClientHello 的 SNI 查表 ----------------------------
 *
 * 为什么要在数据面做：nft 只能按五元组/地址丢包，要"按规则库判定完直接
 * 阻断"就必须在包还在手里的时候拿到它的载荷。泛域名（www.example.com）
 * 与同 IP 的其他站点，在 IP 层根本区分不开。
 *
 * 只在首个带 ClientHello 的包上花这个钱，之后的普通数据包在端口判断处
 * 就早退了（实测挂在 443 上的普通数据包开销在噪声之内）。
 *
 * **载荷一律走 bpf_skb_load_bytes，不用 data/data_end 直接读。**
 * TC 看到的 skb 不保证线性：本机发出的 TCP 流在 TSO 下是一个 GSO 大包，
 * 只有头部落在 data..data_end 这段线性区里，载荷在 frags 里。直接读会
 * 一律读到 data_end 之外——长度算成 0，每个包都"没有载荷"，而且不报
 * 任何错。这个坑在真机上复现过：域名表写对了、开关也开了，就是一条都
 * 不命中，计数器上只看到"解析失败"在涨。
 */

/* ---- P5：子键的窗口与组内比较 ----------------------------------------
 *
 * 语义权威是用户态 rules_match_subkey()（= 规则库的 匹配逻辑）：
 * 主域名在 host 尾部命中后，比较对象是主域名**左边那段窗口**
 * `host[0 .. host_len - main_len)`；主域名这一级带 `#`/`^`（或前导点）时，
 * 窗口再去掉紧邻的那个点，且那一位必须是点。窗口内的方式有四种，这里只做
 * 三种（prefix / suffix / dot-suffix），contains 不进表。
 *
 * 三个形状约束都不是风格问题，是上一版被 verifier 拒掉的原因（1000001 条）：
 *   1. 组内 32 条是**常量**上界，循环里用 `len == 0` 早退（变长上界会被
 *      展开成 n 份状态）；
 *   2. 每条最多 5 个 u64 块，块序号写死，不做"按长度再套一层循环"；
 *   3. 窗口长度 64 是常量，落地与读取都按常量上界，下标只做可证明范围内
 *      的变换（`& 63` 在运行期是恒等变换）。
 */

/* 取窗口在字节偏移 off 处的 8 字节（可能非对齐）。
 *
 * 非对齐读在 verifier 眼里是"指针 + 未知标量"，直接报 math between fp
 * pointer and ...。这里把它拆成两次对齐的 8 字节读再移位拼起来：al 是
 * off 向下对齐到 8 的倍数并夹到 56，于是两次读都落在 [0, 64) 内。运行时
 * 这两个夹取都是恒等变换（off < 64 时 al == off & ~7），只在 off 落在最后
 * 一个对齐块（56..63）时用同一块拼——那时需要的字节都在这一块里（调用方
 * 保证 off + n <= 窗口长度，见 subkey_cmp）。
 *
 * 这段形状抄自 tests/bpf-poc/poc_subkey.c 里撞过墙之后的版本，不是新设计。 */
static __attribute__((always_inline)) inline unsigned long long subkey_win8(
    const unsigned char *w, __u32 off)
{
    __u32 al, al2, sh;
    unsigned long long a, b;

    al = (off & ~7u) & 56u;
    sh = (off & 7u) * 8u;
    __builtin_memcpy(&a, w + al, 8);
    if (sh == 0)
        return a;
    al2 = al + 8;
    if (al2 > 56u)
        al2 = 56u;
    __builtin_memcpy(&b, w + al2, 8);
    return (a >> sh) | (b << (64 - sh));
}

/* 一个模式块（8 字节，小端）*/
static __attribute__((always_inline)) inline unsigned long long subkey_pat8(
    const unsigned char *p)
{
    unsigned long long v;

    __builtin_memcpy(&v, p, 8);
    return v;
}

/* x 与模式块的低 n 字节是否相等（1 <= n <= 8）。窗口与模式都已折成小写，
 * 所以这里是纯字节比较，等价于 strncasecmp。 */
static __attribute__((always_inline)) inline int subkey_eq8(unsigned long long x,
                                                             unsigned long long pat,
                                                             __u32 n)
{
    unsigned long long m;

    if (n < 8) {
        m = ~0ULL >> (64 - n * 8);
        x &= m;
        pat &= m;
    }
    return x == pat;
}

/* 窗口 [off, off+pl) 与模式相等？pl <= APPDFI_SUBKEY_PAT_MAX（40 = 5 块）。
 * 每块的长度是 pl 的常量表达式，块序号写死、没有第二层循环。 */
static __attribute__((always_inline)) inline int subkey_cmp(
    const unsigned char *win, __u32 off, const struct appdpi_subkey_pat *p,
    __u32 pl)
{
    __u32 n;

    n = pl < 8 ? pl : 8;
    if (!subkey_eq8(subkey_win8(win, off), subkey_pat8(p->blk[0]), n))
        return 0;
    if (pl <= 8)
        return 1;
    n = pl - 8 < 8 ? pl - 8 : 8;
    if (!subkey_eq8(subkey_win8(win, off + 8), subkey_pat8(p->blk[1]), n))
        return 0;
    if (pl <= 16)
        return 1;
    n = pl - 16 < 8 ? pl - 16 : 8;
    if (!subkey_eq8(subkey_win8(win, off + 16), subkey_pat8(p->blk[2]), n))
        return 0;
    if (pl <= 24)
        return 1;
    n = pl - 24 < 8 ? pl - 24 : 8;
    if (!subkey_eq8(subkey_win8(win, off + 24), subkey_pat8(p->blk[3]), n))
        return 0;
    if (pl <= 32)
        return 1;
    return subkey_eq8(subkey_win8(win, off + 32), subkey_pat8(p->blk[4]),
                      pl - 32);
}

/* 组内按规则包行序逐条比，首个命中即返回。rank 是这条记录在规则包
 * [subkeys] 段里的全局行号，调用方要拿它在多个候选组之间取"数组序最
 * 靠前"的命中。
 *
 * 扫描体放在 bpf_loop 的回调里：主程序只发一次 helper 调用，verifier 不再
 * 按 64 个槽位展开状态。回调里直接改 subkey_win 的 best_app/best_rank，
 * 主程序调用返回后照旧读这两个字段。 */
struct subkey_loop_ctx {
    __u32 wl;
    __u32 group;
};

static long subkey_scan_cb(__u32 i, void *ctxp);

APPDFI_INLINE void subkey_scan(__u32 wl, __u32 g)
{
    struct subkey_loop_ctx c;

    if (!g || wl == 0 || wl > APPDFI_SUBKEY_WIN)
        return;
    c.wl = wl;
    c.group = g;
    bpf_loop(APPDFI_SUBKEY_K, (void *)subkey_scan_cb, &c, 0);
}

/* 逐边界扫描：完整域名 + 每个标签边界的后缀。
 *
 * 从右往左滚，滚到位置 idx 时 h 恰好是子串 [idx, n) 的哈希，也就是从
 * idx 起的后缀哈希——所以**不能把 h 清零**，清零会毁掉更长后缀的值
 * （POC 第一版就是这么错的：表里 example.com 命中，b.example.com 算成 b）。
 *
 * 边扫边查而不是先攒哈希再统一查：变长下标写栈槽会带来"哪些槽位已初始
 * 化"的状态组合，verifier 实测直接顶到 1M insn 上限。
 *
 * **不设边界次数上界**：每个标签边界都查一次，N 段域名有 N 个边界
 * （N-1 个后缀起点 + 完整域名），所以 7 段主机的完整域名与 4 段以上的
 * 深层后缀都查得到。以前这里有个"查 3 次就 break"的计数器（注释写作
 * "完整域名 + 2 级后缀"），结果是 4 段以上主机的完整域名根本走不到，
 * 深层后缀规则也永远不命中。去掉计数器反而更省 verifier 预算——那个
 * break 让 verifier 在每个可能的退出点各展开一份状态：7.2 实测
 * processed 727131（有 break）→ 635940（无 break），6.6.104 上
 * 874143 → 705827。
 *
 * 语义（规则库匹配逻辑，见 docs/architecture.md）：
 * 主域名命中只是"该丢"，**子键候选不是命中那一条边界**。dom_map 是策略
 * 过滤后的阻断表，skgrp_map 是完整子键组表；同一主机名的每一层后缀都
 * 可能是子键主域名（qq.com / lol.qq.com）。子键候选因此由收集程序在命中
 * 之后再扫一遍边界收集——把它塞进本循环会让 6.6/7.2 的 verifier 状态数
 * 直接顶到 1M（实测 7.2 1000001 条被拒）。
 */
/* 返回值：0 = 没命中；1 = 命中（该丢）。不返回命中位置：子键候选要扫的是
 * 全部边界，不是命中的那一条（见收集程序）。 */
static __attribute__((always_inline)) inline int dom_check(const unsigned char *buf, __u32 n)
{
    unsigned long long h = 0;
    __u32 idx;

    /* 调用方（tls_sni）已经保证 1 <= n <= APPDFI_DOM_MAX；这里再挡一次，
     * 让下面的 masking、以及 idx 的初值不依赖那个保证是否被 verifier 记住 */
    if (n == 0 || n > SNI_MAX)
        return 0;
    idx = n - 1;

    /* 圈数是**常量** SNI_MAX，"扫完了"（idx 回到 0）另用 break 表达。
     * 这是 6.6 verifier 的硬约束：把 n 写进循环条件时 clang 会把它合并成
     * 变长圈数，而 n 在这个程序里寄存器压力大、会被溢出到栈上，取回来时
     * 只剩"任意标量"——verifier 于是证不出循环会终止，一直展开直到
     * 8192 个待探索状态，报 "The sequence of 8193 jumps is too complex"
     * （7.2 的剪枝能兜住，同一份字节码在开发机上正常）。 */
    for (int i = 0; i < SNI_MAX; i++) {
        int boundary = 0;

        h = appdpi_rhash_byte(h, buf[idx & (APPDFI_DOM_MAX - 1)]);

        if (idx == 0)
            boundary = 1;                    /* 完整域名 */
        else if (buf[(idx + (APPDFI_DOM_MAX - 1)) & (APPDFI_DOM_MAX - 1)] == '.')
            boundary = 1;                    /* 某个后缀的起点 */

        if (boundary) {
            unsigned long long key = h;
            __u32 *v = bpf_map_lookup_elem(&dom_map, &key);

            /* idx==0 是完整域名，idx>0 是从某个标签边界起的后缀。带前导点
             * 的规则（.kktv8.com）只封严格子域名，索引在 bit1 上；
             * 精确规则只认完整域名，索引在 bit2 上 */
            if (v && ((*v & APPDFI_DOM_BIT_ANY) ||
                      ((*v & APPDFI_DOM_BIT_SUB) && idx > 0) ||
                      ((*v & APPDFI_DOM_BIT_EXACT) && idx == 0))) {
                /* 返回**命中的值**而不是 1：带 APPDFI_DOM_BIT_SK 的条目要
                 * 把判定交给子键链（见调用的地方），调用方得看得到这一位。
                 * 位都非零，所以"非 0 = 命中"这个老判据不受影响。 */
                return (int)*v;
            }
        }
        if (idx == 0)
            break;
        idx = (idx - 1) & (APPDFI_DOM_MAX - 1);
    }
    return 0;
}

/* 收集子键候选：主域名已经确定命中（该丢）之后，由 L7 尾调用进来，从头把
 * 所有标签边界扫一遍，带组的边界按扫描顺序收进 win。单独一个尾调用程序
 * 是 verifier 的要求——两个查表塞进 L7 的 64 圈循环会顶到 100 万条上限
 * （实测 7.2 1000001 条被拒），拆开之后各占一份预算。
 *
 * 为什么不只查"命中那条边界"：dom_map 只装策略要拦的主域名，skgrp_map
 * 装全部子键主域名，两个集合互不包含。SNI txlive.lol.qq.com 在
 * dom_map 只有 qq.com 时命中的是 qq.com，而子键组在 lol.qq.com 上；
 * 反过来 dom_map 只有 lol.qq.com 时，qq.com 组已经被扫过去了。
 *
 * 这里不做组内模式比较（那在子键程序里），只收集 (组号, 窗口长度)。
 * 窗口长度在收集时就算好：带 DOT 位的组要求窗口前一位是 '.'，不成立的
 * 候选直接不收。窗口用 L7 折好的 win->w（尾调用读不到调用者的栈）。 */
SEC("classifier_subkey_collect")
int appdpi_skcollect(struct __sk_buff *skb)
{
    const __u32 zero = 0;
    struct appdpi_subkey_win *win;
    unsigned long long h = 0;
    __u32 idx, n, cn = 0;

    (void)skb;
    win = bpf_map_lookup_elem(&subkey_win, &zero);
    if (!win)
        return TC_ACT_SHOT;
    n = win->sn;
    if (n == 0 || n > SNI_MAX) {
        win->n = 0;
        return TC_ACT_SHOT;
    }
    idx = n - 1;
    for (int i = 0; i < SNI_MAX; i++) {
        int boundary = 0;

        h = appdpi_rhash_byte(h, win->w[idx & (APPDFI_DOM_MAX - 1)]);
        if (idx == 0)
            boundary = 1;
        else if (win->w[(idx + (APPDFI_DOM_MAX - 1)) & (APPDFI_DOM_MAX - 1)] == '.')
            boundary = 1;
        if (boundary && cn < APPDFI_SUBKEY_CANDS) {
            unsigned long long key = h;
            __u32 *gv = bpf_map_lookup_elem(&skgrp_map, &key);
            __u32 g = gv ? *gv : 0;

            if (g) {
                __u32 wl = idx;

                if (g & APPDFI_SUBKEY_DOT) {
                    if (idx == 0 ||
                        win->w[(idx + (APPDFI_DOM_MAX - 1)) & (APPDFI_DOM_MAX - 1)] != '.')
                        g = 0;   /* 点边界不成立：这一组对该 host 不适用 */
                    else
                        wl = (idx + (APPDFI_DOM_MAX - 1)) & (APPDFI_DOM_MAX - 1);
                }
                if (g && wl) {
                    /* 槽位下标用掩码收窄到 [0, CANDS)：verifier 证不出
                     * `cn < CANDS` 与数组上界的关系时会拒掉变长写 */
                    __u32 slot = cn & (APPDFI_SUBKEY_CANDS - 1);

                    win->grp[slot] = g;
                    win->wl[slot] = wl;
                    /* contains 条数由 skgrp 值的高 8 位带下来（见 bpf.h 的
                     * 值定义）：数据面不为每组建第二张表，扫之前得知道扫几条 */
                    win->ncont[slot] = (g >> 16) & 0xffu;
                    cn++;
                }
            }
        }
        if (idx == 0)
            break;
        idx = (idx - 1) & (APPDFI_DOM_MAX - 1);
    }
    win->n = cn;
    win->cur = 0;
    win->ccur = 0;
    win->cont_done = 0;
    win->best_app = 0;
    win->best_rank = ~0u;
    if (cn)
        bpf_tail_call(skb, &progs_map, APPDFI_SUBKEY_IDX);
    /* 候选为空也要丢：主域名已经命中；回 UNSPEC 会把这条流放行 */
    return TC_ACT_SHOT;
}

/* 解析 TLS 记录 + ClientHello，把 SNI 拷进 buf（<=APPDFI_DOM_MAX）。
 * 返回 1 表示拿到 SNI。
 *
 * pay_off 是载荷在整帧里的起始偏移，avail 是本帧能看到的载荷长度——
 * 后者由 skb->len 算出来，不是 data_end。
 *
 * 每个变长字段都先用 bpf_skb_load_bytes 把它的长度字段读回来，再决定跳过
 * 多少：握手体被 TCP 分段截断时宁可放弃，也不猜一个域名出来。 */
static __attribute__((always_inline)) inline int tls_sni(struct __sk_buff *skb,
                                                         __u32 pay_off, __u32 avail,
                                                         unsigned char *buf, __u32 *plen)
{
    unsigned char h[9];
    unsigned char t[8];
    __u32 hs, end, rel, i;

    if (avail < 9)
        return 0;
    if (bpf_skb_load_bytes(skb, pay_off, h, 9) < 0)
        return 0;
    if (h[0] != 0x16 || h[1] != 0x03)   /* TLS handshake record */
        return 0;
    if (h[5] != 0x01)                   /* 只认 ClientHello */
        return 0;

    hs = ((__u32)h[6] << 16) | ((__u32)h[7] << 8) | h[8];
    end = 9 + hs;
    if (end > avail)
        end = avail;      /* 握手体被本段截断：只解看得见的部分 */

    rel = 9 + 34;         /* client_version(2) + random(32) */
    if (end < rel + 1)
        return 0;
    if (bpf_skb_load_bytes(skb, pay_off + rel, t, 1) < 0)
        return 0;
    rel += 1 + (__u32)t[0];                   /* session_id */

    if (end < rel + 2)
        return 0;
    if (bpf_skb_load_bytes(skb, pay_off + rel, t, 2) < 0)
        return 0;
    rel += 2 + (((__u32)t[0] << 8) | t[1]);   /* cipher_suites */

    if (end < rel + 1)
        return 0;
    if (bpf_skb_load_bytes(skb, pay_off + rel, t, 1) < 0)
        return 0;
    rel += 1 + (__u32)t[0];                   /* compression_methods */

    if (end < rel + 2)
        return 0;
    /* extensions 的总长字段：直接跳过。扩展各自带长度，按自己的走 */
    rel += 2;

    for (i = 0; i < SNI_MAX_EXTS; i++) {
        __u32 et, el;

        if (end < rel + 4)
            return 0;                     /* 走完还没见到 server_name */
        if (bpf_skb_load_bytes(skb, pay_off + rel, t, 4) < 0)
            return 0;
        et = ((__u32)t[0] << 8) | t[1];
        el = ((__u32)t[2] << 8) | t[3];
        if (end < rel + 4 + el)
            return 0;                     /* 扩展被本段截断：放弃，不猜 */
        if (et == 0) {                    /* server_name，内部位置 */
            __u32 nlen;

            if (el < 5 || end < rel + 9)
                return 0;
            if (bpf_skb_load_bytes(skb, pay_off + rel + 4, t, 5) < 0)
                return 0;
            nlen = ((__u32)t[3] << 8) | t[4];
            if (nlen == 0 || nlen > APPDFI_DOM_MAX || el < 5 + nlen)
                return 0;
            /* 名字用**常量长度**一次读 64 字节，判据是"握手体里还有 64 字节
             * 的余量"。这不是随手写的：
             *
             * 变长 bpf_skb_load_bytes 在 6.6 内核上过不了验证器——这段寄存器
             * 压力大，长度值会被溢出到栈上，取回来时只剩"任意标量"，报
             * "R4 min value is negative, either use unsigned or 'var &=
             * const'"，整份 eBPF 加载失败（实测真机 bpf_attached=-1、退回纯
             * nft）。7.x 内核跟踪更细，同一份字节码能过，本地门禁全绿、只有
             * 真机炸。掩码救不了：长度上界已经证明过，clang 直接把掩码折掉。
             *
             * 代价：SNI 距握手体末尾不足 64 字节时报文里就不解 SNI 了，退回
             * 子串族与用户态引擎。SNI 扩展在真实 ClientHello 里极少是最后一
             * 个，且这里只影响"首包就断"的时机，不影响最终识别。 */
            if (end < rel + 9 + APPDFI_DOM_MAX)
                return 0;
            if (bpf_skb_load_bytes(skb, pay_off + rel + 9, buf,
                                   APPDFI_DOM_MAX) < 0)
                return 0;
            *plen = nlen;
            return 1;
        }
        rel += 4 + el;
    }
    return 0;
}

#define HTTP_WIN APPDFI_HTTP_WIN
/* 找 Host 头只在前 HTTP_SCAN 字节里做：值起点最晚在 HTTP_SCAN + 6 + 吃掉
 * 最多三个空格，再加 64 字节的值仍在窗口内，所以后面"算哈希/拷值"那一段的
 * 变长下标不会绕出窗口（绕出去了就得掩码，掩码失真会漏拦或误拦）。
 * 窗口 256 减 72 = 184。 */
#define HTTP_SCAN (HTTP_WIN - 72)

/* ---- 为什么整段扫描里一个 `if` 都不能有 -------------------------------
 *
 * 验证器的代价不在指令数，在**数据相关的分支数**：每多一个可能的退出点，
 * 它就为退出之后那段代码各开一份状态，而且各份状态里"位置"这个标量的
 * 取值域互不包含，于是谁也不能剪谁。旧版 64 字节窗口的 566k 指令就是这么
 * 来的——找换行的 64 个退出点 × 哈希循环的 64 圈 ≈ 4096 份状态。
 *
 * 所以下面每一处判据都写成**纯算术**的 0/1：逐字节"非零检测"（低 7 位 +
 * 0x7f 把 bit7 顶起来）再按字节位置折成一个位，或者"位图 + 移位"取一位。
 * 这不是炫技——BPF 没有 setcc 指令，`x == 0` 这种写法编译器只能生成
 * "一条跳转 + 搬 1/0"，于是又回到几十万个状态。
 *
 * 更要紧的是**别写会被编译器认出来的习惯写法**（三个都实测过，见
 * docs/architecture.md 那张表）：`((d-1) & ~d) >> 63` 被还原成比较、
 * `(c-0d)*(c-0a)*(c-3a)*c` 被展开成四路比较、`(sh) ? ~0 : 0` 被还原成 `p & 7`
 * 的分支。三种都让 processed 顶回 1000001。
 *
 * 这么写之后整段扫描只有一条路径：窗口从 64 加到 256 只是指令多几百条，
 * 状态数仍然是 1。
 */
/* "\nHost:" 折过大写之后的 6 个字节（小端：最低字节是位置 0 上的 '\n'）。 */
#define HTTP_HOST_PAT                                                          \
    (0x0aULL | (0x48ULL << 8) | (0x4fULL << 16) | (0x53ULL << 24) |            \
     (0x54ULL << 32) | (0x1aULL << 40))
#define HTTP_FOLD 0xdfdfdfdfdfdfdfdfULL
#define HTTP_HIGHS 0x8080808080808080ULL

/* v 的低 6 个字节是不是 "\nHost:"（大小写折过）：相等返回 1，否则 0。
 *
 * 折大写（`& 0xdf`）而不是折小写：'H'/'h' 折完都是 0x48，而 '\n'(0x0a) 与
 * ':'(0x3a→0x1a) 折完都还是自己一个字节一个值，所以整字比较里不必再逐字节
 * 判大小写。反方向（0x1a 也能折成 0x1a）只有一个控制字符，不会出现在
 * 头部行里。高 2 个字节直接掩成 0 不参与比较——判据是"低 6 个字节里一个非
 * 零字节都没有"，多出来的两个零字节不会造成假命中。 */
static __attribute__((always_inline)) inline unsigned long long http_hit(
    unsigned long long v)
{
    unsigned long long d, nz, m;

    /* 低 6 个字节各自"折过的大小写 ^ 模式"：6 个都是 0 才算命中 */
    d = ((v & HTTP_FOLD) ^ HTTP_HOST_PAT) & 0x0000ffffffffffffULL;
    /* 逐字节"这个字节非零吗"：低 7 位加上 0x7f 会把 bit7 顶起来（0x7f+0x7f
     * = 0xfe 不出字节，所以不会串位），再或上原值兜住 bit7 本来就为 1 的
     * 字节。这一步不能写成 `d == 0`：编译器会把它翻成一条跳转，而扫描要在
     * 窗口里滑 184 个位置——每条跳转都是一个状态出口。 */
    nz = (((d & 0x7f7f7f7f7f7f7f7fULL) + 0x7f7f7f7f7f7f7f7fULL) | d) &
         HTTP_HIGHS;
    m = nz >> 7;                 /* 每个非零字节给低位一个 1 */
    m |= m >> 32;                /* 折到最低字节：位只在 0/8/16/24/32/40 上， */
    m |= m >> 16;                /* 所以折 32/16/8 就够 */
    m |= m >> 8;
    return (m & 1ULL) ^ 1ULL;    /* 一个非零字节都没有 = 命中 */
}

/* 单个字节 c 是不是"终止符 / 空格"这一类里的一个，返回 0/1。
 *
 * 写法是"位图 + 移位"：把这一类的字节值做成 64 位位图里的一位，`c & 63`
 * 取位；再用 `(c - 64) >> 63`（c < 64 时为 1）把 c >= 64 的字节挡在外面
 * ——这一类的值全在 0..63 里。
 *
 * 为什么不用 `(c-a)*(c-b)*... == 0`：clang 会把乘积为零展开成"分别等于
 * 每个因子"的四条比较分支，退出点又回来了。移位写法则是一条算术链。 */
#define HTTP_TERM_BITS                                                         \
    ((1ULL << 0x00) | (1ULL << 0x0a) | (1ULL << 0x0d) | (1ULL << 0x3a))
#define HTTP_SP_BITS ((1ULL << 0x09) | (1ULL << 0x20))

static __attribute__((always_inline)) inline unsigned long long http_byteset(
    unsigned long long c, unsigned long long bits)
{
    return (((bits >> (c & 63)) & 1ULL) & ((c - 64ULL) >> 63));
}

static __attribute__((always_inline)) inline unsigned long long http_term(
    unsigned long long c)
{
    return http_byteset(c, HTTP_TERM_BITS);
}

/* 单个字节 c 是不是空格或制表符 */
static __attribute__((always_inline)) inline unsigned long long http_issp(
    unsigned long long c)
{
    return http_byteset(c, HTTP_SP_BITS);
}

/* 窗口里 off 处的 8 字节整字。off 是扫描位置（**不对齐**），按常量长度读
 * 8 字节；调用点的上界保证 off + 8 <= HTTP_WIN，验证器才对得上边界。 */
static __attribute__((always_inline)) inline unsigned long long http_w64(
    const unsigned char *w, __u32 off)
{
    unsigned long long v;

    __builtin_memcpy(&v, w + off, 8);
    return v;
}

/* 位置 p 起的 8 字节是不是以 "\nHost:" 开头。命中就把它自己的位置乘加进
 * hs，乘数里带一个 (1 - found)：第一个命中之后所有命中都自动乘成 0，于是
 * "第一个"这件事也是纯算术。 */
#define HTTP_CAND(p)                                                           \
    do {                                                                      \
        unsigned long long h_;                                                \
                                                                              \
        h_ = http_hit(http_w64(w, p)) & (1ULL - found);                        \
        hs += (unsigned long long)(p) * h_;                                   \
        found += h_;                                                          \
    } while (0)

/* 在窗口里找第一个 "\nHost:"，返回那个 '\n' 的位置（0 = 没找到；位置 0 上
 * 不可能是行尾，所以 0 可以当哨兵）。
 *
 * 扫描形状：**按 8 字节整字走**，一个整字比较就能定 6 个字节。窗口按字节
 * 逐个位置滑，每次读一个 8 字节整字（常量长度、常量比较），全程不按字节
 * 值分支——所以状态数与窗口长度脱钩：窗口从 64 加到 192/256 时验证器的
 * processed 只涨扫描本身的指令数，不会再出现"每个可能的 Host 位置各开一份
 * 状态"那种顶格。
 *
 * 这里**不要**把"8 个移位拼出非对齐整字"的写法搬回来：那种写法里 sh == 0
 * 要特判左移 64 位，clang 会把它还原成"按位置直接读整字 + 一个 (p & 7) 的
 * 分支"，184 个分支出口又会让状态数顶格。直接按位置读反而是最稳的形状。 */
static __attribute__((always_inline)) inline __u32 http_find_host(
    const unsigned char *w)
{
    unsigned long long found = 0, hs = 0;

    for (int p = 0; p < HTTP_SCAN; p++)
        HTTP_CAND(p);
    return found ? (__u32)hs : 0;
}

/* 明文 HTTP 请求的 Host：整字定位 + 一遍边界受限的取值，再查前向表
 * （整串精确）与后缀表（每级标签边界，与 SNI 同一套语义）。
 *
 * 与旧版的差别全在"Host 在哪"上：旧版要求 Host 紧跟请求行第一行、整行还要
 * 落在 64 字节窗口里；现在按行找，Host 写在第几行都行、请求行长到一百七十
 * 多字节也还在窗口内。三条覆盖面（Host 不在第一行 / 请求行超 64 字节 /
 * 只封严格子域名的规则）因此一起闭环。
 *
 * 载荷一律走 bpf_skb_load_bytes（GSO 大包的载荷在 frags 里，直接读
 * data/data_end 只会读到 0 字节，见 tls_sni 上面那段注释）。
 *
 * 返回值：1 = 拿到 Host 值，*ph 是前向哈希，*pn 是长度，buf 里是原始字节
 * （dom_check 自己会折大小写）；0 = 没有 Host（放行，交给子串族）。 */
static __attribute__((always_inline)) inline int http_host(struct __sk_buff *skb,
                                                           __u32 pay_off, __u32 avail,
                                                           unsigned char *buf,
                                                           unsigned long long *ph,
                                                           __u32 *pn)
{
    unsigned char w[HTTP_WIN];
    unsigned long long h = APPDFI_FWD_BASIS, done = 0, n = 0;
    __u32 nl, vs;

    /* 载荷短到装不下一行请求行就直接放弃。**不是**要求 avail >= 窗口：
     * 分段装载失败的段留在窗口里是 0，短请求照样能解析（真实的 GET 通常
     * 只有几十字节）。 */
    if (avail < 16)
        return 0;
    /* 分段装载：4 次常量长度（64 字节）的 helper 调用。
     *
     * 每段的起点先按 64 对齐，再往前收到不超过 `avail - 64` 的位置——段与段
     * 因此是**重叠**的，中间不会留缝：125 字节的载荷装出来是
     * [0,64) + [61,125) + [61,125) + [61,125)，覆盖是连续的。重叠处写回去
     * 的是同样的字节，幂等。
     *
     * 长度必须写成常量：变长 bpf_skb_load_bytes 在 6.6 上会被判成"长度是
     * 任意标量"而拒装（见 tls_sni 上面那段注释），所以不能按 avail 裁剪。
     * 反过来只按 64 对齐、不加这个收口也不行——载荷不足 128 字节时第二段
     * 整段读失败，Host 那行就落在零区里（实测就漏在这）。
     *
     * avail < 64 时 `avail - 64` 下溢成巨大值，min 取回原起点，helper 直接
     * 失败、窗口保持全 0：短到装不下一行请求的载荷本来也没有 Host 可看，
     * 与旧版口径一致。 */
#define HTTP_LOAD(base)                                                        \
    do {                                                                       \
        __u32 lo_ = avail - 64;                                                \
        __u32 src_ = (base) < lo_ ? (base) : lo_;                              \
        (void)bpf_skb_load_bytes(skb, pay_off + src_, w + src_, 64);            \
    } while (0)

    __builtin_memset(w, 0, HTTP_WIN);
    HTTP_LOAD(0);
    HTTP_LOAD(64);
    HTTP_LOAD(128);
    HTTP_LOAD(192);
#undef HTTP_LOAD

    /* 首字节快速拒绝：请求方法的首字母只有这六种。再要求方法之后 8 字节内
     * 有一个空格（请求行一定是"方法 SP 目标"）——上传方向的正文包首字节
     * 落在 G/P/H/D/O/C 的概率本来只有 6/256，再叠上"8 字节内有空格"就基本
     * 清零，扫描不必在每个正文包上跑。判据都落在窗口内存上，验证器对它
     * 不留精确值，各分支合回来后状态相同、可以剪枝。 */
    switch (w[0]) {
    case 'G': case 'P': case 'H': case 'D': case 'O': case 'C':
        break;
    default:
        return 0;
    }
    if (!(http_issp(w[1]) | http_issp(w[2]) | http_issp(w[3]) |
          http_issp(w[4]) | http_issp(w[5]) | http_issp(w[6]) |
          http_issp(w[7]) | http_issp(w[8])))
        return 0;

    nl = http_find_host(w);
    if (nl == 0)
        return 0;

    /* 值的起点：模式之后，再吃掉最多 3 个空格/制表符。写成链式算术而不是
     * 循环，同样是为了不给验证器多个退出点。 */
    {
        __u32 p = nl + 6;
        unsigned long long s0, s1, s2;

        s0 = http_issp(w[p & (HTTP_WIN - 1)]);
        p += (__u32)s0;
        s1 = http_issp(w[p & (HTTP_WIN - 1)]);
        p += (__u32)s1;
        s2 = http_issp(w[p & (HTTP_WIN - 1)]);
        vs = p + (__u32)s2;
    }

    /* 值本身：一圈跑满 64 次、没有提前退出。同时算三件事——前向哈希
     * （domx_map 的键）、长度、以及给 dom_check 的原始字节。
     *
     * `| 0x20` 是折小写：对主机名里会出现的字符（字母、数字、`-`、`.`）
     * 与逐字节折 A-Z 完全等价，而且不产生分支。0x5b..0x5f 折得不一样，
     * 但那几个不是主机名字符，效果是漏判（哈希对不上 = 不命中），不是
     * 误判。 */
    for (int i = 0; i < APPDFI_DOM_MAX; i++) {
        unsigned long long c = w[((__u32)vs + (__u32)i) & (HTTP_WIN - 1)];
        unsigned long long term, act, m;

        term = http_term(c);
        act = (1ULL - done) & (1ULL - term);   /* 本字节算不算进哈希 */
        m = 0ULL - act;                        /* 0 或全 1 */
        c |= 0x20;
        /* 有效时 h = (h ^ c) * P，无效时原样不动：乘数在 act=1 时是 P、
         * act=0 时是 1，还是一条算术路径。 */
        h = (h ^ (c & m)) * (1ULL + (APPDFI_DOM_HASH_P - 1ULL) * act);
        buf[i] = (unsigned char)(c & 0xffULL);
        n += act;
        done |= term;
    }
    if (n == 0)
        return 0;
    *ph = h;
    *pn = (__u32)n;
    return 1;
}

/* 首包判定入口。返回 1 表示该丢。 */
/* 前缀树命中之后还要看一眼端口约束：值是 0 表示这条规则不带端口后缀，
 * 非 0 时高 16 位是下界、低 16 位是上界。用户态的 ip4 解析允许
 * `a.b.c.d/24:8080` 这种写法，只比地址会把共用 CDN 上的别的服务一起封掉。 */
static __attribute__((always_inline)) inline int sec_port_ok(const __u32 *v,
                                                             struct appdpi_key *k)
{
    __u32 val;

    if (!v)
        return 0;
    val = *v;
    if (val == 0)
        return 1;
    if (k->dport < (val >> 16))
        return 0;
    if (k->dport > (val & APPDFI_SEC_PORT_MASK))
        return 0;
    return 1;
}

/* hookers 正向规则：首字节分桶 → 桶内逐条比。
 *
 * 为什么不用"先装一个定长窗口再比"：实测这批规则的比较窗口最大 275 字节
 * （rules/appdpi.rulepack 的 193 条），装不下；而且窗口一变长，状态数
 * 就跟着涨。改成每条条件各自 bpf_skb_load_bytes 读 4 字节再按 width 掩码：
 * helper 的长度参数恒为 4，偏移可以是 map 里来的任意标量，verifier 没有
 * 变长读要记的状态。
 *
 * 桶内遍历用常量上界 APPDFI_HOOK_PER_BUCKET，用 i >= n 提前退出——变量上界
 * 会让 verifier 展开成 n 份状态（这是这一路最容易踩的坑）。
 *
 * 长度约束（len_eq/gt/lt）比的是**载荷长度**，即 skb->len 减去 L4 头，
 * 不是线性区长度：GSO 包上线性区远小于真实载荷。 */
/* 一个桶内的逐条比较。抽出来是因为通配桶要用同一套逻辑：两条路径必须完全
 * 一致，否则"首字节规则"和"定偏移规则"会出现只有一边生效的错觉。 */
static __attribute__((always_inline)) inline int hook_bucket(struct __sk_buff *skb,
                                                             struct appdpi_hookbucket *b,
                                                             __u32 pay_off,
                                                             __u32 avail,
                                                             int slots)
{
    if (!b || !b->n)
        return 0;

    for (int i = 0; i < slots; i++) {
        const struct appdpi_hookent *e = &b->e[i];
        __u32 v0 = 0, v1 = 0, ok;

        if ((__u32)i >= (__u32)b->n)
            break;
        /* 长度区间：一次无符号比较就够（减法溢出后一定大于区间宽度） */
        if ((__u32)(avail - (__u32)e->len_lo) > (__u32)(e->len_hi - e->len_lo))
            continue;
        /* 两路条件都读、都算：未用的一路 mask=0 恒成立，于是这里没有
         * "有没有第二个条件"的分支。长度区间已经保证这两次读都在载荷内，
         * 返回值可以不管（读失败也只是保持 0，不会越界）。 */
        bpf_skb_load_bytes(skb, pay_off + e->cond[0].off, &v0, 4);
        bpf_skb_load_bytes(skb, pay_off + e->cond[1].off, &v1, 4);
        ok = (__u32)((((v0 ^ e->cond[0].val) & e->cond[0].mask) == 0) &
                     (((v1 ^ e->cond[1].val) & e->cond[1].mask) == 0));
        if (ok)
            return 1;
    }
    return 0;
}

static __attribute__((always_inline)) inline int hook_match(struct __sk_buff *skb,
                                                            __u32 pay_off,
                                                            __u32 avail)
{
    struct appdpi_hookbucket *b;
    struct appdpi_secstats *st;
    unsigned char fb = 0;
    __u32 key, zero = 0;
    int hit = 0;

    st = bpf_map_lookup_elem(&secstat_map, &zero);
    if (!st && avail == 0)
        return 0;

    /* 通配桶先查：它装的是 payload 定偏移/前缀规则，没有首字节约束，所以
     * 与首字节无关，先判断不影响结论 */
    key = APPDFI_HOOK_WILD;
    b = bpf_map_lookup_elem(&hook_map, &key);
    if (hook_bucket(skb, b, pay_off, avail, APPDFI_HOOKW_SLOTS))
        hit = 1;

    if (!hit && avail >= 1) {
        if (bpf_skb_load_bytes(skb, pay_off, &fb, 1) < 0)
            return 0;
        key = fb;
        b = bpf_map_lookup_elem(&hook_map, &key);
        if (hook_bucket(skb, b, pay_off, avail, APPDFI_HOOK_PER_BUCKET))
            hit = 1;
    }
    if (hit && st)
        st->hook_hit++;
    return hit;
}

/* P11.1：IP 前缀与端口规则的判定。
 *
 * 语义与用户态 rules.c 一致：`ip` 规则命中（源或目的地址落在某个网段里）
 * 或 `port` 规则命中（目的端口落在区间里）就等于识别出了那条规则所属的
 * 应用，这张表只装被 deny 的应用的条目，所以命中即丢。
 *
 * 源地址也参与判断，是因为分类器同时看两个方向：出方向的目的地址是服务
 * 端，回方向的源地址才是服务端。只看目的地址的话回向包永远不命中，连接
 * 会半通——比不通更难查。
 *
 * 代价控制：这段在每个包上跑，所以先用 sec_map.flags 这道闸判一次，
 * 三个位全 0 时只多一次 4 字节查询就返回。 */
static __attribute__((always_inline)) inline int sec_blocked(struct appdpi_key *k,
                                                             struct __sk_buff *skb,
                                                             __u32 l4off)
{
    __u32 zero = 0;
    struct appdpi_sec *s = bpf_map_lookup_elem(&sec_map, &zero);
    struct appdpi_secstats *st = bpf_map_lookup_elem(&secstat_map, &zero);

    if (st)
        st->pkts++;
    if (!s || !s->flags)
        return 0;

    if ((s->flags & 3u) && k->family) {
        unsigned char *kk = bpf_map_lookup_elem(&seckey_map, &zero);

        if (!kk)
            return 0;
        if (k->family == 4 && (s->flags & 1u)) {
            __u32 pl = 32;

            for (int i = 0; i < 4; i++)
                kk[4 + i] = k->saddr[i];
            *(volatile __u32 *)kk = pl;
            if (sec_port_ok(bpf_map_lookup_elem(&sec4_map, kk), k))
                goto hit_ip;
            for (int i = 0; i < 4; i++)
                kk[4 + i] = k->daddr[i];
            if (sec_port_ok(bpf_map_lookup_elem(&sec4_map, kk), k))
                goto hit_ip;
        } else if (k->family == 6 && (s->flags & 2u)) {
            __u32 pl = 128;

            for (int i = 0; i < 16; i++)
                kk[4 + i] = k->saddr[i];
            *(volatile __u32 *)kk = pl;
            if (sec_port_ok(bpf_map_lookup_elem(&sec6_map, kk), k))
                goto hit_ip;
            for (int i = 0; i < 16; i++)
                kk[4 + i] = k->daddr[i];
            if (sec_port_ok(bpf_map_lookup_elem(&sec6_map, kk), k))
                goto hit_ip;
        }
    }
    /* 钩子规则（首字节分桶 + 通配桶）**不在这里**：它每桶最多 19 条、每条
     * 最多两个条件，主分类器里放一份就让 6.6 内核的验证指令数顶到 100 万上限
     * （实测加载失败、退回纯 nft）。挪到尾调用的解析程序里，主程序只剩
     * IP 前缀与端口两张表，两份预算各管一段——这正是当初拆尾调用的目的。 */

    if (s->flags & 4u) {
        __u32 n = s->nport;

        if (n > APPDFI_SEC_PORTS)
            n = APPDFI_SEC_PORTS;
        for (__u32 i = 0; i < n; i++) {
            if (s->port[i].proto && s->port[i].proto != k->proto)
                continue;
            if (k->dport >= s->port[i].lo && k->dport <= s->port[i].hi) {
                if (st)
                    st->port_hit++;
                return 1;
            }
        }
    }
    return 0;

hit_ip:
    if (st)
        st->ip_hit++;
    return 1;
}

/* 主分类器这一段只做两件事：判端口、把参数放下然后尾调用。
 *
 * 为什么要拆：分类器本身要处理 L3/L4/流表/打标/阻断，再把两条 L7 解析路径
 * 塞进来之后是 735304 条已验证指令（1M 的 73.5%）——能过，但 P11 还要在这
 * 条路径上加 IP 前缀树与端口表，没余量了。尾调用让主程序与解析程序各占一
 * 份预算，互不相加：主程序回到两万条，解析那一段独占一份。 */
static __attribute__((always_inline)) inline int l7_arm(struct __sk_buff *skb,
                                                        __u32 l4off, __u32 dport)
{
    __u32 zero = 0;
    struct appdpi_domcfg *cfg = bpf_map_lookup_elem(&domcfg_map, &zero);
    struct appdpi_sec *sec = bpf_map_lookup_elem(&sec_map, &zero);
    struct appdpi_l7arg *arg;
    __u32 mode = 0;

    if (sec && (sec->flags & 8u))
        mode |= APPDFI_L7_MODE_HOOK;
    if (cfg && cfg->enable) {
        for (int i = 0; i < APPDFI_DOM_PORTS; i++) {
            if (cfg->tls[i] && (__u32)cfg->tls[i] == dport) {
                mode |= APPDFI_L7_MODE_DOM;
                break;
            }
            if (cfg->http[i] && (__u32)cfg->http[i] == dport) {
                mode |= APPDFI_L7_MODE_DOM;
                break;
            }
        }
    }
    if (!mode)
        return 0;

    arg = bpf_map_lookup_elem(&l7arg_map, &zero);
    if (!arg)
        return 0;
    arg->l4off = l4off;
    arg->dport = dport;
    arg->mode = mode;
    /* 尾调用没成（prog array 没填）就退化成"不拦"，与没有这段代码时一致；
     * 用户态加载器填不上会报错，不会静默 */
    bpf_tail_call(skb, &progs_map, APPDFI_L7_IDX);
    return 0;
}

/* 被尾调用的那一段：L7 解析 + 查表。两条通道都在这里，各自只碰自己的表：
 * TLS 走右滚动哈希的 dom_map（后缀匹配），明文 HTTP 走前向哈希的 domx_map
 * （完整主机名精确匹配）。 */
/* 子串族自动机扫描。
 *
 * 每字节一次查表，没有失败指针回溯——用户态建表时已经把 goto 补全了，漏掉
 * 的项就当回状态 0。循环上界是常量，只有一个标量在循环里滚动，所以
 * verifier 不会按字节展开状态。
 *
 * 只扫前 APPDFI_AC_SCAN 字节：UA/URL/Host 都在请求头部，实测 contains 模式
 * 中位长度 12 字节、最长 64。扫全载荷没有意义，代价却是线性涨的。 */
static __attribute__((always_inline)) inline int ac_scan(struct __sk_buff *skb,
                                                         struct appdpi_domcfg *cfg,
                                                         __u32 pay_off,
                                                         __u32 avail)
{
    __u32 st = 0;

    for (int i = 0; i < APPDFI_AC_SCAN; i++) {
        unsigned char c = 0;
        __u32 key, *v;

        if ((__u32)i >= avail)
            break;
        if (bpf_skb_load_bytes(skb, pay_off + (__u32)i, &c, 1) < 0)
            break;
        key = (st << 8) | (__u32)c;
        v = bpf_map_lookup_elem(&ac_map, &key);
        /* 世代号对不上就是上一轮留下的条目，当作没查到 */
        if (!v || ((*v >> 16) & 0xffff) != (cfg->ac_epoch & 0xffff)) {
            st = 0;
            continue;
        }
        st = (*v >> 1) & 0x7fff;
        if (*v & 1)
            return 1;
    }
    return 0;
}

/* 主域名命中后把窗口交给子键链：折成小写落进 per-CPU 表，再尾调用候选
 * 收集程序（槽 2）。尾调用失败时调用方仍然返回丢——判定不能因为子键程序
 * 缺失而放松。
 *
 * 为什么必须两个入口都调：2026-11-18 真机发现明文 HTTP 的 Host 命中只
 * 丢掉首包、不 arm 子键链，于是"HTTP 命中的流"在 subkey_stats 里永远是 0。
 * TLS 的 SNI 与 HTTP 的 Host 走同一张 dom_map，归属也该走同一条链。 */
static __attribute__((always_inline)) inline void subkey_arm(
    struct __sk_buff *skb, struct appdpi_subkey_win *skw,
    const unsigned char *buf, __u32 n, __u32 gated)
{
    /* gated 由调用方按命中条目的 APPDFI_DOM_BIT_SK 决定：1 = 这一包不在这里
     * 下结论，等子键链跑完再说。收集程序不碰这个字段（它会重写窗口的其余
     * 部分），否则尾调用进去就被清掉了。 */
    skw->gated = gated;
    skw->sn = n;
    for (int i = 0; i < APPDFI_SUBKEY_WIN; i++) {
        unsigned char c = buf[i];

        if (c >= 'A' && c <= 'Z')
            c = (unsigned char)(c + 32);
        skw->w[i] = c;
    }
    bpf_tail_call(skb, &progs_map, APPDFI_COLLECT_IDX);
}

SEC("classifier_l7")
int appdpi_l7(struct __sk_buff *skb)
{
    __u32 zero = 0;
    struct appdpi_l7arg *arg;
    struct appdpi_domcfg *cfg;
    struct appdpi_domstats *st;
    struct appdpi_subkey_win *skw;
    unsigned char buf[APPDFI_DOM_MAX];
    unsigned char db = 0;
    __u32 total, doff, pay_off, n = 0;
    int is_tls = 0;

    arg = bpf_map_lookup_elem(&l7arg_map, &zero);
    if (!arg)
        return TC_ACT_UNSPEC;
    cfg = bpf_map_lookup_elem(&domcfg_map, &zero);
    st = bpf_map_lookup_elem(&domstats_map, &zero);
    if (!cfg)
        return TC_ACT_UNSPEC;
    if (st)
        st->pkts++;

    /* 整帧长度取 skb->len。data_end - data 只是线性部分的长度，
     * GSO 包上它远小于真实帧长，拿它当载荷边界等于把载荷全丢掉。 */
    total = skb->len;
    if (arg->l4off > SNI_MAX_REL || total < arg->l4off + 20)
        return TC_ACT_UNSPEC;

    for (int i = 0; i < APPDFI_DOM_PORTS; i++) {
        if (cfg->tls[i] && (__u32)cfg->tls[i] == arg->dport)
            is_tls = 1;
    }
    if (st) {
        if (is_tls)
            st->tcp_port++;
        else
            st->http_port++;
    }

    if (bpf_skb_load_bytes(skb, arg->l4off + 12, &db, 1) < 0)
        return TC_ACT_UNSPEC;
    doff = ((__u32)db >> 4) * 4;
    if (doff < 20 || total < arg->l4off + doff)
        return TC_ACT_UNSPEC;
    pay_off = arg->l4off + doff;

    /* 钩子规则先判：它只看载荷的固定位置，与端口和协议解析都无关，命中
     * 就该丢。放在域名解析前面是因为它更便宜（一次 map 查表 + 最多两个
     * 4 字节比较），而且域名解析对非 TLS/HTTP 端口没有意义。 */
    if ((arg->mode & APPDFI_L7_MODE_HOOK) && total > pay_off &&
        hook_match(skb, pay_off, total - pay_off))
        return TC_ACT_SHOT;

    /* 域名通道没被 arm（比如 UDP，或端口不在 domcfg 的表里）就到此为止 */
    if (!(arg->mode & APPDFI_L7_MODE_DOM))
        return TC_ACT_UNSPEC;

    if (is_tls) {
        /* 解析失败不能直接放行：端口上跑的可能根本不是 TLS（明文、或其他
         * 协议复用 443），子串族仍然该有机会命中，所以落到下面统一扫 */
        if (!tls_sni(skb, pay_off, total - pay_off, buf, &n)) {
            if (st)
                st->bad++;
        } else {
            int r;

            if (st) {
                st->hello++;
                st->sni_ok++;
            }
            r = dom_check(buf, n);
            if (r) {
                if (st)
                    st->hit++;
                /* 候选窗口表是装载时 pin 死的 per-CPU 表，查不到说明程序
                 * 状态坏了；按主域名命中处理（不放松判定）。主域名命中只
                 * 决定"丢"；子键候选不是命中那条边界——由收集程序另扫一遍
                 * 全部标签边界，可能不止一组（qq.com 与 lol.qq.com 会同时
                 * 出现），再按规则包 rank 逐个试。 */
                skw = bpf_map_lookup_elem(&subkey_win, &zero);
                if (!skw)
                    return TC_ACT_SHOT;
                subkey_arm(skb, skw, buf, n,
                           (r & APPDFI_DOM_BIT_SK) ? 1u : 0u);
                return TC_ACT_SHOT;
            }
        }
        /* 后缀/精确都没中，再看子串族：contains 类域名（如 kuaishou）
         * 是 SNI 里的一段，后缀匹配永远命不中 */
        if (cfg->ac && ac_scan(skb, cfg, pay_off, total - pay_off)) {
            if (st) {
                st->ac_hit++;
                st->hit++;
            }
            return TC_ACT_SHOT;
        }
        return TC_ACT_UNSPEC;
    }

    /* 明文 HTTP：两张表都查。
     *
     * domx_map 是 Host 的前向哈希（整串精确），一次查表、不碰缓冲；dom_map
     * 是后缀表，走**同一个 dom_check**，于是 ANY / bit1（只封严格子域名）/
     * bit2（精确）三种语义与 TLS 的 SNI 完全一致——明文 HTTP 上"前导点
     * 规则只封严格子域名"这条缺口就是这么闭环的（旧版前向表按整串哈希，
     * 表达不了"任意子域名"，用户态干脆不进表）。 */
    {
        unsigned long long hh = 0;
        __u32 *v, hn = 0;
        int hb = 0;

        if (!http_host(skb, pay_off, total - pay_off, buf, &hh, &hn)) {
            if (st)
                st->bad++;
        } else {
            if (st)
                st->host_ok++;
            v = bpf_map_lookup_elem(&domx_map, &hh);
            /* 前向表只有"整串精确"这一种语义，命中的位就是 ANY；后缀表
             * 那边可能带 APPDFI_DOM_BIT_SK，得把命中的值接住 */
            if (v && (*v & APPDFI_DOM_BIT_ANY))
                hb = (int)APPDFI_DOM_BIT_ANY;
            else
                hb = dom_check(buf, hn);
            if (hb) {
                if (st)
                    st->hit++;
                /* 与 TLS 分支同一条链：Host 命中也 arm 子键/contains，
                 * 否则明文 HTTP 命中的流在 subkey_stats 里永远是 0 */
                skw = bpf_map_lookup_elem(&subkey_win, &zero);
                if (skw)
                    subkey_arm(skb, skw, buf, hn,
                               (hb & APPDFI_DOM_BIT_SK) ? 1u : 0u);
                return TC_ACT_SHOT;
            }
        }
        /* 精确主机名没中，再看子串族：UA / URL / refer / contains 域名 */
        if (cfg->ac && ac_scan(skb, cfg, pay_off, total - pay_off)) {
            if (st) {
                st->ac_hit++;
                st->hit++;
            }
            return TC_ACT_SHOT;
        }
        return TC_ACT_UNSPEC;
    }
}

/* 被尾调用的子键程序（P5）：组内按规则包行序比 prefix / suffix / dot-suffix。
 *
 * 为什么单独一个程序：这些比较一旦塞进 classifier_l7，那边 701 038 条的
 * 验证指令数直接顶过 100 万上限（POC 实测 1000001 条被拒，见
 * docs/architecture.md）。尾调用之后两个程序各占一份预算。
 *
 * 尾调用读不到调用者的栈，所以窗口与候选组由调用方写进 per-CPU array；
 * 这里只读那张表，不碰报文。
 *
 * 一个包可能有多个候选组（嵌套主域名）：L7 把所有带组的边界都收进
 * win->grp[]，本程序每次只试一个；没命中就自尾调用（同一槽位）试下一个，
 * 直到 n 个候选都试完。选用**自尾调用**而不是一次循环遍历候选，是因为
 * "候选 × 组内 32 条"的嵌套循环在 6.6 上直接爆 verifier 状态数；自尾调用
 * 每次只让 verifier 看一遍组内循环，与单候选版本同形。
 *
 * 命中不按扫描顺序取，按记录在规则包里的 rank 取最小（= 用户态
 * rules_match_subkey 的数组序），见 dom_check 的语义注释。 */
/* ---- contains：每次尾调用扫一条 ---------------------------------------
 *
 * 滚动哈希（Rabin-Karp）：窗口每滑一个字节，用一次乘法一次减法把哈希续上，
 * 与目标比较。幂与目标哈希都由用户态按同一个多项式算好
 * （见 struct appdpi_subkey_hash 的注释），数据面不做任何字符处理——窗口
 * 在候选收集程序里已经折成小写了。
 *
 * 为什么一次只扫一条：这个循环每轮都产生新的标量（acc 与出窗口下标），
 * verifier 剪不掉；同一程序里再放一条，状态空间乘一遍直接 1000001
 * （docs/architecture.md 的实测）。拆成"一次尾调用一条"之后
 * 整个程序只有 151 条 xlated。 */
static __attribute__((always_inline)) inline int sub_hash_hit(
    const unsigned char *win, __u32 wl, const struct appdpi_subkey_hash *h)
{
    unsigned long long acc = 0, target = h->hash, pw = h->pow;
    __u32 pl = h->plen, out = 0;

    if (pl == 0 || pl > wl || pl > APPDFI_SUBKEY_WIN)
        return 0;
    for (int i = 0; i < APPDFI_SUBKEY_WIN; i++) {
        __u32 k = (__u32)i & (APPDFI_SUBKEY_WIN - 1);

        if ((__u32)i >= wl)
            break;
        /* 先把要滑出窗口的那个字节按 P^(pl-1) 减掉，再乘 P 加新字节：
         *    acc' = (acc - win[out] * P^(pl-1)) * P + win[i]
         * 顺序反过来的话减掉的是 P^pl 倍，哈希永远对不上目标（本地
         * 真机 e2e 逮到过：contains 一次都不命中而子键正常）。 */
        if ((__u32)i >= pl) {
            acc -= (unsigned long long)(unsigned char)
                       win[out & (APPDFI_SUBKEY_WIN - 1)] * pw;
            out++;
        }
        acc = acc * APPDFI_SUBKEY_RHASH_P +
              (unsigned long long)(unsigned char)win[k];
        if ((__u32)i + 1 >= pl && acc == target)
            return 1;
    }
    return 0;
}

/* 所有候选组扫完之后 arm contains 那一遍。返回 1 = 还有 contains 要扫
 * （调用方应尾调用），0 = 没有。ncont 由候选收集程序从 skgrp 值里带下来。 */
static __attribute__((always_inline)) inline int sub_cont_arm(
    struct appdpi_subkey_win *win, __u32 n)
{
    if (win->cont_done)
        return 0;
    for (int i = 0; i < APPDFI_SUBKEY_CANDS; i++) {
        __u32 k = (__u32)i & (APPDFI_SUBKEY_CANDS - 1);

        if (k < n && win->ncont[k]) {
            win->cur = 0;
            win->ccur = 0;
            win->cont_done = 1;
            return 1;
        }
    }
    return 0;
}

/* contains 扫描程序：每次进来扫"候选 cur 的第 ccur 条"，扫完把 ccur 加一
 * 自尾调用；一个候选扫完就 cur 加一；所有候选扫完写统计并落判定。
 *
 * 返回值与子键程序一样恒为丢（理由见那边），它只影响 last_app 统计。 */
/* 子键链末端的判定。只有 L7 按 APPDFI_DOM_BIT_SK 命中时（win->gated=1）
 * 才交给这里决定；其余情况维持"主域名命中即丢"。
 *
 *   子键一条都没命中（best_app==0）  → 丢：表编不全时只会维持现状，
 *                                     不会把本该封的放过去
 *   命中子键、该应用在位图里         → 丢
 *   命中子键、该应用没被封           → 放行：判定粒度从主域名下沉到应用，
 *                                     多封（例如 .bdimg.com 连带封掉
 *                                     ruffle 的子域名）在这里收敛
 */
static __attribute__((always_inline)) inline int subkey_verdict(
    struct appdpi_subkey_win *win)
{
    __u32 app;
    unsigned char *b;

    if (!win->gated)
        return TC_ACT_SHOT;
    app = win->best_app;
    if (app == 0 || app >= APPDFI_BLKAPP_MAX)
        return TC_ACT_SHOT;
    b = bpf_map_lookup_elem(&blkapp_map, &app);
    if (b && *b)
        return TC_ACT_SHOT;
    return TC_ACT_UNSPEC;
}

SEC("classifier_subkey_cont")
int appdpi_skcont(struct __sk_buff *skb)
{
    const __u32 zero = 0;
    struct appdpi_subkey_win *win;
    struct appdpi_subkey_stats *st = (void *)0;
    __u32 n, cur, cc, nc;

    win = bpf_map_lookup_elem(&subkey_win, &zero);
    if (!win)
        return TC_ACT_UNSPEC;
    n = win->n;
    if (n == 0 || n > APPDFI_SUBKEY_CANDS)
        return TC_ACT_UNSPEC;
    cur = win->cur & (APPDFI_SUBKEY_CANDS - 1);
    if (cur < n) {
        st = bpf_map_lookup_elem(&subkey_stats, &zero);
        cc = win->ccur & (APPDFI_SUBKEY_CONT_K - 1);
        nc = win->ncont[cur] & (APPDFI_SUBKEY_CONT_K - 1);
        if (cc < nc) {
            __u32 key = (win->grp[cur] & APPDFI_SUBKEY_GROUP_MASK) *
                            APPDFI_SUBKEY_CONT_K + cc;
            struct appdpi_subkey_hash *h = bpf_map_lookup_elem(&subkey_hash, &key);

            if (h && sub_hash_hit(win->w, win->wl[cur], h)) {
                if (win->best_app == 0 || h->rank < win->best_rank) {
                    win->best_app = h->app_id;
                    win->best_rank = h->rank;
                }
            }
            win->ccur = cc + 1;
            bpf_tail_call(skb, &progs_map, APPDFI_SUBKEY_CONT_IDX);
        } else {
            win->cur = cur + 1;
            win->ccur = 0;
            if (win->cur < n)
                bpf_tail_call(skb, &progs_map, APPDFI_SUBKEY_CONT_IDX);
        }
    }
    if (st && win->best_app) {
        st->pat_hit++;
        st->last_app = win->best_app;
    }
    if (subkey_verdict(win) == TC_ACT_UNSPEC && st)
        st->gate_pass++;
    return subkey_verdict(win);
}

SEC("classifier_subkey")
int appdpi_subkey(struct __sk_buff *skb)
{
    const __u32 zero = 0;
    struct appdpi_subkey_win *win;
    struct appdpi_subkey_stats *st = (void *)0;
    __u32 n, cur;

    win = bpf_map_lookup_elem(&subkey_win, &zero);
    /* 没 arm 就不会被调到；真进来（候选表被清空/写坏）时按未命中处理，
     * 不误丢。n 先收窄到 [1, CANDS]，下面用 cur 索引候选数组时 verifier
     * 才证得出上界。 */
    if (!win)
        return TC_ACT_UNSPEC;
    n = win->n;
    if (n == 0 || n > APPDFI_SUBKEY_CANDS)
        return TC_ACT_UNSPEC;
    /* 掩码把 cur 收窄到 [0, CANDS) 再索引候选数组：6.6 的 verifier 不会
     * 把 `cur < n`（n 来自 map，已挡到 <=4）传进数组下标的范围校验，
     * `win->wl[cur]` 被当成无界变长访问，直接展开到 1M 上限拒装
     * （7.2 能剪枝，所以本地不暴露）。同 dom_check 里那处下标掩码。 */
    cur = win->cur & (APPDFI_SUBKEY_CANDS - 1);
    if (cur < n) {
        st = bpf_map_lookup_elem(&subkey_stats, &zero);
        /* group_hit 的口径是"每个包一次"：自尾调用回来时 cur>0，不再计数 */
        if (st && cur == 0)
            st->group_hit++;

        /* 扫描结果由回调直接写进 win 的 best_app/best_rank（数组序靠前
         * 的那条赢：回调在首个命中处返回 1，后面的候选即使命中，rank 更大
         * 也不覆盖）。这里不再接收返回值。 */
        subkey_scan(win->wl[cur],
                    win->grp[cur] & APPDFI_SUBKEY_GROUP_MASK);
        win->cur = cur + 1;
        if (win->cur < n)
            bpf_tail_call(skb, &progs_map, APPDFI_SUBKEY_IDX);
    }
    /* 候选都扫完了：把 contains 那一遍接着跑。子键段与 contains 段各自
     * 占一份 verifier 预算，所以这里只做一次"还有没有"的判断再尾调用 */
    if (sub_cont_arm(win, n))
        bpf_tail_call(skb, &progs_map, APPDFI_SUBKEY_CONT_IDX);

    if (st && win->best_app) {
        st->pat_hit++;
        st->last_app = win->best_app;
    }
    /* 判定：没带 SK 位时恒为丢——能走到这里就说明主域名已经命中（否则
     * 不会被 arm），不装子键时这个包本来就要丢。带 SK 位时才由子键命中的
     * 应用决定（见 subkey_verdict）。 */
    if (subkey_verdict(win) == TC_ACT_UNSPEC && st)
        st->gate_pass++;
    return subkey_verdict(win);
}

/* 回调子程序：与主程序同一个 SEC，加载器把整个段当一条程序载入，回调只是
 * 段内的一个函数入口（file offset 0 仍是 appdpi_subkey）。放在主程序之后
 * 定义是必须的——顺序反了段首就不是程序入口了。
 *
 * 返回 1 = 停止循环（命中或遇到组末尾的结束标记），0 = 继续。 */
SEC("classifier_subkey")
static long subkey_scan_cb(__u32 i, void *ctxp)
{
    const __u32 zero = 0;
    struct subkey_loop_ctx *c = ctxp;
    struct appdpi_subkey_win *win;
    const struct appdpi_subkey_pat *p;
    __u32 key, pl, off;

    win = bpf_map_lookup_elem(&subkey_win, &zero);
    if (!win)
        return 1;
    key = c->group * APPDFI_SUBKEY_K + i;
    p = bpf_map_lookup_elem(&subkey_pat, &key);
    if (!p || !p->len)
        return 1;              /* 组内结束标记（= i >= n） */
    pl = p->len;
    if (pl > APPDFI_SUBKEY_PAT_MAX || pl > c->wl)
        return 0;
    switch (p->kind) {
    case APPDFI_SK_PREFIX:
        off = 0;
        break;
    case APPDFI_SK_SUFFIX:
        off = c->wl - pl;
        break;
    case APPDFI_SK_DOT_SUFFIX:
        off = c->wl - pl;
        if (c->wl > pl &&
            win->w[(off + (APPDFI_SUBKEY_WIN - 1)) & (APPDFI_SUBKEY_WIN - 1)] != '.')
            return 0;
        break;
    default:
        return 0;
    }
    if (!subkey_cmp(win->w, off, p, pl))
        return 0;
    /* 数组序靠前的那条赢：同一候选组内先命中的 rank 一定更小，直接覆盖
     * 上一轮（其他候选组）留下的结果。 */
    if (win->best_app == 0 || p->rank < win->best_rank) {
        win->best_app = p->app_id;
        win->best_rank = p->rank;
    }
    return 1;
}

/* ---- 上行槽位的线上键：入口登记 / 撤销 ---------------------------------
 *
 * 为什么需要它见 appdpi_bpf.h 里 chnnat_map 的说明。这里做三件事：
 * 命中的流登记（同一槽位且没过期就不重复写），没命中的流撤销（端口复用后
 * 不能把上一条流的槽位留在表里），快到期时续期（寿命见同一个头文件的
 * APPDFI_NAT_TTL_NS）。两种撞键都按"删掉"处理：宁可双方都退回 fail-open，
 * 也不能让出口把别人的槽位打上来。
 *
 * 时钟只在确实需要时读：查表命中同 owner 同槽位且剩余寿命还够，直接返回，
 * 一次 bpf_ktime_get_ns 都不花——这跟 `blocked()` 只在真有一条阻断记录时
 * 才取时间的口径一致。
 */
static __attribute__((always_inline)) inline void nat_register(const struct appdpi_key *k,
                                                               unsigned int slot)
{
    struct appdpi_nat_key nk;
    struct appdpi_nat_val *old;
    struct appdpi_nat_val nv;
    unsigned int owner;
    unsigned long long now;

    if (appdpi_nat_key_of(k, &nk) < 0)
        return;
    owner = appdpi_addr4(k->saddr);
    old = bpf_map_lookup_elem(&chnnat_map, &nk);
    if (old) {
        if (old->owner != owner) {
            /* 撞键：两个客户端同一个源端口连同一个目的。撤销登记，
             * 两边都退回 fail-open——宁可限不住也不能串台。对方下一
             * 个包会重新登记，端口被占用的那条一直 miss（也是 fail-open）。 */
            bpf_map_delete_elem(&chnnat_map, &nk);
            return;
        }
        now = bpf_ktime_get_ns();
        if (old->slot == (unsigned char)(slot & 0xffu) &&
            !appdpi_nat_need_refresh(old, now))
            return;                     /* 同槽位、还没到续期点：一个字节都不写 */
    } else {
        now = bpf_ktime_get_ns();
    }
    nv.owner = owner;
    nv.slot = (unsigned char)(slot & 0xffu);
    nv.pad[0] = 0;
    nv.pad[1] = 0;
    nv.pad[2] = 0;
    nv.expire_ns = appdpi_nat_deadline(now);
    bpf_map_update_elem(&chnnat_map, &nk, &nv, BPF_ANY);
}

static __attribute__((always_inline)) inline void nat_withdraw(const struct appdpi_key *k)
{
    struct appdpi_nat_key nk;
    struct appdpi_nat_val *old;

    if (appdpi_nat_key_of(k, &nk) < 0)
        return;
    old = bpf_map_lookup_elem(&chnnat_map, &nk);
    /* owner 不是自己也删：出口拿不到客户端身份，留着这条登记就会把别人的
     * 槽位打到我的包上（串台）。删掉之后双方这一小段时间都 miss——fail-open，
     * 下个包各自重新登记。 */
    if (old)
        bpf_map_delete_elem(&chnnat_map, &nk);
}

SEC("classifier")
int appdpi_classifier(struct __sk_buff *skb)
{
    unsigned char *data = (unsigned char *)(long)skb->data;
    unsigned char *data_end = (unsigned char *)(long)skb->data_end;
    struct appdpi_key k;
    __u32 l4off = 0;
    int have_l4 = 0;

    /* 低 8 位归一化：入口先把低字节清掉，命中通道时再写回槽位。位域见
     * 文件末尾的说明。
     *
     * 必须在**入口**而不是命中分支：HTB 的 `fw` 分类器只比较
     * `mark & 0xff`，它分不清这个低字节是我们写的还是别人留下的。honk 的
     * 路由 generation 就落在 bit0..7、它的 nfqueue token 占 bit0..29，dae
     * 的 outbound mark 是任意 u32，用户一条 `nft meta mark set 0x5` 也算
     * ——这些值只要与配过的通道号撞上，未命中 DPI 的流量就会被限速
     * （docs/architecture.md F1，也就是"连带限速"）。
     * 清掉之后"没命中 = 低字节 0 = 没有 fw 过滤器匹配 = 落默认类不限速"，
     * 这是 fail-open 的结构性保证，不依赖谁来保证低字节干净。
     *
     * 入口而不是出口，是因为本函数有多条提前返回（非 IP、截断、非首片），
     * 摆在出口会漏掉它们——ARP 这类帧照样带着外来 mark 出去。
     *
     * 在 egress 上"最后一个写 mark"是安全的，顺序由内核保证：TCX 程序
     * （honk/dae/FlowCone 都走 TCX）无条件下先于 clsact 经典过滤器执行，
     * 它们读自己那几位时我们还没跑；nft 的转发链在 prerouting/forward 就
     * 求值完了，也早于这里。
     *
     * **唯一的例外是上行包**：masquerade 在 postrouting 改写了源地址，
     * 到了 pppoe-wan egress 上按内网五元组查 chn_map 永远 miss。所以低字节
     * 改在**内网口 ingress** 写——那时 NAT 还没发生，键就是引擎写进去的那
     * 个（那个程序是 appdpi_classifier_up，见 docs/architecture.md）。
     * 它写的同时把自己用 `skb->ifindex` 登记进 upif_map；这里看到 skb_iif
     * 在表里，就按"这个低字节是我们自己在 NAT 之前归一化过的"处理：不清，
     * 也不再拿改写后的键去查一次（查不到）。**没登记的入口一律照旧清 0**
     * ——WAN 入向（下行包）与本机自己发包都不在表里，外来低字节一个都过不去。 */
    volatile __u32 *pm = (volatile __u32 *)&skb->mark;
    __u32 m = *pm;
    __u32 mbase = m & 0xffffff00u;
    __u32 iif = skb->ingress_ifindex;
    int up_marked = 0;

    if (iif != 0 && bpf_map_lookup_elem(&upif_map, &iif))
        up_marked = 1;
    if (!up_marked)
        *pm = mbase;

    if (appdpi_pkt_key(data, data_end, &k, &l4off, &have_l4) < 0)
        return TC_ACT_UNSPEC;

    /* P11.1：IP 前缀 / 端口规则。放在最前面是因为它最便宜（一次开关查询），
     * 而且与地址级键、域名表完全独立——两套机制的键空间不重叠。 */
    if (sec_blocked(&k, skb, have_l4 ? l4off : 0))
        return TC_ACT_SHOT;

    if (blocked(&k))
        return TC_ACT_SHOT;

    /* 地址级（主机级）键：只把源端口清零，源地址保留。它的用途是让短连接
     * 也拦得住——五元组键只能丢"已经被判定过的那条连接"，而 HTTPS 常常
     * 几十毫秒就结束，等识别出来连接已经做完。地址级键覆盖"同一台客户端到
     * 同一对端 IP:端口 的后续新连接"。
     *
     * 源地址**不能**清零。清零等于"任何源访问这个对端都丢"，一台客户端超限
     * 就会把全网的该对端劈掉（docs/architecture.md 复盘过）。保留
     * 源地址之后短连接照样拦得住：同一台客户端新建的连接源地址相同、源端口
     * 不同，键仍然命中。
     *
     * 必须在这里也查一次：nft 的 blkh4 在 flowtable 下会被绕过，而这条
     * 路径正是短连接唯一还能生效的地方。 */
    struct appdpi_key hk = k;
    hk.sport = 0;
    if (blocked(&hk))
        return TC_ACT_SHOT;

    /* 首包判定：按 SNI 查被阻断域名表。
     *
     * 放在两条地址级查询之后——它们更便宜，而这里要做完整的 ClientHello
     * 解析。默认 dom_map 为空、domcfg.enable 为 0，用户态下发之前这段
     * 不会有任何行为变化。
     *
     * 域名通道只看 TCP：SNI 在 TLS 记录里，UDP 上没有等价物（QUIC 的 Initial
     * 是加密的，解不开，见 docs/architecture.md）。钩子规则按载荷
     * 比对，UDP 同样成立，所以这里对 TCP/UDP 都arm，由 arg->mode 决定解析
     * 程序跑哪几段。 */
    if (have_l4 && (k.proto == 6 || k.proto == 17) &&
        l7_arm(skb, l4off, k.dport))
        return TC_ACT_SHOT;

    /* 上行包的低字节是入口（NAT 之前）写好的，这里不用再查：egress 上的键
     * 已经被 masquerade 改写过，查也是白查。下行包与本机发包走原来这条路。
     *
     * 但"入口写过"不等于"低字节还在"：dae 在 pppoe-wan egress 上排在我们
     * 前面（pref 2 < 10），它的直连分支把 mark 整值写回（直连写 0），低字节
     * 到这儿已经是 0。所以低字节为 0 时按线上键把槽位取回来——IPv4 查
     * chnnat_map（入口按内网键登记的、去掉源地址的那份），IPv6 没有 NAT，
     * 直接用报文自己的键查 chn_map。取不回来就保持 0：落默认类，不限速。 */
    if (!up_marked) {
        __u32 *chn = bpf_map_lookup_elem(&chn_map, &k);
        if (chn && (*chn & 0xffu)) {
            /* 命中：把通道槽位写进入口清干净的低字节。mbase 是入口读到的
             * 高位，整个过程只有一次 32 位 load + 32 位 store（verifier 不接受
             * 1 字节的 ctx 写，clang 若把 `mark & ~0xff | ch` 优化成单字节写
             * 会直接报 invalid bpf_context access size=1），所以这里用
             * volatile 指针强制 32 位读改写。 */
            *pm = appdpi_mark_slot(mbase, *chn);

            /* 这里只打 mark。曾经试过同时写 skb->priority 让 HTB 直接按
             * classid 分类（HTB 的 classify 确实先看 priority），但实测
             * 6.6 内核上 clsact egress 里的 BPF 写 skb->priority 不生效：
             * 同一个钩子里 tc 的 skbedit 写同一个值能进目标 class，BPF 写
             * 却照旧落默认 class，而后续 BPF 过滤器又能读回这个值。
             * 所以级的信息只能走 mark 槽位（见 channel.c 的 chn_pri_mark）。
             * 另一条实测（2026-11-17）：把槽位从 ingress 写进 skb->priority、
             * egress 再读出来当载体也不行——转发路径上这个字段会被清掉，
             * 20 个包一个都没读到（docs/architecture.md）。 */
        }
    } else if ((mbase & 0xffu) == 0 && !appdpi_mark_is_nfqueue(mbase)) {
        unsigned int slot = 0;

        if (k.family == 4) {
            struct appdpi_nat_key nk;

            if (appdpi_nat_key_of(&k, &nk) == 0) {
                struct appdpi_nat_val *nv = bpf_map_lookup_elem(&chnnat_map, &nk);

                /* 过期就当没登记：打标器不在了就没人续期，按时间收尾，
                 * 不能让一条上一代的登记一直把流限在那里（）。这里
                 * 只在查到了条目时才读时钟——未登记的流仍然只有一次哈希查。 */
                if (nv && !appdpi_nat_expired(nv, bpf_ktime_get_ns()))
                    slot = appdpi_nat_slot(nv);
            }
        } else {
            __u32 *chn = bpf_map_lookup_elem(&chn_map, &k);

            if (chn)
                slot = *chn & 0xffu;
        }
        if (slot)
            *pm = appdpi_mark_slot(mbase, slot);
        else if (m & 0xffu)
            /* 取不回来（没登记 / 已过期 / IPv6 且 chn_map 没命中）时不能
             * 把包上的低字节原样放走：这个口登记过，说明我们本该在入口把它
             * 归一化掉，而 nft 的 prerouting/mangle 在那之后才跑——用户一条
             * `meta mark set 0x5`、别家工具的一次写（honk 的 generation、
             * dae 的 outbound mark）都会留在低字节里，被 `fw` 分类器当成
             * 通道号，正是 的"连带限速"（F1 窄化）。
             *
             * 清 0 = 落默认类 = fail-open，与"没命中通道"的语义一致。
             * 有登记时上一行已经把登记值写回去，外来值在那里就被覆盖了；
             * 只有"取不回来"这条路径上一次都没覆盖，是这次补的洞。
             * nfqueue 载体的包（honk）走不到这里：外层条件已经排除，
             * 它的 bit0..29 一个字节都不动。 */
            *pm = mbase;
    }
    return TC_ACT_UNSPEC;
}

/* ---- 上行打标器：内网口 ingress ---------------------------------------
 *
 * 上行的键只有在这里才查得到：masquerade 在 postrouting 把源地址改成
 * pppoe-wan 的地址，之后（含 pppoe-wan egress）用内网五元组查 chn_map 永远
 * miss，流量一律落默认类——这就是 item 6 那个"上行永远不生效"。tc 的钩子
 * 里只有内网口 ingress 在 NAT 之前，而且比 flowtable 的抢包点（nf_ingress）
 * 还早，所以 offload 的包也照样看得到。
 *
 * 这个程序只做三件事：按内网五元组查 chn_map、把槽位写进 mark 低字节、
 * 把自己登记进 upif_map。阻断与首包判定不在这里（它们在 egress 上，那里才
 * 有方向信息），所以程序很小，不必担心 verifier 预算。
 *
 * 三条边界：
 *  - honk 的 nfqueue 载体（bit31/30 置着）一个字节都不写，见 F4；
 *  - 非 IP（ARP 等）不碰 mark：清了反而把别人的标抹掉，而它们也不进队列；
 *  - 外来低字节在这里就清掉（"上行入口也是归一化的地方"）——egress 只在
 *    登记过的入口上跳过这一步，两个入口合起来仍然是"低字节要么是我们的，
 *    要么是 0"。 */
SEC("classifier_up")
int appdpi_classifier_up(struct __sk_buff *skb)
{
    unsigned char *data = (unsigned char *)(long)skb->data;
    unsigned char *data_end = (unsigned char *)(long)skb->data_end;
    struct appdpi_key k;
    __u32 l4off = 0;
    int have_l4 = 0;
    volatile __u32 *pm = (volatile __u32 *)&skb->mark;
    __u32 m = *pm;
    __u32 *chn;

    if (appdpi_mark_is_nfqueue(m))
        return TC_ACT_UNSPEC;

    if (appdpi_pkt_key(data, data_end, &k, &l4off, &have_l4) < 0)
        return TC_ACT_UNSPEC;

    chn = bpf_map_lookup_elem(&chn_map, &k);
    if (chn && (*chn & 0xffu)) {
        *pm = appdpi_mark_slot(m, *chn);
        /* 登记"这个接口的低字节由我方归一化"。只在真写了槽位时登记：
         * 没命中的包低字节是 0，egress 清不清都一样，不必为它多付一次
         * map 更新。先查后写，避免每包一次可能带锁的 update。 */
        __u32 iif = skb->ifindex;
        if (!bpf_map_lookup_elem(&upif_map, &iif)) {
            __u32 one = 1;
            bpf_map_update_elem(&upif_map, &iif, &one, BPF_ANY);
        }
        /* 同一份槽位再按"线上键"存一份：dae 会在 pppoe-wan egress 把 mark
         * 整值写回，低字节留不到 fw 分类器，出口靠这张表取回来。 */
        nat_register(&k, *chn);
    } else {
        if (m & 0xffu)
            *pm = appdpi_mark_slot(m, 0);
        /* 这条流没有通道：把可能残留的线上登记撤掉，否则源端口被新流复用
         * 时，出口会把上一条流的槽位打上去——那就是误限。 */
        nat_withdraw(&k);
    }

    /* TCP 有终点：FIN/RST 之后这条五元组就该释放（F2）。
     *
     * `chn_map` 只有 LRU 淘汰、没有删除路径，一条被判成通道 9 的流关掉之后，
     * 键会一直留着；客户机很快把同一个源端口给下一个应用时，新流什么都没被
     * 判定就先吃到旧通道的限速——正是"连带限速"，本功能最不能有的行为。
     * 释放放在打标之后：FIN/RST 自己那一包仍按旧通道走（它属于旧流），
     * 之后的包才落默认类。
     *
     * 判据只看标志位，不区分方向与 seq：FIN 重传、带数据的 FIN、RST 都算
     * 终点；`0x05` = FIN(0x01) | RST(0x04)，SYN/ACK 一个都不碰——SYN 重传
     * 发生在握手期，那时键可能刚写好，绝不能在这里删。
     *
     * 两条已知残留（）：UDP 没有终点信号；TCP 静默消失（掉电、拔线）
     * 也没有 FIN/RST。两者都只能等 LRU 淘汰，用 epoch 收口要改 value 宽度与
     * 每包读时钟，收益只在这两条边上，暂不付。 */
    if (k.proto == 6 && have_l4) {
        /* TCP 头第 13 字节是标志位。用 helper 读而不是直接算指针：l4off 是
         * 标量，`data + l4off + 13` 这种变长偏移校验器不一定放行，而 helper
         * 自带边界检查，越界就返回非 0，正好当"取不到标志位"处理。 */
        unsigned char flags = 0;

        if (bpf_skb_load_bytes(skb, l4off + 13, &flags, 1) == 0 && (flags & 0x05)) {
            struct appdpi_key rev;

            bpf_map_delete_elem(&chn_map, &k);
            nat_withdraw(&k);

            /* 下行那份键也要放掉。引擎写 t 键时正反各写一份（exec.c 的
             * bpf_put_pair），下行的打标发生在内网口 egress，用的正是反过来的
             * 五元组：只删正向的话，同一个源端口的新连接在"服务器→客户端"
             * 方向还会命中上一条流留下的键，下行的新流照样被旧通道限速——
             * F2 只修一半。这里按 FIN/RST 报文的键翻出反向键删掉。 */
            for (unsigned int i = 0; i < sizeof(rev); i++)
                ((unsigned char *)&rev)[i] = 0;
            for (int i = 0; i < 16; i++) {
                rev.saddr[i] = k.daddr[i];
                rev.daddr[i] = k.saddr[i];
            }
            rev.sport = k.dport;
            rev.dport = k.sport;
            rev.proto = k.proto;
            rev.family = k.family;
            bpf_map_delete_elem(&chn_map, &rev);
        }
    }
    return TC_ACT_UNSPEC;
}

/* mark 位域（与 docs/architecture.md 的位表一致）：
 *
 *   bit31,30        honk 的签名/已分类位         不写，原样保留
 *   bit27           honk TPROXY / dae TproxyMark  不写
 *   bit24..26,28,29 honk 路由 generation          不写
 *   bit16..23       honk outbound index / dae     不写
 *   bit12..14,19..22,26  FlowCone 常量（可配）     不写
 *   bit8..13        mwan3 内部位置                  不写
 *   bit0..7         **通道槽位：1..192 通道号，193..255 分级槽** 独占
 *
 * 低字节由**两个程序**归一化：内网口 ingress 的上行打标器（NAT 之前，能命中
 * 内网五元组）与 egress 的分类器（下行与本机发包）。两边都是"命中写槽位、
 * 未命中清 0"，egress 只在 upif_map 登记过的入口上跳过清 0——也就是"低字节
 * 要么是我们的，要么是 0"这条不变量在两个钩子上都成立。它仍是"不误限"的
 * 全部依据：fw 分类器的 handle 就是"槽位/0xff"，只有配置过的槽位有过滤器，
 * 其余一律落默认类。
 *
 * 8 位装不下 192 通道 × 16 级的全部组合，所以级 0 用通道号本身、级 >0 只
 * 共用 63 个槽位（channel.h 的 CHN_MARK_SLOT_BASE/CHN_MARK_SLOT_MAX），
 * 槽位按通道表顺序按需分配：只有"真配了保证带宽的级"才占槽。 */

SEC("license") char _license[] = "GPL";
