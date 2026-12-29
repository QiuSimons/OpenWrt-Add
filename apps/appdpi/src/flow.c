/* SPDX-License-Identifier: GPL-2.0-only */
#include "flow.h"

#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

int appdpi_log_level = 0;

const char *domain_src_name(enum domain_src s)
{
    switch (s) {
    case DOMAIN_SRC_SNI:  return "sni";
    case DOMAIN_SRC_HOST: return "host";
    case DOMAIN_SRC_DNS:  return "dns";
    case DOMAIN_SRC_QUIC: return "quic";
    case DOMAIN_SRC_URL:  return "url";
    default:              return "none";
    }
}

const char *ident_src_name(enum ident_src s)
{
    switch (s) {
    case IDENT_PORT:    return "port";
    case IDENT_SNI:     return "sni";
    case IDENT_HOST:    return "host";
    case IDENT_DNS:     return "dns";
    case IDENT_UA:      return "ua";
    case IDENT_URL:     return "url";
    case IDENT_JA3:     return "ja3";
    case IDENT_PAYLOAD: return "payload";
    case IDENT_IP:      return "ip";
    case IDENT_IPMAP:   return "ipmap";
    case IDENT_QUIC:    return "quic";
    case IDENT_FALLBACK: return "fallback";
    default:            return "none";
    }
}

int tuple_canonicalize(struct tuple *t)
{
    size_t alen = tuple_addr_len(t);
    int c;

    /* IPv4 走 32 位整数比较：逐字节 memcmp 对 4 字节键也是函数调用加
     * 一次逐字节循环，而这条路每包都走 */
    if (alen == 4) {
        uint32_t a, b;

        memcpy(&a, t->src.v4, sizeof(a));
        memcpy(&b, t->dst.v4, sizeof(b));
        c = (a > b) - (a < b);
    } else {
        c = memcmp(t->src.v6, t->dst.v6, alen);
    }
    if (c == 0) {
        if (t->sport <= t->dport)
            return 0;
        uint16_t p = t->sport; t->sport = t->dport; t->dport = p;
        return 1;
    }
    if (c < 0)
        return 0;
    /* 只交换地址实际长度：原来固定搬 16 字节，IPv4 会把相邻两个 32 位
     * 半段一起搬进搬出（结果正确，但每包多两次无谓的 12 字节拷贝） */
    uint8_t tmp[16];
    memcpy(tmp, t->src.v6, alen);
    memcpy(t->src.v6, t->dst.v6, alen);
    memcpy(t->dst.v6, tmp, alen);
    uint16_t p = t->sport; t->sport = t->dport; t->dport = p;
    return 1;
}

const char *tuple_str(const struct tuple *t, char *buf, size_t len)
{
    char a[INET6_ADDRSTRLEN] = "", b[INET6_ADDRSTRLEN] = "";
    if (t->ipver == 4) {
        inet_ntop(AF_INET, t->src.v4, a, sizeof(a));
        inet_ntop(AF_INET, t->dst.v4, b, sizeof(b));
    } else {
        inet_ntop(AF_INET6, t->src.v6, a, sizeof(a));
        inet_ntop(AF_INET6, t->dst.v6, b, sizeof(b));
    }
    const char *pn = t->proto == 6 ? "tcp" : t->proto == 17 ? "udp" : "ip";
    snprintf(buf, len, "%s:%u->%s:%u/%s", a, t->sport, b, t->dport, pn);
    return buf;
}

/* ---- hash ------------------------------------------------------------
 *
 * 整字混合：端口/协议/版本拼进一个 64 位字，地址按 32/64 位整字读入，
 * 最后过一遍 murmur3 的最终混合（双乘法，位扩散充分）。
 *
 * 原来是 FNV-1a 逐字节：IPv4 一条流 18 次、IPv6 42 次**串行**的
 * "异或 + 乘法"。64 位乘法延迟约 3~5 周期且后一次依赖前一次，v6 光哈希
 * 就要 150~200 周期，而这条路每个包要走两次（查找一次、建流再算一次）。
 * 整字混合把乘法次数压到 2（v4）/6（v6），且都是独立可并行的。
 *
 * 换哈希不改变任何匹配语义：冲突只影响桶内多比较几次，桶内仍做完整
 * 五元组比较；也不需要防碰撞攻击能力（键来自网络，但攻击者最多让某个
 * 桶变长，不能伪造命中）。
 */
static inline uint64_t mix64(uint64_t x)
{
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return x;
}

static inline uint32_t ld32(const void *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t ld64(const void *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint64_t rotl64(uint64_t v, unsigned n)
{
    return (v << n) | (v >> (64 - n));
}

static uint32_t tuple_hash_raw(const struct tuple *t)
{
    size_t alen = tuple_addr_len(t);
    uint64_t h;

    h = ((uint64_t)t->sport << 32) | ((uint64_t)t->dport << 16) |
        ((uint64_t)t->proto << 8) | (uint64_t)t->ipver;
    if (alen == 4) {
        h ^= ((uint64_t)ld32(t->src.v4) << 32) | ld32(t->dst.v4);
    } else {
        /* 两个 64 位半段先各自混一次再相加：只做异或的话高位字节
         * 参与不进低位，地址长度不同的流会挤到相近的桶 */
        h ^= mix64(ld64(t->src.v6) ^ rotl64(ld64(t->src.v6 + 8), 29));
        h += mix64(ld64(t->dst.v6) ^ rotl64(ld64(t->dst.v6 + 8), 29));
    }
    h = mix64(h);
    return (uint32_t)(h ^ (h >> 32));
}

static uint64_t flow_make_id(const struct tuple *key, int64_t now_ms)
{
    uint64_t h = 1469598103934665603ull;
    size_t alen = tuple_addr_len(key);

    for (size_t i = 0; i < alen; i++) {
        h ^= key->src.v4[i];
        h *= 1099511628211ull;
        h ^= key->dst.v4[i];
        h *= 1099511628211ull;
    }
    h ^= ((uint64_t)key->sport << 32) | ((uint64_t)key->dport << 16) |
         ((uint64_t)key->proto << 8) | (uint64_t)key->ipver;
    h ^= (uint64_t)now_ms;
    h *= 1099511628211ull;
    return h ? h : 1;
}

/* 0 保留给"槽位空闲"，因此把 0 映射为 1；调用点必须统一使用本函数 */
static uint32_t tuple_hash(const struct tuple *t)
{
    uint32_t h = tuple_hash_raw(t);
    return h ? h : 1u;
}

/* ---- table ----------------------------------------------------------- */
static uint32_t next_pow2(uint32_t v)
{
    uint32_t r = 16;
    while (r < v)
        r <<= 1;
    return r;
}

/* 按可用内存挑流表容量。
 *
 * 默认容量上限 262144 槽（312 B/槽，地址空间约 78 MB）；池槽按需初始化，
 * 实际 RSS 只随并发流数增长。小内存设备的容量仍按"流表不超过可用内存的
 * 1/8"回溯，向下取到 2 的幂（哈希桶数由容量推出，也才能是 2 的幂）。
 *
 * 读不到 /proc/meminfo 的平台（非 Linux）返回默认值：没有依据时不要瞎猜。
 */
static uint32_t flow_max_from_bytes(unsigned long long bytes)
{
    unsigned long long n = bytes / sizeof(struct flow);

    if (n < APPDFI_MIN_FLOWS)
        n = APPDFI_MIN_FLOWS;
    if (n > APPDFI_MAX_FLOWS)
        n = APPDFI_MAX_FLOWS;
    unsigned long long r = 1;
    while (r * 2 <= n)
        r *= 2;
    return (uint32_t)r;
}

uint32_t flow_auto_max_for_mb(unsigned int mb)
{
    unsigned long long bytes;

    if (mb == 0)
        return flow_auto_max();
    bytes = (unsigned long long)mb * 1024ull * 1024ull / 8ull;
    return flow_max_from_bytes(bytes);
}

uint32_t flow_auto_max(void)
{
    /* 测试用：把 meminfo 指到构造的文件上，才验证得了"128 MB 设备取多少"。
     * 生产路径不设这个变量，读的就是真实 /proc/meminfo。 */
    const char *mp = getenv("APPDFI_MEMINFO");
    FILE *f = fopen(mp && *mp ? mp : "/proc/meminfo", "r");
    if (!f)
        return APPDFI_MAX_FLOWS;
    char line[128];
    unsigned long long kb = 0;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "MemTotal: %llu kB", &kb) == 1)
            break;
    }
    fclose(f);
    if (kb == 0)
        return APPDFI_MAX_FLOWS;
    unsigned long long bytes = kb * 1024ull / 8;
    return flow_max_from_bytes(bytes);
}

/* ---- 重组块池 --------------------------------------------------------
 *
 * 重组缓冲是按流申请的，每条 4 KB。只有"请求方向、还没识别出来"的流才申请，
 * 但这类流在大网关上可以同时有几千条：按流申请等于内存上限跟着流数走
 * （26 万条的池子理论上能吃掉 1 GB），而每条流真正用到的通常只有几百字节。
 *
 * 改成全局块池：最多 cap 块，取完为止，用完的块回收复用。池满时这条流不
 * 做重组、退化成单包解析——与 malloc 失败时的行为一致（识别更弱，但不会
 * 崩，也不会继续吃内存）。
 *
 * cap 按流表容量定（flow_table_new 里设），小内存设备的占用跟着它的流表
 * 规模走，不写死一个大数。块一旦要到就不再还给系统，退出时随进程回收
 * （都是可达的静态指针，ASAN 的泄漏检查不会报）。 */
#define REASM_POOL_MAX 4096
static uint8_t *g_reasm_pool[REASM_POOL_MAX];
static uint32_t g_reasm_pool_n;      /* 闲置块数 */
static uint32_t g_reasm_pool_total;  /* 已向分配器要过的块数 */
static uint32_t g_reasm_cap = 512;

struct flow_table *flow_table_new(uint32_t max_flows)
{
    if (max_flows < 64)
        max_flows = 64;

    struct flow_table *t = calloc(1, sizeof(*t));
    if (!t)
        return NULL;

    t->nbuckets = next_pow2(max_flows / 4);
    t->mask = t->nbuckets - 1;
    t->buckets = calloc(t->nbuckets, sizeof(uint32_t));
    t->pool = calloc(max_flows, sizeof(struct flow));
    if (!t->buckets || !t->pool) {
        free(t->buckets);
        free(t->pool);
        free(t);
        return NULL;
    }
    t->pool_size = max_flows;

    /* 重组块上限：按流表容量的 1/32 取，夹在 [16, 4096] 之间。64 MB 内存
     * 的机器流表 16384 条 → 512 块 ≈ 2 MB；2 GB 的机器 26 万条 → 4096 块
     * ≈ 16 MB（只在真的有那么多待识别载荷时才逐步要到）。 */
    {
        uint32_t cap = max_flows / 32;
        if (cap < 16)
            cap = 16;
        if (cap > REASM_POOL_MAX)
            cap = REASM_POOL_MAX;
        g_reasm_cap = cap;
    }

    /* 池槽不在建表时串成 freelist：逐一写 next 会让整块 pool 立即变成
     * 常驻内存（26 万槽 × 312 B ≈ 80 MB，即使实际上只有几百条流在跑）。
     * 分配器先把新槽按 pool_hi 顺序用出去，回收的槽再用 free_head 串起来；
     * 未用到的槽留在 calloc 的零页里，RSS 只随实际并发流数增长。 */
    t->pool_hi = 0;
    t->free_head = 0;

    return t;
}

void flow_table_free(struct flow_table *t)
{
    if (!t)
        return;
    /* 每条流可能持有一块 FLOW_REASM_MAX 的重组缓冲，free(t->pool) 只是把数组
     * 本身还给分配器，逐条的 reasm 指针会跟着池一起丢掉。ASAN 在 scanlimit
     * 场景（第 8 个包才给出 SNI、超过扫描上限的那条流）报了 4096 字节泄漏，
     * 就是这条路径。和 rules_free 漏掉 exts 段是同一类问题：后加的成员没有
     * 跟着加进释放路径。 */
    for (uint32_t i = 0; i < t->pool_hi; i++)
        flow_reasm_free(&t->pool[i]);
    free(t->buckets);
    free(t->pool);
    free(t->wheel);
    free(t->due);
    free(t->wheel_bits);
    free(t);
}

/* ---- 老化时间轮 ------------------------------------------------------ */
/*
 * 原来每次老化都要遍历整个 pool（pool_size 量级 26 万），摊到每个 sweep
 * 周期上是笔固定开销。改成按"到期时刻"分桶的时间轮后，老化只需要推进
 * 游标、处理这两次调用之间跨过的槽。
 *
 * 1 格 = 1ms，槽位时刻就是到期时刻，于是
 *     "游标推进到 now"  ⇔  "所有 last_seen + ttl <= now 的流都已出桶"
 * 与原来的判据 now - last_seen >= idle 完全等价，不会因为取整把老化推迟
 * 到下一个 sweep（stats_conns_recount 的快照依赖这一点）。
 *
 * 槽数取 >= max(ttl) + 2 的最小 2 的幂：保证 last_seen + ttl 的槽位一定
 * 落在游标之后的一圈之内，不会被回绕跳过而多等一整圈。
 *
 * 出桶时仍复核一次判据，用于兜住 last_seen 回退（乱序包）、ttl 热更新、
 * 时钟跳跃这些边界：不满足条件的按当前时刻重新挂桶，最多多出桶一次。
 */
/* 能建轮的最大槽数（1<<24 格 = 1ms 刻度下约 4.6 小时，占 64MB）；超出则退化慢路径 */
#define APPDFI_WHEEL_MAX_SLOTS (1u << 24)

/* 槽位下标 */
static inline uint32_t wheel_slot(const struct flow_table *t, int64_t ms)
{
    return (uint32_t)((uint64_t)ms & t->wheel_mask);
}

/* 推进 TCP 连接阶段。flags 是 TCP 头第 13 字节，payload_len 是该包的载荷长度。
 *
 * 判据全部来自报文本身，不猜：
 *   SYN 置位、没有 ACK   → 客户端发起连接，握手未完成（TCP_SETUP_SYN）
 *   客户端方向纯 ACK     → 三次握手的第三包，握手完成（TCP_SETUP_HANDSHAKE）
 *   有载荷               → 数据阶段（TCP_SETUP_DATA）
 *   FIN 或 RST           → 收尾阶段（TCP_SETUP_FIN）
 *
 * 「客户端方向」这个限制很重要：服务端回的 SYN+ACK 与 RST+ACK 都带 ACK 位，
 * 用它判定握手完成会把端口扫描打到的关闭端口误当成连接成功。
 * 阶段只升不降：一条流见过数据之后，后面零星的控制包不该把它拉回短 TTL。 */
int flow_tcp_stage(struct flow *f, uint8_t flags, int to_server,
                   uint32_t payload_len)
{
    if (!f)
        return 0;
    uint8_t cur = f->tcp_setup;

    /* FIN(0x01) / RST(0x04)：连接结束，直接进终态 */
    if (flags & 0x05) {
        if (flags & 0x01)
            f->close_reason = FLOW_CLOSE_FIN;
        else
            f->close_reason = FLOW_CLOSE_RST;
        f->tcp_setup = TCP_SETUP_FIN;
        return f->tcp_setup != cur;
    }
    if (cur == TCP_SETUP_FIN)
        return 0;   /* 终态不再退回 */

    if (flags & 0x02) {                     /* SYN */
        if (cur < TCP_SETUP_SYN)
            f->tcp_setup = TCP_SETUP_SYN;
        return f->tcp_setup != cur;         /* SYN 段不带载荷，不必往下判 */
    }
    if (payload_len > 0) {                  /* 有数据 */
        f->tcp_setup = TCP_SETUP_DATA;
        return f->tcp_setup != cur;
    }
    if (to_server && (flags & 0x10) &&      /* 客户端发出的纯 ACK */
        cur < TCP_SETUP_HANDSHAKE)
        f->tcp_setup = TCP_SETUP_HANDSHAKE;
    return f->tcp_setup != cur;
}

/* 会话质量：握手时延、重传计数、MSS。
 *
 * 只看 TCP。三个量都是"顺手就有的"，不需要额外抓包或额外缓冲：
 *
 *   时延  拆两段：服务端段 = SYN+ACK 到达 - SYN 到达（rtt_us），
 *           客户端段 = ACK 到达 - SYN+ACK 到达（clnt_us）。两段之和是完整
 *           三次握手；缺任何一包就只出有的那一段。中流接入（没见过 SYN）
 *           的连接留空，不猜。
 *   MSS   取客户端 SYN 里的选项值（客户端声明的是"服务端最多能发给它多大"）。
 *           服务端的 SYN+ACK 里也有一个，那是相反方向的，不混用。
 *   重传  同一方向出现比已见最大序号更小的"带载荷"包就记一次。纯 ACK 不参与：
 *           ACK 的序号天然会重复，算进去会把每一条正常连接都记成重传。
 *
 * 这个口径会把乱序记成重传。 rexup/rexdn 也是按包计数、不分辨
 * 乱序（文档 只给了字段名），所以这里不去发明更"聪明"的判定。
 */
void flow_quality_track(struct flow *f, uint8_t flags, int to_server,
                        uint32_t seq, uint32_t payload_len, uint16_t mss,
                        int64_t ts_ms)
{
    if (!f)
        return;

    /* 握手两端：客户端 SYN（SYN 置位、ACK 不置位）与服务端 SYN+ACK */
    if (flags & 0x02) {
        if (!(flags & 0x10)) {
            if (to_server && f->syn_off_ms < 0) {
                int64_t off = ts_ms - f->first_seen;
                f->syn_off_ms = off < 0 ? 0 : (off > 0x7fffffff ? 0x7fffffff
                                                               : (int32_t)off);
                if (mss)
                    f->tcp_mss = mss;
            }
        } else if (!to_server && f->syn_off_ms >= 0 && f->rtt_us == 0) {
            int64_t syn_abs = f->first_seen + f->syn_off_ms;
            if (ts_ms >= syn_abs) {
                int64_t d = ts_ms - syn_abs;
                /* 超过 60 秒的不像握手往返，多半是重传的 SYN 打出来的，
                 * 记下来只会污染平均值 */
                if (d <= 60000) {
                    f->rtt_us = (uint32_t)d * 1000u;   /* 服务端段 */
                    f->rtt_valid = 1;
                    int64_t off = ts_ms - f->first_seen;
                    f->synack_off_ms = off < 0 ? 0 : (off > 0x7fffffff
                                                         ? 0x7fffffff
                                                         : (int32_t)off);
                }
            }
        }
        return;   /* SYN 段不带载荷，不参与重传统计 */
    }

    /* 三次握手的第三包：客户端 → 服务端的 ACK。它是客户端段时延的终点。
     * 只取第一次（重传的 ACK 不刷新样本，否则会把"客户端没收到"的时间也
     * 算进平均）。这一包常常同时带载荷（ACK+HTTP GET），所以这里不 return，
     * 让它继续走下面的重传与识别计数。 */
    if ((flags & 0x10) && !(flags & 0x02) && to_server && f->clnt_us == 0 &&
        f->synack_off_ms >= 0) {
        int64_t synack_abs = f->first_seen + f->synack_off_ms;
        if (ts_ms >= synack_abs) {
            int64_t d = ts_ms - synack_abs;
            if (d <= 60000) {
                f->clnt_us = (uint32_t)d * 1000u;   /* 客户端段 */
                f->clnt_valid = 1;
            }
        }
    }

    if (payload_len > 0) {
        int dir = to_server ? 0 : 1;
        f->retrans_valid = 1;
        if (seq < f->seq_max[dir]) {
            if (f->retrans[dir] < 0xffu)
                f->retrans[dir]++;
        } else {
            f->seq_max[dir] = seq;
        }
    }
}

/* 按  TTL 阶梯选老化时间（依据见 flow.h 的 enum tcp_setup）。
 * 每一级都用 "配置为 0 就退回 tcpflow_ttl" 兜底，避免 ttl=0 的流永远不老。 */
static inline int64_t ttl_for_setup(const struct flow_table *t, int setup)
{
    switch (setup) {
    case TCP_SETUP_SYN:
        return t->wheel_syn_ms > 0 ? t->wheel_syn_ms : t->wheel_tcp_ms;
    case TCP_SETUP_HANDSHAKE:
        return t->wheel_setup_ms > 0 ? t->wheel_setup_ms : t->wheel_tcp_ms;
    case TCP_SETUP_FIN:
        return t->wheel_fin_ms > 0 ? t->wheel_fin_ms : t->wheel_tcp_ms;
    default:
        return t->wheel_tcp_ms;
    }
}

static inline int64_t wheel_ttl(const struct flow_table *t,
                                const struct flow *f)
{
    if (f->key.proto == 1 || f->key.proto == 58)     /* ICMP v4 / ICMPv6 */
        return t->wheel_icmp_ms > 0 ? t->wheel_icmp_ms : t->wheel_tcp_ms;
    if (f->key.proto == 17)
        return t->wheel_udp_ms;
    return ttl_for_setup(t, f->tcp_setup);
}

static inline int64_t wheel_expire_at(const struct flow_table *t,
                                      const struct flow *f)
{
    return f->last_seen + wheel_ttl(t, f);
}

/* 相对游标 cur_ms 应该挂到第几格（1..槽数-1） */
static inline uint32_t wheel_steps_ahead(const struct flow_table *t,
                                         int64_t cur_ms, int64_t expire_ms)
{
    int64_t d = expire_ms - cur_ms;
    if (d <= 0)
        return 1;                       /* 已到期：挂下一格，由判据复核 */
    if (d >= (int64_t)t->wheel_n)
        return t->wheel_n - 1;          /* 超出一圈：挂最远格，届时重挂 */
    return (uint32_t)d;
}

/* ---- 槽位占用位图 ----
 *
 * 只在"池满淘汰"这条路上用：从游标往后找最早的非空槽。逐槽试的代价是
 * 8 MB（200 万格 × 4 字节）级别的内存扫描，而池满后每建一条新流都要付
 * 一次；位图让空档按 64 格一跳，同一件事变成"扫 4 字节的若干倍"。
 *
 * 维护点只有三处：挂入时置位，摘除/弹槽后该槽变空时清零。只写不读的位
 * （例如槽被弹空后没有清）会让扫描多做一次空转，不会出错，但扫描结果
 * 仍以 wheel[slot] 为准：位图只当加速提示，最后一定复核链头。 */
static inline void wheel_bit_set(struct flow_table *t, uint32_t slot)
{
    if (t->wheel_bits)
        t->wheel_bits[slot >> 6] |= 1ULL << (slot & 63);
}

static inline void wheel_bit_clear(struct flow_table *t, uint32_t slot)
{
    if (t->wheel_bits)
        t->wheel_bits[slot >> 6] &= ~(1ULL << (slot & 63));
}

/* 从 start 起按环形顺序找第一个位图置位的槽；找不到返回 UINT32_MAX。
 * 只在 wheel_bits 存在时调用。 */
static uint32_t wheel_next_slot(const struct flow_table *t, uint32_t start)
{
    uint32_t mask = t->wheel_mask;
    uint32_t pos = start & mask;
    uint32_t left = t->wheel_n;

    while (left) {
        uint32_t w = pos >> 6;
        uint32_t off = pos & 63;
        uint64_t bits = t->wheel_bits[w] & (~0ULL << off);

        if (bits) {
            uint32_t slot = (w << 6) + (uint32_t)__builtin_ctzll(bits);
            /* 槽数不是 64 的整数倍时，最后一组多出来的位置不算 */
            if (slot < t->wheel_n)
                return slot;
        }
        uint32_t step = 64 - off;
        if (step > left)
            step = left;
        left -= step;
        pos = (pos + step) & mask;
    }
    return UINT32_MAX;
}

/* 挂入时间轮；cur_ms 是当前的游标时刻（已处理到的位置） */
static void wheel_link(struct flow_table *t, struct flow *f, int64_t cur_ms)
{
    uint32_t slot = (wheel_slot(t, cur_ms) +
                     wheel_steps_ahead(t, cur_ms, wheel_expire_at(t, f))) &
                    t->wheel_mask;
    uint32_t self = (uint32_t)(f - t->pool) + 1;
    uint32_t head = t->wheel[slot];
    f->wslot = slot;
    f->wprev = 0;
    f->wnext = head;
    if (head)
        t->pool[head - 1].wprev = self;
    t->wheel[slot] = self;
    f->in_wheel = 1;
    wheel_bit_set(t, slot);
}

/* 从时间轮摘除；不在轮上时为空操作 */
static void wheel_unlink(struct flow_table *t, struct flow *f)
{
    if (!f->in_wheel)
        return;
    f->in_wheel = 0;
    if (f->wprev)
        t->pool[f->wprev - 1].wnext = f->wnext;
    else
        t->wheel[f->wslot] = f->wnext;
    if (f->wnext)
        t->pool[f->wnext - 1].wprev = f->wprev;
    if (!t->wheel[f->wslot])
        wheel_bit_clear(t, f->wslot);
    f->wnext = 0;
    f->wprev = 0;
}

/* 阶段变了就把流重挂到对应 TTL 的槽位。
 *
 * 不重挂会出真问题：流建出来时按 tcpflow_ttl 挂了 1200 秒的槽，之后哪怕
 * 只有 FIN 把它降到 fin_waitime=10 秒，也得等那个 1200 秒的槽被走到才回收，
 * 中间各级更短的 TTL 全部失效。所以阶段一变化就必须重排。
 *
 * 新 expire 已经落在游标之前时，wheel_steps_ahead 返回 1，挂到下一格，
 * 下一次推进就会回收——不会漏。 */
void flow_resched(struct flow_table *t, struct flow *f)
{
    if (!t || !f || !t->wheel)
        return;
    wheel_unlink(t, f);
    wheel_link(t, f, t->wheel_now == INT64_MIN ? f->last_seen : t->wheel_now);
}

/* 到期下标缓冲：按当前流数扩容。失败返回 false（调用方退回全池扫描） */
static bool wheel_reserve_due(struct flow_table *t)
{
    if (t->due && t->due_cap >= t->count)
        return true;
    uint32_t want = 64;
    while (want < t->count)
        want <<= 1;
    if (want > t->pool_size)
        want = t->pool_size;
    uint32_t *p = realloc(t->due, (size_t)want * sizeof(*p));
    if (!p)
        return false;
    t->due = p;
    t->due_cap = want;
    return true;
}

/* 摘下一个槽的整条链：到期的登记到 due[]，未到期的挂到 pending 待重挂 */
static void wheel_pop_slot(struct flow_table *t, uint32_t slot, int64_t now_ms,
                           uint32_t *pending)
{
    uint32_t idx = t->wheel[slot];
    t->wheel[slot] = 0;
    if (!idx)
        return;
    wheel_bit_clear(t, slot);
    while (idx) {
        struct flow *f = &t->pool[idx - 1];
        uint32_t next = f->wnext;
        f->in_wheel = 0;
        f->wprev = 0;
        if (now_ms - f->last_seen >= wheel_ttl(t, f) && t->due_n < t->due_cap) {
            f->wnext = 0;
            t->due[t->due_n++] = idx - 1;
        } else {
            f->wnext = *pending;         /* 用 wnext 串待重挂链 */
            *pending = idx;
        }
        idx = next;
    }
}

/* 未到期的流按新游标重挂，避免滞留旧槽 */
static void wheel_rehash_pending(struct flow_table *t, int64_t cur_ms,
                                 uint32_t pending)
{
    while (pending) {
        struct flow *f = &t->pool[pending - 1];
        uint32_t next = f->wnext;
        f->wnext = 0;
        wheel_link(t, f, cur_ms);
        pending = next;
    }
}

/* 把游标推进到 now_ms，期间到期的流登记到 t->due[]（未排序） */
static void wheel_advance(struct flow_table *t, int64_t now_ms)
{
    uint32_t pending = 0;
    int64_t from = t->wheel_now;
    t->due_n = 0;
    t->wheel_now = now_ms;

    if (from == INT64_MIN || now_ms - from >= (int64_t)t->wheel_n) {
        /* 首次推进 / 一次跨过一整圈以上：每个槽走一遍即等价 */
        for (uint32_t i = 0; i < t->wheel_n; i++)
            wheel_pop_slot(t, i, now_ms, &pending);
    } else {
        for (int64_t i = from + 1; i <= now_ms; i++)
            wheel_pop_slot(t, wheel_slot(t, i), now_ms, &pending);
    }
    /* 未到期的按新游标重挂，避免滞留在已经走过的槽 */
    wheel_rehash_pending(t, now_ms, pending);
}

static int cmp_index(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : (x > y ? 1 : 0);
}

/* 池满淘汰时的原策略：全池找 last_seen 最旧的流 */
static uint32_t pool_oldest(const struct flow_table *t)
{
    uint32_t oldest = UINT32_MAX;
    int64_t best = INT64_MAX;
    for (uint32_t i = 0; i < t->pool_hi; i++) {
        const struct flow *f = &t->pool[i];
        if (f->last_seen < best && f->hash != 0) {
            best = f->last_seen;
            oldest = i;
        }
    }
    return oldest;
}

/* 池满淘汰：从时间轮最早的桶开始找，不再每次全池扫描。
 * 桶按到期时刻排序，最早的桶即"最近将到期"，与原来的最久未活跃高度一致；
 * 同一桶内再取 last_seen 最小的一条。 */
static uint32_t wheel_oldest(const struct flow_table *t)
{
    if (!t->wheel || t->wheel_now == INT64_MIN)
        return UINT32_MAX;   /* 时间轮尚未推进：沿用全池扫描（与默认行为一致） */
    uint32_t base = wheel_slot(t, t->wheel_now);
    uint32_t slot;
    uint32_t idx;

    /* 有位图就按 64 槽一组跳过空档；没有（内存不足）退回逐槽试 */
    if (t->wheel_bits) {
        slot = wheel_next_slot(t, (base + 1) & t->wheel_mask);
        if (slot == UINT32_MAX)
            return UINT32_MAX;
        idx = t->wheel[slot];
        if (!idx)
            return UINT32_MAX;   /* 位图提示的位置是空的：交给全池扫描兜底 */
    } else {
        uint32_t k;
        slot = UINT32_MAX;
        for (k = 1; k <= t->wheel_n; k++) {
            uint32_t s = (base + k) & t->wheel_mask;
            if (t->wheel[s]) {
                slot = s;
                break;
            }
        }
        if (slot == UINT32_MAX)
            return UINT32_MAX;
        idx = t->wheel[slot];
    }
    {
        /* 同一桶内取 last_seen 最旧、下标最小的一条：与原来"全池找最旧"
         * 的取舍一致（同 ttl 时最旧即最早到期），淘汰对象不变 */
        uint32_t best = idx;
        int64_t best_ts = t->pool[idx - 1].last_seen;
        for (uint32_t it = t->pool[idx - 1].wnext; it;
             it = t->pool[it - 1].wnext) {
            const struct flow *g = &t->pool[it - 1];
            if (g->last_seen < best_ts ||
                (g->last_seen == best_ts && it < best)) {
                best_ts = g->last_seen;
                best = it;
            }
        }
        return best - 1;
    }
}

static void flow_unlink(struct flow_table *t, struct flow *f)
{
    uint32_t b = f->hash & t->mask;
    uint32_t *pp = &t->buckets[b];
    while (*pp) {
        struct flow *cur = &t->pool[*pp - 1];
        if (cur == f) {
            *pp = cur->next;
            return;
        }
        pp = &cur->next;
    }
}

static uint8_t *reasm_block_get(void)
{
    if (g_reasm_pool_n)
        return g_reasm_pool[--g_reasm_pool_n];
    if (g_reasm_pool_total >= g_reasm_cap)
        return NULL;   /* 池满：这条流不重组 */
    uint8_t *p = malloc(FLOW_REASM_MAX);
    if (p)
        g_reasm_pool_total++;
    return p;
}

static void reasm_block_put(uint8_t *p)
{
    if (!p)
        return;
    if (g_reasm_pool_n < g_reasm_cap) {
        g_reasm_pool[g_reasm_pool_n++] = p;
        return;
    }
    /* 理论上到不了（闲置数不会超过总块数），兜一层防止块丢失 */
    free(p);
    g_reasm_pool_total--;
}

uint32_t flow_reasm_cap(void)
{
    return g_reasm_cap;
}

uint32_t flow_reasm_trim(void)
{
    uint32_t n = 0;

    while (g_reasm_pool_n) {
        g_reasm_pool_n--;
        free(g_reasm_pool[g_reasm_pool_n]);
        g_reasm_pool[g_reasm_pool_n] = NULL;
        if (g_reasm_pool_total)
            g_reasm_pool_total--;
        n++;
    }
    return n;
}

int flow_reasm_append(struct flow *f, const uint8_t *data, uint32_t len, uint32_t seq)
{
    if (!f || !data || len == 0)
        return -1;
    if (!f->reasm_active) {
        if (len >= FLOW_REASM_MAX)
            return -1;              /* 单包就放不下，重组没有意义 */
        f->reasm = reasm_block_get();
        if (!f->reasm)
            return -1;
        f->reasm_len = 0;
        f->reasm_next_seq = seq;
        f->reasm_active = 1;
    }
    if (seq != f->reasm_next_seq)
        return -1;                  /* 乱序或重传：不拼，等顺序段到达 */
    if (f->reasm_len >= FLOW_REASM_MAX)
        return -1;
    uint32_t room = FLOW_REASM_MAX - f->reasm_len;
    uint32_t n = len < room ? len : room;
    memcpy(f->reasm + f->reasm_len, data, n);
    f->reasm_len += n;
    f->reasm_next_seq += n;
    return 0;
}

void flow_reasm_free(struct flow *f)
{
    if (!f)
        return;
    reasm_block_put(f->reasm);
    f->reasm = NULL;
    f->reasm_len = 0;
    f->reasm_next_seq = 0;
    f->reasm_active = 0;
}

static void flow_release(struct flow_table *t, struct flow *f)
{
    flow_unlink(t, f);
    wheel_unlink(t, f);
    flow_reasm_free(f);             /* 必须在 memset 之前释放，否则指针丢失 */
    uint32_t idx = (uint32_t)(f - t->pool);
    memset(f, 0, sizeof(*f));
    f->next = t->free_head;
    t->free_head = idx + 1;
    t->count--;
}

static uint32_t alloc_flow(struct flow_table *t)
{
    if (t->free_head) {
        uint32_t idx = t->free_head - 1;
        t->free_head = t->pool[idx].next;
        t->pool[idx].next = 0;
        return idx;
    }
    /* 新槽按高水位顺序分配；调用方会 memset 初始化这条流。 */
    if (t->pool_hi < t->pool_size)
        return t->pool_hi++;
    /* 池满：淘汰最旧（优先走时间轮最早的桶，无时间轮时仍全池扫描） */
    uint32_t oldest = wheel_oldest(t);
    if (oldest == UINT32_MAX)
        oldest = pool_oldest(t);
    if (oldest == UINT32_MAX)
        return UINT32_MAX;
    if (t->evict_cb)
        t->evict_cb(&t->pool[oldest], t->evict_ud);
    flow_release(t, &t->pool[oldest]);
    t->n_evict++;
    return alloc_flow(t);
}

struct flow *flow_find(struct flow_table *t, const struct tuple *key)
{
    uint32_t h = tuple_hash(key);
    uint32_t idx = t->buckets[h & t->mask];
    size_t alen = tuple_addr_len(key);
    while (idx) {
        struct flow *f = &t->pool[idx - 1];
        if (f->key.ipver == key->ipver && f->key.proto == key->proto &&
            f->key.sport == key->sport && f->key.dport == key->dport &&
            memcmp(f->key.src.v4, key->src.v4, alen) == 0 &&
            memcmp(f->key.dst.v4, key->dst.v4, alen) == 0)
            return f;
        idx = f->next;
    }
    return NULL;
}

struct flow *flow_get_or_create(struct flow_table *t, const struct tuple *key,
                                int64_t now_ms, bool *created)
{
    t->n_lookup++;
    if (created)
        *created = false;

    struct flow *f = flow_find(t, key);
    if (f)
        return f;

    uint32_t idx = alloc_flow(t);
    if (idx == UINT32_MAX) {
        t->alloc_fail++;
        return NULL;
    }

    f = &t->pool[idx];
    memset(f, 0, sizeof(*f));
    f->key = *key;
    f->hash = tuple_hash(key);
    f->state = FLOW_NEW;
    f->first_seen = now_ms;
    f->last_seen = now_ms;
    f->flow_id = flow_make_id(key, now_ms);
    f->syn_off_ms = -1;   /* 「还没见到客户端 SYN」，见 flow.h 会话质量注释 */
    f->synack_off_ms = -1;

    uint32_t b = f->hash & t->mask;
    f->next = t->buckets[b];
    t->buckets[b] = idx + 1;
    if (t->wheel)
        wheel_link(t, f, t->wheel_now == INT64_MIN ? now_ms : t->wheel_now);
    t->count++;
    t->n_create++;
    if (created)
        *created = true;
    return f;
}

void flow_touch(struct flow_table *t, struct flow *f, int64_t now_ms)
{
    int64_t prev = f->last_seen;

    f->last_seen = now_ms;
    if (!t->wheel)
        return;

    /* 快路径：目标槽位没变就别摘了再挂。
     *
     * 时间轮按毫秒分格，槽位由"上次活跃时刻 + 该阶段的 TTL"决定。同一毫秒
     * 内到达的报文算出的槽位完全相同——万兆口满速时一个毫秒里有几十个包，
     * 绝大多数都走这条路。原来的写法每包都要改 4~6 处链表指针（旧槽头、
     * 前驱、后继、新槽头、自己），还会顺带踩到相邻流的 cache line。
     *
     * 槽位相同意味着"到期时刻相同"，桶内顺序不影响语义：整桶到点后按顺序
     * 复核，未到期的重挂、到期的登记回收。 */
    /* 快路径：同一毫秒里连发的报文不重挂。
     *
     * 时间轮的槽位是"最后活跃时刻 + 该阶段 TTL"的函数，而游标（wheel_now）
     * 在两次推进之间不变。所以只要 last_seen 没变，算出来的槽位就一模一样
     * ——万兆口满速时一个毫秒里有几十个包，绝大多数都走这条路。原来的写法
     * 每包都要改 4~6 处链表指针（旧槽头、前驱、后继、新槽头、自己），还会
     * 顺带踩到相邻流的 cache line。
     *
     * 判据用"上一包的 last_seen 与这一包相同"而不是重算槽位：重算要取模，
     * 而取模比一次比较贵得多，这条判断是逐包的。存下来的到期时刻（wexpire）
     * 也能做到等价判断，但那要多一个 8 字节字段，实测反而更慢——结构体变大
     * 之后池里的链表遍历更容易跨 cache line。
     *
     * 为什么不重挂也不会错：桶内顺序不影响语义，整桶到点后逐条复核，未到期
     * 的用当时的游标重挂、到期的登记回收。阶段变化改 TTL 时走 flow_resched
     * 主动重排（见 flow.h 的约定），那条路径不受这里影响。 */
    if (f->in_wheel && prev == now_ms)
        return;
    /* 先摘旧桶再挂新桶：wslot 只在挂链期间有效 */
    wheel_unlink(t, f);
    wheel_link(t, f, t->wheel_now == INT64_MIN ? now_ms : t->wheel_now);
}

int flow_wheel_config(struct flow_table *t, int64_t tcp_idle_ms,
                      int64_t udp_idle_ms, int64_t tcp_setup_ms,
                      int64_t tcp_syn_ms, int64_t tcp_fin_ms,
                      int64_t icmp_idle_ms)
{
    if (!t)
        return -1;
    if (tcp_idle_ms <= 0)
        tcp_idle_ms = 1;
    if (udp_idle_ms <= 0)
        udp_idle_ms = 1;
    if (tcp_setup_ms < 0)
        tcp_setup_ms = 0;
    if (tcp_syn_ms < 0)
        tcp_syn_ms = 0;
    if (tcp_fin_ms < 0)
        tcp_fin_ms = 0;
    if (icmp_idle_ms <= 0)
        icmp_idle_ms = 1;
    /* 槽数要覆盖最长的那个 TTL；中间几级配 0 时会退回 tcp_idle，不影响 */
    int64_t max_ttl = tcp_idle_ms > udp_idle_ms ? tcp_idle_ms : udp_idle_ms;
    if (tcp_setup_ms > max_ttl)
        max_ttl = tcp_setup_ms;
    if (tcp_syn_ms > max_ttl)
        max_ttl = tcp_syn_ms;
    if (tcp_fin_ms > max_ttl)
        max_ttl = tcp_fin_ms;
    if (icmp_idle_ms > max_ttl)
        max_ttl = icmp_idle_ms;

    /* 槽数 >= max_ttl + 2：保证到期槽一定落在游标之后的一圈之内 */
    uint64_t need = (uint64_t)max_ttl + 2;
    if (need > APPDFI_WHEEL_MAX_SLOTS)
        return -1;
    uint32_t n = 1024;
    while ((uint64_t)n < need)
        n <<= 1;

    if (t->wheel && t->wheel_n == n && t->wheel_tcp_ms == tcp_idle_ms &&
        t->wheel_udp_ms == udp_idle_ms && t->wheel_setup_ms == tcp_setup_ms &&
        t->wheel_syn_ms == tcp_syn_ms && t->wheel_fin_ms == tcp_fin_ms &&
        t->wheel_icmp_ms == icmp_idle_ms)
        return 0;   /* 配置未变，沿用现有轮子 */

    uint32_t *w = calloc(n, sizeof(*w));
    if (!w)
        return -1;

    /* 槽位占用位图：只是"找最早非空槽"的加速提示，分配失败就退回逐槽扫，
     * 不影响任何语义 */
    uint64_t *bits = calloc(((size_t)n + 63) / 64, sizeof(*bits));
    uint64_t *old_bits = t->wheel_bits;
    t->wheel_bits = bits;   /* 旧位图先摘掉：下面的重挂会重新置位 */

    uint32_t *old = t->wheel;
    if (!t->wheel)
        t->wheel_now = INT64_MIN;   /* 首次启用：游标尚未推进 */
    t->wheel = w;
    t->wheel_n = n;
    t->wheel_mask = n - 1;
    t->wheel_tcp_ms = tcp_idle_ms;
    t->wheel_udp_ms = udp_idle_ms;
    t->wheel_setup_ms = tcp_setup_ms;
    t->wheel_syn_ms = tcp_syn_ms;
    t->wheel_fin_ms = tcp_fin_ms;
    t->wheel_icmp_ms = icmp_idle_ms;

    /* 已有流按新槽数重挂（ttl 变更/首次启用：一次性 O(流数)） */
    for (uint32_t i = 0; i < t->pool_hi; i++) {
        struct flow *f = &t->pool[i];
        if (!f->hash)
            continue;
        f->in_wheel = 0;
        f->wnext = 0;
        int64_t base = t->wheel_now == INT64_MIN ? f->last_seen : t->wheel_now;
        wheel_link(t, f, base);
    }
    free(old);
    free(old_bits);
    return 0;
}

/* 全池扫描老化：时间轮未启用（内存不足/ttl 过大）或调用方时刻不单调时使用，
 * 与改造前完全一致 */
static uint32_t expire_scan(struct flow_table *t, int64_t now_ms,
                            int64_t idle_ms, flow_expire_fn cb, void *arg)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < t->pool_hi; i++) {
        struct flow *f = &t->pool[i];
        if (!f->hash)
            continue;
        if (now_ms - f->last_seen >= idle_ms) {
            if (cb)
                cb(f, arg);
            flow_release(t, f);
            n++;
        }
    }
    t->n_expire += n;
    return n;
}

/* 按协议分别老化的全池扫描版本（慢路径） */
static uint32_t expire_scan_proto(struct flow_table *t, int64_t now_ms,
                                  int64_t tcp_idle_ms, int64_t udp_idle_ms,
                                  int64_t tcp_setup_ms, int64_t tcp_syn_ms,
                                  int64_t tcp_fin_ms, int64_t icmp_idle_ms,
                                  flow_expire_fn cb, void *arg)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < t->pool_hi; i++) {
        struct flow *f = &t->pool[i];
        if (!f->hash)
            continue;
        int64_t idle;
        if (f->key.proto == 1 || f->key.proto == 58) {
            idle = icmp_idle_ms;
        } else if (f->key.proto == 17) {
            idle = udp_idle_ms;
        } else {
            int64_t syn = tcp_syn_ms > 0 ? tcp_syn_ms : tcp_idle_ms;
            int64_t setup = tcp_setup_ms > 0 ? tcp_setup_ms : tcp_idle_ms;
            int64_t fin = tcp_fin_ms > 0 ? tcp_fin_ms : tcp_idle_ms;
            switch (f->tcp_setup) {
            case TCP_SETUP_SYN: idle = syn; break;
            case TCP_SETUP_HANDSHAKE: idle = setup; break;
            case TCP_SETUP_FIN: idle = fin; break;
            default: idle = tcp_idle_ms; break;
            }
        }
        if (now_ms - f->last_seen >= idle) {
            if (cb)
                cb(f, arg);
            flow_release(t, f);
            n++;
        }
    }
    t->n_expire += n;
    return n;
}

uint32_t flow_expire(struct flow_table *t, int64_t now_ms, int64_t idle_ms)
{
    return expire_scan(t, now_ms, idle_ms, NULL, NULL);
}

/* 按协议分别老化： tcpflow_ttl=1200s / udpflow_ttl=200s。
 * 走时间轮：只处理两次调用之间到期的流，不再全池扫描。 */
uint32_t flow_expire_proto(struct flow_table *t, int64_t now_ms,
                           int64_t tcp_idle_ms, int64_t udp_idle_ms,
                           int64_t tcp_setup_ms, int64_t tcp_syn_ms,
                           int64_t tcp_fin_ms, int64_t icmp_idle_ms,
                           flow_expire_fn cb, void *arg)
{
    /* ttl 与建轮时不一致（首次调用/配置热更新）：按新 ttl 重建时间轮 */
    if (!t->wheel || tcp_idle_ms != t->wheel_tcp_ms ||
        udp_idle_ms != t->wheel_udp_ms || tcp_setup_ms != t->wheel_setup_ms ||
        tcp_syn_ms != t->wheel_syn_ms || tcp_fin_ms != t->wheel_fin_ms ||
        icmp_idle_ms != t->wheel_icmp_ms) {
        if (flow_wheel_config(t, tcp_idle_ms, udp_idle_ms, tcp_setup_ms,
                              tcp_syn_ms, tcp_fin_ms, icmp_idle_ms) != 0)
            return expire_scan_proto(t, now_ms, tcp_idle_ms, udp_idle_ms,
                                     tcp_setup_ms, tcp_syn_ms, tcp_fin_ms,
                                     icmp_idle_ms, cb, arg);
    }

    if (now_ms < t->wheel_now)
        return expire_scan_proto(t, now_ms, tcp_idle_ms, udp_idle_ms,
                                 tcp_setup_ms, tcp_syn_ms, tcp_fin_ms,
                                 icmp_idle_ms, cb, arg);
    if (now_ms == t->wheel_now)
        return 0;   /* 时刻没前进：上一轮已把到期流都结算完 */
    if (!wheel_reserve_due(t))
        return expire_scan_proto(t, now_ms, tcp_idle_ms, udp_idle_ms,
                                 tcp_setup_ms, tcp_syn_ms, tcp_fin_ms,
                                 icmp_idle_ms, cb, arg);

    wheel_advance(t, now_ms);

    /* 结算顺序与全池扫描一致（按池下标升序）：连接明细是环形缓冲，
     * 顺序变了会改变 --show flows 的内容 */
    uint32_t n = t->due_n;
    if (n > 1)
        qsort(t->due, n, sizeof(t->due[0]), cmp_index);
    for (uint32_t i = 0; i < n; i++) {
        struct flow *f = &t->pool[t->due[i]];
        if (cb)
            cb(f, arg);       /* 先回调结算，再释放 */
        flow_release(t, f);
    }
    t->n_expire += n;
    return n;
}

uint32_t flow_expire_cb(struct flow_table *t, int64_t now_ms, int64_t idle_ms,
                        flow_expire_fn cb, void *arg)
{
    return expire_scan(t, now_ms, idle_ms, cb, arg);
}

void flow_foreach(struct flow_table *t, flow_iter_fn fn, void *arg)
{
    for (uint32_t i = 0; i < t->pool_hi; i++) {
        struct flow *f = &t->pool[i];
        if (f->hash)
            fn(f, arg);
    }
}

void flow_remove(struct flow_table *t, struct flow *f)
{
    if (!f || !f->hash)
        return;
    if (t->evict_cb)
        t->evict_cb(f, t->evict_ud);
    flow_release(t, f);
}

void flow_set_evict_cb(struct flow_table *t,
                       void (*fn)(struct flow *f, void *ud), void *ud)
{
    if (!t)
        return;
    t->evict_cb = fn;
    t->evict_ud = ud;
}
