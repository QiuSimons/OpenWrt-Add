/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_FLOW_H
#define APPDFI_FLOW_H

#include "appdpi.h"

/* 流状态机 */
enum flow_state {
    FLOW_NEW = 0,       /* 仅见首包 */
    FLOW_DPI_PENDING,   /* 已请求识别，等待载荷 */
    FLOW_IDENTIFIED,    /* 已确定应用 */
    FLOW_DPI_FAILED,    /* 超过阈值仍未知，转端口/IP 兜底 */
};

/* TCP 连接阶段。把流表项的 TCP 状态压在一个字节的高 2 位里
 * （`flow[0x1b] >> 6`，取值 0x40/0x80/0xc0），TTL 计算函数按它分支：
 *
 *   state 0/1 → syn_waitime   （只发了 SYN，等不到握手，默认 8s）
 *   state 2   → tcpsetup_ttl  （握手完成但还没数据，默认 60s）
 *   state 3   → tcpflow_ttl   （有数据，默认 1200s）
 *               state 3 且带 FIN 位时改用 fin_waitime（默认 10s）
 *
 * 依据：配置解析 匹配逻辑 把 syn_waitime/fin_waitime/tcpflow_ttl/
 * udpflow_ttl/tcpsetup_ttl 分别写进 0x68/0x66/0x5c/0x5e/0x6a，TTL 计算
 * 匹配逻辑 按上述分支读取。这里是它的等价实现。
 *
 * 与 差别只有一处：它在 state 0 与 1 之间还区分"有没有见过 SYN"
 * （由 tcpsetup_onsyn / tcpsetup_onnosyn 两个配置位控制，默认值未知）。
 * 我们不去猜那两位，中流才抓到的连接（没见过 SYN）一律按 tcpflow_ttl，
 * 因为那多半是一条真实的连接，按 8 秒杀掉会把长连接统计打碎。 */
enum tcp_setup {
    TCP_SETUP_NOSYN = 0,    /* 没见过 SYN（中流接入），按 tcpflow_ttl */
    TCP_SETUP_SYN,          /* 只见过 SYN / SYN+ACK，握手未完成，按 syn_waitime */
    TCP_SETUP_HANDSHAKE,    /* 客户端回过纯 ACK，握手完成但无载荷，按 tcpsetup_ttl */
    TCP_SETUP_DATA,         /* 有载荷，按 tcpflow_ttl */
    TCP_SETUP_FIN,          /* 见过 FIN/RST，按 fin_waitime */
};

/* 流关闭原因，flow 日志的 close_reason。FIN/RST 由 TCP 标志直接得到；
 * 其余（老化、淘汰）统一记 idle，异常原因目前没有可观测来源，不编。 */
enum flow_close_reason {
    FLOW_CLOSE_UNKNOWN = 0,
    FLOW_CLOSE_FIN,
    FLOW_CLOSE_RST,
    FLOW_CLOSE_IDLE,
};

/* 流量日志里记录的动作类型，与日志的 type 字符串一一对应。
 * 只占 1 字节存进流里，settle 时再翻回字符串。 */
enum flow_log_type {
    FLOW_LOG_NONE = 0,
    FLOW_LOG_PKTDROP,   /* pktdrop：阻断 */
    FLOW_LOG_RATELIMIT, /* ratelimit：限速 */
    FLOW_LOG_PERMIT,    /* permit：放行 */
    FLOW_LOG_SESLIMIT   /* seslimit：通道当日限额断流 */
};

struct flow {
    struct tuple key;
    uint32_t hash;
    uint64_t flow_id;       /* 64 位会话 ID，hit/end 共用 */
    uint32_t next;          /* 哈希桶内链表，0 = 结束 */
    uint32_t wslot;         /* 时间轮槽位；in_wheel 时有效 */
    uint32_t wnext;         /* 时间轮桶内双向链表 next，0 = 结束 */
    uint32_t wprev;         /* 时间轮桶内双向链表 prev，0 = 链首 */

    uint8_t  client_is_src; /* 1: key.src 为客户端 */
    uint8_t  state;
    /* TCP 连接处于哪个阶段，决定老化用哪个 TTL。取值见 enum tcp_setup。
     * 非 TCP 流恒为 TCP_SETUP_NOSYN，无意义。 */
    uint8_t  tcp_setup;
    uint8_t  ident;         /* enum ident_src */
    uint8_t  domain_src;    /* enum domain_src */
    uint8_t  in_wheel;      /* 1: 已挂在时间轮某个桶上 */
    /* TCP 流是否见过 SYN/SYN+ACK。中流接入（没见过握手）时整条流不参与
     * 二进制判据，见 matcher.c 的 binary_sig_blocked。flow_get_or_create
     * 分配/复用槽位时都会整块清零，这两个字段无需另设初值。 */
    uint8_t  tcp_saw_syn;
    /* 本流任一方向解析出过 HTTP 明文；供二进制判据做协议互斥。 */
    uint8_t  is_http;
    /* PCDN 判据的每流突发状态：控制包把 armed 置 1 后，统计窗口内数据
     * 报文的长度分布（见 matcher.c 的 match_pcdn_proto）。随槽位清零
     * 自动初始化。 */
    uint8_t  pcdn_armed;    /* 1 = 见到控制包，正在统计窗口 */
    uint8_t  pcdn_cnt;      /* 窗口内已统计的报文数 */
    uint8_t  pcdn_hits;     /* 窗口内长度落在目标区间的报文数 */
    /* 策略判定的进度：0 未判，1 判过但放行（识别出来后还要补判一次），
     * 2 已经拦下（不必再判）。见 main.c 的 on_new_flow 注释 */
    uint8_t  pol_done;
    uint8_t  close_reason;  /* enum flow_close_reason，收尾时用 */
    /* 1 = 该流的正反向 5-tuple 已在 eBPF acct_map 登记，后续流量由 TCX
     * 内核旁路累计，用户态按差值同步，见 collect.c 的 collector_acct_sync。
     * 与其它单字节标志放在一起，避免在 struct flow 里多出对齐空洞。 */
    uint8_t  acct_offloaded;

    uint16_t app_id;
    uint16_t user_id;
    /* 命中的 pipe 规则指向的通道号（0 = 没进通道）。当日限额用完时要靠它
     * 找出"还在这个通道里的流"去断掉——流表里翻不出别的对应关系 */
    uint16_t pipe_id;
    uint16_t vlan;          /* 首包所在 802.1Q VLAN；0=未标记 */
    uint16_t tls_version;   /* 实际解析到的 TLS 版本；0=无样本 */

    /* 流量日志：这条流命中过带「记录日志」的规则。只存 8 字节——规则
     * 描述与时序号在流老化时按 id 回查规则库，不把 128 字节的 desc 塞进
     * 每条流（24 万流 × 128 B ≈ 30 MB）。log_hit_ts 是 hit 记录的 ts，
     * 收尾记录用它和 hit 关联。 */
    uint32_t log_hit_ts;
    uint16_t log_rule;      /* 命中的规则号；0 = 没命中 */
    uint8_t  log_type;      /* enum flow_log_type */
    uint8_t  log_flags;     /* bit0 已写过 hit 记录，bit1 真丢了包(enforce) */

    uint64_t bytes_c2s, bytes_s2c;
    uint64_t pkts_c2s, pkts_s2c;
    /* eBPF acct_map 已同步到流的累计快照（上次 acct_sync_flow 时的值）。
     * 旁路开启后流自己的 bytes/pkts 只在同步/结算时按差值补进来。 */
    uint64_t acct_c2s_bytes;
    uint64_t acct_c2s_pkts;
    uint64_t acct_s2c_bytes;
    uint64_t acct_s2c_pkts;

    int64_t  first_seen;    /* 单调毫秒 */
    int64_t  last_seen;

    uint32_t dpi_bytes;     /* 已送检字节，防止无限解析 */
    /* 每方向已送检的包数。 匹配扫描 在读这个计数（连接结构的
     * bit2-5）时就退出：TCP 上限 7、UDP 上限 8。这是性能保护——一条长流
     * 前几个包都没给出证据，后面的包也不必再看。我们按同一口径限流，
     * 否则一条认不出的长流每个包都要过一遍完整匹配链。 */
    uint8_t  scan_n[2];     /* [0] 客户端→服务器，[1] 反向 */
    char     domain[96];    /* SNI / Host / DNS qname */
    uint8_t  ja3_known;     /* 客户端 JA3 命中 ja3_sig（已知代理/VPN 客户端） */

    /* 会话质量。会话日志带 clntdelay/svrdelay/appdelay 与
     * rexup/rexdn/mss 六列（见 docs/configuration.md），这里只收
     * 不额外抓包就能得到的四个：两段握手时延、重传计数、MSS。
     *
     * 时延拆两段，只认完整的「客户端 SYN → 服务端 SYN+ACK → 客户端 ACK」：
     *   rtt_us   = SYN+ACK 到达 − SYN 到达（服务端段，含去程网络与服务端处理）
     *   clnt_us  = 客户端 ACK 到达 − SYN+ACK 到达（客户端段）
     * 两段之和就是完整三次握手的时间。少任何一个包都不出样本；中流才接入
     * （没见过 SYN）的流留空，不猜。
     * 重传按「同方向再次出现更小的序号」判定——这是包级启发式，乱序也会
     * 被记成重传，与  rexup/rexdn 口径接近（它同样是计数不分辨
     * 乱序），文档里写清楚，不给它更高的语义。 */
    int32_t  syn_off_ms;    /* 客户端 SYN 相对 first_seen 的毫秒数；-1 没见到 */
    int32_t  synack_off_ms; /* 服务端 SYN+ACK 相对 first_seen 的毫秒数；-1 没见到 */
    uint32_t rtt_us;        /* 服务端段时延（微秒）；0 表示没有样本 */
    uint32_t clnt_us;       /* 客户端段时延（微秒）；0 表示没有样本 */
    uint32_t seq_max[2];    /* 每方向见过的最大 TCP 序号 */
    uint16_t tcp_mss;       /* 客户端 SYN 里声明的 MSS；0 表示没取到 */
    uint8_t  retrans[2];    /* 每方向「序号回退」的包数（封顶 255） */
    uint8_t  rtt_valid;     /* rtt_us 是否有真实握手样本 */
    uint8_t  clnt_valid;    /* clnt_us 是否有真实握手样本 */
    uint8_t  retrans_valid; /* 是否至少观测到一个 TCP 载荷包 */

    /* TCP 流重组：只有请求方向单包解析不完整（TLS ClientHello / HTTP 请求头
     * 被切分）时才按需分配，识别完成或流回收即释放。上限见 FLOW_REASM_MAX。 */
    uint8_t *reasm;
    uint32_t reasm_len;
    uint32_t reasm_next_seq;
    uint8_t  reasm_active;

    /* 实时计数已经记入哪些维度（STATS_LIVE_* 位）。0 表示还没记过；
     * 流回收时按它精确减掉，不必回查。 */
    uint16_t live_dims;
};

struct flow_table {
    uint32_t *buckets;      /* 每桶存 head+1，0 表示空 */
    uint32_t  nbuckets;
    uint32_t  mask;

    struct flow *pool;
    uint32_t  pool_size;
    /* 槽位按需初始化：pool[0..pool_hi) 是已经碰过的槽，休眠/复用槽挂在
     * free_head 链上。大流表不再在启动时把所有槽的 next 写一遍，RSS 只随
     * 实际并发流数增长，未用槽保持 calloc 的零页。 */
    uint32_t  pool_hi;
    uint32_t  free_head;    /* freelist head+1 */
    uint32_t  count;
    /* 池子耗尽导致建流失败的次数。容量按内存缩放之后这个数变得重要：
     * 它一涨就说明该调大 --max-flows，而不是等用户发现"应用统计少了一半"。 */
    uint64_t alloc_fail;

    /* 池满淘汰/显式删除时回调，让统计层把这条流的增量计数减掉；
     * 正常老化会先走 settle_cb，那边已经把计数减掉了，这里看到
     * live_dims==0 就什么也不做。 */
    void (*evict_cb)(struct flow *f, void *ud);
    void *evict_ud;

    /* 老化时间轮：每条流按 last_seen + ttl 挂到"到期时刻"对应的槽位，
     * 老化只推进游标、处理跨过的槽，不再全池扫描。wheel_n == 0 表示未启用。 */
    uint32_t *wheel;        /* 每槽存 head+1，0 表示空 */
    uint32_t  wheel_n;      /* 槽数（2 的幂）；1 格 = 1ms，故槽数即覆盖毫秒数 */
    uint32_t  wheel_mask;   /* wheel_n - 1 */
    int64_t   wheel_now;    /* 已推进到的时刻；INT64_MIN 表示尚未推进 */
    int64_t   wheel_tcp_ms; /* 建轮时采用的 ttl，用于识别调用方参数变化 */
    int64_t   wheel_udp_ms;
    int64_t   wheel_setup_ms; /* 握手完成但无数据（tcpsetup_ttl） */
    int64_t   wheel_syn_ms;   /* 握手未完成（syn_waitime） */
    int64_t   wheel_fin_ms;   /* 已 FIN/RST（fin_waitime） */
    int64_t   wheel_icmp_ms;  /* ICMP（icmpflow_ttl，默认 3s） */

    /* 槽位占用位图：每槽 1 bit，池满淘汰时按 64 槽一组跳过空档。
     * 没有它就得从游标开始逐槽试 200 万格（8 MB）才能找到最早的非空槽
     * ——池满后每建一条新流都要付一次这个代价。NULL 表示按旧方式逐槽扫。 */
    uint64_t *wheel_bits;

    /* 本轮到期的流下标：排序后按池下标升序结算，与全池扫描的回调顺序一致 */
    uint32_t *due;
    uint32_t  due_n, due_cap;

    uint64_t n_lookup, n_create, n_expire, n_evict;
};

/* 单条流重组缓冲上限。ClientHello 带 SNI 通常 < 1 KB，HTTP 请求头 < 2 KB，
 * 4 KB 足够覆盖正常切分，又不至于让并发流的占用失控。 */
#define FLOW_REASM_MAX 4096

struct flow_table *flow_table_new(uint32_t max_flows);
void flow_table_free(struct flow_table *t);

/* 追加一段有序载荷。seq 与期望序号不符（乱序/重传）时返回 -1 且不改变状态。 */
int  flow_reasm_append(struct flow *f, const uint8_t *data, uint32_t len, uint32_t seq);
/* 释放重组缓冲并清零状态 */
void flow_reasm_free(struct flow *f);

/* 重组块池的全局上限（块数 × 4 KB 就是重组的最大内存占用）。
 * 由 flow_table_new 按流表容量设定，供测试与状态输出核对。 */
uint32_t flow_reasm_cap(void);
/* 释放当前闲置的重组块（不影响活跃流持有的块），返回释放块数。
 * 仅在采集线程调用；用于内存上限触发时回收缓存。 */
uint32_t flow_reasm_trim(void);

/* 启用/重建老化时间轮。ttl 应与 flow_expire_proto 的入参一致；
 * 返回 0 成功，-1 表示内存不足或 ttl 超出可覆盖范围（此时老化退化为
 * 原有的全池扫描慢路径，行为不变）。 */
int flow_wheel_config(struct flow_table *t, int64_t tcp_idle_ms,
                      int64_t udp_idle_ms, int64_t tcp_setup_ms,
                      int64_t tcp_syn_ms, int64_t tcp_fin_ms,
                      int64_t icmp_idle_ms);

/* 会话质量采样（握手时延 / MSS / 重传）。只对 TCP 调用，语义见 flow.c。 */
void flow_quality_track(struct flow *f, uint8_t flags, int to_server,
                        uint32_t seq, uint32_t payload_len, uint16_t mss,
                        int64_t ts_ms);

/* 按 TCP 标志与载荷推进连接阶段（见 enum tcp_setup）。非 TCP 流不要调用。
 * 返回 1 表示阶段确实变了，调用方应接着调 flow_resched 重挂时间轮。 */
struct flow;
int flow_tcp_stage(struct flow *f, uint8_t flags, int to_server,
                   uint32_t payload_len);

/* 阶段变化后重挂时间轮（TTL 档位变了，旧的槽位不再适用）。
 * flow_tcp_stage 返回值表示阶段有没有变，变了就调它。 */
void flow_resched(struct flow_table *t, struct flow *f);

/* 查找或创建；返回流指针，*created 标记是否新建。空间不足时按 LRU 淘汰最旧。 */
struct flow *flow_get_or_create(struct flow_table *t, const struct tuple *key,
                                int64_t now_ms, bool *created);

/* 更新 last_seen 并把流重挂到时间轮的新槽位（命中已有流后必须走这里，
 * 不要直接写 f->last_seen，否则流会滞留在旧槽位）。 */
void flow_touch(struct flow_table *t, struct flow *f, int64_t now_ms);

/* 老化：回收 last_seen 早于 idle_ms 的流；返回回收数 */
uint32_t flow_expire(struct flow_table *t, int64_t now_ms, int64_t idle_ms);

/* 老化前回调：用于在流释放前结算统计（回调内不得修改流表） */
typedef void (*flow_expire_fn)(struct flow *f, void *arg);

/* 按协议分别老化：推进时间轮，只处理两次调用之间到期的流（摊还 O(到期数)） */
uint32_t flow_expire_proto(struct flow_table *t, int64_t now_ms,
                           int64_t tcp_idle_ms, int64_t udp_idle_ms,
                           int64_t tcp_setup_ms, int64_t tcp_syn_ms,
                           int64_t tcp_fin_ms, int64_t icmp_idle_ms,
                           flow_expire_fn cb, void *arg);

uint32_t flow_expire_cb(struct flow_table *t, int64_t now_ms, int64_t idle_ms,
                        flow_expire_fn cb, void *arg);

/* 遍历所有活跃流 */
typedef void (*flow_iter_fn)(struct flow *f, void *arg);
void flow_foreach(struct flow_table *t, flow_iter_fn fn, void *arg);

struct flow *flow_find(struct flow_table *t, const struct tuple *key);
void flow_remove(struct flow_table *t, struct flow *f);
void flow_set_evict_cb(struct flow_table *t,
                       void (*fn)(struct flow *f, void *ud), void *ud);

static inline uint64_t flow_bytes(const struct flow *f)
{
    return f->bytes_c2s + f->bytes_s2c;
}
static inline uint64_t flow_pkts(const struct flow *f)
{
    return f->pkts_c2s + f->pkts_s2c;
}

#endif
