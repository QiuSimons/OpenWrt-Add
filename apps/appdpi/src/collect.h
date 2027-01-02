/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_COLLECT_H
#define APPDFI_COLLECT_H

#include "appdpi.h"
#include "logx.h"

struct stats;
struct rule_set;
struct flow_table;
struct flow;
struct geoip_set;
struct oui_db;

struct collector_opts {
    const char *iface;       /* 抓包网卡；为 NULL 时读 pcap_file */
    const char *pcap_file;   /* 离线 pcap */
    /* 把收到的包另存一份 pcap。在线抓包时用来留现场（事后回放、复现识别
     * 问题），离线回放时相当于转存/裁剪。NULL 表示不落盘。 */
    const char *dump_file;
    const char *rules_file;  /* 规则库路径，可 NULL */
    int         snaplen;
    int         promisc;
    /* 完整版在线抓包是否尝试 TCX eBPF 只读统计旁路。打开但打开失败时
     * 会自动回退 libpcap；Lite 版恒为 0。离线回放不使用旁路。 */
    int         ebpf_acct;
    int64_t     flow_idle_ms;      /* 兼容：统一老化 */
    int64_t     tcp_idle_ms;       /* tcpflow_ttl = 1200s */
    int64_t     udp_idle_ms;       /* udpflow_ttl = 200s */
    int64_t     tcp_setup_ms;      /* tcpsetup_ttl = 60s，握手完成但无数据 */
    int64_t     tcp_syn_ms;        /* syn_waitime = 8s，握手未完成 */
    int64_t     tcp_fin_ms;        /* fin_waitime = 10s，已 FIN/RST */
    int64_t     icmp_idle_ms;      /* icmpflow_ttl = 3s */
    int64_t     sweep_ms;    /* 老化扫描间隔 */
    int         duration_s;  /* >0 则运行指定秒数后自动停止 */
    int         report_s;    /* >0 则每隔该秒数输出一次统计快照 */
    int         max_flows;
    /* 地理库用于给 flow/dns/peer 日志补国家/省/市/运营商；
     * NULL 表示未加载，日志里不出现这些字段。 */
    const struct geoip_set *geoip;
    /* OUI 厂商库：给 flow 日志补 manufacturer；NULL 表示未加载。 */
    const struct oui_db *oui;
};

/* 采集统计（供 CLI 展示） */
struct collect_counters {
    uint64_t pkts;
    uint64_t bytes;
    uint64_t parse_fail;
    uint64_t identified;
    uint64_t unknown;
    /* 未识别原因桶（unknown 的细分，流结算时归桶，P2-⑫）：
     *  - no_payload：全程 0 载荷（纯握手/ACK 流）——没有可判的东西；
     *  - encrypted：见过 TLS/QUIC 结构但没有域名线索（SNI 加密/QUIC 无 SNI）；
     *  - dpi_timeout：载荷超阈值仍不认识（FLOW_DPI_FAILED）；
     *  - no_signal：有明文载荷但所有判据都不中。
     * 四桶之和 == unknown；排障时先看占比，再决定补哪类判据。 */
    uint32_t unk_no_payload;
    uint32_t unk_encrypted;
    uint32_t unk_dpi_timeout;
    uint32_t unk_no_signal;
    /* 识别出应用之后补判策略的次数（载荷识别与关联继承两条路都算）。
     * 带 --app 的规则在首包那一刻永远匹配不上，只能靠这一判生效；这个
     * 计数长期为零就说明补判链断了，表现为「按应用限速/阻断配了没反应」。 */
    uint64_t rejudged;
    /* 流表满时淘汰掉的最旧流数（新流照常建，代价是旧流统计被截断）。 */
    uint64_t flow_evict;
    /* 连淘汰都失败、只能丢弃新流的次数。正常不会涨，涨了就说明池子太小。 */
    uint64_t flow_full;
    /* 因为「本包域名与该流已记录的域名不是同一个」而跳过的名字判据次数。
     * 同一个 5-tuple 里换域名（DNS 源端口复用、HTTP keep-alive 换 Host）时
     * 才会涨；正常情况下为零。 */
    uint64_t domain_mismatch;
    /* TCP 建连包。SYN 涨而 SYN-ACK 不涨，说明请求发出去了没人回（对端不可达、
     * 被中间设备丢掉）；两者都涨而连接数不涨，说明建连被拒。PPS 只有一个
     * 总量，看不出这些区别，所以单独记。 */
    uint64_t syn_pkts, synack_pkts;
    /* 内核抓包环丢包（pcap_stats）。8 MB 环在 2.5G 线上只能吸收 26.8 ms，
     * 报告/执行层/重载一旦把采集线程停久了，这里就会涨——涨多少就是丢了
     * 多少包。离线回放没有内核环，两项恒为 0。 */
    uint64_t pcap_drop;     /* ps_drop：内核缓冲满、来不及取走而被丢掉的包 */
    uint64_t pcap_ifdrop;   /* ps_ifdrop：网卡侧丢弃（驱动或硬件），与上面不同源 */
    /* 两次 pcap_dispatch 之间、采集线程"不在收包"的最长一段时间（微秒）。
     * 重载 / tick / 报告都在那一段里；每取一次计数就清零，所以它表示
     * "上一个报告周期内最长的单次停采"。离线回放没有这个概念，恒为 0。 */
    uint64_t max_gap_us;
};

struct collector;

/* 周期报告回调：report_s > 0 时每 report_s 秒调用一次。
 * 实现在调用方（CLI 的 report），采集层不关心输出格式。 */
typedef void (*collector_report_fn)(void *ud);

struct collector *collector_new(const struct collector_opts *o, struct stats *st,
                                struct rule_set *rf);
void collector_free(struct collector *c);

/* 注册固定节奏的 tick 回调（约 200ms 一次，与 --report 无关）。
 * 给执行层刷新批次用：阻断元素攒在内存里不下发等于没阻断，而 --report
 * 默认是 0，不能拿它当刷新节拍。 */
void collector_set_tick_cb(struct collector *c, void (*fn)(void *ud), void *ud);

/* 注册周期报告回调。须在 collector_run 之前调用。 */
void collector_set_report_cb(struct collector *c, collector_report_fn fn, void *ud);

/* 处理单个报文（供离线/测试直接调用） */
void collector_feed(struct collector *c, const uint8_t *buf, uint32_t caplen,
                    uint32_t wirelen, int64_t ts_ms, int dlt);

/* 运行主循环：在线抓包直到 stop，或读完整 pcap 文件。返回 0 成功 */
int collector_run(struct collector *c);
void collector_stop(struct collector *c);
void collector_counters(struct collector *c, struct collect_counters *out);
/* 清零停采峰值：只能由快照发布方在取走计数之后调 */
void collector_reset_gap(struct collector *c);
/* 新流建立时回调一次。时机是首包——与把策略挂在 FLOWSCAN 槽
 * 一致：此时应用可能还没识别出来，按应用的规则不会命中。 */
typedef void (*collect_flow_cb)(const struct tuple *k, struct flow *f,
                                int client_is_src, void *ud);
void collector_set_flow_cb(struct collector *c, collect_flow_cb fn, void *ud);

/* 流老化（结算）回调：流从表里摘下来、统计已经并入聚合表之后调一次，
 * 之后 f 可能被复用。流量日志用它补一条带完整字节/域名/时延的收尾记录。 */
typedef void (*collect_settle_fn)(struct flow *f, void *ud);
void collector_set_settle_cb(struct collector *c, collect_settle_fn fn, void *ud);

/* 已处理报文的时间跨度（毫秒）。没有报文或只有一个时间点时为 0 */
int64_t collector_span_ms(struct collector *c);

/* 见过的最新报文时间戳（抓包时钟，epoch ms）。离线回放时它是 pcap 里的
 * 相对时间——所有"距现在多久"的判断都必须在这个时钟域里算，用墙钟会
 * 把回放数据全部判成过期。没有报文时返回 0。 */
int64_t collector_last_ts(struct collector *c);
struct flow_table *collector_flow_table(struct collector *c);

/* 当前在线采集走的统计路径："ebpf" 或 "pcap"。只在 collector_run 打开
 * 旁路成功之后返回 "ebpf"，失败回退后仍是 "pcap"。 */
const char *collector_acct_mode(const struct collector *c);

/* 把当前活跃且已旁路计量的流在 acct_map 里的新增字节/包数差值同步进
 * flow 计数与后续结算用的统计。必须在采集线程调用（会做 bpf map 系统
 * 调用并遍历活跃流）。 */
void collector_acct_sync(struct collector *c);

/* 接上日志投递器。传 NULL 就是断开。在 collector_new 之后调用一次 */
void collector_set_logx(struct collector *c, struct logx *l);

/* 注册 SIGHUP 重载回调。进程收到 SIGHUP 后在主循环里调用一次，
 * 不在信号处理器里做——那里不能分配内存 */
void collector_set_reload_cb(struct collector *c, void (*fn)(void *), void *ud);

/* 每轮循环（每次 pcap_dispatch 之前）调一次。给控制面用：取回控制线程
 * 构建好的新配置、发布统计快照。**必须很短**——它就在采集线程里跑，
 * 这里停多久，收包就停多久。 */
void collector_set_loop_cb(struct collector *c, void (*fn)(void *ud), void *ud);

#endif
