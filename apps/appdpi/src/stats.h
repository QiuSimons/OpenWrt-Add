/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_STATS_H
#define APPDFI_STATS_H

#include "appdpi.h"

struct flow;
struct flow_table;

#define RATE_BUCKETS 60   /* 秒级滑动窗口，用于 1s/5s/60s 速率 */

/* 单台设备的累计视图 */
struct dev_stat {
    uint8_t  ipver;
    uint8_t  addr[16];
    uint16_t top_app;        /* 流量最大的应用（结算时更新） */
    uint32_t conns;          /* 当前活跃连接数（快照刷新） */
    uint64_t in_bytes;       /* 服务器 -> 设备 */
    uint64_t out_bytes;      /* 设备 -> 服务器 */
    uint64_t in_pkts, out_pkts;
    /* 按地址族拆开的累计字节（进出合计）。面板的设备详情要分族显示，
     * 只有合计时它只能把 v4 与 v6 加在一起，点某个地址看不到该族的量。
     * 不变式：b4 + b6 == in_bytes + out_bytes。 */
    uint64_t b4, b6;
    /* MAC 记忆：邻居表会过期，地址里嵌的 MAC 也不总有（v4 就查不到）。
     * 记住上一次解析到的值，之后查不到时顶上——否则同一台机器的 v4 行与
     * v6 行会因为某次查询失败而并不到一行去，面板上就多出台"幽灵设备"。
     * 只活在进程内：跨重启不保留，与"设备视图只列本次启动以来的设备"一致。 */
    uint8_t  mac[6];
    uint8_t  has_mac;
    /* 抓包看到的最外层 802.1Q VLAN；未标记时为 0（has_vlan=0），日志省略 */
    uint16_t vlan;
    uint8_t  has_vlan;
    uint64_t app_bytes;      /* 已结算的应用流量合计 */
    uint64_t top_app_bytes;  /* top_app 对应的流量 */
    int64_t  first_seen;
    int64_t  last_seen;
    /* 会话质量（由结算时的 flow 汇总而来，见 flow.c 的 flow_quality_track）。
     * rtt_n / clnt_n 是样本数：没有握手样本的设备这两者为 0，面板据此显示
     * 「-」而不是 0 ms——「没测到」与「0 延迟」是两件事。
     * rtt_sum_us 是服务端段（SYN→SYN+ACK），clnt_sum_us 是客户端段
     * （SYN+ACK→ACK），两段之和等于完整三次握手。 */
    uint64_t rtt_sum_us;
    uint32_t rtt_n;
    uint64_t clnt_sum_us;
    uint32_t clnt_n;
    /* 客户端 SYN 声明的 MSS 样本。按流平均：同一台设备可能同时有
     * 1500 MTU 的以太网与 1280 的隧道连接，取平均比取最后一条稳定。 */
    uint32_t mss_sum;
    uint32_t mss_n;
    uint32_t retrans;        /* 上+下行重传包数（包级启发式） */
    /* 在线状态的迟滞位：1 = 上一次判为在线。
     *
     * 「在线」= 60 秒内有过流量，且（邻居表里有它 或 还有活跃连接）。
     * 只看单次采样会抖：真机上有一台正在用的 PC，两次发包的间隔是 61 秒，
     * 单阈值会让它每分钟在线↔离线切一次。所以分成两道门：进入在线用 60
     * 秒窗口，退出要等连续 180 秒没有流量，中间维持上一次的状态。
     * 状态必须落在设备上（跨 report 保留），放在 g_devrows 里每次重算就
     * 等于没有迟滞。 */
    uint8_t  live_state;
    /* 本次运行期间是否曾经满足过在线条件（1 = 曾经在线过）。
     * 它不会被离线清零：输出层据此把「从未在线过」的残留地址行当幽灵
     * 丢掉，而真正连过、后来离线的设备仍要保留。 */
    uint8_t  ever_live;
    /* 实时速率：按秒分桶 */
    uint64_t rate_in[RATE_BUCKETS];
    uint64_t rate_out[RATE_BUCKETS];
    int64_t  rate_sec;       /* 当前桶对应的秒 */
    int64_t  rate_first_sec; /* 第一次建立速率桶的秒，判 60s 窗口是否铺满 */
    /* 自上次 ip 外发以来，所有有效 1s 窗口的峰值（bps）。只在
     * stats_dev_account 看到该秒的字节时更新；ip 记录发完后由
     * stats_dev_peak_reset() 清零。peak_base_* 是清零发生在同一秒内时
     * 的基线，避免复位后同一桶里的旧字节再次被算成新峰值。 */
    uint64_t in_bps_max, out_bps_max;
    uint64_t peak_in_base, peak_out_base;
    int64_t  peak_base_sec;
    /* 客户端 SYN 的 TTL 多数投票（P2-⑪ 被动 OS 指纹的诊断列）。
     * 只在本地设备的 SYN（0x02 不含 SYN-ACK）上累计：Linux 家族 64、
     * Windows 128、部分嵌入式 255。mode=round(sum/n) 供面板显示，
     * 不参与应用归属（与 pcdn_like 同为诊断证据）。 */
    uint32_t syn_ttl_n;
    uint64_t syn_ttl_sum;
    /* PCDN/转发型节点行为兜底（v1）。只在快照发布前的重算阶段写
     * （stats_pcdn_recount），热路径不碰这几个字段：
     *   pcdn_like   设备级疑似标志。v1 只打标志不改应用归属——行为判据
     *               （多对端 + 上行为主）对 BT/网盘上传/备份这类业务有
     *               误报，落成归属会把整台设备的流量算错；落在独立标志
     *               上误报代价只是"多一条待复核提示"。
     *   pcdn_peers  未识别流（app_id==0）的对端数
     *   pcdn_up     上行占比，万分比（up / (up+down)）
     *   *_bytes     重算期间的按设备累计，只为算占比，输出不读 */
    uint8_t  pcdn_like;
    uint16_t pcdn_peers;
    uint16_t pcdn_up;
    uint64_t pcdn_up_bytes, pcdn_all_bytes;
};

/* 设备 x 对端（服务端 IP）汇总 */
struct peer_stat {
    uint8_t  ipver;
    uint8_t  dev[16];
    uint8_t  peer[16];
    uint16_t app_id;         /* 该对端上流量最大的应用 */
    uint32_t flows;          /* 已结算的流数（累计） */
    uint32_t live;           /* 当前活跃连接数（每次快照按流表重算） */
    uint64_t in_bytes;
    uint64_t out_bytes;
    int64_t  last_seen;
};

/* 设备 x 应用汇总。
 *
 * 单 IP 视图的"应用分布"要历史累计，不能从 flows 现算——流结束时那条记录
 * 就没了。与 peer_stat 同构、同槽数，都是"设备维度的累计表"。
 *
 * 只有 app_id 非 0 才记账，与全局 app_stat 的口径一致；否则同一份流量在
 * 全局表与设备表里的应用分布会对不上。 */
struct dev_app_stat {
    uint8_t  ipver;
    uint8_t  dev[16];
    uint16_t app_id;
    uint32_t flows;          /* 结算过的流数（累计） */
    uint32_t live;           /* 当前活跃连接数（按流表重算） */
    uint64_t bytes;
    uint64_t in_bytes;       /* 下行 */
    uint64_t out_bytes;      /* 上行 */
    uint64_t pkts;
    int64_t  last_seen;
};

/* 设备的实时速率（bps） */
struct dev_rate {
    uint64_t in_1s, out_1s;
    uint64_t in_5s, out_5s;
    uint64_t in_60s, out_60s;
    /* 0 表示窗口还没有观测样本，调用方不应把 0 当成真实速率 */
    uint8_t rate_1s_valid;
    uint8_t rate_60s_valid;
};

struct app_stat {
    uint16_t app_id;
    uint32_t flows;          /* 结算过的流数（累计） */
    uint32_t live;           /* 当前活跃连接数（按流表重算） */
    uint32_t dom_count;      /* 关联的不同域名累计总数（跨流去重） */
    uint64_t bytes;          /* 上下行合计 */
    uint64_t in_bytes;       /* 下行：服务端→客户端（与 peer 同口径） */
    uint64_t out_bytes;      /* 上行：客户端→服务端 */
    uint64_t pkts;
    /* 这个应用最后一次有流结算的时刻。面板上"最近活动"读的就是它 */
    int64_t  last_seen;
};

/* 每个域名留多少个历史对端/设备。域名详情页要回答"谁用过、连过哪"，
 * 而连接表里只有**当前还在追踪**的流——流一结束那两张表就空了，页面上
 * 看着像数据丢了。这里按域名留最近若干个，槽满时覆盖最旧的一条。
 *
 * 10 个是面板上显示得下、也够看出"这个域名被试过哪些机器"的量级。 */
#define DOM_HIST_SLOTS 10

struct dom_hist_ent {
    uint8_t  addr[16];
    uint8_t  ipver;
    uint64_t bytes;     /* 在这条记录留在槽里期间累计的字节数 */
};

struct dom_hist {
    uint8_t n;          /* 已用槽数，<= DOM_HIST_SLOTS */
    uint8_t next;       /* 下一个写入位置，环形 */
    struct dom_hist_ent e[DOM_HIST_SLOTS];
};

struct domain_stat {
    char     domain[96];
    uint16_t app_id;
    uint32_t hits;           /* 结算过的命中数（累计） */
    uint32_t live;           /* 当前活跃连接数（按流表重算） */
    uint32_t url_live;       /* 其中由域名库补判的那些（活跃） */
    uint64_t bytes;
    uint64_t in_bytes;       /* 下行：服务端→客户端 */
    uint64_t out_bytes;      /* 上行：客户端→服务端 */
    /* 域名库（appdpi.urlpack）归属：url_idx 是命中条目下标 + 1（0 = 没命中）。
     * url_bytes/url_hits 只累计「规则库没判出应用、由域名库补判」的那部分，
     * 与 bytes/hits 的全量口径分开——面板按 name 汇总时用的是这两个，
     * 否则同一份流量会既算进应用又算进域名库。 */
    uint32_t url_idx;
    uint64_t url_bytes;
    uint64_t url_in_bytes;
    uint64_t url_out_bytes;
    uint32_t url_hits;
    /* 这个域名最后一次有流结算的时刻。域名表是进程生命周期累计表，不随
     * 流老化回收，所以它记的是"最后一次结算"，不是"现在还有没有流量" */
    int64_t  last_seen;
    /* 启动以来访问过这个域名的本网设备数（去重，按 device+domain 关系表）。
     * 与 facts 的最近关系明细分开：这是总表“设备”列的累计口径。 */
    uint32_t dev_count;
    /* 历史对端与历史客户端。按需分配：绝大多数域名只有一个对端，
     * 4096 个槽位全量常驻要多占 2 MB 以上，128 MB 的机器不值得。 */
    struct dom_hist *peers;
    struct dom_hist *devs;
};

/* 端口累计（启动以来，按服务端口）。设备数来自 port+dev 关系表；
 * live 仍由实时计数 port_live 提供，不混在累计行里。 */
struct port_stat {
    uint32_t flows;
    uint32_t devs;           /* 去重设备数（port+dev） */
    uint64_t bytes;
    uint64_t in_bytes;       /* 下行 */
    uint64_t out_bytes;      /* 上行 */
    uint64_t top_app_bytes;
    uint16_t top_app;
    int64_t  last_seen;
};

/* 连接明细（流结束时写入环形缓冲） */
struct conn_stat {
    uint8_t  ipver, proto;
    uint8_t  dev[16];
    uint8_t  peer[16];
    uint16_t sport, dport;
    uint16_t app_id;
    /* 归属来源（enum ident_src）。域名这一栏只对"名字"来源的归属有意义，
     * 见 ident_is_domain。 */
    uint8_t  ident;
    char     domain[96];
    uint32_t pkts_c2s, pkts_s2c;
    uint64_t bytes_c2s, bytes_s2c;
    int64_t  first_seen, last_seen;
};

struct stats;

struct facts;
struct flow;

/* 「这个地址是不是本网设备」的判据注入点。
 *
 * 默认判据是地址段（pkt_addr_is_private）。但家宽 IPv6 的终端拿的是运营商
 * 分配的全局地址，不是 fc00::/7 也不是 fe80::/10，按地址段判会把所有 IPv6
 * 终端都当成外网对端——流量进不了设备视图。侧是按接口（inif/ifname）
 * 判定内外的，我们没有"每个包来自哪个逻辑口"的信息，退而用本地邻居表
 * （ARP / NDR 邻居）：地址出现在直连邻居表里，它就是本网设备，这个证据比
 * 地址段更硬。成员由调用方注入，stats 层不依赖 hostinfo。 */
typedef int (*stats_local_fn)(void *ud, uint8_t ipver, const void *addr);
void stats_set_local_fn(struct stats *s, stats_local_fn fn, void *ud);

/* 用注入的判据（未注入时退回地址段）判断是否本网设备 */
int stats_is_local(struct stats *s, uint8_t ipver, const void *addr);

/* 挂上域名库。必须在采集开始前调用；传 NULL 表示不用域名库。
 * stats 不持有它的生命周期，由 main 负责 load/free。 */
struct urlpack;
void stats_set_urlpack(struct stats *s, struct urlpack *u);

struct stats *stats_new(uint32_t max_devices);
void stats_free(struct stats *s);

/* 快照克隆：把 live 的活跃内容拷进一份同 dev_cap 的副本，供另一个线程读
 * （docs/architecture.md）。
 *
 * 每个 report 节拍的标准用法是两句，顺序不能反：
 *   stats_clear_live(snap);          // 清掉上一轮拷进去的活跃槽
 *   stats_clone_live(snap, live);    // 再拷这一轮的
 *
 * dst 必须被视为"已被 clear 清空"：clone 只写活跃槽，不负责清理别处的旧
 * 内容。domain_stat 里的 dom_hist 是堆指针，clone 做深拷贝（dst 侧已有缓冲
 * 就复用），stats_clear_live 负责释放 dst 侧那些指针；不带 clear 反复 clone
 * 也不会泄漏，但会留下上一轮不活跃槽里的内容。
 *
 * clone 返回 0 成功；-1 表示 dst/src 为空、两边 dev_cap 不等（开放寻址的
 * 探测链会对不上），或域名历史深拷贝分配失败（此时 dst 已拷入的行仍然有效，
 * 缺的只是那几行历史）。 */
/* 设备表容量。克隆要求双方相同，而结构体对 main.c 是不透明的，
 * 所以给一个取值接口，避免为了一行 dev_cap 把结构体摊开 */
uint32_t stats_dev_cap(const struct stats *s);

int  stats_clone_live(struct stats *dst, const struct stats *src);
void stats_clear_live(struct stats *dst);

/* 设备表满了以后被丢弃的设备数。这个数不为 0 时，设备视图与总量对不上，
 * 使用者需要知道是容量而不是采集出了问题。 */
uint64_t stats_dev_overflow(const struct stats *s);
uint64_t stats_dev_app_overflow(const struct stats *s);
uint64_t stats_dev_app_evict(const struct stats *s);

/* 包级记账（设备维度）。dir: 0=设备发出 1=发往设备 */
/* 客户端 SYN 的 TTL 记账（多数投票输入）。本地设备才有条目。 */
void stats_dev_syn_ttl(struct stats *s, uint8_t ipver, const void *addr,
                       uint8_t ttl, int64_t now);

void stats_dev_account(struct stats *s, uint8_t ipver, const void *addr,
                       int dir, uint32_t bytes, int64_t now);
/* 记录设备最后一次看到的 VLAN。未标记的包不要调用（不能把 0 写进去）。 */
void stats_dev_note_vlan(struct stats *s, uint8_t ipver, const void *addr,
                         uint16_t vlan);
/* 结算一条流时把会话质量并到设备行。任一项为 0 表示这条流没有该项样本，
 * 只有全部为 0 才整行跳过（不动 last_seen）。 */
void stats_dev_quality(struct stats *s, uint8_t ipver, const void *addr,
                       uint32_t rtt_us, uint32_t clnt_us, uint16_t mss,
                       uint32_t retrans, int64_t now);

/* 流结束结算（应用/域名维度 + 设备的 top_app） */
void stats_flow_settle(struct stats *s, const struct flow *f);

/* ---- 实时连接数（每次快照按流表重算） ----
 *
 * 设备维度沿用 conns 的增量维护；应用/对端/设备×应用/域名用 live 字段，
 * 端口用一个计数数组，跨维度的组合（app×domain、app×peer、dev×domain、
 * domain×peer）用一张 key→count 的哈希表。全部只在快照发布前重算一遍，
 * 因此不会随流老化/替换漂移，也不需要每个生命周期点补一次减一。
 *
 * 组合键的哈希由调用方（main.c）用同一套配方生成，统计层只存 64 位键；
 * 同一维度内 64 位冲突概率可忽略。 */
void stats_live_reset(struct stats *s);
/* 记一条活跃流：app 非 0、domain 非空时才计入对应维度。dport 是服务端口。 */
void stats_live_note(struct stats *s, uint8_t ipver, const void *dev,
                     const void *peer, uint16_t app, const char *domain,
                     uint16_t dport, int64_t now);
/* 组合维度：count 加 delta（重算路径只加不减）。 */
void stats_live_key_add(struct stats *s, uint64_t key, int delta);
uint32_t stats_live_key_get(const struct stats *s, uint64_t key);
uint32_t stats_live_port(const struct stats *s, uint16_t port);
uint32_t stats_live_app(const struct stats *s, uint16_t app);
uint32_t stats_live_domain(const struct stats *s, const char *domain);
uint32_t stats_live_peer(const struct stats *s, uint8_t ipver, const void *dev,
                         const void *peer);
uint32_t stats_live_dev_app(const struct stats *s, uint8_t ipver,
                            const void *dev, uint16_t app);

/* 实时连接明细：当前活跃流里按字节最大的前 N 条，供面板的「连接」页签、
 * 设备详情的连接明细、端口/对端弹窗里的 Flows 小表使用。内部复用
 * conn_stat 结构（字段与已结算连接的明细一致，读端不用分两种格式）。 */
#define STATS_LIVE_FLOW_CAP 512

/* 实时计数的组合维度（键只存哈希，生成与查询用同一套配方） */
enum stats_live_dim {
    STATS_LIVE_DIM_APP_DOMAIN = 1,
    STATS_LIVE_DIM_APP_PEER,
    STATS_LIVE_DIM_DEV_DOMAIN,
    STATS_LIVE_DIM_DOMAIN_PEER,
};
uint64_t stats_live_key(uint8_t dim, uint16_t app, uint8_t ipver,
                        const void *addr, const char *dom);
void stats_live_key_remove(struct stats *s, uint64_t key);

/* 增量口径：流创建/识别时 sync，销毁时 release。bits 记在 struct flow
 * 的 live_dims 里，重复 sync/release 是幂等的；这样报告期不必再遍历
 * 整个流表重算——流表越大，遍历的代价越不可接受。 */
#define STATS_LIVE_APP      0x0001u
#define STATS_LIVE_DOM      0x0002u
#define STATS_LIVE_PORT     0x0004u
#define STATS_LIVE_PEER     0x0008u
#define STATS_LIVE_APP_PEER 0x0010u
#define STATS_LIVE_APP_DOM  0x0020u
#define STATS_LIVE_DEV_DOM  0x0040u
#define STATS_LIVE_DOM_PEER 0x0080u
#define STATS_LIVE_URL      0x0100u
void stats_live_flow_sync(struct stats *s, struct flow *f);
void stats_live_flow_release(struct stats *s, struct flow *f);

void stats_live_flow_reset(struct stats *s);
void stats_live_flow_note(struct stats *s, const struct flow *f);
/* 先问一句"这条值得进来吗"：只有比堆顶大才构造 conn_stat / 做堆调整，
 * 否则大流表上每条流都 memset 一遍太贵。 */
int stats_live_flow_accepts(const struct stats *s, uint64_t bytes);
uint32_t stats_live_flow_count(const struct stats *s);
const struct conn_stat *stats_live_flow_at(const struct stats *s, uint32_t i);

/* 刷新设备的活跃连接数 */
void stats_set_conns(struct stats *s, uint8_t ipver, const void *addr,
                     uint32_t conns);

/* 按流表重算每台设备的活跃连接数（conns 先清零）。
 * 全量重算，只在需要纠正漂移时用；热路径用 stats_conn_delta。 */
void stats_conns_recount(struct stats *s, struct flow_table *t);

/* 增量维护活跃连接数：流创建时 +1，销毁时 -1。
 * 比每秒全量重算省 O(池大小 x 扫描次数)。 */
void stats_conn_delta(struct stats *s, uint8_t ipver, const void *addr, int delta);

/* 设备 x 对端记账（流结算时调用） */
void stats_peer_settle(struct stats *s, const struct flow *f);

/* PCDN/转发型节点行为兜底（v1）：扫 peer 表给每台设备重算 pcdn_like。
 * 与实时连接数同口径——只在快照发布前的重算阶段调用一次，热路径零改动。
 * 阈值由环境变量 APPDFI_PCDN_MIN_PEERS / APPDFI_PCDN_RATIO 控制。 */
void stats_pcdn_recount(struct stats *s);
uint32_t stats_pcdn_pool_count(const struct stats *s);

/* 读取设备实时速率（bps）。设备不存在返回 0 */
/* 读"当前这一秒"的速率（bps）。调用方已有 dev_stat 指针时用它，
 * 省掉按地址反查一次表、每设备一次 time()、以及 60 个桶的折算 */
/* 按地址查一行设备（只读）。查不到返回 NULL。 */
const struct dev_stat *stats_dev_find(const struct stats *s, uint8_t ipver,
                                      const void *addr);

/* MAC 记忆。note 在解析成功时写，mac_of 在查不到时读；返回 0 表示命中。 */
void stats_dev_note_mac(struct stats *s, uint8_t ipver, const void *addr,
                        const uint8_t mac[6]);
int stats_dev_mac_of(const struct stats *s, uint8_t ipver, const void *addr,
                     uint8_t mac[6]);

void stats_dev_rate_1s(const struct dev_stat *d, int64_t now_s,
                       uint64_t *in_bps, uint64_t *out_bps);

int stats_dev_rate_get(struct stats *s, uint8_t ipver, const void *addr,
                       struct dev_rate *out);

/* 清空该设备自上次 ip 外发以来累计的 1s 峰值。ip 记录成功入队后调用。 */
void stats_dev_peak_reset(struct stats *s, uint8_t ipver, const void *addr);

/* 连接明细 */
void stats_conn_record(struct stats *s, const struct flow *f);
uint32_t stats_conn_count(struct stats *s);
typedef void (*conn_iter_fn)(const struct conn_stat *c, void *arg);
void stats_foreach_conn(struct stats *s, conn_iter_fn fn, void *arg);

/* 对端表 */
uint32_t stats_peer_count(struct stats *s);
typedef void (*peer_iter_fn)(const struct peer_stat *p, void *arg);
void stats_foreach_peer(struct stats *s, peer_iter_fn fn, void *arg);

/* 端口累计表 */
uint32_t stats_port_count(void);
const struct port_stat *stats_port_get(const struct stats *s, uint16_t port);

/* 设备 x 应用累计表 */
uint32_t stats_dev_app_count(struct stats *s);
typedef void (*dev_app_iter_fn)(const struct dev_app_stat *a, void *arg);
void stats_foreach_dev_app(struct stats *s, dev_app_iter_fn fn, void *arg);
void stats_dev_app_settle(struct stats *s, const struct flow *f);

uint32_t stats_device_count(struct stats *s);

/* 在线判定：hit = 这一次采样满足进线条件（60 秒内有流量且（邻居表存在
 * 或还有活跃连接））；expired = 已经超过退线宽限（连续 180 秒没流量）。
 * 两者之间维持上一次的状态，返回 0/1。 */
int stats_dev_live(struct stats *s, uint8_t ipver, const void *addr,
                   int hit, int expired);
uint32_t stats_app_count(struct stats *s);
uint32_t stats_domain_count(struct stats *s);

/* 遍历（供导出/排序） */
typedef void (*dev_iter_fn)(const struct dev_stat *d, void *arg);
typedef void (*app_iter_fn)(const struct app_stat *a, void *arg);
typedef void (*domain_iter_fn)(const struct domain_stat *d, void *arg);
void stats_foreach_dev(struct stats *s, dev_iter_fn fn, void *arg);
void stats_foreach_app(struct stats *s, app_iter_fn fn, void *arg);
void stats_foreach_domain(struct stats *s, domain_iter_fn fn, void *arg);

/* 打印（json=1 输出 JSON，0 输出对齐表格） */
void stats_dump_devices(struct stats *s, FILE *out, int json);
void stats_dump_apps(struct stats *s, FILE *out, int json, const char *appdir);
void stats_dump_domains(struct stats *s, FILE *out, int json);

/* ---- 事实集（最近流量关系） ----
 *
 * 与 conn_stat 环不同：事实集包含活跃流和已结算流，按 flow_id 去重，容量
 * 由 facts 模块管理。累计字段仍由 app/domain/peer/dev_app 表给出，不能用
 * 事实集反算。 */
void stats_fact_begin(struct stats *s);
int  stats_fact_note_active(struct stats *s, const struct flow *f);
void stats_fact_end(struct stats *s);
int  stats_fact_settle(struct stats *s, const struct flow *f);
const struct facts *stats_facts(const struct stats *s);

/* IP -> 可读字符串；buf 至少 46 字节 */
const char *stats_addr_str(uint8_t ipver, const void *addr, char *buf, size_t len);

#endif
