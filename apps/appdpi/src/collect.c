/* SPDX-License-Identifier: GPL-2.0-only */
#include "collect.h"
#include "ipmap.h"

#include <arpa/inet.h>
#include "bpf_acct.h"
#include "classify.h"
#include "matcher.h"
#include "flow.h"
#include "geoip.h"
#include "pkt.h"
#include "rules.h"
#include "stats.h"
#include "oui.h"

#ifndef APPDFI_NO_PCAP
#include <pcap.h>
#endif
#include <stdarg.h>
#include <stdio.h>
#include <signal.h>
/* alarm() 在这里，不能靠别的头间接带进来：gcc 14 + musl 下那样会变成隐式声明 */
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <sys/eventfd.h>

#define DNS_PENDING_SLOTS 512
#define DNS_TIMEOUT_MS 3000
/* 已应答/已超时的 query 保留窗口。DNS 重传常见于 5 秒内；3 秒太短，
 * 重传会被当成新查询重复计数。 */
#define DNS_DEDUP_MS 30000

/* DNS 查询/应答配对。只存定位需要的字段，qname 用哈希比较；同一个
 * transaction ID 在同一 client/server 上重复出现时按重传处理，不重复发
 * query 事件；已应答/超时的条目保留 30 秒。超时由采集循环按包时间戳推进，
 * 最后在回放结束时兜底 flush。 */
struct dns_pending {
    uint8_t  used;
    uint8_t  answered;   /* 已发过 response，保留到 query+3s 用于抑制重复应答 */
    uint8_t  timed_out;  /* 已发过 timeout，保留到 query+6s 用于抑制迟到应答 */
    uint8_t  ipver;
    uint8_t  cli[16];
    uint8_t  srv[16];
    uint8_t  mac[6];
    uint8_t  has_mac;
    uint16_t id;
    uint16_t qtype;
    uint16_t query_size;
    uint64_t qhash;
    int64_t  query_pkt_ms;
    char     qname[96];
};

struct collector {
    struct collector_opts o;
    struct stats *st;
    struct rule_set *rf;
    struct flow_table *flows;

#ifndef APPDFI_NO_PCAP
    pcap_t *pcap;
    pcap_dumper_t *dump;
#endif
    int dlt;
    /* TCX 只读统计旁路。NULL = 未启用或打开失败（走 libpcap）。 */
    struct bpf_acct *bpf_acct;
    /* eBPF ringbuf 的 ts_ns 是单调时钟，转抓包时钟（epoch ms）用的偏移；
     * 打开旁路时算一次，和 pcap 路径的 ts_ms 口径保持一致。 */
    int64_t acct_ts_off_ms;
    volatile sig_atomic_t stop;
    int64_t last_sweep;
    int64_t last_report;   /* 上次周期报告的单调时钟时刻 */
    int64_t last_tick;     /* 上次 tick 的单调时钟时刻 */
    collector_report_fn report_fn;
    void (*tick_fn)(void *ud);
    void *tick_ud;
    void *report_ud;
    collect_flow_cb flow_fn;
    void *flow_ud;
    int64_t last_ts;       /* 见过的最新报文时间戳（抓包时钟，epoch ms） */
    int64_t first_ts;      /* 见过的最早报文时间戳，用于算回放跨度 */
    /* 日志投递器。放在这里而不是全局：结算回调拿得到 c，不需要再引入一个
     * 跨模块可写的全局变量 */
    struct logx *logx;
    /* SIGHUP 重载回调。策略、通道改了要重新读，但重启进程会清零统计与流表，
     * 改一条规则就付这个代价不合理 */
    void (*reload_fn)(void *);
    void *reload_ud;
    /* 每轮循环（dispatch 之前）调一次。控制面用它取回新配置、发布快照 */
    void (*loop_fn)(void *ud);
    void *loop_ud;
    /* 流老化回调：流量日志用它补收尾记录 */
    collect_settle_fn settle_fn;
    void *settle_ud;
    struct collect_counters cnt;

    /* DNS 查询等待应答的槽位；只有 -log-dns 打开时才会用到 */
    struct dns_pending dns_pend[DNS_PENDING_SLOTS];
    int64_t last_dns_sweep;
};

void collector_set_loop_cb(struct collector *c, void (*fn)(void *ud), void *ud)
{
    if (!c)
        return;
    c->loop_fn = fn;
    c->loop_ud = ud;
}

void collector_set_settle_cb(struct collector *c, collect_settle_fn fn, void *ud)
{
    if (!c)
        return;
    c->settle_fn = fn;
    c->settle_ud = ud;
}

void collector_set_reload_cb(struct collector *c, void (*fn)(void *), void *ud)
{
    if (c) {
        c->reload_fn = fn;
        c->reload_ud = ud;
    }
}

void collector_set_logx(struct collector *c, struct logx *l)
{
    if (c)
        c->logx = l;
}

static void acct_sync_flow(struct collector *c, struct flow *f, int remove_after);

/* 池满淘汰/显式删除不会走 settle_cb：把这条流还没结算的实时计数撤掉。
 * 正常老化会先结算，live_dims 已经是 0，这里什么也不做。 */
static void live_evict_cb(struct flow *f, void *ud)
{
    struct collector *c = ud;

    if (!f || !c)
        return;
    /* 被淘汰的流不会走 settle_cb，旁路登记过的 5-tuple 必须在这里删掉，
     * 否则 acct_map 会随淘汰逐条泄漏，最后登记全部 EEXIST 失败。 */
    acct_sync_flow(c, f, 1);
    if (!f->live_dims)
        return;
    stats_live_flow_release(c->st, f);
    const void *cli = f->client_is_src ? (const void *)f->key.src.v4
                                       : (const void *)f->key.dst.v4;
    if (cli && stats_is_local(c->st, f->key.ipver, cli))
        stats_conn_delta(c->st, f->key.ipver, cli, -1);
}

struct collector *collector_new(const struct collector_opts *o, struct stats *st,
                                struct rule_set *rf)
{
    struct collector *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    c->o = *o;
    if (c->o.snaplen <= 0)
        c->o.snaplen = 1600;
    /* flow_idle_ms 保持 0 表示"未指定"，下面按协议各取 默认 TTL。
     * 不能在这里填一个统一值，否则 tcp_idle_ms 的 1200s 永远用不上。 */
    if (c->o.flow_idle_ms < 0)
        c->o.flow_idle_ms = 0;
    if (c->o.sweep_ms <= 0)
        c->o.sweep_ms = 1000;
    if (c->o.tcp_idle_ms <= 0)
        c->o.tcp_idle_ms = c->o.flow_idle_ms > 0 ? c->o.flow_idle_ms : 1200000;
    if (c->o.udp_idle_ms <= 0)
        c->o.udp_idle_ms = c->o.flow_idle_ms > 0 ? c->o.flow_idle_ms : 200000;
    /*  flow 段给 TCP 分了三级 TTL，对应连接的不同阶段：
     *   syn_waitime=8    只发了 SYN，等不到握手
     *   tcpsetup_ttl=60  握手完成但还没有数据
     *   tcpflow_ttl=1200 有数据（上面 tcp_idle_ms 已是这个值）
     * 另有 fin_waitime=10，见过 FIN/RST 之后按它老化。
     * 显式给 --idle 时同步压到不超过它，保持"--idle 统一覆盖"的语义。 */
    int64_t cap = c->o.flow_idle_ms > 0 ? c->o.flow_idle_ms : INT64_MAX;
    if (c->o.tcp_syn_ms <= 0)
        c->o.tcp_syn_ms = cap < 8000 ? cap : 8000;
    if (c->o.tcp_setup_ms <= 0)
        c->o.tcp_setup_ms = cap < 60000 ? cap : 60000;
    if (c->o.tcp_fin_ms <= 0)
        c->o.tcp_fin_ms = cap < 10000 ? cap : 10000;
    /* ICMP 的 icmpflow_ttl 默认只有 3 秒。不单独给的话 ping 这类流会跟着
     * tcp_idle_ms 在表里待满 20 分钟，一次 ping 扫描就能把流表灌满。 */
    if (c->o.icmp_idle_ms <= 0)
        c->o.icmp_idle_ms = cap < 3000 ? cap : 3000;
    if (c->o.max_flows <= 0)
        c->o.max_flows = (int)flow_auto_max();
    c->st = st;
    c->rf = rf;
    /* 共识表是 matcher 里的进程级定长表；每个新采集器从空表开始，避免
     * 同进程内的回放/测试之间互相影响。 */
    matcher_reset_medium_consensus();
    c->flows = flow_table_new((uint32_t)c->o.max_flows);
    if (c->flows)
        flow_set_evict_cb(c->flows, live_evict_cb, c);
    if (!c->flows) {
        free(c);
        return NULL;
    }
    /* 启用老化时间轮：ttl 必须在建表时给定，之后老化只推进游标。
     * 失败（内存不足 / ttl 过大）不致命，老化会退化为全池扫描慢路径。 */
    if (flow_wheel_config(c->flows, c->o.tcp_idle_ms, c->o.udp_idle_ms,
                          c->o.tcp_setup_ms, c->o.tcp_syn_ms,
                          c->o.tcp_fin_ms, c->o.icmp_idle_ms) != 0)
        LOGW("老化时间轮启用失败，退化为全池扫描"
             "（tcp=%lld udp=%lld setup=%lld syn=%lld fin=%lld ms）",
             (long long)c->o.tcp_idle_ms, (long long)c->o.udp_idle_ms,
             (long long)c->o.tcp_setup_ms, (long long)c->o.tcp_syn_ms,
             (long long)c->o.tcp_fin_ms);
    c->last_sweep = 0;
    c->last_ts = 0;
    c->first_ts = 0;
    ipmap_init();
    return c;
}

void collector_free(struct collector *c)
{
    if (!c)
        return;
#ifndef APPDFI_NO_PCAP
    if (c->dump)
        pcap_dump_close(c->dump);
    if (c->pcap)
        pcap_close(c->pcap);
#endif
    bpf_acct_close(c->bpf_acct);
    c->bpf_acct = NULL;
    flow_table_free(c->flows);
    free(c);
}

/* 从规范化后的 flow 五元组构造两个方向的 acct_map 键。
 * appdpi_acct_key 的端口是网络字节序，而 struct tuple 存主机序；地址槽
 * 必须整段清零后再拷（IPv4 只占前 4 字节，后 12 字节恒 0）。c2s 恒为
 * 客户端→服务端，与 struct flow 的 bytes_c2s/pkts_c2s 口径一致；规范化
 * 可能把客户端放在 key.dst，所以方向要按 client_is_src 调整。 */
static void make_acct_keys(const struct flow *f, struct appdpi_acct_key *k_c2s,
                           struct appdpi_acct_key *k_s2c)
{
    struct appdpi_acct_key a, b;
    size_t alen = f->key.ipver == 4 ? 4 : 16;

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    a.ipver = b.ipver = f->key.ipver;
    a.proto = b.proto = f->key.proto;
    a.sport = htons(f->key.sport);
    a.dport = htons(f->key.dport);
    b.sport = htons(f->key.dport);
    b.dport = htons(f->key.sport);
    memcpy(a.src, f->key.src.v4, alen);
    memcpy(a.dst, f->key.dst.v4, alen);
    memcpy(b.src, f->key.dst.v4, alen);
    memcpy(b.dst, f->key.src.v4, alen);
    if (f->client_is_src) {
        *k_c2s = a;
        *k_s2c = b;
    } else {
        *k_c2s = b;
        *k_s2c = a;
    }
}

/* 把一条已旁路流的 acct_map 增量并进 flow。remove_after 用于流结束：
 * 结算前最后取一次并删掉正反向表项，避免 map 泄漏。 */
static void acct_sync_flow(struct collector *c, struct flow *f, int remove_after)
{
    if (!c || !c->bpf_acct || !f || !f->acct_offloaded)
        return;

    struct appdpi_acct_key k_c2s, k_s2c;
    struct appdpi_acct_val val;

    make_acct_keys(f, &k_c2s, &k_s2c);
    if (bpf_acct_lookup(c->bpf_acct, &k_c2s, &val) == 0) {
        uint64_t db = val.bytes >= f->acct_c2s_bytes
                          ? val.bytes - f->acct_c2s_bytes : 0;
        uint64_t dp = val.pkts >= f->acct_c2s_pkts
                          ? val.pkts - f->acct_c2s_pkts : 0;

        f->acct_c2s_bytes = val.bytes;
        f->acct_c2s_pkts = val.pkts;
        f->bytes_c2s += db;
        f->pkts_c2s += dp;
    }
    if (bpf_acct_lookup(c->bpf_acct, &k_s2c, &val) == 0) {
        uint64_t db = val.bytes >= f->acct_s2c_bytes
                          ? val.bytes - f->acct_s2c_bytes : 0;
        uint64_t dp = val.pkts >= f->acct_s2c_pkts
                          ? val.pkts - f->acct_s2c_pkts : 0;

        f->acct_s2c_bytes = val.bytes;
        f->acct_s2c_pkts = val.pkts;
        f->bytes_s2c += db;
        f->pkts_s2c += dp;
    }
    if (remove_after) {
        bpf_acct_delete(c->bpf_acct, &k_c2s);
        bpf_acct_delete(c->bpf_acct, &k_s2c);
        f->acct_offloaded = 0;
    }
}

void collector_acct_sync(struct collector *c)
{
    if (!c || !c->bpf_acct || !c->flows)
        return;
    for (uint32_t i = 0; i < c->flows->pool_hi; i++) {
        struct flow *f = &c->flows->pool[i];

        /* hash==0 是 free 槽（含还没碰过的零页），不能拿它拼键去查 map */
        if (f->hash && f->acct_offloaded)
            acct_sync_flow(c, f, 0);
    }
}

const char *collector_acct_mode(const struct collector *c)
{
    return (c && c->bpf_acct) ? "ebpf" : "pcap";
}

/* 分类完成后尝试把流放进 TCX 统计旁路：只在已识别应用、TCP/UDP 且本流
 * 已经有足够包量之后做，避免给短命流白跑两个 map 注册。注册失败就继续
 * 走用户态逐包计数，不影响识别与统计的正确性。 */
static void acct_maybe_offload(struct collector *c, struct flow *f)
{
    if (!c || !c->bpf_acct || !f || f->acct_offloaded)
        return;
    if (f->app_id == 0)
        return;
    if (f->key.proto != 6 && f->key.proto != 17)
        return;
    if (f->pkts_c2s + f->pkts_s2c < 6)
        return;

    struct appdpi_acct_key k_c2s, k_s2c;

    make_acct_keys(f, &k_c2s, &k_s2c);
    /* 自连（同地址同端口）两个方向是同一个键，旁路无法区分方向增量，
     * 这类流保持逐包计数。 */
    if (memcmp(&k_c2s, &k_s2c, sizeof(k_c2s)) == 0)
        return;
    if (bpf_acct_register(c->bpf_acct, &k_c2s) != 0)
        return;
    if (bpf_acct_register(c->bpf_acct, &k_s2c) != 0) {
        bpf_acct_delete(c->bpf_acct, &k_c2s);
        return;
    }
    f->acct_offloaded = 1;
}

int64_t collector_span_ms(struct collector *c)
{
    if (!c || c->last_ts <= c->first_ts)
        return 0;
    return c->last_ts - c->first_ts;
}

struct flow_table *collector_flow_table(struct collector *c) { return c->flows; }

/* 清零停采峰值。必须由"快照发布方"在取走计数之后调用，不能塞进
 * collector_counters：这个函数还被 series_sample 等只读采样路径调用，
 * 顺手清零会把峰值在报告写出去之前抹掉——带 --persist 时 meta.max_gap_us
 * 恒为 0 就是这么来的（series_sample 先取一次，发布时又取一次，读到 0）。 */
void collector_reset_gap(struct collector *c)
{
    if (c)
        c->cnt.max_gap_us = 0;
}

int64_t collector_last_ts(struct collector *c)
{
    return c ? c->last_ts : 0;
}

void collector_counters(struct collector *c, struct collect_counters *out)
{
    *out = c->cnt;
    /* 流表相关计数在表里累加，报告时取一次快照 */
    out->flow_evict = c->flows ? c->flows->n_evict : 0;
    out->flow_full = c->flows ? c->flows->alloc_fail : 0;
#ifndef APPDFI_NO_PCAP
    /* 环丢包是判断「采集线程有没有被自家活儿停太久」的唯一外部证据：
     * 引擎自己不看这个数的话，2.5G 下丢包既不出现在统计里，也不出现在
     * 任何一行日志里，只能靠用户感觉「好像少了」。pcap_stats 在两个
     * dispatch 之间调一次，代价是两次取值，不进每包路径。 */
    if (c->pcap) {
        struct pcap_stat ps;
        memset(&ps, 0, sizeof(ps));
        if (pcap_stats(c->pcap, &ps) == 0) {
            out->pcap_drop = ps.ps_drop;
            out->pcap_ifdrop = ps.ps_ifdrop;
        }
    }
#endif
}

/* 结算回调：老化前把流统计并入聚合表 */
/* 调试开关在每流热路径上，getenv 要扫 environ，累计起来是实打实的开销。
 * 首次读取后缓存：这些变量只在启动前设置，运行期改环境变量本就不生效。 */
static int dbg_settle = -1;
static int dbg_dpi = -1;

static inline int debug_on(int *cached, const char *name)
{
    if (*cached < 0)
        *cached = getenv(name) != NULL;
    return *cached;
}

/* 追加一段格式化 JSON。off<0 或放不下返回 -1；返回新的偏移。
 * 事件型日志字段越来越多，继续用一条超长 snprintf 拼可选键会让
 * "忘了逗号/空值也发"这类错误很难看出来。 */
static int json_appendf(char *buf, size_t cap, int off, const char *fmt, ...)
{
    if (off < 0 || (size_t)off >= cap)
        return -1;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + off, cap - (size_t)off, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)off + (size_t)n >= cap)
        return -1;
    return off + n;
}

/* 把地理字段追加到已序列化的 JSON 对象尾部；没有值就不写字段。
 * 返回新的偏移，空间不足返回 -1。 */
static int geo_append(char *buf, size_t cap, int off,
                      const struct geoip_fields *geo)
{
    if (!geo || off < 0)
        return off;
    off = logx_json_add_str(buf, cap, off, "country", geo->country);
    if (off < 0)
        return -1;
    off = logx_json_add_str(buf, cap, off, "province", geo->province);
    if (off < 0)
        return -1;
    off = logx_json_add_str(buf, cap, off, "city", geo->city);
    if (off < 0)
        return -1;
    off = logx_json_add_str(buf, cap, off, "district", geo->district);
    if (off < 0)
        return -1;
    off = logx_json_add_str(buf, cap, off, "isp", geo->isp);
    return off;
}

/* DNS 记录变长后不能再用定长 buf[LOGX_SLOT]：多 A/AAAA 叠加逐 IP 地理
 * 很容易超过 4096。这里用可增长 JSON 缓冲拼运行载荷，常规记录落在栈上，
 * 只有真正变长才 malloc；交给 logx_emit 后由它决定入环还是直接落盘。 */
struct jbuf {
    char *p;
    size_t len;
    size_t cap;
    char stack[1024];
};

static void jbuf_init(struct jbuf *b)
{
    b->p = b->stack;
    b->len = 0;
    b->cap = sizeof(b->stack);
    b->stack[0] = '\0';
}

static void jbuf_free(struct jbuf *b)
{
    if (b && b->p != b->stack)
        free(b->p);
}

static int jbuf_reserve(struct jbuf *b, size_t extra)
{
    if (!b || !b->p || extra > (size_t)-1 - b->len - 1)
        return -1;
    size_t need = b->len + extra + 1;
    if (need <= b->cap)
        return 0;
    size_t cap = b->cap;
    while (cap < need) {
        if (cap > (size_t)-1 / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    char *np;
    if (b->p == b->stack) {
        np = malloc(cap);
        if (!np)
            return -1;
        memcpy(np, b->p, b->len + 1);
    } else {
        np = realloc(b->p, cap);
        if (!np)
            return -1;
    }
    b->p = np;
    b->cap = cap;
    return 0;
}

static int jbuf_addn(struct jbuf *b, const char *s, size_t n)
{
    if (jbuf_reserve(b, n) != 0)
        return -1;
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
    return 0;
}

static int jbuf_addc(struct jbuf *b, char c)
{
    return jbuf_addn(b, &c, 1);
}

static int jbuf_adds(struct jbuf *b, const char *s)
{
    return jbuf_addn(b, s, strlen(s));
}

static int jbuf_addf(struct jbuf *b, const char *fmt, ...)
{
    va_list ap, aq;
    int need;

    va_start(ap, fmt);
    va_copy(aq, ap);
    need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0 || jbuf_reserve(b, (size_t)need) != 0) {
        va_end(aq);
        return -1;
    }
    int wrote = vsnprintf(b->p + b->len, b->cap - b->len, fmt, aq);
    va_end(aq);
    if (wrote != need)
        return -1;
    b->len += (size_t)need;
    return 0;
}

/* 与 logx_json_add_str 同一套转义；值缺失/为空时不写键。 */
static int jbuf_json_str(struct jbuf *b, const char *key, const char *val)
{
    if (!val || !val[0])
        return 0;
    if (jbuf_addf(b, ",\"%s\":\"", key) < 0)
        return -1;
    for (const unsigned char *p = (const unsigned char *)val; *p; p++) {
        if (*p == '"' || *p == '\\') {
            char esc[2] = { '\\', (char)*p };
            if (jbuf_addn(b, esc, sizeof esc) < 0)
                return -1;
        } else if (*p < 0x20) {
            if (jbuf_addf(b, "\\u%04x", *p) < 0)
                return -1;
        } else if (jbuf_addc(b, (char)*p) < 0) {
            return -1;
        }
    }
    return jbuf_addc(b, '"');
}

/* 顶层地理语义不变：DNS 服务器 / 对端地址的五个位置字段。 */
static int jbuf_add_geo(struct jbuf *b, const struct geoip_fields *geo)
{
    if (!geo)
        return 0;
    if (jbuf_json_str(b, "country", geo->country) < 0 ||
        jbuf_json_str(b, "province", geo->province) < 0 ||
        jbuf_json_str(b, "city", geo->city) < 0 ||
        jbuf_json_str(b, "district", geo->district) < 0 ||
        jbuf_json_str(b, "isp", geo->isp) < 0)
        return -1;
    return 0;
}

/* 应答 IP 的地理值不能是数据源占位符；空串、"0"、"-" 都按没查到处理。 */
static int dns_geo_text_usable(const char *s)
{
    return s && s[0] && strcmp(s, "0") != 0 && strcmp(s, "-") != 0;
}

/* 私网、共享/CGNAT、文档/基准/组播等保留段都不写地理。这里不改变
 * pkt_addr_is_private 的全局定义（面板/方向判断仍用原口径），只为本字段
 * 按地址本身做更完整的特殊用途地址过滤，不依赖数据源给不给“Reserved”标签。 */
static int dns_answer_addr_special(int ipver, const uint8_t *a)
{
    if (pkt_addr_is_private((uint8_t)ipver, a))
        return 1;
    if (ipver == 4) {
        if (a[0] == 0)
            return 1;
        if (a[0] == 100 && (a[1] & 0xc0) == 64)
            return 1;
        if (a[0] == 192 && a[1] == 0 && (a[2] == 0 || a[2] == 2))
            return 1;
        if (a[0] == 198 &&
            ((a[1] & 0xfe) == 18 || (a[1] == 51 && a[2] == 100)))
            return 1;
        if (a[0] == 203 && a[1] == 0 && a[2] == 113)
            return 1;
        if (a[0] >= 224)
            return 1;
        return 0;
    }
    if (ipver == 6) {
        static const uint8_t zero[16] = { 0 };
        if (memcmp(a, zero, sizeof(zero)) == 0)
            return 1;
        int last_only = 1;
        for (int i = 0; i < 15; i++) {
            if (a[i]) {
                last_only = 0;
                break;
            }
        }
        if (last_only && a[15] == 1)
            return 1;                       /* ::1 */
        if (memcmp(a, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0)
            return 1;                       /* ::ffff:0:0/96 */
        if (a[0] == 0x01 && a[1] == 0x00) {
            int discard = 1;
            for (int i = 2; i < 8; i++) {
                if (a[i]) {
                    discard = 0;
                    break;
                }
            }
            if (discard)
                return 1;                   /* 100::/64 */
        }
        if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x0d && a[3] == 0xb8)
            return 1;                       /* 2001:db8::/32 */
        if (a[0] == 0xff)
            return 1;                       /* multicast */
        return 0;
    }
    return 0;
}

/* 私网/保留段不写地理，也不把 geo_source 当有效归属。 */
static int dns_answer_geo_usable(const struct geoip_fields *geo, int ipver,
                                 const uint8_t *ip)
{
    if (!geo || dns_answer_addr_special(ipver, ip))
        return 0;
    if (strncasecmp(geo->country, "IANA", 4) == 0 ||
        !strcasecmp(geo->country, "Reserved"))
        return 0;
    return dns_geo_text_usable(geo->country) ||
           dns_geo_text_usable(geo->province) ||
           dns_geo_text_usable(geo->city) ||
           dns_geo_text_usable(geo->district) ||
           dns_geo_text_usable(geo->isp) ||
           dns_geo_text_usable(geo->iso);
}

struct dns_answer_ctx {
    struct jbuf *b;
    const struct geoip_set *geoip;
    unsigned long count;
    int failed;
};

static int dns_answer_ip_cb(const uint8_t *ip, int ipver, void *ud)
{
    struct dns_answer_ctx *ac = ud;
    char text[INET6_ADDRSTRLEN];
    struct geoip_fields geo;

    if (!inet_ntop(ipver == 4 ? AF_INET : AF_INET6, ip, text, sizeof text)) {
        ac->failed = 1;
        return 1;
    }
    int rc = ac->count == 0 ? jbuf_adds(ac->b, ",\"answer_ips\":[")
                            : jbuf_addc(ac->b, ',');
    if (rc < 0 || jbuf_addf(ac->b, "{\"ip\":\"%s\"", text) < 0) {
        ac->failed = 1;
        return 1;
    }
    /* 逐个 IP 查自己的归属，不能用顶层 DNS 服务器地理回填。 */
    if (geoip_fill_fields(ac->geoip, ipver, ip, &geo) &&
        dns_answer_geo_usable(&geo, ipver, ip)) {
        if ((dns_geo_text_usable(geo.country) &&
             jbuf_json_str(ac->b, "country", geo.country) < 0) ||
            (dns_geo_text_usable(geo.province) &&
             jbuf_json_str(ac->b, "province", geo.province) < 0) ||
            (dns_geo_text_usable(geo.city) &&
             jbuf_json_str(ac->b, "city", geo.city) < 0) ||
            (dns_geo_text_usable(geo.district) &&
             jbuf_json_str(ac->b, "district", geo.district) < 0) ||
            (dns_geo_text_usable(geo.isp) &&
             jbuf_json_str(ac->b, "isp", geo.isp) < 0) ||
            (dns_geo_text_usable(geo.iso) &&
             jbuf_json_str(ac->b, "geo_iso", geo.iso) < 0) ||
            (geo.source && dns_geo_text_usable(geo.source) &&
             jbuf_json_str(ac->b, "geo_source", geo.source) < 0)) {
            ac->failed = 1;
            return 1;
        }
        /* 当前 ip2region/qqwry/zxinc 数据源不提供 ASN，故不伪造 asn。 */
    }
    if (jbuf_addc(ac->b, '}') < 0) {
        ac->failed = 1;
        return 1;
    }
    ac->count++;
    return 0;
}

/* 域名来源：只按名字本身归因，不拿应用识别来源反推。 */
static uint8_t domain_source_for_info(const struct payload_info *info,
                                      const char *d, uint8_t proto)
{
    if (!d || !d[0])
        return DOMAIN_SRC_NONE;
    if (info->sni[0] && strcasecmp(d, info->sni) == 0)
        return proto == 17 ? DOMAIN_SRC_QUIC : DOMAIN_SRC_SNI;
    if (info->host[0] && strcasecmp(d, info->host) == 0)
        return DOMAIN_SRC_HOST;
    if (info->dns_qname[0] && strcasecmp(d, info->dns_qname) == 0)
        return DOMAIN_SRC_DNS;
    return DOMAIN_SRC_NONE;
}

/* DNS 查询记录。
 *
 * 只在响应方向上发：查询方向看不到 rcode 与应答地址，那时候发出去只能填
 * 一半字段，而且同一个查询会变成两条。代价是"发了查询但没有响应"的看不
 * 到——那类异常要另外从超时统计里看。
 *
 * 这是"设备想去哪"的唯一通道：连接日志记录连上了什么，DNS 记录想连什么，
 * 包括解析失败与被墙的。 */
static uint64_t qname_hash(const char *s)
{
    uint64_t h = 1469598103934665603ull;

    for (; s && *s; s++) {
        h ^= (unsigned char)*s;
        h *= 1099511628211ull;
    }
    return h;
}

static const char *dns_status_name(uint8_t rcode)
{
    switch (rcode) {
    case 0: return "ok";
    case 2: return "servfail";
    case 3: return "nxdomain";
    case 4: return "notimp";
    case 5: return "refused";
    default: return "other";
    }
}

static struct dns_pending *dns_pending_find(struct collector *c, uint8_t ipver,
                                            const void *cli, const void *srv,
                                            uint16_t id, uint16_t qtype,
                                            uint64_t qhash)
{
    size_t alen = ipver == 4 ? 4 : 16;

    for (int i = 0; i < DNS_PENDING_SLOTS; i++) {
        struct dns_pending *p = &c->dns_pend[i];
        if (!p->used || p->ipver != ipver || p->id != id ||
            p->qtype != qtype || p->qhash != qhash)
            continue;
        if (memcmp(p->cli, cli, alen) == 0 &&
            memcmp(p->srv, srv, alen) == 0)
            return p;
    }
    return NULL;
}

static struct dns_pending *dns_pending_alloc(struct collector *c)
{
    struct dns_pending *oldest = NULL;

    for (int i = 0; i < DNS_PENDING_SLOTS; i++) {
        if (!c->dns_pend[i].used)
            return &c->dns_pend[i];
        if (!oldest || c->dns_pend[i].query_pkt_ms < oldest->query_pkt_ms)
            oldest = &c->dns_pend[i];
    }
    /* 表满时覆盖最老的查询。已应答/超时的条目保留 30 秒用于去重；
     * 512 个并发覆盖约 17 qps，家用/办公通常足够，溢出时按最老覆盖。 */
    memset(oldest, 0, sizeof(*oldest));
    return oldest;
}

static void dns_emit(struct collector *c, uint8_t ipver,
                     const void *cli, const void *srv,
                     const struct payload_info *pi, int is_query,
                     int64_t pkt_ts_ms, uint16_t dns_size,
                     const uint8_t *pkt_mac, const struct dns_pending *pend,
                     int timeout, const uint8_t *dns_pkt, size_t dns_len)
{
    if (!c || !c->logx || !logx_on(c->logx, LOGX_DNS))
        return;
    if (!pi && !pend)
        return;

    int fam = ipver == 6 ? AF_INET6 : AF_INET;
    char dev[64] = "", peer[64] = "";
    if (!inet_ntop(fam, cli, dev, sizeof dev) ||
        !inet_ntop(fam, srv, peer, sizeof peer))
        return;

    const char *qname = pi ? pi->dns_qname : pend->qname;
    uint16_t qtype = pi ? pi->dns_qtype : pend->qtype;
    uint16_t dns_id = pi ? pi->dns_id : pend->id;
    if (!qname || !qname[0])
        return;

    char mac[24] = "";
    if (pkt_mac) {
        snprintf(mac, sizeof mac, "%02x:%02x:%02x:%02x:%02x:%02x",
                 pkt_mac[0], pkt_mac[1], pkt_mac[2], pkt_mac[3], pkt_mac[4],
                 pkt_mac[5]);
    } else {
        uint8_t m[6];
        if (stats_dev_mac_of(c->st, ipver, cli, m) == 0)
            snprintf(mac, sizeof mac, "%02x:%02x:%02x:%02x:%02x:%02x",
                     m[0], m[1], m[2], m[3], m[4], m[5]);
    }

    /* 域名匹配到的应用：与 ipmap 回填用同一条判据，两处口径必须一致，
     * 否则日志里说是什么应用、实际回填成另一个 */
    uint16_t app_id = 0;
    if (c->rf)
        app_id = rules_match_domain_tbl(c->rf, qname, RTBL_DNS);
    if (app_id == APP_UNKNOWN)
        app_id = 0;
    const struct app *ap = (c->rf && app_id) ? app_lookup(&c->rf->db, app_id)
                                             : NULL;
    char name[64] = "", name_zh[64] = "", app_cat[40] = "";
    uint32_t app_cat_id = 0;
    if (ap) {
        snprintf(name, sizeof name, "%s", ap->name);
        snprintf(name_zh, sizeof name_zh, "%s", ap->name_zh);
        if (app_category_is_name(ap->category))
            snprintf(app_cat, sizeof app_cat, "%s", ap->category);
        app_cat_id = ap->cat_id;
    }

    struct geoip_fields geo;
    int has_geo = geoip_fill_fields(c->o.geoip, ipver, srv, &geo);

    int64_t now_wall = (int64_t)time(NULL) * 1000;
    /* query_ts 是查询包时间，不是写日志时的 wall clock。live 抓包时
     * pkt_ts_ms 是 epoch ms；pcap 回放时是抓包文件的相对时间。 */
    int64_t query_ts = pend ? pend->query_pkt_ms
                            : (is_query ? pkt_ts_ms : 0);
    int64_t elapsed = -1;
    if (!is_query && pend && pkt_ts_ms >= pend->query_pkt_ms)
        elapsed = pkt_ts_ms - pend->query_pkt_ms;
    if (timeout)
        elapsed = DNS_TIMEOUT_MS;

    const char *status = timeout ? "timeout"
                                 : (is_query ? "pending"
                                             : dns_status_name(pi->dns_rcode));

    char a_str[64] = "";
    if (pi && pi->has_dns_a) {
        snprintf(a_str, sizeof a_str, "%u.%u.%u.%u", pi->dns_a[0],
                 pi->dns_a[1], pi->dns_a[2], pi->dns_a[3]);
    }
    char aaaa_str[64] = "";
    if (pi && pi->has_dns_aaaa)
        inet_ntop(AF_INET6, pi->dns_aaaa, aaaa_str, sizeof aaaa_str);

    struct jbuf b;
    jbuf_init(&b);
#define DNS_ADD(...) do { if (jbuf_addf(&b, __VA_ARGS__) < 0) goto out; } while (0)
    DNS_ADD("\"dev\":\"%s\",\"peer\":\"%s\",\"qname\":\"%s\","
            "\"qtype\":%u,\"direction\":\"%s\",\"dns_id\":%u",
            dev, peer, qname, qtype, is_query ? "query" : "response",
            dns_id);
    if (query_ts > 0)
        DNS_ADD(",\"query_ts\":%lld", (long long)query_ts);
    if (elapsed >= 0)
        DNS_ADD(",\"elapsed_ms\":%lld", (long long)elapsed);
    DNS_ADD(",\"status\":\"%s\"", status);
    if (is_query && dns_size)
        DNS_ADD(",\"query_size\":%u", (unsigned)dns_size);
    if (!is_query && !timeout && dns_size)
        DNS_ADD(",\"response_size\":%u", (unsigned)dns_size);
    if ((!is_query || dns_size == 0) && pend && pend->query_size)
        DNS_ADD(",\"query_size\":%u", (unsigned)pend->query_size);
    if (a_str[0])
        DNS_ADD(",\"a\":\"%s\"", a_str);
    if (aaaa_str[0])
        DNS_ADD(",\"aaaa\":\"%s\"", aaaa_str);
    if (pi && pi->has_dns_cname)
        DNS_ADD(",\"cname\":\"%s\"", pi->dns_cname);
    if (timeout)
        DNS_ADD(",\"answers_count\":0");
    if (pi && !is_query) {
        DNS_ADD(",\"rcode\":%u,\"answers_count\":%u",
                pi->dns_rcode, pi->dns_ancount);
        if (pi->has_dns_ttl)
            DNS_ADD(",\"min_ttl\":%u", (unsigned)pi->dns_min_ttl);
        if (pi->dns_tc)
            DNS_ADD(",\"tc\":1");
    }
    /* 应答段全部 A/AAAA 按出现顺序输出；没有 IP 应答时整个键不出现。 */
    if (!is_query && !timeout && pi && dns_pkt && dns_len) {
        struct dns_answer_ctx ac = {
            .b = &b, .geoip = c->o.geoip, .count = 0, .failed = 0 };
        int wr = classify_dns_walk_answer_ips(dns_pkt, dns_len,
                                              dns_answer_ip_cb, &ac);
        if (ac.failed || wr < 0)
            goto out;
        if (ac.count > 0 && jbuf_addc(&b, ']') < 0)
            goto out;
    }
    if (app_id)
        DNS_ADD(",\"app_id\":%u,\"app_name\":\"%s\",\"app_cat_id\":%u",
                app_id, name, app_cat_id);
    if (name_zh[0])
        DNS_ADD(",\"app_name_zh\":\"%s\"", name_zh);
    if (app_cat[0])
        DNS_ADD(",\"app_category\":\"%s\"", app_cat);
    if (mac[0])
        DNS_ADD(",\"mac\":\"%s\"", mac);
    if (has_geo && jbuf_add_geo(&b, &geo) < 0)
        goto out;
    if (logx_emit(c->logx, LOGX_DNS, now_wall, b.p) == 0)
        logx_flush_event(c->logx, LOGX_DNS, now_wall);
out:
#undef DNS_ADD
    jbuf_free(&b);
}

/* 超时查询补一条 status=timeout 的 response 记录；这样"发出但没响应"
 * 才会出现在 applog 里，而不是只能从响应数下降去猜。 */
static void dns_pending_sweep(struct collector *c, int64_t now_pkt_ms)
{
    if (!c || !c->logx || !logx_on(c->logx, LOGX_DNS))
        return;
    if (c->last_dns_sweep && now_pkt_ms - c->last_dns_sweep < 1000)
        return;
    c->last_dns_sweep = now_pkt_ms;
    for (int i = 0; i < DNS_PENDING_SLOTS; i++) {
        struct dns_pending *p = &c->dns_pend[i];
        if (!p->used || now_pkt_ms < p->query_pkt_ms)
            continue;
        int64_t age = now_pkt_ms - p->query_pkt_ms;
        if (p->answered) {
            /* 已经发过 response；保留 30 秒，抑制重传 query/response。 */
            if (age >= DNS_DEDUP_MS)
                p->used = 0;
            continue;
        }
        if (p->timed_out) {
            /* timeout 已经发过；保留 30 秒，迟到 response 不再重复计数。 */
            if (age >= DNS_DEDUP_MS)
                p->used = 0;
            continue;
        }
        if (age < DNS_TIMEOUT_MS)
            continue;
        dns_emit(c, p->ipver, p->cli, p->srv, NULL, 0, now_pkt_ms, 0,
                 p->has_mac ? p->mac : NULL, p, 1, NULL, 0);
        p->timed_out = 1;
    }
}

static void dns_pending_flush(struct collector *c)
{
    int64_t now = c->last_ts > 0 ? c->last_ts : (int64_t)time(NULL) * 1000;

    if (!c || !c->logx || !logx_on(c->logx, LOGX_DNS))
        return;
    for (int i = 0; i < DNS_PENDING_SLOTS; i++) {
        struct dns_pending *p = &c->dns_pend[i];
        if (!p->used)
            continue;
        /* 已应答或已超时的条目在回放结束时只清理，不再补第二条。 */
        if (!p->answered && !p->timed_out)
            dns_emit(c, p->ipver, p->cli, p->srv, NULL, 0, now, 0,
                     p->has_mac ? p->mac : NULL, p, 1, NULL, 0);
        p->used = 0;
    }
}

/* 查询方向：只做 DNS 日志记录，不参与识别。响应方向仍由
 * dns_sniff_response 处理；两边都用 dns_id+dev+peer+qname+qtype 配对。 */
static void dns_sniff_query(struct collector *c, struct flow *f,
                            const struct pkt_info *pi)
{
    (void)f;    /* 方向以 DNS 端口为准，不依赖私网/公网判定的客户端方向 */
    if (!c->logx || !logx_on(c->logx, LOGX_DNS))
        return;
    if ((pi->dport != 53 && pi->dport != 5353 && pi->dport != 5355) ||
        pi->sport == 53 || pi->sport == 5353 || pi->sport == 5355)
        return;
    if (!pi->payload || pi->payload_len == 0)
        return;

    struct payload_info di;
    if (classify_parse_udp(53, pi->payload, pi->payload_len, &di) == IDENT_NONE)
        return;
    if (!di.has_dns || !di.dns_qname[0])
        return;

    /* 查询包方向固定是 src=客户端、dst=服务器。不能用 f->client_is_src：
     * LAN 内 DNS 服务器和客户端都是私网地址时，方向判定会先选源端，
     * 把服务器当成客户端。 */
    const void *cli = pi->src.v4;
    const void *srv = pi->dst.v4;
    uint64_t qh = qname_hash(di.dns_qname);
    /* 同一 transaction ID 的重传不再发一条 query，避免下游把一次查询
     * 统计两次；pending 保留 30 秒，覆盖常见的 5 秒级 DNS 重传。
     * 首次查询的时间保留在 pending 里，用于 elapsed_ms。 */
    if (dns_pending_find(c, pi->ipver, cli, srv, di.dns_id, di.dns_qtype, qh))
        return;

    struct dns_pending *p = dns_pending_alloc(c);
    if (!p)
        return;
    size_t alen = pi->ipver == 4 ? 4 : 16;
    memset(p, 0, sizeof(*p));
    p->used = 1;
    p->ipver = pi->ipver;
    memcpy(p->cli, cli, alen);
    memcpy(p->srv, srv, alen);
    p->id = di.dns_id;
    p->qtype = di.dns_qtype;
    p->query_size = (uint16_t)(pi->payload_len > 0xffff ? 0xffff
                                                       : pi->payload_len);
    p->qhash = qh;
    p->query_pkt_ms = pi->ts_ms;
    snprintf(p->qname, sizeof(p->qname), "%s", di.dns_qname);
    const uint8_t *mac = pi->has_eth ? pi->eth_src : NULL;
    if (mac) {
        memcpy(p->mac, mac, 6);
        p->has_mac = 1;
    }

    dns_emit(c, pi->ipver, cli, srv, &di, 1, pi->ts_ms,
             (uint16_t)(pi->payload_len > 0xffff ? 0xffff : pi->payload_len),
             mac, NULL, 0, NULL, 0);
}
/* 流结算时发一条 flow 事件。字段按 docs/configuration.md：
 * dev/peer 区分本端与对端，pkts/bytes 分方向。
 *
 * 这是量最大的一类（每个连接一条），所以默认关闭，由 --log-flow 打开。 */
static void flow_emit_settle(struct collector *c, const struct flow *f,
                             int64_t now_ms)
{
    if (!c->logx || !logx_on(c->logx, LOGX_FLOW))
        return;
    const struct tuple *k = &f->key;
    int fam = k->ipver == 6 ? AF_INET6 : AF_INET;
    /* 规范化后 client 恒为 src，但 client_is_src 是权威来源 */
    const void *cli = f->client_is_src ? (const void *)k->src.v4
                                       : (const void *)k->dst.v4;
    const void *srv = f->client_is_src ? (const void *)k->dst.v4
                                       : (const void *)k->src.v4;
    char dev[64] = "", peer[64] = "";
    struct geoip_fields geo;
    int has_geo = 0;
    if (!inet_ntop(fam, cli, dev, sizeof dev) ||
        !inet_ntop(fam, srv, peer, sizeof peer))
        return;
    has_geo = geoip_fill_fields(c->o.geoip, k->ipver, srv, &geo);

    /* 端口按 dev/peer 的方向对齐：sport 属于 dev 一侧 */
    unsigned sport = f->client_is_src ? k->sport : k->dport;
    unsigned dport = f->client_is_src ? k->dport : k->sport;
    unsigned long long bc2s = (unsigned long long)f->bytes_c2s;
    unsigned long long bs2c = (unsigned long long)f->bytes_s2c;
    unsigned long long pc2s = (unsigned long long)f->pkts_c2s;
    unsigned long long ps2c = (unsigned long long)f->pkts_s2c;

    /* 应用名要进日志：规则库换版后 app_id 的映射会变，只存 id 的历史
     * 日志换版后无法解读（docs/architecture.md） */
    const struct app *ap = (c->rf && f->app_id)
                               ? app_lookup(&c->rf->db, f->app_id)
                               : NULL;
    char name[64] = "", name_zh[64] = "", app_cat[40] = "";
    uint32_t app_cat_id = 0;
    if (ap && strcasecmp(ap->name, "Unknown") != 0) {
        snprintf(name, sizeof name, "%s", ap->name);
        snprintf(name_zh, sizeof name_zh, "%s", ap->name_zh);
        if (app_category_is_name(ap->category))
            snprintf(app_cat, sizeof app_cat, "%s", ap->category);
        app_cat_id = ap->cat_id;
    }

    /* MAC 从设备表取（邻居表/解析时已记），取不到就留空，不猜。 */
    char mac[24] = "";
    {
        uint8_t m[6];
        if (stats_dev_mac_of(c->st, k->ipver, cli, m) == 0)
            snprintf(mac, sizeof mac, "%02x:%02x:%02x:%02x:%02x:%02x",
                     m[0], m[1], m[2], m[3], m[4], m[5]);
    }
    /* 厂商同样只在查得到时出现：随机 MAC 也由 oui_lookup_str 标出来。 */
    const char *mfg = NULL;
    if (c->o.oui && mac[0]) {
        struct oui_info oi;

        if (oui_lookup_str(c->o.oui, mac, &oi) != OUI_NONE)
            mfg = oi.mfg;
    }
    const char *ifname = c->o.iface ? c->o.iface : "";
    unsigned long long btotal = bc2s + bs2c;

    char dom[96] = "";
    if (f->domain[0]) {
        /* 域名可能带引号以外的控制字符，转义交给一个最小实现 */
        size_t j = 0;
        for (const char *p = f->domain; *p && j + 1 < sizeof dom; p++) {
            if (*p == '"' || *p == '\\')
                dom[j++] = '\\';
            if ((unsigned char)*p >= 0x20)
                dom[j++] = *p;
        }
        dom[j] = '\0';
    }

    int64_t dur = f->last_seen > f->first_seen ? f->last_seen - f->first_seen
                                               : 0;

    /* app_source 只允许契约里的六种来源。UA/JA3/PORT 等识别来源不在
     * 这个字段的枚举里，落到 none；不能把它们塞进 app_source 让下游
     * 拿一个不存在的值。 */
    const char *app_source = "none";
    switch ((enum ident_src)f->ident) {
    case IDENT_SNI:   app_source = "sni";   break;
    case IDENT_HOST:  app_source = "host";  break;
    case IDENT_DNS:   app_source = "dns";   break;
    case IDENT_QUIC:  app_source = "quic";  break;
    case IDENT_FALLBACK: app_source = "fallback"; break;
    case IDENT_URL:   app_source = "url";   break;
    case IDENT_IPMAP: app_source = "ipmap"; break;
    default: break;
    }
    const char *domain_source = domain_src_name((enum domain_src)f->domain_src);
    const char *close_reason;
    switch (f->close_reason) {
    case FLOW_CLOSE_FIN: close_reason = "fin"; break;
    case FLOW_CLOSE_RST: close_reason = "rst"; break;
    case FLOW_CLOSE_IDLE: close_reason = "idle"; break;
    default: close_reason = "idle"; break;  /* 老化/淘汰，当前没有 error 来源 */
    }

    char buf[LOGX_SLOT];
    int n = snprintf(buf, sizeof buf,
                     "\"flow_id\":\"%016llx\",\"dev\":\"%s\",\"peer\":\"%s\","
                     "\"ipver\":%u,\"proto\":%u,\"sport\":%u,\"dport\":%u,"
                     "\"app_id\":%u,\"app_source\":\"%s\","
                     "\"domain_source\":\"%s\",\"app_cat_id\":%u,",
                     (unsigned long long)f->flow_id, dev, peer, k->ipver,
                     k->proto, sport, dport, f->app_id, app_source,
                     domain_source, app_cat_id);
    if (n > 0 && (size_t)n < sizeof buf && name[0])
        n = json_appendf(buf, sizeof buf, n, "\"app_name\":\"%s\",", name);
    if (n > 0 && (size_t)n < sizeof buf && name_zh[0])
        n = json_appendf(buf, sizeof buf, n, "\"app_name_zh\":\"%s\",", name_zh);
    if (n > 0 && (size_t)n < sizeof buf && app_cat[0])
        n = json_appendf(buf, sizeof buf, n, "\"app_category\":\"%s\",", app_cat);
    if (n > 0 && (size_t)n < sizeof buf && dom[0])
        n = json_appendf(buf, sizeof buf, n, "\"domain\":\"%s\",", dom);
    if (n > 0 && (size_t)n < sizeof buf && f->domain_src == DOMAIN_SRC_SNI &&
        dom[0])
        n = json_appendf(buf, sizeof buf, n, "\"sni\":\"%s\",", dom);
    if (n > 0 && (size_t)n < sizeof buf && f->domain_src == DOMAIN_SRC_HOST &&
        dom[0])
        n = json_appendf(buf, sizeof buf, n, "\"host\":\"%s\",", dom);
    if (n > 0 && (size_t)n < sizeof buf && f->tls_version)
        n = json_appendf(buf, sizeof buf, n, "\"tls_version\":%u,",
                         (unsigned)f->tls_version);
    if (n > 0 && (size_t)n < sizeof buf && f->vlan)
        n = json_appendf(buf, sizeof buf, n, "\"vlan\":%u,", (unsigned)f->vlan);
    if (n > 0 && (size_t)n < sizeof buf)
        n = json_appendf(buf, sizeof buf, n,
                         "\"pkts_c2s\":%llu,\"pkts_s2c\":%llu,"
                         "\"bytes_c2s\":%llu,\"bytes_s2c\":%llu,"
                         "\"bytes_total\":%llu,"
                         "\"dur_ms\":%lld,\"first_seen_ms\":%lld,"
                         "\"last_seen_ms\":%lld,\"end_ts\":%lld,"
                         "\"tcp_state\":%u,\"close_reason\":\"%s\"",
                         pc2s, ps2c, bc2s, bs2c, btotal,
                         (long long)dur, (long long)f->first_seen,
                         (long long)f->last_seen,
                         (long long)(f->last_seen / 1000),
                         (unsigned)f->tcp_setup, close_reason);
    /* 没有样本的 QoE 字段不写 0：rtt/clnt/mss 只在真实采样后出现，
     * 重传只在至少观测到一个 TCP 载荷包后出现（0 次重传仍是有效样本）。 */
    if (n > 0 && (size_t)n < sizeof buf && f->rtt_valid)
        n = json_appendf(buf, sizeof buf, n, ",\"rtt_us\":%u", f->rtt_us);
    if (n > 0 && (size_t)n < sizeof buf && f->clnt_valid)
        n = json_appendf(buf, sizeof buf, n, ",\"clnt_us\":%u", f->clnt_us);
    if (n > 0 && (size_t)n < sizeof buf && f->tcp_mss)
        n = json_appendf(buf, sizeof buf, n, ",\"mss\":%u",
                         (unsigned)f->tcp_mss);
    if (n > 0 && (size_t)n < sizeof buf && f->retrans_valid) {
        n = json_appendf(buf, sizeof buf, n,
                         ",\"retrans_c2s\":%u,\"retrans_s2c\":%u",
                         (unsigned)f->retrans[0], (unsigned)f->retrans[1]);
    }
    if (n > 0 && (size_t)n < sizeof buf && ifname[0])
        n = json_appendf(buf, sizeof buf, n, ",\"ifname\":\"%s\"", ifname);
    if (n > 0 && (size_t)n < sizeof buf && mac[0])
        n = json_appendf(buf, sizeof buf, n, ",\"mac\":\"%s\"", mac);
    if (n > 0 && (size_t)n < sizeof buf && mfg)
        n = logx_json_add_str(buf, sizeof buf, n, "manufacturer", mfg);
    if (n > 0 && (size_t)n < sizeof buf && has_geo)
        n = geo_append(buf, sizeof buf, n, &geo);
    if (n > 0 && (size_t)n < sizeof buf &&
        logx_emit(c->logx, LOGX_FLOW, now_ms, buf) == 0)
        logx_flush_event(c->logx, LOGX_FLOW, now_ms);
}

static void settle_cb(struct flow *f, void *arg)
{
    struct collector *c = arg;
    /* 结算前补齐 acct_map 里最后的增量并清理表项。必须在下面所有
     * stats_*_settle 之前，否则最后一段字节会落不进聚合统计。 */
    acct_sync_flow(c, f, 1);
    if (debug_on(&dbg_settle, "APPDFI_DEBUG_SETTLE"))
        fprintf(stderr, "settle app=%u bytes=%llu dom='%s'\n",
                f->app_id, (unsigned long long)flow_bytes(f), f->domain);
    const void *cli = f->client_is_src ? (const void *)f->key.src.v4
                                       : (const void *)f->key.dst.v4;
    stats_conn_delta(c->st, f->key.ipver, cli, -1);
    stats_live_flow_release(c->st, f);
    /* 兜底归因（结算端）：密文/QUIC 家族已在 try_identify 归入 https/
     * quic，这里处理剩余两形态——全程 0 载荷的 TCP（SYN 探测/半开）
     * 归 synack(26)，80 端口有载荷但判据不中归 unknown80(91)。必须在
     * flow/peer/dev_app 统计之前改 app，否则兜底应用的字节没人认领。
     * 未识别原因桶（下方）只统计仍为 unknown 的流，两类归兜底后不再
     * 重复计数。 */
    if (f->app_id == APP_UNKNOWN) {
        uint16_t sdport = f->client_is_src ? f->key.dport : f->key.sport;
        if (f->key.proto == 6 && f->dpi_bytes == 0) {
            f->app_id = APP_FB_SYNACK;
            f->ident = IDENT_FALLBACK;
        } else if (f->key.proto == 6 && sdport == 80 && f->dpi_bytes > 0) {
            f->app_id = APP_FB_UNKNOWN80;
            f->ident = IDENT_FALLBACK;
        }
    }
    stats_dev_quality(c->st, f->key.ipver, cli, f->rtt_us, f->clnt_us,
                      f->tcp_mss,
                      (uint32_t)f->retrans[0] + f->retrans[1], f->last_seen);
    stats_flow_settle(c->st, f);
    stats_peer_settle(c->st, f);
    stats_dev_app_settle(c->st, f);
    stats_conn_record(c->st, f);
    /* 未识别原因桶（P2-⑫）：app==0 的流按生命周期证据归四桶之一。
     * 口径见 collect.h 的注释。归桶看的是这条流最终的证据形态：
     *  - 全程 0 载荷：没有可判的东西（no_payload）；
     *  - 见过 TLS/QUIC 结构（f->tls_version 非 0）但没有域名线索：encrypted；
     *  - 送检字节超阈值：dpi_timeout（识别器已放弃）；
     *  - 其余：no_signal（明文载荷但判据不中）。 */
    if (f->app_id == APP_UNKNOWN) {
        c->cnt.unknown++;
        if (f->bytes_c2s + f->bytes_s2c <= 0 ||
            (f->pkts_c2s + f->pkts_s2c > 0 && f->dpi_bytes == 0))
            c->cnt.unk_no_payload++;
        else if (f->tls_version)
            c->cnt.unk_encrypted++;
        else if (f->dpi_bytes > APPDFI_MAX_PAYLOAD || f->state == FLOW_DPI_FAILED)
            c->cnt.unk_dpi_timeout++;
        else
            c->cnt.unk_no_signal++;
    }
    /* 事实集：同一条流在活跃投影里可能已有一行，按 flow_id 覆盖为最终值；
     * 早晚都只占一行。放在 conn_record 旁边是为了让“事实明细”和旧明细
     * 在同一个结算点更新，但数据层互不依赖。 */
    stats_fact_settle(c->st, f);
    /* 信封的 ts 是"日志什么时候写的"，用真实时间；采集时间戳在回放时
     * 是相对时间，混用会让收集端的时间线错乱 */
    flow_emit_settle(c, f, (int64_t)time(NULL) * 1000);
    /* 流量日志的收尾记录：只对命中过带日志规则的流做，里面要读 f 的
     * 统计与域名，所以必须在数据并入聚合表之后、f 被复用之前 */
    if (c->settle_fn)
        c->settle_fn(f, c->settle_ud);
}

/* 按优先级组合匹配：域名 > UA > URL > JA3 > 端口 */

/* 判断字符串是否为 IP 字面量（Host 头里常见），不作为域名统计 */
static int is_ip_literal(const char *s)
{
    /* 必须按真实语法判断：早先按字符集猜测，把 a-f 当十六进制位，
     * 于是 example.com、cdn.*、api.* 这类域名全被误判成 IP 而丢弃。 */
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, s, &a4) == 1)
        return 1;
    if (inet_pton(AF_INET6, s, &a6) == 1)
        return 1;
    return 0;
}

/* DNS 响应要单独看，不受"识别到就不再解析"的限制。
 *
 * 识别路径只需要请求方向：拿到 qname 就够了，应答方向没有额外价值。
 * 但 DNS 日志要的是应答码与 A 记录，那些只在响应里。所以这里在识别
 * 入口之前单独走一遍，且只在开了 DNS 日志时做，平时不付这份开销。
 *
 * 端口按服务端口判断：响应方向的源端口是 53，包的 dport 是客户端端口。 */
/* DNS 应答的 IP 学习：把「应答 A/AAAA 记录 → qname 归属应用」登记进
 * ipmap（通配端口），后续该 IP 上的无载荷直连流据此继承应用。
 * 从 try_identify 挪到这里：DNS 流常在查询包就被 qname 归因置为
 * FLOW_IDENTIFIED，随后的应答包因此跳过 DPI 路径，学习在原地永远不跑。 */
static void dns_learn_ipmap(struct collector *c, const struct payload_info *di,
                            int64_t ts_ms)
{
    if (!c->rf || !di->has_dns || !di->dns_qname[0] ||
        (!di->has_dns_a && !di->has_dns_aaaa))
        return;
    uint16_t did = rules_match_domain_tbl(c->rf, di->dns_qname, RTBL_DNS);
    if (!did || did == APP_UNKNOWN)
        return;
    /* ipcache 列存在时按应用的门控决定能不能学：只有标注了 dns（DNS
     * 应答地址可学习）或 node（识别出的应用可写关联表）的应用才允许。
     * 没有该列的旧规则包不启用门控。 */
    if (c->rf->has_ipcache_col &&
        !(rules_app_cache_flags(c->rf, did) & (APP_F_DNSCACHE | APP_F_IPCACHE)))
        return;
    /* 应答里只有地址、没有端口，记成通配项（端口 0） */
    if (di->has_dns_a)
        ipmap_put(ntohl(*(const uint32_t *)di->dns_a), 0, did, (uint64_t)ts_ms);
    if (di->has_dns_aaaa)
        ipmap_put6(di->dns_aaaa, 0, did, (uint64_t)ts_ms);
}

static void dns_sniff_response(struct collector *c, struct flow *f,
                               const struct pkt_info *pi)
{
    (void)f;
    if ((pi->sport != 53 && pi->sport != 5353 && pi->sport != 5355) ||
        pi->dport == 53 || pi->dport == 5353 || pi->dport == 5355)
        return;
    if (!pi->payload || pi->payload_len == 0)
        return;

    struct payload_info di;
    if (classify_parse_udp(53, pi->payload, pi->payload_len, &di) == IDENT_NONE)
        return;
    if (!di.has_dns || !di.dns_qname[0])
        return;
    /* IP 学习在日志开关之前：学习是功能不是日志，不能被 LOGX_DNS 连坐
     * （否则 pcap 回放/未开 DNS 日志的部署里 IP 继承永远不发生）。 */
    dns_learn_ipmap(c, &di, pi->ts_ms);
    if (!c->logx || !logx_on(c->logx, LOGX_DNS))
        return;

    /* 响应包方向固定是 src=服务器、dst=客户端；理由同查询方向。 */
    const void *cli = pi->dst.v4;
    const void *srv = pi->src.v4;
    struct dns_pending *p = dns_pending_find(c, pi->ipver, cli, srv, di.dns_id,
                                             di.dns_qtype,
                                             qname_hash(di.dns_qname));
    /* 没有 query 的 response 不单独发：无法给出 query_ts/elapsed_ms，
     * 也无法判断是不是已经计过数的重传。 */
    if (!p)
        return;
    /* 已发过应答或超时的查询，重复/迟到的 response 直接丢弃。 */
    if (p->answered || p->timed_out)
        return;
    const uint8_t *mac = pi->has_eth ? pi->eth_dst : NULL;
    dns_emit(c, pi->ipver, cli, srv, &di, 0, pi->ts_ms,
             (uint16_t)(pi->payload_len > 0xffff ? 0xffff : pi->payload_len),
             mac, p, 0, pi->payload, pi->payload_len);
    p->answered = 1;
}

/* match_std_proto 里按 IP 协议号就能归属的协议。这些协议没有 TCP/UDP
 * 载荷（parse_l4 不给 payload），但仍要进匹配链；其余无载荷协议保持原样
 * 直接返回，避免每个纯控制包都做一次空扫描。 */
static int proto_has_ip_app(uint8_t proto)
{
    switch (proto) {
    case 1: case 2: case 9: case 41: case 46: case 47:
    case 50: case 51: case 58: case 89:
        return 1;
    default:
        return 0;
    }
}

/* 对一条流尝试识别应用/域名（仅在未识别时） */
static void try_identify(struct collector *c, struct flow *f, const struct pkt_info *pi,
                         int to_server, int64_t ts_ms)
{
    if (f->app_id != APP_UNKNOWN && f->app_id != 0 && f->domain[0])
        return;
    if (f->dpi_bytes > 3 * APPDFI_MAX_PAYLOAD)
        return;   /* 检够就不再解析，避免开销 */
    if (!pi->payload || pi->payload_len == 0) {
        if (f->key.proto == 6 || f->key.proto == 17 ||
            !proto_has_ip_app(f->key.proto))
            return;
    }

    /* 每方向扫描次数上限（ 匹配扫描 入口就做这件事：
     * 连接结构 bit2-5 是每方向计数，TCP 到 7、UDP 到 8 以后不再进匹配）。
     * 与上面的字节上限是两套口径：字节上限防大包重复解析，包数上限防
     * 小包长流——一条每秒几十个小包的流，靠字节上限永远触发不了。 */
    unsigned dir = to_server ? 0u : 1u;
    unsigned limit = (f->key.proto == 6) ? 7u : (f->key.proto == 17) ? 8u : 0u;
    if (limit && f->scan_n[dir] >= limit)
        return;
    f->scan_n[dir]++;

    struct payload_info info;
    memset(&info, 0, sizeof(info));
    enum ident_src src;

    /* 送检方向：优先客户端 -> 服务器（请求侧） */
    uint16_t dport = to_server ? pi->dport : pi->sport;
    const uint8_t *data = pi->payload;
    uint32_t data_len = pi->payload_len;

    /* 按协议分派，与匹配器走同一个入口。原来这里不看协议，先跑 TCP 解析
     * 再跑 UDP 解析，等于每个包都多解析一遍、而且可能把 UDP 载荷当成
     * HTTP/TLS、把 TCP 载荷当成 DNS/QUIC */
    src = classify_parse_l7(f->key.proto, dport, data, data_len, &info);

    /* TCP 请求方向的载荷可能被切分：TLS ClientHello 跨段、HTTP 请求头跨段都很常见。
     * 单包解析不出结果或标记 partial 时，接入重组缓冲，把已到达的有序分段拼起来再解析。
     * 只在请求方向做——响应侧的首字节对识别没有额外价值。
     *
     * 这不是 机制：规则包不记录跨包重组状态，它靠
     * 匹配扫描 的多次扫描来覆盖跨段（每方向扫描计数上限 TCP 7 次、UDP 8 次），
     * 每次仍只看单包。我们做重组是为了把跨段的首包一次解析干净，属于增强实现。 */
    if (pi->proto == 6 && to_server && (src == IDENT_NONE || info.partial) &&
        f->dpi_bytes < 2 * APPDFI_MAX_PAYLOAD) {
        if (flow_reasm_append(f, pi->payload, pi->payload_len, pi->tcp_seq) == 0 &&
            f->reasm_len > pi->payload_len) {
            struct payload_info ri;
            memset(&ri, 0, sizeof(ri));
            enum ident_src rsrc = classify_parse_l7(f->key.proto, dport,
                                                    f->reasm, f->reasm_len, &ri);
            if (rsrc != IDENT_NONE || !ri.partial) {
                info = ri;
                src = rsrc;
                data = f->reasm;
                data_len = f->reasm_len;
            }
        }
    }
    /* 客户端 JA3 命中 ja3_sig 说明这条流来自已知的代理/VPN 客户端。
     * 只在这个标记成立时，服务端指纹（ja3sN）才被允许定应用——见 m_ja3s。 */
    if (to_server && info.ja3[0] && c->rf && !f->ja3_known &&
        rules_ja3_known(c->rf, info.ja3))
        f->ja3_known = 1;

    f->dpi_bytes += pi->payload_len;
    if (info.has_tls && info.tls_version)
        f->tls_version = info.tls_version;
    /* 本流任一方向解析出过 HTTP 明文，整条流都要做协议互斥。 */
    if (info.has_http)
        f->is_http = 1;

    /* DNS 响应把域名到 IP 的对应关系提前登记：解析先于连接发生，后续该 IP 上的
     * 无 SNI 流量可以据此继承应用，不必再靠载荷特征。
     *
     * 同 ipmap.c 的说明：这是我们的扩展，不是 逻辑。规则库 里与 IP
     * 相关的是 IP 匹配逻辑 这类静态段表，没有运行期学习的实现。 */
    dns_learn_ipmap(c, &info, ts_ms);

    const char *dom = payload_best_domain(&info);
    if (debug_on(&dbg_dpi, "APPDFI_DEBUG_DPI"))
        fprintf(stderr, "dpi: %s:%u->%u paylen=%u src=%d dom='%s'\n",
                to_server ? "c2s" : "s2c", pi->sport, pi->dport, pi->payload_len,
                (int)src, dom ? dom : "");
    if (dom && dom[0] && !f->domain[0] && !is_ip_literal(dom)) {
        snprintf(f->domain, sizeof(f->domain), "%s", dom);
        f->domain_src = domain_source_for_info(&info, f->domain,
                                               (uint8_t)f->key.proto);
    }

    /* 无论 classify 是否有输出都要走匹配器链：
     * SSH/NTP 这类协议靠内容判据，classify 解析不了 */
    if (f->app_id == APP_UNKNOWN) {
        uint16_t id = APP_UNKNOWN;
        uint8_t ident_used = (uint8_t)src;
        if (c->rf) {
            /* 按  dpi_ctx 语义构造扫描上下文 */
            struct dpi_ctx dctx;
            memset(&dctx, 0, sizeof(dctx));
            dctx.proto = f->key.proto;
            dctx.ipver = f->key.ipver;
            dctx.payload = data;
            dctx.payload_len = data_len;
            dctx.to_server = to_server;
            /* 本方向第几个有载荷的包（scan_n 已在上面自增）：与 匹配扫描
             * 的连接结构计数同口径，不含 SYN/纯 ACK。 */
            dctx.pkt_index = (uint32_t)f->scan_n[dir];
            dctx.flow_id = f->flow_id;
            dctx.now_ms = ts_ms;
            dctx.rules = c->rf;
            dctx.flow_has_domain = f->domain[0] ? 1 : 0;
            dctx.flow_ja3_known = f->ja3_known;
            /* 协议互斥门控的输入：没见过 SYN 的中流 TCP、流上已经认出的
             * TLS/HTTP 都不得再进二进制判据（见 matcher.c binary_sig_blocked）。 */
            dctx.tcp_nosyn = (f->key.proto == 6 && !f->tcp_saw_syn) ? 1 : 0;
            dctx.flow_is_tls = f->tls_version != 0 ? 1 : 0;
            dctx.flow_is_http = f->is_http;
            /* PCDN 长度分布状态机直接读写每流字段，不另设初值。 */
            dctx.pcdn_armed = &f->pcdn_armed;
            dctx.pcdn_cnt = &f->pcdn_cnt;
            dctx.pcdn_hits = &f->pcdn_hits;
            /* 同一个 5-tuple 里换域名：DNS 客户端复用源端口接连问多个名字
             * （设备实测一条查询流的 dur_ms 到 8 s），HTTP keep-alive 也会在
             * 同一条连接上换 Host。流的域名只认第一个——后来的名字若能决定
             * 归属，面板上就是「域名 github.com、应用百度」：域名是第一条
             * 查询的（库里没有判据），应用是第二条查询的（有判据）。 */
            if (f->domain[0] && dom && dom[0] && strcasecmp(f->domain, dom) != 0) {
                dctx.domain_mismatch = 1;
                c->cnt.domain_mismatch++;
            }
            /* 上面刚解析过一遍，把结果直接交给匹配器。
             *
             * 不填这两个字段的话，dpi_ctx.parsed 是 0，第一个用得上载荷的
             * 匹配器会在 ensure_parsed 里把同一个报文再解析一遍——每个包
             * 两遍 L7 解析，其中一遍的结果直接丢掉。info 与 payload 始终
             * 同源（重组成功时三个字段是整组一起换的），所以直接搬过来
             * 不会错位。 */
            /* ensure_parsed 会把 L7 解析来源记在 info.src；这里已经解析过，
             * 补上同一个值，binary_sig_blocked 的 QUIC 判据才看得到。 */
            info.src = src;
            dctx.info = info;
            dctx.parsed = 1;
            /* 统一成客户端视角：sport=客户端端口 dport=服务端端口 */
            if (to_server) {
                dctx.sport = pi->sport;
                dctx.dport = pi->dport;
            } else {
                dctx.sport = pi->dport;
                dctx.dport = pi->sport;
            }
            memcpy(dctx.src, pi->src.v4, 16);
            memcpy(dctx.dst, pi->dst.v4, 16);
            id = (uint16_t)匹配扫描(&dctx);
            if (dctx.ident)
                ident_used = dctx.ident;
            if (id && dctx.domain[0] && !f->domain[0]) {
                snprintf(f->domain, sizeof(f->domain), "%s", dctx.domain);
                f->domain_src = dctx.domain_src;
            }
            /* 最后一层兜底：[protocols] 的端口 + 载荷形态判据。它最弱——端口
             * 对、载荷长得像就算，所以必须排在 匹配扫描 之后，只在前面的
             * 域名/IP/JA3/hooker/扩展名全都没认出应用时才用。放在前面会把
             * 标准端口上的正常流量误判成同端口的另一种协议 */
            if (id == APP_UNKNOWN && dctx.payload && dctx.payload_len)
                id = rules_proto_match(c->rf, (uint8_t)f->key.proto,
                                       dctx.dport, dctx.payload, dctx.payload_len);
        }
        if (debug_on(&dbg_dpi, "APPDFI_DEBUG_DPI"))
            fprintf(stderr, "  ident: domain='%s' sni='%s' host='%s' ua='%s' proto=%u dport=%u -> id=%u\n",
                    info.domain, info.sni, info.host, info.ua,
                    (unsigned)f->key.proto, to_server ? pi->dport : pi->sport, id);
        /* 兜底协议归因：细判据全部未中时，按传输层形态归入字典里的系统
         * 兜底应用（面板可见「其它HTTPS」这类兜底协议，与参考面板同口径）。
         * TLS 家族（解析出过 TLS 版本，含 HTTPS 任意端口）→ https(5)；
         * QUIC 长首部解不出 SNI、或 UDP:443 有载荷未中 → quic(63)。
         * 归因走正常成功路径：状态置 IDENTIFIED、trackdst 登记、策略补判
         * 都照常执行——策略对兜底应用同样生效。 */
        if (id == APP_UNKNOWN && pi->payload_len) {
            uint16_t cport = to_server ? pi->dport : pi->sport;
            if (src == IDENT_QUIC ||
                (f->key.proto == 17 && cport == 443 && f->dpi_bytes > 0)) {
                id = APP_FB_QUIC;
                ident_used = IDENT_QUIC;
            } else if (f->tls_version ||
                       (f->key.proto == 6 && cport == 443 && f->dpi_bytes > 0)) {
                id = APP_FB_HTTPS;
                ident_used = IDENT_FALLBACK;
            }
        }
        if (id != APP_UNKNOWN) {
            f->app_id = id;
            f->ident = ident_used;
            f->state = FLOW_IDENTIFIED;
            c->cnt.identified++;
            flow_reasm_free(f);     /* 已识别，重组缓冲不再需要 */
            /* trackdst：把「服务端地址 + 端口」装进关联表，供后续无载荷流继承。
             * 带上端口，否则同一台服务器上的不同服务会互相污染：SSH 连过
             * 某地址之后，去该地址的 HTTP 流会继承 SSH 的归属且无法纠正。
             *
             * IDENT_DNS 不登记：这条流的 app 来自它问的域名，不是它连的服务
             * 器。DNS 服务器是所有域名共用的基础设施，把「114.114.114.114:53
             * → 百度」写进关联表，之后所有自己没识别出来的查询流都会继承百度，
             * 面板上就变成「域名是 github、应用是百度」。DNS 查询流本来就靠
             * qname 识别，不需要继承。
             *
             * 其余门控：兜底应用/兜底识别不写（它们不是具体服务的可靠证据），
             * 规则包 ipcache 列存在时还要求该应用带 APP_F_IPCACHE。 */
            int cache_ok = (pi->ipver == 4 || pi->ipver == 6) &&
                           src != IDENT_PORT && src != IDENT_DNS &&
                           ident_used != IDENT_FALLBACK;
            if (id == APP_FB_HTTPS || id == APP_FB_QUIC || id == APP_FB_SYNACK ||
                id == APP_FB_UNKNOWN80)
                cache_ok = 0;
            if (c->rf && c->rf->has_ipcache_col &&
                !(rules_app_cache_flags(c->rf, id) & APP_F_IPCACHE))
                cache_ok = 0;
            /* 公网主动打进内网且内网无任何回包（单向扫描）不写关联表，避免扫描器复用源端口污染多个目标端口。 */
            if (!to_server && f->bytes_c2s == 0)
                cache_ok = 0;
            if (cache_ok) {
                if (pi->ipver == 4) {
                    ipmap_put(ntohl(*(const uint32_t *)(to_server ? pi->dst.v4
                                                                  : pi->src.v4)),
                              to_server ? pi->dport : pi->sport,
                              id, (uint64_t)ts_ms);
                } else if (pi->ipver == 6) {
                    ipmap_put6(to_server ? pi->dst.v6 : pi->src.v6,
                               to_server ? pi->dport : pi->sport,
                               id, (uint64_t)ts_ms);
                }
            }
            /* 应用识别出来了：首包判定时 app_id 还是 APP_UNKNOWN，
             * 带 --app 条件的规则那一刻根本没机会命中。这里补判一次，
             * 否则「按应用阻断」永远是空配置。pol_done==2 说明首包
             * 已经被拦下，不必再判。 */
            if (c->flow_fn && f->pol_done == 1) {
                c->cnt.rejudged++;
                c->flow_fn(&f->key, f, f->client_is_src, c->flow_ud);
            }
        } else if (f->dpi_bytes > APPDFI_MAX_PAYLOAD) {
            f->state = FLOW_DPI_FAILED;
            flow_reasm_free(f);     /* 放弃识别，释放缓冲 */
        }
    }
}

/* 已识别为微信（559）的 TCP 流，继续看载荷把文件上传/下载细分出来。
 * 0xab 首字节 + 目录标记来自微信文件协议（上传 1_1_5_1_-1 / 下载
 * 1_1_5_2_-1）；明文 POST /cdn/ 是 HTTP 文件上传。只在父应用明确是
 * 微信时触发，APP_UNKNOWN 与其它应用不受影响。 */
static int collect_contains(const uint8_t *p, uint32_t len,
                            const char *needle, size_t nlen)
{
    if (!p || nlen == 0 || (size_t)len < nlen)
        return 0;
    for (uint32_t i = 0; i + nlen <= len; i++)
        if (memcmp(p + i, needle, nlen) == 0)
            return 1;
    return 0;
}

static void reclassify_wechat_file(struct collector *c, struct flow *f,
                                   const struct pkt_info *pi)
{
    if (!f || !pi || f->key.proto != 6 || f->app_id != 559 ||
        !pi->payload || pi->payload_len == 0)
        return;
    uint16_t child = 0;
    if (pi->payload[0] == 0xab) {
        if (collect_contains(pi->payload, pi->payload_len,
                             "1_1_5_1_-1", 10))
            child = 2617;
        else if (collect_contains(pi->payload, pi->payload_len,
                                  "1_1_5_2_-1", 10))
            child = 2618;
    } else if (collect_contains(pi->payload, pi->payload_len,
                                "POST /cdn/", 10)) {
        child = 2617;
    }
    if (!child)
        return;
    /* 与应用识别一样先撤旧应用的 live 维度，末尾 sync 会按子应用重记。 */
    stats_live_flow_release(c->st, f);
    f->app_id = child;
    f->ident = IDENT_PAYLOAD;
}

/* ---- 主应用流方向 16 倍细分 ----
 *
 * 一条流已经识别出「微信文件其它 / QQ 文件传输其它 / 云盘 / 云之家 /
 * TeamViewer 其它」这类父应用后，累计字节够大且某一方向绝对占优（>16 倍）
 * 时，按父应用精确细分为上传/下载子应用。门槛取 64 KiB，避免握手/控制
 * 小包被方向比例误伤；只对映射表中列出的已识别父应用触发，APP_UNKNOWN
 * 与其它应用一律不动。
 *
 * 修改 f->app_id 前必须先释放旧应用的 live 维度（release 按当前 app_id
 * 减计数），本包末尾的 stats_live_flow_sync 再按新应用重记；否则旧应用
 * live 永远多 1、子应用 release 时被减成负值。 */
#define DIR_REFINE_MIN_BYTES 65536ull
#define DIR_REFINE_FACTOR    16ull

static int bytes_more_than_16x(uint64_t big, uint64_t small)
{
    if (big <= small)
        return 0;
    /* 避免 small * 16 溢出；small 超过 UINT64_MAX/16 时 big 不可能
     * 严格大于它的 16 倍。 */
    if (small > (~(uint64_t)0) / DIR_REFINE_FACTOR)
        return 0;
    return big > small * DIR_REFINE_FACTOR;
}

/* upload=1 取上传子应用，upload=0 取下载子应用；无对应子应用返回 0。 */
static uint16_t direction_child(uint16_t parent, int upload)
{
    switch (parent) {
    case 2619: /* 微信文件其它 */
        return upload ? 2617 : 2618;
    case 2631: /* QQ 文件传输其它 */
        return upload ? 2629 : 2630;
    case 2608: /* 云之家 */
        return upload ? 2626 : 2627;
    case 1013: /* 蓝奏云 */
        return upload ? 2095 : 0;
    case 661:  /* 百度云盘 */
        return upload ? 2096 : 0;
    case 532:  /* 移动云 */
        return upload ? 2097 : 0;
    case 673:  /* 腾讯微云 */
        return upload ? 2098 : 0;
    case 726:  /* 阿里云盘 */
        return upload ? 2099 : 0;
    case 956:  /* 夸克云盘 */
        return upload ? 2100 : 0;
    case 769:  /* iCloud */
        return upload ? 2102 : 0;
    case 107:  /* DropBox（规则包 [apps] 父应用；子应用 2103 为上传） */
        return upload ? 2103 : 0;
    case 478:  /* TeamViewer 其它：上行=被控端送画面，下行=主控端收画面 */
        return upload ? 2555 : 2554;
    default:
        return 0;
    }
}

static void refine_tcp_direction(struct collector *c, struct flow *f)
{
    if (!c || !f || f->key.proto != 6 || f->state != FLOW_IDENTIFIED ||
        f->app_id == APP_UNKNOWN)
        return;
    if (f->bytes_c2s + f->bytes_s2c < DIR_REFINE_MIN_BYTES)
        return;
    int upload = bytes_more_than_16x(f->bytes_c2s, f->bytes_s2c);
    int download = bytes_more_than_16x(f->bytes_s2c, f->bytes_c2s);
    if (!upload && !download)
        return;
    uint16_t child = direction_child(f->app_id, upload);
    if (!child || child == f->app_id)
        return;
    /* 先把旧 app 的实时计数精确释放，末尾统一 sync 到新 app。 */
    stats_live_flow_release(c->st, f);
    f->app_id = child;
}

/* 判断 IPv6 地址是否为未指定地址 ::（16 字节全零）。 */
static int addr6_is_unspec(const uint8_t *a)
{
    for (int i = 0; i < 16; i++)
        if (a[i])
            return 0;
    return 1;
}

void collector_feed(struct collector *c, const uint8_t *buf, uint32_t caplen,
                    uint32_t wirelen, int64_t ts_ms, int dlt)
{
    struct pkt_info pi;
    if (pkt_parse(buf, caplen, wirelen, ts_ms, dlt, &pi) != 0) {
        c->cnt.parse_fail++;
        return;
    }
    /* 过滤纯 IPv6 链路本地组播控制报文（ICMPv6 的 ND/MLD 等）：
     * 局域网里的虚拟机/IoT 会周期性发 RS/RA/NS/NA/MLD，源地址只有
     * fe80::/10 或未指定地址 ::，目的地址在 ff00::/8。这类报文不承载
     * 用户流量，却会在设备表里给源地址建条目，生成没有真实 IP 的幽灵
     * 设备。只拦源为链路本地/未指定、目的为组播的 ICMPv6，不影响
     * IPv4、公网/ULA IPv6 与应用层组播（如 2299 多媒体 UDP）的统计。 */
    if (pi.ipver == 6 && pi.proto == 58 && pi.dst.v6[0] == 0xff &&
        ((pi.src.v6[0] == 0xfe && (pi.src.v6[1] & 0xc0) == 0x80) ||
         addr6_is_unspec(pi.src.v6)))
        return;
    c->cnt.pkts++;
    c->cnt.bytes += wirelen;
    /* DNS 超时只在有包推进时扫描；放在解析失败之后、建流之前，超时
     * 记录不依赖流表是否还有这条查询流。每秒最多一次。 */
    if (c->logx && logx_on(c->logx, LOGX_DNS))
        dns_pending_sweep(c, ts_ms);
    /* 纯 SYN 与 SYN-ACK 分开记：只统计 SYN 的话，重传的 SYN 也会被算进去，
     * 分不清"发起多"还是"建连失败多"。tcp_flags 由 pkt_parse 填好。 */
    if (pi.proto == 6 && (pi.tcp_flags & 0x02)) {
        if (pi.tcp_flags & 0x10)
            c->cnt.synack_pkts++;
        else
            c->cnt.syn_pkts++;
    }

    /* 设备方向：本网设备那一端视为客户端。
     * 判据走 stats_is_local——地址段之外还认本地邻居表，否则家宽 IPv6 的
     * 终端全是运营商全局地址，会被当成外网对端，设备视图整个空掉。 */
    int src_priv = stats_is_local(c->st, pi.ipver, &pi.src);
    int dst_priv = stats_is_local(c->st, pi.ipver, &pi.dst);

    /* 客户端 = 本包的内网侧；两端同类时取源端 */
    const void *client = NULL;
    if (src_priv)
        client = (const void *)pi.src.v4;
    else if (dst_priv)
        client = (const void *)pi.dst.v4;

    /* 方向：源是客户端即"发往服务器" */
    int to_server = (client && client == (const void *)pi.src.v4) ? 1 : 0;

    struct tuple key;
    pkt_to_tuple(&pi, &key);
    /* 统一用规范化后的五元组建流：f->key 即规范方向，
     * client_is_src 表示"规范 src 是客户端"，两者语义一致 */
    tuple_canonicalize(&key);

    bool created = false;
    struct flow *f = flow_get_or_create(c->flows, &key, ts_ms, &created);
    if (!f)
        return;

    /* 记录本流是否见过 TCP SYN/SYN+ACK（两个方向都算）。中流接入的流
     * 永远见不到 SYN，binary_sig_blocked 据此不参与二进制判据。 */
    if (key.proto == 6 && (pi.tcp_flags & 0x02))
        f->tcp_saw_syn = 1;

    size_t alen = key.ipver == 4 ? 4 : 16;
    if (created) {
        f->client_is_src = client
            ? (memcmp(key.src.v4, client, alen) == 0 ? 1 : 0)
            : 1;
        f->state = FLOW_NEW;
        f->first_seen = ts_ms;
        f->app_id = APP_UNKNOWN;
        f->domain[0] = 0;
        f->domain_src = DOMAIN_SRC_NONE;
        f->pol_done = 0;
        f->vlan = pi.has_vlan ? pi.vlan : 0;
        /* 首包判定。放在这里而不是识别之后： hooker_policy
         * 挂在 FLOWSCAN 槽，也是首包时机。 */
        if (c->flow_fn)
            c->flow_fn(&key, f, f->client_is_src, c->flow_ud);
    }

    /* TCP 握手完成判定：客户端发出的「纯 ACK」是三次握手的第三包，也是
     * 之后每个数据包的形态。只发 SYN 的连接（扫描、被拒、目标不可达）永远
     * 等不到这一包，就按 tcpsetup_ttl 老化，不必占着 tcpflow_ttl。
     * 只看客户端方向：服务端回的 SYN+ACK / RST+ACK 都带 ACK，用它判定会把
     * 被拒绝的连接误当成建立成功。 */
    if (key.proto == 6) {
        if (flow_tcp_stage(f, pi.tcp_flags, to_server, pi.payload_len))
            flow_resched(c->flows, f);
        /* 会话质量采样：握手时延、重传、MSS。放在方向判定之后、
         * 记账之前——它只读报文头，不依赖识别结果。 */
        flow_quality_track(f, pi.tcp_flags, to_server, pi.tcp_seq,
                           pi.payload_len, pi.tcp_mss, ts_ms);
    }

    /* 已旁路流的普通包不进用户态；ringbuf 只送 TCP FIN/RST 这种收尾信号，
     * 而这些包在 acct_map 里已经计过一次。这里对它们不再直接累加，等
     * acct_sync_flow 按差值补，避免每个 TCP 流末尾多算一个包。 */
    if (!(f->acct_offloaded && key.proto == 6 && (pi.tcp_flags & 0x05))) {
        if (to_server) {
            f->bytes_c2s += wirelen;
            f->pkts_c2s++;
        } else {
            f->bytes_s2c += wirelen;
            f->pkts_s2c++;
        }
    }
    /* 更新 last_seen 并重挂时间轮（不能直接写 f->last_seen，否则滞留旧桶） */
    flow_touch(c->flows, f, ts_ms);

    /* 设备流量记账 */
    if (client) {
        stats_dev_account(c->st, key.ipver, client, to_server ? 0 : 1, wirelen, ts_ms);
        if (pi.has_vlan)
            stats_dev_note_vlan(c->st, key.ipver, client, pi.vlan);
        /* 客户端 SYN 的 TTL 采样（P2-⑪ 诊断列）：只在"客户端发起的 SYN"
         * 上累计——SYN-ACK 的 TTL 是服务端的，方向门必须先过。 */
        if (to_server && key.proto == 6 && (pi.tcp_flags & 0x02) &&
            !(pi.tcp_flags & 0x10))
            stats_dev_syn_ttl(c->st, key.ipver, client, pi.ttl, ts_ms);
    }

    /* 新建流时增活跃连接数；销毁时在 settle_cb 里减。
     * 这样不必每秒遍历整个流池重算。 */
    if (created && client)
        stats_conn_delta(c->st, key.ipver, client, +1);

    /* DNS 日志要看应答码与 A 记录，那些只在响应方向上，而响应方向的流
     * 早就识别完了。所以这一句不能放在下面的"未识别才解析"分支里。
     * 查询方向单独发一条 direction=query；两边用 dns_id 等字段配对。 */
    dns_sniff_query(c, f, &pi);
    dns_sniff_response(c, f, &pi);

    /* DPI：新流或有载荷且未识别 */
    if (f->state != FLOW_IDENTIFIED)
        try_identify(c, f, &pi, to_server, ts_ms);

    /* 关联继承放在识别之后。
     * 这一段原先在识别之前，本包只要带 SNI 也会先被继承命中：同一目的
     * IP:443 上，第二条流不管自己声明的域名是什么，都直接拿到第一条的
     * 归属，识别流程根本不会被执行。行为上表现为一个 CDN 地址上所有站点
     * 都被算成第一个访问到的应用。放到识别之后，"无载荷或无 SNI 的跟随
     * 流才继承"这层意思才成立。
     *
     * 判据是 f->domain 而不是"未识别"：自己带着 SNI / Host / DNS qname 却
     * 一条判据都没命中的流，属于"认不出"，不属于"跟随流"。让它继承，等于把
     * 同一目的地址上另一条流的归属搬到它头上——内网代理/网关这类一个地址承载
     * 很多站点的地方必然错位：面板上出现「域名是 openpgpkey.archlinux.org、
     * 应用是百度」，源头是同地址上一条 www.baidu.com 的流。f->domain 只由
     * 本条流自己的载荷解析得到（payload_best_domain，长度与 IP 字面量都过滤过），
     * 有值就不该借别人的归属。 */
    if (f->state != FLOW_IDENTIFIED && !f->domain[0] &&
        (key.proto == 6 || key.proto == 17) &&
        (to_server || f->bytes_c2s > 0)) {
        uint16_t inherited = 0;
        if (pi.ipver == 4) {
            const void *srv = to_server ? (const void *)pi.dst.v4
                                        : (const void *)pi.src.v4;
            inherited = ipmap_get(ntohl(*(const uint32_t *)srv),
                                  to_server ? pi.dport : pi.sport,
                                  (uint64_t)ts_ms);
        } else if (pi.ipver == 6) {
            const void *srv = to_server ? (const void *)pi.dst.v6
                                        : (const void *)pi.src.v6;
            inherited = ipmap_get6(srv, to_server ? pi.dport : pi.sport,
                                   (uint64_t)ts_ms);
        }
        if (inherited) {
            f->app_id = inherited;
            f->ident = IDENT_IPMAP;
            f->state = FLOW_IDENTIFIED;
            c->cnt.identified++;
            /* 继承出来的应用同样要再判一次策略。上一版只在
             * try_identify 里补判，继承这条路上漏了：首包判定时 app 还是
             * APP_UNKNOWN，带 --app 的规则那一刻匹配不上；继承把 app 填好
             * 之后不再有第二判，流就永远停在"识别出来了但没进通道/没被断"。
             * 实测表现是「按应用限速只对配置重载那一刻活着的流生效」——
             * 重载会把活跃流整表重判一遍，看着像好了，之后新起的连接全部
             * 不进通道（chn_map 里没有它们的键，bpf_marked 也不再涨）。
             * 判据与 try_identify 那处一致：只对还没判死的流补判，
             * pol_done==2 说明首包已被拦下，不必再判。 */
            if (c->flow_fn && f->pol_done == 1) {
                c->cnt.rejudged++;
                c->flow_fn(&f->key, f, f->client_is_src, c->flow_ud);
            }
        }
    }

    /* 已识别微信流里的文件上传/下载细分（按载荷），再按方向细分。 */
    reclassify_wechat_file(c, f, &pi);
    /* 主应用 16 倍方向细分：必须在 live sync 之前改 app_id，才能让
     * 本包末尾的 sync 把增量记到新子应用上。 */
    refine_tcp_direction(c, f);

    /* 分类已完成且流已有足够包量：尝试挂到 TCX 只读统计旁路。放在
     * live sync 之前，后续包就能由内核记账、用户态按差值同步。 */
    acct_maybe_offload(c, f);

    /* 识别结果可能在本包才补齐：把新出现的 app/domain 维度补记到实时
     * 计数。已记过的位直接跳过，正常包只多几条分支。 */
    stats_live_flow_sync(c->st, f);

    /* 周期老化 + 连接数快照（时间基准统一为抓包时间戳） */
    if (c->last_sweep == 0)
        c->last_sweep = ts_ms;
    if (ts_ms - c->last_sweep >= c->o.sweep_ms) {
        flow_expire_proto(c->flows, ts_ms, c->o.tcp_idle_ms, c->o.udp_idle_ms,
                          c->o.tcp_setup_ms, c->o.tcp_syn_ms, c->o.tcp_fin_ms,
                          c->o.icmp_idle_ms, settle_cb, c);
        c->last_sweep = ts_ms;
    }
}

#ifndef APPDFI_NO_PCAP
/* pcap 与 eBPF ringbuf 共用的单包入口：更新抓包时间跨度后喂给解析器。 */
static void process_raw_pkt(struct collector *c, const uint8_t *data,
                            uint32_t cap_len, uint32_t wire_len, int64_t ts_ms)
{
    if (c->first_ts == 0)
        c->first_ts = ts_ms;
    c->last_ts = ts_ms;
    collector_feed(c, data, cap_len, wire_len, ts_ms, c->dlt);
}

/* pcap 回调 */
static void pcap_cb(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes)
{
    struct collector *c = (struct collector *)user;
    if (c->stop) {
        pcap_breakloop(c->pcap);
        return;
    }
    if (c->dump)
        pcap_dump((u_char *)c->dump, h, bytes);
    int64_t ts = (int64_t)h->ts.tv_sec * 1000 + h->ts.tv_usec / 1000;
    process_raw_pkt(c, bytes, h->caplen, h->len, ts);
}

/* eBPF ringbuf 回调：记录里是完整以太网帧（TCX 挂在 br-lan）。方向由
 * 报文本身决定，dir 只作诊断。ts_ns 来自 bpf_ktime_get_ns 的单调时钟，
 * 加打开时算好的偏移还原成与 pcap 路径一致的 epoch 毫秒。 */
static void acct_pkt_cb(const uint8_t *data, uint32_t cap_len,
                        uint32_t wire_len, uint64_t ts_ns, uint32_t dir, void *ud)
{
    struct collector *c = ud;
    (void)dir;
    if (!c || c->stop || !data || cap_len == 0)
        return;
    int64_t ts_ms = c->acct_ts_off_ms + (int64_t)(ts_ns / 1000000ULL);
    process_raw_pkt(c, data, cap_len, wire_len, ts_ms);
}
#endif

static struct collector *g_cur;

/* 信号唤醒用 eventfd：空闲时主循环阻塞在 poll() 上，只有靠它才能在
 * 收到 SIGHUP/SIGINT/SIGTERM/SIGALRM 后立刻醒来。信号处理器里只做
 * async-signal-safe 的 write，避免信号落在"检查标志"与"poll"之间的竞态。 */
static int g_sig_efd = -1;

/* SIGHUP 只置标志，真正的重载在主循环里做：信号处理器里不能分配内存，
 * 而重载策略要 malloc */
static volatile sig_atomic_t g_reload;

static void on_signal(int sig)
{
    if (g_sig_efd >= 0) {
        uint64_t v = 1;
        (void)write(g_sig_efd, &v, sizeof(v));
    }
    if (sig == SIGHUP) {
        g_reload = 1;
        return;
    }
    if (g_cur) {
        g_cur->stop = 1;
#ifndef APPDFI_NO_PCAP
        if (g_cur->pcap)
            pcap_breakloop(g_cur->pcap);
#endif
    }
}

#ifdef APPDFI_NO_PCAP
int collector_run(struct collector *c)
{
    (void)c;
    return -1;
}
#else
/* libpcap 的 DLT 值 → 内部枚举。
 *
 * **不能把 pcap_datalink() 的返回值直接传给 pkt_parse**：DLT_RAW 在 Linux 上
 * 是 12、DLT_NULL 是 0，而内部枚举用的是 2 和 3，混用会让所有非以太网链路
 * 静默丢包——PPPoE 拨号、tun、gre 接口全部零统计，且没有任何报错。
 * 这里用 libpcap 的条件编译常量转换，跨平台取值才对。
 *
 * 返回 -1 表示不支持的链路层，调用方必须报错而不是继续跑。 */
static int pkt_dlt_from_pcap(int dlt)
{
    switch (dlt) {
    case DLT_EN10MB:
        return PKT_DLT_ETHERNET;
    case DLT_RAW:
        return PKT_DLT_RAW_IP;
    case DLT_NULL:
#if defined(DLT_LOOP) && DLT_LOOP != DLT_NULL
    case DLT_LOOP:
#endif
        return PKT_DLT_NULL;
    case DLT_LINUX_SLL:
        return PKT_DLT_LINUX_SLL;
    default:
        return -1;
    }
}

/* 在线主循环下一次定时事件还要等多久（毫秒）。-1 = 没有定时事件，可以
 * 一直阻塞到 fd 可读。tick 与 report 共用一次取时，避免一轮取两遍。 */
static int online_wait_timeout_ms(const struct collector *c)
{
    int timeout_ms = -1;

    if (c->tick_fn || (c->o.report_s > 0 && c->report_fn)) {
        int64_t now = appdpi_mono_ms();
        int64_t wait = INT64_MAX;

        if (c->tick_fn) {
            int64_t rem = c->last_tick + 200 - now;

            if (rem < wait)
                wait = rem;
        }
        if (c->o.report_s > 0 && c->report_fn) {
            int64_t rem = c->last_report +
                          (int64_t)c->o.report_s * 1000 - now;

            if (rem < wait)
                wait = rem;
        }
        if (wait <= 0)
            timeout_ms = 0;
        else if (wait > INT_MAX)
            timeout_ms = INT_MAX;
        else
            timeout_ms = (int)wait;
    }
    return timeout_ms;
}

int collector_run(struct collector *c)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    /* dump 必须在 pcap 句柄建好之后开：pcap_dump_open 要拿链路类型与
     * 快照长度写文件头，句柄没起来就写不出合法的 pcap */
    if (c->o.pcap_file) {
        c->pcap = pcap_open_offline(c->o.pcap_file, errbuf);
        if (!c->pcap) {
            LOGE("打开 pcap 失败: %s", errbuf);
            return -1;
        }
    } else {
        if (!c->o.iface) {
            LOGE("未指定网卡或 pcap 文件");
            return -1;
        }
        /* 在线模式优先试 TCX 只读统计旁路。--dump 要用 libpcap 的 dumper
         * 写链路类型/快照头，旁路路径没有 pcap 句柄，此时直接走 pcap。
         * 打开失败（内核不支持、无权限、目标文件缺失）都只是回退，不致命。 */
        if (c->o.ebpf_acct && !(c->o.dump_file && c->o.dump_file[0])) {
            char err[256] = "";

            c->bpf_acct = bpf_acct_open(c->o.iface, NULL, err, sizeof(err));
            if (c->bpf_acct) {
                c->dlt = PKT_DLT_ETHERNET;
                struct timespec rt = { 0 }, mono = { 0 };

                clock_gettime(CLOCK_REALTIME, &rt);
                clock_gettime(CLOCK_MONOTONIC, &mono);
                c->acct_ts_off_ms =
                    (int64_t)rt.tv_sec * 1000 + rt.tv_nsec / 1000000 -
                    ((int64_t)mono.tv_sec * 1000 + mono.tv_nsec / 1000000);
                LOGI("eBPF 统计旁路已启用：%s（采集模式：ebpf）", c->o.iface);
            } else {
                LOGI("eBPF 统计旁路未启用（%s），自动回退 libpcap", err);
            }
        }
        if (!c->bpf_acct) {
            c->pcap = pcap_create(c->o.iface, errbuf);
            if (!c->pcap) {
                LOGE("pcap_create 失败: %s", errbuf);
                return -1;
            }
            /* 参数必须在 pcap_activate 之前设置，否则不生效。
             * 不再开 immediate_mode：它强制逐包交付，CPU 占用高且无必要。 */
            if (pcap_set_snaplen(c->pcap, c->o.snaplen) != 0 ||
                pcap_set_promisc(c->pcap, c->o.promisc) != 0 ||
                pcap_set_timeout(c->pcap, 100) != 0) {
                LOGE("配置网卡参数失败: %s", pcap_geterr(c->pcap));
                return -1;
            }
            /* 8MB 内核缓冲：批量化交付，降低唤醒频率；失败只告警，不致命 */
            if (pcap_set_buffer_size(c->pcap, 8 * 1024 * 1024) != 0)
                LOGW("设置抓包缓冲失败（继续用默认值）: %s",
                     pcap_geterr(c->pcap));
            if (pcap_activate(c->pcap) < 0) {
                LOGE("激活网卡失败: %s", pcap_geterr(c->pcap));
                return -1;
            }
        }
    }
    if (c->pcap) {
        int pl = pcap_datalink(c->pcap);
        int idlt = pkt_dlt_from_pcap(pl);
        if (idlt < 0) {
            LOGE("不支持的链路层类型 DLT=%d；已支持以太网(%d)、裸 IP(%d)、"
                 "loopback(%d)、Linux cooked(%d)。"
                 "抓 WAN 请指定 pppoe-wan 等点对点接口，不要抓物理口。",
                 pl, DLT_EN10MB, DLT_RAW, DLT_NULL, DLT_LINUX_SLL);
            return -1;
        }
        c->dlt = idlt;
    }

    /* 留现场：把同样的包再写一份 pcap。放在链路层检查之后、主循环之前，
     * 这样写出的文件一定是我们认识的 DLT */
    if (c->o.dump_file && c->o.dump_file[0]) {
        if (!c->pcap) {
            LOGE("打开 dump 文件失败: 当前未启用 libpcap 抓包");
            return -1;
        }
        c->dump = pcap_dump_open(c->pcap, c->o.dump_file);
        if (!c->dump) {
            LOGE("打开 dump 文件失败: %s", pcap_geterr(c->pcap));
            return -1;
        }
    }

    g_cur = c;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
    /* 重载用 SIGHUP：init 脚本的 reload 和面板改完配置都走它 */
    sigaction(SIGHUP, &sa, NULL);
    if (c->o.duration_s > 0)
        alarm((unsigned)c->o.duration_s);

    /* 离线 pcap 一次跑完，没有周期报告的必要；在线抓包用事件驱动循环，
     * 让重载、tick 与周期报告能按时插入。 */
    int rc = 0;
    if (c->o.pcap_file) {
        rc = pcap_loop(c->pcap, 0, pcap_cb, (u_char *)c);
        if (rc == PCAP_ERROR)
            LOGE("pcap_loop: %s", pcap_geterr(c->pcap));
    } else {
        g_sig_efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (g_sig_efd < 0)
            LOGW("创建信号唤醒 eventfd 失败，空闲等待退化为定时轮询: %s",
                 strerror(errno));
        c->last_report = appdpi_mono_ms();
        if (c->bpf_acct) {
            /* TCX 统计旁路主循环：ringbuf 与信号各占一个可读 fd。
             * ringbuf 每次最多取 512 条；空了就睡到下一个定时事件或信号。
             * 周期报告前先把 acct_map 的增量补进 flow，报告看到的是最新值。 */
            int acct_fd = bpf_acct_fd(c->bpf_acct);

            while (!c->stop) {
                if (c->loop_fn)
                    c->loop_fn(c->loop_ud);
                int got = bpf_acct_drain(c->bpf_acct, 512, acct_pkt_cb, c);

                if (got <= 0 && !c->stop && !g_reload) {
                    int timeout_ms = online_wait_timeout_ms(c);

                    if (g_sig_efd < 0 &&
                        (timeout_ms < 0 || timeout_ms > 200))
                        timeout_ms = 200;
                    struct pollfd pfds[2];

                    pfds[0].fd = acct_fd;
                    pfds[0].events = POLLIN;
                    pfds[0].revents = 0;
                    pfds[1].fd = g_sig_efd;
                    pfds[1].events = POLLIN;
                    pfds[1].revents = 0;
                    /* EINTR 说明有信号，直接回到循环顶部检查标志 */
                    if (poll(pfds, 2, timeout_ms) > 0 &&
                        g_sig_efd >= 0 && (pfds[1].revents & POLLIN)) {
                        uint64_t v;

                        (void)read(g_sig_efd, &v, sizeof(v));
                    }
                }
                /* 从这里到下一次 drain 是采集线程"不在收包"的那一段 */
                int64_t gap_t0 = appdpi_mono_us();

                if (g_reload) {
                    g_reload = 0;
                    if (c->reload_fn)
                        c->reload_fn(c->reload_ud);
                }
                if (c->tick_fn || (c->o.report_s > 0 && c->report_fn)) {
                    int64_t now = appdpi_mono_ms();

                    if (c->tick_fn && now - c->last_tick >= 200) {
                        c->last_tick = now;
                        c->tick_fn(c->tick_ud);
                    }
                    if (c->o.report_s > 0 && c->report_fn &&
                        now - c->last_report >=
                            (int64_t)c->o.report_s * 1000) {
                        c->last_report = now;
                        collector_acct_sync(c);
                        c->report_fn(c->report_ud);
                    }
                }
                if (gap_t0) {
                    int64_t gap = appdpi_mono_us() - gap_t0;

                    if (gap > 0 && (uint64_t)gap > c->cnt.max_gap_us)
                        c->cnt.max_gap_us = (uint64_t)gap;
                }
            }
        } else {
            /* 非阻塞读 + 事件驱动等待。pcap_set_timeout 设的块超时在部分设备上
             * 并不触发（loopback 上实测：完全空闲时 dispatch 一次都不返回），
             * 后果是改完策略点保存要等到下一个包才重载、面板快照也停更。
             * 非阻塞后空读一次就回到下面的重载与报告；空闲时用 poll() 同时
             * 等抓包 fd、信号 eventfd 与下一个定时事件，不再固定轮询。
             * 信号 eventfd 让 SIGHUP/SIGINT 能立刻打断等待。 */
            {
                char eb[PCAP_ERRBUF_SIZE];

                eb[0] = '\0';
                if (pcap_setnonblock(c->pcap, 1, eb) != 0)
                    LOGW("切非阻塞读失败，空闲时重载会延迟：%s", eb);
            }
            /* 在线抓包的 selectable fd：poll 等它可读说明有包，醒来直接 dispatch */
            int pfd_pcap = pcap_get_selectable_fd(c->pcap);
            int idle_us = 2000;

            while (!c->stop) {
                /* 每批最多 512 个包就返回一次，减少高吞吐下的循环取时开销；
                 * 否则 pcap_dispatch(-1) 会一直读到超时才回来，周期报告和老化
                 * 都得不到执行机会。返回值 -2 是 pcap_breakloop 打断
                 * （SIGHUP/SIGTERM 路径），不是错误，别当失败处理。 */
                if (c->loop_fn)
                    c->loop_fn(c->loop_ud);
                rc = pcap_dispatch(c->pcap, 512, pcap_cb, (u_char *)c);
                if (rc == PCAP_ERROR) {
                    LOGE("pcap_dispatch: %s", pcap_geterr(c->pcap));
                    break;
                }
                if (rc > 0) {
                    idle_us = 2000;
                } else if (rc == 0 && !c->stop && !g_reload) {
                    if (pfd_pcap >= 0) {
                        /* 距离下一个定时事件还有多少毫秒：两者皆无则一直等，
                         * 到期或过期就不阻塞（0）。 */
                        int timeout_ms = online_wait_timeout_ms(c);
                        struct pollfd pfds[2];
                        nfds_t nfds = 0;

                        pfds[nfds].fd = pfd_pcap;
                        pfds[nfds].events = POLLIN;
                        pfds[nfds].revents = 0;
                        nfds++;
                        if (g_sig_efd >= 0) {
                            pfds[nfds].fd = g_sig_efd;
                            pfds[nfds].events = POLLIN;
                            pfds[nfds].revents = 0;
                            nfds++;
                        } else if (timeout_ms < 0 || timeout_ms > 200) {
                            /* 没有 eventfd 时信号唤不醒 poll，最多睡 200ms
                             * 回来看一次标志，作为退化路径 */
                            timeout_ms = 200;
                        }
                        /* EINTR 说明有信号，直接回到循环顶部检查标志 */
                        if (poll(pfds, nfds, timeout_ms) > 0 && nfds > 1 &&
                            (pfds[1].revents & POLLIN)) {
                            uint64_t v;
                            (void)read(g_sig_efd, &v, sizeof(v));
                        }
                    } else {
                        /* 平台不提供 selectable fd，保留退避休眠兜底 */
                        usleep((useconds_t)idle_us);
                        if (idle_us < 50000)
                            idle_us += 2000;
                    }
                }
                /* 从这里到下一次 dispatch 是采集线程"不在收包"的那一段：
                 * 重载、200 ms tick、周期报告全在里面。8 MB 环在 2.5G 上只能
                 * 吸收 26.8 ms，超过就会变成 meta.pcap_drop。记下峰值，
                 * 解耦前后用同一个数比较。
                 *
                 * 空闲时的 usleep 不算停采（没有包要收），所以计时从它之后
                 * 才开始。离线回放没有实时停采，不计。 */
                int64_t gap_t0 = appdpi_mono_us();

                /* 重载放在 dispatch 之间做：此刻不在 pcap_cb 里，替换策略
                 * 指针不会撞上正在判定的流 */
                if (g_reload) {
                    g_reload = 0;
                    if (c->reload_fn)
                        c->reload_fn(c->reload_ud);
                }
                /* tick 与 --report 解耦：执行层要靠它把阻断元素推到内核。
                 *
                 * 两个计时器共用一次取时：同一轮 dispatch 之后它们可能都要触发，
                 * 原来各取一次。取时走 vDSO 不算贵，但一轮取两遍没有任何意义，
                 * 而且两个回调看到的时间戳还会差几微秒。 */
                if (c->tick_fn || (c->o.report_s > 0 && c->report_fn)) {
                    int64_t now = appdpi_mono_ms();

                    if (c->tick_fn && now - c->last_tick >= 200) {
                        c->last_tick = now;
                        c->tick_fn(c->tick_ud);
                    }
                    if (c->o.report_s > 0 && c->report_fn &&
                        now - c->last_report >=
                            (int64_t)c->o.report_s * 1000) {
                        c->last_report = now;
                        collector_acct_sync(c);
                        c->report_fn(c->report_ud);
                    }
                }
                if (gap_t0) {
                    int64_t gap = appdpi_mono_us() - gap_t0;

                    if (gap > 0 && (uint64_t)gap > c->cnt.max_gap_us)
                        c->cnt.max_gap_us = (uint64_t)gap;
                }
            }
        }
        if (g_sig_efd >= 0) {
            close(g_sig_efd);
            g_sig_efd = -1;
        }
    }

    /* 收尾前把环丢包打一行：长时间跑下来这个数涨了，就是采集线程被报告、
     * 执行层或重载停久了，与网卡无关。离线回放没有内核环，跳过 */
    if (!c->o.pcap_file && c->pcap) {
        struct pcap_stat ps;
        memset(&ps, 0, sizeof(ps));
        if (pcap_stats(c->pcap, &ps) == 0)
            LOGI("抓包统计: drop=%u ifdrop=%u", (unsigned)ps.ps_drop,
                 (unsigned)ps.ps_ifdrop);
    }

    /* 收尾：先刷新活跃连接数快照，再结算所有剩余流 */
    int64_t t = c->last_ts > 0 ? c->last_ts : appdpi_mono_ms();
    /* 离线回放没有"下一个包"来触发 sweep，收尾时把仍等待应答的查询
     * 全部标成 timeout；否则 pcap 里的无响应查询会静默消失。 */
    dns_pending_flush(c);
    uint32_t n_exp = flow_expire_cb(c->flows, t + 1, 0, settle_cb, c);
    if (debug_on(&dbg_settle, "APPDFI_DEBUG_SETTLE"))
        fprintf(stderr, "shutdown: expired=%u pool=%u remains=%u\n",
                n_exp, c->flows->pool_size, c->flows->count);
    return 0;
}

#endif

void collector_set_flow_cb(struct collector *c, collect_flow_cb fn, void *ud)
{
    if (!c)
        return;
    c->flow_fn = fn;
    c->flow_ud = ud;
}

void collector_set_tick_cb(struct collector *c, void (*fn)(void *ud), void *ud)
{
    if (!c)
        return;
    c->tick_fn = fn;
    c->tick_ud = ud;
}

void collector_set_report_cb(struct collector *c, collector_report_fn fn, void *ud)
{
    if (!c)
        return;
    c->report_fn = fn;
    c->report_ud = ud;
}

void collector_stop(struct collector *c)
{
#ifdef APPDFI_NO_PCAP
    (void)c;
#else
    if (c && c->pcap)
        pcap_breakloop(c->pcap);
#endif
}
