/* SPDX-License-Identifier: GPL-2.0-only */
#include "stats.h"
#include "facts.h"
#include "urlpack.h"
#include "flow.h"
#include "netseg.h"
#include "pkt.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* 疑似分发节点池容量（P2-⑨）：4096 槽，与 ipmap 同量级 */
#define PCDN_POOL_CAP 4096

#define APP_SLOTS    2048u
#define DOMAIN_SLOTS 4096u
#define PEER_SLOTS   8192u
/* 4096 槽 x 约 48 字节 ≈ 200 KB。应用基数有界（1622 条），
 * 一台设备不可能触到上限，槽数按设备数 x 应用数留余量即可。 */
/* 一台设备用了几个应用就占几条，与设备是一对多。按设备表的规模取同样的
 * 槽数：4096 槽在两千台设备的规模下就会先于设备表溢出，表现为某几台设备
 * 的应用列表毫无规律地少几项。每条 40 字节，翻到 16384 是 640 KB。 */
#define DEV_APP_SLOTS 16384u
#define CONN_SLOTS   4096u
/* 实时连接计数：端口是 16 位，直接数组；组合维度（app×domain 等）用
 * 开放寻址哈希表，重算只插入不删除，表满时新键丢弃（计数少算，不误加）。 */
#define LIVE_PORT_MAX 65536u
#define LIVE_KV_CAP   (1u << 17)

struct live_kv {
    uint64_t key;
    uint32_t count;
    uint8_t  used;
};
#define DOMAIN_MAXLEN 96
/* port/domain 的“哪些设备用过”关系表。只记关系、不记流量；计数存在对应的
 * 累计行上（port_stat.devs / domain_stat.dev_count）。容量按家用/小办公规模
 * 取固定值，表满时新关系不计数，不伪造设备数。 */
#define PORT_DEV_CAP 32768u
#define DOM_DEV_CAP  32768u
/* 应用与域名的多对多关系表：应用判出来源与域名无关，不能再靠域名的
 * app_id 反查。容量与应用/域名表同量级，满了只是不再计入新关系。 */
#define APP_DOM_CAP  32768u

struct dev_key {
    uint32_t key;           /* 端口+1 或 域名槽下标+1 */
    uint8_t  ipver;
    uint8_t  dev[16];
    uint8_t  used;
};

struct dev_key_table {
    struct dev_key *rows;
    uint32_t cap;
    uint32_t used;
};

/* (app_id, 域名槽下标) 去重表。键为 0 表示空槽。 */
struct app_dom_table {
    uint64_t *keys;
    uint32_t cap;
    uint32_t used;
};

struct stats {
    struct dev_stat *devs;
    uint32_t dev_cap;
    uint32_t dev_used;
    uint64_t dev_overflow;
    /* 设备槽占用位图。克隆与清空按位图走，只碰真正用过的槽：按 dev_cap
     * 线性扫 32768 个槽时，一次快照要读约 10 MB 的稀疏内存，设备上就是
     * 十几毫秒的停采——而实际可能只有几十台设备。位图 4 KB，扫一遍几百
     * 纳秒。位只在建行时置、在 clear 时清；live 表的行不会中途消失。 */
    uint64_t *dev_bit;
    uint32_t dev_bit_words;

    struct app_stat *apps;
    uint32_t app_cap;
    uint32_t app_used;
    struct app_dom_table app_doms;

    struct domain_stat *doms;
    uint32_t dom_cap;
    uint32_t dom_used;

    struct conn_stat *conns;
    uint32_t conn_cap;
    uint32_t conn_head;      /* 环形写入位置 */
    uint32_t conn_total;     /* 累计记录数 */
    uint64_t conn_dropped;
    struct facts *facts;     /* 事实集：活跃 + 已结算，按 flow_id 去重 */

    /* 流量详情总表的累计源：端口、域名设备关系。它们不进入 applog，
     * 只给事实集配套的总表使用（旧输出仍保留）。 */
    struct port_stat *ports;
    struct dev_key_table dom_devs;
    struct dev_key_table port_devs;

    struct peer_stat *peers;
    uint32_t peer_cap;
    uint32_t peer_used;
    uint64_t peer_overflow;
    int      peer_full;      /* 探测上限内无空槽：后续不再插入 */

    struct dev_app_stat *dev_apps;
    uint32_t dev_app_cap;
    uint32_t dev_app_used;
    uint64_t dev_app_overflow;
    int      dev_app_full;
    uint64_t dev_app_evict;  /* 表满后换掉的旧记录数 */
    uint32_t dev_app_clock;  /* 表满后的替换起点，见 dev_app_get */

    /* 实时连接计数（每次快照按流表重算） */
    uint32_t *port_live;         /* 按服务端口计数，LIVE_PORT_MAX 项 */
    struct live_kv *lkv;         /* 组合维度键 → 活跃流数 */
    uint32_t lkv_cap;
    struct conn_stat *live_flows;   /* 活跃流 top-N（按字节）小顶堆 */
    uint32_t live_flow_n;

    /* 域名库（可选）：规则库判不出应用时按主域名补一层归属 */
    struct urlpack *url;

    /* 「是否本网设备」的注入判据，见 stats_set_local_fn */
    stats_local_fn local_fn;
    void          *local_ud;

    /* 疑似分发节点池（P2-⑨）：开放寻址，键=(ipver,addr16)。只在
     * stats_pcdn_recount（快照前重算路径）写入，热路径零接触。 */
    struct pcdn_node { uint8_t ipver; uint8_t addr[16]; uint32_t hits; uint64_t bytes; int64_t last; } *pcdn_pool;
    uint32_t pcdn_pool_cap, pcdn_pool_n;
};

/* 速率窗口推进：把中间缺失的秒桶清零 */
static void rate_advance(struct dev_stat *d, int64_t sec)
{
    if (d->rate_sec == 0) {
        d->rate_sec = sec;
        d->rate_first_sec = sec;
        return;
    }
    if (sec <= d->rate_sec) return;
    int64_t diff = sec - d->rate_sec;
    if (diff >= RATE_BUCKETS) {
        memset(d->rate_in, 0, sizeof(d->rate_in));
        memset(d->rate_out, 0, sizeof(d->rate_out));
    } else {
        for (int64_t i = 1; i <= diff; i++) {
            int idx = (int)((d->rate_sec + i) % RATE_BUCKETS);
            d->rate_in[idx] = 0;
            d->rate_out[idx] = 0;
        }
    }
    d->rate_sec = sec;
}

/* ---------------- 地址 ---------------- */

const char *stats_addr_str(uint8_t ipver, const void *addr, char *buf, size_t len)
{
    if (ipver == 4) {
        struct in_addr a;
        memcpy(&a, addr, 4);
        if (!inet_ntop(AF_INET, &a, buf, (socklen_t)len))
            snprintf(buf, len, "?");
    } else {
        struct in6_addr a;
        memcpy(&a, addr, 16);
        if (!inet_ntop(AF_INET6, &a, buf, (socklen_t)len))
            snprintf(buf, len, "?");
    }
    return buf;
}

static uint32_t hash_bytes(const void *p, size_t n)
{
    const uint8_t *b = p;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++)
        h = (h ^ b[i]) * 16777619u;
    return h;
}

static uint32_t hash_addr(uint8_t ipver, const void *addr)
{
    uint32_t h = hash_bytes(addr, ipver == 4 ? 4 : 16);
    return (h ^ (uint32_t)ipver * 16777619u) & 0x7fffffffu;
}

/* ---------------- 设备表（开放寻址） ---------------- */

static struct dev_stat *dev_find(struct stats *s, uint8_t ipver, const void *addr)
{
    uint32_t mask = s->dev_cap - 1u;
    uint32_t i = hash_addr(ipver, addr) & mask;
    size_t alen = ipver == 4 ? 4 : 16;
    for (uint32_t n = 0; n < s->dev_cap; n++) {
        struct dev_stat *d = &s->devs[i];
        if (d->ipver == 0)
            return NULL;
        if (d->ipver == ipver && memcmp(d->addr, addr, alen) == 0)
            return d;
        i = (i + 1u) & mask;
    }
    return NULL;
}

static struct dev_stat *dev_get(struct stats *s, uint8_t ipver, const void *addr,
                                int64_t now)
{
    struct dev_stat *d = dev_find(s, ipver, addr);
    if (d)
        return d;
    /* 非内网段的地址不建条目。堵在创建这一步，是因为设备表被面板的设备数、
     * 概览与趋势图的 devs/devs4/devs6 共用，在任何一处过滤都会得到两套数。
     * 只在新建时判：判据（路由表）变了又变回来时，已有条目的累计不会凭空
     * 消失，用户也不会看到一台设备"在线时长归零"。 */
    if (!netseg_internal(ipver, addr))
        return NULL;
    if ((uint64_t)(s->dev_used + 1) * 2u >= s->dev_cap) {
        s->dev_overflow++;
        return NULL;
    }
    uint32_t mask = s->dev_cap - 1u;
    uint32_t i = hash_addr(ipver, addr) & mask;
    size_t alen = ipver == 4 ? 4 : 16;
    for (uint32_t n = 0; n < s->dev_cap; n++) {
        d = &s->devs[i];
        if (d->ipver == 0) {
            d->ipver = ipver;
            memcpy(d->addr, addr, alen);
            d->first_seen = now;
            d->last_seen = now;
            s->dev_used++;
            s->dev_bit[i >> 6] |= 1ull << (i & 63u);
            return d;
        }
        i = (i + 1u) & mask;
    }
    s->dev_overflow++;
    return NULL;
}

/* ---------------- 应用表 ---------------- */

static struct app_stat *app_get(struct stats *s, uint16_t app_id)
{
    if (app_id == 0)
        return NULL;
    uint32_t mask = s->app_cap - 1u;
    uint32_t i = (uint32_t)((app_id * 2654435761u) >> 8) & mask;
    for (uint32_t n = 0; n < s->app_cap; n++) {
        struct app_stat *a = &s->apps[i];
        if (a->app_id == 0) {
            a->app_id = app_id;
            s->app_used++;
            return a;
        }
        if (a->app_id == app_id)
            return a;
        i = (i + 1u) & mask;
    }
    return NULL;
}

/* 只查不插：实时释放时用，避免为一条正在结束的流新建行 */
static struct app_stat *app_find(struct stats *s, uint16_t app_id)
{
    if (app_id == 0)
        return NULL;
    uint32_t mask = s->app_cap - 1u;
    uint32_t i = (uint32_t)((app_id * 2654435761u) >> 8) & mask;

    for (uint32_t n = 0; n < s->app_cap; n++) {
        struct app_stat *a = &s->apps[i];

        if (a->app_id == 0)
            return NULL;
        if (a->app_id == app_id)
            return a;
        i = (i + 1u) & mask;
    }
    return NULL;
}

/* ---------------- 域名表 ---------------- */

static struct domain_stat *dom_get(struct stats *s, const char *dom)
{
    size_t n = strlen(dom);
    if (n == 0 || n >= DOMAIN_MAXLEN)
        return NULL;
    uint32_t mask = s->dom_cap - 1u;
    uint32_t i = hash_bytes(dom, n) & mask;
    for (uint32_t k = 0; k < s->dom_cap; k++) {
        struct domain_stat *d = &s->doms[i];
        if (d->domain[0] == 0) {
            memcpy(d->domain, dom, n + 1);
            s->dom_used++;
            return d;
        }
        if (strcmp(d->domain, dom) == 0)
            return d;
        i = (i + 1u) & mask;
    }
    return NULL;
}

static struct domain_stat *dom_find(struct stats *s, const char *dom)
{
    size_t n = strlen(dom);

    if (n == 0 || n >= DOMAIN_MAXLEN)
        return NULL;
    uint32_t mask = s->dom_cap - 1u;
    uint32_t i = hash_bytes(dom, n) & mask;

    for (uint32_t k = 0; k < s->dom_cap; k++) {
        struct domain_stat *d = &s->doms[i];

        if (d->domain[0] == 0)
            return NULL;
        if (strcmp(d->domain, dom) == 0)
            return d;
        i = (i + 1u) & mask;
    }
    return NULL;
}

/* ---------------- 生命周期 ---------------- */

void stats_set_urlpack(struct stats *s, struct urlpack *u)
{
    if (s)
        s->url = u;
}

void stats_set_local_fn(struct stats *s, stats_local_fn fn, void *ud)
{
    if (!s)
        return;
    s->local_fn = fn;
    s->local_ud = ud;
}

int stats_is_local(struct stats *s, uint8_t ipver, const void *addr)
{
    if (!addr)
        return 0;
    if (pkt_addr_is_private(ipver, addr))
        return 1;
    /* 地址段判不出来时交给注入的判据（本地邻居表）。IPv4 的私网段覆盖了
     * 绝大多数情况，这里主要是给 IPv6 的全局地址用 */
    if (s && s->local_fn)
        return s->local_fn(s->local_ud, ipver, addr) ? 1 : 0;
    return 0;
}

static void devkey_init(struct dev_key_table *t, uint32_t cap)
{
    t->cap = cap;
    t->used = 0;
    t->rows = calloc(cap, sizeof(*t->rows));
}

static void devkey_free(struct dev_key_table *t)
{
    free(t->rows);
    t->rows = NULL;
    t->cap = t->used = 0;
}

/* 返回 1 = 已存在，0 = 新插入，-1 = 表满/参数错误。 */
static int devkey_add(struct dev_key_table *t, uint32_t key, uint8_t ipver,
                      const void *dev)
{
    if (!t || !t->rows || !t->cap || !key)
        return -1;
    size_t alen = ipver == 4 ? 4 : 16;
    uint32_t h = hash_addr(ipver, dev) ^ (key * 2654435761u);
    uint32_t mask = t->cap - 1u;
    for (uint32_t i = 0; i < t->cap; i++) {
        struct dev_key *r = &t->rows[(h + i) & mask];
        if (!r->used) {
            r->used = 1;
            r->key = key;
            r->ipver = ipver;
            memcpy(r->dev, dev, alen);
            t->used++;
            return 0;
        }
        if (r->key == key && r->ipver == ipver &&
            memcmp(r->dev, dev, alen) == 0)
            return 1;
    }
    return -1;
}

/* 返回 1 = 已存在，0 = 新插入，-1 = 表满/参数错误。 */
static int app_dom_add(struct app_dom_table *t, uint64_t key)
{
    if (!t || !t->keys || !t->cap || !key)
        return -1;
    uint32_t mask = t->cap - 1u;
    uint32_t h = (uint32_t)((key * 11400714819323198485ull) >> 32);
    for (uint32_t i = 0; i < t->cap; i++) {
        uint64_t *k = &t->keys[(h + i) & mask];
        if (!*k) {
            *k = key;
            t->used++;
            return 0;
        }
        if (*k == key)
            return 1;
    }
    return -1;
}

/* 记下「这个应用关联过这个域名」；关系表去重成功后累计到应用行。
 * d 必须指向 s->doms 中的槽，di 加 1 避免 0 键。 */
static void stats_note_app_dom(struct stats *s, struct app_stat *a,
                               const struct domain_stat *d)
{
    if (!s || !a || !d || !s->app_doms.keys)
        return;
    uint32_t di = (uint32_t)(d - s->doms) + 1u;
    uint64_t key = ((uint64_t)a->app_id << 32) | di;
    if (app_dom_add(&s->app_doms, key) == 0)
        a->dom_count++;
}

struct stats *stats_new(uint32_t max_devices)
{
    struct stats *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    uint32_t cap = 256;
    while (cap < max_devices && cap < (1u << 20))
        cap <<= 1;
    s->dev_cap = cap;
    s->devs = calloc(cap, sizeof(*s->devs));
    s->pcdn_pool = calloc(PCDN_POOL_CAP, sizeof(*s->pcdn_pool));
    s->pcdn_pool_cap = s->pcdn_pool ? PCDN_POOL_CAP : 0;
    s->dev_bit_words = (cap + 63u) / 64u;
    s->dev_bit = calloc(s->dev_bit_words, sizeof(*s->dev_bit));
    s->app_cap = APP_SLOTS;
    s->apps = calloc(s->app_cap, sizeof(*s->apps));
    s->app_doms.cap = APP_DOM_CAP;
    s->app_doms.keys = calloc(s->app_doms.cap, sizeof(*s->app_doms.keys));
    s->dom_cap = DOMAIN_SLOTS;
    s->doms = calloc(s->dom_cap, sizeof(*s->doms));
    s->peer_cap = PEER_SLOTS;
    s->peers = calloc(s->peer_cap, sizeof(*s->peers));
    s->dev_app_cap = DEV_APP_SLOTS;
    s->dev_apps = calloc(s->dev_app_cap, sizeof(*s->dev_apps));
    s->conn_cap = CONN_SLOTS;
    s->conns = calloc(s->conn_cap, sizeof(*s->conns));
    s->port_live = calloc(LIVE_PORT_MAX, sizeof(*s->port_live));
    s->lkv_cap = LIVE_KV_CAP;
    s->lkv = calloc(s->lkv_cap, sizeof(*s->lkv));
    s->live_flows = calloc(STATS_LIVE_FLOW_CAP, sizeof(*s->live_flows));
    s->facts = facts_new(facts_default_cap());
    s->ports = calloc(65536u, sizeof(*s->ports));
    devkey_init(&s->dom_devs, DOM_DEV_CAP);
    devkey_init(&s->port_devs, PORT_DEV_CAP);
    if (!s->devs || !s->apps || !s->app_doms.keys || !s->doms || !s->peers ||
        !s->conns || !s->dev_apps || !s->port_live || !s->lkv ||
        !s->live_flows || !s->facts || !s->ports || !s->dom_devs.rows ||
        !s->port_devs.rows) {
        stats_free(s);
        return NULL;
    }
    return s;
}

uint64_t stats_dev_overflow(const struct stats *s)
{
    return s ? s->dev_overflow : 0;
}

/* 设备应用表另有容量：一台设备用了多个应用时每个应用占一条，
 * 与设备表不是一回事，溢出要单独报，否则面板上某台设备的应用列表
 * 会莫名其妙少几条。 */
uint64_t stats_dev_app_overflow(const struct stats *s)
{
    return s ? s->dev_app_overflow : 0;
}

uint64_t stats_dev_app_evict(const struct stats *s)
{
    return s ? s->dev_app_evict : 0;
}

/* 把一条地址记进域名历史。已存在就累加字节；否则写到下一个环形位置，
 * 槽满时覆盖最旧的一条。线性扫描 10 个槽，单次成本可以忽略——它只在
 * 流结算时调用，不在每包路径上。 */
static void dom_hist_add(struct dom_hist **slot, uint8_t ipver,
                         const void *addr, uint64_t bytes)
{
    if (!*slot) {
        *slot = calloc(1, sizeof(**slot));
        if (!*slot)
            return;
    }
    struct dom_hist *h = *slot;
    size_t alen = ipver == 6 ? 16u : 4u;
    for (uint8_t i = 0; i < h->n; i++) {
        if (h->e[i].ipver == ipver && !memcmp(h->e[i].addr, addr, alen)) {
            h->e[i].bytes += bytes;
            return;
        }
    }
    struct dom_hist_ent *e = &h->e[h->next];
    memset(e, 0, sizeof(*e));
    memcpy(e->addr, addr, alen);
    e->ipver = ipver;
    e->bytes = bytes;
    h->next = (uint8_t)((h->next + 1u) % DOM_HIST_SLOTS);
    if (h->n < DOM_HIST_SLOTS)
        h->n++;
}

void stats_free(struct stats *s)
{
    if (!s)
        return;
    for (uint32_t i = 0; s->doms && i < s->dom_cap; i++) {
        free(s->doms[i].peers);
        free(s->doms[i].devs);
    }
    free(s->devs);
    free(s->pcdn_pool);
    free(s->dev_bit);
    free(s->apps);
    free(s->app_doms.keys);
    free(s->doms);
    free(s->peers);
    free(s->dev_apps);
    free(s->conns);
    free(s->port_live);
    free(s->lkv);
    free(s->live_flows);
    facts_free(s->facts);
    free(s->ports);
    devkey_free(&s->dom_devs);
    devkey_free(&s->port_devs);
    free(s);
}

/* ---------------- 快照克隆 ---------------- */

/* "槽在用"的判据一律照抄各自的遍历函数，不在这里另发明一套定义：
 *
 *   dev      ipver != 0         见 stats_foreach_dev / dev_find
 *   app      app_id != 0        见 stats_foreach_app / app_get
 *   domain   domain[0] != 0     见 stats_foreach_domain / dom_get
 *   peer     ipver != 0         见 stats_foreach_peer
 *   dev_app  ipver != 0         见 stats_foreach_dev_app
 *   conn     前 conn_total 个   见 stats_foreach_conn
 *
 * 原因很实际：report 读快照时就是按这些判据逐行取的，克隆换了判据（比如
 * domain 改成看 hits）就会出现"计数说有 N 行、遍历只吐出 M 行"，面板上
 * 表现为某个排行榜莫名少几条。
 */

/* 域名历史的深拷贝。
 *
 * dst 侧已有缓冲就复用：快照按 report 节拍反复克隆，每次 malloc/free 等于把
 * 内存碎片和分配器锁带进采集线程（doc 把这条列为深拷贝方案的已知代价）。
 * src 侧为空时把 dst 侧还回去并置空，维持"没有历史 = NULL"这个不变式——main.c
 * 的 dom_hist_json 就是按 h == NULL 判断整段省略的。 */
static struct dom_hist *dom_hist_dup(struct dom_hist *old,
                                     const struct dom_hist *src)
{
    if (!src) {
        free(old);
        return NULL;
    }
    struct dom_hist *h = old;
    if (!h) {
        h = malloc(sizeof(*h));
        if (!h)
            return NULL;
    }
    memcpy(h, src, sizeof(*h));
    return h;
}

uint32_t stats_dev_cap(const struct stats *s)
{
    return s ? s->dev_cap : 0;
}

int stats_clone_live(struct stats *dst, const struct stats *src)
{
    if (!dst || !src)
        return -1;
    /* dev 表是开放寻址，查找走的是 hash & mask 的探测链：只有容量与槽位都
     * 一样，克隆出来的表才能被同一套 dev_find 查到。容量不同就必须报错——
     * 否则探测链错位，report 里按地址查行会静默查不到（mac / 速率那几列
     * 变空），而不是明显崩掉。其余表的容量是编译期常量，两边必然相同。 */
    if (dst->dev_cap != src->dev_cap)
        return -1;

    int rc = 0;

    /* 设备表：按占用位图只拷在用的槽。整表 memcpy 会把未用的槽也搬一遍
     * （32768 槽约 35 MB），按 dev_cap 线性扫也要把每个槽的 ipver 读一遍
     * （约 10 MB 稀疏访问，设备上十几毫秒）。位图 4 KB，扫一遍即可。 */
    memcpy(dst->dev_bit, src->dev_bit,
           (size_t)src->dev_bit_words * sizeof(*src->dev_bit));
    for (uint32_t w = 0; w < src->dev_bit_words; w++) {
        uint64_t bits = src->dev_bit[w];

        while (bits) {
            uint32_t b = (uint32_t)__builtin_ctzll(bits);
            uint32_t i = w * 64u + b;

            bits &= bits - 1;
            if (i < src->dev_cap)
                dst->devs[i] = src->devs[i];
        }
    }

    for (uint32_t i = 0; i < src->app_cap; i++)
        if (src->apps[i].app_id)
            dst->apps[i] = src->apps[i];

    for (uint32_t i = 0; i < src->peer_cap; i++)
        if (src->peers[i].ipver)
            dst->peers[i] = src->peers[i];

    for (uint32_t i = 0; i < src->dev_app_cap; i++)
        if (src->dev_apps[i].ipver)
            dst->dev_apps[i] = src->dev_apps[i];

    /* 域名表：定长字段直接复制，两个 dom_hist 指针换成深拷贝。先把 dst 侧原有
     * 的指针取出来再整体赋值——赋值会把它们覆盖掉，之后就没法复用了。 */
    for (uint32_t i = 0; i < src->dom_cap; i++) {
        const struct domain_stat *sd = &src->doms[i];
        struct domain_stat *dd = &dst->doms[i];
        if (!sd->domain[0]) {
            /* dst 没先 clear 就换了 src：把上一轮深拷贝的缓冲还回去，
             * 否则那几个域名行占的堆就漏了。常规用法（先 clear 再 clone）
             * 下这里两个指针本来就是 NULL，代价只是读两个指针。 */
            if (dd->peers || dd->devs) {
                free(dd->peers);
                free(dd->devs);
                dd->peers = NULL;
                dd->devs = NULL;
            }
            continue;
        }
        struct dom_hist *old_peers = dd->peers;
        struct dom_hist *old_devs = dd->devs;
        *dd = *sd;                       /* 定长字段 + 两个指针（先浅拷） */
        dd->peers = dom_hist_dup(old_peers, sd->peers);
        dd->devs = dom_hist_dup(old_devs, sd->devs);
        if ((sd->peers && !dd->peers) || (sd->devs && !dd->devs))
            rc = -1;                     /* 分配失败：本轮缺历史，其余行仍然有效 */
    }

    /* 连接表是环形就地覆盖：report 只读 conns[0..conn_total) 这一段
     * （stats_foreach_conn 的口径），整环 memcpy 会把还没写过的槽也搬一遍。
     * 环满时 conn_head 绕回过，但遍历仍从 0 数 conn_total 条，与 report 一致。 */
    for (uint32_t i = 0; i < src->conn_total; i++)
        dst->conns[i] = src->conns[i];

    /* 计数与容量状态直接复制：report 用 stats_*_count 决定 calloc 行数，用
     * stats_dev_overflow 报容量告警，抄错就是"计数与行数对不上"。 */
    dst->dev_used = src->dev_used;
    dst->dev_overflow = src->dev_overflow;
    dst->app_used = src->app_used;
    dst->dom_used = src->dom_used;
    dst->conn_head = src->conn_head;
    dst->conn_total = src->conn_total;
    dst->conn_dropped = src->conn_dropped;
    dst->peer_used = src->peer_used;
    dst->peer_overflow = src->peer_overflow;
    dst->peer_full = src->peer_full;
    dst->dev_app_used = src->dev_app_used;
    dst->dev_app_overflow = src->dev_app_overflow;
    dst->dev_app_full = src->dev_app_full;
    dst->dev_app_evict = src->dev_app_evict;
    dst->dev_app_clock = src->dev_app_clock;

    /* 实时计数面与上面同样的口径整块搬：重算只在采集线程做，快照侧
     * 只读，所以不需要逐项判空。 */
    if (dst->port_live && src->port_live)
        memcpy(dst->port_live, src->port_live,
               LIVE_PORT_MAX * sizeof(*dst->port_live));
    if (dst->lkv && src->lkv && dst->lkv_cap == src->lkv_cap)
        memcpy(dst->lkv, src->lkv, (size_t)dst->lkv_cap * sizeof(*dst->lkv));
    if (dst->live_flows && src->live_flows) {
        memcpy(dst->live_flows, src->live_flows,
               (size_t)src->live_flow_n * sizeof(*dst->live_flows));
        dst->live_flow_n = src->live_flow_n;
    }
    /* 事实集是完整快照的一部分：弹出明细必须和 status 同一拍。容量不同
     * 说明两边创建参数不一致，视为克隆失败（不发布半份统计）。 */
    if (facts_clone(dst->facts, src->facts) != 0)
        rc = -1;
    /* 端口累计是整块定长数组；快照只读。关系表不参与输出，不克隆。 */
    if (dst->ports && src->ports)
        memcpy(dst->ports, src->ports, 65536u * sizeof(*dst->ports));

    /* local_fn / local_ud 不拷：那是 live 侧注入的判据（指向 hostinfo，
     * 属于采集线程），不是统计内容。快照侧要判本地就自己注入。 */
    return rc;
}

void stats_clear_live(struct stats *dst)
{
    if (!dst)
        return;

    for (uint32_t w = 0; w < dst->dev_bit_words; w++) {
        uint64_t bits = dst->dev_bit[w];

        while (bits) {
            uint32_t b = (uint32_t)__builtin_ctzll(bits);
            uint32_t i = w * 64u + b;

            bits &= bits - 1;
            if (i < dst->dev_cap)
                memset(&dst->devs[i], 0, sizeof(dst->devs[i]));
        }
        dst->dev_bit[w] = 0;
    }

    for (uint32_t i = 0; i < dst->app_cap; i++)
        if (dst->apps[i].app_id)
            memset(&dst->apps[i], 0, sizeof(dst->apps[i]));

    /* 域名槽不看 domain[0] 就下结论：深拷贝的缓冲挂在槽上，先 free 再清，
     * 漏掉一个指针就是每轮一个泄漏。空槽（三个字段都空）直接跳过。 */
    for (uint32_t i = 0; i < dst->dom_cap; i++) {
        struct domain_stat *d = &dst->doms[i];
        if (!d->domain[0] && !d->peers && !d->devs)
            continue;
        free(d->peers);
        free(d->devs);
        memset(d, 0, sizeof(*d));    /* 指针随 memset 归零 */
    }

    for (uint32_t i = 0; i < dst->peer_cap; i++)
        if (dst->peers[i].ipver)
            memset(&dst->peers[i], 0, sizeof(dst->peers[i]));

    for (uint32_t i = 0; i < dst->dev_app_cap; i++)
        if (dst->dev_apps[i].ipver)
            memset(&dst->dev_apps[i], 0, sizeof(dst->dev_apps[i]));

    /* 与 clone 写入的范围一一对应：只有一个写过的前缀，不是整环 */
    if (dst->conn_total)
        memset(dst->conns, 0, (size_t)dst->conn_total * sizeof(*dst->conns));

    if (dst->port_live)
        memset(dst->port_live, 0, LIVE_PORT_MAX * sizeof(*dst->port_live));
    if (dst->lkv)
        memset(dst->lkv, 0, (size_t)dst->lkv_cap * sizeof(*dst->lkv));
    dst->live_flow_n = 0;
    facts_clear(dst->facts);
    if (dst->ports)
        memset(dst->ports, 0, 65536u * sizeof(*dst->ports));

    dst->dev_used = 0;
    dst->dev_overflow = 0;
    dst->app_used = 0;
    dst->dom_used = 0;
    dst->conn_head = 0;
    dst->conn_total = 0;
    dst->conn_dropped = 0;
    dst->peer_used = 0;
    dst->peer_overflow = 0;
    dst->peer_full = 0;
    dst->dev_app_used = 0;
    dst->dev_app_overflow = 0;
    dst->dev_app_full = 0;
    dst->dev_app_evict = 0;
    dst->dev_app_clock = 0;
}

/* ---------------- 记账 ---------------- */

void stats_dev_syn_ttl(struct stats *s, uint8_t ipver, const void *addr,
                       uint8_t ttl, int64_t now)
{
    struct dev_stat *d = dev_get(s, ipver, addr, now);
    if (!d)
        return;
    d->syn_ttl_n++;
    d->syn_ttl_sum += ttl;
}

void stats_dev_account(struct stats *s, uint8_t ipver, const void *addr,
                       int dir, uint32_t bytes, int64_t now)
{
    struct dev_stat *d = dev_get(s, ipver, addr, now);
    if (!d)
        return;   /* 表满：放弃新设备，已有设备继续累计 */
    if (dir == 0) {
        d->out_bytes += bytes;
        d->out_pkts++;
    } else {
        d->in_bytes += bytes;
        d->in_pkts++;
    }
    /* 按族分开记：方向不影响分族合计，进与出都算进该族的累计 */
    if (ipver == 4)
        d->b4 += bytes;
    else
        d->b6 += bytes;
    d->last_seen = now;

    int64_t sec = now / 1000;
    rate_advance(d, sec);
    int idx = (int)(sec % RATE_BUCKETS);
    if (idx < 0)
        idx += RATE_BUCKETS;
    if (dir == 0)
        d->rate_out[idx] += bytes;
    else
        d->rate_in[idx] += bytes;

    /* 1s 窗口峰值：按当前秒桶累计到最大值。清零发生在同一秒内时，
     * peak_*_base 记下当时的桶值，下一次记账只把新增部分算进峰值。 */
    if (d->peak_base_sec != sec) {
        d->peak_base_sec = sec;
        d->peak_in_base = 0;
        d->peak_out_base = 0;
    }
    uint64_t in_now = d->rate_in[idx] >= d->peak_in_base
                          ? d->rate_in[idx] - d->peak_in_base
                          : 0;
    uint64_t out_now = d->rate_out[idx] >= d->peak_out_base
                           ? d->rate_out[idx] - d->peak_out_base
                           : 0;
    if (in_now * 8 > d->in_bps_max)
        d->in_bps_max = in_now * 8;
    if (out_now * 8 > d->out_bps_max)
        d->out_bps_max = out_now * 8;
}

void stats_dev_peak_reset(struct stats *s, uint8_t ipver, const void *addr)
{
    struct dev_stat *d = dev_find(s, ipver, addr);
    if (!d)
        return;

    d->in_bps_max = d->out_bps_max = 0;
    /* 记录复位时当前秒桶的基线：复位后同一秒内继续收到的字节只算增量，
     * 不把复位前的旧字节重新算成峰值。 */
    int64_t sec = d->rate_sec;
    int idx = (int)(sec % RATE_BUCKETS);
    if (idx < 0)
        idx += RATE_BUCKETS;
    d->peak_base_sec = sec;
    d->peak_in_base = d->rate_in[idx];
    d->peak_out_base = d->rate_out[idx];
}

const struct dev_stat *stats_dev_find(const struct stats *s, uint8_t ipver,
                                      const void *addr)
{
    if (!s)
        return NULL;
    return dev_find((struct stats *)s, ipver, addr);
}

/* MAC 记忆的两个入口。放在设备表这一层而不是调用方：记忆挂在 dev_stat 上，
 * 表满被丢弃的设备自然也不会留下记忆，不需要第二份生命周期管理。 */
void stats_dev_note_mac(struct stats *s, uint8_t ipver, const void *addr,
                        const uint8_t mac[6])
{
    struct dev_stat *d = dev_find(s, ipver, addr);
    if (!d || !mac)
        return;
    memcpy(d->mac, mac, sizeof(d->mac));
    d->has_mac = 1;
}

void stats_dev_note_vlan(struct stats *s, uint8_t ipver, const void *addr,
                         uint16_t vlan)
{
    struct dev_stat *d = dev_find(s, ipver, addr);
    if (!d || vlan == 0)
        return;
    d->vlan = vlan;
    d->has_vlan = 1;
}

int stats_dev_mac_of(const struct stats *s, uint8_t ipver, const void *addr,
                     uint8_t mac[6])
{
    if (!s || !mac)
        return -1;
    /* dev_find 要非 const 的表；这里的查询不写表，去掉 const 是安全的 */
    struct dev_stat *d = dev_find((struct stats *)s, ipver, addr);
    if (!d || !d->has_mac)
        return -1;
    memcpy(mac, d->mac, sizeof(d->mac));
    return 0;
}

void stats_dev_quality(struct stats *s, uint8_t ipver, const void *addr,
                       uint32_t rtt_us, uint32_t clnt_us, uint16_t mss,
                       uint32_t retrans, int64_t now)
{
    if (rtt_us == 0 && clnt_us == 0 && mss == 0 && retrans == 0)
        return;
    struct dev_stat *d = dev_get(s, ipver, addr, now);
    if (!d)
        return;
    if (rtt_us) {
        d->rtt_sum_us += rtt_us;
        d->rtt_n++;
    }
    if (clnt_us) {
        d->clnt_sum_us += clnt_us;
        d->clnt_n++;
    }
    if (mss) {
        /* 饱和加法：mss 最大 65535，几万条流也不会溢出 uint32，但设备行
         * 是长期存活的，宁可写明白也不留"理论上溢出"的口子 */
        uint32_t sum = d->mss_sum + mss;
        d->mss_sum = sum < d->mss_sum ? 0xffffffffu : sum;
        d->mss_n++;
    }
    if (retrans) {
        uint32_t sum = d->retrans + retrans;
        d->retrans = sum < d->retrans ? 0xffffffffu : sum;   /* 饱和 */
    }
    d->last_seen = now;
}

void stats_flow_settle(struct stats *s, const struct flow *f)
{
    uint16_t app = f->app_id;
    uint64_t bytes = flow_bytes(f);
    uint64_t pkts = flow_pkts(f);
    /* 与 peer 表同一口径：下行=服务端→客户端，上行=客户端→服务端 */
    uint64_t in_bytes = f->bytes_s2c;
    uint64_t out_bytes = f->bytes_c2s;
    uint16_t dport = f->client_is_src ? f->key.dport : f->key.sport;
    const void *cli = f->client_is_src ? (const void *)f->key.src.v4
                                       : (const void *)f->key.dst.v4;
    const void *peer = f->client_is_src ? (const void *)f->key.dst.v4
                                        : (const void *)f->key.src.v4;

    /* 端口累计：服务端口按客户端视角。设备数在后面的本地设备判定里补，
     * 这里只记流量/流数/最后活动与流量最大的应用。 */
    if (s->ports && dport) {
        struct port_stat *ps = &s->ports[dport];
        ps->flows++;
        ps->bytes += bytes;
        ps->in_bytes += in_bytes;
        ps->out_bytes += out_bytes;
        ps->last_seen = f->last_seen;
        if (app && bytes > ps->top_app_bytes) {
            ps->top_app_bytes = bytes;
            ps->top_app = app;
        }
    }

    struct app_stat *a = NULL;
    if (app != 0) {
        a = app_get(s, app);
        if (a) {
            a->bytes += bytes;
            a->in_bytes += in_bytes;
            a->out_bytes += out_bytes;
            a->pkts += pkts;
            a->flows++;
            a->last_seen = f->last_seen;
        }
    }
    if (f->domain[0]) {
        struct domain_stat *d = dom_get(s, f->domain);
        if (d) {
            d->bytes += bytes;
            d->in_bytes += in_bytes;
            d->out_bytes += out_bytes;
            d->hits++;
            d->last_seen = f->last_seen;
            /* 历史对端与历史客户端：与下面 devaddr 的口径一致，客户端是
             * 哪一端由 client_is_src 决定，另一端就是对端。流结束后这几条
             * 记录仍然留着，域名详情页才不至于一片空白 */
            dom_hist_add(&d->peers, f->key.ipver, peer, bytes);
            if (stats_is_local(s, f->key.ipver, cli)) {
                dom_hist_add(&d->devs, f->key.ipver, cli, bytes);
                /* 域名设备总数走 (域名, 设备) 关系表；dom_hist 只留最近
                 * 10 个给旧弹窗，不能再拿它的 n 冒充总数。 */
                uint32_t di = (uint32_t)(d - s->doms) + 1u;
                if (devkey_add(&s->dom_devs, di, f->key.ipver, cli) == 0)
                    d->dev_count++;
            }
            /* 只有从名字判出来的归属才给域名贴标签：应用也可能来自 JA3、
             * 端口或地址关联，那些跟域名不是一回事。 */
            if (app != 0 && ident_is_domain(f->ident))
                d->app_id = app;
            /* 规则库没判出应用时才查域名库：库是按主域名后缀匹配的，准确度
             * 有限，不能拿它盖掉更硬的判据。命中的条目只记「补判的那部分
             * 流量」，供面板按 name 汇总。 */
            if (app == 0 && s->url) {
                /* url_idx 只是匹配缓存：活跃期 sync 可能已经填过，不能拿
                 * 它当"这条流的流量记过没有"的判据，否则先 sync 的流结算
                 * 时字节全丢。缓存命中后每条没判出应用的流都要计流量。 */
                if (!d->url_idx) {
                    int32_t ui = urlpack_match(s->url, f->domain);
                    if (ui >= 0)
                        d->url_idx = (uint32_t)ui + 1;
                }
                if (d->url_idx) {
                    d->url_bytes += bytes;
                    d->url_in_bytes += in_bytes;
                    d->url_out_bytes += out_bytes;
                    d->url_hits++;
                }
            }
            if (a)
                stats_note_app_dom(s, a, d);
        }
    }

    /* 客户端地址视为设备；更新其 top_app，并记端口设备关系。 */
    const void *devaddr = cli;
    uint8_t ipver = f->key.ipver;
    if (stats_is_local(s, ipver, devaddr)) {
        if (dport && s->ports &&
            devkey_add(&s->port_devs, (uint32_t)dport + 1u, ipver, devaddr) == 0)
            s->ports[dport].devs++;
    }
    if (app == 0 || !stats_is_local(s, ipver, devaddr))
        return;
    struct dev_stat *d = dev_find(s, ipver, devaddr);
    if (!d)
        return;
    d->app_bytes += bytes;
    if (bytes > d->top_app_bytes) {
        d->top_app_bytes = bytes;
        d->top_app = app;
    }
}

void stats_set_conns(struct stats *s, uint8_t ipver, const void *addr, uint32_t conns)
{
    struct dev_stat *d = dev_find(s, ipver, addr);
    if (d)
        d->conns = conns;
}

int stats_dev_live(struct stats *s, uint8_t ipver, const void *addr,
                   int hit, int expired)
{
    struct dev_stat *d = dev_find(s, ipver, addr);
    if (!d)
        return hit ? 1 : 0;   /* 设备已回收：按当次采样给个值 */
    if (hit) {
        d->live_state = 1;
        d->ever_live = 1;
    } else if (expired) {
        d->live_state = 0;
    }
    /* 既没满足进线条件、也没超过退线宽限：维持上一次的状态。
     * 这就是迟滞——单次采样落在两门之间时不改变结论。 */
    return d->live_state ? 1 : 0;
}

/* 只遍历真正在用的设备槽。设备表按流表容量分配（4 GB 内存的机器是
 * 32768 槽 × 1184 B），线性扫一遍每个槽的 ipver 会把 38 MB 稀疏表全部
 * 拉进 RSS；位图只有 4 KB，和 clone/clear 走同一套占用标记。 */
static void dev_iter_used(struct stats *s, dev_iter_fn fn, void *arg)
{
    if (!s || !fn)
        return;
    if (s->dev_bit) {
        for (uint32_t w = 0; w < s->dev_bit_words; w++) {
            uint64_t bits = s->dev_bit[w];

            while (bits) {
                uint32_t b = (uint32_t)__builtin_ctzll(bits);
                uint32_t i = w * 64u + b;

                bits &= bits - 1;
                if (i < s->dev_cap)
                    fn(&s->devs[i], arg);
            }
        }
        return;
    }
    for (uint32_t i = 0; i < s->dev_cap; i++)
        if (s->devs[i].ipver)
            fn(&s->devs[i], arg);
}

static void dev_clear_conns_cb(const struct dev_stat *cd, void *arg)
{
    struct dev_stat *d = (struct dev_stat *)cd;

    (void)arg;
    d->conns = 0;
}

static void conns_clear(struct stats *s)
{
    dev_iter_used(s, dev_clear_conns_cb, NULL);
}

static void conn_inc_cb(struct flow *f, void *arg)
{
    struct stats *s = arg;
    const void *devaddr = f->client_is_src ? (const void *)f->key.src.v4
                                           : (const void *)f->key.dst.v4;
    struct dev_stat *d = dev_find(s, f->key.ipver, devaddr);
    if (d)
        d->conns++;
}

void stats_conn_delta(struct stats *s, uint8_t ipver, const void *addr, int delta)
{
    struct dev_stat *d = dev_find(s, ipver, addr);
    if (!d)
        return;  /* 设备已被回收，计数随之消失，无需补偿 */
    if (delta > 0)
        d->conns += (uint32_t)delta;
    else if (d->conns >= (uint32_t)(-delta))
        d->conns -= (uint32_t)(-delta);
    else
        d->conns = 0;  /* 防御：计数为 0 时再减不变成天文数字 */
}

void stats_conns_recount(struct stats *s, struct flow_table *t)
{
    conns_clear(s);
    flow_foreach(t, conn_inc_cb, s);
}

uint32_t stats_device_count(struct stats *s) { return s->dev_used; }

uint32_t stats_app_count(struct stats *s) { return s->app_used; }
uint32_t stats_domain_count(struct stats *s) { return s->dom_used; }

void stats_foreach_dev(struct stats *s, dev_iter_fn fn, void *arg)
{
    dev_iter_used(s, fn, arg);
}
void stats_foreach_app(struct stats *s, app_iter_fn fn, void *arg)
{
    for (uint32_t i = 0; i < s->app_cap; i++)
        if (s->apps[i].app_id)
            fn(&s->apps[i], arg);
}
void stats_foreach_domain(struct stats *s, domain_iter_fn fn, void *arg)
{
    for (uint32_t i = 0; i < s->dom_cap; i++)
        if (s->doms[i].domain[0])
            fn(&s->doms[i], arg);
}

/* ---------------- 输出 ---------------- */

static void fmt_bytes(uint64_t v, char *buf, size_t len)
{
    static const char *u[] = { "B", "K", "M", "G", "T" };
    double d = (double)v;
    int i = 0;
    while (d >= 1024.0 && i < 4) {
        d /= 1024.0;
        i++;
    }
    snprintf(buf, len, "%.2f%s", d, u[i]);
}

struct dump_ctx {
    FILE *out;
    int json;
    int first;
};

static void dump_dev_one(const struct dev_stat *d, void *arg)
{
    struct dump_ctx *c = arg;
    char ip[64];
    stats_addr_str(d->ipver, d->addr, ip, sizeof(ip));
    if (c->json) {
        fprintf(c->out,
                "%s{\"ip\":\"%s\",\"ipver\":%u,\"conns\":%u,"
                "\"in_bytes\":%llu,\"out_bytes\":%llu,"
                "\"in_pkts\":%llu,\"out_pkts\":%llu,\"top_app\":%u,"
                "\"online_ms\":%lld}",
                c->first ? "" : ",", ip, d->ipver, d->conns,
                (unsigned long long)d->in_bytes, (unsigned long long)d->out_bytes,
                (unsigned long long)d->in_pkts, (unsigned long long)d->out_pkts,
                d->top_app, (long long)(d->last_seen - d->first_seen));
    } else {
        char ib[24], ob[24];
        fmt_bytes(d->in_bytes, ib, sizeof(ib));
        fmt_bytes(d->out_bytes, ob, sizeof(ob));
        fprintf(c->out, "%-40s %6u %10s %10s %6llu %6llu\n", ip, d->conns, ob, ib,
                (unsigned long long)d->out_pkts, (unsigned long long)d->in_pkts);
    }
    c->first = 0;
}

void stats_dump_devices(struct stats *s, FILE *out, int json)
{
    struct dump_ctx c = { out, json, 1 };
    if (json) {
        fprintf(out, "{\"devices\":[");
    } else {
        fprintf(out, "%-40s %6s %10s %10s %6s %6s\n", "IP", "conns", "out", "in",
                "opkts", "ipkts");
    }
    stats_foreach_dev(s, dump_dev_one, &c);
    if (json)
        fprintf(out, "],\"count\":%u,\"overflow\":%llu}\n", s->dev_used,
                (unsigned long long)s->dev_overflow);
}

static void dump_app_one(const struct app_stat *a, void *arg)
{
    struct dump_ctx *c = arg;
    if (c->json) {
        fprintf(c->out,
                "%s{\"app_id\":%u,\"flows\":%u,\"bytes\":%llu,\"pkts\":%llu}",
                c->first ? "" : ",", a->app_id, a->flows,
                (unsigned long long)a->bytes, (unsigned long long)a->pkts);
    } else {
        char b[24];
        fmt_bytes(a->bytes, b, sizeof(b));
        fprintf(c->out, "%-6u %8u %12s\n", a->app_id, a->flows, b);
    }
    c->first = 0;
}

void stats_dump_apps(struct stats *s, FILE *out, int json, const char *appdir)
{
    struct dump_ctx c = { out, json, 1 };
    (void)appdir;
    if (json) {
        fprintf(out, "{\"apps\":[");
    } else {
        fprintf(out, "%-6s %8s %12s\n", "app_id", "flows", "bytes");
    }
    stats_foreach_app(s, dump_app_one, &c);
    if (json)
        fprintf(out, "],\"count\":%u}\n", s->app_used);
}

static void dump_dom_one(const struct domain_stat *d, void *arg)
{
    struct dump_ctx *c = arg;
    if (c->json) {
        fprintf(c->out, "%s{\"domain\":\"%s\",\"app_id\":%u,\"hits\":%u,\"bytes\":%llu}",
                c->first ? "" : ",", d->domain, d->app_id, d->hits,
                (unsigned long long)d->bytes);
    } else {
        char b[24];
        fmt_bytes(d->bytes, b, sizeof(b));
        fprintf(c->out, "%-60s %-6u %8u %12s\n", d->domain, d->app_id, d->hits, b);
    }
    c->first = 0;
}

void stats_dump_domains(struct stats *s, FILE *out, int json)
{
    struct dump_ctx c = { out, json, 1 };
    if (json) {
        fprintf(out, "{\"domains\":[");
    } else {
        fprintf(out, "%-60s %-6s %8s %12s\n", "domain", "app_id", "hits", "bytes");
    }
    stats_foreach_domain(s, dump_dom_one, &c);
    if (json)
        fprintf(out, "],\"count\":%u}\n", s->dom_used);
}

/* ---------------- 设备 x 对端 ---------------- */

/* 线性探测的步数上限。
 *
 * 表灌满后不存在空槽，"键不存在"这个结论只能靠扫完整张表得出——
 * 8192 槽下就是每流 8192 次比较。实测（20 万条唯一 dev/peer 组合）
 * 这会把收尾结算从 0.6s 拖到 6s，占总耗时的 90%。
 *
 * 限制探测步数后：查找/插入都是 O(寸)，探测距离超过上限的条目
 * 视为不存在。代价是表接近满时哈希质量下降（部分条目查不到），
 * 但探到 64 步仍未命中的键本来就处在严重聚集区，其统计价值
 * 远低于把采集拖垮。 */
#define PEER_MAX_PROBE 64u

static struct peer_stat *peer_find(struct stats *s, uint8_t ipver,
                                   const void *dev, const void *peer)
{
    size_t alen = ipver == 4 ? 4 : 16;
    uint32_t mask = s->peer_cap - 1u;
    uint32_t i = (hash_addr(ipver, dev) ^ (hash_addr(ipver, peer) * 31u)) & mask;
    for (uint32_t n = 0; n < PEER_MAX_PROBE && n < s->peer_cap; n++) {
        struct peer_stat *p = &s->peers[i];
        if (p->ipver == 0)
            return NULL;
        if (p->ipver == ipver && memcmp(p->dev, dev, alen) == 0 &&
            memcmp(p->peer, peer, alen) == 0)
            return p;
        i = (i + 1u) & mask;
    }
    return NULL;
}

static struct peer_stat *peer_get(struct stats *s, uint8_t ipver,
                                  const void *dev, const void *peer,
                                  int64_t now)
{
    struct peer_stat *p = peer_find(s, ipver, dev, peer);
    if (p) {
        p->last_seen = now;
        return p;
    }
    if (s->peer_full) {          /* 已满：不再插入，只计数 */
        s->peer_overflow++;
        return NULL;
    }
    size_t alen = ipver == 4 ? 4 : 16;
    uint32_t mask = s->peer_cap - 1u;
    uint32_t i = (hash_addr(ipver, dev) ^ (hash_addr(ipver, peer) * 31u)) & mask;
    for (uint32_t n = 0; n < PEER_MAX_PROBE && n < s->peer_cap; n++) {
        p = &s->peers[i];
        if (p->ipver == 0) {
            memset(p, 0, sizeof(*p));
            p->ipver = ipver;
            memcpy(p->dev, dev, alen);
            memcpy(p->peer, peer, alen);
            p->last_seen = now;
            s->peer_used++;
            return p;
        }
        i = (i + 1u) & mask;
    }
    /* 探测上限内找不到空槽：视为灌满，后续只查不插 */
    s->peer_full = 1;
    s->peer_overflow++;
    return NULL;
}

void stats_peer_settle(struct stats *s, const struct flow *f)
{
    /* 每流调用，getenv 结果缓存 */
    static int dbg_peer = -1;
    if (dbg_peer < 0)
        dbg_peer = getenv("APPDFI_DEBUG_PEER") != NULL;
    const void *devaddr = f->client_is_src ? (const void *)f->key.src.v4
                                           : (const void *)f->key.dst.v4;
    const void *peer = f->client_is_src ? (const void *)f->key.dst.v4
                                        : (const void *)f->key.src.v4;
    if (dbg_peer) {
        char a[64], b[64];
        stats_addr_str(f->key.ipver, devaddr, a, sizeof(a));
        stats_addr_str(f->key.ipver, peer, b, sizeof(b));
        fprintf(stderr, "peer-pre: dev=%s peer=%s local=%d cis=%u app=%u\n",
                a, b, stats_is_local(s, f->key.ipver, devaddr),
                f->client_is_src, f->app_id);
    }
    if (!stats_is_local(s, f->key.ipver, devaddr))
        return;
    struct peer_stat *p = peer_get(s, f->key.ipver, devaddr, peer, f->last_seen);
    if (dbg_peer) {
        char a[64], b[64];
        stats_addr_str(f->key.ipver, devaddr, a, sizeof(a));
        stats_addr_str(f->key.ipver, peer, b, sizeof(b));
        fprintf(stderr, "peer: dev=%s peer=%s cis=%u c2s=%llu s2c=%llu -> %s\n",
                a, b, f->client_is_src,
                (unsigned long long)f->bytes_c2s, (unsigned long long)f->bytes_s2c,
                p ? "ok" : "NULL");
    }
    if (!p)
        return;
    /* bytes_c2s/bytes_s2c 已按客户端方向记账，与 canonical 方向无关 */
    p->out_bytes += f->bytes_c2s;
    p->in_bytes += f->bytes_s2c;
    p->flows++;
    if (f->app_id && (!p->app_id || f->app_id == p->app_id))
        p->app_id = f->app_id;
}

/* ---------------- PCDN/转发型节点行为兜底（v1） ----------------
 *
 * 背景：参照系统对 PCDN 家族（pcdn_douyin 2278-2302 区间等）的判据是
 * 云端 IP 集 + 行为，静态特征库对它零判据——活系统实测 pcdn_douyin
 * 12.14 GB / 29.9 GB（40.6%）全靠云端识别。这里做行为面的离线兜底：
 * 一台终端同时与大量公网对端连接、且流量以向上（给网友分发内容）为主。
 *
 * v1 只打设备级 pcdn_like 疑似标志，不改写应用归属。理由是误报代价与
 * 收益的落差：
 *   - 行为判据的天生误报源是"多对端的上行业务"——BT 做种、网盘上传、
 *     相册备份、视频会议上行。误报一旦落进应用归属，那台设备的全部
 *     流量都会被算到错误的应用名下，面板、应用榜、外发报表整体污染；
 *   - 落在独立标志上，误报代价只是面板上多一条"待复核"提示，而收益
 *     （40.6% 的流量盲区可见化）不打折。归属化等误报评估之后再做
 *     （v2，另立项）。
 *
 * 口径：
 *   - 只统计未识别流（app_id==0）的对端行。peer_stat.app_id 在该对端上
 *     只要结算过一条识别出的流就非 0（见 stats_peer_settle），所以
 *     app_id==0 ≈「这个对端上全是认不出的流量」——正常应用的多对端
 *     流量不进这个口径，最常见的多对端误报在记账层就已经避开。
 *   - out_bytes 是设备→对端（结算按客户端方向记账，client=本网设备），
 *     即上行；in_bytes 是对端→设备。占比 = up / (up + down)。
 *   - 只在快照发布前的重算阶段调用（与实时连接数同一次重算），整扫
 *     peer 表 8192 槽 + 设备位图，无分配、无热路径改动。表都是累计表
 *     且不会中途删行，所以每轮整扫的结果只进不退，重复计算是幂等的。 */
#define PCDN_MIN_PEERS_DEF 16u
#define PCDN_RATIO_DEF     7000u   /* 0.7，万分比 */

/* 阈值读取（首调缓存，与 dbg_peer 的 getenv 缓存写法一致）。
 * APPDFI_PCDN_RATIO 以小数给（0~1），内部统一成万分比比较，避免浮点
 * 参与判定。非法值静默忽略、用默认——这是调试旋钮，不值得为它加日志。 */
static void pcdn_thresholds(uint32_t *min_peers, uint32_t *ratio_perm)
{
    static int cached;
    static uint32_t c_peers = PCDN_MIN_PEERS_DEF;
    static uint32_t c_ratio = PCDN_RATIO_DEF;

    if (!cached) {
        cached = 1;
        const char *e = getenv("APPDFI_PCDN_MIN_PEERS");
        if (e && *e) {
            char *end = NULL;
            long v = strtol(e, &end, 10);
            if (end != e && *end == '\0' && v > 0)
                c_peers = (uint32_t)v;
        }
        e = getenv("APPDFI_PCDN_RATIO");
        if (e && *e) {
            char *end = NULL;
            double v = strtod(e, &end);
            if (end != e && *end == '\0' && v > 0.0 && v <= 1.0)
                c_ratio = (uint32_t)(v * 10000.0 + 0.5);
        }
    }
    *min_peers = c_peers;
    *ratio_perm = c_ratio;
}

uint32_t stats_pcdn_pool_count(const struct stats *s)
{
    return s ? s->pcdn_pool_n : 0;
}

void stats_pcdn_recount(struct stats *s)
{
    if (!s || !s->peers || !s->devs)
        return;
    uint32_t min_peers, ratio_perm;
    pcdn_thresholds(&min_peers, &ratio_perm);

    /* 先清掉上一轮的结果再算：设备表是"只增不删"的累计表，不清的话
     * 阈值收紧（或某天口径变化）之后，旧设备会永远挂着过期标志。 */
    for (uint32_t w = 0; w < s->dev_bit_words; w++) {
        uint64_t bits = s->dev_bit[w];

        while (bits) {
            uint32_t b = (uint32_t)__builtin_ctzll(bits);
            uint32_t i = w * 64u + b;

            bits &= bits - 1;
            if (i >= s->dev_cap)
                continue;
            struct dev_stat *d = &s->devs[i];
            d->pcdn_like = 0;
            d->pcdn_peers = 0;
            d->pcdn_up = 0;
            d->pcdn_up_bytes = 0;
            d->pcdn_all_bytes = 0;
        }
    }

    /* 按设备累计"未识别对端"的上/总字节与对端数。实时路径（live_note /
     * flow_sync）建 peer 行时没有像 settle 那样先判本网设备，所以这里
     * 与 settle 用同一个 stats_is_local 把口径对齐。 */
    for (uint32_t i = 0; i < s->peer_cap; i++) {
        const struct peer_stat *p = &s->peers[i];

        if (!p->ipver || p->app_id)
            continue;
        if (!stats_is_local(s, p->ipver, p->dev))
            continue;
        struct dev_stat *d = dev_find(s, p->ipver, p->dev);
        if (!d)
            continue;
        /* 只有带流量证据的对端行才计数：live 路径先建行（bytes 全 0）、
         * 流结算才写字节。未结算的长活流对端会以 0 字节行混进来，若计入
         * peers 又因 tot==0 走"对端数达标即疑似"的兜底，长活 P2P 设备
         * 会立即误报（实机 .199/网关行实测复现）。 */
        if (p->out_bytes == 0 && p->in_bytes == 0)
            continue;
        d->pcdn_peers++;
        d->pcdn_up_bytes += p->out_bytes;
        d->pcdn_all_bytes += p->out_bytes + p->in_bytes;
    }

    /* 疑似分发节点池（P2-⑨）：疑似设备（pcdn_like）的未识别对端进池。
     * hits 口径 = 出现在疑似设备上的次数（不是严格去重设备数）——严格
     * 去重要为每个对端维护 seen 设备集合，4096 槽 × 1000 设备装不下，
     * 而复判语义（多次出现在分发行为里的对端更可信）用计数已经足够。
     * 上一轮的池整体清空重建，与设备标志同一口径。 */
    if (s->pcdn_pool_cap) {
        memset(s->pcdn_pool, 0, sizeof(*s->pcdn_pool) * s->pcdn_pool_cap);
        s->pcdn_pool_n = 0;
    }
    for (uint32_t i = 0; i < s->peer_cap; i++) {
        const struct peer_stat *p = &s->peers[i];
        if (!p->ipver || p->app_id)
            continue;
        struct dev_stat *d = dev_find(s, p->ipver, p->dev);
        if (!d || !d->pcdn_like)
            continue;
        uint32_t h = 2166136261u;
        for (int b = 0; b < 16; b++) {
            h ^= p->peer[b];
            h *= 16777619u;
        }
        h ^= p->ipver;
        h *= 16777619u;
        for (uint32_t probe = 0; probe < PCDN_POOL_CAP; probe++) {
            struct pcdn_node *n = &s->pcdn_pool[(h + probe) & (PCDN_POOL_CAP - 1)];
            if (!n->ipver) {
                if (s->pcdn_pool_n >= PCDN_POOL_CAP)
                    break;                     /* 池满：本轮剩余丢弃 */
                n->ipver = p->ipver;
                memcpy(n->addr, p->peer, 16);
                n->hits = 1;
                n->bytes = p->in_bytes + p->out_bytes;
                n->last = p->last_seen;
                s->pcdn_pool_n++;
                break;
            }
            if (n->ipver == p->ipver && memcmp(n->addr, p->peer, 16) == 0) {
                n->hits++;
                n->bytes += p->in_bytes + p->out_bytes;
                if (p->last_seen > n->last)
                    n->last = p->last_seen;
                break;
            }
        }
    }

    /* 两道门都过才置标志：对端数（扇出）与上行占比（分发为主）。
     * 占比乘法用 uint64：up ≤ 数 TB（1e14）时 up*10000 ≈ 1e18，
     * 还在 64 位范围内；比率内部用整数，不给浮点留位置。 */
    for (uint32_t w = 0; w < s->dev_bit_words; w++) {
        uint64_t bits = s->dev_bit[w];

        while (bits) {
            uint32_t b = (uint32_t)__builtin_ctzll(bits);
            uint32_t i = w * 64u + b;

            bits &= bits - 1;
            if (i >= s->dev_cap)
                continue;
            struct dev_stat *d = &s->devs[i];
            if (d->pcdn_peers < min_peers)
                continue;
            uint64_t up = d->pcdn_up_bytes;
            uint64_t tot = d->pcdn_all_bytes;
            /* tot==0 到不了这里：对端行已按"带流量证据"过滤，peers≥16
             * 时必然 tot>0。占比不过线就不是疑似。 */
            if (up * 10000u < (uint64_t)ratio_perm * tot)
                continue;
            d->pcdn_up = (uint16_t)(up * 10000u / tot);
            d->pcdn_like = 1;
        }
    }
}

/* ---------------- 设备 x 应用表 ---------------- */

/* 与 peer 表同样的探测上限：理由见 PEER_MAX_PROBE 的注释，槽满时的降级
 * 行为必须一致，否则两张表在极端情况下的完整度会不同。 */
#define DEV_APP_MAX_PROBE 64u

static struct dev_app_stat *dev_app_find(struct stats *s, uint8_t ipver,
                                         const void *dev, uint16_t app_id)
{
    size_t alen = ipver == 4 ? 4 : 16;
    uint32_t mask = s->dev_app_cap - 1u;
    uint32_t h = hash_addr(ipver, dev) ^ ((uint32_t)app_id * 2654435761u);
    for (uint32_t n = 0; n < DEV_APP_MAX_PROBE && n < s->dev_app_cap; n++) {
        uint32_t i = (h + n) & mask;
        struct dev_app_stat *a = &s->dev_apps[i];
        if (a->ipver == 0)
            return NULL;
        if (a->ipver == ipver && a->app_id == app_id &&
            memcmp(a->dev, dev, alen) == 0)
            return a;
    }
    return NULL;
}

static struct dev_app_stat *dev_app_get(struct stats *s, uint8_t ipver,
                                        const void *dev, uint16_t app_id,
                                        int64_t now)
{
    struct dev_app_stat *a = dev_app_find(s, ipver, dev, app_id);
    if (a) {
        a->last_seen = now;
        return a;
    }
    size_t alen = ipver == 4 ? 4 : 16;
    uint32_t mask = s->dev_app_cap - 1u;
    uint32_t h = hash_addr(ipver, dev) ^ ((uint32_t)app_id * 2654435761u);

    /* 表满之后不能就此打住：永久放弃的话，此后活跃起来的设备再也进不来，
     * 面板上它们的应用列表永远是空的，而且看不出来是容量问题。
     * 改成用时钟指针逐个替换：每次从上次停下的位置往后找，遇到比新记录
     * 更旧的槽就换掉。摊还到每条记录是常数次比较。 */
    if (s->dev_app_full) {
        for (uint32_t n = 0; n < s->dev_app_cap; n++) {
            uint32_t c = s->dev_app_clock;
            s->dev_app_clock = (c + 1u) & mask;
            a = &s->dev_apps[c];
            if (a->last_seen >= now)
                continue;
            /* 换掉旧的是有意的容量管理，不是丢数据，单独计数 */
            s->dev_app_evict++;
            memset(a, 0, sizeof(*a));
            a->ipver = ipver;
            memcpy(a->dev, dev, alen);
            a->app_id = app_id;
            a->last_seen = now;
            return a;
        }
        /* 一圈下来每个槽都不比新记录旧，那是真挤不进去 */
        s->dev_app_overflow++;
        return NULL;
    }

    for (uint32_t n = 0; n < DEV_APP_MAX_PROBE && n < s->dev_app_cap; n++) {
        uint32_t i = (h + n) & mask;
        a = &s->dev_apps[i];
        if (a->ipver == 0) {
            memset(a, 0, sizeof(*a));
            a->ipver = ipver;
            memcpy(a->dev, dev, alen);
            a->app_id = app_id;
            a->last_seen = now;
            s->dev_app_used++;
            return a;
        }
    }
    s->dev_app_full = 1;
    s->dev_app_clock = 0;
    s->dev_app_overflow++;
    return NULL;
}

/* ---------------- 实时连接计数 ---------------- */

/* 组合键哈希表：重算只插入（reset 先整表清零），所以不需要墓碑。
 * 探查上限就是整表；表满时新键直接丢弃——宁可少算一个组合，也不能
 * 覆盖已有键把别人的计数改掉。 */
static uint64_t live_hash_bytes(uint64_t h, const void *p, size_t n)
{
    const unsigned char *b = p;

    for (size_t i = 0; i < n; i++) {
        h ^= b[i];
        h *= 1099511628211ull;
    }
    return h;
}

uint64_t stats_live_key(uint8_t dim, uint16_t app, uint8_t ipver,
                        const void *addr, const char *dom)
{
    uint64_t h = 1469598103934665603ull;
    size_t alen = ipver == 6 ? 16u : 4u;

    h = live_hash_bytes(h, &dim, 1);
    h = live_hash_bytes(h, &app, sizeof(app));
    h = live_hash_bytes(h, &ipver, 1);
    if (addr)
        h = live_hash_bytes(h, addr, alen);
    if (dom && dom[0])
        h = live_hash_bytes(h, dom, strlen(dom));
    return h;
}

void stats_live_key_remove(struct stats *s, uint64_t key)
{
    if (!s || !s->lkv)
        return;
    uint32_t mask = s->lkv_cap - 1u;
    uint32_t i = (uint32_t)((key * 11400714819323198485ull) >> 32) & mask;

    for (uint32_t n = 0; n < s->lkv_cap; n++) {
        struct live_kv *kv = &s->lkv[i];

        if (!kv->used)
            return;
        if (kv->key == key) {
            if (kv->count)
                kv->count--;
            return;
        }
        i = (i + 1u) & mask;
    }
}

void stats_live_key_add(struct stats *s, uint64_t key, int delta)
{
    if (!s || !s->lkv || delta <= 0)
        return;
    uint32_t mask = s->lkv_cap - 1u;
    uint32_t i = (uint32_t)((key * 11400714819323198485ull) >> 32) & mask;

    for (uint32_t n = 0; n < s->lkv_cap; n++) {
        struct live_kv *kv = &s->lkv[i];

        if (!kv->used) {
            kv->used = 1;
            kv->key = key;
            kv->count = (uint32_t)delta;
            return;
        }
        if (kv->key == key) {
            kv->count += (uint32_t)delta;
            return;
        }
        i = (i + 1u) & mask;
    }
}

uint32_t stats_live_key_get(const struct stats *s, uint64_t key)
{
    if (!s || !s->lkv)
        return 0;
    uint32_t mask = s->lkv_cap - 1u;
    uint32_t i = (uint32_t)((key * 11400714819323198485ull) >> 32) & mask;

    for (uint32_t n = 0; n < s->lkv_cap; n++) {
        const struct live_kv *kv = &s->lkv[i];

        if (!kv->used)
            return 0;
        if (kv->key == key)
            return kv->count;
        i = (i + 1u) & mask;
    }
    return 0;
}

uint32_t stats_live_port(const struct stats *s, uint16_t port)
{
    return (s && s->port_live) ? s->port_live[port] : 0;
}

uint32_t stats_live_app(const struct stats *s, uint16_t app)
{
    struct app_stat *a;

    if (!s || !app)
        return 0;
    a = app_get((struct stats *)s, app);
    return a ? a->live : 0;
}

uint32_t stats_live_domain(const struct stats *s, const char *domain)
{
    struct domain_stat *d;

    if (!s || !domain || !domain[0])
        return 0;
    d = dom_get((struct stats *)s, domain);
    return d ? d->live : 0;
}

uint32_t stats_live_peer(const struct stats *s, uint8_t ipver, const void *dev,
                         const void *peer)
{
    struct peer_stat *p;

    if (!s || !dev || !peer || (ipver != 4 && ipver != 6))
        return 0;
    p = peer_find((struct stats *)s, ipver, dev, peer);
    return p ? p->live : 0;
}

uint32_t stats_live_dev_app(const struct stats *s, uint8_t ipver,
                            const void *dev, uint16_t app)
{
    struct dev_app_stat *a;

    if (!s || !dev || !app || (ipver != 4 && ipver != 6))
        return 0;
    a = dev_app_find((struct stats *)s, ipver, dev, app);
    return a ? a->live : 0;
}

/* 实时连接明细的 top-N：小顶堆按总字节比较，堆顶是当前入选集合里最小的。
 * 每条流 O(log N)；N=512 时一遍 26 万流也只是百万级比较，报告间隔内够用。 */
static uint64_t live_flow_bytes(const struct conn_stat *c)
{
    return c->bytes_c2s + c->bytes_s2c;
}

static void live_flow_swap(struct conn_stat *a, struct conn_stat *b)
{
    struct conn_stat t = *a;
    *a = *b;
    *b = t;
}

static void live_flow_siftup(struct stats *s, uint32_t i)
{
    while (i) {
        uint32_t p = (i - 1u) / 2u;

        if (live_flow_bytes(&s->live_flows[p]) <=
            live_flow_bytes(&s->live_flows[i]))
            break;
        live_flow_swap(&s->live_flows[p], &s->live_flows[i]);
        i = p;
    }
}

static void live_flow_siftdown(struct stats *s, uint32_t i)
{
    for (;;) {
        uint32_t l = i * 2u + 1u, r = l + 1u, m = i;

        if (l < s->live_flow_n &&
            live_flow_bytes(&s->live_flows[l]) <
                live_flow_bytes(&s->live_flows[m]))
            m = l;
        if (r < s->live_flow_n &&
            live_flow_bytes(&s->live_flows[r]) <
                live_flow_bytes(&s->live_flows[m]))
            m = r;
        if (m == i)
            break;
        live_flow_swap(&s->live_flows[i], &s->live_flows[m]);
        i = m;
    }
}

int stats_live_flow_accepts(const struct stats *s, uint64_t bytes)
{
    if (!s || !s->live_flows)
        return 0;
    if (s->live_flow_n < STATS_LIVE_FLOW_CAP)
        return 1;
    return bytes > live_flow_bytes(&s->live_flows[0]);
}

void stats_live_flow_reset(struct stats *s)
{
    if (s)
        s->live_flow_n = 0;
}

void stats_live_flow_note(struct stats *s, const struct flow *f)
{
    struct conn_stat c;
    uint64_t bytes;

    if (!s || !f || !s->live_flows || (f->key.ipver != 4 && f->key.ipver != 6))
        return;
    memset(&c, 0, sizeof(c));
    c.ipver = f->key.ipver;
    c.proto = f->key.proto;
    /* 端口按客户端视角，与已结算明细同一口径 */
    c.sport = f->client_is_src ? f->key.sport : f->key.dport;
    c.dport = f->client_is_src ? f->key.dport : f->key.sport;
    c.app_id = f->app_id;
    c.ident = f->ident;
    memcpy(c.domain, f->domain, sizeof(c.domain));
    c.bytes_c2s = f->bytes_c2s;
    c.bytes_s2c = f->bytes_s2c;
    c.pkts_c2s = f->pkts_c2s;
    c.pkts_s2c = f->pkts_s2c;
    c.first_seen = f->first_seen;
    c.last_seen = f->last_seen;
    const void *dev = f->client_is_src ? (const void *)f->key.src.v4
                                       : (const void *)f->key.dst.v4;
    const void *peer = f->client_is_src ? (const void *)f->key.dst.v4
                                        : (const void *)f->key.src.v4;
    memcpy(c.dev, dev, c.ipver == 4 ? 4 : 16);
    memcpy(c.peer, peer, c.ipver == 4 ? 4 : 16);

    bytes = live_flow_bytes(&c);
    if (s->live_flow_n < STATS_LIVE_FLOW_CAP) {
        s->live_flows[s->live_flow_n] = c;
        live_flow_siftup(s, s->live_flow_n);
        s->live_flow_n++;
    } else if (bytes > live_flow_bytes(&s->live_flows[0])) {
        s->live_flows[0] = c;
        live_flow_siftdown(s, 0);
    }
}

uint32_t stats_live_flow_count(const struct stats *s)
{
    return s ? s->live_flow_n : 0;
}

const struct conn_stat *stats_live_flow_at(const struct stats *s, uint32_t i)
{
    if (!s || i >= s->live_flow_n)
        return NULL;
    return &s->live_flows[i];
}

void stats_live_reset(struct stats *s)
{
    if (!s)
        return;
    for (uint32_t i = 0; i < s->app_cap; i++)
        s->apps[i].live = 0;
    for (uint32_t i = 0; i < s->dom_cap; i++) {
        s->doms[i].live = 0;
        s->doms[i].url_live = 0;
    }
    for (uint32_t i = 0; i < s->peer_cap; i++)
        s->peers[i].live = 0;
    for (uint32_t i = 0; i < s->dev_app_cap; i++)
        s->dev_apps[i].live = 0;
    if (s->port_live)
        memset(s->port_live, 0, LIVE_PORT_MAX * sizeof(*s->port_live));
    if (s->lkv)
        memset(s->lkv, 0, (size_t)s->lkv_cap * sizeof(*s->lkv));
    s->live_flow_n = 0;
}

void stats_live_note(struct stats *s, uint8_t ipver, const void *dev,
                     const void *peer, uint16_t app, const char *domain,
                     uint16_t dport, int64_t now)
{
    if (!s)
        return;

    if (app) {
        struct app_stat *a = app_get(s, app);

        if (a) {
            a->live++;
            /* 活跃流也算"这个应用最近有活动"：应用表里只有结算过才有
             * last_seen，新起的流不该在面板上显示成半天没动 */
            if (now > a->last_seen)
                a->last_seen = now;
        }
    }
    if (app && dev && (ipver == 4 || ipver == 6) && stats_is_local(s, ipver, dev)) {
        struct dev_app_stat *da = dev_app_get(s, ipver, dev, app, now);

        if (da)
            da->live++;
    }
    if (dev && peer && (ipver == 4 || ipver == 6)) {
        struct peer_stat *p = peer_get(s, ipver, dev, peer, now);

        if (p)
            p->live++;
    }
    if (domain && domain[0]) {
        struct domain_stat *d = dom_get(s, domain);

        if (d) {
            d->live++;
            if (now > d->last_seen)
                d->last_seen = now;
            /* 域名库补判的口径与结算时一致：应用没判出来才查库。
             * 查到之后把条目记进 url_idx（与 settle 的写法相同），
             * 同一域名后续的流就不必再查一次库。 */
            if (app == 0 && s->url) {
                if (!d->url_idx) {
                    int32_t ui = urlpack_match(s->url, domain);

                    if (ui >= 0)
                        d->url_idx = (uint32_t)ui + 1;
                }
                if (d->url_idx)
                    d->url_live++;
            }
        }
    }
    if (s->port_live)
        s->port_live[dport]++;
}

/* 增量实时计数：把这条流当前已知的维度记进去；已经记过的位不再重复。
 * 必须在 app/domain 赋值之后调用（collector 每包末尾调用一次），这样
 * 新流、后来才识别出来的流都能在一次 sync 里补齐。 */
void stats_live_flow_sync(struct stats *s, struct flow *f)
{
    if (!s || !f)
        return;
    uint8_t ipver = f->key.ipver;
    if (ipver != 4 && ipver != 6)
        return;
    const void *dev = f->client_is_src ? (const void *)f->key.src.v4
                                       : (const void *)f->key.dst.v4;
    const void *peer = f->client_is_src ? (const void *)f->key.dst.v4
                                        : (const void *)f->key.src.v4;
    uint16_t app = f->app_id;
    const char *dom = f->domain;
    uint16_t dport = f->key.dport;
    uint16_t bits = f->live_dims;

    /* 域名先到、应用后判出来：之前记的 URL 兜底连接数要撤掉，
     * 之后这条流按应用口径统计。 */
    if ((bits & STATS_LIVE_URL) && app) {
        struct domain_stat *d = dom_find(s, dom);

        if (d && d->url_live)
            d->url_live--;
        bits &= (uint16_t)~STATS_LIVE_URL;
    }

    if (!(bits & STATS_LIVE_PORT) && s->port_live) {
        s->port_live[dport]++;
        bits |= STATS_LIVE_PORT;
    }
    if (!(bits & STATS_LIVE_PEER) && dev && peer) {
        struct peer_stat *p = peer_get(s, ipver, dev, peer, f->last_seen);

        if (p) {
            p->live++;
            bits |= STATS_LIVE_PEER;
        }
    }
    if (app && !(bits & STATS_LIVE_APP)) {
        struct app_stat *a = app_get(s, app);

        if (a) {
            a->live++;
            if (f->last_seen > a->last_seen)
                a->last_seen = f->last_seen;
            bits |= STATS_LIVE_APP;
        }
        if (dev && stats_is_local(s, ipver, dev)) {
            struct dev_app_stat *da = dev_app_get(s, ipver, dev, app,
                                                  f->last_seen);

            if (da)
                da->live++;
        }
    }
    if (dom[0] && !(bits & STATS_LIVE_DOM)) {
        struct domain_stat *d = dom_get(s, dom);

        if (d) {
            d->live++;
            if (f->last_seen > d->last_seen)
                d->last_seen = f->last_seen;
            if (app == 0 && s->url) {
                if (!d->url_idx) {
                    int32_t ui = urlpack_match(s->url, dom);

                    if (ui >= 0)
                        d->url_idx = (uint32_t)ui + 1;
                }
                if (d->url_idx) {
                    d->url_live++;
                    bits |= STATS_LIVE_URL;
                }
            }
            bits |= STATS_LIVE_DOM;
        }
    }
    if (app && peer && !(bits & STATS_LIVE_APP_PEER)) {
        stats_live_key_add(s, stats_live_key(STATS_LIVE_DIM_APP_PEER, app,
                                             ipver, peer, NULL), 1);
        bits |= STATS_LIVE_APP_PEER;
    }
    if (app && dom[0] && !(bits & STATS_LIVE_APP_DOM)) {
        struct app_stat *a = app_get(s, app);
        struct domain_stat *d = dom_get(s, dom);

        if (a && d)
            stats_note_app_dom(s, a, d);
        stats_live_key_add(s, stats_live_key(STATS_LIVE_DIM_APP_DOMAIN, app,
                                             ipver, NULL, dom), 1);
        bits |= STATS_LIVE_APP_DOM;
    }
    if (dev && dom[0] && !(bits & STATS_LIVE_DEV_DOM)) {
        stats_live_key_add(s, stats_live_key(STATS_LIVE_DIM_DEV_DOMAIN, 0,
                                             ipver, dev, dom), 1);
        bits |= STATS_LIVE_DEV_DOM;
    }
    if (peer && dom[0] && !(bits & STATS_LIVE_DOM_PEER)) {
        stats_live_key_add(s, stats_live_key(STATS_LIVE_DIM_DOMAIN_PEER, 0,
                                             ipver, peer, dom), 1);
        bits |= STATS_LIVE_DOM_PEER;
    }
    f->live_dims = bits;
}

void stats_live_flow_release(struct stats *s, struct flow *f)
{
    if (!s || !f || !f->live_dims)
        return;
    uint8_t ipver = f->key.ipver;
    const void *dev = f->client_is_src ? (const void *)f->key.src.v4
                                       : (const void *)f->key.dst.v4;
    const void *peer = f->client_is_src ? (const void *)f->key.dst.v4
                                        : (const void *)f->key.src.v4;
    uint16_t app = f->app_id;
    const char *dom = f->domain;
    uint16_t dport = f->key.dport;
    uint16_t bits = f->live_dims;

    if (bits & STATS_LIVE_APP) {
        struct app_stat *a = app_find(s, app);

        if (a && a->live)
            a->live--;
        if (dev && stats_is_local(s, ipver, dev)) {
            struct dev_app_stat *da = dev_app_find(s, ipver, dev, app);

            if (da && da->live)
                da->live--;
        }
    }
    if (bits & STATS_LIVE_DOM) {
        struct domain_stat *d = dom_find(s, dom);

        if (d) {
            if (d->live)
                d->live--;
            if ((bits & STATS_LIVE_URL) && d->url_live)
                d->url_live--;
        }
    }
    if (bits & STATS_LIVE_PEER) {
        struct peer_stat *p = peer_find(s, ipver, dev, peer);

        if (p && p->live)
            p->live--;
    }
    if ((bits & STATS_LIVE_PORT) && s->port_live && s->port_live[dport])
        s->port_live[dport]--;
    if (bits & STATS_LIVE_APP_PEER)
        stats_live_key_remove(s, stats_live_key(STATS_LIVE_DIM_APP_PEER, app,
                                                ipver, peer, NULL));
    if (bits & STATS_LIVE_APP_DOM)
        stats_live_key_remove(s, stats_live_key(STATS_LIVE_DIM_APP_DOMAIN, app,
                                                ipver, NULL, dom));
    if (bits & STATS_LIVE_DEV_DOM)
        stats_live_key_remove(s, stats_live_key(STATS_LIVE_DIM_DEV_DOMAIN, 0,
                                                ipver, dev, dom));
    if (bits & STATS_LIVE_DOM_PEER)
        stats_live_key_remove(s, stats_live_key(STATS_LIVE_DIM_DOMAIN_PEER, 0,
                                                ipver, peer, dom));
    f->live_dims = 0;
}

void stats_dev_app_settle(struct stats *s, const struct flow *f)
{
    /* 与全局 app_stat 同一口径：未知应用（0）不入表 */
    if (f->app_id == 0)
        return;
    if (f->key.ipver != 4 && f->key.ipver != 6)
        return;
    const void *devaddr = f->client_is_src ? (const void *)f->key.src.v4
                                           : (const void *)f->key.dst.v4;
    if (!stats_is_local(s, f->key.ipver, devaddr))
        return;
    struct dev_app_stat *a = dev_app_get(s, f->key.ipver, devaddr, f->app_id,
                                         f->last_seen);
    if (!a)
        return;
    a->flows++;
    a->bytes += flow_bytes(f);
    a->in_bytes += f->bytes_s2c;
    a->out_bytes += f->bytes_c2s;
    a->pkts += flow_pkts(f);
}

uint32_t stats_dev_app_count(struct stats *s) { return s->dev_app_used; }

void stats_foreach_dev_app(struct stats *s, dev_app_iter_fn fn, void *arg)
{
    for (uint32_t i = 0; i < s->dev_app_cap; i++)
        if (s->dev_apps[i].ipver)
            fn(&s->dev_apps[i], arg);
}

uint32_t stats_peer_count(struct stats *s) { return s->peer_used; }

void stats_foreach_peer(struct stats *s, peer_iter_fn fn, void *arg)
{
    for (uint32_t i = 0; i < s->peer_cap; i++)
        if (s->peers[i].ipver)
            fn(&s->peers[i], arg);
}

/* 读"当前这一秒"的速率（bps），不修改任何状态。
 *
 * 与 stats_dev_rate_get 的区别是省掉三件重复劳动：调用方通常已经拿到
 * dev_stat 指针（遍历里就有），不必再按地址查一次哈希表；不必为每个设备
 * 调一次 time()；也不必为了拿 1 秒值把 60 个桶全折一遍。
 *
 * 关于 rate_sec != now_s 时返回 0：桶里留下的是上一秒的字节数，真正的
 * 清零要等下一次写入时由 rate_advance 做。旧路径会先 advance 再读，
 * 结果同样是 0。两者只在系统时钟往回跳时不同——那种情况下旧值本来
 * 就是错的（会把 60 秒前的数据当成这一秒）。 */
void stats_dev_rate_1s(const struct dev_stat *d, int64_t now_s,
                       uint64_t *in_bps, uint64_t *out_bps)
{
    int idx;

    if (in_bps)
        *in_bps = 0;
    if (out_bps)
        *out_bps = 0;
    if (!d || d->rate_sec != now_s)
        return;
    idx = (int)(now_s % RATE_BUCKETS);
    if (idx < 0)
        idx += RATE_BUCKETS;
    if (in_bps)
        *in_bps = d->rate_in[idx] * 8;
    if (out_bps)
        *out_bps = d->rate_out[idx] * 8;
}

int stats_dev_rate_get(struct stats *s, uint8_t ipver, const void *addr,
                       struct dev_rate *out)
{
    struct dev_stat *d = dev_find(s, ipver, addr);
    if (!d)
        return -1;
    memset(out, 0, sizeof(*out));
    /* 有效性同时要求"这一秒有记账"和"设备刚活跃"：只看 rate_sec 会把
     * 长时间无包的设备报成 valid，随后 rate_advance 又把桶清零，输出
     * 0 被当成真实速率。离线 pcap 的相对时间戳会自然落到 invalid，
     * 不伪造样本。 */
    int64_t last_s = d->last_seen > 0 ? d->last_seen / 1000 : 0;
    int64_t now_s = (int64_t)time(NULL);
    out->rate_1s_valid = (last_s > 0 && d->rate_sec == last_s &&
                          now_s - last_s <= 1) ? 1 : 0;
    out->rate_60s_valid = (last_s > 0 && now_s - last_s <= 1 &&
                           d->rate_first_sec > 0 &&
                           last_s >= d->rate_first_sec &&
                           last_s - d->rate_first_sec >= RATE_BUCKETS - 1)
                              ? 1 : 0;
    rate_advance(d, now_s);
    for (int i = 0; i < RATE_BUCKETS; i++) {
        int idx = (int)((now_s - i) % RATE_BUCKETS);
        if (idx < 0)
            idx += RATE_BUCKETS;
        uint64_t bi = d->rate_in[idx], bo = d->rate_out[idx];
        out->in_60s += bi;
        out->out_60s += bo;
        if (i < 5) { out->in_5s += bi; out->out_5s += bo; }
        if (i < 1) { out->in_1s += bi; out->out_1s += bo; }
    }
    out->in_1s *= 8;   out->out_1s *= 8;
    out->in_5s = out->in_5s * 8 / 5;     out->out_5s = out->out_5s * 8 / 5;
    out->in_60s = out->in_60s * 8 / 60;  out->out_60s = out->out_60s * 8 / 60;
    return 0;
}

/* ---------------- 端口累计 ---------------- */

uint32_t stats_port_count(void)
{
    return 65536u;
}

const struct port_stat *stats_port_get(const struct stats *s, uint16_t port)
{
    return (s && s->ports) ? &s->ports[port] : NULL;
}

/* ---------------- 连接明细 ---------------- *//* ---------------- 连接明细 ---------------- */

/* 速率口径说明（写在实现之前，避免后人误以为是沿用外部实现）：
 *
 * 1s / 5s / 60s 三个滑动窗口与"取最近 N 个秒级桶再折算 bps"这套算法是
 * 我们的实现选择。商业引擎能读到的速率字段只有整型 bps 与固定对象
 * TTL，具体怎么平滑、窗口多长没有可校验的对象，docs/architecture.md
 * 里这条结论标的是【推断】。
 *
 * 三个窗口的用途：1s 给实时曲线，5s 给设备榜单里的速率列（抖动小一些），
 * 60s 给趋势判断。要改窗口只动这里，不要引入新的聚合层。 */

void stats_conn_record(struct stats *s, const struct flow *f)
{
    struct conn_stat *c = &s->conns[s->conn_head];
    memset(c, 0, sizeof(*c));
    c->ipver = f->key.ipver;
    c->proto = f->key.proto;
    /* 端口按客户端视角输出：sport=客户端端口 */
    c->sport = f->client_is_src ? f->key.sport : f->key.dport;
    c->dport = f->client_is_src ? f->key.dport : f->key.sport;
    c->app_id = f->app_id;
    c->ident = f->ident;
    memcpy(c->domain, f->domain, sizeof(c->domain));
    c->pkts_c2s = f->pkts_c2s;
    c->pkts_s2c = f->pkts_s2c;
    c->bytes_c2s = f->bytes_c2s;
    c->bytes_s2c = f->bytes_s2c;
    c->first_seen = f->first_seen;
    c->last_seen = f->last_seen;
    const void *dev = f->client_is_src ? (const void *)f->key.src.v4
                                       : (const void *)f->key.dst.v4;
    const void *peer = f->client_is_src ? (const void *)f->key.dst.v4
                                        : (const void *)f->key.src.v4;
    memcpy(c->dev, dev, f->key.ipver == 4 ? 4 : 16);
    memcpy(c->peer, peer, f->key.ipver == 4 ? 4 : 16);
    s->conn_head = (s->conn_head + 1u) % s->conn_cap;
    if (s->conn_total < s->conn_cap)
        s->conn_total++;
    else
        s->conn_dropped++;
}

uint32_t stats_conn_count(struct stats *s) { return s->conn_total; }

void stats_foreach_conn(struct stats *s, conn_iter_fn fn, void *arg)
{
    for (uint32_t i = 0; i < s->conn_total; i++)
        fn(&s->conns[i], arg);
}

/* ---------------- 事实集接线 ---------------- */

void stats_fact_begin(struct stats *s)
{
    if (s && s->facts)
        facts_active_begin(s->facts);
}

int stats_fact_note_active(struct stats *s, const struct flow *f)
{
    return (s && s->facts) ? facts_active_note(s->facts, f) : -1;
}

void stats_fact_end(struct stats *s)
{
    if (s && s->facts)
        facts_active_end(s->facts);
}

int stats_fact_settle(struct stats *s, const struct flow *f)
{
    return (s && s->facts) ? facts_settle(s->facts, f) : -1;
}

const struct facts *stats_facts(const struct stats *s)
{
    return s ? s->facts : NULL;
}
