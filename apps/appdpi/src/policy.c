/* SPDX-License-Identifier: GPL-2.0-only */
#include "policy.h"

#include "geoip.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "appdpi.h"
#include "objects.h"

/*
 * 存储与 P5 的对象库同一套做法：JSON Lines、临时文件 + rename、坏行跳过。
 *
 * 一行一条记录，kind 区分：
 *   {"kind":"sched","id":1,"name":"工作日","time":"0,1-5,9:0:0-18:0:0"}
 *   {"kind":"rule","id":10,"sched":"1,3",...}
 *
 * 时段是全局资源（有编号、有名字），规则按编号多选引用；多个时段之间是
 * 「或」，不引用任何时段 = 全天生效。
 *
 * 旧格式（`kind:"group"` / `kind:"default"` / 带 group 无 id 的 sched）只在
 * 读取时兼容展开：组级时段变成全局时段，组的规则绑上该组的全部时段；
 * 旧语义下永不生效的规则（无时段的非默认组）保持停用，不让它们迁移后
 * 突然全天阻断。改写用 `appdpi policy migrate`。
 *
 * 地址字段的写法：
 *   "inip":"any"            不限
 *   "inip":"192.168.1.0/24" 网段或单个地址
 *   "inip":"@3"             引用 IP 表 id=3
 * 这三种形态与  `inip=any|1.2.3.4|3` 是同一套语义。
 */

#define POL_FILE "policy.jsonl"

static int mkdir_p(const char *path)
{
    char buf[256];
    size_t len;
    int n = snprintf(buf, sizeof(buf), "%s", path);

    if (n < 0 || (size_t)n >= sizeof(buf))
        return -1;
    len = (size_t)n;
    if (len && buf[len - 1] == '/')
        buf[len - 1] = '\0';

    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

/* ---- 极简 JSON 行读取（只支持我们自己写出去的形状）---- */

static int js(const char *line, const char *key, char *out, size_t cap)
{
    char pat[64];
    int n = snprintf(pat, sizeof(pat), "\"%s\":\"", key);

    if (n < 0 || (size_t)n >= sizeof(pat))
        return 0;
    const char *p = strstr(line, pat);
    if (!p)
        return 0;
    p += (size_t)n;

    size_t i = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) {
            p++;
            if (i + 1 < cap)
                out[i++] = *p;
            p++;
            continue;
        }
        if (i + 1 >= cap)
            return -1;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return 1;
}

static int ji(const char *line, const char *key, int *out)
{
    char pat[64];
    int n = snprintf(pat, sizeof(pat), "\"%s\":", key);

    if (n < 0 || (size_t)n >= sizeof(pat))
        return 0;
    const char *p = strstr(line, pat);
    if (!p)
        return 0;
    p += (size_t)n;
    while (*p == ' ')
        p++;
    if (!(*p == '-' || isdigit((unsigned char)*p)))
        return 0;
    *out = atoi(p);
    return 1;
}

static void jps(FILE *f, const char *s)
{
    fputc('"', f);
    for (; s && *s; s++) {
        switch (*s) {
        case '"':  fputs("\\\"", f); break;
        case '\\': fputs("\\\\", f); break;
        case '\n': fputs("\\n", f); break;
        default:   fputc(*s, f); break;
        }
    }
    fputc('"', f);
}

/* ---- 时段（全局资源）---- */

/* 定义在「求值」一节。查询时段是否命中要先刷新秒级缓存，
 * 而缓存的维护逻辑跟求值放一起更好读 */
static void sched_refresh(struct pol_store *s);

static int sched_cmp(const void *a, const void *b)
{
    const struct pol_schedset *x = a, *y = b;
    return (x->id > y->id) - (x->id < y->id);
}

static const struct pol_schedset *sched_by_id(const struct pol_store *s, int id)
{
    if (!s || id <= 0)
        return NULL;
    for (int i = 0; i < s->n_scheds; i++)
        if (s->scheds[i].id == id)
            return &s->scheds[i];
    return NULL;
}

struct pol_schedset *pol_sched_find(struct pol_store *s, int id)
{
    return (struct pol_schedset *)sched_by_id(s, id);
}

static int sched_next_id(const struct pol_store *s)
{
    int max_id = 0;

    for (int i = 0; i < s->n_scheds; i++)
        if (s->scheds[i].id > max_id)
            max_id = s->scheds[i].id;
    return max_id + 1;
}

/* 名字唯一：时段名在面板上是唯一辨认依据，两个同名时段没人分得清。
 * 改名时排除自己（id 相同不算撞名） */
static int sched_name_taken(const struct pol_store *s, const char *name, int self)
{
    for (int i = 0; i < s->n_scheds; i++) {
        if (s->scheds[i].id == self)
            continue;
        if (!strcmp(s->scheds[i].name, name))
            return 1;
    }
    return 0;
}

/* 插入一条已知编号的时段。编号重复返回 -1，容量满返回 -1。
 * 加载与新增共用，加载时不校验重名（手改过的文件不该被悄悄改名） */
static int sched_insert(struct pol_store *s, int id, const char *name,
                        const char *time)
{
    if (!s || id <= 0 || !time || pol_sched_parse(time) != 0)
        return -1;
    if (sched_by_id(s, id) || s->n_scheds >= POL_SCHEDSETS_MAX)
        return -1;

    if (s->n_scheds == s->cap_scheds) {
        int ncap = s->cap_scheds ? s->cap_scheds * 2 : 8;
        struct pol_schedset *p = realloc(s->scheds,
                                         (size_t)ncap * sizeof(*p));
        if (!p)
            return -1;
        s->scheds = p;
        s->cap_scheds = ncap;
    }
    struct pol_schedset *set = &s->scheds[s->n_scheds++];
    memset(set, 0, sizeof(*set));
    set->id = id;
    snprintf(set->name, sizeof(set->name), "%s",
             name && *name ? name : "时段");
    snprintf(set->time, sizeof(set->time), "%s", time);
    /* 文件里本来按编号升序，手改过的可能是乱的；求值要按编号稳定输出 */
    qsort(s->scheds, (size_t)s->n_scheds, sizeof(*s->scheds), sched_cmp);
    /* 新增的时段没有缓存位，必须让下一次求值重算，否则这一秒里它算"不命中" */
    s->sched_stamp = (time_t)-1;
    return set->id;
}

int pol_sched_add(struct pol_store *s, const char *name, const char *time)
{
    int id;

    if (!s || !name || !*name || !time)
        return -1;
    if (pol_sched_parse(time) != 0)
        return -2;
    if (sched_name_taken(s, name, 0))
        return -1;
    id = sched_next_id(s);
    if (sched_insert(s, id, name, time) != id)
        return -1;
    return id;
}

int pol_sched_set(struct pol_store *s, int id, const char *name,
                  const char *time)
{
    struct pol_schedset *set = pol_sched_find(s, id);

    if (!set)
        return -1;
    if (time && pol_sched_parse(time) != 0)
        return -2;
    if (name && *name && sched_name_taken(s, name, id))
        return -1;
    if (name && *name)
        snprintf(set->name, sizeof(set->name), "%s", name);
    if (time) {
        snprintf(set->time, sizeof(set->time), "%s", time);
        s->sched_stamp = (time_t)-1;
    }
    return 0;
}

int pol_sched_refs(const struct pol_store *s, int id)
{
    int n = 0;

    if (!s || id <= 0)
        return 0;
    for (int i = 0; i < s->n_rules; i++) {
        for (int k = 0; k < s->rules[i].n_sched; k++) {
            if (s->rules[i].sched[k] == id) {
                n++;
                break;
            }
        }
    }
    return n;
}

int pol_sched_del(struct pol_store *s, int id)
{
    int i;

    if (!s || id <= 0)
        return -1;
    for (i = 0; i < s->n_scheds; i++) {
        if (s->scheds[i].id != id)
            continue;
        memmove(&s->scheds[i], &s->scheds[i + 1],
                (size_t)(s->n_scheds - i - 1) * sizeof(*s->scheds));
        s->n_scheds--;
        s->sched_stamp = (time_t)-1;

        /* 引用要跟着清掉。清空之后这条规则就变成"全天"——删一个时段
         * 不该让规则凭空消失，但必须让用户知道它会变成全天生效 */
        for (int r = 0; r < s->n_rules; r++) {
            struct pol_rule *rule = &s->rules[r];
            int w = 0;

            for (int k = 0; k < rule->n_sched; k++) {
                if (rule->sched[k] == id)
                    continue;
                rule->sched[w++] = rule->sched[k];
            }
            rule->n_sched = w;
        }
        return 0;
    }
    return -1;
}

int pol_sched_hit(struct pol_store *s, int id, const struct tm *now)
{
    const struct pol_schedset *set = sched_by_id(s, id);

    if (!set)
        return 0;
    if (now)
        return pol_sched_match(set->time, now);
    sched_refresh(s);
    return set->active;
}

int pol_rule_sched_names(const struct pol_store *s, const struct pol_rule *r,
                         char *buf, size_t cap)
{
    size_t off = 0;
    int n = 0;

    if (!buf || !cap)
        return 0;
    buf[0] = '\0';
    for (int i = 0; r && i < r->n_sched; i++) {
        const struct pol_schedset *set = sched_by_id(s, r->sched[i]);
        int w;

        if (!set)
            continue;   /* 悬空引用不显示，由加载/删时段的路径负责清掉 */
        w = snprintf(buf + off, cap - off, "%s%s", n ? "," : "", set->name);
        if (w < 0 || (size_t)w >= cap - off)
            break;
        off += (size_t)w;
        n++;
    }
    if (n == 0)
        snprintf(buf, cap, "%s", "全天");
    return n;
}

/* ---- 规则 ---- */

static int rule_cmp(const void *a, const void *b)
{
    const struct pol_rule *x = a, *y = b;
    return (x->id > y->id) - (x->id < y->id);
}

struct pol_rule *pol_find_rule(struct pol_store *s, int id)
{
    if (!s || id <= 0)
        return NULL;
    for (int i = 0; i < s->n_rules; i++)
        if (s->rules[i].id == id)
            return &s->rules[i];
    return NULL;
}

int pol_rule_log_enabled(struct pol_store *s, int id)
{
    struct pol_rule *r = pol_find_rule(s, id);

    return r && r->enable && r->log;
}

/* 定义在下面的地址匹配一节之后：它要用 addr_cond */
static void pol_rule_prepare(struct pol_rule *r);

/* 规则按 id 升序执行，这是 语义（setrule 的 newid 用来改
 * 规则号，等于改次序）。存的时候就排好，执行时不再排序。 */
int pol_put_rule(struct pol_store *s, const struct pol_rule *r)
{
    if (!s || !r || r->id <= 0)
        return -1;
    if (r->n_sched < 0 || r->n_sched > POL_RULE_SCHED_MAX)
        return -1;

    for (int i = 0; i < s->n_rules; i++) {
        if (s->rules[i].id == r->id) {
            s->rules[i] = *r;
            pol_rule_prepare(&s->rules[i]);
            return 0;
        }
    }
    if (s->n_rules >= POL_RULES_MAX)
        return -1;

    if (s->n_rules == s->cap_rules) {
        int ncap = s->cap_rules ? s->cap_rules * 2 : 16;
        struct pol_rule *p = realloc(s->rules, (size_t)ncap * sizeof(*p));
        if (!p)
            return -1;
        s->rules = p;
        s->cap_rules = ncap;
    }
    s->rules[s->n_rules] = *r;
    pol_rule_prepare(&s->rules[s->n_rules]);
    s->n_rules++;

    qsort(s->rules, (size_t)s->n_rules, sizeof(*s->rules), rule_cmp);
    return 0;
}

int pol_del_rule(struct pol_store *s, int id)
{
    if (!s)
        return -1;
    for (int i = 0; i < s->n_rules; i++) {
        if (s->rules[i].id != id)
            continue;
        memmove(&s->rules[i], &s->rules[i + 1],
                (size_t)(s->n_rules - i - 1) * sizeof(*s->rules));
        s->n_rules--;
        return 0;
    }
    return -1;
}

/* ---- 端口区间 ---- */

int pol_parse_port_range(const char *s, int *lo, int *hi)
{
    if (!s || !*s) {
        *lo = *hi = 0;
        return 0;
    }
    if (!strcmp(s, "any")) {
        *lo = *hi = 0;
        return 0;
    }

    const char *dash = strchr(s, '-');
    char *end = NULL;
    long a, b;

    a = strtol(s, &end, 10);
    if (end == s || a < 0 || a > 65535)
        return -1;
    if (!dash) {
        *lo = *hi = (int)a;
        return 0;
    }
    const char *p = dash + 1;
    b = strtol(p, &end, 10);
    if (end == p || b < 0 || b > 65535 || b < a)
        return -1;
    *lo = (int)a;
    *hi = (int)b;
    return 0;
}

/* ---- 地址匹配 ---- */

/* 一条地址条件是三类之一：任意 / 单个 IPv4 网段 / 引用 IP 表。
 *
 * 文本形态只在装载时解析一次：`parse_addr` 把它变成下面的结构，IP 那一类
 * 还会用 appdpi_cidr4_compile 编译成 net/mask。数据面（每条新流的每条规则）
 * 只做位运算，不再做 snprintf/strchr/atoi/inet_pton。 */
struct addr_cond {
    int kind;
    int group;
    int ok;              /* kind==POL_ADDR_IP 时：文本是否编译成功 */
    uint32_t net, mask;
};

/* 把一个地址字段解析成条件。返回 0 成功，-1 表示字段非法（`@` 后面不是
 * 正数）——兼容行为的判据是 strtol 的停止位置，`@3x` 这种尾随垃圾仍算合法，
 * 这里保持一致。 */
static int parse_addr(const char *s, struct addr_cond *c)
{
    memset(c, 0, sizeof(*c));
    if (!s || !*s || !strcmp(s, "any")) {
        c->kind = POL_ADDR_ANY;
        return 0;
    }
    if (*s == '@') {
        char *end = NULL;
        long v = strtol(s + 1, &end, 10);
        if (end == s + 1 || v <= 0)
            return -1;
        c->kind = POL_ADDR_GROUP;
        c->group = (int)v;
        return 0;
    }
    c->kind = POL_ADDR_IP;
    c->ok = appdpi_cidr4_compile(s, &c->net, &c->mask);
    return 0;
}

/* 地址条件与一个地址比较。is_v6 的输入对 IP/GROUP 条件一律不匹配：
 * 规则地址只有 32 位。调度格式串是 `ipmin=%d ipmax=%d`，
 * 规则匹配函数也按 32 位取值（`rules_match_ip4(rs, uint32_t ip_be)`），
 * 加了 `addrule` 的全部字段里也没有 IPv6 的地址参数。所以"IPv4 字面量的
 * 规则不约束 IPv6 流量"与 行为一致。真要按网段管 IPv6，
 * 现在能做的是用应用/域名/端口这些与地址无关的条件。 */
static int addr_match(const struct addr_cond *c, uint32_t addr, int is_v6,
                      const struct pol_store *st)
{
    if (c->kind == POL_ADDR_ANY)
        return 1;
    if (is_v6)
        return 0;
    if (c->kind == POL_ADDR_IP)
        return c->ok && ((ntohl(addr) & c->mask) == c->net);
    if (c->kind != POL_ADDR_GROUP || !st || !st->objs)
        return 0;

    const struct obj_group *g = obj_find(st->objs, OBJ_TYPE_IP, c->group);
    if (!g)
        return 0;
    /* 成员在 obj_add_member 里就编译好了，这里只做位比较。非法成员
     * （cidr_ok=0）跳过，与原来 inet_pton 失败返回 0 等价 */
    for (int i = 0; i < g->n_members; i++) {
        const struct obj_member *m = &g->members[i];
        if (m->cidr_ok && (ntohl(addr) & m->cidr_mask) == m->cidr_net)
            return 1;
    }
    return 0;
}

/* ---- 匹配 ---- */

static int port_match(int lo, int hi, int port)
{
    if (lo == 0 && hi == 0)
        return 1;
    return port >= lo && port <= hi;
}

static int app_match(const struct pol_rule *r, uint32_t app_id)
{
    if (r->n_app == 0)
        return 1;
    int hit = 0;
    for (int i = 0; i < r->n_app; i++)
        if (r->app[i] == app_id)
            hit = 1;
    return r->app_not ? !hit : hit;
}

/* 装载时把地址条件解析并编译一次，结果写回规则。数据面因此不再碰字符串。
 *
 * 非法文本（`@abc`、无法解析的网段）落成"IP 类但 ok=0"，效果与改造前
 * "每次当场解析失败 → 这条规则不命中"完全一致；规则文本本身原样保留，
 * 界面与存盘看到的仍是用户输入的那串。 */
static void pol_rule_prepare(struct pol_rule *r)
{
    struct addr_cond c;

    if (parse_addr(r->inip, &c) != 0)
        memset(&c, 0, sizeof(c)), c.kind = POL_ADDR_IP, c.ok = 0;
    r->inip_kind = c.kind;
    r->inip_group = c.group;
    r->inip_ok = c.kind == POL_ADDR_IP ? c.ok : 1;
    r->inip_net = c.net;
    r->inip_mask = c.mask;

    if (parse_addr(r->outip, &c) != 0)
        memset(&c, 0, sizeof(c)), c.kind = POL_ADDR_IP, c.ok = 0;
    r->outip_kind = c.kind;
    r->outip_group = c.group;
    r->outip_ok = c.kind == POL_ADDR_IP ? c.ok : 1;
    r->outip_net = c.net;
    r->outip_mask = c.mask;
}

/* 这条规则带不带显式的地址/端口条件。
 *
 * 判据必须是"用户写了没有"，不能看 inip_kind/outip_kind：那对字段是装载时
 * 从同一份文本算出来的派生值，地址文本非法时它也是"IP 类"，拿它当"用户写了
 * 条件"的判据会把这类规则当成"只按应用命中"，于是一律走 infra_skip
 * （DNS/NTP/内网目的地不丢），阻断静默失效：日志里有命中，nft 里一条都没有。
 *
 * "any" 是命令行的默认值，等价于没写。 */
static int cond_written(const char *s)
{
    return s && s[0] && strcmp(s, "any") != 0;
}

static int rule_has_port_cond(const struct pol_rule *r)
{
    return r->inport_lo || r->inport_hi || r->outport_lo || r->outport_hi;
}

static int rule_has_cond(const struct pol_rule *r)
{
    if (rule_has_port_cond(r))
        return 1;
    if (cond_written(r->inip) || cond_written(r->outip))
        return 1;
    if (cond_written(r->inif))
        return 1;
    return 0;
}

/* 两个 ASCII 串忽略大小写比较（只用于 ISO 码，不会遇到非 ASCII）。 */
static int ascii_caseeq(const char *a, const char *b)
{
    for (; *a && *b; a++, b++) {
        int ca = (unsigned char)*a, cb = (unsigned char)*b;

        if (ca >= 'a' && ca <= 'z')
            ca -= 'a' - 'A';
        if (cb >= 'a' && cb <= 'z')
            cb -= 'a' - 'A';
        if (ca != cb)
            return 0;
    }
    return *a == '\0' && *b == '\0';
}

/* 国名比较。纯真库（qqwry）把「国家–省–市」整串塞进 country 字段
 * （`中国–浙江–杭州`），不先截断的话 `--geo 中国` 一条都命中不了——
 * 这不是理论风险：第一版就是这么写，真机上一试就不命中。
 * ip2region 的 country 是干净的国名，走 strcmp 那一支。 */
static int country_eq(const char *want, const char *country)
{
    size_t n = strlen(want);

    if (n == 0 || strncmp(want, country, n) != 0)
        return 0;
    if (country[n] == '\0')
        return 1;
    /* U+2013（–，3 字节）之后是省/市，不属于国名 */
    return (unsigned char)country[n] == 0xE2 &&
           (unsigned char)country[n + 1] == 0x80 &&
           (unsigned char)country[n + 2] == 0x93;
}

/* 地理条件。返回 1 = 这条规则的地理条件成立（含 geo_not 反转后）。
 *
 * 语义边界（写在 policy.h 里那条取舍的实现）：
 *   - 没写地理条件 → 成立；
 *   - 写了但地库没加载、或这个地址查不到 → **不成立**，不看 geo_not；
 *   - 查到了：国别（ISO 或国名）与省名两个条件都成立才算成立，再按
 *     geo_not 反转。
 *
 * 查不到时为什么连 geo_not 也不反转：`--geo CN --geo-not` 的意图是
 * "非中国地址拦掉"，库缺失时线下几十万条流会被一次性拦掉。宁可规则不生效，
 * 也不能在资源缺失时反向放大成全部命中。 */
static int geo_match(const struct pol_rule *r, const struct pol_query *q,
                     const uint8_t *peer, uint8_t ipver)
{
    if (!r->geo[0] && !r->geop[0])
        return 1;
    if (!q->geo || geoip_set_count(q->geo) == 0)
        return 0;
    if (!peer)
        return 0;

    struct geoip_region reg;

    if (geoip_set_lookup_authority_v(q->geo, peer, ipver, &reg) < 0)
        return 0;

    int hit = 1;

    if (r->geo[0]) {
        /* 两种写法：2 个 ASCII 字母按 ISO 码比；否则按国名整串比
         * （qqwry 是 GBK 库不提供 ISO，只有国名，所以国名是必需的退路） */
        int is_iso = strlen(r->geo) == 2 && isascii((unsigned char)r->geo[0]) &&
                     isascii((unsigned char)r->geo[1]);
        int ok = 0;

        if (is_iso && reg.iso[0])
            ok = ascii_caseeq(r->geo, reg.iso);
        /* 国名比较：ASCII 国名（ip2region 的英文库给 `United States`）忽略
         * 大小写，中文国名逐字节比。纯真库是 GBK 转出来的中文，ip2region
         * 中文库也是中文，两种都走 strcmp 那一支 */
        if (!ok && reg.country[0]) {
            int ascii = 1;

            for (const char *p = reg.country; *p; p++)
                if (!isascii((unsigned char)*p))
                    ascii = 0;
            ok = ascii ? ascii_caseeq(r->geo, reg.country)
                       : country_eq(r->geo, reg.country);
        }
        hit = ok;
    }
    if (hit && r->geop[0])
        hit = reg.province[0] && strcmp(r->geop, reg.province) == 0;

    return r->geo_not ? !hit : hit;
}

static int rule_match(const struct pol_rule *r, const struct pol_query *q,
                      const struct pol_store *st)
{
    if (!r->enable)
        return 0;

    /* 方向： dir 区分上下行，0 表示不限 */
    if (r->dir != POL_DIR_ANY) {
        int up = q->dev_is_src ? POL_DIR_UP : POL_DIR_DOWN;
        if (r->dir != up)
            return 0;
    }

    if (r->inif[0] && q->iface && strcmp(r->inif, q->iface))
        return 0;

    /* 内网地址在 src 侧时 src 是 inip，否则 dst 是 inip。
     * 条件本身在装载时已经编译好（pol_rule_prepare），这里只取出来比 */
    uint32_t inner = q->dev_is_src ? q->src : q->dst;
    uint32_t outer = q->dev_is_src ? q->dst : q->src;

    struct addr_cond c;
    c.kind = r->inip_kind;
    c.group = r->inip_group;
    c.ok = r->inip_ok;
    c.net = r->inip_net;
    c.mask = r->inip_mask;
    if (!addr_match(&c, inner, q->is_v6, st))
        return 0;

    c.kind = r->outip_kind;
    c.group = r->outip_group;
    c.ok = r->outip_ok;
    c.net = r->outip_net;
    c.mask = r->outip_mask;
    if (!addr_match(&c, outer, q->is_v6, st))
        return 0;

    int sport = q->sport, dport = q->dport;
    /* 端口方向同样按内外网翻 */
    int inport = q->dev_is_src ? sport : dport;
    int outport = q->dev_is_src ? dport : sport;

    if (!port_match(r->inport_lo, r->inport_hi, inport))
        return 0;
    if (!port_match(r->outport_lo, r->outport_hi, outport))
        return 0;

    /* 地理条件比的是**对端**地址：内网地址在哪个国家对"按国家阻断"没有
     * 意义，有意义的是它在跟谁通信 */
    const uint8_t *peer = NULL;

    if (q->is_v6)
        peer = q->dev_is_src ? q->dst6 : q->src6;
    else
        peer = (const uint8_t *)&outer;
    if (!geo_match(r, q, peer, q->is_v6 ? 6 : 4))
        return 0;

    if (!app_match(r, q->app_id))
        return 0;

    return 1;
}

/* ---- 求值 ---- */

/* 秒级缓存：同一秒内的新流复用同一份「哪些时段命中」的结果。
 * 只有在线路径（now == NULL）走缓存；注入时刻的调用直接算，保证可复现。
 *
 * 为什么要缓存：一条时段串的判定要 sscanf 九个整数，规则上限 512 条，
 * 逐条现算就是每条新流上千次 sscanf。判定是每条新流一次，不是每包，
 * 但流量的突发就是新流突发，这个开销落在首包路径上 */
static void sched_refresh(struct pol_store *s)
{
    time_t t = time(NULL);
    struct tm tm_buf;

    if (t == s->sched_stamp)
        return;
    if (!localtime_r(&t, &tm_buf)) {
        /* 时钟读不出来时按"都不在窗口内"处理。反过来（当成命中）会让
         * 本该只在夜间生效的规则全天阻断，那是更坏的失败方向 */
        for (int i = 0; i < s->n_scheds; i++)
            s->scheds[i].active = 0;
        s->sched_stamp = t;
        return;
    }
    for (int i = 0; i < s->n_scheds; i++)
        s->scheds[i].active = pol_sched_match(s->scheds[i].time, &tm_buf);
    s->sched_stamp = t;
}

int pol_rule_in_window(const struct pol_rule *r, struct pol_store *s,
                       const struct tm *now)
{
    if (!r)
        return 0;
    /* 不绑时段 = 全天生效。这是新模型里最常见的配置，放在最前面短路 */
    if (r->n_sched == 0)
        return 1;
    for (int i = 0; i < r->n_sched; i++) {
        if (pol_sched_hit(s, r->sched[i], now))
            return 1;
    }
    return 0;
}

/* 调试开关缓存。判定在每条新流的首包路径上，getenv 要扫 environ 链表，
 * 累计起来是实打实的开销；这些变量只在启动前设置，运行期改环境变量
 * 本就不生效（与 collect.c / matcher.c 的同类开关一致）。 */
int pol_trace_enabled(void)
{
    static int on = -1;

    if (on < 0)
        on = getenv("APPDFI_POL_TRACE") != NULL;
    return on;
}

int pol_eval_at(struct pol_store *s, const struct tm *now,
                const struct pol_query *q, struct pol_decision *out)
{
    memset(out, 0, sizeof(*out));
    out->tos = -1;

    if (!s || !q)
        return -1;
    if (s->n_rules == 0)
        return 0;

    if (!now)
        sched_refresh(s);

    /* 调试开关每轮取一次（首次取完就缓存）。原来写在规则循环里，
     * 一条新流最多要扫几十上百次 environ 链表 */
    const int trace = pol_trace_enabled();

    if (trace) {
        fprintf(stderr, "S: rules=%d scheds=%d\n", s->n_rules, s->n_scheds);
        for (int i = 0; i < s->n_scheds; i++)
            fprintf(stderr, "T: sched id=%d name=%s time=%s hit=%d\n",
                    s->scheds[i].id, s->scheds[i].name, s->scheds[i].time,
                    pol_sched_hit(s, s->scheds[i].id, now));
    }

    /* 规则已经按 id 升序存好，这里顺序走一遍即可：不再每条新流
     * malloc 一个合并数组再 qsort */
    for (int i = 0; i < s->n_rules; i++) {
        const struct pol_rule *r = &s->rules[i];
        int inwin = pol_rule_in_window(r, s, now);
        int m = inwin ? rule_match(r, q, s) : 0;

        if (trace && i < 5)
            fprintf(stderr, "M: id=%d win=%d m=%d inip=%s outip=%s dir=%d en=%d\n",
                    r->id, inwin, m, r->inip, r->outip, r->dir, r->enable);
        if (!m)
            continue;

        out->matched = r->id;
        out->has_cond = rule_has_cond(r);
        out->has_port_cond = rule_has_port_cond(r);
        out->action = r->action;
        out->pipe = r->pipe;
        out->pri = r->pri;
        out->ttl = r->block_ttl;
        out->log = r->log;
        out->iprate_up = r->iprate_up;
        out->iprate_down = r->iprate_down;
        out->tos = r->tos;
        snprintf(out->desc, sizeof(out->desc), "%s", r->desc);
        /* 时段名代替了原来的组名：日志里的 "策略号/名字:备注" 现在指的是
         * 命中时规则所处的时段，没绑时段就是「全天」 */
        out->n_sched = r->n_sched;
        pol_rule_sched_names(s, r, out->sched_name, sizeof(out->sched_name));

        /* deny 是终态：置了 DROP 位之后后续 hook 与发包都会跳过，
         * 所以 next=1 对 deny 没有意义（流水线也是这个行为） */
        if (r->action == POL_ACT_DENY)
            break;
        if (!r->next)
            break;
        /* next=1 继续匹配；后面的规则可以覆盖动作（pkt->ifout 后来者胜） */
    }
    return 0;
}

int pol_eval_active(struct pol_store *s, const struct pol_query *q,
                    struct pol_decision *out)
{
    return pol_eval_at(s, NULL, q, out);
}

/* ---- 时段串 ---- */

int pol_sched_parse(const char *str)
{
    int mon, sd, ed, sh, sm, ss, eh, em, es;

    if (!str)
        return -1;
    /* 与 匹配逻辑 的格式串一致 */
    if (sscanf(str, "%d,%d-%d,%d:%d:%d-%d:%d:%d", &mon, &sd, &ed, &sh, &sm,
               &ss, &eh, &em, &es) != 9)
        return -1;

    /* 边界与校验逐条对齐：月 0–12、日 1–31、时 0–23、分秒 0–59 */
    if (mon < 0 || mon > 12)
        return -2;
    if (sd < 1 || sd > 31 || ed < 1 || ed > 31)
        return -2;
    if (sh < 0 || sh > 23 || eh < 0 || eh > 23)
        return -2;
    if (sm < 0 || sm > 59 || em < 0 || em > 59)
        return -2;
    if (ss < 0 || ss > 59 || es < 0 || es > 59)
        return -2;

    /* 起止顺序：默认行为只比区间，不纠错；起点晚于终点的时段永远不命中，
     * 这里直接拒掉，免得配错了还以为是引擎的问题 */
    if (sd > ed)
        return -2;
    int start = sh * 3600 + sm * 60 + ss;
    int end = eh * 3600 + em * 60 + es;
    if (start > end)
        return -2;
    return 0;
}

int pol_sched_match(const char *str, const struct tm *now)
{
    int mon, sd, ed, sh, sm, ss, eh, em, es;
    struct tm tm_buf;
    time_t t;

    if (!str)
        return 0;
    if (sscanf(str, "%d,%d-%d,%d:%d:%d-%d:%d:%d", &mon, &sd, &ed, &sh, &sm,
               &ss, &eh, &em, &es) != 9)
        return 0;

    if (now) {
        tm_buf = *now;
    } else {
        t = time(NULL);
        if (!localtime_r(&t, &tm_buf))
            return 0;
    }

    /* 星期：tm_wday 0=周日，默认行为折成 7，周一到周六是 1..6 */
    int wday = tm_buf.tm_wday == 0 ? 7 : tm_buf.tm_wday;

    int day_hit;
    if (mon == 0)
        day_hit = (sd <= wday && wday <= ed);
    else
        day_hit = (tm_buf.tm_mon + 1 == mon && sd <= tm_buf.tm_mday &&
                   tm_buf.tm_mday <= ed);
    if (!day_hit)
        return 0;

    int cur = tm_buf.tm_hour * 3600 + tm_buf.tm_min * 60 + tm_buf.tm_sec;
    return cur >= sh * 3600 + sm * 60 + ss && cur <= eh * 3600 + em * 60 + es;
}

/* ---- 存储 ---- */

/* 旧格式的组记录：只在加载期间存在。组级时段在内存里展开成全局时段，
 * 这个表把「组 → 展开出来的时段编号」记下来，供第二轮给规则绑引用 */
struct legacy_group {
    int id;
    int seen;
    int sched_ids[POL_SCHED_MAX];
    int n_sched;
};

#define POL_LEGACY_GROUPS_MAX 64

struct load_ctx {
    struct pol_store *s;
    const char *path;
    FILE *report;            /* 迁移报告；NULL 时告警写 stderr */
    struct legacy_group *lg;
    int n_lg;
    int legacy_default;      /* 旧格式的默认组 */
    int n_bad;
    int first_bad;
    int n_legacy_groups;
};

/* 一行说明。迁移命令要的是可读的报告（stdout），普通加载要的是告警（stderr），
 * 同一句话两边都要说——静默停用规则是最坏的失败方式 */
static void lnote(struct load_ctx *c, const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    FILE *f = c->report ? c->report : stderr;

    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (c->report)
        fprintf(f, "%s\n", buf);
    else
        fprintf(f, "W: %s\n", buf);
}

/* 只写迁移报告、不走 stderr 的一行。「旧组 1 → 时段 1」这种映射是
 * 迁移命令要给人核对的内容；普通加载时它只是噪声，而且引擎每次 SIGHUP
 * 都会加载一遍，全打出来会把真正的告警淹掉 */
static void lmap(struct load_ctx *c, const char *fmt, ...)
{
    char buf[512];
    va_list ap;

    if (!c->report)
        return;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fprintf(c->report, "%s\n", buf);
}

static struct legacy_group *legacy_get(struct load_ctx *c, int id)
{
    for (int i = 0; i < c->n_lg; i++)
        if (c->lg[i].id == id)
            return &c->lg[i];
    if (c->n_lg >= POL_LEGACY_GROUPS_MAX)
        return NULL;
    struct legacy_group *g = &c->lg[c->n_lg++];
    memset(g, 0, sizeof(*g));
    g->id = id;
    return g;
}

static struct legacy_group *legacy_find(struct load_ctx *c, int id)
{
    for (int i = 0; i < c->n_lg; i++)
        if (c->lg[i].id == id)
            return &c->lg[i];
    return NULL;
}

/* 解析一条规则的字段。两轮加载共用：第一轮跳过规则行，第二轮真正解析 */
static void parse_rule_line(const char *line, struct pol_rule *r, int *group_id)
{
    char tmp[POL_IP_MAX];

    memset(r, 0, sizeof(*r));
    r->enable = 1;
    r->tos = -1;
    *group_id = 0;

    ji(line, "id", &r->id);
    ji(line, "group", group_id);      /* 旧格式才有；新格式没有组 */
    js(line, "desc", r->desc, sizeof(r->desc));
    js(line, "inif", r->inif, sizeof(r->inif));
    js(line, "inip", r->inip, sizeof(r->inip));
    js(line, "outip", r->outip, sizeof(r->outip));
    js(line, "geo", r->geo, sizeof(r->geo));
    js(line, "geop", r->geop, sizeof(r->geop));
    ji(line, "geo_not", &r->geo_not);
    ji(line, "dir", &r->dir);
    ji(line, "action", &r->action);
    ji(line, "pipe", &r->pipe);
    ji(line, "pri", &r->pri);
    ji(line, "tos", &r->tos);
    ji(line, "next", &r->next);
    /* 磁盘上的键仍是 ttl，改名的只是结构体成员 */
    ji(line, "ttl", &r->block_ttl);
    ji(line, "log", &r->log);
    ji(line, "iprate_up", &r->iprate_up);
    ji(line, "iprate_down", &r->iprate_down);
    ji(line, "app_not", &r->app_not);
    ji(line, "enable", &r->enable);

    /* tmp 必须每行清零：这个字段可能整行不存在，js() 返回 0 时
     * 不清的话会沿用上一条规则的值（端口被串到别的规则上）。 */
    tmp[0] = '\0';
    if (js(line, "inport", tmp, sizeof(tmp)) == 1)
        pol_parse_port_range(tmp, &r->inport_lo, &r->inport_hi);
    tmp[0] = '\0';
    if (js(line, "outport", tmp, sizeof(tmp)) == 1)
        pol_parse_port_range(tmp, &r->outport_lo, &r->outport_hi);

    /* app 写成 "537,893" 这样的列表 */
    tmp[0] = '\0';
    if (js(line, "app", tmp, sizeof(tmp)) == 1) {
        char *p = tmp;
        while (*p && r->n_app < POL_APPS_MAX) {
            r->app[r->n_app++] = (uint32_t)strtoul(p, &p, 10);
            while (*p == ',' || *p == ' ')
                p++;
        }
    }
}

/* 第一轮：时段、旧组、旧默认组。规则留到第二轮——旧格式里规则可能出现在
 * 它所属组的时段之前（手改过的文件），一轮读完再展开才不会漏 */
static void load_pass1(struct load_ctx *c, FILE *f)
{
    struct pol_store *s = c->s;
    char line[2048];
    int lineno = 0;

    while (fgets(line, sizeof(line), f)) {
        char kind[16];

        lineno++;
        if (!strchr(line, '}')) {
            if (!c->n_bad)
                c->first_bad = lineno;
            c->n_bad++;
            continue;
        }
        if (js(line, "kind", kind, sizeof(kind)) != 1) {
            if (!c->n_bad)
                c->first_bad = lineno;
            c->n_bad++;
            continue;
        }

        if (!strcmp(kind, "sched")) {
            char tstr[POL_SCHED_STR], name[POL_NAME_MAX];
            int id = 0, gid = 0;

            if (js(line, "time", tstr, sizeof(tstr)) != 1) {
                if (!c->n_bad)
                    c->first_bad = lineno;
                c->n_bad++;
                continue;
            }
            if (ji(line, "id", &id) && id > 0) {
                /* 新格式：全局时段 */
                if (js(line, "name", name, sizeof(name)) != 1)
                    snprintf(name, sizeof(name), "时段 %d", id);
                if (sched_insert(s, id, name, tstr) != id)
                    lnote(c, "时段 id=%d 重复或已满（%d 条），这一条被跳过",
                          id, POL_SCHEDSETS_MAX);
            } else if (ji(line, "group", &gid) && gid > 0) {
                /* 旧格式：组级时段 → 在内存里展开成全局时段 */
                struct legacy_group *g = legacy_get(c, gid);
                int nid = sched_next_id(s);

                snprintf(name, sizeof(name), "时段 %d", s->n_scheds + 1);
                if (sched_insert(s, nid, name, tstr) != nid) {
                    if (!c->n_bad)
                        c->first_bad = lineno;
                    c->n_bad++;
                    continue;
                }
                if (g && g->n_sched < POL_SCHED_MAX)
                    g->sched_ids[g->n_sched++] = nid;
                s->mig.legacy_scheds++;
                lmap(c, "旧组 %d 的时段 %s → 全局时段 %d「%s」", gid, tstr, nid,
                     name);
            } else {
                if (!c->n_bad)
                    c->first_bad = lineno;
                c->n_bad++;
            }
        } else if (!strcmp(kind, "group")) {
            char name[POL_NAME_MAX];
            int id = 0;

            if (!ji(line, "id", &id) || id <= 0) {
                if (!c->n_bad)
                    c->first_bad = lineno;
                c->n_bad++;
                continue;
            }
            if (js(line, "name", name, sizeof(name)) != 1)
                snprintf(name, sizeof(name), "组 %d", id);
            struct legacy_group *g = legacy_get(c, id);
            if (g) {
                g->seen = 1;
                c->n_legacy_groups++;
                lmap(c, "读到旧策略组 %d「%s」（组本身不再保留）", id, name);
            }
        } else if (!strcmp(kind, "default")) {
            int gid = 0;

            if (ji(line, "group", &gid))
                c->legacy_default = gid;
        } else if (!strcmp(kind, "rule")) {
            /* 第二轮处理 */
        } else {
            if (!c->n_bad)
                c->first_bad = lineno;
            c->n_bad++;
        }
    }
    s->mig.legacy_groups = c->n_legacy_groups;
}

/* 给一条规则定生效时段。返回 1 表示已经定好，0 表示这条规则要停用 */
static int load_rule_scheds(struct load_ctx *c, const char *line,
                            struct pol_rule *r, int group_id)
{
    char tmp[POL_SCHED_STR * 4];
    struct pol_store *s = c->s;

    tmp[0] = '\0';
    if (js(line, "sched", tmp, sizeof(tmp)) == 1) {
        /* 新格式：引用一串时段 id */
        char *p = tmp;

        while (*p && r->n_sched < POL_RULE_SCHED_MAX) {
            char *end = p;
            long v = strtol(p, &end, 10);

            if (end == p)
                break;
            p = end;
            while (*p == ',' || *p == ' ')
                p++;
            if (v <= 0)
                continue;
            if (!sched_by_id(s, (int)v)) {
                s->mig.dangling_scheds++;
                lnote(c, "规则 %d 引用的时段 %ld 不存在，这条引用已丢弃",
                      r->id, v);
                continue;
            }
            r->sched[r->n_sched++] = (int)v;
        }
        return 1;
    }

    if (group_id <= 0)
        return 1;      /* 既没有 sched 也没有 group：全天生效 */

    /* 旧格式：规则继承所属组的全部时段 */
    struct legacy_group *g = legacy_find(c, group_id);
    int dg = c->legacy_default > 0 ? c->legacy_default
            : (c->n_lg > 0 ? c->lg[0].id : 0);

    if (g && g->n_sched > 0) {
        for (int i = 0; i < g->n_sched && r->n_sched < POL_RULE_SCHED_MAX; i++)
            r->sched[r->n_sched++] = g->sched_ids[i];
        return 1;
    }
    if (group_id == dg)
        return 1;      /* 旧默认组恒生效、不看时段 → 迁移成全天 */

    /* 没有时段的非默认组在旧语义下永不生效。直接迁成全天等于把一批
     * 从来没拦过任何流量的规则变成全天阻断——那是迁移事故，不是迁移 */
    s->mig.disabled_rules++;
    lnote(c, "规则 %d 原属无时段的组 %d（旧语义下永不生效），迁移后保持停用",
          r->id, group_id);
    return 0;
}

/* 第二轮：规则。跨组撞号时保留先出现者，后来的重编成 max_id+1 */
static void load_pass2(struct load_ctx *c, FILE *f)
{
    struct pol_store *s = c->s;
    char line[2048];
    int lineno = 0;

    while (fgets(line, sizeof(line), f)) {
        char kind[16];
        struct pol_rule r;
        int gid = 0;

        lineno++;
        if (!strchr(line, '}'))
            continue;      /* 第一轮已经计过坏行 */
        if (js(line, "kind", kind, sizeof(kind)) != 1)
            continue;
        if (strcmp(kind, "rule"))
            continue;

        parse_rule_line(line, &r, &gid);
        if (r.id <= 0) {
            if (!c->n_bad)
                c->first_bad = lineno;
            c->n_bad++;
            continue;
        }
        if (!load_rule_scheds(c, line, &r, gid))
            r.enable = 0;

        if (pol_find_rule(s, r.id)) {
            int nid = 0;

            for (int i = 0; i < s->n_rules; i++)
                if (s->rules[i].id > nid)
                    nid = s->rules[i].id;
            nid++;
            lnote(c, "规则 %d 与已有规则撞号（旧组 %d），重编为 %d", r.id, gid,
                  nid);
            s->mig.remapped_rules++;
            r.id = nid;
        }
        if (pol_put_rule(s, &r) != 0)
            lnote(c, "规则 %d 写入失败（超过上限 %d 条），已跳过", r.id,
                  POL_RULES_MAX);
    }
}

struct pol_store *pol_load_report(const char *dir, FILE *report)
{
    struct pol_store *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    snprintf(s->dir, sizeof(s->dir), "%s", dir ? dir : "");
    /* 0 是合法时间戳，用 -1 表示"还没算过" */
    s->sched_stamp = (time_t)-1;

    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s", s->dir, POL_FILE);
    if (n < 0 || (size_t)n >= sizeof(path))
        return s;

    FILE *f = fopen(path, "r");
    if (!f)
        return s;

    struct load_ctx c;
    memset(&c, 0, sizeof(c));
    c.s = s;
    c.path = path;
    c.report = report;
    c.lg = calloc(POL_LEGACY_GROUPS_MAX, sizeof(*c.lg));
    if (!c.lg) {
        fclose(f);
        return s;
    }

    load_pass1(&c, f);
    rewind(f);
    load_pass2(&c, f);
    fclose(f);
    free(c.lg);

    /* 坏行一律跳过（一行坏了不该让整份配置作废），但要说一声：静默跳过
     * 会表现为「规则凭空少了」，而配置文件通常是 CLI 写的，很少坏——真坏
     * 了多半是断电写了半截或手工编辑出错，这时候用户需要知道 */
    if (c.n_bad)
        fprintf(stderr, "W: %s 有 %d 行格式不对（首条在第 %d 行），已跳过\n",
                path, c.n_bad, c.first_bad);

    /* 旧格式只读兼容：不改文件，但下次写操作会把整份文件改写成新格式，
     * 所以要让用户知道有这一步、以及怎么先备份 */
    if (s->mig.legacy_groups || s->mig.legacy_scheds || c.legacy_default) {
        if (c.report) {
            fprintf(c.report, "旧格式：%d 个策略组、%d 条组级时段；已展开为 %d 条全局时段\n",
                    s->mig.legacy_groups, s->mig.legacy_scheds, s->n_scheds);
        } else {
            fprintf(stderr,
                    "W: %s 仍是旧格式（策略组）：已按兼容模式展开为全局时段；"
                    "跑 `appdpi policy migrate --persist <目录>` 备份并改写成新格式"
                    "（之后任意一次写操作也会就地转换）\n", path);
        }
    }
    return s;
}

struct pol_store *pol_load(const char *dir)
{
    return pol_load_report(dir, NULL);
}

const struct pol_migration *pol_migration_info(const struct pol_store *s)
{
    return s ? &s->mig : NULL;
}

void pol_bind_objects(struct pol_store *s, struct obj_store *objs)
{
    if (s)
        s->objs = objs;
}

void pol_free(struct pol_store *s)
{
    if (!s)
        return;
    free(s->rules);
    free(s->scheds);
    free(s);
}

int pol_geo_rules(const struct pol_store *s)
{
    int n = 0;

    if (!s)
        return 0;
    for (int i = 0; i < s->n_rules; i++)
        if (s->rules[i].geo[0] || s->rules[i].geop[0])
            n++;
    return n;
}

int pol_save(struct pol_store *s)
{
    if (!s)
        return -1;
    if (mkdir_p(s->dir) != 0)
        return -1;

    char path[512], tmp[512];
    int n = snprintf(path, sizeof(path), "%s/%s", s->dir, POL_FILE);
    if (n < 0 || (size_t)n >= sizeof(path))
        return -1;
    /* 不带 pid，理由同 main.c 的原子写：带 pid 的话每次进程被杀都留一个
     * 新名字的残骸，永远不消失；固定名字最多留一个，下次写入直接截断。 */
    n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(tmp))
        return -1;

    FILE *f = fopen(tmp, "w");
    if (!f)
        return -1;

    /* 时段先落盘：规则按编号引用它们，先写资源再写引用，人读文件时
     * 不用往下翻才知道 "sched":"3" 是什么 */
    for (int i = 0; i < s->n_scheds; i++) {
        struct pol_schedset *set = &s->scheds[i];

        fprintf(f, "{\"kind\":\"sched\",\"id\":%d,\"name\":", set->id);
        jps(f, set->name);
        fputs(",\"time\":", f);
        jps(f, set->time);
        fputs("}\n", f);
    }

    for (int k = 0; k < s->n_rules; k++) {
        const struct pol_rule *r = &s->rules[k];

        fprintf(f, "{\"kind\":\"rule\",\"id\":%d", r->id);
        if (r->n_sched) {
            fputs(",\"sched\":\"", f);
            for (int a = 0; a < r->n_sched; a++)
                fprintf(f, "%s%d", a ? "," : "", r->sched[a]);
            fputc('"', f);
        }
        fputs(",\"desc\":", f);
        jps(f, r->desc);
        fputs(",\"inif\":", f);
        jps(f, r->inif);
        fputs(",\"inip\":", f);
        jps(f, r->inip[0] ? r->inip : "any");
        fputs(",\"outip\":", f);
        jps(f, r->outip[0] ? r->outip : "any");
        /* 地理条件只在设过时落盘：绝大多数规则没有它，写空串会让每一行
         * 都多一对键，磁盘和 diff 都变吵 */
        if (r->geo[0]) {
            fputs(",\"geo\":", f);
            jps(f, r->geo);
        }
        if (r->geop[0]) {
            fputs(",\"geop\":", f);
            jps(f, r->geop);
        }
        if (r->geo_not)
            fputs(",\"geo_not\":1", f);
        fprintf(f, ",\"dir\":%d,\"action\":%d,\"pipe\":%d,\"pri\":%d",
                r->dir, r->action, r->pipe, r->pri);
        fprintf(f, ",\"tos\":%d,\"next\":%d,\"ttl\":%d,\"log\":%d", r->tos,
                r->next, r->block_ttl, r->log);
        fprintf(f, ",\"iprate_up\":%d,\"iprate_down\":%d", r->iprate_up,
                r->iprate_down);
        fprintf(f, ",\"app_not\":%d,\"enable\":%d", r->app_not, r->enable);
        if (r->inport_lo || r->inport_hi)
            fprintf(f, ",\"inport\":\"%d-%d\"", r->inport_lo,
                    r->inport_hi);
        if (r->outport_lo || r->outport_hi)
            fprintf(f, ",\"outport\":\"%d-%d\"", r->outport_lo,
                    r->outport_hi);
        if (r->n_app) {
            fputs(",\"app\":\"", f);
            for (int a = 0; a < r->n_app; a++)
                fprintf(f, "%s%u", a ? "," : "", r->app[a]);
            fputc('"', f);
        }
        fputs("}\n", f);
    }

    /* 不能写成 fflush(f) != 0 || fclose(f) != 0：短路求值会让 fflush 失败时
     * 跳过 fclose，流就泄漏了。磁盘满这类错误正是 fflush 会失败的场景，
     * 而它又会在随后每一次重写时重现，描述符会一路漏到进程被内核拒绝。 */
    int bad = 0;
    if (fflush(f) != 0)
        bad = 1;
    if (fclose(f) != 0)
        bad = 1;
    if (bad) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}
