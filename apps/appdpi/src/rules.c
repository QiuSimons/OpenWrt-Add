/* SPDX-License-Identifier: GPL-2.0-only */
#include "rules.h"
#include "matcher.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <arpa/inet.h>

/* ---- 字符串工具 ------------------------------------------------------ */
static int ci_contains(const char *hay, const char *needle)
{
    size_t nl = strlen(needle);
    if (nl == 0)
        return 1;
    for (const char *p = hay; *p; p++)
        if (strncasecmp(p, needle, nl) == 0)
            return 1;
    return 0;
}

/* 子键的比较对象是"主域名左边那段窗口"，不是一整条字符串，所以窗口里的
 * 子串查找必须带长度上界 */
static int ci_contains_n(const char *hay, size_t hl, const char *needle)
{
    size_t nl = strlen(needle);
    if (nl == 0)
        return 1;
    if (hl < nl)
        return 0;
    for (size_t i = 0; i + nl <= hl; i++)
        if (strncasecmp(hay + i, needle, nl) == 0)
            return 1;
    return 0;
}

static int suffix_match(const char *host, const char *pat, int label_boundary)
{
    /* 前导点写法（hostkey_data 的 ".example.com"）表示必须是子域名：
     * 去掉点后按标签边界匹配，且 host 必须比 pattern 长。
     * 修复前这类 pattern 永远匹配不上，156 条无对应不带点版本的规则因此失效。 */
    int need_sub = (pat[0] == '.');
    if (need_sub)
        pat++;
    size_t hl = strlen(host), pl = strlen(pat);
    if (pl == 0 || hl < pl)
        return 0;
    const char *s = host + hl - pl;
    if (strcasecmp(s, pat) != 0)
        return 0;
    if (hl == pl)
        return need_sub ? 0 : 1;
    /* 域名后缀要求标签边界：qq.com 不能命中 notqq.com。
     * URL/Referer 的后缀是纯字符串尾部（.../sohu、..._huajiao），前面可以是
     * 斜杠、等号或任意字符，套用标签边界会让这类特征永远匹配不上。 */
    return label_boundary ? (s[-1] == '.') : 1;
}

/* label_boundary=1 用于域名/证书（按标签边界），0 用于 URL/Referer/子键
 * （纯字符串尾部）。 */
/* 四种匹配语义。
 *
 * 大小写这里按不敏感处理（strcasecmp/strncasecmp），而 用 memcmp，
 * 是字节敏感的（匹配逻辑、域名后缀匹配 的哈希都直接吃原始字节）。
 * 差异是刻意的：域名与 URL 的标签按 RFC 4343 大小写不敏感，"Example.COM"
 * 与 "example.com" 是同一个名字；跟引擎一致会让大写写法漏识别。
 * 若发现某类表在通用实现里确实依赖大小写敏感，以那里的证据为准改回来。 */
static int match_pattern(enum match_kind kind, const char *value,
                         const char *pat, int label_boundary)
{
    switch (kind) {
    case MATCH_EXACT:    return strcasecmp(value, pat) == 0;
    case MATCH_SUFFIX:   return suffix_match(value, pat, label_boundary);
    case MATCH_CONTAINS: return ci_contains(value, pat);
    case MATCH_PREFIX:   return strncasecmp(value, pat, strlen(pat)) == 0;
    /* 后缀 + 前一位是点。前面没有字节（value 与 pat 等长）时算命中——与
     * 匹配逻辑 里「窗口长度等于模式长度 → 整窗 memcmp」那条分支一致。 */
    case MATCH_DOT_SUFFIX: {
        size_t hl = strlen(value), pl = strlen(pat);
        if (pl == 0 || hl < pl)
            return 0;
        if (strncasecmp(value + hl - pl, pat, pl) != 0)
            return 0;
        return hl == pl || value[hl - pl - 1] == '.';
    }
    /* 定偏移只对载荷有意义，字符串类规则不会用它；真出现就是数据错了，
     * 这里返回不匹配，不让它退化成"任意位置包含"去误伤。 */
    case MATCH_OFFSET:   return 0;
    }
    return 0;
}

/* ---- 域名后缀索引 ----------------------------------------------------
 *
 * 域名族（2026-11-18 规则包：domain + host 的 active 规则共 4646 条 =
 * suffix 4107 + contains 446 + prefix 93；`host` 在 parse_type 里也归成
 * RULE_DOMAIN，所以跟 domain 合在一起算）逐条 strcasecmp 扫描实测 82 µs/次，
 * 是识别路径上曾经最大的单项开销。现在三条路各走各的：suffix 走下面这套
 * 标签倒序哈希，contains 走 AC 自动机（`ac_build_all` / `ac_build_type`），prefix 走
 * `rs->pfx` 的前两字节有序表（平均只剩 1.7 条要真比）。
 *
 * suffix 天然可哈希化：把 pattern 反转（www.baidu.com -> moc.udiab.www），
 * 查找时把 host 同样反转，逐段做前缀查表即可。'.' 的位置保证只按标签边界命中，
 * 与 匹配模块 里 s[-1] == '.' 的语义等价，无需额外判断。
 *
 * 前导点写法（hostkey_data 的 .kktv8.com）记 need_sub，要求 host 严格长于
 * pattern，即必须是子域名——这类 pattern 在修复前是所有 335 条里 156 条
 * 没有任何匹配机会的根因。
 *
 * contains 无法直接哈希（任意子串），改走 AC 自动机；prefix 不要求标签边界、
 * 也哈希不了，但有"前两字节"这个便宜键，见 `rs->pfx` 与 `pfx_linear` 的兜底。
 */

/* 匹配结果的合并：优先级高者胜，同优先级时规则下标大者胜。
 * 后者复现原线性扫描"表中靠后的规则覆盖靠前的"这一既有语义，
 * 保证引入索引前后对同一输入给出同一答案。 */
static void sel_merge(struct match_sel *m, uint16_t app_id, uint16_t prio, uint32_t rule)
{
    if (m->set && prio > m->prio)
        return;
    if (m->set && prio == m->prio && rule < m->rule)
        return;
    m->app_id = app_id;
    m->prio = prio;
    m->rule = rule;
    m->set = 1;
}

#define DIDX_KEY_MAX 192

struct didx_ent {
    uint32_t next;      /* 同桶链：entry 下标 + 1，0 = 链尾 */
    uint32_t rule;      /* 规则下标 */
    uint16_t key_len;
    uint8_t  need_sub;  /* 1: pattern 带前导点，必须是子域名 */
    uint8_t  _pad;
    char     key[DIDX_KEY_MAX];
};

struct domain_index {
    uint32_t *buckets;
    struct didx_ent *ents;
    uint32_t nbuckets, mask, n_ents;
};

static uint32_t didx_hash(const char *s, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)s[i];
        h *= 16777619u;
    }
    return h;
}

static void didx_rev_lower(const char *src, char *dst, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)src[n - 1 - i];
        dst[i] = (char)((c >= 'A' && c <= 'Z') ? c + 32 : c);
    }
}

static void didx_free(struct domain_index *d)
{
    if (!d)
        return;
    free(d->buckets);
    free(d->ents);
    free(d);
}

static int didx_build(struct rule_set *rs, uint8_t pass)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        const struct rule *r = &rs->rules[i];
        if (r->type == RULE_DOMAIN && r->kind == MATCH_SUFFIX && r->table == pass)
            n++;
    }
    if (n == 0)
        return 0;

    struct domain_index *d = calloc(1, sizeof(*d));
    if (!d)
        return -1;
    d->nbuckets = 16;
    while (d->nbuckets < n * 2 && d->nbuckets < (1u << 20))
        d->nbuckets <<= 1;
    d->mask = d->nbuckets - 1;
    d->ents = calloc(n, sizeof(struct didx_ent));
    d->buckets = calloc(d->nbuckets, sizeof(uint32_t));
    if (!d->ents || !d->buckets) {
        didx_free(d);
        return -1;
    }

    for (uint32_t i = 0; i < rs->n_rules; i++) {
        const struct rule *r = &rs->rules[i];
        if (r->type != RULE_DOMAIN || r->kind != MATCH_SUFFIX || r->table != pass)
            continue;
        const char *pat = r->pattern;
        int need_sub = 0;
        if (pat[0] == '.') {
            need_sub = 1;
            pat++;
        }
        size_t pl = strlen(pat);
        if (pl == 0 || pl >= DIDX_KEY_MAX)
            continue;

        struct didx_ent *e = &d->ents[d->n_ents++];
        e->rule = i;
        e->key_len = (uint16_t)pl;
        e->need_sub = (uint8_t)need_sub;
        didx_rev_lower(pat, e->key, pl);

        uint32_t h = didx_hash(e->key, pl) & d->mask;
        e->next = d->buckets[h];
        d->buckets[h] = d->n_ents;    /* 存下标 + 1 */
    }

    if (pass == RTBL_HOSTKEY)
        rs->dindex_hk = d;
    else
        rs->dindex = d;
    return 0;
}

/* 返回命中的规则；klen 为反转 key 的长度，host_len 用于判断是否真为子域名 */
static const struct rule *didx_find(const struct rule_set *rs,
                                    const struct domain_index *d,
                                    const char *key, size_t klen, size_t host_len)
{
    uint32_t h = didx_hash(key, klen) & d->mask;
    for (uint32_t i = d->buckets[h]; i; i = d->ents[i - 1].next) {
        const struct didx_ent *e = &d->ents[i - 1];
        if (e->key_len != klen)
            continue;
        if (memcmp(e->key, key, klen) != 0)
            continue;
        if (e->need_sub && host_len == klen)
            continue;
        return &rs->rules[e->rule];
    }
    return NULL;
}

/* 后缀查找：host 反转后逐段前缀查表，取优先级最高的命中 */
static uint16_t didx_match(const struct rule_set *rs, const struct domain_index *d,
                           const char *host, uint16_t *out_prio, uint32_t *out_rule)
{
    size_t n = strlen(host);
    char rev[DIDX_KEY_MAX];
    if (n == 0 || n >= DIDX_KEY_MAX)
        return 0;
    didx_rev_lower(host, rev, n);

    uint16_t best = 0, best_prio = 0xffff;
    uint32_t best_rule = 0;
    /* 长度 L 的候选对应 host 末尾 L 个字符。要成为合法后缀，host 中它前面
     * 那个字符必须是 '.'，反转后即 rev[L] == '.'；L == n 时就是整串。 */
    for (size_t L = 1; L <= n; L++) {
        if (L != n && rev[L] != '.')
            continue;
        const struct rule *r = didx_find(rs, d, rev, L, n);
        if (!r || r->priority > best_prio)
            continue;
        uint32_t idx = (uint32_t)(r - rs->rules);
        if (r->priority == best_prio && idx < best_rule)
            continue;
        best = r->app_id;
        best_prio = r->priority;
        best_rule = idx;
    }
    if (out_prio)
        *out_prio = best_prio;
    if (out_rule)
        *out_rule = best_rule;
    return best;
}

/* ---- 域名 contains 自动机 --------------------------------------------
 *
 * 730 条 contains 规则逐条 ci_contains 是索引后剩余的主要开销（实测 68 µs 里
 * 绝大部分在这里）。Aho-Corasick 把"扫描一遍文本、同时匹配全部模式"的复杂度
 * 降到 O(文本长度)，与模式数无关。
 *
 * 边用兄弟链表而非 256 叉数组：13000 个节点若各开 256 项要 13 MB，
 * 稀疏链表的实测平均出度很小，内存与缓存都更友好。
 */

struct ac_edge {
    uint32_t child;
    uint32_t next;   /* 同节点下一条边（下标 + 1） */
    uint8_t  ch;
};

/* 同一 pattern 可能对应多条规则（例如三条 host contains cdn 分别指向不同应用），
 * 终态节点因此挂一条规则链而不是单个下标。 */
struct ac_rlink {
    uint32_t rule;
    uint32_t next;   /* rlink 下标 + 1 */
};

struct ac_node {
    uint32_t first_edge;   /* 1-based 起点，0 = 无出边（重排后是连续段） */
    uint16_t n_edge;       /* 出边条数；重排后配合 first_edge 做二分 */
    uint16_t _pad;
    uint32_t fail;
    uint32_t first_rule;   /* rlink 下标 + 1；0 表示非终态 */
    /* 字典后缀链：从 fail 往上第一个「有规则」的节点，没有则为 0。
     * 匹配时沿它跳，跳过 fail 链上所有非终态节点——原先每个字符都要把整条
     * fail 链走一遍，节点一多就白跑。BFS 建 fail 的顺序正好保证父节点的
     * out_link 先算好。 */
    uint32_t out_link;
};

struct contains_ac {
    struct ac_node *nodes;
    struct ac_edge *edges;
    struct ac_rlink *rlinks;
    uint32_t n_nodes, cap_nodes;
    uint32_t n_edges, cap_edges;
    uint32_t n_rlinks, cap_rlinks;
    /* 根节点的 256 项直查表。根是所有失败转移的落点，一次匹配里被查几十次，
     * 而在根上做二分查找（十几个孩子）纯属浪费。NULL 表示没建（构造期）。 */
    uint32_t *root_child;
};

static uint8_t ac_lower(unsigned char c)
{
    return (uint8_t)((c >= 'A' && c <= 'Z') ? c + 32 : c);
}

static uint32_t ac_new_node(struct contains_ac *a)
{
    if (a->n_nodes == a->cap_nodes) {
        uint32_t nc = a->cap_nodes ? a->cap_nodes * 2 : 512;
        struct ac_node *p = realloc(a->nodes, (size_t)nc * sizeof(*p));
        if (!p)
            return UINT32_MAX;
        a->nodes = p;
        a->cap_nodes = nc;
    }
    memset(&a->nodes[a->n_nodes], 0, sizeof(struct ac_node));
    return a->n_nodes++;
}

/* 重排之后每个节点的出边是连续一段、段内按 ch 升序，二分即可。
 * 原先是链表线性比对——匹配循环每个字节要调两次（失配回退 + 取后继），
 * 120 字节的 UA 上这就是几千次指针追逐，实测占了 2.5 µs 的大头。 */
static uint32_t ac_child(const struct contains_ac *a, uint32_t node, uint8_t ch)
{
    const struct ac_node *nd = &a->nodes[node];
    uint32_t n = nd->n_edge;
    if (!n) {
        /* ac_finalize_edges 之前 n_edge 还是 0，此时 trie 用的还是链式边。
         * 构建期（ac_insert 找/建子节点）必须走这条，否则每个字符都会新建
         * 节点，树直接退化成一条链。 */
        for (uint32_t e = nd->first_edge; e; e = a->edges[e - 1].next)
            if (a->edges[e - 1].ch == ch)
                return a->edges[e - 1].child;
        return 0;
    }
    if (node == 0 && a->root_child)
        return a->root_child[ch];
    const struct ac_edge *base = &a->edges[nd->first_edge - 1];
    /* 绝大多数节点只有一两条边，二分查找的循环开销比直接比较还大：
     * 每个字符都要走一次这个函数，省下的是每包几十次的分支。 */
    if (n == 1)
        return base[0].ch == ch ? base[0].child : 0;
    if (n <= 4) {
        for (uint32_t k = 0; k < n; k++)
            if (base[k].ch == ch)
                return base[k].child;
        return 0;
    }
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (base[mid].ch < ch)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < n && base[lo].ch == ch)
        return base[lo].child;
    return 0;
}

static int ac_edge_cmp(const void *x, const void *y)
{
    const struct ac_edge *p = x, *q = y;
    return (int)p->ch - (int)q->ch;
}

/* 把链式存法重排成 CSR：每个节点的出边连续存放、段内按 ch 排序。
 * 必须在所有 ac_insert 之后、ac_build_fail 之前调用（build_fail 也走
 * ac_child，重排后它自然跟着变快）。重排后不能再插入。 */
static int ac_finalize_edges(struct contains_ac *a)
{
    if (a->n_nodes == 0)
        return 0;
    uint32_t *deg = calloc(a->n_nodes, sizeof(uint32_t));
    if (!deg)
        return -1;
    for (uint32_t n = 0; n < a->n_nodes; n++)
        for (uint32_t e = a->nodes[n].first_edge; e; e = a->edges[e - 1].next)
            deg[n]++;

    struct ac_edge *ne = calloc(a->n_edges ? a->n_edges : 1, sizeof(*ne));
    if (!ne) {
        free(deg);
        return -1;
    }
    uint32_t off = 0;
    for (uint32_t n = 0; n < a->n_nodes; n++) {
        uint32_t k = off;
        for (uint32_t e = a->nodes[n].first_edge; e; e = a->edges[e - 1].next) {
            ne[k].ch = a->edges[e - 1].ch;
            ne[k].child = a->edges[e - 1].child;
            ne[k].next = 0;
            k++;
        }
        if (deg[n] > 1)
            qsort(&ne[off], deg[n], sizeof(*ne), ac_edge_cmp);
        a->nodes[n].n_edge = (uint16_t)deg[n];
        a->nodes[n].first_edge = deg[n] ? off + 1 : 0;
        off += deg[n];
    }
    free(a->edges);
    a->edges = ne;
    a->cap_edges = a->n_edges;
    /* 收尾之后边不再变动，顺手把根节点展开成 256 项直查表 */
    free(a->root_child);
    a->root_child = calloc(256, sizeof(uint32_t));
    if (a->root_child) {
        const struct ac_node *root = &a->nodes[0];
        const struct ac_edge *rb = &a->edges[root->first_edge - 1];
        for (uint32_t k = 0; k < root->n_edge; k++)
            a->root_child[rb[k].ch] = rb[k].child;
    }
    free(deg);
    return 0;
}

static int ac_add_edge(struct contains_ac *a, uint32_t from, uint8_t ch, uint32_t to)
{
    if (a->n_edges == a->cap_edges) {
        uint32_t nc = a->cap_edges ? a->cap_edges * 2 : 2048;
        struct ac_edge *p = realloc(a->edges, (size_t)nc * sizeof(*p));
        if (!p)
            return -1;
        a->edges = p;
        a->cap_edges = nc;
    }
    struct ac_edge *e = &a->edges[a->n_edges++];
    e->ch = ch;
    e->child = to;
    e->next = a->nodes[from].first_edge;
    a->nodes[from].first_edge = a->n_edges;
    return 0;
}

static void ac_free(struct contains_ac *a)
{
    if (!a)
        return;
    free(a->nodes);
    free(a->edges);
    free(a->rlinks);
    free(a->root_child);
    free(a);
}

static int ac_add_rule(struct contains_ac *a, uint32_t node, uint32_t rule)
{
    if (a->n_rlinks == a->cap_rlinks) {
        uint32_t nc = a->cap_rlinks ? a->cap_rlinks * 2 : 256;
        struct ac_rlink *p = realloc(a->rlinks, (size_t)nc * sizeof(*p));
        if (!p)
            return -1;
        a->rlinks = p;
        a->cap_rlinks = nc;
    }
    struct ac_rlink *l = &a->rlinks[a->n_rlinks++];
    l->rule = rule;
    l->next = a->nodes[node].first_rule;
    a->nodes[node].first_rule = a->n_rlinks;
    return 0;
}

static int ac_insert(struct contains_ac *a, const char *pat, uint32_t rule)
{
    uint32_t node = 0;
    for (const char *p = pat; *p; p++) {
        uint8_t c = ac_lower((unsigned char)*p);
        uint32_t nx = ac_child(a, node, c);
        if (!nx) {
            nx = ac_new_node(a);
            if (nx == UINT32_MAX)
                return -1;
            if (ac_add_edge(a, node, c, nx) != 0)
                return -1;
        }
        node = nx;
    }
    return ac_add_rule(a, node, rule);
}

/* BFS 建失败链；root 为 0 */
static int ac_build_fail(struct contains_ac *a)
{
    uint32_t *q = calloc(a->n_nodes ? a->n_nodes : 1, sizeof(uint32_t));
    if (!q)
        return -1;
    uint32_t head = 0, tail = 0;

    /* 边已重排成 CSR，按段遍历（next 字段此时全是 0，不能再走链表） */
    const struct ac_node *root = &a->nodes[0];
    for (uint32_t i = 0; i < root->n_edge; i++) {
        uint32_t c = a->edges[root->first_edge - 1 + i].child;
        a->nodes[c].fail = 0;
        q[tail++] = c;
    }
    while (head < tail) {
        uint32_t r = q[head++];
        const struct ac_node *rn = &a->nodes[r];
        for (uint32_t i = 0; i < rn->n_edge; i++) {
            uint8_t ch = a->edges[rn->first_edge - 1 + i].ch;
            uint32_t s = a->edges[rn->first_edge - 1 + i].child;
            uint32_t f = a->nodes[r].fail;
            while (f && !ac_child(a, f, ch))
                f = a->nodes[f].fail;
            uint32_t t = ac_child(a, f, ch);
            uint32_t fs = (t && t != s) ? t : 0;
            a->nodes[s].fail = fs;
            /* fs 的 out_link 已在更早的 BFS 层算好 */
            a->nodes[s].out_link =
                fs ? (a->nodes[fs].first_rule ? fs : a->nodes[fs].out_link) : 0;
            q[tail++] = s;
        }
    }
    free(q);
    return 0;
}

static void ac_index_free(struct contains_ac *a)
{
    ac_free(a);
}

/* 返回 app_id；*out_prio 带回命中规则的优先级 */
/*
 * first_only = 0：按（优先级, 规则下标）取最优，用于域名/UA/URL。
 * first_only = 1：取规则表中下标最小的命中，用于 payload —— 默认行为就是这样，
 *                 它是"代码内字面量"判据，命中即认定，没有优先级概念。
 * data/len 允许含 NUL，payload 是二进制。
 */
static uint16_t ac_match(const struct rule_set *rs, const struct contains_ac *a,
                         const uint8_t *data, size_t len, uint8_t proto,
                         uint16_t *out_prio, uint32_t *out_rule, int first_only)
{
    uint32_t node = 0;
    uint16_t best = 0, best_prio = 0xffff;
    uint32_t best_rule = first_only ? UINT32_MAX : 0;

    for (size_t i = 0; i < len; i++) {
        uint8_t c = ac_lower(data[i]);
        while (node && !ac_child(a, node, c))
            node = a->nodes[node].fail;
        uint32_t nx = ac_child(a, node, c);
        node = nx ? nx : 0;

        for (uint32_t t = node; t; t = a->nodes[t].out_link) {
            for (uint32_t l = a->nodes[t].first_rule; l; l = a->rlinks[l - 1].next) {
                uint32_t idx = a->rlinks[l - 1].rule;
                const struct rule *r = &rs->rules[idx];
                if (r->proto && r->proto != proto)
                    continue;
                if (first_only) {
                    if (idx >= best_rule)
                        continue;
                    best_rule = idx;
                    best = r->app_id;
                    continue;
                }
                /* 自动机按文本位置报告命中，而原线性扫描按规则表顺序；同优先级时
                 * 默认行为是后者覆盖前者，这里用规则下标比较得到同一结果。 */
                if (r->priority > best_prio)
                    continue;
                if (r->priority == best_prio && idx < best_rule)
                    continue;
                best = r->app_id;
                best_prio = r->priority;
                best_rule = idx;
            }
        }
    }
    if (out_prio)
        *out_prio = best_prio;
    if (out_rule)
        *out_rule = best_rule;
    return best;
}

/* 为一个规则类型建立 contains 自动机。没有此类规则时 *slot 保持 NULL。 */
static int ac_insert_bin(struct contains_ac *a, const uint8_t *pat, size_t plen,
                         uint32_t rule)
{
    uint32_t node = 0;
    for (size_t i = 0; i < plen; i++) {
        uint8_t c = ac_lower(pat[i]);
        uint32_t nx = ac_child(a, node, c);
        if (!nx) {
            nx = ac_new_node(a);
            if (nx == UINT32_MAX)
                return -1;
            if (ac_add_edge(a, node, c, nx) != 0)
                return -1;
        }
        node = nx;
    }
    return ac_add_rule(a, node, rule);
}

/* pass < 0 表示不按表过滤（UA/URL 只有一套）；否则只收该表的规则，
 * 使 hostkey 与域名后缀树各自成索引。 */
static int ac_build_type(struct rule_set *rs, enum rule_type type,
                         struct contains_ac **slot, int pass)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        const struct rule *r = &rs->rules[i];
        if (r->type == type && r->kind == MATCH_CONTAINS &&
            (pass < 0 || (int)r->table == pass))
            n++;
    }
    if (n == 0)
        return 0;

    struct contains_ac *a = calloc(1, sizeof(*a));
    if (!a)
        return -1;
    if (ac_new_node(a) == UINT32_MAX) {
        ac_free(a);
        return -1;
    }
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        const struct rule *r = &rs->rules[i];
        if (r->type != type || r->kind != MATCH_CONTAINS ||
            (pass >= 0 && (int)r->table != pass))
            continue;
        if (r->pattern[0] == '\0')
            continue;
        if (ac_insert(a, r->pattern, i) != 0) {
            ac_free(a);
            return -1;
        }
    }
    /* 先把链式边重排成 CSR（二分查找），再建 fail——build_fail 内部也走
     * ac_child，顺序反了就用不上新结构 */
    if (ac_finalize_edges(a) != 0 || ac_build_fail(a) != 0) {
        ac_free(a);
        return -1;
    }
    *slot = a;
    return 0;
}

/* payload 字面量是二进制（存在 NUL），单独建表 */
static int ac_build_payload(struct rule_set *rs)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < rs->n_rules; i++)
        if (rs->rules[i].type == RULE_PAYLOAD && rs->rules[i].payload_len)
            n++;
    if (n == 0)
        return 0;

    struct contains_ac *a = calloc(1, sizeof(*a));
    if (!a)
        return -1;
    if (ac_new_node(a) == UINT32_MAX) {
        ac_free(a);
        return -1;
    }
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        const struct rule *r = &rs->rules[i];
        if (r->type != RULE_PAYLOAD || !r->payload_len)
            continue;
        /* 前缀规则只认偏移 0。自动机天生"任意位置命中"，塞进去等于把前缀
         * 退化成 contains，命中面被放大。这类规则由 rules_match_payload
         * 单独做偏移 0 的比较。 */
        if (r->kind == MATCH_PREFIX || r->kind == MATCH_OFFSET)
            continue;
        if (ac_insert_bin(a, r->payload, r->payload_len, i) != 0) {
            ac_free(a);
            return -1;
        }
    }
    /* 先把链式边重排成 CSR（二分查找），再建 fail——build_fail 内部也走
     * ac_child，顺序反了就用不上新结构 */
    if (ac_finalize_edges(a) != 0 || ac_build_fail(a) != 0) {
        ac_free(a);
        return -1;
    }
    rs->cindex_payload = a;
    return 0;
}

/* 把前缀与定偏移这两类载荷规则的下标收成小数组，供每包迭代用。 */
static int pl_build_special(struct rule_set *rs)
{
    free(rs->pl_pfx_idx);
    free(rs->pl_off_idx);
    /* 重建前先释放旧的 IPv4 分桶表，并且**必须置 NULL**：ip4_build_index 在
     * 没有 IPv4 规则时直接返回，留着野指针就会被后面每包一次的查询读到。 */
    free(rs->ip4_idx);
    free(rs->ip4_wild);
    rs->ip4_idx = NULL;
    rs->ip4_wild = NULL;
    rs->n_ip4_wild = 0;
    rs->pl_pfx_idx = NULL;
    rs->pl_off_idx = NULL;
    rs->n_pl_pfx = 0;
    rs->n_pl_off = 0;

    uint32_t np = 0, no = 0;
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        const struct rule *r = &rs->rules[i];
        if (r->type != RULE_PAYLOAD || r->payload_len == 0)
            continue;
        if (r->kind == MATCH_PREFIX)
            np++;
        else if (r->kind == MATCH_OFFSET)
            no++;
    }
    if (np) {
        rs->pl_pfx_idx = malloc(np * sizeof(*rs->pl_pfx_idx));
        if (!rs->pl_pfx_idx)
            return -1;
    }
    if (no) {
        rs->pl_off_idx = malloc(no * sizeof(*rs->pl_off_idx));
        if (!rs->pl_off_idx) {
            free(rs->pl_pfx_idx);
            rs->pl_pfx_idx = NULL;
            return -1;
        }
    }
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        const struct rule *r = &rs->rules[i];
        if (r->type != RULE_PAYLOAD || r->payload_len == 0)
            continue;
        if (r->kind == MATCH_PREFIX)
            rs->pl_pfx_idx[rs->n_pl_pfx++] = i;
        else if (r->kind == MATCH_OFFSET)
            rs->pl_off_idx[rs->n_pl_off++] = i;
    }
    return 0;
}

/* 给 IPv4 归属规则建先首字节分桶表。载入后调一次。
 *
 * 为什么值得建：这 757 条每包都要过一遍（`m_ip` 在域名/UA/URL 都没命中时执行，
 * 直连 IP 的加密流量都走到这里），微基准 887 ns/次，实测占端到端 5.3 µs 的六分之一。
 * 其中 730 条是 /32 单主机，按首字节分到 91 个桶后平均每桶 8 条，最坏 90 条。
 *
 * 为什么不直接二分：规则有 /11 到 /32 各种前缀，按 (net, prefix) 排序做 LPM 要处理
 * 前缀长度带来的歧义；首字节分桶只用到「prefix >= 8 时首字节必须相等」这一条，
 * 剩下的前缀判断原样保留，逻辑上不可能改变命中结果。 */
static int ip4_build_index(struct rule_set *rs)
{
    uint32_t n = rs->idx[RULE_IPV4] ? rs->n_idx[RULE_IPV4] : 0;
    if (n == 0)
        return 0;
    uint32_t cnt[256] = {0};
    uint32_t nwild = 0;
    for (uint32_t k = 0; k < n; k++) {
        const struct rule *r = &rs->rules[rs->idx[RULE_IPV4][k]];
        if (r->prefix < 8)
            nwild++;
        else
            cnt[r->ipv4[0]]++;
    }
    /* 桶内容按下标升序填：k 本身就是升序，逐桶追加即可 */
    uint32_t off = 0;
    for (uint32_t b = 0; b < 256; b++) {
        rs->ip4_off[b] = off;
        off += cnt[b];
    }
    rs->ip4_off[256] = off;
    rs->ip4_idx = malloc(sizeof(uint32_t) * (off ? off : 1));
    rs->ip4_wild = malloc(sizeof(uint32_t) * (nwild ? nwild : 1));
    if (!rs->ip4_idx || !rs->ip4_wild) {
        free(rs->ip4_idx);
        free(rs->ip4_wild);
        rs->ip4_idx = NULL;
        rs->ip4_wild = NULL;
        rs->n_ip4_wild = 0;
        /* 建表失败就退回整表扫描，不影响正确性 */
        for (uint32_t b = 0; b <= 256; b++)
            rs->ip4_off[b] = 0;
        return 0;
    }
    uint32_t cur[256];
    memcpy(cur, rs->ip4_off, sizeof(cur));
    rs->n_ip4_wild = 0;
    for (uint32_t k = 0; k < n; k++) {
        uint32_t i = rs->idx[RULE_IPV4][k];
        const struct rule *r = &rs->rules[i];
        if (r->prefix < 8)
            rs->ip4_wild[rs->n_ip4_wild++] = i;
        else
            rs->ip4_idx[cur[r->ipv4[0]]++] = i;
    }
    return 0;
}

static int ac_build_all(struct rule_set *rs)
{
    if (pl_build_special(rs) != 0)
        return -1;
    if (ip4_build_index(rs) != 0)
        return -1;
    if (ac_build_type(rs, RULE_DOMAIN, &rs->cindex, RTBL_DNS) != 0)
        return -1;
    if (ac_build_type(rs, RULE_DOMAIN, &rs->cindex_hk, RTBL_HOSTKEY) != 0)
        return -1;
    if (ac_build_type(rs, RULE_UA, &rs->cindex_ua, -1) != 0)
        return -1;
    if (ac_build_type(rs, RULE_URL, &rs->cindex_url, -1) != 0)
        return -1;
    if (ac_build_payload(rs) != 0)
        return -1;
    return 0;
}

/* ---- 应用表 ---------------------------------------------------------- */
uint16_t app_add(struct app_db *db, const char *name, const char *category, uint32_t flags)
{
    for (uint16_t i = 0; i < db->n_apps; i++)
        if (strcasecmp(db->apps[i].name, name) == 0)
            return (uint16_t)db->apps[i].id;

    if (db->n_apps >= APPDFI_MAX_APPS)
        return 0;

    struct app *a = &db->apps[db->n_apps];
    a->id = 1000u + db->n_apps;     /* 自动分配，显式 app 行会覆盖 */
    snprintf(a->name, sizeof(a->name), "%s", name);
    snprintf(a->category, sizeof(a->category), "%s", category ? category : "Other");
    a->flags = flags;
    db->n_apps++;
    return (uint16_t)a->id;
}

/* 按应用名查 ID。用于 [port_watchers] 这种只有名字、没有 ID 的段：
 * "H.323" 里的点是排版，"CoAP 备用" 的空格后是备注，都要归一化。 */
static uint16_t app_find_by_name(const struct app_db *db, const char *name)
{
    char norm[48];
    size_t n = 0;
    for (const char *q = name; *q && n < sizeof norm - 1; q++) {
        if (*q == ' ')
            break;
        if (*q == '.')
            continue;
        norm[n++] = (char)tolower((unsigned char)*q);
    }
    norm[n] = '\0';
    if (!n)
        return 0;
    for (uint16_t i = 0; i < db->n_apps; i++)
        if (!strcasecmp(db->apps[i].name, norm))
            return (uint16_t)db->apps[i].id;
    return 0;
}

const struct app *app_lookup(const struct app_db *db, uint16_t id)
{
    for (uint16_t i = 0; i < db->n_apps; i++)
        if (db->apps[i].id == id)
            return &db->apps[i];
    return NULL;
}

static void app_set(struct app_db *db, uint16_t id, const char *name, const char *cat)
{
    for (uint16_t i = 0; i < db->n_apps; i++) {
        if (db->apps[i].id == id) {
            snprintf(db->apps[i].name, sizeof(db->apps[i].name), "%s", name);
            if (cat)
                snprintf(db->apps[i].category, sizeof(db->apps[i].category), "%s", cat);
            return;
        }
    }
    if (db->n_apps >= APPDFI_MAX_APPS)
        return;
    struct app *a = &db->apps[db->n_apps++];
    a->id = id;
    snprintf(a->name, sizeof(a->name), "%s", name);
    snprintf(a->category, sizeof(a->category), "%s", cat ? cat : "Other");
    a->flags = APP_F_BUILTIN;
}

/* ---- 生命周期 -------------------------------------------------------- */
struct rule_set *rules_new(void)
{
    struct rule_set *rs = calloc(1, sizeof(*rs));
    if (!rs)
        return NULL;
    rs->cap_rules = 256;
    rs->rules = calloc(rs->cap_rules, sizeof(struct rule));
    rs->port_tcp = calloc(65536, sizeof(uint16_t));
    rs->port_udp = calloc(65536, sizeof(uint16_t));
    if (!rs->rules || !rs->port_tcp || !rs->port_udp) {
        rules_free(rs);
        return NULL;
    }
    /* 内建兜底应用 */
    app_set(&rs->db, APP_UNKNOWN, "Unknown", "Unknown");
    app_set(&rs->db, APP_UNCLASS, "Unclassified", "Unknown");
    return rs;
}

/* 建「类型 -> 规则下标」分桶。规则载入后调一次；rules_add 之后不增量维护，
 * 因为建桶只发生在整包载入的收尾，而规则数在运行期不再变化。 */
static void build_type_index(struct rule_set *rs)
{
    for (int t = 0; t < RULE_TYPE_COUNT; t++) {
        free(rs->idx[t]);
        rs->idx[t] = NULL;
        rs->n_idx[t] = 0;
    }
    if (!rs || rs->n_rules == 0)
        return;

    uint32_t cnt[RULE_TYPE_COUNT] = { 0 };
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        unsigned t = rs->rules[i].type;
        if (t < RULE_TYPE_COUNT)
            cnt[t]++;
    }
    for (int t = 0; t < RULE_TYPE_COUNT; t++) {
        if (!cnt[t])
            continue;
        rs->idx[t] = calloc(cnt[t], sizeof(uint32_t));
        if (!rs->idx[t])
            return;   /* 建不出来就退回线性扫描，结果仍然正确 */
    }
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        unsigned t = rs->rules[i].type;
        if (t < RULE_TYPE_COUNT && rs->idx[t])
            rs->idx[t][rs->n_idx[t]++] = i;
    }
}

static int pfx_cmp(const void *x, const void *y)
{
    const struct pfx_ent *a = x, *b = y;
    if (a->key != b->key)
        return a->key < b->key ? -1 : 1;
    return a->rule < b->rule ? -1 : (a->rule > b->rule);
}

/* 域名 prefix/exact 规则的「前两字节 -> 规则」有序表。
 * 长度 <2 的模式没法用两字节做键（它比键短），此时置 pfx_linear 让查询退回
 * 原来的线性扫描，保证结果不变。规则包里目前一条这样的都没有。 */
/* 无论 pfx 表能不能建起来都要统计，否则「该表有没有需要兜底的规则」会
 * 被误判成 0（calloc 出来的 rs 初始就是 0），从而跳过必需的线性兜底。 */
static void count_domain_kinds(struct rule_set *rs)
{
    rs->n_dom_suffix[0] = rs->n_dom_suffix[1] = 0;
    rs->n_dom_contains[0] = rs->n_dom_contains[1] = 0;
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        const struct rule *r = &rs->rules[i];
        if (r->type != RULE_DOMAIN || r->table >= 2)
            continue;
        if (r->kind == MATCH_SUFFIX)
            rs->n_dom_suffix[r->table]++;
        else if (r->kind == MATCH_CONTAINS)
            rs->n_dom_contains[r->table]++;
    }
}

static void build_prefix_index(struct rule_set *rs)
{
    count_domain_kinds(rs);
    free(rs->pfx);
    rs->pfx = NULL;
    rs->n_pfx = rs->cap_pfx = 0;
    rs->pfx_linear = 0;
    if (!rs->n_rules) {
        rs->pfx_linear = 1;
        return;
    }

    uint32_t cap = 64;
    struct pfx_ent *arr = calloc(cap, sizeof(*arr));
    if (!arr) {
        rs->pfx_linear = 1;
        return;
    }
    uint32_t n = 0;
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        const struct rule *r = &rs->rules[i];
        if (r->type != RULE_DOMAIN)
            continue;
        if (r->table < 2) {
            if (r->kind == MATCH_SUFFIX)
                rs->n_dom_suffix[r->table]++;
            else if (r->kind == MATCH_CONTAINS)
                rs->n_dom_contains[r->table]++;
        }
        if (r->kind != MATCH_PREFIX && r->kind != MATCH_EXACT)
            continue;
        if (r->pattern[0] == '\0' || r->pattern[1] == '\0') {
            rs->pfx_linear = 1;   /* 短模式，退回线性 */
            free(arr);
            return;
        }
        if (n == cap) {
            cap *= 2;
            struct pfx_ent *p = realloc(arr, (size_t)cap * sizeof(*p));
            if (!p) {
                free(arr);
                rs->pfx_linear = 1;
                return;
            }
            arr = p;
        }
        arr[n].key = (uint16_t)(((unsigned char)ac_lower((unsigned char)r->pattern[0]) << 8) |
                                ac_lower((unsigned char)r->pattern[1]));
        arr[n].tbl = (int16_t)r->table;
        arr[n].rule = i;
        n++;
    }
    if (n > 1)
        qsort(arr, n, sizeof(*arr), pfx_cmp);
    rs->pfx = arr;
    rs->n_pfx = n;
    rs->cap_pfx = cap;
}

/* hooker 首字节分桶。一条 hooker 的 first[] 可能含多个字节，就进多个桶。
 * 传 NULL/0 时只清空。 */
static void build_hook_index(struct rule_set *rs)
{
    for (int b = 0; b < 256; b++) {
        free(rs->hook_first[b]);
        rs->hook_first[b] = NULL;
        rs->n_hook_first[b] = 0;
    }
    free(rs->hook_any);
    rs->hook_any = NULL;
    rs->n_hook_any = 0;
    free(rs->hook_port);
    rs->hook_port = NULL;
    rs->n_hook_port = 0;
    if (!rs->n_hookers)
        return;

    uint32_t cnt[256] = { 0 };
    uint32_t n_any = 0, n_port = 0;
    for (uint32_t i = 0; i < rs->n_hookers; i++) {
        const struct hooker *h = &rs->hookers[i];
        if (h->port_lo || h->port_hi) {
            n_port++;
            continue;
        }
        if (h->n_first == 0) {
            n_any++;
            continue;
        }
        for (uint8_t k = 0; k < h->n_first; k++)
            cnt[h->first[k]]++;
    }
    if (n_any) {
        rs->hook_any = calloc(n_any, sizeof(uint32_t));
        if (!rs->hook_any)
            n_any = 0;
    }
    if (n_port) {
        rs->hook_port = calloc(n_port, sizeof(uint32_t));
        if (!rs->hook_port)
            n_port = 0;
    }
    for (int b = 0; b < 256; b++) {
        if (!cnt[b])
            continue;
        rs->hook_first[b] = calloc(cnt[b], sizeof(uint32_t));
        if (!rs->hook_first[b])
            return;   /* 失败就退回线性扫描 */
    }
    for (uint32_t i = 0; i < rs->n_hookers; i++) {
        const struct hooker *h = &rs->hookers[i];
        if (h->port_lo || h->port_hi) {
            rs->hook_port[rs->n_hook_port++] = i;
            continue;
        }
        if (h->n_first == 0) {
            rs->hook_any[rs->n_hook_any++] = i;
            continue;
        }
        for (uint8_t k = 0; k < h->n_first; k++) {
            uint8_t b = h->first[k];
            /* 同一条 hooker 的 first[] 里可能有重复字节，别重复入桶 */
            uint32_t *arr = rs->hook_first[b];
            uint32_t n = rs->n_hook_first[b];
            int dup = 0;
            for (uint32_t j = 0; j < n; j++)
                if (arr[j] == i) { dup = 1; break; }
            if (!dup && arr)
                arr[n] = i, rs->n_hook_first[b] = n + 1;
        }
    }
}

/* 释放「由规则内容派生出来」的那批索引。重建前必须先释放：didx_build 与
 * ac_build_type 只赋值不释放，同一个实例上重建一次就漏一份（域名表几千条
 * 索引项）。用户包追加后要再建一次索引，这条路正好会撞上。 */
static void indexes_free(struct rule_set *rs)
{
    didx_free(rs->dindex);
    didx_free(rs->dindex_hk);
    rs->dindex = NULL;
    rs->dindex_hk = NULL;
    ac_index_free(rs->cindex);
    ac_index_free(rs->cindex_hk);
    ac_index_free(rs->cindex_ua);
    ac_index_free(rs->cindex_url);
    ac_index_free(rs->cindex_payload);
    rs->cindex = NULL;
    rs->cindex_hk = NULL;
    rs->cindex_ua = NULL;
    rs->cindex_url = NULL;
    rs->cindex_payload = NULL;
    free(rs->pl_pfx_idx);
    free(rs->pl_off_idx);
    free(rs->ip4_idx);
    free(rs->ip4_wild);
    rs->pl_pfx_idx = NULL;
    rs->pl_off_idx = NULL;
    rs->ip4_idx = NULL;
    rs->ip4_wild = NULL;
    rs->n_pl_pfx = 0;
    rs->n_pl_off = 0;
    rs->n_ip4_wild = 0;
    for (uint32_t b = 0; b <= 256; b++)
        rs->ip4_off[b] = 0;
}

/* 子键索引的实现在匹配那一节，装载与释放都要在这里用到 */
static void sk_index_free(struct rule_set *rs);
static void sk_index_build(struct rule_set *rs);

void rules_free(struct rule_set *rs)
{
    if (!rs)
        return;
    free(rs->hook_any);
    free(rs->hook_port);
    for (int t = 0; t < RULE_TYPE_COUNT; t++)
        free(rs->idx[t]);
    for (int b = 0; b < 256; b++)
        free(rs->hook_first[b]);
    free(rs->pfx);
    sk_index_free(rs);
    indexes_free(rs);
    free(rs->rules);
    free(rs->port_tcp);
    free(rs->port_udp);
    free(rs->subkeys);
    free(rs->hookers);
    /* exts 是后加的段，rules_free 里漏了一直没人发现（规则包只在启动和
     * SIGHUP 重载时走一次，进程不退出就看不出增长；每次重载漏 1152 字节，
     * 面板改一次配置就 SIGHUP 一次）。ASAN 跑测试时直接报出来了 */
    free(rs->exts);
    free(rs->protos);
    free(rs->idrules);
    free(rs);
}

static struct rule *rule_alloc(struct rule_set *rs)
{
    if (rs->n_rules >= rs->cap_rules) {
        /* cap_rules 为 0 时 ncap 也是 0，realloc(p, 0) 会把旧块释放掉并返回
         * 一个不可用指针，后续写入直接破坏堆。正常路径由 rules_new 预置 256，
         * 这里兜一层，免得将来有人自己 memset 一个 rule_set 就踩上 */
        uint32_t ncap = rs->cap_rules ? rs->cap_rules * 2 : 256;
        struct rule *nr = realloc(rs->rules, ncap * sizeof(struct rule));
        if (!nr)
            return NULL;
        rs->rules = nr;
        rs->cap_rules = ncap;
    }
    struct rule *r = &rs->rules[rs->n_rules];
    memset(r, 0, sizeof(*r));
    r->priority = 1000;
    return r;
}

static struct hooker *hooker_alloc(struct rule_set *rs)
{
    if (rs->n_hookers == rs->cap_hookers) {
        uint32_t cap = rs->cap_hookers ? rs->cap_hookers * 2 : 64;
        struct hooker *p = realloc(rs->hookers, cap * sizeof(*p));
        if (!p)
            return NULL;
        rs->hookers = p;
        rs->cap_hookers = cap;
    }
    struct hooker *h = &rs->hookers[rs->n_hookers++];
    memset(h, 0, sizeof(*h));
    return h;
}

static struct subkey *subkey_alloc(struct rule_set *rs)
{
    if (rs->n_subkeys >= rs->cap_subkeys) {
        uint32_t ncap = rs->cap_subkeys ? rs->cap_subkeys * 2 : 256;
        struct subkey *nk = realloc(rs->subkeys, ncap * sizeof(struct subkey));
        if (!nk)
            return NULL;
        rs->subkeys = nk;
        rs->cap_subkeys = ncap;
    }
    return &rs->subkeys[rs->n_subkeys++];
}

static enum match_kind parse_kind(const char *s, int *ok)
{
    *ok = 1;
    if (!strcasecmp(s, "exact"))    return MATCH_EXACT;
    if (!strcasecmp(s, "suffix"))   return MATCH_SUFFIX;
    if (!strcasecmp(s, "contains")) return MATCH_CONTAINS;
    if (!strcasecmp(s, "prefix"))   return MATCH_PREFIX;
    if (!strcasecmp(s, "dot-suffix")) return MATCH_DOT_SUFFIX;
    *ok = 0;
    return MATCH_EXACT;
}

static int parse_proto(const char *s)
{
    if (!strcasecmp(s, "tcp")) return 6;
    if (!strcasecmp(s, "udp")) return 17;
    if (!strcasecmp(s, "any")) return 0;
    return -1;
}

/* payload hex: "16:03:01" 或 "160301" */
static int parse_hex_bytes(const char *s, uint8_t *out, uint8_t *outlen, uint8_t max)
{
    uint8_t n = 0;
    while (*s && n < max) {
        while (*s == ':' || *s == ' ' || *s == '-')
            s++;
        if (!isxdigit((unsigned char)s[0]))
            break;
        char b[3] = { s[0], s[1], 0 };
        if (!isxdigit((unsigned char)s[1]))
            return -1;
        out[n++] = (uint8_t)strtoul(b, NULL, 16);
        s += 2;
    }
    *outlen = n;
    return n > 0 ? 0 : -1;
}

/* ---- 解析 ------------------------------------------------------------ */

/* 用户包只开放这五类判据：域名、URL 关键字、UA 关键字、协议+端口、目的 IP。
 * 其余类型（payload 定偏移、ja3、refer、证书 CN）要么得写十六进制指纹、
 * 要么是规则库内部结构，不该由用户手填，见 docs/configuration.md。 */
static int userpack_type_ok(const char *type)
{
    return !strcasecmp(type, "domain") || !strcasecmp(type, "dns") ||
           !strcasecmp(type, "url") || !strcasecmp(type, "ua") ||
           !strcasecmp(type, "port") || !strcasecmp(type, "ip") ||
           !strcasecmp(type, "ip4") || !strcasecmp(type, "ip6") ||
           !strcasecmp(type, "ipv6");
}

/* 解析 IPv6 的 CIDR 文本（用户包专用）。
 *
 * 语法（端口只允许写在方括号形式里，裸地址里的冒号属于地址本身）：
 *   2001:db8::/32            裸地址或带前缀
 *   [2001:db8::]/32          方括号形式
 *   [2001:db8::]/32:443      方括号 + 前缀 + 端口
 * 返回 0 成功；-1 文本非法。prefix 默认 128，port 默认 0（不限）。
 * 主机位在这里就抹零：规则包与用户包都按「网络地址 + 前缀」比较，
 * 留着主机位会让 2001:db8::1/32 与 2001:db8::/32 变成两条不同规则。 */
static int parse_cidr6_token(const char *tok, uint8_t addr[16],
                             uint8_t *prefix, uint16_t *port)
{
    char buf[128];
    char *p;
    char *rest = NULL;
    size_t n = strlen(tok);

    if (n >= sizeof(buf))
        return -1;
    memcpy(buf, tok, n + 1);

    *port = 0;
    *prefix = 128;

    if (buf[0] == '[') {
        char *close = strchr(buf + 1, ']');
        if (!close)
            return -1;
        *close = '\0';
        p = buf + 1;
        rest = close + 1;
        if (*rest) {
            if (*rest != '/')
                return -1;
            char *e = NULL;
            long v = strtol(rest + 1, &e, 10);
            if (e == rest + 1 || v < 0 || v > 128)
                return -1;
            *prefix = (uint8_t)v;
            if (*e == ':') {
                char *e2 = NULL;
                unsigned long pv = strtoul(e + 1, &e2, 10);
                if (!e[1] || (e2 && *e2) || pv < 1 || pv > 65535)
                    return -1;
                *port = (uint16_t)pv;
            } else if (*e) {
                return -1;
            }
        }
    } else {
        char *slash = strchr(buf, '/');
        p = buf;
        if (slash) {
            char *e = NULL;
            long v;
            *slash = '\0';
            v = strtol(slash + 1, &e, 10);
            if (e == slash + 1 || (e && *e) || v < 0 || v > 128)
                return -1;
            *prefix = (uint8_t)v;
        }
    }

    if (inet_pton(AF_INET6, p, addr) != 1)
        return -1;

    /* 抹掉前缀之外的主机位 */
    unsigned bits = *prefix;
    for (int i = 0; i < 16; i++) {
        if (bits >= 8) {
            bits -= 8;
            continue;
        }
        if (bits == 0) {
            addr[i] = 0;
        } else {
            addr[i] &= (uint8_t)(0xff << (8 - bits));
            bits = 0;
        }
    }
    return 0;
}

/* userpack=1 时按用户包口径解析：只认五类判据、app 行已在预检阶段注册过
 * （这里跳过）、不建索引（由调用方在全部包加载完之后调 rules_finalize）。
 * 其余行为与手写规则文件完全一致。 */
static int rules_load_lines(struct rule_set *rs, FILE *fp, const char *name,
                            int userpack)
{
    char line[512];
    int lineno = 0, errors = 0;

    while (fgets(line, sizeof(line), fp)) {
        lineno++;
        char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '#' || *p == '\n' || *p == '\r' || *p == 0)
            continue;
        p[strcspn(p, "\r\n")] = 0;

        char *tok[8] = {0};
        int nt = 0;
        char *save = NULL;
        for (char *t = strtok_r(p, " \t", &save); t && nt < 8;
             t = strtok_r(NULL, " \t", &save))
            tok[nt++] = t;

        if (nt == 0)
            continue;

        if (!strcmp(tok[0], "app")) {
            /* 用户包的应用定义在预检阶段已校验并注册，这里只跳过 */
            if (userpack)
                continue;
            if (nt < 3) { errors++; continue; }
            unsigned long id = strtoul(tok[1], NULL, 10);
            if (id == 0 || id > 0xffff) { errors++; continue; }
            app_set(&rs->db, (uint16_t)id, tok[2], nt > 3 ? tok[3] : NULL);
            continue;
        }

        if (!strcmp(tok[0], "include")) {
            /* 由调用方决定，这里忽略 */
            continue;
        }

        if (strcmp(tok[0], "rule") != 0) {
            LOGW("%s:%d 未知指令 '%s'", name ? name : "-", lineno, tok[0]);
            errors++;
            continue;
        }

        if (nt < 3) { errors++; continue; }

        struct rule *r = rule_alloc(rs);
        if (!r) { errors++; break; }

        const char *type = tok[1];
        int ok = 1;

        if (userpack && !userpack_type_ok(type)) {
            LOGW("%s:%d 用户包不支持 '%s' 判据（只开放域名/URL/UA/端口/IP）",
                 name ? name : "-", lineno, type);
            errors++;
            continue;
        }

        if (!strcasecmp(type, "domain") || !strcasecmp(type, "dns")) {
            if (nt < 4) { ok = 0; }
            else {
                r->type = !strcasecmp(type, "dns") ? RULE_DOMAIN : RULE_DOMAIN;
                r->kind = parse_kind(tok[2], &ok);
                snprintf(r->pattern, sizeof(r->pattern), "%s", tok[3]);
            }
        } else if (!strcasecmp(type, "ua")) {
            if (nt < 4) { ok = 0; }
            else {
                r->type = RULE_UA;
                r->kind = parse_kind(tok[2], &ok);
                snprintf(r->pattern, sizeof(r->pattern), "%s", tok[3]);
            }
        } else if (!strcasecmp(type, "url")) {
            if (nt < 4) { ok = 0; }
            else {
                r->type = RULE_URL;
                r->kind = parse_kind(tok[2], &ok);
                snprintf(r->pattern, sizeof(r->pattern), "%s", tok[3]);
            }
        } else if (!strcasecmp(type, "refer") || !strcasecmp(type, "referer")) {
            if (nt < 4) { ok = 0; }
            else {
                r->type = RULE_REFER;
                r->kind = parse_kind(tok[2], &ok);
                snprintf(r->pattern, sizeof(r->pattern), "%s", tok[3]);
            }
        } else if (!strcasecmp(type, "cn") || !strcasecmp(type, "cert")) {
            if (nt < 4) { ok = 0; }
            else {
                r->type = RULE_CERT_CN;
                r->kind = parse_kind(tok[2], &ok);
                snprintf(r->pattern, sizeof(r->pattern), "%s", tok[3]);
            }
        } else if (!strcasecmp(type, "ja3")) {
            /* 兼容手写用。真实规则包把指纹放在独立的 [ja3] 段里（ja3_sig 是
             * 客户端、ja3s1..14 是服务端，两套算法不同），[rules] 段从来没有
             * ja3 行——这里是空跑分支，保留只为认得旧的手写文件。 */
            if (nt < 3) { ok = 0; }
            else {
                r->type = RULE_JA3;
                r->kind = MATCH_EXACT;
                snprintf(r->pattern, sizeof(r->pattern), "%s", tok[2]);
            }
        } else if (!strcasecmp(type, "port")) {
            if (nt < 4) { ok = 0; }
            else {
                r->type = RULE_PORT;
                int pr = parse_proto(tok[2]);
                if (pr < 0) { ok = 0; }
                else r->proto = (uint8_t)pr;
                char *dash = strchr(tok[3], '-');
                char *pe1 = NULL, *pe2 = NULL;
                unsigned long lo, hi;
                if (dash) {
                    *dash = 0;
                    lo = strtoul(tok[3], &pe1, 10);
                    hi = strtoul(dash + 1, &pe2, 10);
                } else {
                    lo = hi = strtoul(tok[3], &pe1, 10);
                    pe2 = pe1;
                }
                /* 用户包是外部输入：越界要报错，不能像外部规则包那样截断。
                 * 99999 截成 34463 之后规则「生效了」，只是永远归错应用。 */
                if (userpack && (*pe1 || *pe2 || lo == 0 || lo > 65535 ||
                                 hi == 0 || hi > 65535 || lo > hi))
                    ok = 0;
                r->port_lo = (uint16_t)lo;
                r->port_hi = (uint16_t)hi;
            }
        } else if (!strcasecmp(type, "ip4") || !strcasecmp(type, "ip")) {
            if (nt < 4) { ok = 0; }
            else {
                r->type = RULE_IPV4;
                /* 端口后缀可选：`a.b.c.d/24:8080`。 ipkey_data 是
                 * 「IP + 端口」联合判据（_nodelist 的读取者 内部位置 取
                 * ldrh [x19,#8] 作为第二个参数传给内核 vtable[+240]），只比
                 * IP 会把共用 CDN 上的所有服务都判成同一个应用。 */
                char *colon = strrchr(tok[2], ':');
                if (colon) {
                    *colon = 0;
                    char *ce = NULL;
                    unsigned long cp = strtoul(colon + 1, &ce, 10);
                    if (userpack && (*ce || cp == 0 || cp > 65535))
                        ok = 0;
                    r->port_lo = r->port_hi = (uint16_t)cp;
                }
                char *slash = strchr(tok[2], '/');
                unsigned long plen = 32;
                if (slash) {
                    *slash = 0;
                    char *pe = NULL;
                    plen = strtoul(slash + 1, &pe, 10);
                    /* 同上：/33 与 /300 都要在用户包里当场拒掉 */
                    if (userpack && (*pe || plen > 32))
                        ok = 0;
                }
                if (inet_pton(AF_INET, tok[2], r->ipv4) != 1) { ok = 0; }
                r->prefix = (uint8_t)plen;
            }
        } else if (!strcasecmp(type, "ip6") || !strcasecmp(type, "ipv6")) {
            if (nt < 4) { ok = 0; }
            else {
                r->type = RULE_IPV6;
                uint8_t plen = 128;
                uint16_t port = 0;
                if (parse_cidr6_token(tok[2], r->ipv6, &plen, &port) != 0) {
                    ok = 0;
                } else {
                    /* 端口 0 表示没写端口，与 IPv4 的「不写就不限」一致；
                     * 前缀范围由 parse_cidr6_token 自己卡在 0-128 */
                    r->port_lo = r->port_hi = port;
                }
                r->prefix = plen;
            }
        } else if (!strcasecmp(type, "payload")) {
            if (nt < 4) { ok = 0; }
            else {
                r->type = RULE_PAYLOAD;
                /* tok[2] 是匹配方式（contains / prefix），不是协议。
                 * 这里曾经错调 parse_proto(tok[2])，对 "contains" 返回 -1，
                 * ok=0 把整条规则静默丢掉——25 条 payload 规则从来没生效过，
                 * 而且不报错（规则包加载只数是"跳过 N"里的正常现象）。
                 * 协议留 0（任意），payload 判据本身就在载荷字节里。 */
                r->kind = parse_kind(tok[2], &ok);
                if (parse_hex_bytes(tok[3], r->payload, &r->payload_len,
                                    sizeof(r->payload)) < 0)
                    ok = 0;
            }
        } else {
            ok = 0;
        }

        if (!ok) {
            LOGW("%s:%d 规则语法错误", name ? name : "-", lineno);
            errors++;
            continue;
        }

        /* 尾部可选项：app <id> [prio <n>] */
        r->app_id = 0;
        for (int i = 3; i < nt - 1; i++) {
            if (!strcmp(tok[i], "app")) {
                r->app_id = (uint16_t)strtoul(tok[i + 1], NULL, 10);
            } else if (!strcmp(tok[i], "prio")) {
                r->priority = (uint16_t)strtoul(tok[i + 1], NULL, 10);
            } else if (!strcmp(tok[i], "note")) {
                snprintf(r->note, sizeof(r->note), "%s", tok[i + 1]);
            }
        }
        if (r->app_id == 0) {
            LOGW("%s:%d 缺少 app 目标", name ? name : "-", lineno);
            errors++;
            continue;
        }
        if (userpack) {
            if (r->app_id < APPDFI_USER_APP_MIN ||
                r->app_id > APPDFI_USER_APP_MAX) {
                LOGW("%s:%d 自定义应用号 %u 超出 %u-%u",
                     name ? name : "-", lineno, r->app_id,
                     APPDFI_USER_APP_MIN, APPDFI_USER_APP_MAX);
                errors++;
                continue;
            }
            if (!app_lookup(&rs->db, r->app_id)) {
                LOGW("%s:%d 应用号 %u 没有对应的 app 行",
                     name ? name : "-", lineno, r->app_id);
                errors++;
                continue;
            }
        }

        /* 端口快表 */
        if (r->type == RULE_PORT && r->port_lo == r->port_hi) {
            uint16_t *tbl = NULL;
            if (r->proto == 6) tbl = rs->port_tcp;
            else if (r->proto == 17) tbl = rs->port_udp;
            if (tbl && tbl[r->port_lo] == 0)
                tbl[r->port_lo] = r->app_id;
        }

        rs->n_rules++;
    }

    rs->n_errors += errors;
    if (userpack) {
        /* 索引由调用方在全部包都合并完之后调一次 rules_finalize；
         * 这里建一遍既浪费，也会让后面那次重建多释放一份 */
        LOGI("用户包 %s: %u 条规则, %u 个应用, %d 错误",
             name ? name : "-", rs->n_rules, rs->db.n_apps, errors);
        return errors;
    }
    build_type_index(rs);
    build_prefix_index(rs);
    sk_index_build(rs);
    memset(rs->dmcache, 0, sizeof(rs->dmcache));
    LOGI("规则载入 %s: %u 条规则, %u 个应用, %d 错误",
         name ? name : "-", rs->n_rules, rs->db.n_apps, errors);
    return errors;
}

int rules_load_stream(struct rule_set *rs, FILE *fp, const char *name)
{
    return rules_load_lines(rs, fp, name, 0);
}

int rules_load_file(struct rule_set *rs, const char *path)
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        LOGE("无法打开规则文件 %s", path);
        return -1;
    }
    int e = rules_load_stream(rs, fp, path);
    fclose(fp);
    return e;
}

/* ---- 用户自定义应用包 ------------------------------------------------ */

/* 注册一条自定义应用。与 app_set 的差别有三处，都是为了「不许静默」：
 * 号段越界拒绝、与已有应用撞号拒绝（app_set 会覆盖）、不打 APP_F_BUILTIN
 * （面板与命令行据此区分内置与用户自定义）。 */
static int app_set_user(struct app_db *db, const char *idstr, const char *name,
                        const char *cat, char *err, size_t errlen, int lineno)
{
    char *end = NULL;
    unsigned long id = strtoul(idstr, &end, 10);
    if (!idstr[0] || (end && *end)) {
        snprintf(err, errlen, "第 %d 行：应用号 '%s' 不是数字", lineno, idstr);
        return -1;
    }
    if (id < APPDFI_USER_APP_MIN || id > APPDFI_USER_APP_MAX) {
        snprintf(err, errlen, "第 %d 行：应用号 %lu 超出自定义区间 %u-%u",
                 lineno, id, APPDFI_USER_APP_MIN, APPDFI_USER_APP_MAX);
        return -1;
    }
    const struct app *old = app_lookup(db, (uint16_t)id);
    if (old) {
        snprintf(err, errlen, "第 %d 行：应用号 %lu 已被 '%s' 占用",
                 lineno, id, old->name);
        return -1;
    }
    if (strlen(name) >= sizeof(db->apps[0].name)) {
        snprintf(err, errlen, "第 %d 行：应用名超过 %u 字节",
                 lineno, (unsigned)sizeof(db->apps[0].name) - 1);
        return -1;
    }
    if (cat && strlen(cat) >= sizeof(db->apps[0].category)) {
        snprintf(err, errlen, "第 %d 行：分类名超过 %u 字节",
                 lineno, (unsigned)sizeof(db->apps[0].category) - 1);
        return -1;
    }
    if (db->n_apps >= APPDFI_MAX_APPS) {
        snprintf(err, errlen, "第 %d 行：应用表已满（上限 %u）",
                 lineno, (unsigned)APPDFI_MAX_APPS);
        return -1;
    }
    struct app *a = &db->apps[db->n_apps++];
    memset(a, 0, sizeof(*a));
    a->id = (uint32_t)id;
    snprintf(a->name, sizeof(a->name), "%s", name);
    snprintf(a->category, sizeof(a->category), "%s", cat ? cat : "自定义");
    /* 中文名与 flags 留空/不置位：自定义应用不是内置，
     * 面板把「有中文名」当内置特征用过 */
    return 0;
}

/* 规则行尾部的 `app <id>`。用户包只按这一种写法取目标应用（与手写规则
 * 文件一致），写法不同就是错，不去猜。 */
static int userpack_rule_app(const char *const *tok, int nt, const char **id)
{
    for (int i = 3; i < nt - 1; i++)
        if (!strcmp(tok[i], "app")) {
            *id = tok[i + 1];
            return 1;
        }
    return 0;
}

int rules_load_userpack(struct rule_set *rs, const char *path,
                        char *err, size_t errlen)
{
    /* 下面每个失败分支都要写一句原因，调用方不给缓冲时用本地的一份，
     * 免得为了「可以不传」在每个分支里加判断 */
    char errbuf[192];
    if (!err || !errlen) {
        err = errbuf;
        errlen = sizeof(errbuf);
    }
    err[0] = '\0';
    if (!rs || !path || !path[0]) {
        snprintf(err, errlen, "用户包路径为空");
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        /* 只填 err、不自己打日志：调用方拿到 err 会连"未加载"的前因后果一起
         * 打一遍，这里再打一遍就是同一件事两条记录 */
        snprintf(err, errlen, "打不开用户包 %s", path);
        return -1;
    }

    /* 第一遍只做校验与注册，一条规则都还没进 rs->rules：
     * 用户包是手写文件，错一处就整份不生效。半份生效比直接报错难查得多
     * ——现象是「加了特征，只有一部分管用」，而且日志里看不出哪一条没进去。 */
    char line[512];
    int lineno = 0, errors = 0;
    uint16_t db_start = rs->db.n_apps;
    /* 规则引用的应用号，第二遍解析前统一核对是否真有 app 行 */
    uint16_t refs[1024];
    int n_refs = 0;
    int n_app = 0;

    while (fgets(line, sizeof(line), fp)) {
        lineno++;
        char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '#' || *p == '\n' || *p == '\r' || *p == 0)
            continue;
        p[strcspn(p, "\r\n")] = 0;

        char *tok[8] = { 0 };
        int nt = 0;
        char *save = NULL;
        for (char *t = strtok_r(p, " \t", &save); t && nt < 8;
             t = strtok_r(NULL, " \t", &save))
            tok[nt++] = t;
        if (!nt)
            continue;

        if (!strcmp(tok[0], "app")) {
            if (nt < 3) {
                snprintf(err, errlen, "第 %d 行：app 行缺少应用名", lineno);
                errors++;
                continue;
            }
            if (app_set_user(&rs->db, tok[1], tok[2], nt > 3 ? tok[3] : NULL,
                             err, errlen, lineno) != 0) {
                errors++;
                continue;
            }
            n_app++;
            continue;
        }
        if (!strcmp(tok[0], "include")) {
            /* 与手写规则文件一致：include 由调用方决定，这里忽略 */
            continue;
        }
        if (strcmp(tok[0], "rule") != 0) {
            snprintf(err, errlen, "第 %d 行：未知指令 '%s'", lineno, tok[0]);
            errors++;
            continue;
        }
        if (nt < 3) {
            snprintf(err, errlen, "第 %d 行：rule 行参数不足", lineno);
            errors++;
            continue;
        }
        if (!userpack_type_ok(tok[1])) {
            snprintf(err, errlen,
                     "第 %d 行：用户包不开放 '%s' 判据（只开放 "
                     "domain/url/ua/port/ip）", lineno, tok[1]);
            errors++;
            continue;
        }
        const char *aid = NULL;
        if (!userpack_rule_app((const char *const *)tok, nt, &aid)) {
            snprintf(err, errlen, "第 %d 行：缺少 app 目标", lineno);
            errors++;
            continue;
        }
        char *aend = NULL;
        unsigned long av = strtoul(aid, &aend, 10);
        if (!aid[0] || (aend && *aend) ||
            av < APPDFI_USER_APP_MIN || av > APPDFI_USER_APP_MAX) {
            snprintf(err, errlen,
                     "第 %d 行：应用号 '%s' 不在自定义区间 %u-%u",
                     lineno, aid, APPDFI_USER_APP_MIN, APPDFI_USER_APP_MAX);
            errors++;
            continue;
        }
        if (n_refs < (int)(sizeof(refs) / sizeof(refs[0])))
            refs[n_refs++] = (uint16_t)av;
        else {
            snprintf(err, errlen, "第 %d 行：规则条数超过 %u",
                     lineno, (unsigned)(sizeof(refs) / sizeof(refs[0])));
            errors++;
        }
    }

    /* 规则指向的应用必须真的存在（本文件声明过，或之前加载的用户包里有）。
     * 不查这一条，规则会挂到一个没有名字的应用号上，面板里只显示数字。 */
    for (int i = 0; !errors && i < n_refs; i++) {
        if (!app_lookup(&rs->db, refs[i])) {
            snprintf(err, errlen, "应用号 %u 没有对应的 app 行", refs[i]);
            errors++;
        }
    }

    if (errors) {
        /* 整份回退：应用表按 n_apps 截断即可（新条目都是追加在尾部），
         * 规则一条都还没进来 */
        rs->db.n_apps = db_start;
        rs->n_errors += errors;
        fclose(fp);
        return errors;
    }

    /* 校验通过才真正追加规则。索引不在这里建：调用方把外部规则包与用户包都
     * 合并完之后调一次 rules_finalize()，多建一遍就多释放一份 */
    uint32_t rule_start = rs->n_rules;
    rewind(fp);
    int nerr = rules_load_lines(rs, fp, path, 1);
    fclose(fp);
    if (nerr) {
        /* 第二遍才暴露的错误（端口越界、CIDR 前缀非法、匹配方式写错）。
         * 这时的规则已经追加进 rs->rules 了，同样要整份回退——半份生效
         * 的现象是「加了五条特征，只有前两条管用」，日志里看不出来。 */
        snprintf(err, errlen, "规则行有 %d 处语法错误", nerr);
        rs->n_rules = rule_start;
        rs->db.n_apps = db_start;
        rs->n_errors += nerr;
        return nerr;
    }
    LOGI("用户自定义包 %s: 应用 %d, 规则 %u", path, n_app,
         rs->n_rules - rule_start);
    return 0;
}

/* ---- 匹配 ------------------------------------------------------------ */
uint16_t rules_match_port(const struct rule_set *rs, uint8_t proto, uint16_t dport)
{
    const uint16_t *tbl = proto == 6 ? rs->port_tcp : proto == 17 ? rs->port_udp : NULL;
    if (tbl && tbl[dport])
        return tbl[dport];
    uint32_t n = rs->idx[RULE_PORT] ? rs->n_idx[RULE_PORT] : 0;
    for (uint32_t k = 0; k < n; k++) {
        const struct rule *r = &rs->rules[rs->idx[RULE_PORT][k]];
        if (r->proto && r->proto != proto)
            continue;
        if (dport >= r->port_lo && dport <= r->port_hi)
            return r->app_id;
    }
    return 0;
}

static uint16_t match_text_rules(const struct rule_set *rs, enum rule_type type,
                                 const char *value)
{
    uint16_t best = 0;
    uint16_t best_prio = 0xffff;
    uint32_t n = (type < RULE_TYPE_COUNT && rs->idx[type]) ? rs->n_idx[type] : 0;
    for (uint32_t k = 0; k < n; k++) {
        const struct rule *r = &rs->rules[rs->idx[type][k]];
        if (r->priority > best_prio)
            continue;
        int boundary = (type == RULE_DOMAIN || type == RULE_CERT_CN);
        if (match_pattern(r->kind, value, r->pattern, boundary)) {
            best = r->app_id;
            best_prio = r->priority;
        }
    }
    return best;
}

/* 单表内的域名匹配。pass 决定用哪套索引，线性扫描也只收该表的规则。
 * 返回命中项的选择记录（app + 优先级 + 规则下标），调用方决定要不要和
 * 另一张表的结果比较。 */
/* FNV-1a：只用来定位缓存槽，不需要抗碰撞 */
static uint32_t dmcache_hash(const char *s)
{
    uint32_t h = 2166136261u;
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 16777619u;
    }
    return h;
}

/* 调试开关缓存：域名匹配在热路径上，不能每次 getenv */
static int trace_domain_on(void)
{
    static int on = -1;
    if (on < 0) {
        const char *v = getenv("APPDFI_TRACE_DOMAIN");
        on = (v && v[0] == '1') ? 1 : 0;
    }
    return on;
}

/* 把 host 拷进域名缓存槽。
 *
 * 与 strlen + snprintf 逐字节等价（超长截断并补 NUL），但不走格式化解析。
 * 这条路径每个未命中的域名走一次，属于热路径——本仓库对热路径的规矩是
 * 不许出现 printf 系列（AGENTS.md）。 */
static void dmcache_set_host(char *dst, size_t cap, const char *host)
{
    size_t n = strlen(host);

    if (n >= cap)
        n = cap - 1;
    memcpy(dst, host, n);
    dst[n] = '\0';
}

static struct match_sel match_domain_pass(const struct rule_set *rs,
                                          const char *host, uint8_t pass)
{
    const struct domain_index *di =
        (pass == RTBL_HOSTKEY) ? rs->dindex_hk : rs->dindex;
    const struct contains_ac *ca =
        (pass == RTBL_HOSTKEY) ? rs->cindex_hk : rs->cindex;
    struct match_sel sel;
    memset(&sel, 0, sizeof(sel));

    /* 结果只取决于 (pass, host)，与报文其他字段无关，因此可以缓存。 */
    struct dmcache_slot *slot = NULL;
    uint32_t dch = 0;
    size_t hlen = strlen(host);
    if (hlen < DMCACHE_HOST_MAX) {
        struct rule_set *mrs = (struct rule_set *)rs;   /* 缓存是 mutable 的 */
        /* 槽号必须混入 pass：rules_match_domain 对同一个 host 会连查
         * hostkey 和 dns 两张表，若只用 host 的 hash，两次会落到同一个槽
         * 上互相覆盖，导致永远不命中 */
        uint32_t h = dmcache_hash(host) ^ ((uint32_t)pass * 0x9e3779b9u);
        dch = h;
        slot = &mrs->dmcache[h % DMCACHE_SLOTS];
        if (slot->valid && slot->hash == h && slot->tbl == pass &&
            strcmp(slot->host, host) == 0) {
            if (trace_domain_on())
                fprintf(stderr, "dm-cache: host=%s pass=%u sel=%u\n",
                        host, (unsigned)pass, (unsigned)slot->sel.app_id);
            return slot->sel;
        }
        slot->valid = 0;    /* 未命中：先把槽标记为待填 */
    }

    /* suffix 走标签倒序索引，contains 走 AC，其余（prefix/exact）仍线性扫描 */
    uint16_t id_sfx = 0, id_con = 0;
    if (di) {
        uint16_t p = 0xffff;
        uint32_t ri = 0;
        uint16_t id = didx_match(rs, di, host, &p, &ri);
        id_sfx = id;
        if (id)
            sel_merge(&sel, id, p, ri);
    }
    if (ca) {
        uint16_t p = 0xffff;
        uint32_t ri = 0;
        uint16_t id = ac_match(rs, ca, (const uint8_t *)host,
                               strlen(host), 0, &p, &ri, 0);
        id_con = id;
        if (id)
            sel_merge(&sel, id, p, ri);
    }
    if (trace_domain_on())
        fprintf(stderr, "dm: host=%s pass=%u suffix=%u contains=%u sel=%u\n",
                host, (unsigned)pass, (unsigned)id_sfx, (unsigned)id_con,
                (unsigned)sel.app_id);
    uint32_t dn = rs->idx[RULE_DOMAIN] ? rs->n_idx[RULE_DOMAIN] : 0;
    /* 走到这里的只剩 prefix/exact 两类，而 prefix 规则的模式一定以 host
     * 的前缀开头——先比首字母能挡掉九成候选，省下大量 match_pattern 调用
     * （gprof 里它是 90 万次调用）。exact 的首字母也必然相同。 */
    /* prefix/exact 走「前两字节」有序表：二分定位候选段，只比对同段里的
     * 规则。这是原来 4.4 µs 里的 4.07 µs，二分后平均只剩 1.7 条候选。 */
    int pfx_done = 0;
    if (!rs->pfx_linear && rs->n_pfx && host[0] && host[1]) {
        /* 两端都必须折小写：建表时 pattern 侧已经折过 */
        uint16_t key = (uint16_t)((uint16_t)ac_lower((unsigned char)host[0]) << 8 |
                                  ac_lower((unsigned char)host[1]));
        uint32_t lo = 0, hi = rs->n_pfx;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            if (rs->pfx[mid].key < key)
                lo = mid + 1;
            else
                hi = mid;
        }
        for (uint32_t k = lo; k < rs->n_pfx && rs->pfx[k].key == key; k++) {
            uint32_t i = rs->pfx[k].rule;
            const struct rule *r = &rs->rules[i];
            if (r->table != pass)
                continue;
            if (sel.set && r->priority > sel.prio)
                continue;
            if (match_pattern(r->kind, host, r->pattern, 1))
                sel_merge(&sel, r->app_id, r->priority, i);
        }
        pfx_done = 1;
        /* 下面那条线性循环只为「索引没建好、但本表确实有该类规则」的情况
         * 兜底。某张索引为 NULL 时不一定需要兜底——该表可能压根没有这类规则
         * （例如 dns 表一条 contains 都没有，cindex 就是 NULL）。不区分这两
         * 种情况就会白扫两千多条目。（pass 越界时保守地认为要兜底。） */
        int need_fb = 0;
        if (pass < 2) {
            if (!di && rs->n_dom_suffix[pass])
                need_fb = 1;
            if (!ca && rs->n_dom_contains[pass])
                need_fb = 1;
        } else {
            need_fb = 1;
        }
        if (!need_fb) {
            if (slot) {
                slot->hash = dch;
                slot->tbl = pass;
                slot->sel = sel;
                dmcache_set_host(slot->host, sizeof(slot->host), host);
                slot->valid = 1;
            }
            return sel;
        }
    }
    unsigned c0 = (unsigned char)host[0] | 0x20;
    for (uint32_t k = 0; k < dn; k++) {
        uint32_t i = rs->idx[RULE_DOMAIN][k];
        const struct rule *r = &rs->rules[i];
        if (r->table != pass)
            continue;
        if (di && r->kind == MATCH_SUFFIX)
            continue;   /* 已由索引处理 */
        if (ca && r->kind == MATCH_CONTAINS)
            continue;   /* 已由 AC 处理 */
        if (pfx_done && (r->kind == MATCH_PREFIX || r->kind == MATCH_EXACT))
            continue;   /* 已由 pfx 有序表处理 */
        /* 只对 prefix/exact 挡：suffix 规则的模式可能以 '.' 开头或只写主域，
         * 与 host 首字母无关；contains 已被 AC 处理。索引没建起来（di/ca 为
         * NULL）时 suffix/contains 会落到这条线性路径上，一并跳过快速过滤 */
        if (r->kind != MATCH_SUFFIX && r->kind != MATCH_CONTAINS &&
            ((unsigned char)r->pattern[0] | 0x20) != c0)
            continue;
        if (sel.set && r->priority > sel.prio)
            continue;
        if (match_pattern(r->kind, host, r->pattern, 1))
            sel_merge(&sel, r->app_id, r->priority, i);
    }
    if (slot) {
        slot->hash = dch;   /* 必须与查询时同一个值（已混入 pass） */
        slot->tbl = pass;
        slot->sel = sel;
        dmcache_set_host(slot->host, sizeof(slot->host), host);
        slot->valid = 1;
    }
    return sel;
}

uint16_t rules_match_domain_tbl(const struct rule_set *rs, const char *host,
                                uint8_t tbl)
{
    if (!rs || !host || !host[0])
        return 0;
    struct match_sel sel = match_domain_pass(rs, host, tbl);
    return sel.set ? sel.app_id : 0;
}

/* 两次串行查找，与 规则库的 SNI 匹配(内部位置) / Host 匹配(内部位置) 一致：
 * 先查 hostkey 表（各有一张，指针分别是 *(内部位置) 与 *(内部位置)），返回 0
 * 才查域名后缀树（域名后缀匹配）。两张表不在同一平面，不做跨表优先级比较。 */
uint16_t rules_match_domain(const struct rule_set *rs, uint8_t proto,
                            const char *host)
{
    (void)proto;
    if (!rs || !host || !host[0])
        return 0;
    struct match_sel hk = match_domain_pass(rs, host, RTBL_HOSTKEY);
    if (hk.set)
        return hk.app_id;
    struct match_sel dn = match_domain_pass(rs, host, RTBL_DNS);
    return dn.set ? dn.app_id : 0;
}

uint16_t rules_match_ua(const struct rule_set *rs, const char *ua)
{
    if (!rs || !ua || !ua[0])
        return 0;
    /* UA 规则全部是 contains，一次扫描即可，无需慢路径 */
    if (!rs->cindex_ua)
        return match_text_rules(rs, RULE_UA, ua);
    uint16_t prio = 0xffff;
    uint32_t ri = 0;
    return ac_match(rs, rs->cindex_ua, (const uint8_t *)ua, strlen(ua), 0,
                    &prio, &ri, 0);
}

uint16_t rules_match_url(const struct rule_set *rs, const char *url)
{
    if (!rs || !url || !url[0])
        return 0;
    if (!rs->cindex_url)
        return match_text_rules(rs, RULE_URL, url);
    struct match_sel sel;
    memset(&sel, 0, sizeof(sel));
    uint16_t p = 0xffff;
    uint32_t ri = 0;
    uint16_t id = ac_match(rs, rs->cindex_url, (const uint8_t *)url,
                           strlen(url), 0, &p, &ri, 0);
    if (id)
        sel_merge(&sel, id, p, ri);
    /* URL 另有 suffix/exact（按路径结尾匹配），自动机覆盖不了。
     * 走按类型分好的桶：URL 规则一共 87 条，而 n_rules 是 3589——原来每个
     * 带 URL 的包都要为此白扫三千多次。 */
    uint32_t nurl = rs->idx[RULE_URL] ? rs->n_idx[RULE_URL] : 0;
    for (uint32_t k = 0; k < nurl; k++) {
        uint32_t i = rs->idx[RULE_URL][k];
        const struct rule *r = &rs->rules[i];
        if (r->kind == MATCH_CONTAINS)
            continue;
        if (sel.set && r->priority > sel.prio)
            continue;
        if (match_pattern(r->kind, url, r->pattern, 0))
            sel_merge(&sel, r->app_id, r->priority, i);
    }
    return sel.set ? sel.app_id : 0;
}


/* 按 URL 的文件后缀查应用。 类型匹配 取「最后一个点之后」到
 * 路径/查询/空白为止的一段，查 49 条表；命中就把应用号挂到上下文。
 * 这里照同样口径，但只在 URL 通道里用它的结果，不覆盖更精确的判据。
 *
 * 边界都按「查不到」处理，不做猜测：点后面跟着斜杠（`/a.b/c`）、长度超过
 * 7（49 条表里最长是 7）、含非法字符，全部返回 0。 */
uint16_t rules_match_ext(const struct rule_set *rs, const char *url)
{
    const char *dot = NULL;
    const char *p;
    char ext[16];
    size_t n = 0;

    if (!rs || !url || !url[0] || rs->n_exts == 0)
        return 0;
    /* 一次正向扫描同时记「最后一个点」与「最近一次分隔符」：分隔符出现在
     * 点之后就把点作废。循环结束时 dot 指向「最后一段路径里最后一个点」，
     * 正是 取后缀的口径。 */
    for (p = url; *p; p++) {
        if (*p == '.')
            dot = p;
        else if (*p == '/' || *p == '?' || *p == '#' || *p == ' '
                 || *p == '"' || *p == '\'')
            dot = NULL;
    }
    if (!dot)
        return 0;
    for (p = dot + 1; *p && *p != '/' && *p != '?' && *p != '#' && *p != ' '
         && *p != '"' && *p != '\''; p++) {
        if (n + 1 >= sizeof(ext))
            return 0;
        ext[n++] = (char)tolower((unsigned char)*p);
    }
    ext[n] = '\0';
    if (n == 0)
        return 0;
    for (uint32_t i = 0; i < rs->n_exts; i++)
        if (!strcmp(rs->exts[i].ext, ext))
            return rs->exts[i].app_id;
    return 0;
}

/* 原先这里有个 url_path()：按「用 dpi_helper_gotochar(url+7, '/', '$')
 * 定位路径起点，子键 ^ 前缀作用于该路径首部」的推测实现。Q35 结案后这条推测
 * 经校验——子键的比较对象是 host 左窗口，引擎那条链根本不看 URL，函数随之删除。
 * 设计说明见 docs/architecture.md。 */

/* 二级键（`[subkeys]`，566 条 = snikey 510 + hostkey 56）匹配。
 *
 * 语义来自 匹配逻辑（内部位置）；2026-11-19 在新库 内部位置 逐
 * 指令复核过一遍（main memcmp @内部位置、'+0x12' 标记 ubfx @内部位置、子键
 * flags ubfx @内部位置、contains memmem @内部位置、链尾/步长 @内部位置/内部位置，
 * 明细见 docs/architecture.md）。与先前按 [match] 列做的
 * "拿 URL 路径或整条 host 做 prefix/contains"完全不同：
 *
 *   1. 主域名在 host 尾部做 memcmp，锚点是**公共后缀边界**（模式里不含 TLD）。
 *      我们规则包的 main_domain 带完整 TLD（`.youdao.com`），所以与 host 的
 *      尾部比较是等价的，只是比较长度不同。
 *   2. 比较对象是主域名**左边那段窗口**：`win = host[0 .. host_len - len(main))`。
 *      模式在这些窗口里比，窗口右侧的主域名与 TLD 不参与。
 *   3. 窗口内的方式由子键记录的 flags>>1 决定：
 *        0 = 任意位置（memmem）
 *        1 = 窗口前缀（memcmp(host, pat)）
 *        2 = 窗口后缀（memcmp(host + win_len - pat_len, pat)）
 *        3 = 窗口后缀且前一位是 '.'；窗口长度等于模式长度时直接算命中
 *   4. 主域名这一级也有 flags>>2 的三态（确切相等 / 点边界 / 一般后缀），
 *      区别只是窗口要不要把分隔点吃掉——包进 main_domain 里就自动一致了。
 *
 * url 参数保留是为了不改调用方：引擎这条链只看 host（SNI 或 HTTP Host），
 * URL 不参与子键比较。 */
/* ---- 子键索引 --------------------------------------------------------
 *
 * 逐条扫 566 行、每行先比主域名再比窗口，单次 1.9 微秒——而这条路径每来一个
 * 带 SNI 的 ClientHello 或带 Host 的请求头就要走一次。索引只做一件事：把
 * "主域名与 host 后缀相同"的行先挑出来，后面逐条比较的判据一个字不改。
 *
 * 键的选择：主域名必须是 host 的**后缀**，但当前实现允许它落在标签中间
 * （数据里主域名都带前导点，实际不会，可规则包格式没禁止）。所以不能用
 * "点边界后缀"取候选，只能把所有后缀都算一遍——用从右向左的滚动折叠
 * （h = h*P + c）一次遍历就得到每个后缀的哈希，再只保留长度在库里出现过的
 * 那些，正常域名（10~30 字节）落 3~6 次查表。
 *
 * 顺序语义：原来是按表序逐条比较、返回第一个命中，也就是"命中行里下标最小
 * 的那条"。索引按长度分组，遍历顺序与表序不同，所以这里是取所有命中行的
 * 最小下标——与顺序扫描的结果一致。 */
static uint64_t sk_fold(uint64_t h, char c)
{
    return h * 0x100000001b3ULL + (uint64_t)tolower((unsigned char)c);
}

/* 主域名的索引键：跳过 `#`/`^` 标记，从右向左折叠 */
static uint64_t sk_key(const struct subkey *k, size_t *off_out)
{
    size_t off = 0;

    if (k->main_domain[0] == '#' || k->main_domain[0] == '^')
        off = 1;
    if (off_out)
        *off_out = off;
    uint64_t h = 0;
    for (size_t i = (size_t)k->main_len; i-- > off;)
        h = sk_fold(h, k->main_domain[i]);
    return h;
}

static void sk_index_free(struct rule_set *rs)
{
    free(rs->sk_buckets);
    rs->sk_buckets = NULL;
    rs->sk_nbucket = 0;
    rs->sk_len_mask = 0;
}

static void sk_index_build(struct rule_set *rs)
{
    if (!rs)
        return;
    sk_index_free(rs);
    if (rs->n_subkeys < 2)
        return;
    /* 下标存在 uint16 链里，表超过 65534 条就不建索引（超大规则包退回
     * 逐条扫，语义不变） */
    if (rs->n_subkeys > 65534u)
        return;
    uint32_t nb = 1;
    while (nb < rs->n_subkeys * 2u)
        nb <<= 1;
    uint32_t *buckets = calloc(nb, sizeof(*buckets));
    if (!buckets)
        return;   /* 内存不足：退回逐条扫 */
    rs->sk_buckets = buckets;
    rs->sk_nbucket = nb;

    /* 倒序插入、插在链头：链上就是从表序小到大。顺序其实不影响结果
     * （取最小下标），但这样读起来与顺序扫描一致 */
    for (uint32_t i = rs->n_subkeys; i-- > 0;) {
        struct subkey *k = &rs->subkeys[i];
        size_t off;
        uint64_t h = sk_key(k, &off);
        uint32_t dl = (uint32_t)k->main_len - (uint32_t)off;

        k->main_hash = h;
        if (dl >= 1 && dl <= 64)
            rs->sk_len_mask |= 1ULL << dl;
        uint32_t b = (uint32_t)h & (nb - 1);
        k->next_same = (uint16_t)(rs->sk_buckets[b] ? rs->sk_buckets[b] - 1 : 0xFFFF);
        rs->sk_buckets[b] = i + 1;
    }
}

/* 单条子键是否命中：主域名已经是 host 的后缀（窗口由调用方算好）时，
 * 在窗口里按标记位比较。逐条扫与索引两条路径共用这一份判据。 */
static uint16_t subkey_try(const struct subkey *k, const char *host, size_t hl)
{
    const char *md = k->main_domain;
    int dot_bound = 0;
    size_t dl = k->main_len, wl, pl;

    /* 主域名带 `#`/`^` 前缀 = 这一级是"点边界"（flags>>2 == 2）：host 里
     * 主域名前一位必须是点，窗口把这一个点吃掉。去掉点之后的前导点写法
     * （`.baidu.com`）不需要额外判据——点本身就在模式里。 */
    if (md[0] == '#' || md[0] == '^') {
        dot_bound = 1;
        md++;
        dl--;
    }
    /* 窗口至少 1 字节：host 与主域名等长时没有子键可比 */
    if (dl == 0 || hl <= dl)
        return 0;
    if (strcasecmp(host + hl - dl, md) != 0)
        return 0;
    if (dot_bound) {
        /* host 必须长于主域名，且紧邻的前一位是点；窗口不含这个点 */
        if (host[hl - dl - 1] != '.')
            return 0;
        wl = hl - dl - 1;
    } else {
        wl = hl - dl;
    }
    if (wl == 0)
        return 0;
    pl = strlen(k->pattern);
    if (pl == 0 || wl < pl)
        return 0;
    switch (k->kind) {
    case MATCH_PREFIX:
        if (strncasecmp(host, k->pattern, pl) == 0)
            return k->app_id;
        break;
    case MATCH_SUFFIX:
        if (strncasecmp(host + wl - pl, k->pattern, pl) == 0)
            return k->app_id;
        break;
    case MATCH_DOT_SUFFIX:
        if (wl == pl) {
            if (strncasecmp(host, k->pattern, pl) == 0)
                return k->app_id;
        } else if (strncasecmp(host + wl - pl, k->pattern, pl) == 0 &&
                   host[wl - pl - 1] == '.') {
            return k->app_id;
        }
        break;
    case MATCH_CONTAINS:
        if (ci_contains_n(host, wl, k->pattern))
            return k->app_id;
        break;
    default:
        break;
    }
    return 0;
}

uint16_t rules_match_subkey(const struct rule_set *rs, const char *host,
                            const char *url)
{
    (void)url;
    if (!rs || !host || !host[0])
        return 0;
    size_t hl = strlen(host);

    if (!rs->sk_buckets || hl <= 1) {
        /* 没有索引（内存不足）或主机名只有一个字节：逐条扫，结果一致 */
        for (uint32_t i = 0; i < rs->n_subkeys; i++) {
            uint16_t id = subkey_try(&rs->subkeys[i], host, hl);
            if (id)
                return id;
        }
        return 0;
    }

    uint64_t h = 0;
    uint32_t best = UINT32_MAX;
    uint16_t best_id = 0;
    /* 从右往左，一次折叠就得到每个后缀的哈希；长度必须短于 host 才可能有窗口 */
    for (size_t i = hl; i-- > 1;) {
        uint32_t dl = (uint32_t)(hl - i);

        h = sk_fold(h, host[i]);
        if (dl > 64 || !((rs->sk_len_mask >> dl) & 1))
            continue;
        uint32_t b = (uint32_t)h & (rs->sk_nbucket - 1);
        for (uint32_t n = rs->sk_buckets[b]; n;) {
            uint32_t idx = n - 1;
            const struct subkey *k = &rs->subkeys[idx];

            n = k->next_same == 0xFFFF ? 0 : (uint32_t)k->next_same + 1u;
            if (k->main_hash != h || idx >= best)
                continue;   /* 哈希不同，或已经不可能更靠前 */
            uint16_t id = subkey_try(k, host, hl);
            if (id) {
                best = idx;
                best_id = id;
                if (best == 0)
                    return best_id;
            }
        }
    }
    return best_id;
}

uint16_t rules_match_refer(const struct rule_set *rs, const char *referer)
{
    return match_text_rules(rs, RULE_REFER, referer);
}

uint16_t rules_match_cert(const struct rule_set *rs, const char *cn,
                          const char *san)
{
    uint16_t id = 0;
    if (cn && cn[0])
        id = match_text_rules(rs, RULE_CERT_CN, cn);
    if (!id && san && san[0])
        id = match_text_rules(rs, RULE_CERT_CN, san);
    return id;
}

uint16_t rules_match_ja3(const struct rule_set *rs, const char *ja3)
{
    return match_text_rules(rs, RULE_JA3, ja3);
}

/* 客户端 JA3 是否命中 ja3_sig 那张表（不论 app_id 是否为 0）。
 * ja3_sig 的 32 条全是 app_id=0，rules_match_ja3 只能告诉我们「没有具体
 * 应用」，区分不出「命中类别标记」和「完全没命中」——这个函数补的就是这个
 * 区分，供 m_ja3s 判断要不要用服务端指纹下结论。 */
int rules_ja3_known(const struct rule_set *rs, const char *ja3)
{
    if (!rs || !ja3 || !ja3[0])
        return 0;
    /* 同样走桶：ja3 规则 59 条，每建一条 TLS 流都要问一次，没道理为此扫全表 */
    uint32_t n = rs->idx[RULE_JA3] ? rs->n_idx[RULE_JA3] : 0;
    for (uint32_t k = 0; k < n; k++) {
        const struct rule *r = &rs->rules[rs->idx[RULE_JA3][k]];
        if (match_pattern(r->kind, ja3, r->pattern, 0))
            return 1;
    }
    return 0;
}

uint16_t rules_match_ja3s(const struct rule_set *rs, const char *ja3s)
{
    return match_text_rules(rs, RULE_JA3S, ja3s);
}

/* STUN 头自洽判据。 UDP 通用检查 在调 stun_ipmatch 之前比对
 * 「STUN 头 +0x02 的 16 位长度 + 0x14 == 载荷长度」（0x14 是头部本身）。不满足
 * 就根本不会查那张表，所以这里照做——否则 Azure 那几段 /13 会把普通 UDP
 * 流量整片认成 Teams。 */
static int looks_like_stun(const struct dpi_ctx *ctx)
{
    const uint8_t *p = ctx->payload;
    uint32_t len = ctx->payload_len;
    if (!p || len < 20)
        return 0;
    if (p[0] & 0xc0) /* STUN 消息类型高两位恒为 0 */
        return 0;
    uint16_t mlen = (uint16_t)((p[2] << 8) | p[3]);
    return (uint32_t)mlen + 20u == len;
}

uint32_t rules_ip_scope_mask(const struct dpi_ctx *ctx)
{
    uint32_t m = 1u << IP_SCOPE_ANY;
    if (!ctx)
        return m;
    int port443 = (ctx->dport == 443 || ctx->sport == 443);
    if (port443 && ctx->proto == 17)
        m |= 1u << IP_SCOPE_QUIC;
    if (port443)
        m |= 1u << IP_SCOPE_DOH;
    if (ctx->proto == 17 && looks_like_stun(ctx))
        m |= 1u << IP_SCOPE_STUN;
    return m;
}

uint16_t rules_match_ip4(const struct rule_set *rs, uint32_t ip_be)
{
    /* 不带端口的调用方（测试、离线比对、只知 IP 的回填）按通配端口处理 */
    return rules_match_ip4_port(rs, ip_be, 0, 0xffffffffu);
}

uint16_t rules_match_ip4_scope(const struct rule_set *rs, uint32_t ip_be,
                               uint32_t scope_mask)
{
    return rules_match_ip4_port(rs, ip_be, 0, scope_mask);
}

uint16_t rules_match_ip4_port(const struct rule_set *rs, uint32_t ip_be,
                              uint16_t dport, uint32_t scope_mask)
{
    /* 地址的主机序只算一次。原先这段在循环体里，757 条规则就重算 757 遍 */
    uint8_t a[4];
    memcpy(a, &ip_be, 4);
    const uint32_t net = (uint32_t)a[0] << 24 | (uint32_t)a[1] << 16 |
                         (uint32_t)a[2] << 8 | a[3];
    /* 分桶可用时只走同首字节的桶；prefix < 8 的规则装箱进 ip4_wild，两者都按
     * 下标升序，归并着走就是「按原表顺序逐条判断」。idx 为 NULL（没有 IPv4
     * 规则，或建表时内存不足退回了线性路径）时走下面的老路。 */
    uint32_t bk = 0, bend = 0, wk = 0, wend = 0;
    int bucketed = rs->ip4_idx != NULL;
    if (bucketed) {
        bk = rs->ip4_off[a[0]];
        bend = rs->ip4_off[(uint32_t)a[0] + 1];
        wend = rs->n_ip4_wild;
    }
    uint32_t n = bucketed ? 0 : (rs->idx[RULE_IPV4] ? rs->n_idx[RULE_IPV4] : 0);
    for (uint32_t k = 0; bucketed ? (bk < bend || wk < wend) : (k < n); k++) {
        uint32_t i;
        if (!bucketed) {
            i = rs->idx[RULE_IPV4][k];
        } else if (wk >= wend ||
                   (bk < bend && rs->ip4_idx[bk] < rs->ip4_wild[wk])) {
            i = rs->ip4_idx[bk++];
        } else {
            i = rs->ip4_wild[wk++];
        }
        const struct rule *r = &rs->rules[i];
        if (!(scope_mask & (1u << r->ip_scope)))
            continue;
        uint32_t mask = r->prefix == 0 ? 0 : 0xffffffffu << (32 - r->prefix);
        uint32_t pat = (uint32_t)r->ipv4[0] << 24 | (uint32_t)r->ipv4[1] << 16 |
                       (uint32_t)r->ipv4[2] << 8 | r->ipv4[3];
        if ((net & mask) != (pat & mask))
            continue;
        /* 端口限定规则要求调用方知道端口。dport 为 0 的调用方（只拿到 IP 的
         * DNS 回填、离线比对）不能命中它们——猜一个端口等于把同一个服务器上
         * 不相关的服务判成该应用。四张硬编码小表的 port_lo/hi 都是 0，不受影响。 */
        if (r->port_lo || r->port_hi) {
            if (!dport || dport < r->port_lo || dport > r->port_hi)
                continue;
        }
        return r->app_id;
    }
    return 0;
}

/* 目的 IPv6 归属规则。只来自用户自定义包（引擎库里一条都没有），条数在
 * 个位到百位之间，直接按类型桶线性扫；不做首字节分桶——IPv6 的前缀分布没有
 * IPv4 那种「/24 扎堆」的结构，分桶省不下多少，反而多一份索引要维护。 */
uint16_t rules_match_ip6_port(const struct rule_set *rs, const uint8_t *ip6,
                              uint16_t dport, uint32_t scope_mask)
{
    if (!rs || !ip6)
        return 0;
    uint32_t n = rs->idx[RULE_IPV6] ? rs->n_idx[RULE_IPV6] : 0;
    for (uint32_t k = 0; k < n; k++) {
        const struct rule *r = &rs->rules[rs->idx[RULE_IPV6][k]];
        if (!(scope_mask & (1u << r->ip_scope)))
            continue;
        unsigned bits = r->prefix;
        unsigned full = bits / 8;
        if (full && memcmp(ip6, r->ipv6, full) != 0)
            continue;
        if (bits % 8) {
            uint8_t m = (uint8_t)(0xff << (8 - bits % 8));
            if ((ip6[full] & m) != (r->ipv6[full] & m))
                continue;
        }
        if (r->port_lo || r->port_hi) {
            if (!dport || dport < r->port_lo || dport > r->port_hi)
                continue;
        }
        return r->app_id;
    }
    return 0;
}

uint16_t rules_match_payload(const struct rule_set *rs, uint8_t proto,
                             const uint8_t *p, size_t len)
{
    if (!rs || !p || len == 0)
        return 0;
    /* 前缀规则先判：只比偏移 0。 规则模块 用
     * payload[0..3] == "DBHK" 判海康AGV，语义是首四字节相等，退化成
     * contains 会把中间出现该串的无关流量一起算进去。 */
    for (uint32_t k = 0; k < rs->n_pl_pfx; k++) {
        const struct rule *r = &rs->rules[rs->pl_pfx_idx[k]];
        if (r->proto && r->proto != proto)
            continue;
        if (len < r->payload_len)
            continue;
        if (memcmp(p, r->payload, r->payload_len) == 0)
            return r->app_id;
    }
    /* 定偏移规则第二判：起点由规则给，同时可要求载荷总长。游戏
     * 钩子普遍是"载荷前几字节是长度/序号 + 中间一段恒定字面量 + 总长门限"，
     * 三个条件里少了长度这一条，命中面会大到把同厂其它业务一起吃掉。 */
    for (uint32_t k = 0; k < rs->n_pl_off; k++) {
        const struct rule *r = &rs->rules[rs->pl_off_idx[k]];
        if (r->proto && r->proto != proto)
            continue;
        if (r->frame_len && len != r->frame_len)
            continue;
        if ((size_t)r->payload_off + r->payload_len > len)
            continue;
        if (memcmp(p + r->payload_off, r->payload, r->payload_len) == 0)
            return r->app_id;
    }
    if (!rs->cindex_payload) {
        /* 没有自动机时退回线性扫描 */
        for (uint32_t i = 0; i < rs->n_rules; i++) {
            const struct rule *r = &rs->rules[i];
            if (r->type != RULE_PAYLOAD || r->kind == MATCH_PREFIX ||
                r->kind == MATCH_OFFSET)
                continue;
            if (r->proto && r->proto != proto)
                continue;
            if (r->payload_len == 0 || len < r->payload_len)
                continue;
            for (size_t off = 0; off + r->payload_len <= len; off++)
                if (memcmp(p + off, r->payload, r->payload_len) == 0)
                    return r->app_id;
        }
        return 0;
    }
    return ac_match(rs, rs->cindex_payload, p, len, proto, NULL, NULL, 1);
}

void rules_get_stats(const struct rule_set *rs, struct rules_stats *out)
{
    memset(out, 0, sizeof(*out));
    out->n_rules = rs->n_rules;
    out->n_apps = rs->db.n_apps;
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        if (rs->rules[i].type < 8)
            out->by_type[rs->rules[i].type]++;
        const char *t = rs->rules[i].pattern;
        if (t[0] == '^' || t[0] == '#' || t[0] == '$')
            out->n_marker_left++;
    }
}

/* ---- appdpi-rulepack v1 加载 ---------------------------------------
 * 分段 TSV，见 docs/rulepack.md。
 * 只加载 [apps] 与 [rules] 中 status=active 的行；未知段/未知尾部列一律忽略，
 * 以保证 schema 向后兼容。
 */
static struct app *app_register_explicit(struct app_db *db, uint32_t id,
                                         const char *name, const char *name_zh,
                                         const char *category,
                                         uint32_t cat_id)
{
    for (uint16_t i = 0; i < db->n_apps; i++)
        if (db->apps[i].id == id)
            return &db->apps[i];
    if (db->n_apps >= APPDFI_MAX_APPS)
        return NULL;
    struct app *a = &db->apps[db->n_apps++];
    memset(a, 0, sizeof(*a));
    a->id = id;
    a->cat_id = cat_id;
    snprintf(a->name, sizeof(a->name), "%s", name ? name : "");
    snprintf(a->name_zh, sizeof(a->name_zh), "%s", name_zh ? name_zh : "");
    /* rulepack 的 group_name_zh 才是可读分类；cat_id 是旧分类序号（如 11），
     * 不能当名称直接塞进日志。没有 group_name_zh 的旧包保留数字，日志侧
     * 会识别成数字并省略 app_category，只发 app_cat_id。 */
    if (category && category[0] && app_category_is_name(category))
        snprintf(a->category, sizeof(a->category), "%s", category);
    else
        snprintf(a->category, sizeof(a->category), "%u", cat_id);
    return a;
}

static enum rule_type parse_rule_type(const char *s, int *ok)
{
    *ok = 1;
    if (!strcmp(s, "domain")) return RULE_DOMAIN;
    if (!strcmp(s, "url"))    return RULE_URL;
    if (!strcmp(s, "ua"))     return RULE_UA;
    if (!strcmp(s, "refer"))  return RULE_REFER;
    if (!strcmp(s, "cn"))     return RULE_CERT_CN;
    /* [rules] 里 runtimekey_data 的 host 键（域名字符串），与 domain 同匹配路径 */
    if (!strcmp(s, "host"))   return RULE_DOMAIN;
    /* ipkey_data：代理/机场对端 IPv4 段，pattern 列是点分十进制 */
    if (!strcmp(s, "ip"))     return RULE_IPV4;
    /* 对端 IPv6 段：pattern 是 CIDR6（可带 :port），与用户包 ip6 同一套匹配 */
    if (!strcmp(s, "ip6") || !strcmp(s, "ipv6")) return RULE_IPV6;
    /* 代码内字面量：pattern 是十六进制，按载荷任意位置 contains 匹配 */
    if (!strcmp(s, "payload")) return RULE_PAYLOAD;
    *ok = 0;
    return RULE_DOMAIN;
}

/* "offset<N>" / "offset<N>@<LEN>"：定偏移比较，可选要求载荷总长等于 LEN。
 *
 * 写成这个形状而不是往规则包尾部加列，是因为列一加所有 3586 行都要补制表符，
 * 而这个约束只有个位数的规则用得上。放在已有的 match 列里，旧解析器遇到不认识
 * 的值会置 ok=0 并把规则标成 unmapped，天然向后兼容。 */
static enum match_kind parse_match_kind(const char *s, int *ok, uint8_t *off,
                                        uint16_t *flen)
{
    *ok = 1;
    *off = 0;
    *flen = 0;
    if (!strncmp(s, "offset", 6)) {
        char *end = NULL;
        unsigned long v = strtoul(s + 6, &end, 10);
        if (end == s + 6 || v > 63) {
            *ok = 0;
            return MATCH_CONTAINS;
        }
        *off = (uint8_t)v;
        if (*end == '@') {
            char *e2 = NULL;
            unsigned long l = strtoul(end + 1, &e2, 10);
            if (e2 == end + 1 || l > 65535) {
                *ok = 0;
                return MATCH_CONTAINS;
            }
            *flen = (uint16_t)l;
        } else if (*end != '\0') {
            *ok = 0;
            return MATCH_CONTAINS;
        }
        return MATCH_OFFSET;
    }
    if (!strcmp(s, "suffix"))   return MATCH_SUFFIX;
    if (!strcmp(s, "contains")) return MATCH_CONTAINS;
    if (!strcmp(s, "prefix"))   return MATCH_PREFIX;
    if (!strcmp(s, "exact"))    return MATCH_EXACT;
    *ok = 0;
    return MATCH_CONTAINS;
}

/* 按 TAB 切分，最多 max 个字段；返回实际字段数 */
static int split_tabs(char *line, char **f, int max)
{
    int n = 0;
    char *p = line;
    while (n < max) {
        f[n++] = p;
        char *t = strchr(p, '\t');
        if (!t)
            break;
        *t = '\0';
        p = t + 1;
    }
    return n;
}

/* 规则优先级：匹配顺序是"越具体越优先"。
 *
 * 此前所有规则都拿 1000，而文本规则匹配遇到同优先级时后表项覆盖前表项，于是
 * 宽泛的 host contains 压过精确的 domain suffix：
 *   www.miguvideo.cn   -> cutv      （域名含 "video"）
 *   www.lexoncloud.net -> 腾讯会议  （域名含 "cloud"）
 *   test.ustc.edu.cn   -> QQ课堂    （域名含 "edu"）
 * 按匹配方式的特异性分层后，精确规则不再被关键字规则吃掉；同层内 pattern 越长
 * 越优先，因为长后缀天然更具体。数字越小越优先。
 *
 * ja3 的 priority 存的是表号（取最小者），语义不同，保持原样。 */
static int uses_match_priority(enum rule_type t)
{
    return t == RULE_DOMAIN || t == RULE_UA || t == RULE_URL ||
           t == RULE_REFER || t == RULE_CERT_CN || t == RULE_PAYLOAD;
}

/* 表内多条规则同时命中时怎么选。
 *
 * 声明清楚：这一层是**我们的实现选择**，不是 行为。实现上看到的
 * 表内顺序来自 匹配模块(内部位置) 结尾的 qsort，比较函数 LAB_001674e8
 * 以记录 +0x16 的桶号为主键、+0x10 为次键——本质是按哈希分桶排列，同一桶内
 * 的先后是哈希副产品，没有"更具体者优先"的设计含义（匹配逻辑 与
 * 域名后缀匹配 都是桶内顺序遍历、首个命中即返回）。
 *
 * 复现那套顺序需要复现它的哈希函数，成本高且不产生语义价值：我们要的是
 * 确定且可解释的结果，而不是一个由哈希碰巧决定的顺序。所以这里用显式的
 * 特异性排序，并把这一点写进文档，避免被误当成实现说明。 */
static void rules_assign_priority(struct rule_set *rs)
{
    for (uint32_t i = 0; i < rs->n_rules; i++) {
        struct rule *r = &rs->rules[i];
        if (!uses_match_priority(r->type))
            continue;
        /* 特异性以长度为主：pattern 越长越具体。类型只在等长时分先后。
         * 若按类型分层，domain/prefix "v.qq.com" 会输给 domain/suffix
         * ".qq.com"——前者明明更精确。 */
        uint16_t rank;
        switch (r->kind) {
        case MATCH_EXACT:    rank = 0; break;
        case MATCH_SUFFIX:   rank = 1; break;
        case MATCH_PREFIX:   rank = 2; break;
        case MATCH_CONTAINS: rank = 3; break;
        default:             rank = 4; break;
        }
        size_t n = r->type == RULE_PAYLOAD ? r->payload_len
                                           : strlen(r->pattern);
        if (n > 200)
            n = 200;
        r->priority = (uint16_t)((200 - n) * 10 + rank);
    }
}

/* 构建期消费、引擎运行时不读的段。规则包里这些段是给人看的元数据与调试
 * 用的（应用树、检测器、模块表等），跳过它们不是错误。 */
static int rules_is_meta_segment(const char *hdr)
{
    static const char *const meta[] = {
        "[meta]", "[categories]", "[detectors]", "[matchers]",
        "[segments]", "[modules]", "[protocols]",
    };

    for (size_t i = 0; i < sizeof(meta) / sizeof(meta[0]); i++)
        if (!strcmp(hdr, meta[i]))
            return 1;
    return 0;
}

void rules_finalize(struct rule_set *rs)
{
    if (!rs)
        return;
    rules_assign_priority(rs);
    /* 分桶必须在所有规则（含 ja3/ja3s/rfcports 那几段补进来的、以及后合并
     * 的用户包）都加完之后建，否则会漏掉后面追加的类型 */
    build_type_index(rs);
    build_hook_index(rs);
    build_prefix_index(rs);
    /* 先释放上一份派生索引再重建：didx_build / ac_build_type 只赋值不释放，
     * 同一个实例上建第二遍（外部规则包 + 用户包）就会漏一份 */
    indexes_free(rs);
    /* 缓存挂在 rs 上，若这里是在同一个 rs 上重新载入（SIGHUP 复用实例），
     * 旧结果必须清掉，否则新规则库配上旧判定 */
    memset(rs->dmcache, 0, sizeof(rs->dmcache));
    if (didx_build(rs, RTBL_DNS) != 0)
        LOGW("域名索引构建失败，退回线性扫描");
    if (didx_build(rs, RTBL_HOSTKEY) != 0)
        LOGW("hostkey 索引构建失败，退回线性扫描");
    /* ac_build_all 里的 ip4_build_index 读的是上一步建好的类型分桶，
     * 顺序不能反 */
    if (ac_build_all(rs) != 0)
        LOGW("文本自动机构建失败，退回线性扫描");
    /* 子键索引：用户包合并之后建，与上面几份索引同理 */
    sk_index_build(rs);
}

/* v3 [hookers] 块解析辅助函数（定义在文件后部） */
static void hook_block_flush(struct rule_set *rs, struct hooker *h, uint32_t *n_rules);
static int hook_block_parse_field(struct rule_set *rs, struct hooker **hp, char *p,
                          int lineno, uint32_t *n_rules);

/* v3 [identity] 块解析辅助函数（定义在文件后部） */
static void id_block_flush(struct rule_set *rs, struct idrule *id, int *open);
static int id_block_parse_field(struct rule_set *rs, struct idrule *id, int *open,
                                char *p, int lineno);

/* [apps] 的 ipcache 列取值：逗号分隔的 node / dns / -（或空）。
 * node -> APP_F_IPCACHE（识别出的应用可写关联表），
 * dns  -> APP_F_DNSCACHE（DNS 应答地址可学习）。未知记号忽略。 */
static uint8_t parse_app_cache_flags(const char *s)
{
    uint8_t flags = 0;
    if (!s || !s[0] || !strcmp(s, "-"))
        return 0;
    const char *q = s;
    for (;;) {
        const char *e = strchr(q, ',');
        size_t n = e ? (size_t)(e - q) : strlen(q);
        while (n && (*q == ' ' || *q == '\t')) {
            q++;
            n--;
        }
        while (n && (q[n - 1] == ' ' || q[n - 1] == '\t'))
            n--;
        if (n == 4 && !strncmp(q, "node", 4))
            flags |= APP_F_IPCACHE;
        else if (n == 3 && !strncmp(q, "dns", 3))
            flags |= APP_F_DNSCACHE;
        if (!e)
            break;
        q = e + 1;
    }
    return flags;
}

uint8_t rules_app_cache_flags(const struct rule_set *rs, uint16_t app_id)
{
    if (!rs)
        return 0;
    return rs->app_cache[app_id];
}

int rules_load_rulepack(struct rule_set *rs, const char *path)
{
    return rules_load_rulepack_opts(rs, path, 0);
}

int rules_load_rulepack_opts(struct rule_set *rs, const char *path, unsigned flags)
{
    int medium_hookers = (flags & RULES_LOAD_MEDIUM_HOOKERS) != 0;
    /* 被开关忽略的 [hookers_medium] 段：其 [rule …] 块头一行行跳过，
     * 不按未知段告警，也不分配空 hooker。 */
    int skip_medium = 0;
    FILE *fp = fopen(path, "r");
    if (!fp) {
        LOGE("无法打开规则包 %s", path);
        return -1;
    }
    char line[8192];
    int seg = 0;          /* 1=[apps] 2=[rules] 3=[ja3] 4=[rfcports] 5=[hookers] 6=[subkeys] */
    int need_header = 0;
    /* [apps] 列名行里 ipcache 的列号；-1 表示没有该列（旧包兼容） */
    int app_ipcache_col = -1;
    uint32_t n_app = 0, n_rule = 0, n_skip = 0;
    uint32_t n_ja3 = 0, n_rfc = 0, n_hook = 0, n_sub = 0, n_pw = 0;
    uint32_t n_ext = 0, n_proto = 0, n_idrule = 0;
    uint32_t n_magic = 0, n_medium = 0;
    /* 当前块段的行计数落点：[hookers]/[magic]/[hookers_medium] 各记各的，
     * 日志与开关才能说清哪段进来了多少条。 */
    uint32_t *block_count = &n_hook;
    int n_unknown = 0;
    /* 未加载段的名字。分两类：构建期消费的元数据段（[meta] [categories] …）
     * 与真正不认识的段。日志里只说"未知段 7"会让人以为规则包坏了，其实
     * 那 7 个都是生成器写的元数据，引擎按设计不读。 */
    char unk_names[16][24];
    int n_unk_names = 0;
    int n_unk_real = 0;
    /* v3 单文件：TSV 段沿用 v1 语义，[hookers] 段走块解析。 */
    int v3_mode = 0;
    struct hooker *v3_h = NULL;
    /* [identity] 当前未收尾的块；同一加载器，块标记是 [id] */
    struct idrule v3_id;
    int v3_id_open = 0;
    memset(&v3_id, 0, sizeof(v3_id));
    int v3_meta_sha = 0;      /* [meta] 里见过 inputs_sha256 */

    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        while (len && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        if (len == 0)
            continue;
        if (line[0] == '#') {
            if (!strncmp(line, "#!appdpi-rulepack v3", 21))
                v3_mode = 1;
            continue;
        }
        if (line[0] == '[') {
            /* [rule XXXX] 是 v3 块起始行；[rules] 是段头——前 5 字符相同，
             * 必须用第 6 字符区分 */
            if (v3_mode && !strncmp(line, "[rule", 5) &&
                line[5] != 's' && line[5] != ']') {
                if (skip_medium)
                    continue;   /* 未开启时整段忽略，块头静默跳过 */
                if (seg == 5 || seg == 12 || seg == 13) {
                    hook_block_flush(rs, v3_h, block_count);
                    v3_h = hooker_alloc(rs);
                    if (!v3_h)
                        break;
                    need_header = 0;   /* 块行不是列名行 */
                    continue;
                }
            }
            if (v3_mode && v3_h) {
                hook_block_flush(rs, v3_h, block_count);
                v3_h = NULL;
            }
            if (v3_mode)
                id_block_flush(rs, &v3_id, &v3_id_open);
            skip_medium = 0;
            if (v3_mode && !strcmp(line, "[id]")) {
                /* [identity] 段内的块起始行；上一个块已在上面收尾 */
                memset(&v3_id, 0, sizeof(v3_id));
                v3_id_open = 1;
                /* 与 [rule] 行同一口径：块行不是列名行。缺这行的话，
                 * [identity] 进段时留下的 need_header 会把每个段（换段
                 * 后的第一个块）的首个字段行——几乎总是 `kind ...`——
                 * 当成列名行吃掉，那个块的身份类型就落回 param 名。 */
                need_header = 0;
                continue;
            }
            if (!strcmp(line, "[meta]")) {
                /* [meta] 是 key<TAB>value，没有列名行 */
                seg = 8;
                need_header = 0;
                continue;
            }
            if (!strcmp(line, "[apps]"))
                seg = 1;
            else if (!strcmp(line, "[rules]"))
                seg = 2;
            else if (!strcmp(line, "[ja3]"))
                seg = 3;
            else if (!strcmp(line, "[rfcports]"))
                seg = 4;
            else if (!strcmp(line, "[hookers]")) {
                seg = 5;
                if (v3_mode) {
                    need_header = 0;   /* v3 块段没有 TSV 列名行 */
                    block_count = &n_hook;
                }
            }
            else if (!strcmp(line, "[hookers_medium]")) {
                /* 中置信 hooker：块格式与 [hookers] 完全同构，但默认整段
                 * 忽略（老行为不变），--medium-hookers 才解析。关闭时按
                 * 段跳过且不计未知段——这是新引擎认识的段，只是不用。 */
                if (medium_hookers) {
                    seg = 13;
                    need_header = 0;
                    block_count = &n_medium;
                } else {
                    seg = 0;
                    skip_medium = 1;
                    block_count = &n_hook;
                    LOGD("规则包 %s: 忽略 [hookers_medium] 段"
                         "（未开启 --medium-hookers）", path);
                }
            }
            else if (!strcmp(line, "[subkeys]"))
                seg = 6;
            else if (!strcmp(line, "[port_watchers]"))
                seg = 7;
            else if (!strcmp(line, "[exts]")) {
                /* [exts]: ext_id ext app_id app_name app_name_zh ext_len handler record_addr */
                seg = 9;
            }
            else if (!strcmp(line, "[protocols]")) {
                /* [protocols]: proto app_id signature port layer source
                 * 端口 + 载荷的启发式判据，比 [rules] 弱，排在匹配链最后 */
                seg = 10;
            }
            else if (!strcmp(line, "[identity]")) {
                /* [identity]: v3 块段（[id]），虚拟身份提取判据。
                 * 只做提取，不参与应用归属——语义见 struct idrule。 */
                seg = 11;
                need_header = 0;
            }
            else if (!strcmp(line, "[magic]")) {
                /* [magic]: 无分派触发器的内容魔数判据（提取器的第二产出）。
                 * 块格式与 [hookers] 完全同构，走同一个 hook_block_parse_field；
                 * 块内没有 trigger 行 → n_first=0 → finalize 时自动落 hook_any
                 * 链，排在首字节分桶之后匹配——语义正是"无分派通道"：
                 * 有更具体证据时它们不参与，兜住分派表漏掉的内容魔数。 */
                seg = 12;
                need_header = 0;
                block_count = &n_magic;
            }

            else {
                /* 未知段一律跳过：schema 只增不改，不能因段不认识就整体失败 */
                seg = 0;
                n_unknown++;
                LOGD("规则包 %s: 跳过未知段 %s", path, line);
                if (n_unk_names < (int)(sizeof(unk_names) / sizeof(unk_names[0]))) {
                    /* 段头行理论上能很长，截到缓冲能放下的宽度即可 */
                    snprintf(unk_names[n_unk_names++], sizeof(unk_names[0]), "%.23s",
                             line + 1);
                    /* 去尾部 ]，让日志里读起来是段名而不是语法 */
                    if (n_unk_names > 0) {
                        char *b = strchr(unk_names[n_unk_names - 1], ']');
                        if (b)
                            *b = '\0';
                    }
                }
                if (!rules_is_meta_segment(line))
                    n_unk_real++;
            }
            need_header = 1;
            continue;
        }
        if (seg == 8) {
            char *tab = strchr(line, '\t');
            if (tab && (size_t)(tab - line) == strlen("source_version") &&
                !strncmp(line, "source_version", (size_t)(tab - line))) {
                snprintf(rs->source_version, sizeof(rs->source_version), "%s",
                         tab + 1);
            }
            if (v3_mode && tab &&
                (size_t)(tab - line) == strlen("inputs_sha256") &&
                !strncmp(line, "inputs_sha256", (size_t)(tab - line))) {
                v3_meta_sha = 1;
                if (!strstr(tab + 1, "hookers"))
                    LOGW("v3 [meta] inputs_sha256 缺 hookers 项，"
                         "来源可追溯性不完整");
            }
            continue;
        }
        if (seg == 0)
            continue;
        if (need_header) {
            need_header = 0;
            if (seg == 1) {
                /* [apps] 的列名行不能直接跳过：可选列 ipcache 的位置只
                 * 在这里能拿到。没有该列的旧包解析完仍按原样处理数据行。 */
                char *hf[64];
                int nhf = split_tabs(line, hf, 64);
                for (int ci = 0; ci < nhf; ci++) {
                    if (!strcmp(hf[ci], "ipcache")) {
                        rs->has_ipcache_col = 1;
                        app_ipcache_col = ci;
                        break;
                    }
                }
            }
            continue;
        }

        /* 列数上限要跟着 schema 走：[hookers] 已到 18 列（尾部是 len_eq /
         * len_gt / len_lt）。留在 16 会让新增的两列永远读不到，而且不报错——
         * 表现是「规则包写了长度下界，引擎却按无下界匹配」。 */
        /* 列数上限跟着 schema 走：基础 18 列 + 追加的 cond3..cond8（每条件 3 列）。
         * 追加列放在行尾而不是插在 cond2 后面，是为了让老规则包（只有 18 列）
         * 仍然照原样解析。 */
        char *f[40];
        int nf = split_tabs(line, f, 40);

        /* [hookers]: 代码判据。列见 docs/rulepack.md：
         * id trigger trigger_value cond_count confidence cond1_off cond1_w
         * cond1_v cond2_off cond2_w cond2_v app_id app_name source setpoint */
        if ((seg == 5 || seg == 12 || seg == 13) && v3_mode) {
            /* v3：[hookers] / [magic] / [hookers_medium] 段共用块解析
             * （同一套块格式；seg 13 只在开关开启时才会进入） */
            char *q = line;
            while (*q == ' ' || *q == '\t')
                q++;
            hook_block_parse_field(rs, &v3_h, q, *block_count + 1, block_count);
            continue;
        }
        if (seg == 5) {
            if (nf < 12 || strcmp(f[1], "first_byte") != 0)
                continue;               /* 其他 trigger 形态暂不支持 */
            uint32_t aid = (uint32_t)strtoul(f[11], NULL, 10);
            if (aid == 0 || aid > 65535)
                continue;
            struct hooker *h = hooker_alloc(rs);
            if (!h)
                break;
            /* trigger_value 可逗号分隔多个首字节 */
            char tv[64];
            snprintf(tv, sizeof(tv), "%s", f[2]);
            for (char *q = tv; *q;) {
                char *e = q;
                while (*e && *e != ',')
                    e++;
                long v = strtol(q, NULL, 0);
                if (v >= 0 && v <= 255 && h->n_first < 8)
                    h->first[h->n_first++] = (uint8_t)v;
                if (!*e)
                    break;
                q = e + 1;
            }
            int nc = atoi(f[3]);
            if (nc < 1)
                nc = 1;
            if (nc > APPDFI_MAX_HOOK_CONDS)
                nc = APPDFI_MAX_HOOK_CONDS;
            h->cond[0].offset = (uint16_t)atoi(f[5]);
            h->cond[0].width = (uint8_t)atoi(f[6]);
            h->cond[0].value = (uint32_t)strtoul(f[7], NULL, 0);
            if (nc > 1) {
                h->cond[1].offset = (uint16_t)atoi(f[8]);
                h->cond[1].width = (uint8_t)atoi(f[9]);
                h->cond[1].value = (uint32_t)strtoul(f[10], NULL, 0);
            }
            int bad = h->n_first == 0;
            /* 第 19 列起：追加的条件 cond3..condN，每个 3 列（偏移/宽度/值）。
             * 生成器只在 cond_count > 2 时才写这一段，老行没有也不影响。 */
            for (int c = 2; c < nc; c++) {
                int base = 18 + 3 * (c - 2);
                if (nf <= base + 2)
                    break;
                h->cond[c].offset = (uint16_t)atoi(f[base]);
                h->cond[c].width = (uint8_t)atoi(f[base + 1]);
                h->cond[c].value = (uint32_t)strtoul(f[base + 2], NULL, 0);
                if (h->cond[c].width != 1 && h->cond[c].width != 2 &&
                    h->cond[c].width != 4)
                    bad = 1;
            }
            for (int k = 0; k < nc; k++)
                if (h->cond[k].width != 1 && h->cond[k].width != 2 &&
                    h->cond[k].width != 4)
                    bad = 1;
            /* 可变偏移判据段：紧跟在条件段之后，三列 scan_hex / cmp_delta /
             * cmp_hex。scan_len=0 或整段缺失表示这条不用扫描形态。 */
            {
                int sb = 18 + 3 * (nc > 2 ? nc - 2 : 0);
                if (nf > sb && f[sb][0]) {
                    uint8_t sl = 0;
                    if (parse_hex_bytes(f[sb], h->scan, &sl,
                                        (uint8_t)sizeof(h->scan)) == 0)
                        h->scan_len = sl;
                    if (nf > sb + 1 && f[sb + 1][0])
                        h->cmp_delta = (int16_t)strtol(f[sb + 1], NULL, 0);
                    if (nf > sb + 2 && f[sb + 2][0]) {
                        uint8_t cl = 0;
                        if (parse_hex_bytes(f[sb + 2], h->cmp, &cl,
                                            (uint8_t)sizeof(h->cmp)) == 0)
                            h->cmp_len = cl;
                    }
                    if (h->scan_len && h->cmp_len == 0)
                        bad = 1;      /* 只扫不比没有意义，按坏行丢弃 */
                }
            }
            if (bad) {
                rs->n_hookers--;        /* 回退这条 */
                continue;
            }
            /* 第 16 列：载荷长度必须相等。0 或缺失表示不限。
             * 只认长度相等，不写比较方向——校验见到的都是 cmp+beq。 */
            if (nf >= 16) {
                long le = strtol(f[15], NULL, 10);
                if (le > 0 && le <= 65535)
                    h->len_eq = (uint16_t)le;
            }
            /* 第 17/18 列：长度的严格不等式。编译出来的长度守卫多数不是相等
             * 比较——规则模块(内部位置) 是 cmp len,#0x10 + b.ls，只收相等
             * 会把整条判据丢掉。生成器把 >= 折算成 >(n-1)、<= 折算成 <(n+1)，
             * 所以这里只留两种严格关系。 */
            if (nf >= 17) {
                long lg = strtol(f[16], NULL, 10);
                if (lg > 0 && lg <= 65535)
                    h->len_gt = (uint16_t)lg;
            }
            if (nf >= 18) {
                long ll = strtol(f[17], NULL, 10);
                if (ll > 0 && ll <= 65535)
                    h->len_lt = (uint16_t)ll;
            }
            h->cond_count = (uint8_t)nc;
            h->app_id = (uint16_t)aid;
            n_hook++;
            continue;
        }
        /* [subkeys]: subkey_id main_domain main_app pattern app_id match segment
         * 二级键：主域名在 host 尾部命中后，子键在"主域名左边那段窗口"里比。
         * snikey 记录本身 1834/1894 条带 app_id，主域名归属记 f[2]（元数据，不参与
         * 匹配）；子键自己的归属在 f[4]。窗口语义见 open-questions.md Q35。 */
        if (seg == 6) {
            if (nf < 6)
                continue;
            uint32_t aid = (uint32_t)strtoul(f[4], NULL, 10);
            if (aid == 0 || aid > 65535 || !f[1][0] || !f[3][0])
                continue;
            int ok = 0;
            enum match_kind kind = parse_kind(f[5], &ok);
            if (!ok)
                continue;
            struct subkey *k = subkey_alloc(rs);
            if (!k)
                break;
            snprintf(k->main_domain, sizeof(k->main_domain), "%s", f[1]);
            /* 装载时算一次长度，匹配循环里不再 strlen（子键 502 行） */
            k->main_len = (uint16_t)strlen(k->main_domain);
            snprintf(k->pattern, sizeof(k->pattern), "%s", f[3]);
            k->kind = kind;
            k->app_id = (uint16_t)aid;
            n_sub++;
            continue;
        }

        /* [ja3]: ja3_id table fingerprint app_id ... status ... */
        if (seg == 3) {
            if (nf < 4)
                continue;
            uint32_t aid = (uint32_t)strtoul(f[3], NULL, 10);
            /* app_id=0 也要收：ja3_sig 那 32 条就是「识别为代理/VPN 类但
             * 未知具体应用」，它的用途不是给出应用号，而是标记「这条流的
             * 客户端指纹属于已知代理客户端」。服务端指纹（ja3sN）只有在这
             * 个标记成立时才能定应用，判据见 m_ja3s。 */
            if (aid > 65535)
                continue;
            struct rule *r = rule_alloc(rs);
            if (!r)
                break;
            /* ja3_sig 是客户端指纹，ja3s1..14 是服务端指纹，两者不能混
             * 在一个池里：客户端的 JA3 和服务端的 JA3S 算法不同，混查会
             * 让服务端指纹误命中客户端规则。 */
            r->type = strncmp(f[1], "ja3s", 4) ? RULE_JA3 : RULE_JA3S;
            r->kind = MATCH_EXACT;
            snprintf(r->pattern, sizeof(r->pattern), "%s", f[2]);
            r->app_id = (uint16_t)aid;
            /* 同一指纹常出现在多张 ja3sN 表里（不同 TLS 维度），
             * 表号小者优先，与  ja3s1..14 顺序一致。
             * 如 475c9302... 同时属于 ja3s3/s4/s5/s9/s11/s12，取 s3。*/
            {
                /* 注意 "ja3s4" 里的 3 也是数字，不能从头扫数字：
                 * 必须跳过 "ja3s" 前缀再取编号。*/
                uint32_t tn = 0;
                if (!strncmp(f[1], "ja3s", 4))
                    tn = (uint32_t)strtoul(f[1] + 4, NULL, 10);
                r->priority = (uint16_t)tn;
            }
            rs->n_rules++;
            n_ja3++;
            continue;
        }

        /* [rfcports]: rfc_id port app_id app_name app_name_zh flags raw_hex
         *
         * flags 的 bit0=TCP、bit1=UDP 可由数据自证：67/68 端口的 DHCP 标的是
         * 2，而 DHCP 只有 UDP；13 端口的 daytime 标的是 3，两者都支持。
         * bit2 只有 1 条置位（P019 8090/360update），没有足够样本推出语义，
         * 这里也不用它——只按 bit0/bit1 决定协议。 */
        if (seg == 4) {
            if (nf < 3)
                continue;
            uint32_t port = (uint32_t)strtoul(f[1], NULL, 10);
            uint32_t aid = (uint32_t)strtoul(f[2], NULL, 10);
            uint32_t flags = nf > 5 ? (uint32_t)strtoul(f[5], NULL, 10) : 3u;
            if (port == 0 || port > 65535 || aid == 0 || aid > 65535)
                continue;
            for (int p = 0; p < 2; p++) {
                if (!(flags & (p == 0 ? 1u : 2u)))
                    continue;
                struct rule *r = rule_alloc(rs);
                if (!r)
                    break;
                r->type = RULE_PORT;
                r->proto = p == 0 ? 6 : 17;
                r->port_lo = r->port_hi = (uint16_t)port;
                r->app_id = (uint16_t)aid;
                uint16_t *tbl = p == 0 ? rs->port_tcp : rs->port_udp;
                if (tbl && tbl[port] == 0)
                    tbl[port] = (uint16_t)aid;
                rs->n_rules++;
                n_rfc++;
            }
            continue;
        }

        /* [port_watchers]: proto port name source
         * 端口监听器。与 rfcports 的区别是它来自运行时的 ipe_port_add_tcpwatcher
         * 注册，而不是 RFC 规定的默认端口，所以单独一段、同样走端口兜底层。 */
        if (seg == 7) {
            if (nf < 3)
                continue;
            long port = strtol(f[1], NULL, 10);
            if (port <= 0 || port > 65535)
                continue;               /* 负数端口是内部占位，不对应真实流量 */
            uint8_t proto = 0;
            if (!strcmp(f[0], "tcp"))
                proto = 6;
            else if (!strcmp(f[0], "udp"))
                proto = 17;
            else
                continue;
            uint32_t aid = app_find_by_name(&rs->db, f[2]);
            if (!aid || aid > 65535)
                continue;
            struct rule *r = rule_alloc(rs);
            if (!r)
                break;
            r->type = RULE_PORT;
            r->proto = proto;
            r->port_lo = r->port_hi = (uint16_t)port;
            r->app_id = (uint16_t)aid;
            uint16_t *tbl = proto == 6 ? rs->port_tcp : rs->port_udp;
            if (tbl && tbl[port] == 0)
                tbl[port] = (uint16_t)aid;
            rs->n_rules++;
            n_pw++;
            continue;
        }

        /* [exts]: 扩展名 -> 应用。字段位置见段头，只取第 2 列扩展名与
         * 第 3 列应用号；handler 与 record_addr 是构建时生成的索引，
         * 引擎不需要。 */
        if (seg == 9) {
            if (nf < 3)
                continue;
            long aid = strtol(f[2], NULL, 10);
            if (aid <= 0 || aid > 65535)
                continue;
            if (f[1][0] == '\0' || strlen(f[1]) >= sizeof(rs->exts[0].ext))
                continue;
            if (rs->n_exts >= rs->cap_exts) {
                uint32_t nc = rs->cap_exts ? rs->cap_exts * 2 : 64;
                struct ext_entry *ne = realloc(rs->exts, nc * sizeof(*ne));
                if (!ne)
                    break;
                rs->exts = ne;
                rs->cap_exts = nc;
            }
            struct ext_entry *e = &rs->exts[rs->n_exts++];
            size_t i = 0;
            for (; f[1][i] && i + 1 < sizeof(e->ext); i++)
                e->ext[i] = (char)tolower((unsigned char)f[1][i]);
            e->ext[i] = '\0';
            e->app_id = (uint16_t)aid;
            n_ext++;
            continue;
        }

        if (seg == 10) {
            /* proto app_id signature port layer source */
            if (nf < 5)
                continue;
            long aid = strtol(f[1], NULL, 10);
            if (aid <= 0 || aid > 65535)
                continue;
            long port = strtol(f[3], NULL, 10);
            if (port <= 0 || port > 65535)
                continue;
            uint8_t layer = 0;
            if (!strcmp(f[4], "tcp-payload-prefix"))
                layer = PROTO_LAYER_TCP_PREFIX;
            else if (!strcmp(f[4], "udp-asn1-sequence"))
                layer = PROTO_LAYER_UDP_ASN1_SEQ;
            else if (!strcmp(f[4], "udp-li-vn-mode"))
                layer = PROTO_LAYER_UDP_LI_VN_MODE;
            else if (!strcmp(f[4], "tcp-proto-version"))
                layer = PROTO_LAYER_TCP_PROTO_VER;
            if (!layer)
                continue;
            struct proto_sig sig;
            memset(&sig, 0, sizeof(sig));
            /* signature 两种形态：全可打印时是 ASCII（SSH-、220 、* OK），
             * 含不可打印字节时生成器写成 hex（fffd、0a）。判定按「偶数
             * 长度且全是 0-9a-f」——注意 "0" 这种单字符必须是 ASCII，
             * SNMP 的判据是首字节 0x30（ASN.1 SEQUENCE），不是 0x00 */
            const char *sgn = f[2];
            size_t sl = strlen(sgn);
            int is_hex = (sl > 0 && sl % 2 == 0);
            for (size_t i = 0; is_hex && i < sl; i++)
                if (!((sgn[i] >= '0' && sgn[i] <= '9') ||
                      (sgn[i] >= 'a' && sgn[i] <= 'f')))
                    is_hex = 0;
            if (is_hex) {
                for (size_t i = 0; i + 1 < sl && sig.sig_len < sizeof(sig.sig); i += 2) {
                    char hx[3] = { sgn[i], sgn[i + 1], 0 };
                    sig.sig[sig.sig_len++] = (uint8_t)strtoul(hx, NULL, 16);
                }
            } else {
                for (size_t i = 0; i < sl && sig.sig_len < sizeof(sig.sig); i++)
                    sig.sig[sig.sig_len++] = (uint8_t)sgn[i];
            }
            if (!sig.sig_len)
                continue;
            if (rs->n_protos >= rs->cap_protos) {
                uint32_t nc = rs->cap_protos ? rs->cap_protos * 2 : 32;
                struct proto_sig *np = realloc(rs->protos, nc * sizeof(*np));
                if (!np)
                    break;
                rs->protos = np;
                rs->cap_protos = nc;
            }
            snprintf(sig.name, sizeof(sig.name), "%s", f[0]);
            sig.app_id = (uint16_t)aid;
            sig.port = (uint16_t)port;
            sig.layer = layer;
            rs->protos[rs->n_protos++] = sig;
            n_proto++;
            continue;
        }

        if (seg == 11 && v3_mode) {
            /* [identity]：块字段（app/chan/pattern/param/kind/min_len/source） */
            char *q = line;
            while (*q == ' ' || *q == '\t')
                q++;
            id_block_parse_field(rs, &v3_id, &v3_id_open, q, n_idrule + 1);
            continue;
        }

        if (seg == 1) {
            if (nf < 4)
                continue;
            uint32_t id = (uint32_t)strtoul(f[0], NULL, 10);
            if (id == 0 && strcmp(f[0], "0") != 0)
                continue;
            struct app *a = app_register_explicit(&rs->db, id, f[2], f[3],
                                                  nf > 6 ? f[6] : NULL,
                                                  (uint32_t)strtoul(f[1], NULL,
                                                                    10));
            if (a)
                n_app++;
            /* ipcache 列：值解析成关联缓存位，写进按应用号索引的位表，
             * 同时并进应用自身的 flags（面板/扩展读取用）。 */
            if (rs->has_ipcache_col && id < 65536) {
                uint8_t cf = 0;
                if (app_ipcache_col >= 0 && nf > app_ipcache_col)
                    cf = parse_app_cache_flags(f[app_ipcache_col]);
                rs->app_cache[id] = cf;
                if (a)
                    a->flags |= cf;
            }
        } else {
            /* rule_id type match pattern app_id app_name segment src_index
             * stride strptr status note raw_hex */
            if (nf < 11)
                continue;
            if (strcmp(f[10], "active") != 0) {
                n_skip++;
                continue;
            }
            int ok1 = 0, ok2 = 0;
            enum rule_type rt = parse_rule_type(f[1], &ok1);
            uint8_t mk_off = 0;
            uint16_t mk_flen = 0;
            enum match_kind mk = parse_match_kind(f[2], &ok2, &mk_off, &mk_flen);
            uint32_t aid = (uint32_t)strtoul(f[4], NULL, 10);
            /* f[6] 是来源段。用两个独立函数处理两类域名表：
             * 匹配逻辑 查 hostkey（支持前缀/后缀/子域/包含四种方式），
             * 域名后缀匹配 查域名后缀树（只有后缀）。SNI 匹配 与 Host 匹配
             * 都是先 hostkey、返回 0 才查后缀树，是严格串行而非合并比较。 */
            uint8_t tbl = (uint8_t)RTBL_DNS;
            /* 只有 hostkey_data 能确证走 匹配逻辑。runtimekey_data 是
             * 运行期内存 dump（rec_size=24），与 hostkey 节点尺寸吻合但匹配
             * 方式未经验证，暂不并入第一阶段，归类待定。 */
            if (!strcmp(f[6], "hostkey_data"))
                tbl = (uint8_t)RTBL_HOSTKEY;
            if (!ok1 || !ok2 || f[3][0] == '\0' ||
                aid == 0 || aid > 0xffff) {
                n_skip++;
                continue;
            }
            struct rule *r = rule_alloc(rs);
            if (!r)
                break;
            r->table = tbl;
            if (rt == RULE_PAYLOAD) {
                /* 代码内字面量：pattern 列是十六进制原文 */
                if (parse_hex_bytes(f[3], r->payload, &r->payload_len,
                                    sizeof(r->payload)) < 0 || !r->payload_len) {
                    rs->n_rules--;
                    n_skip++;
                    continue;
                }
            }
            if (rt == RULE_IPV6) {
                /* pattern 是 CIDR6（可带端口，方括号形式）。主机位在解析时
                 * 抹零，与用户包 ip6 共用 parse_cidr6_token。 */
                uint8_t plen = 128;
                uint16_t port6 = 0;
                if (parse_cidr6_token(f[3], r->ipv6, &plen, &port6) != 0) {
                    rs->n_rules--;
                    n_skip++;
                    continue;
                }
                r->prefix = plen;
                r->port_lo = r->port_hi = port6;
                r->ip_scope = IP_SCOPE_ANY;
                r->type = rt;
                r->kind = mk;
                r->payload_off = mk_off;
                r->frame_len = mk_flen;
                r->app_id = (uint16_t)aid;
                r->priority = 1000;
                snprintf(r->pattern, sizeof(r->pattern), "%s", f[3]);
                rs->n_rules++;
                n_rule++;
                continue;
            }
            if (rt == RULE_IPV4) {
                /* pattern 是点分十进制，可带 /prefix；必须解析进 ipv4/prefix，
                 * 否则 rules_match_ip4 会拿全零地址去比。 */
                char ipbuf[64];
                snprintf(ipbuf, sizeof(ipbuf), "%s", f[3]);
                /* 端口后缀可选：`a.b.c.d/24:8080`。ipkey_data（_nodelist）
                 * 是「IP + 端口」联合判据，读取者 内部位置 在 blr 时同时传
                 * ip 与 rev16 后的 port；只比 IP 会把共用 CDN 上所有服务
                 * 判成同一个应用。 */
                char *colon = strrchr(ipbuf, ':');
                if (colon) {
                    *colon = 0;
                    r->port_lo = r->port_hi =
                        (uint16_t)strtoul(colon + 1, NULL, 10);
                }
                char *slash = strchr(ipbuf, '/');
                uint8_t plen = 32;
                if (slash) {
                    *slash = 0;
                    plen = (uint8_t)strtoul(slash + 1, NULL, 10);
                }
                if (inet_pton(AF_INET, ipbuf, r->ipv4) != 1) {
                    rs->n_rules--;
                    n_skip++;
                    continue;
                }
                r->prefix = plen;
                /* 来源段决定调用上下文。规则库的四类 IP 规则各自绑在对应协议的
                 * 处理函数上，不能并成一张无条件表——那会让 CDN 网段盖掉真实
                 * 结果。STUN 那张额外要求载荷长度与 STUN 头自洽，判据见
                 * rules_ip_scope_ok()。 */
                if (!strcmp(f[6], "ip_quic"))
                    r->ip_scope = IP_SCOPE_QUIC;
                else if (!strcmp(f[6], "ip_stun"))
                    r->ip_scope = IP_SCOPE_STUN;
                else if (!strcmp(f[6], "ip_doh"))
                    r->ip_scope = IP_SCOPE_DOH;
                else
                    r->ip_scope = IP_SCOPE_ANY;
            }
            r->type = rt;
            r->kind = mk;
            r->payload_off = mk_off;
            r->frame_len = mk_flen;
            r->app_id = (uint16_t)aid;
            r->priority = 1000;
            snprintf(r->pattern, sizeof(r->pattern), "%s", f[3]);
            rs->n_rules++;
            n_rule++;
        }
    }
    fclose(fp);

    if (n_rule == 0) {
        LOGE("规则包无有效规则: %s", path);
        return -1;
    }
    if (v3_mode) {
        hook_block_flush(rs, v3_h, block_count);
        id_block_flush(rs, &v3_id, &v3_id_open);
        n_idrule = rs->n_idrules;
        if (!v3_meta_sha)
            LOGW("v3 规则包 [meta] 缺 inputs_sha256 行: %s", path);
        LOGI("  v3 [hookers] 块段: %u 条", n_hook);
        if (n_magic)
            LOGI("  v3 [magic] 块段: %u 条（并入 hooker 匹配链）", n_magic);
        if (n_medium)
            LOGI("  v3 [hookers_medium] 块段: %u 条（--medium-hookers 已开启）",
                 n_medium);
        if (n_idrule)
            LOGI("  v3 [identity] 块段: %u 条", n_idrule);
    }
    /* 索引统一在 rules_finalize 里建：用户包要在外部规则包之后再合并一次，
     * 那时还要重建一遍，放在这里就等于建两遍 */
    rules_finalize(rs);
    LOGI("规则包 %s: 应用 %u, 规则 %u, 跳过 %u", path, n_app, n_rule, n_skip);
    {
        char unkbuf[16 * 25];
        size_t off = 0;

        unkbuf[0] = '\0';
        for (int i = 0; i < n_unk_names; i++) {
            int w = snprintf(unkbuf + off, sizeof(unkbuf) - off, "%s%s",
                             i ? " " : "", unk_names[i]);
            if (w < 0 || (size_t)w >= sizeof(unkbuf) - off)
                break;
            off += (size_t)w;
        }
        LOGI("  段统计: [apps] %u  [rules] %u  [ja3] %u  [rfcports] %u  "
             "[hookers] %u  [subkeys] %u(二级键)  [port_watchers] %u  "
             "[exts] %u  [protocols] %u  未加载段 %d%s%s%s",
             n_app, n_rule, n_ja3, n_rfc,
             n_hook + n_magic + n_medium, n_sub, n_pw, n_ext, n_proto,
             n_unknown,
             n_unk_names ? "（" : "", n_unk_names ? unkbuf : "",
             n_unk_names ? "）" : "");
        if (n_unk_real > 0)
            LOGW("  其中 %d 个段不认识（可能是新版本加的），已跳过", n_unk_real);
    }
    return 0;
}

/* [hookers] 执行器：首字节白名单 + 载荷偏移比较，全部命中才归属。
 * 判据来自 分派表钩子（udpkey/tcpfwdkey8），见 docs/architecture.md。 */
/* 单条 hooker 的校验：长度约束 + 每个 cond 的偏移等值比较。命中返回
 * app_id，否则 0。首字节白名单由调用方先筛过。 */
static uint16_t hooker_try(const struct hooker *h, const uint8_t *p, size_t len)
{
    if (h->len_eq && len != (size_t)h->len_eq)
        return 0;
    if (h->len_gt && len <= (size_t)h->len_gt)
        return 0;
    if (h->len_lt && len >= (size_t)h->len_lt)
        return 0;
    /* 长度引用载荷：len == 载荷[len_ref_off..] + delta（跨平台手工字节序，
     * 不用编译器内建）。长度字段越过载荷末尾直接不命中。 */
    if (h->len_ref_w) {
        if ((size_t)h->len_ref_off + h->len_ref_w > len)
            return 0;
        /* 按宽度逐字节累加（大端左移进、小端右移进），不做 32 位整字换算——
         * w=1/2 时整字 swap 会把高位零也换进去。 */
        uint32_t v = 0;
        if (h->len_ref_be) {
            for (int b = 0; b < h->len_ref_w; b++)
                v = (v << 8) | p[h->len_ref_off + b];
        } else {
            for (int b = 0; b < h->len_ref_w; b++)
                v |= (uint32_t)p[h->len_ref_off + b] << (8 * b);
        }
        if (len != (size_t)v + (size_t)h->len_ref_delta)
            return 0;
    }
    /* 可变偏移：先在载荷里找 needle，命中位置决定后续比较的基准。
     * 只取第一处命中—— hooker 也是从头扫到第一处分隔符就停。 */
    size_t base = 0;
    if (h->scan_len) {
        int found = 0;
        if (len >= (size_t)h->scan_len) {
            size_t last = len - (size_t)h->scan_len;
            for (size_t i = 0; i <= last; i++) {
                if (memcmp(p + i, h->scan, h->scan_len) == 0) {
                    base = i;
                    found = 1;
                    break;
                }
            }
        }
        if (!found)
            return 0;
    }
    /* 条件始终按绝对偏移比较；只有下面的 cmp 段以扫描命中位置为基准。
     * 形态正是这样：前面的字段比较都是固定偏移，最后一步才是
     * 「找到分隔符后按动态位置取内容」。 */
    for (int k = 0; k < h->cond_count; k++) {
        size_t off;
        if (h->cond[k].anchor) {
            /* 相对末尾：offset 表示「离末尾多少字节」 */
            if ((size_t)h->cond[k].offset > len)
                return 0;
            off = len - (size_t)h->cond[k].offset;
        } else {
            off = (size_t)h->cond[k].offset;
        }
        int w = h->cond[k].width;
        if (off + (size_t)w > len)
            return 0;
        uint32_t v = 0;
        for (int b = 0; b < w; b++)
            v |= (uint32_t)p[off + (size_t)b] << (8 * b);
        uint32_t mask = h->cond[k].mask;
        if (!mask)
            mask = (w == 4) ? 0xffffffffu : (w == 2) ? 0xffffu : 0xffu;
        uint32_t lhs = v & mask, rhs = h->cond[k].value & mask;
        switch (h->cond[k].op) {
        case 1: if (lhs == rhs) return 0; break;   /* ne */
        case 2: if (lhs >= rhs) return 0; break;   /* lt */
        case 3: if (lhs <= rhs) return 0; break;   /* gt */
        default: if (lhs != rhs) return 0; break;  /* eq */
        }
    }
    /* 扫描命中后在动态偏移处比较一段字节（长度可变，1..16 字节）。 */
    if (h->scan_len && h->cmp_len) {
        long long o = (long long)base + (long long)h->cmp_delta;
        if (o < 0 || (size_t)o + h->cmp_len > len)
            return 0;
        if (memcmp(p + (size_t)o, h->cmp, h->cmp_len) != 0)
            return 0;
    }
    return h->app_id;
}

/* ---- hooker 块解析（v3 [hookers] 段） --------------------------------
 *
 * v1 的 [hookers] 是定宽 TSV，条件一多就要往行尾追加列，写进去的东西既难读
 * 也难维护。v3 的 [hookers] 段改用块式 DSL，放复杂判据（多条件 AND、扫描
 * 分隔符后按动态偏移比较）：
 *
 *   [hookers]
 *   [rule X0001]
 *   app 963
 *   app_name 三角洲语音
 *   trigger first_byte 0x77
 *   cond offset=0 width=2 value=内部位置
 *   len gt 31
 *   scan needle=1a09 delta=2 cmp=353030363338303330
 *   source 规则模块
 *
 * 每个 [rule] 块对应一条 hooker，编译进同一张表——匹配仍走 hooker_try，
 * 数据面语义与 v1 完全一致（scan/多条件同样只走用户态）。
 */
/* 块字段的 key=value 解析：只认行首键，值接在 '=' 之后。 */
static int hook_block_kv(const char *line, const char *key, const char **val)
{
    size_t n = strlen(key);
    if (strncmp(line, key, n) != 0 || line[n] != '=')
        return 0;
    *val = line + n + 1;
    return 1;
}

static void hook_block_flush(struct rule_set *rs, struct hooker *h, uint32_t *n_rules)
{
    (void)rs;
    if (!h || h->app_id == 0)
        return;
    /* n_first==0 表示 trigger any（不看首字节），是合法形态 */
    (*n_rules)++;
}

/* v3 [hookers] 的块字段解析：一行（已去首尾空白）填进当前 hooker。 */
static int hook_block_parse_field(struct rule_set *rs, struct hooker **hp, char *p,
                          int lineno, uint32_t *n_rules)
{
    struct hooker *h = *hp;
    if (!strncmp(p, "app ", 4)) {
            h->app_id = (uint16_t)strtoul(p + 4, NULL, 0);
        } else if (!strncmp(p, "app_name ", 9)) {
            /* 名字只用于日志与统计对照，匹配不用 */
        } else if (!strncmp(p, "branch", 6) && (!p[6] || p[6] == ' ')) {
            /* OR 分支：把当前条件组收尾成一条 hooker，再开一条同元数据的
             * 新 hooker。共享触发（首字节/方向/端口）、报文序号与长度条件，
             * 各分支只带自己的载荷条件——任一分支全中即命中。 */
            if (!h || h->app_id == 0) {
                LOGW("hook:%d branch 必须跟在含 app 的 [rule] 块内", lineno);
                return 1;
            }
            struct hooker meta = *h;
            hook_block_flush(rs, h, n_rules);
            struct hooker *nh = hooker_alloc(rs);
            if (!nh)
                return 1;
            *nh = meta;
            nh->cond_count = 0;
            memset(nh->cond, 0, sizeof(nh->cond));
            *hp = nh;
            return 1;
        } else if (!strncmp(p, "trigger port ", 13)) {
            char *q = p + 13;
            char *dash = strchr(q, '-');
            if (dash) {
                *dash = 0;
                h->port_lo = (uint16_t)strtoul(q, NULL, 0);
                h->port_hi = (uint16_t)strtoul(dash + 1, NULL, 0);
            } else {
                h->port_lo = h->port_hi = (uint16_t)strtoul(q, NULL, 0);
            }
            if (!h->port_lo && !h->port_hi) {
                LOGW("hook:%d trigger port 解析为 0，按无端口处理", lineno);
            }
        } else if (!strncmp(p, "pkt_index ", 10)) {
            char kind[8] = "";
            long n = 0;
            if (sscanf(p + 10, "%7s %ld", kind, &n) == 2 && n >= 0 && n <= 65535) {
                if (!strcmp(kind, "eq")) h->pkt_eq = (uint16_t)n;
                else if (!strcmp(kind, "lt")) h->pkt_lt = (uint16_t)n;
            }
        } else if (!strncmp(p, "trigger any", 11)) {
            h->n_first = 0;
        } else if (!strncmp(p, "trigger dir ", 12)) {
            /* 方向触发：tcpfwdkey/tcprevkey 通道的方向属性。
             * 与 first_byte 可共存（r8 恢复行都是 first+dir+proto 组合），
             * 不再清 n_first——旧语义里 dir 是整表的属性、块里不会同时写
             * first；新格式两者同现，清掉会把 first 桶判据变成 any 链，
             * 任何首字节都参与条件比较（实测全零 UDP 载荷被误归）。 */
            const char *d = p + 12;
            while (*d == ' ') d++;
            if (!strncasecmp(d, "c2s", 3))
                h->dir = 1;
            else if (!strncasecmp(d, "s2c", 3))
                h->dir = 2;
            else
                LOGW("hook:%d trigger dir 值未知，按不限方向处理", lineno);
        } else if (!strncmp(p, "trigger proto ", 14)) {
            /* 协议触发：分派键库的协议身份（TCP 正向/反向、UDP 各一张表）。
             * proto 与 dir 一样是元数据，不影响 n_first/first[]。 */
            const char *d = p + 14;
            while (*d == ' ') d++;
            if (!strncasecmp(d, "tcp", 3))
                h->proto = 6;
            else if (!strncasecmp(d, "udp", 3))
                h->proto = 17;
            else
                LOGW("hook:%d trigger proto 值未知，按不限协议处理", lineno);
        } else if (!strncmp(p, "trigger first_byte ", 19)) {
            char *q = p + 19;
            while (*q && h->n_first < 8) {
                char *e = q;
                while (*e && *e != ',') e++;
                char save = *e;
                *e = 0;
                long b = strtol(q, NULL, 0);
                *e = save;
                if (b >= 0 && b <= 255)
                    h->first[h->n_first++] = (uint8_t)b;
                if (!save) break;
                q = e + 1;
            }
        } else if (!strncmp(p, "cond ", 5)) {
            char *q = p + 5;
            if (h->cond_count >= APPDFI_MAX_HOOK_CONDS)
                return 1;
            int off = -1, w = 0;
            unsigned long val = 0, msk = 0;
            int have_off = 0, have_val = 0, anchor = 0, cops = 0;
            while (q && *q) {
                char *sp = strchr(q, ' ');
                if (sp) *sp = 0;
                const char *kv;
                /* 偏移要按 0 基数解析：offset=0x0e 里的十六进制用 atoi 会变 0 */
                if (hook_block_kv(q, "offset", &kv)) { off = (int)strtol(kv, NULL, 0); have_off = 1; }
                else if (hook_block_kv(q, "width", &kv)) { w = atoi(kv); }
                else if (hook_block_kv(q, "value", &kv)) { val = strtoul(kv, NULL, 0); have_val = 1; }
                else if (hook_block_kv(q, "mask", &kv)) { msk = strtoul(kv, NULL, 0); }
                else if (hook_block_kv(q, "anchor", &kv)) { anchor = !strcmp(kv, "end") ? 1 : 0; }
                else if (hook_block_kv(q, "op", &kv)) {
                    if (!strcmp(kv, "ne")) cops = 1;
                    else if (!strcmp(kv, "lt")) cops = 2;
                    else if (!strcmp(kv, "gt")) cops = 3;
                }
                if (!sp) break;
                q = sp + 1;
            }
            if (have_off && have_val && off >= 0 && off <= 65535 &&
                (w == 1 || w == 2 || w == 4)) {
                struct hooker *c = h;
                c->cond[c->cond_count].offset = (uint16_t)off;
                c->cond[c->cond_count].width = (uint8_t)w;
                c->cond[c->cond_count].value = (uint32_t)val;
                c->cond[c->cond_count].mask = (uint32_t)msk;
                c->cond[c->cond_count].anchor = (uint8_t)anchor;
                c->cond[c->cond_count].op = (uint8_t)cops;
                c->cond_count++;
            } else {
                LOGW("hook:%d cond 行无效，丢弃该条件", lineno);
            }
        } else if (!strncmp(p, "len ref ", 8)) {
            /* len ref offset=N width=W delta=K [byteorder=be]
             * 键值用空格分隔，逐 token 解析（hook_block_kv 只认行首键）。 */
            unsigned long loff = 0, lw = 0;
            long ld = 0;
            int be = 0;
            char *tok = strdup(p + 8);
            if (tok) {
                char *sp = tok;
                while (sp) {
                    char *e = strchr(sp, ' ');
                    if (e) *e = 0;
                    const char *kv;
                    if (hook_block_kv(sp, "offset", &kv)) loff = strtoul(kv, NULL, 0);
                    else if (hook_block_kv(sp, "width", &kv)) lw = strtoul(kv, NULL, 0);
                    else if (hook_block_kv(sp, "delta", &kv)) ld = strtol(kv, NULL, 0);
                    else if (hook_block_kv(sp, "byteorder", &kv)) be = !strcmp(kv, "be");
                    sp = e ? e + 1 : NULL;
                }
                free(tok);
            }
            if (loff > 65535 || (lw != 1 && lw != 2 && lw != 4)) {
                LOGW("hook:%d len ref 参数无效，忽略", lineno);
            } else {
                h->len_ref_off = (uint16_t)loff;
                h->len_ref_w = (uint8_t)lw;
                h->len_ref_be = (uint8_t)be;
                h->len_ref_delta = (int32_t)ld;
            }
        } else if (!strncmp(p, "len ", 4)) {
            char kind[8] = "";
            long n = 0;
            if (sscanf(p + 4, "%7s %ld", kind, &n) == 2 && n > 0 && n <= 65535) {
                if (!strcmp(kind, "eq")) h->len_eq = (uint16_t)n;
                else if (!strcmp(kind, "gt")) h->len_gt = (uint16_t)n;
                else if (!strcmp(kind, "lt")) h->len_lt = (uint16_t)n;
            }
        } else if (!strncmp(p, "scan ", 5)) {
            char *q = p + 5;
            while (q && *q) {
                char *sp = strchr(q, ' ');
                if (sp) *sp = 0;
                const char *kv;
                uint8_t n = 0;
                if (hook_block_kv(q, "needle", &kv)) {
                    if (parse_hex_bytes(kv, h->scan, &n, sizeof(h->scan)) == 0)
                        h->scan_len = n;
                } else if (hook_block_kv(q, "delta", &kv)) {
                    h->cmp_delta = (int16_t)strtol(kv, NULL, 0);
                } else if (hook_block_kv(q, "cmp", &kv)) {
                    if (parse_hex_bytes(kv, h->cmp, &n, sizeof(h->cmp)) == 0)
                        h->cmp_len = n;
                }
                if (!sp) break;
                q = sp + 1;
            }
            if (h->scan_len && h->cmp_len == 0)
                LOGW("hook:%d 有 needle 但缺 cmp，按不匹配处理", lineno);
        }
    return 1;
}

/* ---- v3 [identity]：虚拟身份提取判据 ----------------------------------
 *
 * 与 [hookers] 块解析同构，但字段集小得多。校验口径：
 *   - param 必填且为合法标识符形态（长度 1..ID_PARAM_MAX-1）；
 *   - chan 必须是已知字段；pattern 可空——空表示不挑 host，任何报文里
 *     出现 param= 都算（太宽，生成器不应产出，引擎也不拦）；
 *   - app 允许 0（只记身份，不关联应用）。
 * 无效块丢弃并告警，不影响其余规则加载。 */

static struct idrule *idrule_alloc(struct rule_set *rs)
{
    if (rs->n_idrules == rs->cap_idrules) {
        uint32_t cap = rs->cap_idrules ? rs->cap_idrules * 2 : 16;
        struct idrule *p = realloc(rs->idrules, cap * sizeof(*p));
        if (!p)
            return NULL;
        rs->idrules = p;
        rs->cap_idrules = cap;
    }
    struct idrule *id = &rs->idrules[rs->n_idrules++];
    memset(id, 0, sizeof(*id));
    return id;
}

static void id_block_flush(struct rule_set *rs, struct idrule *id, int *open)
{
    if (!rs || !open || !*open)
        return;
    *open = 0;
    if (!id->param[0]) {
        if (id->pattern[0] || id->kind[0] || id->app)
            LOGW("identity: 块缺 param，整块丢弃");
        return;
    }
    struct idrule *dst = idrule_alloc(rs);
    if (!dst)
        return;
    *dst = *id;
    if (id->chan == IDCH_BODY)
        rs->idrules_has_body = 1;
}

static int id_block_parse_field(struct rule_set *rs, struct idrule *id, int *open,
                                char *p, int lineno)
{
    (void)rs;
    (void)open;   /* 开/关由调用方（[id] 标记行）管，字段行只填内容 */
    if (!strncmp(p, "kind ", 5)) {
        char *v = p + 5;
        while (*v == ' ') v++;
        snprintf(id->kind, sizeof(id->kind), "%s", v);
    } else if (!strncmp(p, "app ", 4)) {
        id->app = (uint16_t)strtoul(p + 4, NULL, 0);
    } else if (!strncmp(p, "chan ", 5)) {
        char *v = p + 5;
        while (*v == ' ') v++;
        if (!strcasecmp(v, "host")) id->chan = IDCH_HOST;
        else if (!strcasecmp(v, "sni")) id->chan = IDCH_SNI;
        else if (!strcasecmp(v, "url")) id->chan = IDCH_URL;
        else if (!strcasecmp(v, "ua")) id->chan = IDCH_UA;
        else if (!strcasecmp(v, "refer")) id->chan = IDCH_REFER;
        else if (!strcasecmp(v, "body")) id->chan = IDCH_BODY;
        else {
            LOGW("id:%d chan 未知(%s)，按 host 处理", lineno, v);
            id->chan = IDCH_HOST;
        }
    } else if (!strncmp(p, "pattern ", 8)) {
        char *v = p + 8;
        while (*v == ' ') v++;
        snprintf(id->pattern, sizeof(id->pattern), "%s", v);
    } else if (!strncmp(p, "param ", 6)) {
        char *v = p + 6;
        while (*v == ' ') v++;
        snprintf(id->param, sizeof(id->param), "%s", v);
    } else if (!strncmp(p, "min_len ", 8)) {
        id->min_len = (uint8_t)strtoul(p + 8, NULL, 0);
    }
    /* source 行：来源留痕（生成器写），引擎不消费 */
    return 1;
}

/* 从 str 中找 param=<值> 并百分号解码到 out。参数前可以是 ? & 或行首；
 * 值读到 & 空格 # 或缓冲尽头。返回值长度（0=没找到）。 */
static size_t id_param_value(const char *str, const char *param,
                             char *out, size_t outsz)
{
    size_t plen = strlen(param);
    const char *s = str;
    while (s && *s) {
        s = strstr(s, param);
        if (!s)
            return 0;
        /* 必须是参数名完整出现：前一个字符是 ? 或 & ，下一个是 = */
        if ((s == str || s[-1] == '?' || s[-1] == '&') && s[plen] == '=') {
            const char *v = s + plen + 1;
            size_t n = 0;
            while (*v && *v != '&' && *v != ' ' && *v != '#' &&
                   n + 1 < outsz) {
                if (v[0] == '%' && isxdigit((unsigned char)v[1]) &&
                    isxdigit((unsigned char)v[2])) {
                    char hex[3] = { v[1], v[2], 0 };
                    out[n++] = (char)strtol(hex, NULL, 16);
                    v += 3;
                } else {
                    out[n++] = *v++;
                }
            }
            out[n] = '\0';
            return n;
        }
        s += plen;      /* 命中同名子串但不是参数形态，继续找下一个 */
    }
    return 0;
}

/* 二进制通道：QQ 明文头取 uin。形态（8000 端口登录/心跳的明文头）：
 * 0x02 tag | 2B ver | 2B cmd | 2B seq = 7 字节，接着 1B uin_len、uin
 * （十进制 ASCII，从偏移 8 起）。校验：tag=0x02、uin_len 3..12 且后续
 * 全数字。命中失败按没找到处理——身份提取不返回错误。 */
static size_t id_body_qq_uin(const uint8_t *p, size_t len, char *out, size_t cap)
{
    if (len < 8 || p[0] != 0x02 || cap < 16)
        return 0;
    uint8_t ul = p[7];
    if (ul < 3 || ul > 12 || (size_t)8 + ul > len)
        return 0;
    for (uint8_t i = 0; i < ul; i++)
        if (p[8 + i] < '0' || p[8 + i] > '9')
            return 0;
    size_t n = ul < cap - 1 ? ul : cap - 1;
    memcpy(out, p + 8, n);
    out[n] = 0;
    return n;
}

uint32_t rules_extract_identity(const struct rule_set *rs,
                                const struct payload_info *pi,
                                const uint8_t *payload, size_t len,
                                void (*idfn)(const char *kind, const char *val,
                                             uint16_t app, void *ud),
                                void *ud)
{
    if (!rs || !pi || !idfn || rs->n_idrules == 0)
        return 0;
    /* chan 挑字段：判据先在 chan 指定的字段里找到 pattern，再从
     * url / referer / ua 三处找 param=（身份参数只在这三处出现）。 */
    const char *gate = NULL;
    const char *cand[3];
    int ncand = 0;
    uint32_t hits = 0;
    char val[ID_VAL_MAX];

    for (uint32_t k = 0; k < rs->n_idrules; k++) {
        const struct idrule *r = &rs->idrules[k];
        switch (r->chan) {
        case IDCH_HOST:  gate = pi->host;    break;
        case IDCH_SNI:   gate = pi->sni;     break;
        case IDCH_URL:   gate = pi->url;     break;
        case IDCH_UA:    gate = pi->ua;      break;
        case IDCH_REFER: gate = pi->referer; break;
        default:         gate = NULL;        break;
        }
        if (!gate || !gate[0])
            continue;
        if (r->pattern[0] && strcasestr(gate, r->pattern) == NULL)
            continue;
        ncand = 0;
        if (pi->url[0])     cand[ncand++] = pi->url;
        if (pi->referer[0]) cand[ncand++] = pi->referer;
        if (pi->ua[0])      cand[ncand++] = pi->ua;
        for (int c = 0; c < ncand; c++) {
            size_t n = id_param_value(cand[c], r->param, val, sizeof(val));
            if (n == 0 || n < (r->min_len ? r->min_len : 4))
                continue;
            idfn(r->kind[0] ? r->kind : r->param, val, r->app, ud);
            hits++;
        }
    }
    /* 二进制通道：文本三处找不到参数时，若判据指定了形态且载荷可用，
     * 在原始载荷上跑固定头判据。 */
    if (hits == 0 && payload && len >= 9) {
        for (uint32_t k = 0; k < rs->n_idrules; k++) {
            const struct idrule *r = &rs->idrules[k];
            if (r->chan != IDCH_BODY)
                continue;
            if (strcasecmp(r->pattern, "qqbin") != 0)
                continue;
            size_t n = id_body_qq_uin(payload, len, val, sizeof(val));
            if (n == 0 || n < (r->min_len ? r->min_len : 4))
                continue;
            idfn(r->kind[0] ? r->kind : r->param, val, r->app, ud);
            hits++;
        }
    }
    return hits;
}

/* 序号条件：pkt_index==0 表示调用方不知道序号，这类规则一律不参与，
 * 否则会把「首包判据」错用到后面的包上。 */
static int pkt_ok(const struct hooker *h, uint32_t pkt_index)
{
    if (!h->pkt_eq && !h->pkt_lt)
        return 1;
    if (pkt_index == 0)
        return 0;
    if (h->pkt_eq && pkt_index != h->pkt_eq)
        return 0;
    if (h->pkt_lt && pkt_index >= h->pkt_lt)
        return 0;
    return 1;
}

/* 方向门：0=不限；1=仅 c2s（to_server 为真）；2=仅 s2c。
 * to_server<0 表示调用方不知道方向，此时 dir 条件不参与——与 pkt_index=0
 * 的「未知即跳过」口径一致，避免在方向不明的调用点把规则整个废掉。 */
static int dir_ok(const struct hooker *h, int to_server)
{
    if (!h->dir || to_server < 0)
        return 1;
    return (h->dir == 1) == (to_server != 0);
}

/* 协议门：0=不限；6=仅 TCP；17=仅 UDP。
 * proto=0（调用方不知道协议）时不参与——与 dir/序号的口径一致。 */
static int proto_ok(const struct hooker *h, uint8_t proto)
{
    if (!h->proto || !proto)
        return 1;
    return h->proto == proto;
}

uint16_t rules_match_hooker_full(const struct rule_set *rs, const uint8_t *p,
                                 size_t len, uint16_t sport, uint16_t dport,
                                 uint32_t pkt_index, int to_server,
                                 uint8_t proto)
{
    if (!rs || !p || len == 0)
        return 0;
    uint8_t b0 = p[0];
    const uint32_t *cand = rs->hook_first[b0];
    if (cand) {
        for (uint32_t k = 0; k < rs->n_hook_first[b0]; k++) {
            const struct hooker *h = &rs->hookers[cand[k]];
            if (pkt_ok(h, pkt_index) && dir_ok(h, to_server) &&
                proto_ok(h, proto)) {
                uint16_t r = hooker_try(h, p, len);
                if (r)
                    return r;
            }
        }
    }
    for (uint32_t k = 0; k < rs->n_hook_any; k++) {
        const struct hooker *h = &rs->hookers[rs->hook_any[k]];
        if (pkt_ok(h, pkt_index) && dir_ok(h, to_server) &&
            proto_ok(h, proto)) {
            uint16_t r = hooker_try(h, p, len);
            if (r)
                return r;
        }
    }
    for (uint32_t k = 0; k < rs->n_hook_port; k++) {
        const struct hooker *h = &rs->hookers[rs->hook_port[k]];
        int hit = (h->port_lo <= sport && sport <= h->port_hi) ||
                  (h->port_lo <= dport && dport <= h->port_hi);
        if (hit && pkt_ok(h, pkt_index) && dir_ok(h, to_server) &&
            proto_ok(h, proto)) {
            uint16_t r = hooker_try(h, p, len);
            if (r)
                return r;
        }
    }
    return 0;
}

uint16_t rules_match_hooker_port(const struct rule_set *rs, const uint8_t *p,
                                 size_t len, uint16_t sport, uint16_t dport)
{
    if (!rs || !p || len == 0)
        return 0;
    uint16_t r = rules_match_hooker(rs, p, len);
    if (r)
        return r;
    /* 端口触发链：源或目的端口落在区间内才参与。 */
    for (uint32_t k = 0; k < rs->n_hook_port; k++) {
        const struct hooker *h = &rs->hookers[rs->hook_port[k]];
        int hit = 0;
        if (h->port_lo <= sport && sport <= h->port_hi)
            hit = 1;
        if (!hit && h->port_lo <= dport && dport <= h->port_hi)
            hit = 1;
        if (!hit)
            continue;
        uint16_t id = hooker_try(h, p, len);
        if (id)
            return id;
    }
    return 0;
}

uint16_t rules_match_hooker(const struct rule_set *rs, const uint8_t *p,
                            size_t len)
{
    if (!rs || !p || len == 0)
        return 0;
    uint8_t b0 = p[0];
    /* 首字节桶：只遍历 first[] 里含 b0 的那几条。桶没建起来（calloc 失败或
     * 走的是没调 build_hook_index 的老路径）时退回全表扫描，结果一致。 */
    const uint32_t *cand = rs->hook_first[b0];
    if (cand) {
        for (uint32_t k = 0; k < rs->n_hook_first[b0]; k++) {
            uint16_t r = hooker_try(&rs->hookers[cand[k]], p, len);
            if (r)
                return r;
        }
        /* 桶里没有命中时再走「不看首字节」的那串 */
        for (uint32_t k = 0; k < rs->n_hook_any; k++) {
            uint16_t r = hooker_try(&rs->hookers[rs->hook_any[k]], p, len);
            if (r)
                return r;
        }
        return 0;
    }
    for (uint32_t i = 0; i < rs->n_hookers; i++) {
        const struct hooker *h = &rs->hookers[i];
        /* 端口触发的规则没有端口上下文时一律不参与，否则会误报 */
        if (h->port_lo || h->port_hi)
            continue;
        int hit = (h->n_first == 0);   /* n_first==0 表示不看首字节 */
        for (uint8_t k = 0; k < h->n_first; k++)
            if (h->first[k] == b0) { hit = 1; break; }
        if (!hit)
            continue;
        uint16_t r = hooker_try(h, p, len);
        if (r)
            return r;
    }
    return 0;
}

/* [protocols]：端口对得上、载荷形态也像，就认。四条 layer 的判据都来自
 * 侧的端口钩子（ipe_port_add_tcpwatcher 一族），语义见
 * docs/rulepack.md 的 protocols 小节。 */
uint16_t rules_proto_match(const struct rule_set *rs, uint8_t proto,
                           uint16_t dport, const uint8_t *payload, size_t len)
{
    if (!rs || !payload || !len)
        return 0;
    for (uint32_t i = 0; i < rs->n_protos; i++) {
        const struct proto_sig *p = &rs->protos[i];
        if (p->port != dport)
            continue;
        switch (p->layer) {
        case PROTO_LAYER_TCP_PREFIX:
            /* 前缀必须完整出现：长度不够就是没匹配上，不能拿部分字节凑 */
            if (proto == 6 && len >= p->sig_len &&
                memcmp(payload, p->sig, p->sig_len) == 0)
                return p->app_id;
            break;
        case PROTO_LAYER_UDP_ASN1_SEQ:
            /* SNMP 的 BER 编码第一条永远是 SEQUENCE(0x30) */
            if (proto == 17 && payload[0] == 0x30)
                return p->app_id;
            break;
        case PROTO_LAYER_UDP_LI_VN_MODE: {
            /* NTP 首字节 = LI(2) VN(3) Mode(3)。VN 合法范围 1..4，Mode 3/4/5
             * 是 client/server/broadcast——只认这几种，Mode 6/7（控制报文）
             * 是已废弃的扩展，不该算作时间同步 */
            if (proto != 17)
                break;
            uint8_t b = payload[0];
            uint8_t mode = (uint8_t)(b & 0x07);
            uint8_t vn = (uint8_t)((b >> 3) & 0x07);
            if (vn >= 1 && vn <= 4 && mode >= 3 && mode <= 5)
                return p->app_id;
            break;
        }
        case PROTO_LAYER_TCP_PROTO_VER:
            /* MySQL 握手包首字节是协议版本号，客户端报文也是同一字节 */
            if (proto == 6 && payload[0] == p->sig[0])
                return p->app_id;
            break;
        default:
            break;
        }
    }
    return 0;
}
