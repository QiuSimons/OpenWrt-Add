/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * AC 自动机：子串族规则（domain contains / ua / url / refer / payload
 * contains）的用户态实现。
 *
 * 为什么要有这一层：这类规则是"任意位置出现"，表达不成域名后缀哈希，也
 * 表达不成定偏移比较。数据面那边是按"每字节一次查表"写的（形状见
 * docs/architecture.md 的 POC 实测：有界循环，xlated 恒定 37 条），
 * 而这里负责把规则编成那张转移表。
 *
 * 表的口径（数据面直接用）：
 *   key   = (state << 8) | byte
 *   value = (next_state << 1) | accept
 * 只存**非零转移**：漏掉的项一律表示"回状态 0"。这条约定是数据面 0 号状态
 * 既当初始态又当"查不到"的兜底——所以建表时必须把 goto 补全（fail 链接在
 * 这里就消化掉），数据面不做 fail 回溯。
 *
 * 规模实测（rules/appdpi.rulepack 的全部 contains 规则）：688 条模式
 * （720 条里 32 条重复/空）→ 6815 个状态、71 个不同字节、最长模式 64、
 * 非零转移 177 616 条。
 */
#include <stdlib.h>
#include <string.h>

#include "ac.h"

struct ac_node {
    int next[256];      /* 子节点下标，-1 = 无 */
    int fail;           /* 失败指针 */
    int out;            /* 该状态是否命中某个模式（含经失败链继承的命中） */
};

struct ac {
    struct ac_node *node;
    int n, cap;
    int built;
    int n_pat;          /* 加入的模式条数 */
    int n_trans;        /* 非零转移条数（build 之后有效） */
    int hit_pat;        /* 最近一次扫描命中的模式号，-1 = 没有 */
    /* 模式号到原串的映射，只用于调试与日志 */
    char **pat;
    int *pat_len;
    int pat_cap;
};

static int ac_node_new(struct ac *a)
{
    if (a->n == a->cap) {
        int cap = a->cap ? a->cap * 2 : 256;
        struct ac_node *nn = realloc(a->node, (size_t)cap * sizeof(*nn));

        if (!nn)
            return -1;
        a->node = nn;
        a->cap = cap;
    }
    memset(&a->node[a->n], 0, sizeof(a->node[a->n]));
    for (int i = 0; i < 256; i++)
        a->node[a->n].next[i] = -1;
    a->node[a->n].fail = 0;
    a->node[a->n].out = 0;
    return a->n++;
}

struct ac *ac_new(void)
{
    struct ac *a = calloc(1, sizeof(*a));

    if (!a)
        return NULL;
    if (ac_node_new(a) != 0) {
        free(a);
        return NULL;
    }
    a->hit_pat = -1;
    return a;
}

void ac_free(struct ac *a)
{
    if (!a)
        return;
    for (int i = 0; i < a->n_pat; i++)
        free(a->pat[i]);
    free(a->pat);
    free(a->pat_len);
    free(a->node);
    free(a);
}

int ac_add(struct ac *a, const char *pat, int len)
{
    int st = 0;

    if (!a || !pat || len <= 0)
        return -1;
    /* 已经 build 过就不能再加：fail 链接与 out 继承都算好了 */
    if (a->built)
        return -1;
    if (len > AC_MAX_PATTERN)
        len = AC_MAX_PATTERN;

    for (int i = 0; i < len; i++) {
        unsigned char c = (unsigned char)pat[i];

        if (a->node[st].next[c] < 0) {
            int id = ac_node_new(a);

            if (id < 0)
                return -1;
            a->node[st].next[c] = id;
        }
        st = a->node[st].next[c];
    }
    a->node[st].out = 1;

    if (a->n_pat == a->pat_cap) {
        int cap = a->pat_cap ? a->pat_cap * 2 : 64;
        char **np = realloc(a->pat, (size_t)cap * sizeof(*np));
        int *nl;

        if (!np)
            return -1;
        a->pat = np;
        nl = realloc(a->pat_len, (size_t)cap * sizeof(*nl));
        if (!nl)
            return -1;
        a->pat_len = nl;
        a->pat_cap = cap;
    }
    a->pat[a->n_pat] = malloc((size_t)len + 1);
    if (!a->pat[a->n_pat])
        return -1;
    memcpy(a->pat[a->n_pat], pat, (size_t)len);
    a->pat[a->n_pat][len] = '\0';
    a->pat_len[a->n_pat] = len;
    a->n_pat++;
    return 0;
}

/* 补 fail 链接并按 BFS 把"命中"沿失败链继承下来。
 *
 * 继承是必须的：模式 she / he 都加进来时，匹配到 "she" 的状态必须同时算
 * "he" 命中，否则扫描到 "she" 只能报一条。 */
int ac_build(struct ac *a)
{
    int *q;
    int qh = 0, qt = 0, trans = 0;

    if (!a)
        return -1;
    if (a->built)
        return 0;
    q = malloc((size_t)a->n * sizeof(*q));
    if (!q)
        return -1;

    for (int c = 0; c < 256; c++) {
        int s = a->node[0].next[c];

        if (s >= 0) {
            a->node[s].fail = 0;
            q[qt++] = s;
        }
    }
    while (qh < qt) {
        int u = q[qh++];

        for (int c = 0; c < 256; c++) {
            int v = a->node[u].next[c];
            int f;

            if (v < 0)
                continue;
            f = a->node[u].fail;
            while (f && a->node[f].next[c] < 0)
                f = a->node[f].fail;
            if (a->node[f].next[c] >= 0 && a->node[f].next[c] != v)
                a->node[v].fail = a->node[f].next[c];
            else
                a->node[v].fail = 0;
            if (a->node[a->node[v].fail].out)
                a->node[v].out = 1;
            q[qt++] = v;
        }
    }
    free(q);

    /* 数一下非零转移，给下发层一个上界（也是容量判断的依据） */
    for (int s = 0; s < a->n; s++) {
        for (int c = 0; c < 256; c++) {
            int nx = a->node[s].next[c];
            int to;

            if (nx >= 0) {
                to = nx;
            } else {
                int f = a->node[s].fail;

                while (f && a->node[f].next[c] < 0)
                    f = a->node[f].fail;
                to = a->node[f].next[c] >= 0 ? a->node[f].next[c] : 0;
            }
            if (to != 0)
                trans++;
        }
    }
    a->n_trans = trans;
    a->built = 1;
    return 0;
}

int ac_states(const struct ac *a) { return a ? a->n : 0; }
int ac_transitions(const struct ac *a) { return a ? a->n_trans : 0; }
int ac_patterns(const struct ac *a) { return a ? a->n_pat : 0; }

/* 取某条非零转移。idx 从 0 到 ac_transitions()-1，按 (state, byte) 升序。
 * 下发层就是靠这个把表灌进 BPF map 的。 */
int ac_transition_at(const struct ac *a, int idx, unsigned int *key,
                     unsigned int *val)
{
    int seen = 0;

    if (!a || !a->built || idx < 0)
        return -1;
    for (int s = 0; s < a->n; s++) {
        for (int c = 0; c < 256; c++) {
            int nx = a->node[s].next[c];
            int to;

            if (nx >= 0) {
                to = nx;
            } else {
                int f = a->node[s].fail;

                while (f && a->node[f].next[c] < 0)
                    f = a->node[f].fail;
                to = a->node[f].next[c] >= 0 ? a->node[f].next[c] : 0;
            }
            if (to == 0)
                continue;
            if (seen++ != idx)
                continue;
            *key = ((unsigned int)s << 8) | (unsigned int)c;
            *val = ((unsigned int)to << 1) |
                   (unsigned int)(a->node[to].out ? 1u : 0u);
            return 0;
        }
    }
    return -1;
}

/* 纯用户态扫描：单测与"没有数据面时先验证规则本身"都用它。
 * 与数据面的循环逐字对应（同样只扫前 len 个字节、同样只把命中置位）。 */
int ac_scan(struct ac *a, const unsigned char *buf, int len)
{
    int st = 0;

    if (!a || !a->built || !buf)
        return 0;
    a->hit_pat = -1;
    for (int i = 0; i < len; i++) {
        unsigned int c = buf[i];
        int nx = a->node[st].next[c];

        if (nx < 0) {
            int f = a->node[st].fail;

            while (f && a->node[f].next[c] < 0)
                f = a->node[f].fail;
            nx = a->node[f].next[c] >= 0 ? a->node[f].next[c] : 0;
        }
        st = nx;
        if (a->node[st].out)
            return 1;
    }
    return 0;
}
