/* MAC OUI 厂商查询。
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * 数据来自 tools/oui_convert.py 生成的纯文本库：
 *
 *   HEXPREFIX<TAB>manufacturer[<TAB>registrant_raw]
 *
 * HEXPREFIX 是去掉冒号并转大写的前缀，长度 6/7/9（24/28/36 bit），文件按
 * (长度, 数值) 升序。运行时不保留每一行的独立分配，而是把制造商文本放进
 * 一个共享字符串池，三张前缀表只记偏移。查询按 36 → 28 → 24 bit 的最长
 * 前缀顺序二分，命中即止。
 */
#include "oui.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 单行上限。真实的厂商/注册名远小于它；超长行整体跳过而不是截断成半条。 */
#define OUI_LINE_MAX 4096

/* 前缀表顺序与文件中的长度顺序一致：24 / 28 / 36 bit。 */
enum {
    OUI_TAB_24 = 0,
    OUI_TAB_28 = 1,
    OUI_TAB_36 = 2,
    OUI_TAB_N
};

struct oui_entry {
    uint64_t prefix;
    uint32_t mfg;       /* 字符串池偏移 */
    uint32_t raw;       /* 与 mfg 相同时共用同一个偏移 */
};

struct oui_table {
    struct oui_entry *v;
    int n;
    int cap;
};

struct oui_pool {
    char *s;
    size_t len;
    size_t cap;
};

struct oui_db {
    struct oui_table tab[OUI_TAB_N];
    struct oui_pool pool;
    int total;
};

static int hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

/* 前缀字段约定大写；MAC 字符串本身允许小写。 */
static int prefix_hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int parse_prefix(const char *s, size_t n, uint64_t *out)
{
    uint64_t v = 0;

    if (n != 6 && n != 7 && n != 9)
        return 0;
    for (size_t i = 0; i < n; i++) {
        int h = prefix_hexval((unsigned char)s[i]);

        if (h < 0)
            return 0;
        v = (v << 4) | (uint64_t)h;
    }
    *out = v;
    return 1;
}

static int pool_put(struct oui_db *db, const char *s, size_t n, uint32_t *off)
{
    struct oui_pool *p = &db->pool;
    size_t need = n + 1;
    size_t cap;

    /* 偏移用 32 位保存；真实库约几 MB，这里只是防异常输入溢出。 */
    if (p->len > UINT32_MAX || n > (size_t)UINT32_MAX - p->len)
        return -1;
    if (need > SIZE_MAX - p->len)
        return -1;
    if (p->len + need > p->cap) {
        cap = p->cap ? p->cap : 4096;
        while (cap < p->len + need) {
            if (cap > SIZE_MAX / 2) {
                cap = p->len + need;
                break;
            }
            cap *= 2;
        }
        char *ns = realloc(p->s, cap);

        if (!ns)
            return -1;
        p->s = ns;
        p->cap = cap;
    }
    memcpy(p->s + p->len, s, n);
    p->s[p->len + n] = '\0';
    *off = (uint32_t)p->len;
    p->len += need;
    return 0;
}

static int table_add(struct oui_db *db, int ti, uint64_t prefix,
                     uint32_t mfg, uint32_t raw)
{
    struct oui_table *t = &db->tab[ti];

    if (t->n == t->cap) {
        int cap = t->cap ? t->cap * 2 : 1024;
        struct oui_entry *v = realloc(t->v, (size_t)cap * sizeof(*v));

        if (!v)
            return -1;
        t->v = v;
        t->cap = cap;
    }
    t->v[t->n].prefix = prefix;
    t->v[t->n].mfg = mfg;
    t->v[t->n].raw = raw;
    t->n++;
    return 0;
}

static int parse_line(struct oui_db *db, char *line)
{
    size_t len = strlen(line);
    char *p = line;
    char *tab1;
    char *mfg;
    char *raw = NULL;
    uint64_t prefix;
    uint32_t moff, roff;
    size_t plen;

    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
        line[--len] = '\0';
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '#' || *p == '\0')
        return 0;
    while (len > 0 && (line[len - 1] == ' ' || line[len - 1] == '\t'))
        line[--len] = '\0';

    tab1 = strchr(p, '\t');
    if (!tab1)
        return 0;
    plen = (size_t)(tab1 - p);
    if (!parse_prefix(p, plen, &prefix))
        return 0;

    mfg = tab1 + 1;
    {
        char *tab2 = strchr(mfg, '\t');

        if (tab2) {
            *tab2 = '\0';
            raw = tab2 + 1;
        }
    }
    if (!mfg[0])
        return 0;
    if (pool_put(db, mfg, strlen(mfg), &moff) != 0)
        return -1;
    if (raw && raw[0] && strcmp(raw, mfg) != 0) {
        if (pool_put(db, raw, strlen(raw), &roff) != 0)
            return -1;
    } else {
        roff = moff;
    }

    {
        int ti = plen == 6 ? OUI_TAB_24
                           : (plen == 7 ? OUI_TAB_28 : OUI_TAB_36);

        if (table_add(db, ti, prefix, moff, roff) != 0)
            return -1;
    }
    return 0;
}

static int cmp_entry(const void *a, const void *b)
{
    const struct oui_entry *x = a;
    const struct oui_entry *y = b;

    if (x->prefix < y->prefix)
        return -1;
    if (x->prefix > y->prefix)
        return 1;
    return 0;
}

/* 文件本来有序，这里仍排一次：调用方可能传入手写/重排过的库。同前缀的
 * 重复条目只留一个，避免二分命中哪条取决于实现。 */
static void table_finish(struct oui_table *t)
{
    int w;

    if (t->n > 1)
        qsort(t->v, (size_t)t->n, sizeof(*t->v), cmp_entry);
    if (t->n < 2)
        return;
    w = 1;
    for (int i = 1; i < t->n; i++) {
        if (t->v[i].prefix != t->v[w - 1].prefix)
            t->v[w++] = t->v[i];
    }
    t->n = w;
}

static int db_finish(struct oui_db *db)
{
    int total = 0;

    for (int i = 0; i < OUI_TAB_N; i++) {
        table_finish(&db->tab[i]);
        total += db->tab[i].n;
    }
    db->total = total;
    return 0;
}

struct oui_db *oui_db_open(const char *path)
{
    FILE *f;
    struct oui_db *db;
    char line[OUI_LINE_MAX];

    if (!path || !*path)
        return NULL;
    f = fopen(path, "r");
    if (!f)
        return NULL;
    db = calloc(1, sizeof(*db));
    if (!db) {
        fclose(f);
        return NULL;
    }
    while (fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);

        if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
            int c;

            /* 超长行：吃掉剩余部分后整行跳过，不把半行当有效数据。 */
            while ((c = fgetc(f)) != EOF && c != '\n')
                ;
            continue;
        }
        if (parse_line(db, line) < 0) {
            fclose(f);
            oui_db_close(db);
            return NULL;
        }
    }
    if (ferror(f)) {
        fclose(f);
        oui_db_close(db);
        return NULL;
    }
    fclose(f);
    db_finish(db);
    return db;
}

void oui_db_close(struct oui_db *db)
{
    if (!db)
        return;
    for (int i = 0; i < OUI_TAB_N; i++)
        free(db->tab[i].v);
    free(db->pool.s);
    free(db);
}

int oui_db_count(const struct oui_db *db)
{
    return db ? db->total : 0;
}

static int mac_parse(const char *s, uint8_t mac[6])
{
    size_t len;

    if (!s)
        return 0;
    len = strlen(s);
    if (len == 12) {
        for (int i = 0; i < 6; i++) {
            int hi = hexval((unsigned char)s[i * 2]);
            int lo = hexval((unsigned char)s[i * 2 + 1]);

            if (hi < 0 || lo < 0)
                return 0;
            mac[i] = (uint8_t)((hi << 4) | lo);
        }
        return 1;
    }
    if (len == 17) {
        char sep = s[2];

        if (sep != ':' && sep != '-')
            return 0;
        for (int i = 0; i < 6; i++) {
            int hi, lo;

            if (i > 0 && s[i * 3 - 1] != sep)
                return 0;
            hi = hexval((unsigned char)s[i * 3]);
            lo = hexval((unsigned char)s[i * 3 + 1]);
            if (hi < 0 || lo < 0)
                return 0;
            mac[i] = (uint8_t)((hi << 4) | lo);
        }
        return 1;
    }
    return 0;
}

static const struct oui_entry *table_find(const struct oui_table *t,
                                          uint64_t key)
{
    int lo = 0, hi = t->n - 1;

    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;

        if (t->v[mid].prefix == key)
            return &t->v[mid];
        if (t->v[mid].prefix < key)
            lo = mid + 1;
        else
            hi = mid - 1;
    }
    return NULL;
}

int oui_lookup_str(const struct oui_db *db, const char *mac_str,
                   struct oui_info *out)
{
    uint8_t mac[6];
    const struct oui_entry *e = NULL;
    uint64_t key;

    if (out) {
        out->status = OUI_NONE;
        out->mfg = NULL;
        out->raw = NULL;
    }
    if (!mac_parse(mac_str, mac))
        return OUI_NONE;

    /* 随机（本地管理）MAC 优先：即使库没加载也能标出来。组播位为 1 的
     * 地址不是随机 MAC，交给正常查表。 */
    if ((mac[0] & 0x02) && !(mac[0] & 0x01)) {
        if (out) {
            out->status = OUI_RANDOMIZED;
            out->mfg = "Randomized MAC";
            out->raw = "";
        }
        return OUI_RANDOMIZED;
    }
    if (!db) {
        if (out)
            out->status = OUI_NONE;
        return OUI_NONE;
    }

    /* 36-bit → 28-bit → 24-bit：最长前缀优先。 */
    key = ((uint64_t)mac[0] << 28) | ((uint64_t)mac[1] << 20) |
          ((uint64_t)mac[2] << 12) | ((uint64_t)mac[3] << 4) |
          (uint64_t)(mac[4] >> 4);
    e = table_find(&db->tab[OUI_TAB_36], key);
    if (!e) {
        key = ((uint64_t)mac[0] << 20) | ((uint64_t)mac[1] << 12) |
              ((uint64_t)mac[2] << 4) | (uint64_t)(mac[3] >> 4);
        e = table_find(&db->tab[OUI_TAB_28], key);
    }
    if (!e) {
        key = ((uint64_t)mac[0] << 16) | ((uint64_t)mac[1] << 8) |
              (uint64_t)mac[2];
        e = table_find(&db->tab[OUI_TAB_24], key);
    }
    if (!e)
        return OUI_NONE;

    if (out) {
        out->status = OUI_HIT;
        out->mfg = db->pool.s + e->mfg;
        out->raw = db->pool.s + e->raw;
    }
    return OUI_HIT;
}
