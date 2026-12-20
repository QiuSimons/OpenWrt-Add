/* SPDX-License-Identifier: GPL-2.0-only */
#include "urlpack.h"
#include "appdpi.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define URLPACK_MAGIC "#!appdpi-urlpack v1"
#define URLPACK_MAX_ENTRIES 65535u
/* 主域名上限取 DNS 名字上限，name/类别按生成器的字段上限再放宽一点。
 * 这些只是防脏文件的硬边界：真正的长度由生成期保证，这里超了就是坏文件。 */
#define URLPACK_MAX_MAIN 253
#define URLPACK_MAX_NAME 128
#define URLPACK_MAX_CAT  96

struct urlpack {
    char    *buf;        /* 整份文件（就地切分，指向它的都是稳定指针） */
    char    *version;
    uint32_t n;          /* 条目数 */
    uint32_t cap;        /* ent 的容量 */
    struct urlpack_ent *ent;
    uint32_t *hash;      /* DOMAIN 后缀表：开放寻址，值 = 条目下标 + 1 */
    uint32_t mask;
    uint32_t *full_hash; /* FULL 精确表：同上 */
    uint32_t fmask;
    uint32_t *kw;        /* KEYWORD：条目下标数组，线性子串匹配 */
    uint32_t nkw;
    uint32_t kw_cap;
};

static uint32_t hash_str(const char *s)
{
    /* FNV-1a：域名库只在启动建表一次、查询每流一次，不需要抗碰撞的哈希；
     * 要的是短、稳、不依赖实现细节。 */
    uint32_t h = 2166136261u;
    for (; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 16777619u;
    }
    return h;
}

static void lower_copy(char *dst, const char *src, size_t cap)
{
    size_t i = 0;
    for (; src[i] && i + 1 < cap; i++)
        dst[i] = (char)tolower((unsigned char)src[i]);
    dst[i] = '\0';
    while (i > 0 && dst[i - 1] == '.')
        dst[--i] = '\0';
}

static int ent_valid(const char *main, const char *name, const char *cat)
{
    size_t m = strlen(main), n = strlen(name), c = strlen(cat);
    if (m == 0 || m > URLPACK_MAX_MAIN)
        return 0;
    if (n == 0 || n > URLPACK_MAX_NAME)
        return 0;
    if (c > URLPACK_MAX_CAT)
        return 0;
    /* 只收小写 ASCII/punycode：大写会让同一个域名在哈希表里变成两条 */
    for (size_t i = 0; i < m; i++) {
        unsigned char ch = (unsigned char)main[i];
        if (!(ch == '.' || ch == '-' || ch == '_' ||
              (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z')))
            return 0;
    }
    return 1;
}

/* KEYWORD 规则：子串，允许可打印 ASCII（不含空格/TAB），长度上限防脏文件。
 * 关键字不参与域名归并，不做小写之外的规整。 */
static int kw_valid(const char *kw)
{
    size_t n = strlen(kw);
    if (n == 0 || n > 64)
        return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char ch = (unsigned char)kw[i];
        if (ch < 0x21 || ch > 0x7e)
            return 0;
    }
    return 1;
}

/* 把一行切成最多 max 个 TAB 字段；返回字段数 */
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

static char *trim(char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        s++;
    size_t n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' ||
                 s[n - 1] == '\n'))
        s[--n] = '\0';
    return s;
}

static int hash_insert(struct urlpack *u, uint32_t idx, uint32_t *tab,
                       uint32_t mask)
{
    uint32_t h = hash_str(u->ent[idx].main) & mask;
    for (uint32_t i = 0; i <= mask; i++) {
        uint32_t slot = (h + i) & mask;
        if (tab[slot] == 0) {
            tab[slot] = idx + 1;
            return 0;
        }
        if (!strcmp(u->ent[tab[slot] - 1].main, u->ent[idx].main))
            return -1;   /* 同一类型内键重复 */
    }
    return -1;
}

/* 类别表：cat_id -> 类别名（指向文件缓冲，不另拷贝） */
struct cat_ent {
    uint16_t id;
    char    *name;
};

static const char *cat_lookup(const struct cat_ent *cats, uint32_t n,
                              uint32_t id)
{
    for (uint32_t i = 0; i < n; i++)
        if (cats[i].id == id)
            return cats[i].name;
    return NULL;
}

struct urlpack *urlpack_load(const char *path, char *err, size_t errlen)
{
    FILE *fp = NULL;
    struct urlpack *u = NULL;
    struct cat_ent cats[512];
    uint32_t n_cats = 0;
    long fsz;
    char *buf = NULL;
    uint32_t cap = 0;
    int sect = 0;   /* 0 头 1 meta 2 cats 3 urls */
    uint32_t declared_keys = 0;
    int have_magic = 0;

    if (err && errlen)
        err[0] = '\0';

    fp = fopen(path, "rb");
    if (!fp) {
        if (err && errlen)
            snprintf(err, errlen, "打不开 %s", path);
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (fsz = ftell(fp)) <= 0 ||
        fseek(fp, 0, SEEK_SET) != 0) {
        if (err && errlen)
            snprintf(err, errlen, "读不了 %s 的大小", path);
        fclose(fp);
        return NULL;
    }
    buf = malloc((size_t)fsz + 1);
    if (!buf) {
        if (err && errlen)
            snprintf(err, errlen, "内存不足（%ld 字节）", fsz);
        fclose(fp);
        return NULL;
    }
    if (fread(buf, 1, (size_t)fsz, fp) != (size_t)fsz) {
        if (err && errlen)
            snprintf(err, errlen, "读 %s 不完整", path);
        fclose(fp);
        free(buf);
        return NULL;
    }
    fclose(fp);
    buf[fsz] = '\0';

    u = calloc(1, sizeof(*u));
    if (!u) {
        if (err && errlen)
            snprintf(err, errlen, "内存不足");
        free(buf);
        return NULL;
    }
    u->buf = buf;

    char *p = buf;
    while (p && *p) {
        char *nl = strchr(p, '\n');
        char *line = p;
        if (nl) {
            *nl = '\0';
            p = nl + 1;
        } else {
            p = NULL;
        }
        line = trim(line);
        if (*line == '\0')
            continue;
        if (*line == '#') {
            if (!have_magic && !strcmp(line, URLPACK_MAGIC))
                have_magic = 1;
            continue;
        }
        if (*line == '[') {
            if (!strcmp(line, "[meta]"))
                sect = 1;
            else if (!strcmp(line, "[cats]"))
                sect = 2;
            else if (!strcmp(line, "[urls]"))
                sect = 3;
            else {
                if (err && errlen)
                    snprintf(err, errlen, "未知段 %s", line);
                goto fail;
            }
            continue;
        }
        if (!have_magic) {
            if (err && errlen)
                snprintf(err, errlen, "不是 appdpi-urlpack（缺魔数行）");
            goto fail;
        }

        char *f[4];
        if (sect == 1) {
            if (split_tabs(line, f, 2) < 2)
                continue;
            if (!strcmp(f[0], "version"))
                u->version = trim(f[1]);
            else if (!strcmp(f[0], "keys"))
                declared_keys = (uint32_t)strtoul(f[1], NULL, 10);
        } else if (sect == 2) {
            if (split_tabs(line, f, 2) < 2 || n_cats >= 512)
                continue;
            cats[n_cats].id = (uint16_t)strtoul(trim(f[0]), NULL, 10);
            cats[n_cats].name = trim(f[1]);
            n_cats++;
        } else if (sect == 3) {
            if (split_tabs(line, f, 3) < 3)
                continue;
            if (u->n >= URLPACK_MAX_ENTRIES) {
                if (err && errlen)
                    snprintf(err, errlen, "条目超过上限 %u", URLPACK_MAX_ENTRIES);
                goto fail;
            }
            if (u->n == u->cap) {
                uint32_t ncap = u->cap ? u->cap * 2 : 4096;
                struct urlpack_ent *ne = realloc(u->ent, ncap * sizeof(*ne));
                if (!ne) {
                    if (err && errlen)
                        snprintf(err, errlen, "条目表内存不足");
                    goto fail;
                }
                u->ent = ne;
                u->cap = ncap;
            }
            char *raw = trim(f[0]);
            char *name = trim(f[1]);
            uint32_t cid = (uint32_t)strtoul(trim(f[2]), NULL, 10);
            /* 规则类型前缀：与 v2fly/domain-list-community 的语法对齐。
             * 不带前缀的裸域名是后缀匹配（原有语义，不变）。 */
            uint8_t type = URLPACK_TYPE_DOMAIN;
            char *main = raw;
            if (!strncmp(raw, "full:", 5)) {
                type = URLPACK_TYPE_FULL;
                main = raw + 5;
            } else if (!strncmp(raw, "keyword:", 8)) {
                type = URLPACK_TYPE_KEYWORD;
                main = raw + 8;
            }
            const char *cname = cat_lookup(cats, n_cats, cid);
            if (!cname) {
                if (err && errlen)
                    snprintf(err, errlen, "条目 %s 的类别 %u 不在 [cats] 里",
                             main, cid);
                goto fail;
            }
            if (type == URLPACK_TYPE_KEYWORD) {
                if (!kw_valid(main)) {
                    if (err && errlen)
                        snprintf(err, errlen, "关键字条目 %s 非法", main);
                    goto fail;
                }
            } else if (!ent_valid(main, name, cname ? cname : "")) {
                if (err && errlen)
                    snprintf(err, errlen, "条目 %s 字段非法", main);
                goto fail;
            }
            u->ent[u->n].main = main;
            u->ent[u->n].name = name;
            u->ent[u->n].cat = cname;
            u->ent[u->n].cat_id = (uint16_t)cid;
            u->ent[u->n].type = type;
            u->n++;
        }
    }

    if (!have_magic) {
        if (err && errlen)
            snprintf(err, errlen, "不是 appdpi-urlpack（缺魔数行）");
        goto fail;
    }
    if (u->n == 0) {
        if (err && errlen)
            snprintf(err, errlen, "[urls] 段是空的");
        goto fail;
    }
    if (declared_keys && declared_keys != u->n) {
        if (err && errlen)
            snprintf(err, errlen, "meta 声明 %u 条，实际 %u 条",
                     declared_keys, u->n);
        goto fail;
    }

    /* 按类型分表：DOMAIN 走后缀哈希，FULL 走精确哈希，KEYWORD 走数组。
     * 三张表分开建，查询时各自命中即返回。 */
    uint32_t n_dom = 0, n_full = 0, n_kw = 0;
    for (uint32_t i = 0; i < u->n; i++) {
        if (u->ent[i].type == URLPACK_TYPE_FULL)
            n_full++;
        else if (u->ent[i].type == URLPACK_TYPE_KEYWORD)
            n_kw++;
        else
            n_dom++;
    }
    if (n_dom) {
        cap = 16;
        while (cap < n_dom * 2)
            cap <<= 1;
        u->hash = calloc(cap, sizeof(*u->hash));
        if (!u->hash) {
            if (err && errlen)
                snprintf(err, errlen, "哈希表内存不足");
            goto fail;
        }
        u->mask = cap - 1;
    }
    if (n_full) {
        cap = 16;
        while (cap < n_full * 2)
            cap <<= 1;
        u->full_hash = calloc(cap, sizeof(*u->full_hash));
        if (!u->full_hash) {
            if (err && errlen)
                snprintf(err, errlen, "哈希表内存不足");
            goto fail;
        }
        u->fmask = cap - 1;
    }
    if (n_kw) {
        u->kw = malloc(n_kw * sizeof(*u->kw));
        if (!u->kw) {
            if (err && errlen)
                snprintf(err, errlen, "关键字表内存不足");
            goto fail;
        }
        u->kw_cap = n_kw;
    }
    for (uint32_t i = 0; i < u->n; i++) {
        if (u->ent[i].type == URLPACK_TYPE_FULL) {
            if (hash_insert(u, i, u->full_hash, u->fmask) != 0) {
                if (err && errlen)
                    snprintf(err, errlen, "精确域名重复：%s", u->ent[i].main);
                goto fail;
            }
        } else if (u->ent[i].type == URLPACK_TYPE_KEYWORD) {
            u->kw[u->nkw++] = i;
        } else if (hash_insert(u, i, u->hash, u->mask) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "主域名重复：%s", u->ent[i].main);
            goto fail;
        }
    }

    /* [urls] 必须分三段升序（DOMAIN、FULL、KEYWORD 各段内升序）：生成器
     * 保证，这里核对一次——顺序错了不影响查询，但说明文件被手改过。 */
    uint8_t prev_type = URLPACK_TYPE_DOMAIN;
    const char *prev = NULL;
    for (uint32_t i = 0; i < u->n; i++) {
        const struct urlpack_ent *e = &u->ent[i];
        if (e->type < prev_type) {
            if (err && errlen)
                snprintf(err, errlen, "[urls] 规则类型顺序错误（%s 出现在前面）",
                         e->main);
            goto fail;
        }
        if (e->type != prev_type || prev == NULL) {
            prev_type = e->type;
            prev = e->main;
            continue;
        }
        if (strcmp(prev, e->main) > 0) {
            if (err && errlen)
                snprintf(err, errlen, "[urls] 未按键升序（%s 在 %s 之后）",
                         e->main, prev);
            goto fail;
        }
        prev = e->main;
    }

    return u;

fail:
    urlpack_free(u);
    return NULL;
}

void urlpack_free(struct urlpack *u)
{
    if (!u)
        return;
    free(u->buf);
    free(u->ent);
    free(u->hash);
    free(u->full_hash);
    free(u->kw);
    free(u);
}

uint32_t urlpack_count(const struct urlpack *u)
{
    return u ? u->n : 0;
}

const char *urlpack_version(const struct urlpack *u)
{
    return (u && u->version) ? u->version : "";
}

const struct urlpack_ent *urlpack_entry(const struct urlpack *u, uint32_t idx)
{
    if (!u || idx >= u->n)
        return NULL;
    return &u->ent[idx];
}

static int32_t lookup_tab(const struct urlpack *u, const char *host,
                          const uint32_t *tab, uint32_t mask)
{
    uint32_t h = hash_str(host) & mask;
    for (uint32_t i = 0; i <= mask; i++) {
        uint32_t slot = (h + i) & mask;
        if (tab[slot] == 0)
            return -1;
        const struct urlpack_ent *e = &u->ent[tab[slot] - 1];
        if (!strcmp(e->main, host))
            return (int32_t)(tab[slot] - 1);
    }
    return -1;
}

static int32_t lookup_exact(const struct urlpack *u, const char *host)
{
    if (!u->hash)
        return -1;
    return lookup_tab(u, host, u->hash, u->mask);
}

static int32_t lookup_full(const struct urlpack *u, const char *host)
{
    if (!u->full_hash)
        return -1;
    return lookup_tab(u, host, u->full_hash, u->fmask);
}

int32_t urlpack_match(const struct urlpack *u, const char *host)
{
    char buf[256];
    const char *p;

    if (!u || !u->n || !host || !*host)
        return -1;
    lower_copy(buf, host, sizeof(buf));
    if (!buf[0])
        return -1;

    /* 1. FULL 精确匹配优先：它比后缀更具体，`full:www.example.com` 不应
     *    被 example.com 的后缀条目抢先。 */
    {
        int32_t idx = lookup_full(u, buf);
        if (idx >= 0)
            return idx;
    }

    /* 2. DOMAIN 从完整主机名开始，逐段去掉最左 label。命中即最长后缀；
     *    点边界由「只在点上回退」保证。 */
    for (p = buf; *p; ) {
        int32_t idx = lookup_exact(u, p);
        if (idx >= 0)
            return idx;
        const char *dot = strchr(p, '.');
        if (!dot)
            break;
        p = dot + 1;
    }

    /* 3. KEYWORD 子串匹配（v2fly 的 keyword 规则）。条目很少，线性扫。 */
    for (uint32_t k = 0; k < u->nkw; k++) {
        const struct urlpack_ent *e = &u->ent[u->kw[k]];
        if (strstr(buf, e->main))
            return (int32_t)u->kw[k];
    }
    return -1;
}
