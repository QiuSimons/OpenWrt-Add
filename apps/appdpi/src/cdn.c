/* CDN 服务商识别：域名 → CDN 服务商。
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * 数据来自 nali 的 cdn.yml（4ft35t/cdn），由 tools/cdn_convert.py 转成本文件
 * 读的纯文本：
 *
 *   s <TAB> 服务商名 <TAB> 域名后缀
 *   r <TAB> 服务商名 <TAB> 正则
 *
 * 查找规则与 nali 的 parseBaseCname 一致：把域名按点逐级截短，每一级先做后缀
 * 精确匹配；都没中再对**完整域名**逐条跑正则（nali 也是 MatchString 不锚定）。
 */
#include "cdn.h"

#include <ctype.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CDN_MAX_LINE 512

struct cdn_entry {
    char    *key;      /* 后缀或正则文本 */
    char    *name;
    regex_t  re;
    int      is_regex;
};

struct cdn_db {
    struct cdn_entry *v;
    int               n;
    int               cap;
};

static char *dup_tolower(const char *s)
{
    size_t  len = strlen(s);
    char   *out = malloc(len + 1);
    size_t  i;

    if (!out)
        return NULL;
    for (i = 0; i < len; i++)
        out[i] = (char)tolower((unsigned char)s[i]);
    out[len] = '\0';
    return out;
}

static int push(struct cdn_db *db, char *name, char *key, int is_regex)
{
    struct cdn_entry *e;

    if (db->n == db->cap) {
        int               cap = db->cap ? db->cap * 2 : 64;
        struct cdn_entry *v = realloc(db->v, (size_t)cap * sizeof(*v));

        if (!v)
            return -1;
        db->v = v;
        db->cap = cap;
    }
    e = &db->v[db->n];
    memset(e, 0, sizeof(*e));
    e->key = key;
    e->name = name;
    e->is_regex = is_regex;
    if (is_regex) {
        if (regcomp(&e->re, key, REG_EXTENDED | REG_ICASE | REG_NOSUB) != 0) {
            free(name);
            free(key);
            return 1; /* 非法正则跳过，不算整体失败 */
        }
    }
    db->n++;
    return 0;
}

struct cdn_db *cdn_db_open(const char *path)
{
    FILE        *f;
    struct cdn_db *db;
    char         line[CDN_MAX_LINE];

    if (!path)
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
        char *p = line;
        char *name;
        char *key;
        char *end;

        /* 注释与空行 */
        if (*p == '#' || *p == '\n' || *p == '\0')
            continue;
        if (*p != 's' && *p != 'r')
            continue;
        p++;
        if (*p != '\t')
            continue;
        p++;
        name = p;
        key = strchr(p, '\t');
        if (!key)
            continue;
        *key++ = '\0';
        end = key + strlen(key);
        while (end > key && (end[-1] == '\n' || end[-1] == '\r'))
            *--end = '\0';
        if (*key == '\0')
            continue;
        {
            char *nm = strdup(name);
            char *k = dup_tolower(key);
            int   r;

            if (!nm || !k) {
                free(nm);
                free(k);
                continue;
            }
            r = push(db, nm, k, line[0] == 'r');
            if (r != 0 && r < 0) {
                free(nm);
                free(k);
                break;
            }
        }
    }
    fclose(f);
    return db;
}

void cdn_db_close(struct cdn_db *db)
{
    int i;

    if (!db)
        return;
    for (i = 0; i < db->n; i++) {
        if (db->v[i].is_regex)
            regfree(&db->v[i].re);
        free(db->v[i].key);
        free(db->v[i].name);
    }
    free(db->v);
    free(db);
}

int cdn_db_count(const struct cdn_db *db)
{
    return db ? db->n : 0;
}

const char *cdn_lookup(const struct cdn_db *db, const char *domain)
{
    char *low;
    int   i;
    size_t off;
    const char *hit = NULL;

    if (!db || !domain || *domain == '\0')
        return NULL;
    low = dup_tolower(domain);
    if (!low)
        return NULL;

    /* 后缀精确匹配：example.cdn.com → cdn.com → com */
    for (off = 0; low[off]; off = strchr(low + off, '.') ? (size_t)(strchr(low + off, '.') - low) + 1 : strlen(low)) {
        for (i = 0; i < db->n; i++) {
            if (!db->v[i].is_regex && strcmp(db->v[i].key, low + off) == 0) {
                hit = db->v[i].name;
                goto out;
            }
        }
        if (!strchr(low + off, '.'))
            break;
    }

    /* 正则兜底：对完整域名不锚定匹配，与 nali 一致 */
    for (i = 0; i < db->n; i++) {
        if (db->v[i].is_regex && regexec(&db->v[i].re, low, 0, NULL, 0) == 0) {
            hit = db->v[i].name;
            break;
        }
    }
out:
    free(low);
    return hit;
}
