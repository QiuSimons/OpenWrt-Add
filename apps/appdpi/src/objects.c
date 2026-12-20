/* SPDX-License-Identifier: GPL-2.0-only */
#include "objects.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "appdpi.h"

/*
 * 存储用 JSON Lines 而不是一个 JSON 文档：
 *
 * - 逐行解析只要按字段名找值，不需要在仓库里养一个 JSON 解析器；
 * - 一行一个对象，坏行只影响那一行，不会让整份配置读不出来；
 * - 追加一行就能加对象，重写整份也简单（成员变更本来就是低频操作）。
 *
 * 字段名写全，不用 t/k/v 之类的缩写——这份文件是给人看的，也可能是
 * 用户手改的，省那几个字节不划算。
 */

#define OBJ_FILE "objects.jsonl"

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

/* 从一行 JSON 里取字符串字段。返回值 1 找到、0 没有、-1 值太长。
 * 只处理我们写出去的形状，不追求通用性。 */
static int json_str_field(const char *line, const char *key, char *out,
                          size_t cap)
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
            switch (*p) {
            case 'n': if (i + 1 < cap) out[i++] = '\n'; break;
            case 't': if (i + 1 < cap) out[i++] = '\t'; break;
            default:  if (i + 1 < cap) out[i++] = *p; break;
            }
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

/* 取整数数字字段 */
static int json_int_field(const char *line, const char *key, int *out)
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
    if (*p < '0' || *p > '9')
        return 0;
    *out = atoi(p);
    return 1;
}

static void json_put_str(FILE *f, const char *s)
{
    fputc('"', f);
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
        case '"':  fputs("\\\"", f); break;
        case '\\': fputs("\\\\", f); break;
        case '\n': fputs("\\n", f); break;
        case '\t': fputs("\\t", f); break;
        case '\r': fputs("\\r", f); break;
        default:
            if (c < 0x20)
                fprintf(f, "\\u%04x", c);
            else
                fputc(c, f);
        }
    }
    fputc('"', f);
}

static struct obj_group *groups_of(struct obj_store *s, int type, int *n,
                                   int *cap)
{
    if (type == OBJ_TYPE_DOMAIN) {
        *n = s->n_domain;
        *cap = s->cap_domain;
        return s->domain;
    }
    *n = s->n_ip;
    *cap = s->cap_ip;
    return s->ip;
}

static void groups_set(struct obj_store *s, int type, struct obj_group *g,
                       int n, int cap)
{
    if (type == OBJ_TYPE_DOMAIN) {
        s->domain = g;
        s->n_domain = n;
        s->cap_domain = cap;
    } else {
        s->ip = g;
        s->n_ip = n;
        s->cap_ip = cap;
    }
}

struct obj_group *obj_find(struct obj_store *s, int type, int id)
{
    int n, cap;
    struct obj_group *g = groups_of(s, type, &n, &cap);

    for (int i = 0; i < n; i++)
        if (g[i].id == id)
            return &g[i];
    return NULL;
}

static int group_append(struct obj_store *s, int type,
                        const struct obj_group *ng)
{
    int n, cap;
    struct obj_group *g = groups_of(s, type, &n, &cap);

    if (n == cap) {
        int ncap = cap ? cap * 2 : 8;
        struct obj_group *p = realloc(g, (size_t)ncap * sizeof(*p));
        if (!p)
            return -1;
        g = p;
        cap = ncap;
    }
    g[n] = *ng;
    groups_set(s, type, g, n + 1, cap);
    return 0;
}

int obj_add_group(struct obj_store *s, int type, const char *name,
                  const char *note)
{
    int n, cap;
    struct obj_group *g = groups_of(s, type, &n, &cap);
    int max_id = 0;

    if (!s || !name || !*name)
        return -1;
    /* 同名不允许：策略按 id 引用，重名只会在界面上骗人 */
    for (int i = 0; i < n; i++) {
        if (!strcmp(g[i].name, name))
            return -1;
        if (g[i].id > max_id)
            max_id = g[i].id;
    }

    struct obj_group ng;
    memset(&ng, 0, sizeof(ng));
    ng.id = max_id + 1;
    snprintf(ng.name, sizeof(ng.name), "%s", name);
    snprintf(ng.note, sizeof(ng.note), "%s", note ? note : "");

    if (group_append(s, type, &ng) != 0)
        return -1;
    return ng.id;
}

int obj_remove_group(struct obj_store *s, int type, int id)
{
    int n, cap;
    struct obj_group *g = groups_of(s, type, &n, &cap);

    for (int i = 0; i < n; i++) {
        if (g[i].id != id)
            continue;
        free(g[i].members);
        memmove(&g[i], &g[i + 1], (size_t)(n - i - 1) * sizeof(*g));
        groups_set(s, type, g, n - 1, cap);
        return 0;
    }
    return -1;
}

int obj_rename_group(struct obj_store *s, int type, int id, const char *name)
{
    int n, cap;
    struct obj_group *g = groups_of(s, type, &n, &cap);

    if (!name || !*name)
        return -1;
    for (int i = 0; i < n; i++) {
        if (g[i].id != id && !strcmp(g[i].name, name))
            return -1;   /* 撞名 */
        if (g[i].id == id)
            snprintf(g[i].name, sizeof(g[i].name), "%s", name);
    }
    return obj_find(s, type, id) ? 0 : -1;
}

static int member_index(const struct obj_group *g, const char *value)
{
    for (int i = 0; i < g->n_members; i++)
        if (!strcmp(g->members[i].value, value))
            return i;
    return -1;
}

int obj_add_member(struct obj_store *s, int type, int id, const char *value,
                   const char *note)
{
    struct obj_group *g = obj_find(s, type, id);

    if (!g || !value || !*value)
        return -1;

    int i = member_index(g, value);
    if (i >= 0) {
        /* 已存在就更新备注，与 系统管理接口 table addip 的覆盖语义一致 */
        snprintf(g->members[i].note, sizeof(g->members[i].note), "%s",
                 note ? note : "");
        return 0;
    }

    if (g->n_members == g->cap_members) {
        int ncap = g->cap_members ? g->cap_members * 2 : 16;
        struct obj_member *p = realloc(g->members,
                                       (size_t)ncap * sizeof(*p));
        if (!p)
            return -1;
        g->members = p;
        g->cap_members = ncap;
    }
    snprintf(g->members[g->n_members].value, OBJ_VALUE_MAX, "%s", value);
    snprintf(g->members[g->n_members].note, OBJ_NOTE_MAX, "%s",
             note ? note : "");
    /* IP 表成员在装载时就编译成二进制：数据面按位比较，不再逐条
     * inet_pton。域名组不参与地址匹配，留 ok=0 即可 */
    if (type == OBJ_TYPE_IP)
        g->members[g->n_members].cidr_ok = (uint8_t)appdpi_cidr4_compile(
            g->members[g->n_members].value, &g->members[g->n_members].cidr_net,
            &g->members[g->n_members].cidr_mask);
    g->n_members++;
    return 0;
}

int obj_remove_member(struct obj_store *s, int type, int id, const char *value)
{
    struct obj_group *g = obj_find(s, type, id);

    if (!g || !value)
        return -1;
    int i = member_index(g, value);
    if (i < 0)
        return -1;
    memmove(&g->members[i], &g->members[i + 1],
            (size_t)(g->n_members - i - 1) * sizeof(*g->members));
    g->n_members--;
    return 0;
}

const char *obj_type_name(int type)
{
    return type == OBJ_TYPE_DOMAIN ? "domain" : "ip";
}

static int parse_type(const char *s)
{
    if (s && !strcmp(s, "domain"))
        return OBJ_TYPE_DOMAIN;
    return OBJ_TYPE_IP;
}

struct obj_store *obj_load(const char *dir)
{
    struct obj_store *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    snprintf(s->dir, sizeof(s->dir), "%s", dir);

    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, OBJ_FILE);
    if (n < 0 || (size_t)n >= sizeof(path))
        goto out;

    FILE *f = fopen(path, "r");
    if (!f)
        goto out;   /* 还没建过库，返回空库 */

    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char kind[16];
        char type[16];
        int id = 0;

        if (!strchr(line, '}'))
            continue;   /* 半行：崩溃留下的残迹 */
        if (json_str_field(line, "kind", kind, sizeof(kind)) != 1)
            continue;
        if (json_str_field(line, "type", type, sizeof(type)) != 1)
            continue;
        if (!json_int_field(line, "id", &id) || id <= 0)
            continue;

        int t = parse_type(type);

        if (!strcmp(kind, "group")) {
            char name[OBJ_NAME_MAX], note[OBJ_NOTE_MAX];
            if (json_str_field(line, "name", name, sizeof(name)) != 1)
                continue;
            if (json_str_field(line, "note", note, sizeof(note)) != 1)
                note[0] = '\0';

            struct obj_group ng;
            memset(&ng, 0, sizeof(ng));
            ng.id = id;
            snprintf(ng.name, sizeof(ng.name), "%s", name);
            snprintf(ng.note, sizeof(ng.note), "%s", note);
            group_append(s, t, &ng);
        } else if (!strcmp(kind, "member")) {
            char value[OBJ_VALUE_MAX], note[OBJ_NOTE_MAX];
            if (json_str_field(line, "value", value, sizeof(value)) != 1)
                continue;
            if (json_str_field(line, "note", note, sizeof(note)) != 1)
                note[0] = '\0';
            obj_add_member(s, t, id, value, note);
        }
    }
    fclose(f);
out:
    return s;
}

void obj_free(struct obj_store *s)
{
    if (!s)
        return;
    for (int i = 0; i < s->n_ip; i++)
        free(s->ip[i].members);
    for (int i = 0; i < s->n_domain; i++)
        free(s->domain[i].members);
    free(s->ip);
    free(s->domain);
    free(s);
}

int obj_save(struct obj_store *s)
{
    if (!s)
        return -1;
    if (mkdir_p(s->dir) != 0)
        return -1;

    char path[512], tmp[512];
    int n = snprintf(path, sizeof(path), "%s/%s", s->dir, OBJ_FILE);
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

    for (int t = 0; t < 2; t++) {
        int cnt, cap;
        struct obj_group *g = groups_of(s, t, &cnt, &cap);

        for (int i = 0; i < cnt; i++) {
            fputs("{\"kind\":\"group\",\"type\":", f);
            json_put_str(f, obj_type_name(t));
            fprintf(f, ",\"id\":%d,\"name\":", g[i].id);
            json_put_str(f, g[i].name);
            fputs(",\"note\":", f);
            json_put_str(f, g[i].note);
            fputs("}\n", f);

            for (int k = 0; k < g[i].n_members; k++) {
                fputs("{\"kind\":\"member\",\"type\":", f);
                json_put_str(f, obj_type_name(t));
                fprintf(f, ",\"id\":%d,\"value\":", g[i].id);
                json_put_str(f, g[i].members[k].value);
                fputs(",\"note\":", f);
                json_put_str(f, g[i].members[k].note);
                fputs("}\n", f);
            }
        }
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
