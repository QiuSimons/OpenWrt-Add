/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 虚拟身份池实现。设计说明见 identity.h。
 */
#include "identity.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

struct id_ent {
    uint8_t  used;
    uint8_t  ipver;
    uint8_t  addr[16];
    char     kind[IDPOOL_KIND_MAX];
    char     val[IDPOOL_VAL_MAX];
    uint16_t app;
    int64_t  first_ms;
    int64_t  last_ms;
    uint32_t hits;
};

static struct id_ent *g_slots;
static int g_size;
static uint64_t g_ttl = IDPOOL_DEFAULT_TTL_MS;
static int g_enabled = 1;

/* FNV-1a：键是 16B 地址 + 两个字符串，逐字节散列足够 */
static uint32_t id_hash(uint8_t ipver, const uint8_t addr[16],
                        const char *kind, const char *val)
{
    uint32_t h = 2166136261u;
    h ^= ipver;
    h *= 16777619u;
    for (int i = 0; i < 16; i++) {
        h ^= addr[i];
        h *= 16777619u;
    }
    for (const char *p = kind; *p; p++) {
        h ^= (uint8_t)*p;
        h *= 16777619u;
    }
    h ^= 0x9e;
    h *= 16777619u;
    for (const char *p = val; *p; p++) {
        h ^= (uint8_t)*p;
        h *= 16777619u;
    }
    return h;
}

static int key_eq(const struct id_ent *e, uint8_t ipver, const uint8_t addr[16],
                  const char *kind, const char *val)
{
    if (e->ipver != ipver)
        return 0;
    if (memcmp(e->addr, addr, 16) != 0)
        return 0;
    if (strncmp(e->kind, kind, IDPOOL_KIND_MAX) != 0)
        return 0;
    return strncmp(e->val, val, IDPOOL_VAL_MAX) == 0;
}

void idpool_init(void)
{
    const char *e = getenv("APPDFI_IDENTITY_TTL");
    if (e && *e) {
        long v = strtol(e, NULL, 10);
        /* 下限 1 小时：有人调成 1000ms 等于关掉这个功能，不如显式禁用 */
        if (v >= 3600000L && v <= 30L * 24 * 3600 * 1000)
            g_ttl = (uint64_t)v;
    }
    const char *d = getenv("APPDFI_NO_IDENTITY");
    g_enabled = !(d && *d && *d != '0');
    if (!g_slots) {
        g_slots = calloc(IDPOOL_SLOTS, sizeof(*g_slots));
        if (!g_slots) {
            g_enabled = 0;
            return;
        }
    }
    memset(g_slots, 0, sizeof(*g_slots) * IDPOOL_SLOTS);
    g_size = 0;
}

void idpool_put(uint8_t ipver, const uint8_t addr[16], const char *kind,
                const char *val, uint16_t app, int64_t now_ms)
{
    if (!g_enabled || !g_slots || !addr || !kind || !val ||
        !kind[0] || !val[0])
        return;
    uint32_t h = id_hash(ipver, addr, kind, val) & (IDPOOL_SLOTS - 1);
    for (uint32_t probe = 0; probe < IDPOOL_SLOTS; probe++) {
        struct id_ent *e = &g_slots[h];
        if (!e->used)
            break;
        if (key_eq(e, ipver, addr, kind, val)) {
            e->last_ms = now_ms;
            e->hits++;
            if (app)
                e->app = app;
            return;
        }
        h = (h + 1) & (IDPOOL_SLOTS - 1);
    }
    /* 没有空位：淘汰 last_ms 最旧的（探测到的第一个空闲位之前先扫一遍）。
     * 一次线性扫描 4096 条在 put 频率下可以接受；put 只发生在载荷里真的
     * 出现了账号参数的包上，不是每包都走。 */
    struct id_ent *victim = NULL;
    if (g_size >= IDPOOL_SLOTS) {
        for (int i = 0; i < IDPOOL_SLOTS; i++) {
            if (!g_slots[i].used)
                continue;
            if (!victim || g_slots[i].last_ms < victim->last_ms)
                victim = &g_slots[i];
        }
        if (!victim)
            return;
        h = (uint32_t)(victim - g_slots);
    } else {
        /* 找前面探测遇到的第一个空位：再走一遍探测序列 */
        uint32_t k = id_hash(ipver, addr, kind, val) & (IDPOOL_SLOTS - 1);
        while (g_slots[k].used)
            k = (k + 1) & (IDPOOL_SLOTS - 1);
        h = k;
    }
    struct id_ent *e = &g_slots[h];
    memset(e, 0, sizeof(*e));
    e->used = 1;
    e->ipver = ipver;
    memcpy(e->addr, addr, 16);
    snprintf(e->kind, sizeof(e->kind), "%s", kind);
    snprintf(e->val, sizeof(e->val), "%s", val);
    e->app = app;
    e->first_ms = e->last_ms = now_ms;
    e->hits = 1;
    g_size++;
}

int idpool_flush(int64_t now_ms)
{
    if (!g_slots)
        return 0;
    int n = 0;
    for (int i = 0; i < IDPOOL_SLOTS; i++) {
        struct id_ent *e = &g_slots[i];
        if (!e->used)
            continue;
        if ((uint64_t)(now_ms - e->last_ms) > g_ttl) {
            memset(e, 0, sizeof(*e));
            g_size--;
            n++;
        }
    }
    return n;
}

int idpool_size(void) { return g_size; }

void idpool_reset(void)
{
    if (g_slots)
        memset(g_slots, 0, sizeof(*g_slots) * IDPOOL_SLOTS);
    g_size = 0;
}

struct qctx {
    struct id_ent *e[64];      /* 同地址的身份条数远到不了 64；溢出丢最旧 */
    int n;
};

static void q_collect(struct id_ent *e, void *ud)
{
    struct qctx *q = ud;
    if (q->n < (int)(sizeof(q->e) / sizeof(q->e[0])))
        q->e[q->n++] = e;
}

static int q_cmp(const void *a, const void *b)
{
    const struct id_ent *x = *(const struct id_ent *const *)a;
    const struct id_ent *y = *(const struct id_ent *const *)b;
    if (x->last_ms == y->last_ms)
        return 0;
    return x->last_ms > y->last_ms ? -1 : 1;
}

int idpool_query(uint8_t ipver, const uint8_t addr[16], idpool_cb cb, void *ud)
{
    if (!g_slots || !cb || !addr)
        return 0;
    struct qctx q;
    memset(&q, 0, sizeof(q));
    for (int i = 0; i < IDPOOL_SLOTS; i++) {
        const struct id_ent *e = &g_slots[i];
        if (!e->used || e->ipver != ipver)
            continue;
        if (memcmp(e->addr, addr, 16) != 0)
            continue;
        q_collect((struct id_ent *)e, &q);
    }
    qsort(q.e, (size_t)q.n, sizeof(q.e[0]), q_cmp);
    int delivered = 0;
    for (int i = 0; i < q.n; i++) {
        if (cb(q.e[i]->kind, q.e[i]->val, q.e[i]->app,
               q.e[i]->first_ms, q.e[i]->last_ms, ud) != 0)
            break;
        delivered++;
    }
    return delivered;
}
