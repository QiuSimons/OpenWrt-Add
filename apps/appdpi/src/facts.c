/* SPDX-License-Identifier: GPL-2.0-only */
#include "facts.h"
#include "flow.h"

#include <stdlib.h>
#include <string.h>

#define FACT_HASH_EMPTY 0u
#define FACT_HASH_TOMB  UINT32_MAX
#define APP_SLOT_EMPTY  0u
#define APP_SLOT_TOMB   UINT32_MAX

struct fact_node {
    struct fact f;
    uint32_t prev;      /* LRU，UINT32_MAX = 无 */
    uint32_t next;      /* LRU 或空闲链 */
    uint32_t gen;       /* 本轮活跃投影的代号 */
    uint8_t  used;
};

/* 已结算事实按应用计数。容量满时先用它判断哪些应用已经超过保底 2 条，
 * 避免全局最旧淘汰把古早应用整体挤掉。 */
struct app_slot {
    uint32_t key;       /* app_id + 1；0=空，UINT32_MAX=墓碑 */
    uint32_t count;
};

struct facts {
    uint32_t cap;
    uint32_t n;
    uint32_t head;      /* LRU 最新 */
    uint32_t tail;      /* LRU 最旧 */
    uint32_t free_head; /* 空闲链，UINT32_MAX = 无 */
    struct fact_node *nodes;
    uint32_t *hash;     /* flow_id -> node 下标 + 1；FACT_HASH_TOMB 为删除标记 */
    uint32_t hcap;
    uint32_t tombstones;
    uint32_t *rhash;    /* 关系键 (ipver,dev,app_id,domain,peer) -> 已结算 node */
    uint32_t rtombstones;
    struct app_slot *apps;  /* 已结算事实的 app_id 计数 */
    uint32_t atombstones;
    uint32_t an;        /* app_slot 占用数 */
    uint64_t evicted;
    uint32_t gen;
};

static uint32_t g_default_cap = FACTS_DEFAULT_CAP;
/* 单应用保留上限：0 = 不限。与显示上限分开设置，但由 --detail-max 驱动。 */
static uint32_t g_per_app_cap;

void facts_set_default_cap(uint32_t cap)
{
    if (cap < FACTS_MIN_CAP)
        cap = FACTS_MIN_CAP;
    if (cap > FACTS_MAX_CAP)
        cap = FACTS_MAX_CAP;
    g_default_cap = cap;
}

uint32_t facts_default_cap(void)
{
    return g_default_cap;
}

void facts_set_per_app_cap(uint32_t cap)
{
    g_per_app_cap = cap;
}

uint32_t facts_per_app_cap(void)
{
    return g_per_app_cap;
}

/* 某个应用允许保留的已结算记录数；0 表示不限。app_id == 0 的流量来自
 * 域名库补判与未分类，数量天然大，放宽到四倍但仍受全局容量约束。 */
static uint32_t app_settled_limit(const struct facts *fs, uint16_t app)
{
    if (g_per_app_cap == 0)
        return 0;
    if (app != 0)
        return g_per_app_cap;
    uint64_t limit = (uint64_t)g_per_app_cap * 4u;

    if (limit > fs->cap)
        limit = fs->cap;
    return (uint32_t)limit;
}

static uint32_t fact_hash_id(uint64_t id)
{
    uint64_t x = id;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return (uint32_t)x;
}

static uint32_t app_hash_id(uint16_t app)
{
    uint32_t x = (uint32_t)app * 0x9e3779b1u;
    x ^= x >> 16;
    x *= 0x85ebca6bu;
    x ^= x >> 13;
    return x;
}

static uint32_t next_pow2(uint32_t v)
{
    uint32_t p = 1;
    while (p < v && p < (1u << 30))
        p <<= 1;
    return p;
}

/* 关系键：ipver + dev + app_id + domain + peer。proto/端口不参与归并，
 * 同一台设备访问同一个应用/域名的多条短连接共享一行。 */
static uint32_t relation_hash_id(const struct fact *f)
{
    uint64_t h = 1469598103934665603ULL;
    size_t alen = f->ipver == 4 ? 4u : 16u;

    h ^= f->ipver;
    h *= 1099511628211ULL;
    h ^= (uint8_t)(f->app_id & 0xffu);
    h *= 1099511628211ULL;
    h ^= (uint8_t)(f->app_id >> 8);
    h *= 1099511628211ULL;
    for (size_t i = 0; i < alen; i++) {
        h ^= f->dev[i];
        h *= 1099511628211ULL;
    }
    for (size_t i = 0; i < alen; i++) {
        h ^= f->peer[i];
        h *= 1099511628211ULL;
    }
    for (size_t i = 0; i < sizeof(f->domain); i++) {
        uint8_t c = (uint8_t)f->domain[i];
        h ^= c;
        h *= 1099511628211ULL;
        if (!c)
            break;
    }
    return (uint32_t)(h ^ (h >> 32));
}

static int relation_eq(const struct fact *a, const struct fact *b)
{
    if (a->ipver != b->ipver || a->app_id != b->app_id)
        return 0;
    size_t alen = a->ipver == 4 ? 4u : 16u;
    if (memcmp(a->dev, b->dev, alen) != 0 ||
        memcmp(a->peer, b->peer, alen) != 0)
        return 0;
    return strncmp(a->domain, b->domain, sizeof(a->domain)) == 0;
}

static void free_list_build(struct facts *fs)
{
    fs->free_head = UINT32_MAX;
    for (uint32_t i = fs->cap; i > 0; i--) {
        uint32_t idx = i - 1;
        fs->nodes[idx].used = 0;
        fs->nodes[idx].next = fs->free_head;
        fs->free_head = idx;
    }
}

struct facts *facts_new(uint32_t cap)
{
    if (cap < FACTS_MIN_CAP)
        cap = FACTS_MIN_CAP;
    if (cap > FACTS_MAX_CAP)
        cap = FACTS_MAX_CAP;
    struct facts *fs = calloc(1, sizeof(*fs));
    if (!fs)
        return NULL;
    fs->cap = cap;
    fs->hcap = next_pow2(cap * 2u);
    fs->nodes = calloc(cap, sizeof(*fs->nodes));
    fs->hash = calloc(fs->hcap, sizeof(*fs->hash));
    fs->rhash = calloc(fs->hcap, sizeof(*fs->rhash));
    fs->apps = calloc(fs->hcap, sizeof(*fs->apps));
    if (!fs->nodes || !fs->hash || !fs->rhash || !fs->apps) {
        free(fs->nodes);
        free(fs->hash);
        free(fs->rhash);
        free(fs->apps);
        free(fs);
        return NULL;
    }
    fs->head = fs->tail = UINT32_MAX;
    fs->gen = 1;
    free_list_build(fs);
    return fs;
}

void facts_free(struct facts *fs)
{
    if (!fs)
        return;
    free(fs->nodes);
    free(fs->hash);
    free(fs->rhash);
    free(fs->apps);
    free(fs);
}

uint32_t facts_capacity(const struct facts *fs) { return fs ? fs->cap : 0; }
uint32_t facts_count(const struct facts *fs) { return fs ? fs->n : 0; }
uint64_t facts_evicted(const struct facts *fs) { return fs ? fs->evicted : 0; }

/* ---------------- flow_id 哈希 ---------------- */

/* 重建哈希。删除只打墓碑，墓碑过多会让查找链变长；这里在插入前按需
 * 重建。n 最多 cap，hcap 至少 2*cap，重建后仍有一半空槽。 */
static void hash_rebuild(struct facts *fs)
{
    memset(fs->hash, 0, (size_t)fs->hcap * sizeof(*fs->hash));
    fs->tombstones = 0;
    for (uint32_t idx = 0; idx < fs->cap; idx++) {
        if (!fs->nodes[idx].used)
            continue;
        uint32_t h = fact_hash_id(fs->nodes[idx].f.flow_id) & (fs->hcap - 1u);
        while (fs->hash[h] != FACT_HASH_EMPTY)
            h = (h + 1u) & (fs->hcap - 1u);
        fs->hash[h] = idx + 1u;
    }
}

static uint32_t hash_find(const struct facts *fs, uint64_t flow_id)
{
    if (!fs || !fs->hcap)
        return UINT32_MAX;
    uint32_t h = fact_hash_id(flow_id) & (fs->hcap - 1u);
    for (uint32_t n = 0; n < fs->hcap; n++) {
        uint32_t v = fs->hash[h];
        if (v == FACT_HASH_EMPTY)
            return UINT32_MAX;
        if (v != FACT_HASH_TOMB) {
            uint32_t idx = v - 1u;
            if (idx < fs->cap && fs->nodes[idx].used &&
                fs->nodes[idx].f.flow_id == flow_id)
                return idx;
        }
        h = (h + 1u) & (fs->hcap - 1u);
    }
    return UINT32_MAX;
}

static void hash_remove(struct facts *fs, uint64_t flow_id)
{
    uint32_t h = fact_hash_id(flow_id) & (fs->hcap - 1u);
    for (uint32_t n = 0; n < fs->hcap; n++) {
        uint32_t v = fs->hash[h];
        if (v == FACT_HASH_EMPTY)
            return;
        if (v != FACT_HASH_TOMB) {
            uint32_t idx = v - 1u;
            if (idx < fs->cap && fs->nodes[idx].used &&
                fs->nodes[idx].f.flow_id == flow_id) {
                fs->hash[h] = FACT_HASH_TOMB;
                fs->tombstones++;
                return;
            }
        }
        h = (h + 1u) & (fs->hcap - 1u);
    }
}

static int hash_insert(struct facts *fs, uint32_t idx)
{
    uint64_t id = fs->nodes[idx].f.flow_id;
    /* 墓碑占比达到四分之一时重建，避免探测链退化。n 本身最多占一半
     * （hcap >= 2*cap），所以用 n+tombstones 到 75% 才需要；不要用
     * (n+tombstones)*2 >= hcap，否则大表满时每次插入都会重建。 */
    if ((uint64_t)(fs->tombstones + fs->n) * 4u >= fs->hcap * 3u ||
        fs->tombstones * 4u >= fs->hcap)
        hash_rebuild(fs);
    uint32_t h = fact_hash_id(id) & (fs->hcap - 1u);
    uint32_t first_tomb = UINT32_MAX;
    for (uint32_t n = 0; n < fs->hcap; n++) {
        uint32_t v = fs->hash[h];
        if (v == FACT_HASH_EMPTY) {
            if (first_tomb != UINT32_MAX) {
                fs->hash[first_tomb] = idx + 1u;
                fs->tombstones--;
            } else {
                fs->hash[h] = idx + 1u;
            }
            return 0;
        }
        if (v == FACT_HASH_TOMB) {
            if (first_tomb == UINT32_MAX)
                first_tomb = h;
        } else {
            uint32_t j = v - 1u;
            if (j == idx) {
                /* 同一槽重复插入：重建后也可能出现，直接替换 */
                fs->hash[h] = idx + 1u;
                return 0;
            }
        }
        h = (h + 1u) & (fs->hcap - 1u);
    }
    return -1;
}

/* ---------------- 关系键哈希（只索引已结算行） ---------------- */

static void rhash_rebuild(struct facts *fs)
{
    memset(fs->rhash, 0, (size_t)fs->hcap * sizeof(*fs->rhash));
    fs->rtombstones = 0;
    for (uint32_t idx = 0; idx < fs->cap; idx++) {
        if (!fs->nodes[idx].used || fs->nodes[idx].f.active)
            continue;
        uint32_t h = relation_hash_id(&fs->nodes[idx].f) & (fs->hcap - 1u);
        while (fs->rhash[h] != FACT_HASH_EMPTY)
            h = (h + 1u) & (fs->hcap - 1u);
        fs->rhash[h] = idx + 1u;
    }
}

static uint32_t rhash_find(const struct facts *fs, const struct fact *f)
{
    if (!fs || !fs->hcap || !f)
        return UINT32_MAX;
    uint32_t h = relation_hash_id(f) & (fs->hcap - 1u);
    for (uint32_t n = 0; n < fs->hcap; n++) {
        uint32_t v = fs->rhash[h];
        if (v == FACT_HASH_EMPTY)
            return UINT32_MAX;
        if (v != FACT_HASH_TOMB) {
            uint32_t idx = v - 1u;
            if (idx < fs->cap && fs->nodes[idx].used &&
                !fs->nodes[idx].f.active &&
                relation_eq(&fs->nodes[idx].f, f))
                return idx;
        }
        h = (h + 1u) & (fs->hcap - 1u);
    }
    return UINT32_MAX;
}

static void rhash_remove(struct facts *fs, uint32_t idx)
{
    if (!fs || !fs->rhash || idx >= fs->cap)
        return;
    const struct fact *f = &fs->nodes[idx].f;
    uint32_t h = relation_hash_id(f) & (fs->hcap - 1u);
    for (uint32_t n = 0; n < fs->hcap; n++) {
        uint32_t v = fs->rhash[h];
        if (v == FACT_HASH_EMPTY)
            return;
        if (v != FACT_HASH_TOMB && v - 1u == idx) {
            fs->rhash[h] = FACT_HASH_TOMB;
            fs->rtombstones++;
            return;
        }
        h = (h + 1u) & (fs->hcap - 1u);
    }
}

static int rhash_insert(struct facts *fs, uint32_t idx)
{
    if (!fs || !fs->rhash || idx >= fs->cap)
        return -1;
    if ((uint64_t)(fs->rtombstones + fs->n) * 4u >= fs->hcap * 3u ||
        fs->rtombstones * 4u >= fs->hcap)
        rhash_rebuild(fs);
    const struct fact *f = &fs->nodes[idx].f;
    uint32_t h = relation_hash_id(f) & (fs->hcap - 1u);
    uint32_t first_tomb = UINT32_MAX;
    for (uint32_t n = 0; n < fs->hcap; n++) {
        uint32_t v = fs->rhash[h];
        if (v == FACT_HASH_EMPTY) {
            if (first_tomb != UINT32_MAX) {
                fs->rhash[first_tomb] = idx + 1u;
                fs->rtombstones--;
            } else {
                fs->rhash[h] = idx + 1u;
            }
            return 0;
        }
        if (v == FACT_HASH_TOMB) {
            if (first_tomb == UINT32_MAX)
                first_tomb = h;
        } else {
            uint32_t j = v - 1u;
            if (j == idx)
                return 0;
            if (j < fs->cap && fs->nodes[j].used &&
                !fs->nodes[j].f.active &&
                relation_eq(&fs->nodes[j].f, f))
                return -1;
        }
        h = (h + 1u) & (fs->hcap - 1u);
    }
    return -1;
}

/* ---------------- 已结算条数的应用计数 ---------------- */

static void apps_rebuild(struct facts *fs)
{
    struct app_slot *fresh = calloc(fs->hcap, sizeof(*fresh));
    if (!fresh)
        return;
    for (uint32_t i = 0; i < fs->hcap; i++) {
        uint32_t key = fs->apps[i].key;
        if (key == APP_SLOT_EMPTY || key == APP_SLOT_TOMB)
            continue;
        uint16_t app = (uint16_t)(key - 1u);
        uint32_t h = app_hash_id(app) & (fs->hcap - 1u);
        while (fresh[h].key != APP_SLOT_EMPTY)
            h = (h + 1u) & (fs->hcap - 1u);
        fresh[h] = fs->apps[i];
    }
    free(fs->apps);
    fs->apps = fresh;
    fs->atombstones = 0;
}

static uint32_t app_count_get(const struct facts *fs, uint16_t app)
{
    if (!fs || !fs->apps)
        return 0;
    uint32_t key = (uint32_t)app + 1u;
    uint32_t h = app_hash_id(app) & (fs->hcap - 1u);
    for (uint32_t n = 0; n < fs->hcap; n++) {
        uint32_t k = fs->apps[h].key;
        if (k == APP_SLOT_EMPTY)
            return 0;
        if (k == key)
            return fs->apps[h].count;
        h = (h + 1u) & (fs->hcap - 1u);
    }
    return 0;
}

static void app_count_add(struct facts *fs, uint16_t app, int delta)
{
    if (!fs || !fs->apps || delta == 0)
        return;
    if (delta > 0 &&
        ((uint64_t)(fs->atombstones + fs->an) * 4u >= fs->hcap * 3u ||
         (uint64_t)fs->atombstones * 4u >= fs->hcap))
        apps_rebuild(fs);
    uint32_t key = (uint32_t)app + 1u;
    uint32_t h = app_hash_id(app) & (fs->hcap - 1u);
    uint32_t first_tomb = UINT32_MAX;
    for (uint32_t n = 0; n < fs->hcap; n++) {
        uint32_t k = fs->apps[h].key;
        if (k == APP_SLOT_EMPTY) {
            if (delta <= 0)
                return;
            if (first_tomb != UINT32_MAX) {
                fs->apps[first_tomb].key = key;
                fs->apps[first_tomb].count = (uint32_t)delta;
                fs->atombstones--;
                fs->an++;
            } else {
                fs->apps[h].key = key;
                fs->apps[h].count = (uint32_t)delta;
                fs->an++;
            }
            return;
        }
        if (k == APP_SLOT_TOMB) {
            if (first_tomb == UINT32_MAX)
                first_tomb = h;
        } else if (k == key) {
            int64_t next = (int64_t)fs->apps[h].count + delta;
            if (next <= 0) {
                fs->apps[h].key = APP_SLOT_TOMB;
                fs->apps[h].count = 0;
                fs->atombstones++;
                fs->an--;
            } else {
                fs->apps[h].count = (uint32_t)next;
            }
            return;
        }
        h = (h + 1u) & (fs->hcap - 1u);
    }
    /* 走到这里说明遇到的全是墓碑且没找到空位：表大小至少 2*cap，
     * 正常不会发生；真要插也只能放弃这次计数。 */
}

/* ---------------- 节点与淘汰 ---------------- */

void facts_clear(struct facts *fs)
{
    if (!fs)
        return;
    memset(fs->hash, 0, (size_t)fs->hcap * sizeof(*fs->hash));
    memset(fs->rhash, 0, (size_t)fs->hcap * sizeof(*fs->rhash));
    memset(fs->apps, 0, (size_t)fs->hcap * sizeof(*fs->apps));
    fs->tombstones = 0;
    fs->rtombstones = 0;
    fs->atombstones = 0;
    fs->an = 0;
    fs->n = 0;
    fs->head = fs->tail = UINT32_MAX;
    fs->gen = 1;
    free_list_build(fs);
}

/* 从 LRU 链摘除，但不改变 used/哈希；调用方决定复用还是释放。 */
static void lru_unlink(struct facts *fs, uint32_t idx)
{
    struct fact_node *n = &fs->nodes[idx];
    if (n->prev != UINT32_MAX)
        fs->nodes[n->prev].next = n->next;
    else
        fs->head = n->next;
    if (n->next != UINT32_MAX)
        fs->nodes[n->next].prev = n->prev;
    else
        fs->tail = n->prev;
    n->prev = n->next = UINT32_MAX;
}

static void lru_push_head(struct facts *fs, uint32_t idx)
{
    struct fact_node *n = &fs->nodes[idx];
    n->prev = UINT32_MAX;
    n->next = fs->head;
    if (fs->head != UINT32_MAX)
        fs->nodes[fs->head].prev = idx;
    else
        fs->tail = idx;
    fs->head = idx;
}

static void lru_touch(struct facts *fs, uint32_t idx)
{
    lru_unlink(fs, idx);
    lru_push_head(fs, idx);
}

static void node_release(struct facts *fs, uint32_t idx)
{
    struct fact_node *n = &fs->nodes[idx];
    if (!n->f.active) {
        rhash_remove(fs, idx);
        app_count_add(fs, n->f.app_id, -1);
    }
    lru_unlink(fs, idx);
    hash_remove(fs, n->f.flow_id);
    n->used = 0;
    n->next = fs->free_head;
    n->prev = UINT32_MAX;
    fs->free_head = idx;
    fs->n--;
}

static uint32_t node_alloc(struct facts *fs)
{
    if (fs->free_head != UINT32_MAX) {
        uint32_t idx = fs->free_head;
        fs->free_head = fs->nodes[idx].next;
        fs->nodes[idx].used = 1;
        fs->nodes[idx].prev = fs->nodes[idx].next = UINT32_MAX;
        return idx;
    }
    return UINT32_MAX;
}

/* 单应用上限触发时，淘汰该应用 last_seen 最旧的已结算记录并释放槽位。
 * 不碰其他应用的记录；调用方已确认该应用的已结算条数达到上限。 */
static int node_evict_app_oldest(struct facts *fs, uint16_t app)
{
    for (uint32_t i = fs->tail; i != UINT32_MAX; i = fs->nodes[i].prev) {
        struct fact_node *n = &fs->nodes[i];

        if (n->f.active || n->f.app_id != app)
            continue;
        node_release(fs, i);
        fs->evicted++;
        return 0;
    }
    return -1;
}

/* 淘汰一条记录并复用它的槽。
 *
 * 从 LRU 尾部（最旧）向头部扫描：已结算且所属 app 的已结算条数 > 2 的
 * 第一条直接淘汰；没有这样的记录时退回最旧已结算记录；只剩活跃流才
 * 淘汰全局最旧。这样高频短连接只会消耗自己超过保底 2 条的历史。 */
static uint32_t node_evict_one(struct facts *fs)
{
    uint32_t cand = UINT32_MAX;
    uint32_t first_settled = UINT32_MAX;

    for (uint32_t i = fs->tail; i != UINT32_MAX; i = fs->nodes[i].prev) {
        struct fact_node *n = &fs->nodes[i];
        if (n->f.active)
            continue;
        if (first_settled == UINT32_MAX)
            first_settled = i;
        if (app_count_get(fs, n->f.app_id) > 2u) {
            cand = i;
            break;
        }
    }
    if (cand == UINT32_MAX) {
        if (first_settled != UINT32_MAX)
            cand = first_settled;
        else
            cand = fs->tail;    /* 全是活跃流 */
    }
    if (cand == UINT32_MAX)
        return UINT32_MAX;

    struct fact_node *n = &fs->nodes[cand];
    if (!n->f.active) {
        rhash_remove(fs, cand);
        app_count_add(fs, n->f.app_id, -1);
    }
    lru_unlink(fs, cand);
    hash_remove(fs, n->f.flow_id);
    fs->evicted++;
    fs->nodes[cand].used = 1;    /* 复用，不放进空闲链 */
    fs->nodes[cand].prev = fs->nodes[cand].next = UINT32_MAX;
    fs->n--;
    return cand;
}

/* 以 f 的内容替换一个已有节点；负责维护 flow_id/关系/应用计数索引。 */
static int node_replace(struct facts *fs, uint32_t idx, const struct fact *f)
{
    struct fact_node *n = &fs->nodes[idx];
    struct fact old = n->f;
    int same_flow = old.flow_id == f->flow_id;
    int same_rel = !old.active && !f->active && relation_eq(&old, f);

    if (same_flow && same_rel) {
        n->f = *f;
        lru_touch(fs, idx);
        return 0;
    }
    if (same_flow && old.active && f->active) {
        n->f = *f;
        lru_touch(fs, idx);
        return 0;
    }

    if (!old.active) {
        rhash_remove(fs, idx);
        app_count_add(fs, old.app_id, -1);
    }
    if (!same_flow)
        hash_remove(fs, old.flow_id);

    n->f = *f;
    if (!same_flow) {
        if (hash_insert(fs, idx) != 0)
            return -1;
    }
    if (!f->active) {
        if (rhash_insert(fs, idx) != 0)
            return -1;
        app_count_add(fs, f->app_id, +1);
    }
    lru_touch(fs, idx);
    return 0;
}

static int node_insert(struct facts *fs, const struct fact *f)
{
    uint32_t idx;

    /* 已结算新关系先过单应用上限：达到上限就淘汰同应用最旧的一条，
     * 不挤占其他应用名额；全局 cap 仍是整机内存安全天花板。 */
    if (!f->active) {
        uint32_t limit = app_settled_limit(fs, f->app_id);

        if (limit && app_count_get(fs, f->app_id) >= limit)
            (void)node_evict_app_oldest(fs, f->app_id);
    }
    if (fs->n >= fs->cap)
        idx = node_evict_one(fs);
    else
        idx = node_alloc(fs);
    if (idx == UINT32_MAX)
        return -1;

    memset(&fs->nodes[idx], 0, sizeof(fs->nodes[idx]));
    fs->nodes[idx].used = 1;
    fs->nodes[idx].f = *f;

    if (hash_insert(fs, idx) != 0)
        goto fail;
    if (!f->active) {
        if (rhash_insert(fs, idx) != 0) {
            hash_remove(fs, f->flow_id);
            goto fail;
        }
        app_count_add(fs, f->app_id, +1);
    }
    fs->n++;
    lru_push_head(fs, idx);
    return 0;

fail:
    fs->nodes[idx].used = 0;
    fs->nodes[idx].next = fs->free_head;
    fs->nodes[idx].prev = UINT32_MAX;
    fs->free_head = idx;
    return -1;
}

/* 把 f 的累计值合并进同关系已有行。关系字段保持旧行的值（它们本来就
 * 相同），最新流只更新协议/端口/ident 与时间边界。 */
static int fact_merge_into(struct facts *fs, uint32_t idx, const struct fact *f)
{
    struct fact_node *n = &fs->nodes[idx];

    n->f.bytes_c2s += f->bytes_c2s;
    n->f.bytes_s2c += f->bytes_s2c;
    if (f->last_seen > n->f.last_seen)
        n->f.last_seen = f->last_seen;
    if (f->first_seen < n->f.first_seen)
        n->f.first_seen = f->first_seen;
    n->f.proto = f->proto;
    n->f.sport = f->sport;
    n->f.dport = f->dport;
    n->f.ident = f->ident;
    n->f.active = 0;
    n->gen = 0;
    lru_touch(fs, idx);
    return 0;
}

/* 已结算事实的插入/合并。merge_same 为真时（facts_settle），即使同
 * flow_id 的节点就是关系行，也按结算语义累加字节；公共 facts_upsert
 * 保持“同一 flow_id 覆盖”的旧语义。 */
static int fact_upsert_settled(struct facts *fs, const struct fact *f,
                               int merge_same)
{
    uint32_t idx = hash_find(fs, f->flow_id);

    /* 活跃投影与结算记录不共用槽：先移除同 flow_id 的活跃投影，再按
     * 关系键归并。 */
    if (idx != UINT32_MAX && fs->nodes[idx].f.active) {
        node_release(fs, idx);
        idx = UINT32_MAX;
    }

    uint32_t ridx = rhash_find(fs, f);
    if (ridx != UINT32_MAX) {
        if (idx == ridx) {
            if (merge_same)
                return fact_merge_into(fs, ridx, f);
            return node_replace(fs, ridx, f);
        }
        if (idx != UINT32_MAX) {
            /* 同一 flow_id 挂着另一条已结算关系（flow_id 复用等边缘
             * 情况）：保留关系行并把旧行释放，避免同 flow_id 两行。 */
            node_release(fs, idx);
        }
        return fact_merge_into(fs, ridx, f);
    }

    if (idx != UINT32_MAX)
        return node_replace(fs, idx, f);
    return node_insert(fs, f);
}

int facts_upsert(struct facts *fs, const struct fact *f)
{
    if (!fs || !f)
        return -1;
    if (!f->active)
        return fact_upsert_settled(fs, f, 0);

    uint32_t idx = hash_find(fs, f->flow_id);
    if (idx != UINT32_MAX)
        return node_replace(fs, idx, f);
    return node_insert(fs, f);
}

void facts_from_flow(struct fact *out, const struct flow *f, int active,
                     uint32_t generation)
{
    (void)generation;
    if (!out || !f)
        return;
    memset(out, 0, sizeof(*out));
    out->flow_id = f->flow_id;
    out->ipver = f->key.ipver;
    out->proto = f->key.proto;
    out->ident = f->ident;
    out->active = active ? 1 : 0;
    out->sport = f->client_is_src ? f->key.sport : f->key.dport;
    out->dport = f->client_is_src ? f->key.dport : f->key.sport;
    out->app_id = f->app_id;
    memcpy(out->domain, f->domain, sizeof(out->domain));
    out->bytes_c2s = f->bytes_c2s;
    out->bytes_s2c = f->bytes_s2c;
    out->first_seen = f->first_seen;
    out->last_seen = f->last_seen;
    const void *dev = f->client_is_src ? (const void *)f->key.src.v4
                                       : (const void *)f->key.dst.v4;
    const void *peer = f->client_is_src ? (const void *)f->key.dst.v4
                                        : (const void *)f->key.src.v4;
    memcpy(out->dev, dev, f->key.ipver == 4 ? 4 : 16);
    memcpy(out->peer, peer, f->key.ipver == 4 ? 4 : 16);
}

void facts_active_begin(struct facts *fs)
{
    if (!fs)
        return;
    fs->gen++;
    if (fs->gen == 0)
        fs->gen = 1;
}

int facts_active_note(struct facts *fs, const struct flow *f)
{
    if (!fs || !f)
        return -1;
    struct fact row;
    facts_from_flow(&row, f, 1, fs->gen);
    if (facts_upsert(fs, &row) != 0)
        return -1;
    uint32_t idx = hash_find(fs, f->flow_id);
    if (idx != UINT32_MAX)
        fs->nodes[idx].gen = fs->gen;
    return 0;
}

void facts_active_end(struct facts *fs)
{
    if (!fs)
        return;
    /* 删除本轮没有再见到的 active 行。已结算行的 active 已被 facts_settle
     * 清掉，不会在这里被误删。 */
    for (uint32_t i = 0; i < fs->cap; i++) {
        struct fact_node *n = &fs->nodes[i];
        if (n->used && n->f.active && n->gen != fs->gen)
            node_release(fs, i);
    }
}

int facts_settle(struct facts *fs, const struct flow *f)
{
    if (!fs || !f)
        return -1;
    /* 活跃投影只按 flow_id 存在；结算前先摘掉，再按关系键归并。 */
    uint32_t idx = hash_find(fs, f->flow_id);
    if (idx != UINT32_MAX && fs->nodes[idx].f.active)
        node_release(fs, idx);

    struct fact row;
    facts_from_flow(&row, f, 0, 0);
    return fact_upsert_settled(fs, &row, 1);
}

void facts_foreach(const struct facts *fs, facts_iter_fn fn, void *arg)
{
    if (!fs || !fn)
        return;
    for (uint32_t i = 0; i < fs->cap; i++) {
        if (fs->nodes[i].used)
            fn(&fs->nodes[i].f, arg);
    }
}

int facts_clone(struct facts *dst, const struct facts *src)
{
    if (!dst || !src || dst->cap != src->cap || dst->hcap != src->hcap)
        return -1;
    if (!dst->nodes || !dst->hash || !dst->rhash || !dst->apps)
        return -1;
    memcpy(dst->nodes, src->nodes, (size_t)src->cap * sizeof(*src->nodes));
    memcpy(dst->hash, src->hash, (size_t)src->hcap * sizeof(*src->hash));
    memcpy(dst->rhash, src->rhash, (size_t)src->hcap * sizeof(*src->rhash));
    memcpy(dst->apps, src->apps, (size_t)src->hcap * sizeof(*src->apps));
    dst->n = src->n;
    dst->head = src->head;
    dst->tail = src->tail;
    dst->free_head = src->free_head;
    dst->tombstones = src->tombstones;
    dst->rtombstones = src->rtombstones;
    dst->atombstones = src->atombstones;
    dst->an = src->an;
    dst->evicted = src->evicted;
    dst->gen = src->gen;
    return 0;
}
