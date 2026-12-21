/* SPDX-License-Identifier: GPL-2.0-only */
#include "facts.h"
#include "flow.h"

#include <stdlib.h>
#include <string.h>

#define FACT_HASH_EMPTY 0u
#define FACT_HASH_TOMB  UINT32_MAX

struct fact_node {
    struct fact f;
    uint32_t prev;      /* LRU，UINT32_MAX = 无 */
    uint32_t next;      /* LRU 或空闲链 */
    uint32_t gen;       /* 本轮活跃投影的代号 */
    uint8_t  used;
};

struct facts {
    uint32_t cap;
    uint32_t n;
    uint32_t head;      /* LRU 最新 */
    uint32_t tail;      /* LRU 最旧 */
    uint32_t free_head; /* 空闲链，UINT32_MAX = 无 */
    struct fact_node *nodes;
    uint32_t *hash;     /* 槽里存 node 下标 + 1；FACT_HASH_TOMB 为删除标记 */
    uint32_t hcap;
    uint32_t tombstones;
    uint64_t evicted;
    uint32_t gen;
};

static uint32_t g_default_cap = FACTS_DEFAULT_CAP;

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

static uint32_t next_pow2(uint32_t v)
{
    uint32_t p = 1;
    while (p < v && p < (1u << 30))
        p <<= 1;
    return p;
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
    if (!fs->nodes || !fs->hash) {
        free(fs->nodes);
        free(fs->hash);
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
    free(fs);
}

uint32_t facts_capacity(const struct facts *fs) { return fs ? fs->cap : 0; }
uint32_t facts_count(const struct facts *fs) { return fs ? fs->n : 0; }
uint64_t facts_evicted(const struct facts *fs) { return fs ? fs->evicted : 0; }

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

void facts_clear(struct facts *fs)
{
    if (!fs)
        return;
    memset(fs->hash, 0, (size_t)fs->hcap * sizeof(*fs->hash));
    fs->tombstones = 0;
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

static void node_release(struct facts *fs, uint32_t idx)
{
    struct fact_node *n = &fs->nodes[idx];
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

/* 淘汰最久未活动的一行，复用它的槽。 */
static uint32_t node_evict_tail(struct facts *fs)
{
    uint32_t idx = fs->tail;
    if (idx == UINT32_MAX)
        return UINT32_MAX;
    hash_remove(fs, fs->nodes[idx].f.flow_id);
    lru_unlink(fs, idx);
    fs->evicted++;
    fs->nodes[idx].used = 1;    /* 复用，不放进空闲链 */
    fs->nodes[idx].prev = fs->nodes[idx].next = UINT32_MAX;
    fs->n--;
    return idx;
}

int facts_upsert(struct facts *fs, const struct fact *f)
{
    if (!fs || !f)
        return -1;
    uint32_t idx = hash_find(fs, f->flow_id);
    if (idx == UINT32_MAX) {
        if (fs->n >= fs->cap)
            idx = node_evict_tail(fs);
        else
            idx = node_alloc(fs);
        if (idx == UINT32_MAX)
            return -1;
        memset(&fs->nodes[idx], 0, sizeof(fs->nodes[idx]));
        fs->nodes[idx].used = 1;
        fs->nodes[idx].f = *f;
        if (hash_insert(fs, idx) != 0) {
            fs->nodes[idx].used = 0;
            fs->nodes[idx].next = fs->free_head;
            fs->free_head = idx;
            return -1;
        }
        fs->n++;
        lru_push_head(fs, idx);
        return 0;
    }
    fs->nodes[idx].f = *f;
    /* 已有行也可能换了 key？flow_id 不变，但 active/值变化。更新 LRU 顺序：
     * 活跃投影和结算都算“最近活动”，把该行移到链首。 */
    lru_unlink(fs, idx);
    lru_push_head(fs, idx);
    return 0;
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
    struct fact row;
    facts_from_flow(&row, f, 0, 0);
    int rc = facts_upsert(fs, &row);
    uint32_t idx = hash_find(fs, f->flow_id);
    if (idx != UINT32_MAX) {
        fs->nodes[idx].f.active = 0;
        fs->nodes[idx].gen = 0;
    }
    return rc;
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
    memcpy(dst->nodes, src->nodes, (size_t)src->cap * sizeof(*src->nodes));
    memcpy(dst->hash, src->hash, (size_t)src->hcap * sizeof(*src->hash));
    dst->n = src->n;
    dst->head = src->head;
    dst->tail = src->tail;
    dst->free_head = src->free_head;
    dst->tombstones = src->tombstones;
    dst->evicted = src->evicted;
    dst->gen = src->gen;
    return 0;
}
