/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 目的 IP 关联继承：从已识别的流（DNS 应答、带域名的首包）学到
 * 「服务器 IP -> 应用」，之后同一 IP 上无法解析域名的新连接直接沿用。
 *
 * 这不是 机制，是我们自己的扩展，不要当成实现说明。
 * 规则库的 IP 规则由 IP 匹配逻辑(内部位置) 这类静态段表
 * （对 ipkey_data 做 htonl 后二分查找），以及 doh_ipmatch / stun_ipmatch /
 * QUIC 匹配逻辑 三个协议专属的小表；没有找到「跑起来按 IP 学习归属」的实现。
 *
 * 保留它的理由是它解决的是静态表解决不了的问题：CDN 与云服务的 IP
 * 每次解析都在变，静态表覆盖不到，而 DNS 应答里已经带了正确答案。
 * 若后续在 规则库里发现对应的学习机制，以那里的实现为准。
 */
#include "ipmap.h"

#include <stdlib.h>
#include <string.h>

/* 探查链长度。表是定长的，冲突只能靠线性探查吸收；链太短会在负载刚到
 * 一半时就开始丢新学到的条目。16 槽在 50% 负载下几乎不再丢失，代价是
 * 未命中时多比较几次——这个函数只在「流还没识别出来」时调用，不在每包路径上。 */
#define IPMAP_PROBE 16u

struct ipmap_entry {
    uint32_t ip;      /* 0 = 空槽 */
    uint64_t expire;  /* 到期时间（毫秒） */
    uint16_t app;
    uint16_t port;    /* 主机字节序；0 = 该 IP 的任意端口 */
};

/* IPv6 表，结构与 v4 一样，只是键是 16 字节。
 * 惰性分配：没解析到 AAAA 就不占这 128 KiB */
struct ipmap6_entry {
    uint8_t addr[16];
    uint64_t expire;
    uint16_t app;
    uint16_t port;    /* 主机字节序；0 = 该地址的任意端口 */
    uint8_t used;
};

static struct ipmap_entry g_slots[IPMAP_SLOTS];
static struct ipmap6_entry *g_slots6;
static int g_size6;
static uint32_t g_ttl = IPMAP_DEFAULT_TTL_MS;
static int g_size;
static int g_enabled = 1;

static inline uint32_t hash_ip(uint32_t ip, uint16_t port)
{
    /* 乘法散列后做一次折叠，返回完整 32 位，由调用方按容量取低位。
     *
     * 端口必须先用大乘子铺满整个字再折叠。早先用小乘子（40503）再取高位，
     * 同一地址的 301..555 这类连续端口高位几乎不变，几百条全挤进同一条
     * 探查链（只有 8 槽），后写的条目直接被挤掉。 */
    uint32_t h = (ip * 2654435761u) ^ ((uint32_t)port * 2246822519u);
    h ^= h >> 13;
    h *= 2654435761u;
    h ^= h >> 16;
    return h;
}

void ipmap_init(void)
{
    const char *e = getenv("APPDFI_IPMAP_TTL");
    if (e && *e) {
        long v = strtol(e, NULL, 10);
        if (v > 0 && v < 3600000L)
            g_ttl = (uint32_t)v;
    }
    const char *d = getenv("APPDFI_NO_IPMAP");
    g_enabled = !(d && *d && *d != '0');
    memset(g_slots, 0, sizeof(g_slots));
    g_size = 0;
}

void ipmap_set_ttl(uint32_t ttl_ms) { g_ttl = ttl_ms ? ttl_ms : IPMAP_DEFAULT_TTL_MS; }
uint32_t ipmap_get_ttl(void) { return g_ttl; }
int ipmap_size(void) { return g_size; }

void ipmap_reset(void)
{
    memset(g_slots, 0, sizeof(g_slots));
    g_size = 0;
    if (g_slots6) {
        memset(g_slots6, 0, sizeof(*g_slots6) * IPMAP_SLOTS);
        g_size6 = 0;
    }
}

static inline int is_zero16(const uint8_t a[16])
{
    for (int i = 0; i < 16; i++)
        if (a[i])
            return 0;
    return 1;
}

static inline uint32_t hash_ip6(const uint8_t a[16], uint16_t port)
{
    /* FNV-1a 折到 32 位。这里不需要密码学强度，只要均匀 */
    uint32_t h = 2166136261u;
    for (int i = 0; i < 16; i++) {
        h ^= a[i];
        h *= 16777619u;
    }
    /* 端口同样要铺满整个字再折叠，理由见 hash_ip */
    h ^= (uint32_t)port * 2246822519u;
    h ^= h >> 13;
    h *= 2654435761u;
    h ^= h >> 16;
    return h;
}

void ipmap_put6(const uint8_t addr[16], uint16_t port, uint16_t app,
               uint64_t now_ms)
{
    if (!g_enabled || !addr || !app || is_zero16(addr))
        return;
    if (!g_slots6) {
        g_slots6 = calloc(IPMAP_SLOTS, sizeof(*g_slots6));
        if (!g_slots6)
            return;   /* 分配不出来就不学，不影响识别 */
        g_size6 = 0;
    }

    uint32_t base = hash_ip6(addr, port) & (IPMAP_SLOTS - 1);
    int victim = -1;

    /* 落位规则与 v4 表相同：链满放弃，不覆盖他人条目 */
    for (uint32_t i = 0; i < IPMAP_PROBE; i++) {
        struct ipmap6_entry *e = &g_slots6[(base + i) & (IPMAP_SLOTS - 1)];
        if (e->used && !memcmp(e->addr, addr, 16) && e->port == port) {
            e->app = app;
            e->expire = now_ms + g_ttl;
            return;
        }
        if (!e->used || e->expire <= now_ms) {
            victim = (int)((base + i) & (IPMAP_SLOTS - 1));
            break;
        }
    }
    if (victim < 0)
        return;
    struct ipmap6_entry *e = &g_slots6[victim];
    if (!e->used)
        g_size6++;
    memcpy(e->addr, addr, 16);
    e->app = app;
    e->port = port;
    e->expire = now_ms + g_ttl;
    e->used = 1;
}

static uint16_t get6_exact(const uint8_t addr[16], uint16_t port,
                           uint64_t now_ms)
{
    uint32_t base = hash_ip6(addr, port) & (IPMAP_SLOTS - 1);
    for (uint32_t i = 0; i < IPMAP_PROBE; i++) {
        struct ipmap6_entry *e = &g_slots6[(base + i) & (IPMAP_SLOTS - 1)];
        if (!e->used)
            return 0;
        if (e->port == port && !memcmp(e->addr, addr, 16))
            return e->expire > now_ms ? e->app : 0;
    }
    return 0;
}

uint16_t ipmap_get6(const uint8_t addr[16], uint16_t port, uint64_t now_ms)
{
    if (!g_enabled || !addr || !g_slots6 || is_zero16(addr))
        return 0;
    uint16_t app = get6_exact(addr, port, now_ms);
    /* 未命中再查通配项：DNS 回填只知道 IP，不知道端口 */
    if (!app && port)
        app = get6_exact(addr, 0, now_ms);
    return app;
}

void ipmap_put(uint32_t ip, uint16_t port, uint16_t app, uint64_t now_ms)
{
    if (!g_enabled || !ip || !app)
        return;
    uint32_t base = hash_ip(ip, port) & (IPMAP_SLOTS - 1);
    int victim = -1;

    /* 只在空槽或已过期的槽上落位。链内全是未过期条目时放弃插入——
     * 覆盖链中间的条目会把它从别人的探查路径上割断，那条记录从此查不到，
     * 而丢一条记录只是这次没学到，两害相权取轻。 */
    for (uint32_t i = 0; i < IPMAP_PROBE; i++) {
        struct ipmap_entry *e = &g_slots[(base + i) & (IPMAP_SLOTS - 1)];
        if (e->ip == ip && e->port == port) {
            e->app = app;
            e->expire = now_ms + g_ttl;
            return;
        }
        if (e->ip == 0 || e->expire <= now_ms) {
            victim = (int)((base + i) & (IPMAP_SLOTS - 1));
            break;
        }
    }
    if (victim < 0)
        return;
    struct ipmap_entry *e = &g_slots[victim];
    if (e->ip == 0)
        g_size++;
    e->ip = ip;
    e->app = app;
    e->port = port;
    e->expire = now_ms + g_ttl;
}

static uint16_t get4_exact(uint32_t ip, uint16_t port, uint64_t now_ms)
{
    uint32_t base = hash_ip(ip, port) & (IPMAP_SLOTS - 1);
    for (uint32_t i = 0; i < IPMAP_PROBE; i++) {
        struct ipmap_entry *e = &g_slots[(base + i) & (IPMAP_SLOTS - 1)];
        if (e->ip == 0)
            return 0;
        if (e->ip == ip && e->port == port)
            return e->expire > now_ms ? e->app : 0;
    }
    return 0;
}

uint16_t ipmap_get(uint32_t ip, uint16_t port, uint64_t now_ms)
{
    if (!g_enabled || !ip)
        return 0;
    uint16_t app = get4_exact(ip, port, now_ms);
    /* 未命中再查通配项：DNS 回填只知道 IP，不知道端口 */
    if (!app && port)
        app = get4_exact(ip, 0, now_ms);
    return app;
}

int ipmap_flush(uint64_t now_ms)
{
    int n = 0;

    if (g_slots6) {
        for (int i = 0; i < IPMAP_SLOTS; i++) {
            if (g_slots6[i].used && g_slots6[i].expire <= now_ms) {
                memset(g_slots6[i].addr, 0, 16);
                g_slots6[i].app = 0;
                g_slots6[i].port = 0;
                g_slots6[i].expire = 0;
                g_slots6[i].used = 0;
                g_size6--;
                n++;
            }
        }
    }
    for (int i = 0; i < IPMAP_SLOTS; i++) {
        if (g_slots[i].ip && g_slots[i].expire <= now_ms) {
            g_slots[i].ip = 0;
            g_slots[i].app = 0;
            g_slots[i].port = 0;
            g_slots[i].expire = 0;
            g_size--;
            n++;
        }
    }
    return n;
}
