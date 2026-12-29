/* SPDX-License-Identifier: GPL-2.0-only */
#include "devrow.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

/* 地址口径（docs/architecture.md）：
 *   addrs 输出该设备**全部在用地址**，v4 在前、v6 在后。
 *   v4 内部：活跃的靠前（谁的 last_seen 新谁在前）。
 *   v6 内部先分档，再在档内按活跃排：**公网 > ULA > fe80 > 其它**。
 *   fe80 只在打开 --linklocal 时出现，且排在 ULA 之后——它是链路本地地址，
 *   过不了路由器，对"这台机器是谁"没有帮助，有更好的地址时不该抢位置。
 *   面板默认每族只显示第一个，其余折叠在" + "后面，点开才展开——所以这里
 *   必须把隐藏的地址也交出去，不能只给计数。
 *
 * 进到这里时 addrs 里已经只有在用地址（collect_dev 按 present/时间窗筛过），
 * 这里只做分类、排序与剔除，不再判断存活。 */

/* 地址串定长拷贝：两处都是 64 字节的缓冲，用 snprintf("%s") 会让编译器
 * 对二维数组的长度推断警告一顿，语义上也确实是"整格复制" */
static void addr_cp(char dst[64], const char src[64])
{
    memcpy(dst, src, 64);
    dst[63] = '\0';
}

/* 按活跃时间从新到旧排（插入排序，地址最多 12 个）。
 * 时间相同或都为 0 时保持原有先后——"没测到活跃时间"不该被当成"最旧"。 */
static void sort_by_seen(char (*s)[64], int64_t *seen, uint8_t n)
{
    for (uint8_t i = 1; i < n; i++) {
        char ks[64];
        int64_t kv = seen[i];
        addr_cp(ks, s[i]);
        int j = (int)i - 1;
        while (j >= 0 && seen[j] < kv) {
            addr_cp(s[j + 1], s[j]);
            seen[j + 1] = seen[j];   /* 时间必须跟着串一起挪 */
            j--;
        }
        addr_cp(s[j + 1], ks);
        seen[j + 1] = kv;
    }
}

/* 把一个地址放进对应的桶里，时间跟着走 */
static void bucket_add(char (*dst)[64], int64_t *dts, uint8_t *n,
                       const char *a, int64_t ts)
{
    if (*n >= DEV_ROW_ADDR_MAX)
        return;
    snprintf(dst[*n], sizeof(dst[0]), "%s", a);
    dst[*n][sizeof(dst[0]) - 1] = '\0';
    dts[*n] = ts;
    (*n)++;
}

void dev_row_display(struct dev_row *r, int linklocal)
{
    char v4[DEV_ROW_ADDR_MAX][64], v6[DEV_ROW_ADDR_MAX][64];
    int64_t v4ts[DEV_ROW_ADDR_MAX] = { 0 }, v6ts[DEV_ROW_ADDR_MAX] = { 0 };
    uint8_t n4 = 0, n6 = 0;
    char glb[DEV_ROW_ADDR_MAX][64], ula[DEV_ROW_ADDR_MAX][64];
    char fe80[DEV_ROW_ADDR_MAX][64], oth[DEV_ROW_ADDR_MAX][64];
    int64_t gts[DEV_ROW_ADDR_MAX] = { 0 }, uts[DEV_ROW_ADDR_MAX] = { 0 };
    int64_t fts[DEV_ROW_ADDR_MAX] = { 0 }, ots[DEV_ROW_ADDR_MAX] = { 0 };
    uint8_t ng = 0, nu = 0, nf = 0, no = 0;

    for (uint8_t a = 0; a < r->n_addrs; a++) {
        uint8_t b[16];
        int64_t ts = r->addr_seen[a];
        if (inet_pton(AF_INET, r->addrs[a], b) == 1) {
            bucket_add(v4, v4ts, &n4, r->addrs[a], ts);
        } else if (inet_pton(AF_INET6, r->addrs[a], b) == 1) {
            if (IN6_IS_ADDR_LINKLOCAL(b))
                bucket_add(fe80, fts, &nf, r->addrs[a], ts);
            else if ((b[0] & 0xfe) == 0xfc)
                bucket_add(ula, uts, &nu, r->addrs[a], ts);
            else if ((b[0] & 0xe0) == 0x20)
                bucket_add(glb, gts, &ng, r->addrs[a], ts);
            else
                bucket_add(oth, ots, &no, r->addrs[a], ts);
        }
    }

    /* 档内先按活跃排；档与档之间不比较活跃度，档位优先 */
    sort_by_seen(v4, v4ts, n4);
    sort_by_seen(glb, gts, ng);
    sort_by_seen(ula, uts, nu);
    sort_by_seen(fe80, fts, nf);
    sort_by_seen(oth, ots, no);

    /* 拼 v6：公网 → ULA → fe80（仅 --linklocal）→ 其它 */
    for (uint8_t i = 0; i < ng && n6 < DEV_ROW_ADDR_MAX; i++) {
        addr_cp(v6[n6], glb[i]);
        v6ts[n6++] = gts[i];
    }
    for (uint8_t i = 0; i < nu && n6 < DEV_ROW_ADDR_MAX; i++) {
        addr_cp(v6[n6], ula[i]);
        v6ts[n6++] = uts[i];
    }
    if (linklocal) {
        for (uint8_t i = 0; i < nf && n6 < DEV_ROW_ADDR_MAX; i++) {
            addr_cp(v6[n6], fe80[i]);
            v6ts[n6++] = fts[i];
        }
    }
    for (uint8_t i = 0; i < no && n6 < DEV_ROW_ADDR_MAX; i++) {
        addr_cp(v6[n6], oth[i]);
        v6ts[n6++] = ots[i];
    }

    /* 写回：v4 全部在前，v6 全部在后（上限 DEV_ROW_ADDR_MAX） */
    r->n_addrs = 0;
    for (uint8_t i = 0; i < n4 && r->n_addrs < DEV_ROW_ADDR_MAX; i++) {
        addr_cp(r->addrs[r->n_addrs], v4[i]);
        r->addr_seen[r->n_addrs++] = v4ts[i];
    }
    for (uint8_t i = 0; i < n6 && r->n_addrs < DEV_ROW_ADDR_MAX; i++) {
        addr_cp(r->addrs[r->n_addrs], v6[i]);
        r->addr_seen[r->n_addrs++] = v6ts[i];
    }
    r->n_addrs_total = r->n_addrs;

    /* 一个地址都没有，但设备确实在线（邻居表里有它、只是只有 fe80）：
     * 把 fe80 补回来。
     *
     * 默认不显示 fe80 是因为它过不了路由器、对"这台机器是谁"没帮助，
     * 有更好的地址时不该抢位置。但一台设备**只有** fe80 时，不显示就
     * 等于这台设备在面板上完全消失——真机上看到的是「离线设备」或空白
     * 磁贴，而它明明还在线（有流量、邻居表里有条目）。两害相权，宁可
     * 显示一个 fe80，也不要让一台在线设备凭空不见。
     *
     * 只对**在线**行补：离线设备补了 fe80，面板会画出一个地址而不是
     * 「离线设备」，看着像还在线——真机上就是 41 分钟没活动、live=0，
     * 地址格却挂着一个 fe80。离线了就该显示成离线。 */
    if (!r->n_addrs && nf && r->live) {
        addr_cp(r->addrs[0], fe80[0]);
        r->addr_seen[0] = fts[0];
        r->n_addrs = 1;
    }

    /* 主地址：有 v4 就用 v4；否则用第一个 v6；一个在用地址都没有（设备
     * 静默超过窗口、也查不到邻居）就留空——面板显示「-」，不能拿一个
     * 已回收的地址充数。 */
    if (r->n_addrs) {
        snprintf(r->ip, sizeof(r->ip), "%s", r->addrs[0]);
        r->ipver = strchr(r->ip, ':') ? 6 : 4;
    } else {
        r->ip[0] = '\0';
        r->ipver = 0;
    }
}
