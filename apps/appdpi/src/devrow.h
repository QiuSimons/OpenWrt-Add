/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_DEVROW_H
#define APPDFI_DEVROW_H

#include <stdint.h>

/* 一台终端的全部地址上限。双栈 + 多个临时地址（隐私扩展会给每个连接
 * 换地址）足够用，超出的丢掉最老的，展示时不影响主地址。 */
#define DEV_ROW_ADDR_MAX 12

struct dev_row {
    char ip[64];
    uint32_t ipver, conns, top_app;
    /* 这个地址当前还在用（邻居表里有，或回看窗口内产生过流量）。
     * 为 0 的行不进 devices.json 的 ips 段——设备详情只按在用地址打开。 */
    uint8_t live;
    /* 本次运行期间是否曾经在线过（1 = 曾经在线过）。与 live 不同，它不随
     * 设备离线回落：输出层据此区分「真正连过、后离线」与「从未在线过」
     * 的幽灵行。 */
    uint8_t ever_live;
    /* 同一个 MAC 下的其它地址。面板上"一台设备"应该只有一行：v4/v6 双栈、
     * DHCP 换过地址、隐私扩展轮换地址，都还是同一台机器。 */
    char addrs[DEV_ROW_ADDR_MAX][64];
    /* 每个地址各自的最后活跃时间（包时钟毫秒）。地址之间的先后不按采集
     * 顺序，而是按"谁还在说话"：v4 活跃的靠前；v6 先分公网/ULA/fe80 三档，
     * 同档内同样活跃的靠前。两个地址都静默时保持原序。 */
    int64_t addr_seen[DEV_ROW_ADDR_MAX];
    uint8_t n_addrs;
    /* 这台设备当前还在用的地址总数，等于 len(addrs)。 */
    uint16_t n_addrs_total;
    /* 这一行已经被并进前面的行：合并的收尾过滤靠它，不能再用
     * "地址数为 0"当标记——没有在用地址的老设备是合法的一行。 */
    uint8_t consumed;
    char mac[24];
    uint64_t in_bytes, out_bytes, in_pkts, out_pkts;
    uint64_t b4, b6;                /* 按地址族拆开的累计字节（见 stats.h） */
    uint64_t in_rate, out_rate;     /* 5s 平均，bps */
    /* 会话质量：握手时延样本与重传计数，由 stats_dev_quality() 汇总。
     * rtt_n 为 0 表示这台设备没有可用的握手样本，面板显示「-」而不是 0 ms。 */
    uint64_t rtt_sum_us, clnt_sum_us;
    uint32_t rtt_n, clnt_n, retrans;
    /* 客户端 SYN 的 TTL 多数投票（诊断列，P2-⑪）：n 为 0 不输出。
     * mode = 四舍五入(sum/n)。 */
    uint32_t syn_ttl_n;
    uint64_t syn_ttl_sum;
    uint32_t mss_sum, mss_n;
    int64_t online_ms;
    int64_t last_seen;              /* 毫秒时间戳，面板显示"最近活动" */
    /* PCDN/转发型节点行为兜底（v1）：行为面疑似标志，不改应用归属。
     * 口径见 stats.h 的 dev_stat 注释与 private/doc/ops/pcdn-detection.md。
     * pcdn_like 为 0 时输出层不写任何字段（无数据不出字段）。 */
    uint16_t pcdn_peers;            /* 未识别流的对端数 */
    uint16_t pcdn_up;               /* 上行占比，万分比 */
    uint8_t  pcdn_like;
    /* 离线设备最后一次在线时拥有的地址（v4 + v6）。在线时为空——那时
     * addrs 就是当前地址，不需要另一份。
     *
     * 为什么不在 dev_row 里持久保存：dev_row 每次快照都 calloc 重建，
     * 没有跨快照的持久性。所以离线时从 dev_stat 反查同 MAC 的行、取
     * last_seen 最大的那一批（见 main.c 的 fill_last_addrs）。dev_stat
     * 永不淘汰行，数据一定在。 */
    char last_addrs[DEV_ROW_ADDR_MAX][64];
    uint8_t n_last_addrs;
};

/* 按显示口径整理一行的地址：v4 一个、v6 一内网一公网，其余计入
 * v4_more/v6_more，总数写回 addrs_total，主地址写回 ip/ipver。
 * linklocal 为真时允许用 fe80:: 顶内网 IPv6 那一格。
 * 口径见 docs/architecture.md。 */
void dev_row_display(struct dev_row *r, int linklocal);

#endif
