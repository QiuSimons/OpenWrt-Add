/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_SERIES_H
#define APPDFI_SERIES_H

#include "appdpi.h"

/* 历史流量的环形存储。
 *
 * 参数取值照  ipe_datamon 来（见 docs/configuration.md）：
 * 采样间隔默认 300 秒、可配、最小 60；保留窗口默认 2,417,152 秒（约 28 天），
 * 点数由保留窗口除以间隔得来。改间隔时保留时长不变，这是它那个设计的关键。
 * 保留窗口本身也可以改（--series-keep），因为落点在我们自己的持久存储上。
 *
 * 与不同的只有落点位置：它放 ramdisk（重启即丢），我们按天落到
 * --persist 指定的目录，每点一行 JSON，便于脚本与面板直接读。
 */

/* 默认保留 28 天，与  内部位置（2,417,152 秒）相同。
 * 实际值可由 --series-keep 覆盖：这套数据是落到持久存储上的，SD 卡/闪存
 * 的容量差很多，固定 28 天没法同时满足 8 GB 卡与大容量 eMMC 两种场景。 */
#define SERIES_RETAIN_SEC   2417152
#define SERIES_RETAIN_DEF   2417152
#define SERIES_INTERVAL_DEF 120
#define SERIES_INTERVAL_MIN 60

/* 内存里留最近多少个点。288 个、默认 300 秒间隔正好覆盖 24 小时，
 * 够面板画一条趋势线；再长就该走 series 子命令查文件。 */
#define SERIES_RECENT 288

/* 一个采样点。字段缺失用 has_ 标记表示"当时不可用"，不写 0——
 * 与状态文档处理未知值的口径一致。 */
/* 每个采样点带几条应用。趋势图要能回答"这个应用什么时候占用高"，
 * 只记整机上下行是答不了的。8 条够看出谁在主导流量，再多就是长尾。 */
/* 每点落盘的应用条数。趋势页现在按「规则库一级分类」堆叠，分类由前端用
 * apps.json 映射——引擎不认识分类。条数给 16 是为了让聚合后的分类尽量齐：
 * 只留 8 条的话，同一分类的多个应用经常挤不进前 8，该分类在图上会忽有忽无。
 * 长尾应用的流量不会被误算进「未知流量」——未知是在采样时用总速率减全部
 * 已识别应用算出来的，与这里保留几条无关。 */
#define SERIES_TOP_APPS 16

struct series_app {
    uint32_t app_id;
    uint64_t bps;        /* 该应用在这一刻的速率，与 bpsin/bpsout 同单位 */
};

struct series_point {
    int64_t  x;          /* 采样时刻，epoch 秒，已对齐到间隔边界 */
    char     iface[32];  /* 采集接口名，空串表示离线回放 */
    int      has_bps;
    uint64_t bpsin, bpsout;
    int      has_pps;
    uint64_t pps;        /* 整机包速率；采集器不区分方向，所以只有一个值 */
    int      has_flow;
    uint32_t flow;       /* 该时刻活跃连接数 */
    int      has_devs;
    uint32_t devs;       /* 该时刻在线内网设备数 */
    /* 在线终端按地址族拆分。双栈终端在设备表里是两行，所以 devs4 + devs6
     * 可能大于 devs；趋势图上两条线各代表一种终端的活跃数。 */
    int      has_users;
    uint32_t devs4, devs6;
    /* TCP 建连包的每秒速率。网络 PPS 只有一个总量，看不出建连成功率，
     * 所以单独记 SYN 与 SYN-ACK。 */
    int      has_syn;
    uint64_t syn, synack;
    /* 这一刻流量最大的几个应用，按 bps 降序。has_apps=0 表示当时没采到
     * （老版本写的点、或没开 --persist 的路径），读的一方不要当成"没有流量" */
    int      has_apps;
    uint8_t  n_apps;
    struct series_app apps[SERIES_TOP_APPS];
    /* 这一刻「没识别出来」的速率：总速率减去全部已识别应用。
     * 在采样时算，不是拿上面那几条 top N 反推——反推会把长尾应用（已识别、
     * 只是没进前 N）算成未知，让"未知流量"莫名其妙地偏大。 */
    int      has_unknown;
    uint64_t unknown;
};

struct series;

/* dir 下会建 series/ 子目录。interval_s 小于 60 时按 60 处理；
 * retain_sec <= 0 时用 SERIES_RETAIN_DEF（28 天）。 */
struct series *series_new(const char *dir, int interval_s, int64_t retain_sec);

/* dir 本身就是采样目录（不再拼 series/），给 --series-dir 用 */
struct series *series_new_at(const char *dir, int interval_s, int64_t retain_sec);
void series_free(struct series *s);

/* 每秒调用一次。内部把这几秒的速率取平均，到点才落盘。
 * 返回本次是否写了新点（1 写了，0 没到点）。
 * now 用 epoch 秒；p->x 由它对齐后覆盖。 */
int series_tick(struct series *s, int64_t now, const struct series_point *p);

/* 直接把一个点写盘，跳过累计。离线回放没有每秒回调，用它写一个代表
 * 整段回放的样本。x 会被对齐到采样间隔。返回 0 成功 */
int series_write_point(struct series *s, const struct series_point *p);

/* 按时间顺序回调内存里最近的点（最多 SERIES_RECENT 个）。
 * 创建时已从文件回填，所以进程重启后不会从空白开始。 */
/* 磁盘上最后一个点的 x。重启后要靠它算出"进程没运行的那一段"有多长 */
int64_t series_last_x(struct series *s, int64_t now);

/* 把上次采样到 now 之间的空缺补齐成 0 点。
 *
 * 进程不在的时段没有采样点，图上会把前后两点直接连起来，看起来像那段时间
 * 一直有流量——这是编数据。没运行就是没流量，写 0 才是真话。返回补了多少点。 */
int series_fill_gap(struct series *s, int64_t now);

typedef void (*series_recent_cb)(const struct series_point *p, void *arg);
void series_foreach_recent(struct series *s, series_recent_cb cb, void *arg);

/* 删除超出保留期的整天文件。内部每小时至多执行一次 */
void series_prune(struct series *s, int64_t now);

/* ---- 查询 ---- */

typedef void (*series_point_cb)(const struct series_point *p, void *arg);

/* 读取 [now - hours*3600, now] 窗口内的点，按时间升序回调。
 * 跨天的窗口会打开两个文件。解析失败的行跳过（崩溃可能留下半行）。
 * 返回读到的点数，负数表示目录不可读。 */
int series_query(const char *dir, int hours, int64_t now,
                 series_point_cb cb, void *arg);

/* 同上，但 dir 是采样目录本身 */
int series_query_at(const char *dir, int hours, int64_t now,
                    series_point_cb cb, void *arg);
int series_query_range_at(const char *dir, int64_t from, int64_t to,
                          series_point_cb cb, void *arg);

/* 读取 [from, to] 绝对窗口内的点，边界含两端。
 *
 * 面板需要它是因为 ubus 的回复有 256 KiB 上限：一次取 24 小时（九条曲线、
 * 六十秒采样）序列化出来近 300 KB，rpcd 只能回 UBUS_STATUS_NOT_SUPPORTED，
 * 页面上就是「命令没有正常返回」。要分片取就只能按绝对时刻切——--hours 的
 * 窗口右端永远是"现在"，切不出已经过去的那几段。
 *
 * 相邻两片接缝处的那个点会各出现一次，由合并的一方按 x 去重。
 * 返回读到的点数，负数表示参数不合法或目录不可读。 */
int series_query_range(const char *dir, int64_t from, int64_t to,
                       series_point_cb cb, void *arg);

#endif
