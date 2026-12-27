/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_TRAFFICLOG_H
#define APPDFI_TRAFFICLOG_H

/*
 * 流量日志。
 *
 * 字段与  `系统管理接口 denylog list` 对齐（11 个）：
 *   time type src dst sport dport proto appname appcname policy_id desc
 * 另加 `mode` 区分预演与执行。
 *
 * 与 差异只有一处：它把记录放在内存环形池里（`denylog_poolsz`），
 * 重启即失；我们要的是可查询的历史审计，所以按天落盘、保留 N 天。
 *
 * 8 种 type 与一致：
 *   seslimit pktdrop ratelimit urldeny dnsdrop malcdrop urllib acldrop
 */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define TRAFFIC_DIRNAME "traffic"
#define TRAFFIC_KEEP_DEF 7

struct trafficlog {
    char dir[256];      /* <dir>/block */
    int keep_days;
    /* 条数上限（跨所有天文件，0 = 不限）。超了从最旧记录开始滚动删：
     * 先整份删旧文件，只剩最新一份还超就就地重写、只留最新 N 条。
     * 与 keep_days 同时生效，先到先删。 */
    int max_records;
    int64_t last_prune;
    /* 当前写出文件常开：阻断密集时每秒上千条记录，每条都 open/close 是
     * 两次可以省掉的系统调用（实测占单条开销的一半以上）。换日时关闭重开，
     * 每条仍然 fflush，崩溃最多丢最后半行。 */
    FILE *f;
    char day[16];       /* 当前句柄对应的日期，用于判断换日 */
    /* 当前总条数（跨所有天文件）。启动时数一遍，之后每条 +1；超上限时
     * 扫描并裁剪，裁剪后再校准。外部进程删记录会让它偏大，下一次
     * prune/裁剪会校准回来。 */
    uint64_t n_records;
};

/* 记录格式版本。2 = 扩充了域名、地理、设备、会话质量等字段；
 * 旧记录没有 v（或为 0），读取端按 1 处理，缺的字段留空。 */
#define TRAFFIC_REC_V 2
#define TRAFFIC_BODY_MAX 4096

struct traffic_rec {
    int64_t ts;
    char time[32];      /* 与同格式：2026.05.20/15:48:04 */
    char type[16];
    char src[64];
    char dst[64];
    int sport, dport, proto;
    char appname[32];
    char appcname[64];
    int policy_id;
    char desc[128];
    char mode[16];      /* dryrun / enforce */

    /* ---- v2 追加（旧记录这些字段全为 0/空） ---- */
    int v;
    int schema;         /* canonical body 版本；当前 2 */
    uint64_t flow_id;   /* 64 位会话 ID；hit/end 相同 */
    char phase[8];      /* hit / end */
    int64_t hit_ts;     /* end 记录关联的 hit 记录时间戳；hit 记录为 0 */
    int ipver;
    int app_id;
    char src_mac[24];   /* 客户端 MAC，邻居表/租约查不到时为空 */
    char src_host[64];  /* 客户端主机名 */
    /* MAC OUI 厂商：命中时 src_mfg 为简称，src_mfg_raw 为原始全称（两者
     * 相同则 raw 留空）；随机 MAC 时 src_mfg="Randomized MAC"。未加载 OUI
     * 库或查不到时两者为空。 */
    char src_mfg[96];
    char src_mfg_raw[128];
    char domain[96];    /* SNI / Host / DNS qname；hit 时多数为空 */
    char domain_source[8]; /* sni/host/dns/quic/url/none */
    char geo_country[64];
    char geo_province[64];
    char geo_city[64];
    char geo_district[64];
    char geo_isp[64];
    char geo_iso[8];
    char geo_src[32];   /* 地理数据来自哪个库（挂多个时才有值） */
    char app_source[12]; /* enum ident_src 名称 */
    char app_category[32];
    int app_cat_id;
    uint32_t app_flags;
    char rule_action[12]; /* 内部旧名：permit / deny / pipe */
    char action[12];      /* canonical：allow / deny / shape */
    int tcp_state;
    char rulepack[32];
    char rule_desc[128];
    char sched[64];
    int pipe;           /* 通道号，0 = 未进通道 */
    char pipe_name[32];
    int ttl_s;
    int pri;
    int tos;
    int64_t duration_ms;
    int64_t first_seen_ms;
    int64_t last_seen_ms;
    uint64_t bytes_c2s, bytes_s2c;
    uint64_t pkts_c2s, pkts_s2c;
    uint32_t rtt_us, clnt_us;
    uint32_t mss;
    uint32_t retrans_c2s, retrans_s2c;
    int ja3_known;
    char iface[16];
};

struct trafficlog *trafficlog_new(const char *dir, int keep_days);

/* dir 本身就是日志目录（不再拼 traffic/），给 --traffic-dir 用 */
struct trafficlog *trafficlog_new_at(const char *dir, int keep_days);
void trafficlog_free(struct trafficlog *b);

/* 设置条数上限（0 = 不限）。可在 new 之后随时调，下一次 prune 生效。 */
void trafficlog_set_max(struct trafficlog *b, int max_records);

/* 追加一条。返回 0 成功。时间戳与 time 字段由调用方给 */
int trafficlog_add(struct trafficlog *b, const struct traffic_rec *r);

/* canonical traffic body（不含 logx 信封，不含 ts；业务版本在 schema）。
 * 返回写入长度；空间不足/参数非法返回 -1，绝不返回半截 JSON。 */
int trafficlog_format_body(const struct traffic_rec *r, char *buf, size_t cap);

/* 删除超出保留期的整天文件。内部每小时至多执行一次 */
void trafficlog_prune(struct trafficlog *b, int64_t now);

typedef void (*trafficlog_cb)(const struct traffic_rec *r, void *arg);

/* 读最近 hours 小时的记录，按时间顺序回调。返回记录数，<0 表示读不了 */
int trafficlog_query(const char *dir, int hours, int64_t now, trafficlog_cb cb,
                   void *arg);

/* 以下三个的 root 都是日志目录本身（与 trafficlog_new_at 一致） */
int trafficlog_query_at(const char *root, int hours, int64_t now,
                        trafficlog_cb cb, void *arg);
/* 读最新的 want 条记录，按时间正序回调（最旧的先给）。返回记录数，<0
 * 表示读不了。只读文件尾部，不把整份日志读进内存——面板要看的就是最近
 * 几百条，而一天的日志可能有几十 MB。 */
int trafficlog_tail(const char *dir, int want, int64_t now, trafficlog_cb cb,
                    void *arg);
int trafficlog_tail_at(const char *root, int want, int64_t now,
                       trafficlog_cb cb, void *arg);
/* 原样输出最后 want 行到 out（不解析、不重新序列化）。返回行数，<0 读不了。 */
int trafficlog_tail_raw_at(const char *root, int want, FILE *out);
int trafficlog_tail_raw(const char *dir, int want, FILE *out);
int trafficlog_delete_at(const char *root, const struct traffic_rec *key,
                         int *removed);

/* ---- 时间范围查询与导出 ---- */

/* 现存日志的规模。只读最旧文件的首行、最新文件的末行与各文件大小，
 * 不扫全量行——面板每次打开都要显示这个数。 */
struct trafficlog_info {
    int64_t first_ts;   /* 最早一条记录的 ts；没有记录时为 0 */
    int64_t last_ts;    /* 最晚一条；0 表示没有 */
    int files;
    uint64_t bytes;
};
int trafficlog_info_at(const char *root, struct trafficlog_info *info);

/* [from,to] 内最新 want 条，按时间正序回调；*total 返回范围内总条数
 * （可能大于 want，面板据此提示"共 X 条，显示最新 N 条"）。
 * 返回回调的条数，<0 读不了。 */
int trafficlog_range_at(const char *root, int64_t from, int64_t to, int want,
                        trafficlog_cb cb, void *arg, int *total);
/* 面板专用：{"total":N,"returned":M,"records":[原始行,...]}，嵌原始行以保留
 * 所有字段。返回条数，<0 读不了。 */
int trafficlog_range_json_at(const char *root, int64_t from, int64_t to,
                             int want, FILE *out);

/* 导出 [from,to]：format 0 = JSONL（原样行），1 = CSV（UTF-8 BOM）。
 * 超过体积/条数上限时返回 -2 且不留半截文件。 */
#define TRAFFIC_EXPORT_MAX_BYTES (50ULL * 1024 * 1024)
#define TRAFFIC_EXPORT_MAX_ROWS  200000
int trafficlog_export_at(const char *root, int64_t from, int64_t to, int format,
                         const char *out, uint64_t *bytes);
int trafficlog_clear_at(const char *root);

/* 删掉一条记录，按 ts + type + src + sport + dst + dport 定位（日志里没有
 * 唯一 id）。就地重写同一个 inode：引擎对当天文件握着常开追加句柄，换 inode
 * （rename / unlink 后新建）会让它继续往被删的旧文件写，新记录静默丢失到换日。
 * removed 返回删掉的条数（找不到为 0）。返回 0 成功，-1 失败。 */
int trafficlog_delete(const char *dir, const struct traffic_rec *key,
                      int *removed);

/* 清空全部流量日志：当天那份就地截断，其余整天文件删掉。同样是为了不换
 * 当天文件的 inode。返回清掉的文件数，-1 表示目录打不开。 */
int trafficlog_clear(const char *dir);

/* 把 epoch 秒格式化成 时间写法 */
void trafficlog_time_str(int64_t ts, char *out, size_t cap);

#endif
