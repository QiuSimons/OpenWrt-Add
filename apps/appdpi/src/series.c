/* SPDX-License-Identifier: GPL-2.0-only */
#include "series.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define SERIES_DIRNAME "series"
#define SERIES_LINE_MAX 512

/* 累加槽位。SERIES_TOP_APPS 是落盘条数，这里是过程中最多记多少个候选 */
#define SERIES_APP_ACC 32

struct series {
    char     dir[200];       /* <persist>/series */
    int      interval;       /* 秒 */
    int      sub;            /* 已累计的秒数 */
    int64_t  last_x;         /* 上一个已落点的 x，0 表示还没有 */
    /* 本次运行是否已经落过至少一个点。用来区分"刚启动还没到第一个点"
     * 与"落过点之后文件被删"：后者要立刻补点，前者不应该提前落一个
     * 只有几秒数据的点 */
    int      wrote_any;
    int64_t  last_prune;
    int64_t  retain_sec;     /* 保留窗口，<=0 时按默认 */
    /* 采样计数：只用来判断"这一窗口有没有采到数据"（决定 has_* 位）。
     * 数值本身不再累加——落点输出的是峰值，见下面的 max_*。 */
    int      n_bps, n_pps;
    int      n_flow, n_devs;
    int      n_users, n_syn;
    /* 峰值：每个 sub 采样点取 max，落点时直接输出。
     * 粒度 = 采样节拍（--report，默认 1 秒），不是每包瞬时值——
     * 后者要在热路径上做除法，代价与收益不成比例。 */
    uint64_t max_bpsin, max_bpsout, max_pps;
    uint32_t max_flow, max_devs;
    uint32_t max_devs4, max_devs6;
    uint64_t max_syn, max_synack;
    uint64_t max_unknown;
    /* 未知流量也要平均。以前 out 直接拷 p，这一个字段落的是"最后一个
     * sub 的瞬时值"，而 bpsin、apps 都是整段窗口的平均——同一张图上两条
     * 曲线的口径不一样，未知流量会系统性偏高（真机上均值 1.17 Mbps，
     * 而双向总流量才 551 Kbps），堆叠图里它把其余分类全压成一条线。 */
    int      n_unknown;
    char     iface[32];
    /* 每个应用在 sub 秒内的速率累加。槽位有限：同时活跃的应用可能上百，
     * 但趋势图只画前 8 条，留 32 个槽足够让真正的大头挤进来；满了就不再
     * 收新的，靠"谁是最大"的语义本来也不该关心长尾。 */
    uint32_t acc_app_id[SERIES_APP_ACC];
    uint64_t acc_app_sum[SERIES_APP_ACC];
    uint32_t acc_app_n[SERIES_APP_ACC];
    int      n_acc_app;
    /* 最近点的内存环形，供状态文档直接取，不必每次读文件 */
    struct series_point recent[SERIES_RECENT];
    int      recent_n;
    int      recent_head;    /* 下一个写入位置 */
};

static void recent_push(struct series *s, const struct series_point *p);

/* 环形里按时间顺序访问第 i 个（0 最旧） */
static const struct series_point *recent_at(const struct series *s, int i)
{
    int start = (s->recent_head - s->recent_n + SERIES_RECENT) % SERIES_RECENT;
    return &s->recent[(start + i) % SERIES_RECENT];
}

static void recent_push_cb(const struct series_point *p, void *arg)
{
    recent_push((struct series *)arg, p);
}

static void recent_push(struct series *s, const struct series_point *p)
{
    s->recent[s->recent_head] = *p;
    s->recent_head = (s->recent_head + 1) % SERIES_RECENT;
    if (s->recent_n < SERIES_RECENT)
        s->recent_n++;
}

void series_foreach_recent(struct series *s, series_recent_cb cb, void *arg)
{
    if (!s || !cb)
        return;
    for (int i = 0; i < s->recent_n; i++)
        cb(recent_at(s, i), arg);
}

/* 逐级建目录。只处理绝对或相对路径里的 '/'，不追符号链接——
 * 这个目录由我们自己指定，不需要通用 mkdir -p 的全部语义。 */
static int mkdir_p(const char *path)
{
    char buf[256];
    size_t n = strlen(path);

    if (n == 0 || n >= sizeof(buf))
        return -1;
    memcpy(buf, path, n + 1);

    for (size_t i = 1; i < n; i++) {
        if (buf[i] != '/')
            continue;
        buf[i] = '\0';
        if (mkdir(buf, 0755) != 0 && errno != EEXIST)
            return -1;
        buf[i] = '/';
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

/* dir 就是最终的采样目录，不再拼子目录。--series-dir 用它：把趋势挪到
 * 别处（比如 /tmp）时不希望再多一层。 */
struct series *series_new_at(const char *dir, int interval_s, int64_t retain_sec)
{
    if (!dir || !*dir)
        return NULL;

    struct series *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;

    if (interval_s < SERIES_INTERVAL_MIN)
        interval_s = SERIES_INTERVAL_MIN;
    s->interval = interval_s;
    s->retain_sec = retain_sec > 0 ? retain_sec : SERIES_RETAIN_DEF;

    int n = snprintf(s->dir, sizeof(s->dir), "%s", dir);
    if (n < 0 || (size_t)n >= sizeof(s->dir) || mkdir_p(s->dir) != 0) {
        free(s);
        return NULL;
    }

    /* 从文件回填最近的点，否则进程重启后趋势图从空白开始。
     * 窗口按**实际**间隔算，不是默认值：间隔设成 60 秒而窗口按 120 秒算，
     * 会把该读的点挡在窗口外，重启后曲线短一截 */
    series_query_at(dir, (SERIES_RECENT * interval_s + 3599) / 3600,
                    (int64_t)time(NULL), recent_push_cb, s);
    return s;
}

struct series *series_new(const char *dir, int interval_s, int64_t retain_sec)
{
    if (!dir || !*dir)
        return NULL;

    char path[256];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, SERIES_DIRNAME);
    if (n < 0 || (size_t)n >= sizeof(path))
        return NULL;
    return series_new_at(path, interval_s, retain_sec);
}

void series_free(struct series *s)
{
    free(s);
}

/* 按本地时区拆出年月日，用于文件名。路由器上本地时区就是用户看到的时间，
 * 按天分文件时也用同一个口径，否则跨时区边界会对不上。 */
static void day_stamp(int64_t t, char *out, size_t cap)
{
    time_t tt = (time_t)t;
    struct tm tm;

    if (!localtime_r(&tt, &tm) ||
        strftime(out, cap, "%Y%m%d", &tm) == 0) {
        /* 时间不可转换时退回纪元日，宁可文件名难看也不要拿未初始化的
         * 缓冲去拼路径 */
        if (cap > 9)
            memcpy(out, "19700101", 9);
    }
}

static void file_path(const struct series *s, int64_t t, char *out, size_t cap)
{
    char day[16];
    day_stamp(t, day, sizeof(day));
    snprintf(out, cap, "%s/series-%s.jsonl", s->dir, day);
}

/* 把一行写进当天的文件。
 *
 * 用 O_APPEND 的追加写而不是"临时文件 + rename"：一个点是一行，几十字节，
 * 单次 write 就能写完；每 5 分钟重写整个文件反而放大写入量。崩溃最多丢
 * 最后半行，读取方跳过解析失败的行即可。 */
static int append_point(const struct series *s, const struct series_point *p)
{
    char path[256];
    file_path(s, p->x, path, sizeof(path));

    FILE *f = fopen(path, "a");
    if (!f)
        return -1;

    char iface[2 * sizeof(p->iface) + 1];
    size_t k = 0;
    for (size_t i = 0; p->iface[i] && k + 2 < sizeof(iface); i++) {
        unsigned char c = (unsigned char)p->iface[i];
        if (c == '"' || c == '\\') {
            iface[k++] = '\\';
            iface[k++] = (char)c;
        } else if (c < 0x20) {
            k += (size_t)snprintf(iface + k, sizeof(iface) - k, "\\u%04x", c);
        } else {
            iface[k++] = (char)c;
        }
    }
    iface[k] = '\0';

    int rc = fprintf(f, "{\"x\":%lld,\"iface\":", (long long)p->x);
    if (rc >= 0) {
        if (p->iface[0])
            rc = fprintf(f, "\"%s\"", iface);
        else
            rc = fprintf(f, "null");
    }
    if (rc >= 0 && p->has_bps)
        rc = fprintf(f, ",\"bpsin\":%llu,\"bpsout\":%llu",
                     (unsigned long long)p->bpsin,
                     (unsigned long long)p->bpsout);
    if (rc >= 0 && p->has_pps)
        rc = fprintf(f, ",\"pps\":%llu", (unsigned long long)p->pps);
    if (rc >= 0 && p->has_flow)
        rc = fprintf(f, ",\"flow\":%u", p->flow);
    if (rc >= 0 && p->has_devs)
        rc = fprintf(f, ",\"devs\":%u", p->devs);
    if (rc >= 0 && p->has_users)
        rc = fprintf(f, ",\"devs4\":%u,\"devs6\":%u", p->devs4, p->devs6);
    if (rc >= 0 && p->has_syn)
        rc = fprintf(f, ",\"syn\":%llu,\"synack\":%llu",
                     (unsigned long long)p->syn,
                     (unsigned long long)p->synack);
    if (rc >= 0 && p->has_apps) {
        rc = fprintf(f, ",\"apps\":[");
        for (uint8_t i = 0; rc >= 0 && i < p->n_apps; i++)
            rc = fprintf(f, "%s[%u,%llu]", i ? "," : "",
                         p->apps[i].app_id,
                         (unsigned long long)p->apps[i].bps);
        if (rc >= 0)
            rc = fprintf(f, "]");
    }
    if (rc >= 0 && p->has_unknown)
        rc = fprintf(f, ",\"unknown\":%llu", (unsigned long long)p->unknown);
    if (rc >= 0)
        rc = fprintf(f, "}\n");

    int flush_rc = fflush(f);
    int close_rc = fclose(f);
    if (rc < 0 || flush_rc != 0 || close_rc != 0)
        return -1;
    return 0;
}

/* 当天要写的那份文件还在不在。文件被外部删掉（设置页清空历史）时，
 * 靠它让下一次 tick 立刻补一个点，而不是等满一个采样间隔。 */
static int series_file_gone(const struct series *s, int64_t now)
{
    if (!s->dir[0])
        return 0;
    char path[256];
    file_path(s, now, path, sizeof(path));
    return access(path, F_OK) != 0;
}

int series_tick(struct series *s, int64_t now, const struct series_point *p)
{
    if (!s || !p)
        return 0;

    /* 第一次进来只记起点，不落点：否则会写一个只有 1 秒数据的点，
     * 在图上表现为开头一个明显偏低的尖。 */
    if (s->last_x == 0) {
        s->last_x = now - now % s->interval;
        s->sub = 0;
    }

    s->sub++;
    if (p->has_bps) {
        if (p->bpsin > s->max_bpsin) s->max_bpsin = p->bpsin;
        if (p->bpsout > s->max_bpsout) s->max_bpsout = p->bpsout;
        s->n_bps++;
    }
    if (p->has_pps) {
        if (p->pps > s->max_pps) s->max_pps = p->pps;
        s->n_pps++;
    }
    if (p->has_flow) {
        if (p->flow > s->max_flow) s->max_flow = p->flow;
        s->n_flow++;
    }
    if (p->has_devs) {
        if (p->devs > s->max_devs) s->max_devs = p->devs;
        s->n_devs++;
    }
    if (p->has_users) {
        if (p->devs4 > s->max_devs4) s->max_devs4 = p->devs4;
        if (p->devs6 > s->max_devs6) s->max_devs6 = p->devs6;
        s->n_users++;
    }
    if (p->has_syn) {
        if (p->syn > s->max_syn) s->max_syn = p->syn;
        if (p->synack > s->max_synack) s->max_synack = p->synack;
        s->n_syn++;
    }
    if (p->has_unknown) {
        if (p->unknown > s->max_unknown) s->max_unknown = p->unknown;
        s->n_unknown++;
    }
    for (uint8_t i = 0; i < p->n_apps; i++) {
        uint32_t id = p->apps[i].app_id;
        int slot = -1;
        for (int k = 0; k < s->n_acc_app; k++)
            if (s->acc_app_id[k] == id) {
                slot = k;
                break;
            }
        if (slot < 0) {
            if (s->n_acc_app >= SERIES_APP_ACC)
                continue;
            slot = s->n_acc_app++;
            s->acc_app_id[slot] = id;
            s->acc_app_sum[slot] = 0;
            s->acc_app_n[slot] = 0;
        }
        s->acc_app_sum[slot] += p->apps[i].bps;
        s->acc_app_n[slot]++;
    }
    if (p->iface[0] && !s->iface[0])
        snprintf(s->iface, sizeof(s->iface), "%s", p->iface);

    /* 按时间判断，不按调用次数。调用频率由 --report 决定（默认 5 秒），
     * 按次数算的话 300 次要等 25 分钟才落第一个点，而文档承诺的是 5 分钟
     * 一个点——真机上 --report 5 时"趋势永远没有数据"就是这么来的。
     * 时间判断与调用频率解耦，1 秒调一次和 5 秒调一次都落在同样的边界上。 */
    if (now - s->last_x < s->interval) {
        /* 到点之外还有一种情况要落：当天的文件被删了。设置页「清空历史
         * 趋势」删的就是它，而落盘是追加写——没人往不存在的文件里补点，
         * 页面就只能干等满一个间隔（默认 120 秒）才有第一条曲线，看着像
         * 功能坏了。已经落过点（说明不是刚启动）且文件不见了，就立刻补。
         * 补出来这个点覆盖不满一个窗口，数值会偏低，与图上第一个点偏低
         * 是同一回事，比空着强。 */
        if (!s->wrote_any || !series_file_gone(s, now))
            return 0;
    }

    struct series_point out = *p;
    out.x = now - now % s->interval;
    snprintf(out.iface, sizeof(out.iface), "%s", s->iface);

    /* 落点一律输出**峰值**（区间内各采样点的最大值），不是均值。
     * 均值会把瞬时突发抹平：一次 300 Mbps 的测速摊到 120 秒窗口里
     * 只剩 128 Mbps，与用户直觉不符（实测反馈）。 */
    if (s->n_bps) {
        out.has_bps = 1;
        out.bpsin = s->max_bpsin;
        out.bpsout = s->max_bpsout;
    } else {
        out.has_bps = 0;
    }
    if (s->n_pps) {
        out.has_pps = 1;
        out.pps = s->max_pps;
    } else {
        out.has_pps = 0;
    }
    if (s->n_flow) {
        out.has_flow = 1;
        out.flow = s->max_flow;
    } else {
        out.has_flow = 0;
    }
    if (s->n_devs) {
        out.has_devs = 1;
        out.devs = s->max_devs;
    } else {
        out.has_devs = 0;
    }
    if (s->n_users) {
        out.has_users = 1;
        out.devs4 = s->max_devs4;
        out.devs6 = s->max_devs6;
    } else {
        out.has_users = 0;
    }
    if (s->n_syn) {
        out.has_syn = 1;
        out.syn = s->max_syn;
        out.synack = s->max_synack;
    } else {
        out.has_syn = 0;
    }
    if (s->n_unknown) {
        out.has_unknown = 1;
        out.unknown = s->max_unknown;
    } else {
        out.has_unknown = 0;
    }

    /* 应用速率取 sub 秒的平均，再按大小取前 SERIES_TOP_APPS 条。
     * 简单的选择排序：候选最多 32 条，而且这个路径每 interval 秒才走一次。 */
    out.has_apps = s->n_acc_app > 0 ? 1 : 0;
    out.n_apps = 0;
    {
        uint64_t avg[SERIES_APP_ACC];
        int used[SERIES_APP_ACC];
        for (int k = 0; k < s->n_acc_app; k++) {
            avg[k] = s->acc_app_n[k] ? s->acc_app_sum[k] / s->acc_app_n[k] : 0;
            used[k] = 0;
        }
        for (uint8_t want = 0; want < SERIES_TOP_APPS; want++) {
            int best = -1;
            for (int k = 0; k < s->n_acc_app; k++) {
                if (used[k] || avg[k] == 0)
                    continue;
                if (best < 0 || avg[k] > avg[best])
                    best = k;
            }
            if (best < 0)
                break;
            used[best] = 1;
            out.apps[out.n_apps].app_id = s->acc_app_id[best];
            out.apps[out.n_apps].bps = avg[best];
            out.n_apps++;
        }
        if (!out.n_apps)
            out.has_apps = 0;
    }
    s->n_acc_app = 0;

    s->max_bpsin = s->max_bpsout = 0;
    s->max_pps = 0;
    s->n_bps = s->n_pps = 0;
    s->max_flow = s->max_devs = 0;
    s->n_flow = s->n_devs = 0;
    s->max_devs4 = s->max_devs6 = 0;
    s->n_users = 0;
    s->max_syn = s->max_synack = 0;
    s->n_syn = 0;
    s->max_unknown = 0;
    s->n_unknown = 0;
    s->sub = 0;
    s->last_x = out.x;

    if (append_point(s, &out) != 0)
        return 0;
    s->wrote_any = 1;
    recent_push(s, &out);
    return 1;
}

/* 找磁盘上最后一个点的 x。
 *
 * 不能只看"今天的文件"：停得久了，最后一天的文件在几天前，甚至已经过了
 * 保留期。从今天往回最多找 retain 天即可——再早的点反正也查不到。
 */
int64_t series_last_x(struct series *s, int64_t now)
{
    if (!s)
        return 0;
    int64_t span = s->retain_sec > 0 ? s->retain_sec : SERIES_RETAIN_DEF;
    int64_t best = 0;
    for (int64_t t = now; t >= now - span; t -= 86400) {
        char path[256];
        file_path(s, t, path, sizeof(path));
        FILE *f = fopen(path, "r");
        if (!f)
            continue;
        /* 只读最后一行：文件可能有上万行，全读一遍没必要 */
        if (fseek(f, 0, SEEK_END) == 0) {
            long sz = ftell(f);
            long start = sz > 4096 ? sz - 4096 : 0;
            if (fseek(f, start, SEEK_SET) == 0) {
                char buf[4200];
                size_t n = fread(buf, 1, sizeof(buf) - 1, f);
                buf[n] = '\0';
                /* 文件末尾通常是换行：先去掉它，再取上一行的开头 */
                char *line = buf;
                char *nl = strrchr(buf, '\n');
                if (nl) {
                    *nl = '\0';
                    char *prev = strrchr(buf, '\n');
                    line = prev ? prev + 1 : buf;
                }
                const char *p = strstr(line, "\"x\":");
                if (p) {
                    int64_t x = (int64_t)strtoll(p + 4, NULL, 10);
                    if (x > best)
                        best = x;
                }
            }
        }
        fclose(f);
        if (best > 0)
            break;
    }
    return best;
}

int series_fill_gap(struct series *s, int64_t now)
{
    if (!s || s->interval <= 0)
        return 0;
    int64_t last = series_last_x(s, now);
    if (last <= 0) {
        /* 没有历史文件：这是第一次运行，没有"空缺"可补 */
        return 0;
    }
    /* 相邻两点本来就该差一个间隔；差不到两个间隔说明只是正常重启，
     * 补一个点反而会在图上留下一个假的 0 尖 */
    if (now - last < s->interval * 2)
        return 0;

    int64_t span = s->retain_sec > 0 ? s->retain_sec : SERIES_RETAIN_DEF;
    int64_t floor_t = now - span;
    int64_t t = last + s->interval;
    if (t < floor_t)
        t = floor_t - floor_t % s->interval;
    t = t - t % s->interval;

    int n = 0;
    struct series_point p;
    for (; t < now; t += s->interval) {
        memset(&p, 0, sizeof(p));
        p.x = t;
        /* 每个"有值"标志都要置位：0 是测量结果（那段时间没有流量），
         * 不置位才是"没有测量"，两者在图上完全不同。
         *
         * 后加的通道必须跟着补：SYN/SYN-ACK 与未知流量。漏一个，那个指标
         * 的曲线就会把停机前后的两个点直接连起来——建连趋势图上表现为
         * 一条平滑上升的弧线，看着像停机期间一直在建连。
         *
         * 按应用的曲线不在这里补：读侧把空 apps 数组当成"没采到"，写了也
         * 不会生效；面板按各条曲线自己的缺口补 0（见 ui.js fillSeriesGaps）。 */
        p.has_bps = p.has_pps = p.has_flow = 1;
        p.has_devs = p.has_users = 1;
        p.has_syn = 1;        /* syn/synack = 0 */
        p.has_unknown = 1;    /* unknown = 0 */
        if (append_point(s, &p) != 0)
            break;
        if (++n >= 200000)
            break;
    }
    s->last_x = t;
    return n;
}

int series_write_point(struct series *s, const struct series_point *p)
{
    if (!s || !p)
        return -1;

    struct series_point out = *p;
    out.x = out.x - out.x % s->interval;
    if (append_point(s, &out) != 0)
        return -1;
    recent_push(s, &out);
    return 0;
}

/* 文件名里的日期与保留期比较：把日期还原成该天 0 点的 epoch 秒，
 * 早于 now - RETAIN 的整天数据已经没有查询窗口会用到。 */
void series_prune(struct series *s, int64_t now)
{
    if (!s)
        return;
    if (s->last_prune && now - s->last_prune < 3600)
        return;
    s->last_prune = now;

    DIR *d = opendir(s->dir);
    if (!d)
        return;

    int64_t cutoff = now - (s->retain_sec > 0 ? s->retain_sec : SERIES_RETAIN_DEF);
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        int y, m, day;
        if (sscanf(e->d_name, "series-%4d%2d%2d.jsonl", &y, &m, &day) != 3)
            continue;
        struct tm tm = { 0 };
        tm.tm_year = y - 1900;
        tm.tm_mon = m - 1;
        tm.tm_mday = day;
        time_t t = mktime(&tm);
        if (t == (time_t)-1)
            continue;
        if ((int64_t)t + 86400 < cutoff) {
            /* 缓冲要能装下目录名加最长文件名，否则编译器会报截断，
             * 而本仓库对警告零容忍 */
            char path[512];
            int m = snprintf(path, sizeof(path), "%s/%s", s->dir, e->d_name);
            if (m < 0 || (size_t)m >= sizeof(path))
                continue;
            unlink(path);
        }
    }
    closedir(d);
}

/* ---- 查询 ---- */

/* 从一行里取字段。只认我们自己写的格式，不做通用 JSON 解析：
 * 点是我们自己写的、字段顺序固定，用 strstr 找键比引一个解析器省事。 */
static int parse_line(const char *line, struct series_point *p)
{
    memset(p, 0, sizeof(*p));

    /* 崩溃可能留下半行。没有闭合大括号就当无效，否则 "{"x":123,"bpsin":" 这类
     * 残行会被解析成一个 bpsin=0 的假点。 */
    if (!strchr(line, '}'))
        return -1;

    const char *k = strstr(line, "\"x\":");
    if (!k)
        return -1;
    p->x = strtoll(k + 4, NULL, 10);

    k = strstr(line, "\"iface\":");
    if (k) {
        k += 8;
        if (*k == '"') {
            k++;
            size_t i = 0;
            while (*k && *k != '"' && i + 1 < sizeof(p->iface))
                p->iface[i++] = *k++;
            p->iface[i] = '\0';
        }
    }

    k = strstr(line, "\"bpsin\":");
    if (k) {
        p->has_bps = 1;
        p->bpsin = strtoull(k + 8, NULL, 10);
        k = strstr(line, "\"bpsout\":");
        if (k)
            p->bpsout = strtoull(k + 9, NULL, 10);
    }

    k = strstr(line, "\"pps\":");
    if (k) {
        p->has_pps = 1;
        p->pps = strtoull(k + 6, NULL, 10);
    }

    k = strstr(line, "\"flow\":");
    if (k) {
        p->has_flow = 1;
        p->flow = (uint32_t)strtoul(k + 7, NULL, 10);
    }

    k = strstr(line, "\"devs4\":");
    if (k) {
        k += 8;
        p->devs4 = (uint32_t)strtoul(k, NULL, 10);
        const char *k6 = strstr(line, "\"devs6\":");
        if (k6)
            p->devs6 = (uint32_t)strtoul(k6 + 8, NULL, 10);
        p->has_users = 1;
    }
    k = strstr(line, "\"syn\":");
    if (k) {
        k += 6;
        p->syn = (uint64_t)strtoull(k, NULL, 10);
        const char *ka = strstr(line, "\"synack\":");
        if (ka)
            p->synack = (uint64_t)strtoull(ka + 9, NULL, 10);
        p->has_syn = 1;
    }
    k = strstr(line, "\"unknown\":");
    if (k) {
        p->has_unknown = 1;
        p->unknown = (uint64_t)strtoull(k + 10, NULL, 10);
    }

    k = strstr(line, "\"devs\":");
    if (k) {
        p->has_devs = 1;
        p->devs = (uint32_t)strtoul(k + 7, NULL, 10);
    }

    /* "apps":[[id,bps],[id,bps],...] */
    k = strstr(line, "\"apps\":[");
    if (k) {
        p->has_apps = 1;
        k += 8;
        while (*k == '[' && p->n_apps < SERIES_TOP_APPS) {
            char *end;
            unsigned long id = strtoul(k + 1, &end, 10);
            if (end == k + 1 || *end != ',')
                break;
            unsigned long long bps = strtoull(end + 1, &end, 10);
            if (*end != ']')
                break;
            p->apps[p->n_apps].app_id = (uint32_t)id;
            p->apps[p->n_apps].bps = bps;
            p->n_apps++;
            k = end + 1;
            if (*k == ',')
                k++;
        }
        if (!p->n_apps)
            p->has_apps = 0;
    }

    return 0;
}

static int read_file(const char *path, int64_t from, int64_t to,
                     series_point_cb cb, void *arg)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;   /* 那天没有数据是常态，不算错 */

    char line[SERIES_LINE_MAX];
    int n = 0;
    while (fgets(line, sizeof(line), f)) {
        struct series_point p;
        if (parse_line(line, &p) != 0)
            continue;              /* 崩溃留下的半行 */
        if (p.x < from || p.x > to)
            continue;
        cb(&p, arg);
        n++;
    }
    fclose(f);
    return n;
}

/* dir 已经是采样目录本身（与 series_new_at 一致） */
int series_query_range_at(const char *dir, int64_t from, int64_t to,
                          series_point_cb cb, void *arg)
{
    if (!dir || !*dir || !cb || to <= from)
        return -1;

    struct series tmp;
    memset(&tmp, 0, sizeof(tmp));
    int n = snprintf(tmp.dir, sizeof(tmp.dir), "%s", dir);
    if (n < 0 || (size_t)n >= sizeof(tmp.dir))
        return -1;

    int total = 0;

    /* 逐天扫窗口覆盖到的文件。窗口最多 30 天，打开三十个文件的开销
     * 相对一次查询可以忽略，换来的是不用维护索引。
     *
     * 从窗口起点**那一天的零点**开始，而不是从起点本身：起点是 23:04 时
     * 按起点命中的是前一天的文件，再加一天就超出窗口了，第二天的数据
     * 永远读不到。这一处曾经就是这样丢数据的。
     *
     * 推进用 tm_mday += 1 再 mktime，不自己加 86400：文件名按本地时区算，
     * 直接加秒在夏令时切换那天会错开一小时。 */
    time_t start = (time_t)from;
    struct tm tm;
    if (!localtime_r(&start, &tm))
        return -1;
    tm.tm_hour = tm.tm_min = tm.tm_sec = 0;
    tm.tm_isdst = -1;

    for (;;) {
        tm.tm_isdst = -1;
        time_t day = mktime(&tm);
        if (day == (time_t)-1 || (int64_t)day > to)
            break;
        char path[256];
        file_path(&tmp, (int64_t)day, path, sizeof(path));
        total += read_file(path, from, to, cb, arg);
        tm.tm_mday += 1;
    }
    return total;
}

int series_query_at(const char *dir, int hours, int64_t now,
                    series_point_cb cb, void *arg)
{
    if (hours <= 0)
        return -1;
    return series_query_range_at(dir, now - (int64_t)hours * 3600, now, cb, arg);
}

/* 老接口：dir 是持久化根目录，采样点在其下的 series/ 里 */
int series_query_range(const char *dir, int64_t from, int64_t to,
                       series_point_cb cb, void *arg)
{
    if (!dir || !*dir)
        return -1;
    char path[256];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, SERIES_DIRNAME);
    if (n < 0 || (size_t)n >= sizeof(path))
        return -1;
    return series_query_range_at(path, from, to, cb, arg);
}

int series_query(const char *dir, int hours, int64_t now,
                 series_point_cb cb, void *arg)
{
    if (!dir || !*dir || hours <= 0)
        return -1;
    char path[256];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, SERIES_DIRNAME);
    if (n < 0 || (size_t)n >= sizeof(path))
        return -1;
    return series_query_at(path, hours, now, cb, arg);
}
